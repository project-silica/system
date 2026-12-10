# Virtio-GPU 2D Display Driver (`virtio-gpu`)

Clean-room Virtio 1.2 §5.7 2D GPU driver for PCI device `1af4:1050` providing
`silica.display.Device` v3 with multi-output (`max_outputs=2+`), zero-copy
IOMMU client backing, zero-timer IRQ completion, pipelined async `done`
notifications, and a 64x64 hardware cursor plane.

## Virtio 1.2 §5.7 Promises & Transport

- **2D-only feature negotiation:** Negotiates `VIRTIO_F_VERSION_1`,
  `VIRTIO_F_ACCESS_PLATFORM` (mandatory whenever the platform IOMMU confines DMA),
  and optional `VIRTIO_F_RING_EVENT_IDX`. Does not negotiate `VIRTIO_GPU_F_VIRGL`.
- **Virtqueues & MSI-X:**
  - Queue 0 (`controlq`): 2D control commands (`GET_DISPLAY_INFO`,
    `RESOURCE_CREATE_2D`, `RESOURCE_ATTACH_BACKING`, `RESOURCE_DETACH_BACKING`,
    `SET_SCANOUT`, `TRANSFER_TO_HOST_2D`, `RESOURCE_FLUSH`, `RESOURCE_UNREF`).
    Requires at least 4 descriptors per queue so batched transfer+flush fits in
    one doorbell; the 4 KiB command/response DMA pages are partitioned into 8
    non-overlapping 128-byte present batch slots (`[0..1024)`) and a dedicated
    3 KiB synchronous admin region (`[1024..4096)`).
  - Queue 1 (`cursorq`): hardware cursor commands (`UPDATE_CURSOR`, `MOVE_CURSOR`),
    sent as single 56-byte device-readable descriptors with no response buffer per
    Virtio 1.2 §5.7.6.8.
  - Binds dedicated MSI-X vectors for `controlq`, `cursorq`, and device
    configuration interrupts when available (`vectors >= 3`), gracefully sharing
    vector 0 when fewer vectors are exposed. Enables kernel watched interrupts
    (`Queue::watch`) on dedicated vectors.
- **Zero-timer IRQ completion & zero idle wakeups:**
  - Synchronous waits (`wait_admin_token`, `wait_present_until`, `send_cursor`)
    block directly on `signals.wait(Some(deadline))` with **no periodic polling
    timer** — MSI-X + `Queue::watch` + `F_RING_EVENT_IDX` wake the driver
    immediately on completion with zero spurious timer interrupts. A final queue
    poll on deadline expiration still recovers cleanly from missed interrupts.
  - `Events::deadline` returns `None` whenever no async present is in flight
    (zero idle wakeups) and returns the oldest in-flight batch's deadline while
    async presents are active so `Events::timer` enforces timeouts and recovers
    from missed interrupts.
- **Zero `unsafe`:** Both `src/lib.rs` and `src/main.rs` enforce
  `#![forbid(unsafe_code)]`. All wire messages are packed/unpacked explicitly as
  little-endian byte slices; MMIO and DMA go exclusively through
  `silica_driver::{virtio, dma, framebuffer}` and `silica_rt::mmio::Mmio`.

## Dual-Output Discovery & Zero-Copy Resource Lifecycle

1. At startup, the driver reads `num_scanouts` from the Virtio-GPU device
   configuration under `Transport::read_config` (verifying `1..=16` and rejecting
   churning config generations).
2. Issues `GET_DISPLAY_INFO` and validates `RESP_OK_DISPLAY_INFO` via
   `OutputTable::from_display_info`:
   - Rejects truncated responses, device error codes, zero/oversized dimensions
     (`> 16384x16384`), overflowing coordinates (`> i32::MAX`), or zero enabled
     scanouts.
   - Caps accepted scanouts at `MAX_OUTPUTS = 4` and assigns stable protocol
     output IDs `0..N` (mapping each to its underlying Virtio-GPU `scanout_id`).
   - When 2 or more scanouts are enabled and QEMU reports `(0, 0)` for all of
     them (e.g. `-device virtio-gpu-pci,max_outputs=2`), synthesizes a
     non-overlapping left-to-right virtual desktop layout `(0, 0), (w0, 0), ...`.
     Non-zero host-provided positions are preserved verbatim.
3. For each enabled output `id`:
   - Creates a 2D host resource (`RESOURCE_CREATE_2D`, `FORMAT_B8G8R8X8_UNORM = 2`,
     matching `silica.display.Device.Format.bgrx`) and explicitly disables the
     scanout (`SET_SCANOUT(resource_id = 0)`) **without pre-allocating
     driver-side framebuffer DMA memory**. Per Virtio 1.2 §5.7.6.8 and QEMU's
     `virtio_gpu_set_scanout`, `SET_SCANOUT(resource_id)` is never issued before
     `RESOURCE_ATTACH_BACKING`; binding occurs in `attach_output` strictly after
     backing storage is attached.
4. **Zero-copy IOMMU client backing on `attach_output` / `attach`:**
   - Maps the client's `cap<Frame>` **directly read-only into the IOMMU** via
     `dma.share(frame_cap, bits, false)` whenever `frame_bytes >= scanout_bytes`.
   - Issues `RESOURCE_ATTACH_BACKING` pointing directly at the client's IOMMU
     device address (`shared.address`) followed by `SET_SCANOUT`.
   - **Strict hardware lifetime management:** before detaching or replacing a
     client frame (or on shutdown), waits for any in-flight presents on that
     output to finish, issues `SET_SCANOUT(resource_id = 0)` +
     `RESOURCE_DETACH_BACKING`, waits for `RESP_OK_NODATA`, and **only then**
     calls `dma.unshare(shared)`.
   - Falls back to a driver-owned `BackingBuffer` + read-only `mem::Lent` only
     if `dma.share` fails/is unavailable, `frame_bytes < scanout_bytes`, or a
     caller presents a multi-row rectangle with `stride != mode_w`.

## `silica.display.Device` v3 Semantics & Async Dual-Output Pipelining

- **v2 compatibility:** `mode`, `attach`, and `present` target output `0`.
- **`outputs`:** Returns all connected outputs with `id`, `mode` (`Format::Bgrx`),
  virtual desktop `(x, y)`, `refresh_mhz = 60_000`, and `connected = true`.
- **`attach_output(output, pixels)`:** Enforces single-holder ownership per
  output (`Error::InUse` while the previous attacher's frame capability remains
  live) and requires `ObjectType::Frame` with `Rights::READ` (`Error::BadMemory`).
- **`present_output(output, rect, offset, stride, done)`:**
  - Verifies the caller is the output's current attacher and the attached frame
    capability is still live (`Error::NotAttached`; if revoked, detaches backing
    cleanly so the GPU never DMAs an unmapped IOVA).
  - Validates `rect`, `offset`, and `stride` against output dimensions and client
    frame size using checked arithmetic (`silica_driver::framebuffer::byte_end`).
  - Empty rectangles (`width == 0 || height == 0`) succeed immediately and still
    signal `done` if supplied.
  - **Zero-copy fast path (`OutputBacking::ZeroCopy`):** performs **zero CPU
    pixel copies**, issuing only `TRANSFER_TO_HOST_2D(rect, offset)` +
    `RESOURCE_FLUSH(rect)` in a single `controlq` doorbell.
  - **Async `done` pipelining (`done = Some(notify_cap)`):** allocates a slot
    from the 8-slot `PresentPool`, submits `TRANSFER_TO_HOST_2D + RESOURCE_FLUSH`
    with a single doorbell, and replies `Ok` immediately so the compositor can
    submit Output 1 while Output 0's host flush is still in flight. When the
    `controlq` MSI-X interrupt fires in `Events::signals`, the driver drains
    completed descriptors, verifies `RESP_OK_NODATA` for both commands, reclaims
    the slot, and signals `notify_cap`. If the same output already has an
    in-flight present, the driver drains/waits for that output's previous flush
    before queuing the next one.
  - **Synchronous mode (`done = None` / v2 `present`):** waits directly on
    `signals.wait(Some(deadline))` until the output's flush completes and replies
    `Ok`.
- **`set_cursor(output, pixels, x, y, hot_x, hot_y)`:**
  - Enforces output attacher authority whenever an output has a live attacher.
  - Validates `hot_x < 64`, `hot_y < 64`, and `(x, y)` within `[-64, width]` x
    `[-64, height]` (or `(i32::MIN, i32::MIN)` with `pixels = None` to explicitly
    hide).
  - Lazily creates a per-output 64x64 `FORMAT_B8G8R8A8_UNORM` cursor resource on
    first upload, maps the client cursor frame via `mem::Lent`, converts
    `RGBA -> BGRA` into a 16 KiB DMA buffer, issues `TRANSFER_TO_HOST_2D` on
    `controlq` (using the dedicated admin region so concurrent async presents are
    undisturbed), and issues `UPDATE_CURSOR` on `cursorq`.
  - Subsequent `pixels = None` calls with an active cursor issue `MOVE_CURSOR` on
    `cursorq` (or `UPDATE_CURSOR` if hotspot changed, or `UPDATE_CURSOR` with
    `resource_id = 0` to hide).

## Trust Boundaries

1. **Driver vs. Hardware/Device:** The device is untrusted. Every descriptor
   completion is verified by `virtio::Queue::pop` against driver-owned records;
   every response length and header type is checked after a single copy out of
   shared DMA memory (no TOCTOU double-reads). DMA is confined read-only by the
   IOMMU for client frames and command descriptors.
2. **Driver vs. Clients:** Clients are untrusted. Zero-copy client frames are
   mapped **read-only** in the IOMMU (`device_writes = false`); fallback pixel
   and cursor frames are mapped read-only via `mem::Lent` (revocation yields
   zeros, never a fault). Per-output single-holder checks prevent a second
   endpoint holder from overwriting or presenting another client's screen or
   spoofing its cursor. All geometry and byte-range arithmetic is overflow-checked.

## Shutdown & Kill-Recovery Behavior

- **Clean shutdown (`silica_rt::END`):** Whether `END` arrives while idle in
  `serve_events` or mid-RPC during a virtqueue wait (delivered immediately after
  replying via `Events::take_wake`), the driver drains in-flight presents
  (best-effort), hides/detaches/unrefs any cursor resources, disables/detaches/
  unshares/unrefs all scanout resources, resets the virtio device
  (`Transport::reset`), and exits `0`.
- **Device faults & kill recovery:** On protocol violation, short response,
  unexpected completion token, `DEVICE_NEEDS_RESET`, unsolicited device reset, or
  command timeout (`5s` normal; `1s` under `harness` fault injection), the driver
  marks `STATUS_FAILED` (`Transport::fail`) and exits `2`. `devmgr` revokes the
  driver's IOMMU address space and restarts a fresh instance, which resets the
  PCI device and recreates scanouts; clients observe `PeerGone`, reopen the
  driver, reattach their frames (which remain intact in client memory), and
  repaint.
- **Fault injection (`harness` feature):** Hooks `inject::interrupts` on the
  control interrupt and uses `io_limit` + deadline-end queue re-check so
  `garbage`, `stuck`, `spurious`, `missed`, `reset`, `broken`, `tiny`,
  `generation`, and `short` faults all exercise and recover cleanly.
