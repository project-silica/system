# `virtio-sound` Driver Behavior (`pci 1af4:1059`)

Clean-room Virtio 1.2 (§5.14) sound driver providing `silica.audio.Device` v1.
Both library (`src/lib.rs`) and binary (`src/main.rs`) are `#![no_std]` and
`#![forbid(unsafe_code)]`.

## 1. Virtio 1.2 §5.14 Queues & Wire Contract

| Queue | Index | Per-Request Descriptors | Purpose |
| --- | --- | --- | --- |
| `controlq` | 0 | 2 (`req` RO, `resp` RW) | Synchronous PCM discovery & lifecycle control (`R_PCM_INFO`, `SET_PARAMS`, `PREPARE`, `START`, `STOP`, `RELEASE`) |
| `eventq` | 1 | 1 (`event` 8 B RW) | Asynchronous device events (`EVT_PCM_XRUN`, jack events); up to 16 buffers posted at startup |
| `txq` | 2 | 3 (`PcmXfer` 4 B RO, PCM data RO, `PcmStatus` 8 B RW) | Pipelined playback DMA periods (`PERIOD_COUNT = 4`) |
| `rxq` | 3 | 3 (`PcmXfer` 4 B RO, PCM data RW, `PcmStatus` 8 B RW) | Pipelined capture DMA periods (`PERIOD_COUNT = 4`) |

- **Wire sizes (packed little-endian, Virtio 1.2 §5.14):**
  - `DeviceConfig`: 12 bytes (`jacks`, `streams`, `chmaps`), read atomically under `Transport::read_config`.
  - `QueryInfo`: 16 bytes (`code = 0x0100`, `start_id`, `count`, `size = 32`).
  - `PcmInfo`: 32 bytes (`hda_fn_nid`, `features`, `formats`, `rates`, `direction`, `channels_min`, `channels_max`, `padding[5]`).
  - `PcmSetParams`: 24 bytes (`code = 0x0101`, `stream_id`, `buffer_bytes`, `period_bytes`, `features`, `channels`, `format`, `rate`, `padding`).
  - `PcmHdr`: 8 bytes (`code`, `stream_id`) for `R_PCM_PREPARE` (`0x0102`), `R_PCM_RELEASE` (`0x0103`), `R_PCM_START` (`0x0104`), `R_PCM_STOP` (`0x0105`).
  - `PcmXfer`: 4 bytes (`stream_id`, §5.14.6.6.3) followed directly by PCM frame bytes.
  - `PcmStatus`: 8 bytes (`status` in `0x8000..=0x8003`, `latency_bytes`, §5.14.6.6.3).
  - `Event`: 8 bytes (`code`, `data`).

- **Feature Negotiation & Event Indices (`F_RING_EVENT_IDX`):**
  - Negotiates `VIRTIO_F_VERSION_1` (and `VIRTIO_F_ACCESS_PLATFORM` when IOMMU-confined) as required, plus `VIRTIO_RING_F_EVENT_IDX` (`F_RING_EVENT_IDX`, bit 29) as an optional accepted feature so QEMU virtio-sound only injects interrupts when `used.idx` crosses `used_event` and suppresses redundant doorbells via `avail_event`.
- **MSI-X Interrupt Assignment & `Queue::watch`:**
  - `>= 5` entries: `controlq` uses a dedicated private `Interrupt` on vector 0 (`controlq.watch(ctrl_irq)`); `eventq`, `txq` (`txq.watch(&tx_irq)`), `rxq` (`rxq.watch(&rx_irq)`), and config use dedicated vectors 1–4 on `Signals`.
  - `4` entries: `controlq` and config share vector 0 on `Signals` (not watched because vector 0 is shared); `eventq`, `txq` (`txq.watch(&tx_irq)`), and `rxq` (`rxq.watch(&rx_irq)`) use dedicated vectors 1–3.
  - `1..=3` entries: all queues and config share vector 0 on `Signals` (no queue watch).
  - Binding `Queue::watch` on dedicated vectors lets an idling CPU observe the device's `used.idx` write directly without waiting for MSI-X injection, cutting interrupt/VM-exit latency on control and PCM period completions while preserving **0 idle wakeups** when streams are stopped (no TX/RX buffers in flight and `Events::deadline()` returns `None`).
  - Any non-control signal bits observed during a shared-vector synchronous `controlq` wait are accumulated in `deferred_signals` and dispatched immediately on return so no TX/RX/event/shutdown notification is ever lost.

## 2. Stream Discovery, Negotiation & Lifecycle

1. **Startup Discovery:**
   - Negotiates `VIRTIO_F_VERSION_1` (and `VIRTIO_F_ACCESS_PLATFORM` when IOMMU-confined) plus optional `F_RING_EVENT_IDX`, checks `queues >= 4`, reads `DeviceConfig`, clamps `streams` to `MAX_STREAMS = 64`, watches dedicated `controlq` (and `txq`/`rxq` once streams are discovered), enters `DRIVER_OK`, and issues `R_PCM_INFO` for streams `0..count`.
   - Negotiates device-wide geometry preferring **stereo (2 ch), 48 kHz (`RATE_48000 = 7`), S16LE (`FMT_S16 = 5`)**, yielding `period_frames = 480` (10 ms) and `period_bytes = 1920` (`buffer_bytes = 7680` across 4 periods). Falls back cleanly across S24LE / F32LE, 44.1/96/32/16 kHz, and mono if needed.
   - Pairs an exposed capture stream (`D_INPUT`) if it supports the negotiated geometry. If no usable stream exists, resets the device and exits `0` (does not crash-loop).

2. **`open_stream(direction, ring, events)`:**
   - Reaps any departed client whose ring capability was revoked, then enforces single-holder exclusivity (`Error::InUse`).
   - Validates `ring` (`ObjectType::Frame`, `14 <= bits <= 24` [16 KiB..16 MiB], `READ | WRITE`) and `events` (`ObjectType::Notification`, `WRITE`).
   - Maps `ring` via `mem::Lent`, writes `capacity_frames` to `OFF_CAPACITY`, resets `frames_transferred` and `underruns` to 0, and stays `Stopped`.

3. **`start(direction)`:**
   - Verifies caller owns the opened direction (`Error::InUse` for other endpoint holders) and fails with `Error::NotOpen` if closed; idempotent if already running.
   - Tracks explicit Virtio 1.2 §5.14.6.6 hardware state (`HwPcmState`: `Idle` -> `ParamsSet` -> `Prepared` -> `Running` -> `Stopped` -> `Idle`). If a prior error left hardware in `Stopped` or `Prepared`, issues `R_PCM_RELEASE` to return to `Idle` before issuing `R_PCM_SET_PARAMS` -> `R_PCM_PREPARE` -> `R_PCM_START` on `controlq`.
   - Submits up to `PERIOD_COUNT = 4` period buffers on `txq` (pre-filled from client ring) or `rxq` and notifies the device.

4. **Steady-State Period Pacing & Word-Aligned Bulk Copy:**
   - `fill_playback_period` and `drain_capture_period` transfer PCM frames between the client-lent `silica_audio` ring and the driver's DMA period buffer in **at most 2 contiguous spans** across the ring wrap boundary (`frame_spans`).
   - Whenever source and destination offsets share the same 8-byte alignment phase (the standard path for 48 kHz stereo S16LE and all 8-byte-multiple spans), `copy_mem` peels at most 7 leading bytes and streams 64-bit words directly (`read64`/`write64`, 4x unrolled = 32 B/iter) with zero intermediate bounce buffer. When wraparound lands on an odd frame boundary with mismatched alignment phases, `copy_mem` falls back to bulk `Mmio::read_bytes`/`write_bytes` transfers (`COPY_CHUNK = 2048` B, using 16-byte `u128` bursts) covering a full 1920 B period in one call. Underrun silence padding (`zero_period`) writes 64-bit zero words directly (4x unrolled).
   - On `txq` completion: validates slot, generation, `written >= 8`, and `PcmStatus == S_OK`; increments `frames_transferred`; refills the completed slot from the client ring; resubmits the slot; notifies `txq`; and signals client `events` only if `OFF_WAKE_FLAGS & 1 != 0`.
   - On `rxq` completion: validates slot, generation, `written >= 8`, and `PcmStatus == S_OK`; increments `frames_transferred`; drains captured PCM frames into the client ring; resubmits the slot; notifies `rxq`; and signals client `events` if `OFF_WAKE_FLAGS & 1 != 0`.

5. **`stop(direction)` / Revoked Client Ring / `silica_rt::END`:**
   - Transitions scheduler to `Stopped` and increments `generation` so any late completions are reclaimed without resubmission.
   - Issues `R_PCM_STOP` + `R_PCM_RELEASE` on `controlq` and drains completed buffers from `txq`/`rxq`.
   - **Zero idle wakeups when stopped:** no TX/RX buffers remain queued and `Events::deadline()` returns `None`, so `serve_events` sleeps indefinitely with no timers and no interrupts.
   - On `silica_rt::END`: best-effort stops/releases active streams, drops client mappings, resets the virtio device (`transport.reset()`), and exits `0`.

## 3. Trust Boundaries

### Untrusted Client Boundary
- **Ring Revocation:** Client rings are mapped through `mem::Lent` and never exposed to the virtio device directly (all PCM audio is bounce-copied through driver-owned DMA period buffers). If a client revokes its ring frame mid-transfer, `mem::Lent` reads zeros without faulting the driver and the IOMMU never observes a DMA fault. On the next check (`inspect_slot`), the driver stops hardware DMA cleanly and frees the direction for a new client.
- **Hostile Ring Pointers:** The driver owns its authoritative ring cursor (`read_pos` for playback, `write_pos` for capture) and validated `capacity_frames` (computed from the inspected frame size, never re-read from the shared header). `silica_audio::{available_frames, free_frames, frame_spans}` fail closed to 0 frames on out-of-range producer/consumer pointers, and `fill_playback_period`/`drain_capture_period` explicitly verify slot index, `period_bytes <= PERIOD_STRIDE_BYTES`, and ring/period byte bounds before copying; the driver never panics or reads/writes out of bounds.
- **Fuzzing:** Coverage-guided libFuzzer target `fuzz/fuzz_targets/virtio_sound.rs` (`virtio_sound`) exercises untrusted `DeviceConfig`, `Hdr`, `Event`, `PcmInfo`, `PcmStatus`, `R_PCM_INFO` control responses, stream negotiation, and hostile client ring pointers.
- **Single-Holder Isolation:** Only one live client (matched by endpoint badge) may hold or control (`start`, `stop`, `stats`) each direction at a time; concurrent `open_stream` or non-owner calls receive `Error::InUse`.

### Untrusted Device Boundary
- **IOMMU Confinement:** `ctrl_req`, `tx_hdrs`, `tx_data`, and `rx_hdrs` are mapped read-only (`device_writes = false`) in the device's `IoSpace`. Only `ctrl_resp`, `event_bufs`, `tx_status`, `rx_data`, and `rx_status` are device-writable.
- **Strict Wire Validation:** Every control response, `PcmInfo` descriptor, `PcmStatus`, event, slot index, and `written` byte count is checked before use. Short completions (`written < 8` on PCM I/O or `< 4` on `controlq`), invalid status codes outside `0x8000..=0x8003`, unknown/duplicate descriptor tokens, or `DEVICE_NEEDS_RESET` immediately trigger fail-closed recovery.

## 4. Underrun & Overrun Accounting

`Stats::underruns` accurately counts:
- **Playback underruns:** Every TX period refill where fewer than `period_frames` are available in the client ring (including hostile pointers failing closed to 0). Remaining bytes in the DMA period buffer are zero-filled (silence) so stale audio is never replayed.
- **Capture overruns:** Every RX period completion where fewer free frames exist in the client ring than hardware delivered.
- **Hardware XRUNs & I/O errors:** `VIRTIO_SND_EVT_PCM_XRUN` events on `eventq` for an active stream and `S_IO_ERR` completions on `txq`/`rxq`.

## 5. Fault Injection (`harness`) & Kill-Recovery

- Under `--features harness`, the driver wires `silica_driver::inject::interrupts` for `Fault::Spurious`, shortens control/stream timeouts via `silica_driver::io_limit` (1 s), supports `Fault::AdminMissed` on `controlq` (recovered by post-timeout `pop()`), and `Fault::SlowStart` at bring-up.
- Standard Virtio transport/queue faults (`Garbage`, `Stuck`, `Missed`, `Reset`, `Broken`, `Tiny`, `Generation`, `Short`) are detected via `Queue::pop`, `Transport::needs_reset`, `Events::timer` stall detection, and strict `written`/status checks.
- **Kill-Recovery:** Any fatal device error or stall calls `give_up` (`transport.fail()` + `silica_rt::exit(2)`). `devmgr` destroys the driver process, tears down its IOMMU `IoSpace` (immediately stopping all DMA), silences the PCI device, and spawns a fresh `virtio-sound` instance that resets the device and re-runs `R_PCM_INFO`. Clients observe `PeerGone` and re-open cleanly.
