# virtio-input Behavior

Isolated userspace PCI driver (`pci 1af4:1052`, `#![no_std]`, `#![forbid(unsafe_code)]`) implementing `silica.input.Device` version 3 over virtio 1.2 (§5.8).

## Device Discovery & Classification

At startup, the driver queries the virtio-input device-specific configuration space:

- `VIRTIO_INPUT_CFG_ID_NAME` (`0x01`): reads up to 64 bytes of UTF-8 device name (trimming trailing NULs).
- `VIRTIO_INPUT_CFG_EV_BITS` (`0x11`): probes `EV_KEY` (`1`), `EV_REL` (`2`), and `EV_ABS` (`3`) bitmaps.
- `VIRTIO_INPUT_CFG_ABS_INFO` (`0x12`): when `ABS_X`/`ABS_Y` are present, queries `[min, max]` for `ABS_X` (`0`) and `ABS_Y` (`1`), defaulting to `[0, 32767]` if absent or degenerate (`max <= min`).

Classification (`evdev::classify`) reports:

| Advertised Capabilities | `Kind` |
| --- | --- |
| Keyboard keys + any pointer capability (`EV_ABS` X/Y, `EV_REL`, or `BTN_*`) | `Kind::Composite` |
| `ABS_X`/`ABS_Y` (even if `REL_WHEEL` is also present, e.g. QEMU `virtio-tablet-pci`) | `Kind::Tablet` |
| `REL_X`/`REL_Y`, scroll axes, or pointer buttons without keyboard keys or `ABS_X`/`ABS_Y` | `Kind::Pointer` |
| Keyboard keys only, or missing/empty config space | `Kind::Keyboard` |

## Virtqueue Transport & Interrupts

- **Event-index suppression (`VIRTIO_F_RING_EVENT_IDX`)**: negotiated as an optional feature (`transport.negotiate(&dma, F_RING_EVENT_IDX, 0)`), enabling `used_event` / `avail_event` index suppression on the event virtqueue (queue 0) to avoid redundant MMIO doorbells and interrupts while remaining compatible with devices that do not offer the feature.
- **Watched interrupts with shared-vector fallback**: when the event queue owns a dedicated MSI-X vector (`config_vector != 0`), binds `queue.watch(&interrupt)` for low-latency kernel-watched completions; when queue 0 shares its vector with configuration interrupts (or on legacy setups), falls back to normal interrupt delivery so config-change / `STATUS_NEEDS_RESET` interrupts are never suppressed.

## Event Translation & Coalescing

Incoming 8-byte `virtio_input_event` completions are translated via `evdev::Translator` into `silica_input::Event` 8-byte ring records:

- **`EV_KEY` (`1`)**: values `> 1` (key repeats) are dropped. Keyboard codes emit `Event::Key { usage, down }` immediately (tag `0`, wire-identical to v1/v2). Pointer buttons (`BTN_LEFT=0x110`, `BTN_RIGHT=0x111`, `BTN_MIDDLE=0x112`, `BTN_SIDE=0x113`, `BTN_EXTRA=0x114`) flush any pending motion in the current packet and emit `Event::Button { code, down }` (tag `3`).
- **`EV_REL` (`2`)**: `REL_X` (`0`) / `REL_Y` (`1`) deltas saturate-accumulate per `EV_SYN` frame and emit `Event::RelMotion { dx, dy }` (tag `1`, clamped to `i16`) on `SYN_REPORT` if nonzero. `REL_HWHEEL` (`6`) / `REL_WHEEL` (`8`) accumulate and emit `Event::Wheel { dx, dy }` (tag `4`) on `SYN_REPORT` if nonzero.
- **`EV_ABS` (`3`)**: `ABS_X` (`0`) / `ABS_Y` (`1`) normalize to `0..=32767` via `silica_input::normalize_abs` using the probed `ABS_INFO` range, preserve the unchanged axis across single-axis updates, and emit `Event::AbsMotion { x, y }` (tag `2`) on `SYN_REPORT`.
- **`EV_SYN` (`0`)**: `SYN_REPORT` (`0`) flushes coalesced motion and wheel events; `SYN_DROPPED` (`3`) discards in-flight partial frame deltas.

## Authority, Ring & Failure Semantics

- **Single-holder enforcement**: `connect` accepts one 4 KiB readable/writable `Frame` (`RING_RECORDS = 256`). A second caller receives `Error::InUse` until the current client's ring capability is revoked or the client exits.
- **Lent-memory safety**: the client ring is mapped via `mem::Lent`; revoking it reads as zeros without faulting the driver.
- **Early typeahead buffering**: up to 64 encoded records arriving before a client connects are buffered in order and flushed on `connect`. Overflow drops newest records.
- **Device reset / protocol errors**: `STATUS_NEEDS_RESET` or virtqueue protocol errors mark the device failed and exit with status `2` so `devmgr` resets and restarts the driver cleanly.

## Verification

- Host unit tests (`cargo test --manifest-path system/Cargo.toml -p virtio-input --lib`) cover the `no_std`, `#![forbid(unsafe_code)]` library crate (`virtio_input::{evdev, keys}`): keyboard/modifier/arrow/F-key and button mappings (plus disjointness and unknown-code handling), `EV_REL` and wheel coalescing across `SYN_REPORT` / `SYN_DROPPED` with saturating `i16` clamping, `EV_ABS` normalization to `0..=32767` including zero/inverted hostile axis ranges, button press/release encoding and pre-click motion flushing, device classification, and hostile/unknown evdev event fuzz cases.
