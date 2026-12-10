# `xhci` Driver Behavior & Trust Boundaries

The `xhci` driver owns a single PCI xHCI 1.2 USB host controller (`class 0C.03.30`,
hardened for Intel Tiger Lake-LP `8086:a0ed` + TBT4 and QEMU `qemu-xhci`),
enumerates attached USB HID input devices (keyboards including NKRO bitmaps,
relative mice with wheel, absolute tablets, multi-Report-ID composite devices,
and multi-tier USB 2.0/3.x hubs up to depth 5 with Single-TT and Multi-TT split
transactions), publishes each HID interface independently under `Class::Input`
via `grant::BUS`, and serves `silica.input.Device` v3.

## Safety & Isolation Invariants

- **`#![no_std]` and `#![forbid(unsafe_code)]`** across all source files (`src/`).
  All MMIO and DMA accesses go exclusively through `silica_rt::mmio::Mmio` and
  `silica_driver::dma::{Dma, DmaMemory}`.
- **DMA confinement:** `Dma::new(&device)` attaches the xHCI PCI function to a
  dedicated IOMMU address space before any DMA address is programmed into
  `DCBAAP`, `CRCR`, or `ERSTBA`. Only the controller's own rings, contexts,
  scratchpad pages, and bounded report buffers are mapped.
- **Per-device pre-badged `Class::Input` publication:**
  - Each enumerated USB HID interface allocates a monotonic non-zero badge via
    `BadgeRouter`, derives a dedicated badged root capability from `hid_endpoint`
    (`Rights::WRITE | Rights::GRANT`), derives a child capability from that root
    to pass to `devmgr.publish(Class::Input, drv, cap)` (`"usbkbd"`, `"usbmouse"`,
    `"usbtablet"`, or `"usbhid"`), and maintains its own client ring attachment.
  - `devmgr` preserves pre-badged endpoints on `open_charged`, so incoming
    `silica.input.Device` RPCs arrive on `xhci`'s single-threaded `hid_endpoint`
    loop with `msg.badge` directly identifying the target physical HID interface
    (`describe` returns that interface's exact `Kind` and name; `connect` attaches
    only that interface's ring).
  - USB HID interrupt reports are routed solely to the matching HID interface's
    attached ring.
  - On USB port disconnect, hub port disconnect, or fatal endpoint error, the
    driver emits synthetic `release_all` events to only that interface's ring,
    calls `unpublish(published_id)`, and revokes + deletes only that interface's
    derived root capability (`O(1)` kernel revocation of its clients) with zero
    disruption to any other attached USB HID device.
- **Zero idle wakeups & Interrupter Moderation:** After startup enumeration, the
  driver blocks in `silica_rt::ipc::serve_events` on `(hid_endpoint, slots::EVENTS)`
  with no timer and sends `SET_IDLE(0)` to HID interfaces so idle devices generate
  zero interrupts. `INTR_IMOD` (`rtsoff + 0x24`) is programmed to `400`
  (`400 * 250 ns = 100 us` interval, counter `0`) during controller init so
  1000 Hz gaming mice cannot cause IRQ storms while keeping input latency `< 0.2 ms`.

## Trust Boundaries

1. **Host Controller MMIO, Extended Capabilities & USB 3.x Ports:**
   - Every capability offset (`CAPLENGTH`, `DBOFF`, `RTSOFF`, `xECP`, and port
     register ranges) is validated against BAR 0 length in `CapParams::parse`
     before any operational/runtime/doorbell access.
   - The Extended Capabilities walker (`walk_ext_caps`) enforces 4-byte
     alignment, BAR bounds, monotonic forward progress, and a hard cap of 64
     entries so a hostile/corrupted capability chain never loops or panics.
   - Supported Protocol Extended Capabilities (`EXT_CAP_PROTOCOL`, ID `2`) mark
     USB 3.x root ports (`major >= 3`).
   - All `PORTSC` writes pass through `PORTSC_PRESERVE`, which preserves `PP`
     (`1 << 9`), never sets RW1CS `PED` (`1 << 1`), and never clears unacknowledged
     RW1C change bits (`CSC | PEC | WRC | OCC | PRC | PLC | CEC`); change bits are
     cleared explicitly only for bits observed set.
   - SuperSpeed (`speed >= 4`, SS / SS+) devices use `512`-byte EP0 max packet
     size immediately in `Address Device` (skipping the 8-byte initial probe).
     USB 3.x ports that enter `SS.Inactive` (`PLS == 6`) or `Compliance`
     (`PLS == 10`), or fail normal reset on Tiger Lake USB 3.2 Gen 2 ports,
     recover via Warm Port Reset (`WPR`, bit 31).
   - Supports both 32-byte (`CSZ = 0`) and 64-byte (`CSZ = 1`, Intel Tiger Lake-LP)
     device contexts, full 10-bit split `MaxScratchpadBufs` (`0..=1023`), USB 2.0
     High-Speed Single-TT and Multi-TT (`MTT`) Slot Context encoding with
     `bPwrOn2PwrGood * 2 ms` settling + connect debounce, SuperSpeed `SET_HUB_DEPTH`
     and Endpoint Companion descriptors, and both MSI-X (QEMU) and devmgr-bound
     PCI MSI (`pci::MSI_SIGNAL`, Tiger Lake-LP).

2. **Untrusted USB Devices, Descriptors, and HID Reports:**
   - Device, Configuration, Interface, Endpoint, HID, Hub, String, and HID
     Report Descriptors are copied once out of DMA memory (`Mmio::read_bytes`)
     and parsed by total, bounded, panic-free parsers (`usb.rs`, `hid.rs`, fuzzed
     by `fuzz/fuzz_targets/xhci_hid.rs`).
   - Hostile or truncated descriptors never panic or spin; boot-subclass devices
     fall back to standard Boot Keyboard/Mouse layouts when report descriptor
     parsing fails.
   - Keyboard `ErrorRollOver` (`0x01`), `POSTFail` (`0x02`), and `ErrorUndefined`
     (`0x03`) phantom reports and truncated key arrays are ignored without
     dropping currently held keys; per-Report-ID state is isolated across up to
     16 active input layouts (parsed from up to 32 distinct Report IDs so vendor
     and consumer reports never starve mouse/keyboard layouts).

3. **Untrusted Controller Completions:**
   - Every Event TRB completion's `slot_id`, `dci`, `trb_ptr`, and `residual`
     are bounds-checked against active device tables and ring geometry.
   - Endpoint STALL / bus errors on HID and Hub interrupt endpoints are deferred
     out of `drain_events` and trigger `Reset Endpoint` -> `CLEAR_FEATURE(ENDPOINT_HALT)`
     (on STALL) -> `Set TR Dequeue Pointer` (with exact `DCS` bit) recovery up to
     `MAX_CONSECUTIVE_EP_ERRORS` (8), after which only the faulty HID interface
     is quiesced, unpublished, and revoked. `SET_IDLE(0)` STALLs during HID
     enumeration are tolerated gracefully with clean EP0 recovery.

4. **Untrusted Input Clients (`silica.input.Device` v3):**
   - Per-device single-holder enforcement (`Error::InUse`) checks
     `sys::inspect_slot` on the active client's ring frame capability so a dead
     or revoked client is forgotten immediately and replaced cleanly.
   - Client 4 KiB event rings are validated (`ObjectType::Frame`, `bits == 12`,
     read+write rights) and mapped via `mem::Lent::map`, so a client revoking
     its frame mid-stream reads/writes zeros instead of faulting the driver.

## Failure & Shutdown Recovery

- **UEFI BIOS Handoff:** `USBLEGSUP` handoff sets `OS_OWNED` and waits up to
  1 s via `settle` for `BIOS_OWNED == 0`, then disables BIOS SMI sources in
  `USBLEGCTLSTS`. If firmware refuses to release within 1 s, OS ownership is
  forced and SMIs are cleared so boot proceeds cleanly.
- **Fatal Controller Error:** If `USBSTS.HSE` or `USBSTS.HCE` asserts, or a
  controller bring-up command times out, the driver exits with nonzero status
  so `devmgr` silences the PCI function, revokes all published child endpoints,
  and restarts the driver on a fresh reset.
- **Hot-Unplug & `silica_rt::END`:** On root or hub port disconnect, held keys
  and buttons are released, only the disconnected device's published child(ren)
  are unpublished and revoked, `Disable Slot` is issued, and the 8 KiB slot DMA
  frame is returned to the reusable pool (zero CapSpace slot leaks). On
  `silica_rt::END`, every published child is unpublished and revoked,
  `USBCMD.RS | INTE | HSEE` is cleared, the driver waits for `USBSTS.HCH == 1`,
  and exits `0`.
