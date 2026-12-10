# Virtio Network (`virtio-net`) Driver Behavior

## Supported Hardware
- PCI IDs: `1af4:1041` (modern virtio 1.0 net), `1af4:1000` (transitional virtio net in virtio 1.0 mode), including QEMU's `virtio-net-pci` with user-net or TAP/vhost-net backends.
- Class protocol: `silica.net.Device` via `silica_net::service::Service`.
- Isolation: `#![no_std]`, `#![forbid(unsafe_code)]`; all virtqueue/MMIO accesses go through `silica_driver::virtio::{Transport, Queue}` and IOMMU-confined `silica_driver::dma::{Dma, DmaMemory}`. Client frames are never mapped into the driver's virtual address space (zero-copy).

## Feature Negotiation (Virtio 1.2 §5.1)
- **Required**: `VIRTIO_F_VERSION_1` (plus `VIRTIO_F_ACCESS_PLATFORM` when the IOMMU confines DMA), enforced by `Transport::negotiate`.
- **Optional (`wanted`)**:
  - `VIRTIO_NET_F_CSUM` (`1 << 0`): TX checksum offload (`OFFLOAD_CHECKSUM`).
  - `VIRTIO_NET_F_HOST_TSO4` (`1 << 11`): TX TCP/IPv4 segmentation (`OFFLOAD_TCP4_SEGMENT`, requires `F_CSUM`, `segment_bytes = 65549`).
  - `VIRTIO_NET_F_MTU` (`1 << 3`): Device-reported MTU (validated in `68..=65535`; defaults to 1500).
  - `VIRTIO_NET_F_MAC` (`1 << 5`): Device-reported Ethernet address (validated via `silica_driver::mac::usable`; falls back to locally administered unicast MAC from `device.id`).
  - `VIRTIO_NET_F_STATUS` (`1 << 16`): Link-state reporting via config offset 6 (`S_LINK_UP`).
  - `VIRTIO_F_RING_EVENT_IDX` (`1 << 29`): Event-index ring notifications (`avail_event` / `used_event`), suppressing redundant doorbells and completion interrupts under load while remaining compatible with devices that do not offer it.
- **Intentionally NOT negotiated (`VIRTIO_NET_F_GUEST_CSUM`, `1 << 1`)**:
  - Per virtio 1.2 §5.1.3 & §5.1.6.3, negotiating `F_GUEST_CSUM` permits the host (QEMU/vhost-net) to deliver RX packets with `VIRTIO_NET_HDR_F_NEEDS_CSUM` (bit 0) set, meaning the L4 checksum field contains only the partial pseudo-header sum rather than a valid full checksum.
  - `silica.net.Device` v3 completions carry only the frame length (`Result<u32, Status>`) with no RX checksum-validated or needs-csum flags, and `netd` (`silica_inet::{ipv4,tcp,udp}::parse`) strictly validates full checksums on every received frame and drops incomplete checksums as `Malformed::BadChecksum`.
  - Because `virtio-net` never maps client RX buffers into its own virtual address space, it cannot complete partial checksums in place without breaking zero-copy isolation. Leaving `F_GUEST_CSUM` unnegotiated guarantees the host delivers frames with complete, valid checksums (and avoids touching `rx_headers` in the RX hot path) until `silica.net.Device` adds RX checksum completion flags.

## Queues, MSI-X Vectors & Watched Completions
- One RX virtqueue (queue 0, 256 descriptors = 128 two-descriptor slots) and one TX virtqueue (queue 1, 256 descriptors = 128 two-descriptor slots), each carrying a 12-byte `virtio_net_hdr` descriptor followed by the client data descriptor. Plain transmits share a single read-only zero header (`ZERO_HEADER`) to minimize cache footprint.
- **3+ MSI-X vectors**: vector 0 = RX (`RX`), vector 1 = TX (`TX`), vector 2 = configuration/link changes (`CONFIG`). Both `rx.watch(&interrupts[0])` and `tx.watch(&interrupts[1])` are bound on their dedicated non-shared vectors so idling CPUs observe completions without waiting for MSI-X delivery, while config/link-change interrupts on vector 2 are never masked or conflated.
- **1–2 MSI-X vectors**: all three causes share vector 0 (`RX | TX | CONFIG`) and neither queue is watched, preserving safe shared-vector delivery for config/link changes.

## Trust Boundaries & Failure Recovery
- Untrusted device checks enforced by `silica_driver::virtio::Queue` (invalid used-ring IDs, `written > writable`, `needs_reset`, `CONFIG_READS` generation churn) and driver checks (short RX `< 12 + 14` B completed as `Status::Io`, MTU range validation, TX watchdog `TX_TIMEOUT_NS = 5 s`).
- Any protocol violation or TX timeout sets `STATUS_FAILED` and exits with status 2 so `devmgr` resets and restarts the driver cleanly.
