# Intel 82574L (`e1000e`) Driver Behavior

## Supported Hardware
- PCI ID: `8086:10d3` (Intel 82574L 1GbE, including QEMU's `-device e1000e`).
- Class protocol: `silica.net.Device` via `silica_net::service::Service`.
- Isolation: `#![no_std]`, `#![forbid(unsafe_code)]`; all register and descriptor accesses go through `silica_rt::mmio::Mmio` and IOMMU-confined `silica_driver::dma::{Dma, DmaMemory}`. Client frames are never mapped into the driver's virtual address space.

## Register & Hardware Configuration (Intel 82574 Datasheet Rev 3.4)
- **BAR 0**: Requires at least 32 KiB (128 KiB on 82574L).
- **Reset & MAC Address**: Masks `IMC`, clears `RCTL`/`TCTL`, asserts `CTRL.RST`, waits via `settle` (`100 ms`), waits up to `10 ms` for `EECD.AUTO_RD`, reads `RAL0`/`RAH0` (or programs a locally administered unicast MAC derived from `device.id`), zeroes `MTA[0..128]`, and sets `CTRL.SLU`.
- **Rings & Descriptors**: One RX ring and one TX ring of `RING = 256` × 16-byte descriptors (4 KiB page each).
  - RX uses legacy 16-byte descriptors with `RCTL.EN | RCTL.BAM | RCTL.SECRC`, 2048-byte fixed receive buffers (`RCTL.BSIZE = 0`), and `RCTL.LPE = 0` so no frame spans multiple descriptors.
  - TX uses legacy data descriptors for plain frames (`TX_EOP | TX_IFCS | TX_RS`) and 82574L context (`DTYP=0, DEXT=1`) + extended data (`DTYP=1, DEXT=1`) descriptor pairs for `OFFLOAD_CHECKSUM`, `OFFLOAD_TCP4_SEGMENT`, and `OFFLOAD_TCP6_SEGMENT` (`segment_bytes = 65535`).
- **Interrupt Moderation (`ITR` `0x000C4`, `EITR(0..4)` `0x000E8..0x000F8`)**:
  - This driver requires MSI-X, so legacy `ITR` (`0x000C4`) is cleared to `0`.
  - 82574L `EITR(v)` encodes the minimum inter-interrupt interval in bits `15:0` at 256 ns resolution (equivalently bits `15:2` in 1.024 us units with bits `1:0` = 0; bits `31:16` are reserved 0).
  - With 3+ MSI-X vectors: vector 0 (RX) and vector 1 (TX) use `eitr_interval(32) = 128` (~32.8 us, ~30.5 kIRQ/s ceiling under bulk TCP); vector 2 (Link/Other) and unused vectors 3–4 use `0` for immediate link-state notification. With fewer than 3 vectors, shared vector 0 uses `eitr_interval(32)` and vectors 1–4 use `0`.
  - Because `EITR` is a minimum inter-interrupt interval, the first interrupt after idle fires immediately (no single-packet ping RTT penalty).
  - `CTRL_EXT.EIAME | CTRL_EXT.PBA_CLR`, `EIAC`, and `IAM` auto-clear and auto-mask `INT_RXQ0 | INT_TXQ0` until the driver drains the rings and unmasks via `IMS`.
- **Receive Checksum Offload (`RXCSUM` `0x05000`)**:
  - Programmed to `RXCSUM_IPOFLD | RXCSUM_TUOFLD` (`(1 << 8) | (1 << 9)`) before setting `RCTL.EN`.
  - Legacy RX descriptor write-back status bits `RX_IXSM` (bit 2), `RX_UDPCS` (bit 4), `RX_TCPCS` (bit 5), `RX_IPCS` (bit 6) and error bits `RX_ERR_TCPE` (bit 5), `RX_ERR_IPE` (bit 6) are inspected in `e1000e::receive`:
    - When `RX_IXSM` is clear and hardware checked IPv4 (`RX_IPCS`) with `RX_ERR_IPE`, or checked TCP/UDP (`RX_TCPCS | RX_UDPCS`) with `RX_ERR_TCPE`, the frame is rejected immediately as `Status::Io` without handing corrupt data to `netd`.
    - `Done::ip_csum_ok()` and `Done::l4_csum_ok()` set `RX_FLAG_IP_CSUM_VALID` / `RX_FLAG_L4_CSUM_VALID` in receive completion values (`OFFLOAD_RX_CHECKSUM`), allowing `netd` to skip redundant software checksum passes while keeping all structural checks enforced.

## Trust Boundaries & Failure Recovery
- Hostile descriptor write-backs (`!EOP`, `length > 2048`) or dead-device reads (`ICR == 0xFFFF_FFFF` / `CTRL == 0xFFFF_FFFF`) stop `RCTL`/`TCTL` and exit with status 2 so `devmgr` resets and restarts the driver.
- Physical RX errors (`RX_ERRORS`), hardware checksum errors (`IPE`/`TCPE`), and truncated frames (`< 14` B) complete with `Status::Io`.
- Link-down stops `TCTL.EN`, drains queued transmits as `Status::Io`, resets `TDH`/`TDT` to 0, and re-enables `TCTL` so cable pulls never trigger a false TX watchdog timeout (`TX_TIMEOUT_NS = 5 s`).
- `e1000e` ring/descriptor parsing is unit-tested in `src/lib.rs` and fuzzed in `fuzz/fuzz_targets/e1000e_device.rs`.
