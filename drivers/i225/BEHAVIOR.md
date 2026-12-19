# Intel I225-V / I225-LM / I226-V (`i225`) Driver Behavior

## Supported Hardware
- PCI IDs: `8086:15f3` (Intel I225-V, e.g. Intel NUC11PAQ), `8086:15f2` (I225-LM), `8086:125c` (I226-V).
- Class protocol: `silica.net.Device` via `silica_net::service::Service`.
- Isolation: `#![no_std]`, `#![forbid(unsafe_code)]`; all register and descriptor accesses go through `silica_rt::mmio::Mmio` and IOMMU-confined `silica_driver::dma::{Dma, DmaMemory}`.

## Register & Hardware Assumptions (Intel I225 Datasheet Rev 2.6+)
- **BAR 0**: Memory-mapped CSR block (1 MiB on I225/I226; driver requires `>= 128 KiB` to cover through `EERD` at `0x12014` and `TXDCTL0` at `0xE028`).
- **Firmware/Software Synchronization (`SWSM` `0x5B50` & `SW_FW_SYNC` `0x5B5C`)**:
  - `SWSM` (`0x5B50`): `SWSM_SMBI` (bit 0) and `SWSM_SWESMBI` (bit 1) serialize access to `SW_FW_SYNC`.
  - `SW_FW_SYNC` (`0x5B5C`): software ownership bits in `15:0` (`SW_EEP_SM = 1 << 0`, `SW_PHY_SM = 1 << 1`, `SW_MAC_CSR_SM = 1 << 3`, `SW_FLASH_SM = 1 << 4`) and corresponding firmware ownership bits shifted by 16 (`FW_PHY_SM = 1 << 17`, `FW_MAC_CSR_SM = 1 << 19`).
  - `acquire_swfw_sync(mask)` / `release_swfw_sync(mask)` acquire `SWSM.SMBI` + `SWSM.SWESMBI` (preserving auto-latched `SMBI` and releasing `SMBI` on `SWESMBI` contention), verify `(SW_FW_SYNC & (mask | (mask << 16))) == 0`, set/clear `mask`, and immediately release `SWSM` (flushed via `STATUS`, never holding `SWESMBI` across `CTRL.RST`, `EERD`, or `MDIC`), all bounded by `silica_driver::settle` (`SWFW_TIMEOUT_NS = 100 ms`). On timeout, stale software-owned `SMBI`/`SW_*` bits are recovered only when corresponding `FW_*` bits are clear; dead devices (`0xFFFF_FFFF`) fail immediately with `Broken::DeviceGone`; mocks where `SWSM` reads 0 log a diagnostic and proceed unlocked.
  - `CTRL.RST` and PHY/EEE programming hold `SW_FW_SYNC` (`SW_MAC_CSR_SM | SW_PHY_SM`); `EERD` NVM reads hold `SW_FW_SYNC` (`SW_EEP_SM`).
- **Reset, NVM Auto-Read & `EERD` Fallback**:
  - Disables PCIe master transactions (`CTRL.GIO_MASTER_DISABLE` and waits up to `50 ms` for `STATUS.GIO_MASTER_ENABLE == 0`), masks `IMC`/`EIMC`, clears `RCTL`/`TCTL` and `RXDCTL0.ENABLE`/`TXDCTL0.ENABLE`, asserts `CTRL.RST` (`0x0000` bit 26) under `SW_FW_SYNC`, and waits via `silica_driver::settle` (`RESET_TIMEOUT_NS = 100 ms`).
  - Waits up to `50 ms` for `EECD.AUTO_RD` (`0x0010` bit 9, propagating `DeviceGone` immediately) before reading the burned-in MAC from `RAL0`/`RAH0` (`0x5400`/`0x5404`).
  - If `RAL0`/`RAH0` is absent or unusable (`!silica_driver::mac::usable`), the driver reads NVM words `0x00..=0x02` through `EERD` (`0x12014`) under `SW_FW_SYNC` (`SW_EEP_SM`, bounded `10 ms` per word) and programs the recovered MAC into `RAL0`/`RAH0`; only if NVM also lacks a usable unicast MAC does it program a locally administered unicast MAC (`silica_driver::mac::local(device.id)`).
  - Clears all 128 multicast table entries (`MTA` at `0x5200..0x5400`) and asserts `CTRL.SLU` without forcing speed or duplex so PHY auto-negotiation selects 10M / 100M / 1G / 2.5G.
  - Configures Foxville packet buffers (`RXPBSIZE = 0x0000_00A2`, `TXPBSIZE = 0x0400_0014`, `DTXMXPKTSZ = 0x98`) and triggers `CTRL_EXT.PBA_CLR` (`0x0018` bit 31) before enabling RX/TX queues; sets `CTRL_EXT.DRV_LOAD` (`0x0018` bit 28) once queues are active so firmware/manageability yields control to the OS driver.
- **I225-V B2/B3 2.5GbE Stability (EEE Disable & 2.5GBASE-T Auto-Negotiation)**:
  - Under `SW_FW_SYNC` (`SW_MAC_CSR_SM | SW_PHY_SM`), explicitly disables broken Energy-Efficient Ethernet by clearing `IPCNFG` (`0x0E38`) EEE advertisement bits (`IPCNFG_EEE_100M_AN | IPCNFG_EEE_1G_AN | IPCNFG_EEE_2_5G_AN`, bits 4:2) while preserving non-EEE bits and writing `EEER` (`0x0E30`) = `0`.
  - Probes the internal GPY211 copper PHY via `MDIC` (`0x0020`, bounded `10 ms` settle per access, probing MDIO addresses `2` and `1`) using Clause-22 indirect MMD registers `0x0D` (`REGCR`) and `0x0E` (`ADDAR`) to read Clause-45 Auto-Negotiation MMD `7.0x0020` (MultiGBASE-T AN Control). If bit 7 (`ANEG_MULTIGBT_ADV_2_5G`) was masked out, sets it, read-verifies `7.0x0020`, ensures `BMCR` (`0x00`) has auto-negotiation enabled (not powered down or isolated), and triggers `BMCR_ANRESTART`. If 2.5GBASE-T is already advertised and AN is active, leaves the link undisturbed. Mocks without an emulated PHY return `Unavailable` cleanly without failing boot.
- **Link Speed Decoding (`STATUS` `0x0008`)**:
  - Bit 1 (`LU`): link up.
  - Bit 0 (`FD`): full duplex.
  - Bits 7:6: `00` = 10 Mb/s, `01` = 100 Mb/s, `10`/`11` = 1 Gb/s (or 2.5 Gb/s when bit 22 is also set).
  - Bit 22 (`SPEED_2500 = 0x0040_0000`): 2.5 Gb/s (`LinkSpeed::Mbps2500`, asserted alongside bits 7:6 = `10b` per Foxville §8.2.2; bit 10 is `PHYRA`).
- **Descriptor Rings, Thresholds & Zero-Copy Data Path**:
  - Single RX queue (`0xC000`..`0xC028`) and single TX queue (`0xE000`..`0xE028`), each **`RING = 1024`** × 16-byte Advanced descriptors (`16 KiB` = order-14 `DmaMemory` per ring, `RDLEN0 = TDLEN0 = 16384`).
  - Both `RXDCTL0` (`0xC028`) and `TXDCTL0` (`0xE028`) are programmed with Intel Foxville descriptor thresholds (`PTHRESH = 8`, `HTHRESH = 4`, `WTHRESH = 1`, plus `ENABLE` bit 25) to sustain 2.5GbE wire-rate DMA batching.
  - RX uses Advanced 1-buffer mode (`SRRCTL0.DESCTYPE = 1`, `SRRCTL0.BSIZEPACKET = 2` = 2048 B, `DROP_EN = 1`), `RLPML` (`0x5004`) = `1522` bytes (802.1Q VLAN Ethernet frames), `RCTL.EN | RCTL.BAM | RCTL.SECRC` (`LPE` disabled so no frame spans multiple descriptors), and `RXCSUM` (`IPOFLD | TUOFLD`), dropping frames with `RXE`, `IPCS && IPE`, or `(L4I | UDPCS) && L4E` and reporting `RX_FLAG_IP_CSUM_VALID` / `RX_FLAG_L4_CSUM_VALID` (`OFFLOAD_RX_CHECKSUM`).
  - TX uses `TCTL.EN | TCTL.PSP | (0x0F << 4) | (0x40 << 12)`, Advanced Data descriptors (`DTYP = 3`, `DEXT = 1`, `EOP | IFCS | RS`, `PAYLEN << 14`), and Advanced Context (`DTYP = 2`, `DEXT = 1`, `IDX = 0`) + Data descriptor pairs for L4 checksum offload (`OFFLOAD_CHECKSUM`) and TCP/IPv4 + TCP/IPv6 segmentation (`OFFLOAD_TCP4_SEGMENT | OFFLOAD_TCP6_SEGMENT`, `segment_bytes = 65535`).
  - **TX Context Descriptor Caching**: `Ring` caches the last active `TxOffload` tuple (`checksum_start`, `checksum_offset`, `segmentation`, `ipv6`, `header_bytes`, `mss`) in `last_ctx: Option<TxOffload>`. Consecutive packets matching `last_ctx` skip emitting a duplicate Context Descriptor (1 slot instead of 2, halving TX descriptor writes on steady TCP streams); plain non-offload TX packets leave `last_ctx` intact, and ring init/reset (`Ring::over`, `Ring::drain`) invalidates `last_ctx` to `None`.
  - Client buffers are shared via IOMMU (`Dma::share`) and never mapped into the driver's address space: the driver CPU never reads or writes frame payloads.

## MSI-X Vector Layout & Interrupt Moderation (`0x1500`–`0x1740`)
- Configured in extended MSI-X mode (`GPIE = MSIX_MODE | PBA_SUPPORT | EIAME | NSICR`).
- After re-arming `EIMS` at the end of `signals()`, the driver performs a fast post-rearm ring check (`drain_rx`/`drain_tx`) so completions arriving in the window between ring drain and `EIMS` unmask never lose an edge under 2.5GbE load.
- **`EITR(v)` (`0x1680 + 4*v`)**:
  - Data vectors (RX vector 0, TX vector 1; or shared vector 0 in single-vector fallback) are programmed to **`32 µs`** moderation (`(32 << 2) | EITR_CNT_IGNR`, where `EITR_CNT_IGNR = 1 << 31`) to cap interrupts at ~31.25 kIRQ/s under 2.5GbE line load without adding meaningful latency.
  - Link/Other vector (vector 2 in 3-vector mode) is programmed to **`0`** for immediate link-state notification.
- **3+ vectors available (normal I225/I226, 5 vectors)**:
  - Vector 0 (`SIG_RX`, `IVAR0` byte 0, `EITR(0) = 32 µs`): RX queue 0 completions.
  - Vector 1 (`SIG_TX`, `IVAR0` byte 1, `EITR(1) = 32 µs`): TX queue 0 completions.
  - Vector 2 (`SIG_OTHER`, `IVAR_MISC` byte 1, `EITR(2) = 0`): Link Status Change (`IMS_LSC`) and other causes.
  - `EIAC = EIAM = 0b111`, `EIMS = 0b111 | EIMS_OTHER`. Each vector auto-clears and auto-masks on delivery and is unmasked via `EIMS` only after the driver drains its ring.
- **1–2 vectors available (graceful fallback)**:
  - Vector 0 handles `SIG_RX | SIG_TX | SIG_OTHER` (`IVAR0` bytes 0–1 and `IVAR_MISC` byte 1 all point to vector 0; `EITR(0) = 32 µs`; `EIAC = EIAM = 1`, `EIMS = 1 | EIMS_OTHER`).

## Trust Boundaries & Failure Recovery
The NIC is treated as untrusted hardware:
- **Hostile write-back validation (`src/lib.rs`, fuzzed by `fuzz/fuzz_targets/i225_rings.rs`)**:
  - **Dead device (`0xFFFF_FFFF`)**: any CSR or descriptor `staterr`/`status` reading all ones fails immediately with `Broken::DeviceGone`.
  - **Out-of-order `DD`**: if slot `next` has `DD == 0` while the next queued descriptor has `DD == 1` (re-checked after `dma::read_barrier()` to eliminate benign hardware races), fails with `Broken::OutOfOrder`.
  - **Multi-descriptor RX (`!EOP`)**: rejected with `Broken::Continues` since `RCTL.LPE` is off.
  - **Oversized RX (`length > 2048`)**: rejected with `Broken::TooLong`.
  - **Truncated (`< 14` B) or error (`RXE`/`IPE`/`TCPE`) RX frames**: completed to the client with `Status::Io`.
- **Link-down TX drain**: on `STATUS.LU` dropping to 0, TX queue 0 is disabled (`TCTL.EN = 0`, `TXDCTL0.ENABLE = 0`), every held transmit ticket is failed with `Status::Io`, `last_ctx` is invalidated, `TDH0`/`TDT0` are reset to 0, and TX queue 0 is re-enabled with `TXDCTL_DEFAULT` (`PTHRESH=8, HTHRESH=4, WTHRESH=1, ENABLE`) so cable pulls never trigger a false watchdog kill.
- **TX Watchdog**: oldest in-flight transmit must complete within `TX_TIMEOUT_NS` (5 s; `ARMED_TIMEOUT_NS` when harness fault injection is armed). On timeout, the driver polls once to catch missed interrupts, then quiesces the NIC and exits with status 2 so `devmgr` resets and restarts it.
- **Clean shutdown (`silica_rt::END`)**: masks `IMC`/`EIMC`, stops `RCTL`/`TCTL` and `RXDCTL0`/`TXDCTL0`, clears `CTRL_EXT.DRV_LOAD`, and exits with status 0.
- **Fault injection (`--features harness`, test images only)**: supports `garbage`, `stuck`, `spurious`, `missed`, `reset`, `unplugged`, and `slow_start` via `silica_driver::inject`.
