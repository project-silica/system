# Intel High Definition Audio (`hda`) Driver Behavior

`hda` is a `#![no_std]`, `#![forbid(unsafe_code)]` userspace driver providing
`silica.audio.Device` v1 over an Intel High Definition Audio (HDA 1.0a) PCI
controller (`pci 8086:a0c8`, `class 04.03.00`).

## Target Hardware & Assumptions

- **Intel NUC11PAQ (Tiger Lake-LP HDA/cAVS `8086:a0c8`):** Drives the BAR 0
  HDA 1.0a legacy register space. Enumerates all SDI lines reported in
  `STATESTS`, typically finding Realtek ALC256 (`10EC:0256`, 3.5mm headset
  headphone + mic) on SDI 0 and Intel Display Audio (HDMI/DP) on SDI 2.
- **PCI Config Snoop (`TCSEL`):** Declares `config = ["44:1:00"]` under
  `[package.metadata.silica]` so `devmgr` writes `TCSEL = 0x00` (TC0 coherent
  CPU cache snooping) in device-owned PCI config space before driver start
  while PCI configuration space remains read-only to `hda`.
- **QEMU (`-device intel-hda -device hda-duplex`):** Drives standard HDA BAR 0
  registers and the `hda-duplex` codec with full-duplex Line-Out (playback) and
  Line-In (capture) routing.
- **Interrupt Delivery:** Uses MSI-X vector 0 (`Interrupt::bind_to`) when the
  device advertises an MSI-X capability, and otherwise receives `devmgr`-bound
  single-vector PCI MSI on `slots::EVENTS` (`pci::MSI_SIGNAL`).
- **Codec Command Transport & `UNSOL` Jack Hotplug:** Uses CORB/RIRB DMA rings
  when supported by `CORBSIZE`/`RIRBSIZE`, falling back automatically to the
  Immediate Command interface (`ICOI`/`ICII`/`ICIS`) when ring size
  capabilities are zero. When presence-detectable jack pins exist, `hda` sets
  `GCTL.UNSOL`, programs `VERB_SET_UNSOL_ENABLE` (`0x708`, unique tag per pin),
  and keeps RIRB armed with `RIRBCTL.RINTCTL` + `INTCTL.CIE` while sending
  **zero periodic verbs** (strictly 0 idle wakeups when no jack event occurs).
  When no presence-detectable jack pins exist (e.g. QEMU `hda-duplex`),
  CORB/RIRB DMA is stopped right after boot for zero idle bus traffic.

## Dynamic Codec Graph Walker (Playback, Capture & Hotplug)

Rather than hardcoding codec node IDs, `hda` discovers the active Audio
Function Group (AFG, type `0x01`) on every present codec and runs bounded,
cycle-safe BFS (`visited[256]`, depth cap `MAX_PATH_LEN = 16`, connection list
cap `MAX_WIDGET_CONNS = 32`) for both directions:

- **Playback (`Direction::Playback`, Output Stream 0, tag `1`):** Scores all
  output-capable Pin Complexes (`PIN_CAP_OUT`, excluding `No Physical
  Connection` and input devices). Plugged jacks (`PIN_CAP_PRESENCE` +
  `PIN_SENSE_PRESENCE`) receive `+300`, fixed/non-sense pins receive `+150`,
  and unplugged presence-capable jacks receive `0`, on top of device base
  scores (Headphone `410`, Line-Out `400`, Speaker `300`, HDMI/Digital `200`).
  Tracing upstream through mixers/selectors to an `AudioOutput` (DAC) powers
  widgets to `D0`, binds tag `1` and format, enables `DIGEN` on digital DACs,
  selects exact connection indices, unmutes at `0 dB` unity gain, and enables
  Pin Output + Headphone Drive + EAPD (`0x70C = 0x02`).
- **Full-Duplex Capture (`Direction::Capture`, Input Stream 0 at `0x80`, tag `2`):**
  When `GCAP.ISS > 0`, traces upstream from every `AudioInput` (ADC) through
  optional selectors/mixers to Mic-In / Line-In Pin Complexes (`PIN_CAP_IN`),
  supporting both Realtek ALC256 headset mic (with `VRef 80%/50%` bias) and
  QEMU `hda-duplex` Line-In. Exposes `DIR_PLAYBACK | DIR_CAPTURE` in
  `Info::directions` when an input path is found.
- **Dynamic 3.5mm Jack Hotplug (`UNSOL`):** On `INTSTS.CIS`, `hda` drains
  unsolicited RIRB entries (`resp_ex & (1 << 4) != 0`), queries
  `VERB_GET_PIN_SENSE` (`0xF09`) on each triggered pin, updates cached sense
  state, and switches active output routing (e.g. 3.5mm Headphone <-> Intel
  Display Audio HDMI) or input microphone routing in-place without restarting
  `hda` or stopping DMA.

## 16-bit & 24-bit Formats, `DPLBASE`, Underruns & Zero Idle Wakeups

- **Format Negotiation:** Inspects `PARAM_PCM_SIZE_RATE` (`0x0A`, respecting
  `AWC_FMT_OVERRIDE`) across active/hotpluggable converters. Advertises
  hardware-native 24-bit/48 kHz (`Format::PcmS24le`, `SD_FMT = 0x0031`,
  `BITS_24 = 0x0030`, 4-byte container/sample = 8 bytes/frame, 3,840 bytes/period,
  15,360 bytes cyclic in 16 KiB DMA) whenever all active/hotpluggable routes
  advertise bit 19 (`PCM_CAP_B24`), falling back cleanly to 16-bit/48 kHz
  (`Format::PcmS16le`, `SD_FMT = 0x0011`, `BITS_16 = 0x0010`, 4 bytes/frame,
  1,920 bytes/period, 7,680 bytes cyclic in 8 KiB DMA).
- **DMA Position Buffer (`DPLBASE` / `DPUBASE` at `0x70`/`0x74`):** Allocates
  and zeroes a 4 KiB RW DMA page, programming `DPUBASE` and `DPLBASE | 1`. On
  period completion interrupts, reads each active stream's 32-bit DMA byte
  position from `pos_buf[sd_idx * 8]` in coherent RAM (avoiding `SD_LPIB` MMIO
  on the fast path). Tracks `dpl_ever_nonzero` per stream (reset on stream
  start) so real hardware legitimately wrapping back to byte `0` trusts
  `DPLBASE` with zero MMIO, while emulators such as QEMU that never write
  `DPLBASE` fall back to `SD_LPIB`.
- **DMA Rings & Underrun/Overrun Semantics:** Each stream uses a 4-entry BDL
  (480 frames / 10 ms per period, `IOC = 1`). Playback pre-fills 2 periods on
  `start`, pads underruns with zeros, and increments `Stats::underruns`.
  Capture zeroes DMA memory on `start`, drains completed periods into the
  client ring via `free_frames`, and increments `Stats::underruns` on client
  ring overruns without overwriting unread frames.
- **Zero Idle Wakeups:** Stopped streams have `SD_CTL.RUN = 0` and their
  `INTCTL` bits cleared. When no streams are running and no jack-sense pins
  exist, `INTCTL = 0`; when jack-sense pins exist, only `INTCTL.GIE | CIE`
  stays armed with zero periodic verbs, producing 0 interrupts until a physical
  jack plug/unplug occurs.

## Trust Boundaries & Recovery

- **IOMMU Least Privilege:** CORB, playback/capture BDLs, and playback PCM DMA
  are mapped device read-only (`device_writes = false`); only RIRB, `DPLBASE`,
  and capture PCM DMA are mapped device read-write (`device_writes = true`).
- **Untrusted Client Rings:** Validated independently per direction on
  `open_stream` (`Frame`, `>= MIN_RING_BYTES`, RW rights, capacity `>= 480`
  frames) and mapped via `silica_rt::mem::Lent` so revocation turns accesses
  into zeros rather than faulting. Revoking one stream's ring stops only that
  direction cleanly.
- **Untrusted Hardware & Fault Recovery:** Dead hardware reads (`0xFFFF` /
  `0xFFFF_FFFF`), descriptor errors (`SD_STS.DESE`), or unexpected protocol
  failures stop all DMA, clear `DPLBASE` and `INTCTL`, stop CORB/RIRB, and exit
  nonzero so `devmgr` resets the PCI function and restarts the driver.
  Controllers with no usable output codecs exit `0`. On `silica_rt::END`, all
  hardware activity is stopped cleanly before exiting `0`.
