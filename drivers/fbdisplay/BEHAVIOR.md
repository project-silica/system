# fbdisplay Behavior

Isolated userspace display driver (`class 03.00.00`, `#![no_std]`, `#![forbid(unsafe_code)]`) implementing `silica.display.Device` version 3 over a firmware-initialized UEFI GOP linear framebuffer.

## Startup & Hardware Mapping

- Takes its PCI display controller with `Device::take_wc(info, bar)`, mapping the GOP framebuffer BAR Write-Combining (`WC`) with automatic fallback to uncached MMIO if WC mapping is unavailable.
- Validates mode geometry (`width > 0`, `height > 0`, `stride >= width`, known `Rgbx`/`Bgrx` format) and verifies via checked arithmetic (`framebuffer::byte_end`) that the entire framebuffer fits inside its BAR before serving requests.
- Exposes one fixed output (`id = 0`, `x = 0`, `y = 0`, `refresh_mhz = 60_000`, `connected = true`) whose mode never changes while the driver runs.

## Write-Combining Blit Path

- **AVX2 non-temporal WC streaming (`Mmio::copy_from_wc`)**: copies pixels from the client's lent frame into the WC framebuffer using `Mmio::copy_from_wc`. On `x86-64-v3` (AVX2), this peels the destination to a 32-byte boundary, streams 64 bytes/iteration with unaligned loads (`vmovdqu`) and non-temporal stores (`vmovntdq`), handles any remaining 32-byte/byte tail, and orders all WC stores globally with `_mm_sfence()` — saturating PCIe/iGPU write-combining bandwidth without polluting CPU L1/L2 caches and supporting arbitrary client byte offsets without a separate unaligned fallback. Other architectures fall back to aligned 64-bit streaming bursts plus `fence(Ordering::SeqCst)`.
- **Contiguous full-width fast path**: when `rect.x == 0`, `rect.width == framebuffer_stride`, and `client_stride == framebuffer_stride`, issues a single `copy_from_wc` call for all `height * width * 4` bytes, executing only one `sfence` for the entire rectangle.
- **Sub-width / strided rectangles**: calls `copy_from_wc` once per row (`width * 4` bytes) to skip framebuffer or client row padding.

## Authority & Protocol Invariants

- **Single-holder attachment (`attach` / `attach_output`)**: only one client may attach at a time; a second caller receives `Error::InUse` until the attached frame's capability is revoked or its client exits. Only the attacher's badge may call `present` / `present_output`; other callers receive `Error::NotAttached`.
- **Lent-memory safety**: client pixel frames are mapped read-only via `mem::Lent`; revoking a frame turns subsequent reads into zeros without faulting the driver.
- **Bounds checking**: `present` / `present_output` validates screen bounds and `framebuffer::byte_end(offset, width, height, stride) <= frame_len` using checked arithmetic, returning `Error::Outside` on overflow or out-of-bounds rectangles. Empty rectangles (`width == 0 || height == 0`) succeed immediately after attachment verification.
- **Output & no-hardware-cursor contract (`v3`)**: `attach_output`, `present_output`, and `set_cursor` return `Error::NoSuchOutput` for `output != 0`. On `output == 0`, `set_cursor` first enforces single-holder ownership (`Error::InUse` if another live client holds the display), then explicitly returns `Error::NoSuchOutput` because UEFI GOP provides only a single linear framebuffer with no hardware cursor overlay plane. Compositors treat this error as the explicit signal to composite the pointer in their attached backbuffer rather than assuming a hardware overlay is active.
