//! Packed signed system bundles carried in a single boot-archive file (`syspkgs`).
//!
//! Format (little-endian):
//! ```text
//! 0   "SILICA SYSPK" (12 bytes)
//! 12  version: u32 (1)
//! 16  bundles: u32 (0..=MAX_BUNDLES)
//!     for each bundle:
//!       manifest_len: u32, manifest bytes
//!       sig: [u8; pkgsig::LEN]
//!       file_count: u32 (must equal manifest.len())
//!       for each file (in manifest order):
//!         file_len: u64, file bytes
//! ```
//!
//! Untrusted until `pkgstore` checks every bundle's Ed25519 + ML-DSA-87
//! signature against `system.keys` and every file's BLAKE2s-256 against its
//! manifest.

use alloc::vec;
use alloc::vec::Vec;
use silica_formats::pkgsig;

use crate::{Invalid, Manifest};

const PACK_MAGIC: &[u8; 12] = b"SILICA SYSPK";
const PACK_VERSION: u32 = 1;
/// Maximum bundles in one system pack.
pub const MAX_BUNDLES: usize = 64;

/// Byte range `[offset, offset + len)` inside the `syspkgs` backing frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub offset: usize,
    pub len: usize,
}

/// One parsed entry from a `syspkgs` archive (before signature/digest verification).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackBundle {
    pub manifest: Span,
    pub sig: [u8; pkgsig::LEN],
    pub files: Vec<Span>,
}

/// Read-only random-access byte source (a slice in tests, or a `Lent` read-only
/// frame in `pkgstore` so ELFs are never copied into heap).
pub trait PackReader {
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn read_at(&self, offset: usize, dst: &mut [u8]) -> bool;
}

impl PackReader for [u8] {
    fn len(&self) -> usize {
        <[u8]>::len(self)
    }

    fn read_at(&self, offset: usize, dst: &mut [u8]) -> bool {
        let Some(end) = offset.checked_add(dst.len()) else { return false };
        let Some(src) = self.get(offset..end) else { return false };
        dst.copy_from_slice(src);
        true
    }
}

/// Borrowed bundle inputs passed to [`encode_pack`].
pub struct PackInput<'a> {
    pub manifest: &'a [u8],
    pub sig: &'a [u8; pkgsig::LEN],
    pub files: &'a [&'a [u8]],
}

/// Encode signed bundles (with files in manifest order) into a `syspkgs` blob.
pub fn encode_pack(bundles: &[PackInput<'_>]) -> Result<Vec<u8>, Invalid> {
    if bundles.len() > MAX_BUNDLES {
        return Err(Invalid::Format);
    }
    let mut out = Vec::new();
    out.extend_from_slice(PACK_MAGIC);
    out.extend_from_slice(&PACK_VERSION.to_le_bytes());
    out.extend_from_slice(&(bundles.len() as u32).to_le_bytes());
    for entry in bundles {
        let m = Manifest::parse(entry.manifest)?;
        if m.len() != entry.files.len() {
            return Err(Invalid::Format);
        }
        let mlen = u32::try_from(entry.manifest.len()).map_err(|_| Invalid::Format)?;
        out.extend_from_slice(&mlen.to_le_bytes());
        out.extend_from_slice(entry.manifest);
        out.extend_from_slice(entry.sig);
        out.extend_from_slice(&(entry.files.len() as u32).to_le_bytes());
        for (i, data) in entry.files.iter().enumerate() {
            let f = m.file(i).ok_or(Invalid::Format)?;
            if f.size != data.len() as u64 {
                return Err(Invalid::Format);
            }
            out.extend_from_slice(&(data.len() as u64).to_le_bytes());
            out.extend_from_slice(data);
        }
    }
    Ok(out)
}

/// Parse the structural spans of a `syspkgs` archive without copying file payloads.
///
/// Callers MUST verify `sig` against `system.keys` and every file's digest
/// against its manifest before trusting any bundle.
pub fn parse_pack<R: PackReader + ?Sized>(src: &R) -> Result<Vec<PackBundle>, Invalid> {
    let total = src.len();
    if total < 20 {
        return Err(Invalid::Format);
    }
    let mut hdr = [0u8; 20];
    if !src.read_at(0, &mut hdr) {
        return Err(Invalid::Format);
    }
    if &hdr[..12] != PACK_MAGIC || hdr[12..16] != PACK_VERSION.to_le_bytes() {
        return Err(Invalid::Format);
    }
    let count = u32::from_le_bytes(hdr[16..20].try_into().expect("4 bytes")) as usize;
    if count > MAX_BUNDLES {
        return Err(Invalid::Format);
    }
    let mut at = 20usize;
    let take_span = |at: &mut usize, n: usize| -> Result<Span, Invalid> {
        let end = at.checked_add(n).filter(|e| *e <= total).ok_or(Invalid::Format)?;
        let span = Span { offset: *at, len: n };
        *at = end;
        Ok(span)
    };
    let read_u32 = |at: &mut usize| -> Result<u32, Invalid> {
        let span = take_span(at, 4)?;
        let mut b = [0u8; 4];
        if !src.read_at(span.offset, &mut b) {
            return Err(Invalid::Format);
        }
        Ok(u32::from_le_bytes(b))
    };
    let read_u64 = |at: &mut usize| -> Result<u64, Invalid> {
        let span = take_span(at, 8)?;
        let mut b = [0u8; 8];
        if !src.read_at(span.offset, &mut b) {
            return Err(Invalid::Format);
        }
        Ok(u64::from_le_bytes(b))
    };

    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let mlen = read_u32(&mut at)? as usize;
        if mlen == 0 || mlen > crate::MAX {
            return Err(Invalid::Format);
        }
        let manifest = take_span(&mut at, mlen)?;
        let sig_span = take_span(&mut at, pkgsig::LEN)?;
        let mut sig = [0u8; pkgsig::LEN];
        if !src.read_at(sig_span.offset, &mut sig) {
            return Err(Invalid::Format);
        }
        let fcount = read_u32(&mut at)? as usize;
        if fcount == 0 || fcount > crate::FILES {
            return Err(Invalid::Format);
        }
        let mut files = Vec::with_capacity(fcount);
        for _ in 0..fcount {
            let flen_u64 = read_u64(&mut at)?;
            let flen = usize::try_from(flen_u64).map_err(|_| Invalid::Format)?;
            files.push(take_span(&mut at, flen)?);
        }
        out.push(PackBundle { manifest, sig, files });
    }
    // Page-aligned ramdisk frames pad trailing bytes with zeros; refuse non-zero tail.
    let mut chunk = vec![0u8; 4096];
    while at < total {
        let n = chunk.len().min(total - at);
        if !src.read_at(at, &mut chunk[..n]) || chunk[..n].iter().any(|&b| b != 0) {
            return Err(Invalid::Format);
        }
        at += n;
    }
    Ok(out)
}
