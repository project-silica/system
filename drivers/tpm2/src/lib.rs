//! Pure TPM 2.0 CRB MMIO register definitions and binary command/response
//! encoders & decoders (TPM 2.0 Library Specification Part 3, PTP CRB).
//!
//! Zero unsafe code, zero syscalls, totally decoded against hostile hardware
//! responses, and fuzzed directly via `fuzz/`.
#![no_std]
#![deny(unsafe_code)]

/// CRB MMIO register offsets within the 4 KiB locality 0 window (0xFED4_0000).
pub const CRB_LOC_STATE: usize = 0x00;
pub const CRB_LOC_CTRL: usize = 0x08;
pub const CRB_LOC_STS: usize = 0x0C;
pub const CRB_INTF_ID: usize = 0x30;
pub const CRB_CTRL_REQ: usize = 0x40;
pub const CRB_CTRL_STS: usize = 0x44;
pub const CRB_CTRL_CANCEL: usize = 0x48;
pub const CRB_CTRL_START: usize = 0x4C;
pub const CRB_CTRL_CMD_SIZE: usize = 0x58;
pub const CRB_CTRL_CMD_LADDR: usize = 0x5C;
pub const CRB_CTRL_RSP_SIZE: usize = 0x64;
pub const CRB_CTRL_RSP_ADDR: usize = 0x68;
pub const CRB_DATA_BUFFER: usize = 0x80;
pub const CRB_DATA_SIZE: usize = 0x1000 - CRB_DATA_BUFFER;

pub const LOC_CTRL_REQUEST_ACCESS: u32 = 1 << 0;
pub const LOC_STS_GRANTED: u32 = 1 << 0;
pub const CTRL_REQ_CMD_READY: u32 = 1 << 0;
pub const CTRL_STS_ERROR: u32 = 1 << 0;
pub const CTRL_START: u32 = 1 << 0;

/// TPM 2.0 structure tags.
pub const TPM_ST_NO_SESSIONS: u16 = 0x8001;
pub const TPM_ST_SESSIONS: u16 = 0x8002;

/// TPM 2.0 command codes.
pub const TPM_CC_STARTUP: u32 = 0x0000_0144;
pub const TPM_CC_GET_CAPABILITY: u32 = 0x0000_017A;
pub const TPM_CC_GET_RANDOM: u32 = 0x0000_017B;
pub const TPM_CC_PCR_READ: u32 = 0x0000_017E;
pub const TPM_CC_PCR_EXTEND: u32 = 0x0000_0182;

/// TPM 2.0 return codes.
pub const TPM_RC_SUCCESS: u32 = 0x0000_0000;
pub const TPM_RC_INITIALIZE: u32 = 0x0000_0100;

/// TPM 2.0 constants.
pub const TPM_SU_CLEAR: u16 = 0x0000;
pub const TPM_ALG_SHA256: u16 = 0x000B;
pub const TPM_CAP_TPM_PROPERTIES: u32 = 0x0000_0006;
pub const TPM_PT_MANUFACTURER: u32 = 0x0000_0105;
pub const TPM_RS_PW: u32 = 0x4000_0009;
pub const PCR_COUNT: u32 = 24;

fn put_u16(out: &mut [u8], off: usize, v: u16) {
    out[off..off + 2].copy_from_slice(&v.to_be_bytes());
}

fn put_u32(out: &mut [u8], off: usize, v: u32) {
    out[off..off + 4].copy_from_slice(&v.to_be_bytes());
}

fn get_u16(buf: &[u8], off: usize) -> Option<u16> {
    let s = buf.get(off..off + 2)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

fn get_u32(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off + 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

/// Decoded 10-byte TPM 2.0 response header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponseHeader {
    pub tag: u16,
    pub size: u32,
    pub rc: u32,
}

/// Parse a TPM 2.0 response header and validate its declared length against `buf`.
pub fn parse_header(buf: &[u8]) -> Option<ResponseHeader> {
    if buf.len() < 10 {
        return None;
    }
    let tag = get_u16(buf, 0)?;
    let size = get_u32(buf, 2)?;
    let rc = get_u32(buf, 6)?;
    if (size as usize) < 10 || (size as usize) > buf.len() {
        return None;
    }
    Some(ResponseHeader { tag, size, rc })
}

/// Build `TPM2_Startup(TPM_SU_CLEAR)` (12 bytes).
pub fn cmd_startup(out: &mut [u8; 12]) -> usize {
    put_u16(out, 0, TPM_ST_NO_SESSIONS);
    put_u32(out, 2, 12);
    put_u32(out, 6, TPM_CC_STARTUP);
    put_u16(out, 10, TPM_SU_CLEAR);
    12
}

/// Build `TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES, property, 1)` (22 bytes).
pub fn cmd_get_property(property: u32, out: &mut [u8; 22]) -> usize {
    put_u16(out, 0, TPM_ST_NO_SESSIONS);
    put_u32(out, 2, 22);
    put_u32(out, 6, TPM_CC_GET_CAPABILITY);
    put_u32(out, 10, TPM_CAP_TPM_PROPERTIES);
    put_u32(out, 14, property);
    put_u32(out, 18, 1);
    22
}

/// Parse `TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES)` response returning the first property value.
pub fn parse_get_property(buf: &[u8]) -> Option<u32> {
    let hdr = parse_header(buf)?;
    if hdr.rc != TPM_RC_SUCCESS || hdr.size < 27 {
        return None;
    }
    // 10: moreData(1), 11: cap(4), 15: count(4), 19: prop(4), 23: value(4)
    let count = get_u32(buf, 15)?;
    if count < 1 {
        return None;
    }
    get_u32(buf, 23)
}

/// Build `TPM2_GetRandom(count)` (12 bytes).
pub fn cmd_get_random(count: u16, out: &mut [u8; 12]) -> usize {
    put_u16(out, 0, TPM_ST_NO_SESSIONS);
    put_u32(out, 2, 12);
    put_u32(out, 6, TPM_CC_GET_RANDOM);
    put_u16(out, 10, count);
    12
}

/// Parse `TPM2_GetRandom` response, returning the random bytes slice.
pub fn parse_get_random(buf: &[u8]) -> Option<&[u8]> {
    let hdr = parse_header(buf)?;
    if hdr.rc != TPM_RC_SUCCESS || hdr.size < 12 {
        return None;
    }
    let n = get_u16(buf, 10)? as usize;
    buf.get(12..12 + n)
}

/// Build `TPM2_PCR_Read` for a single SHA-256 PCR `pcr` (0..24) (20 bytes).
pub fn cmd_pcr_read(pcr: u32, out: &mut [u8; 20]) -> Option<usize> {
    if pcr >= PCR_COUNT {
        return None;
    }
    put_u16(out, 0, TPM_ST_NO_SESSIONS);
    put_u32(out, 2, 20);
    put_u32(out, 6, TPM_CC_PCR_READ);
    put_u32(out, 10, 1); // count = 1 TPMS_PCR_SELECTION
    put_u16(out, 14, TPM_ALG_SHA256);
    out[16] = 3; // sizeofSelect = 3 bytes (24 PCRs)
    out[17] = 0;
    out[18] = 0;
    out[19] = 0;
    out[17 + (pcr as usize / 8)] = 1u8 << (pcr % 8);
    Some(20)
}

/// Parse `TPM2_PCR_Read` response for a single SHA-256 PCR, returning the 32-byte digest.
pub fn parse_pcr_read(buf: &[u8]) -> Option<[u8; 32]> {
    let hdr = parse_header(buf)?;
    if hdr.rc != TPM_RC_SUCCESS {
        return None;
    }
    let body = buf.get(..hdr.size as usize)?;
    // 10: pcrUpdateCounter(4), 14: selCount(4)
    let sel_count = get_u32(body, 14)? as usize;
    let mut off = 18usize;
    for _ in 0..sel_count {
        let _alg = get_u16(body, off)?;
        let sz = *body.get(off + 2)? as usize;
        off = off.checked_add(3)?.checked_add(sz)?;
    }
    let dig_count = get_u32(body, off)?;
    if dig_count < 1 {
        return None;
    }
    off = off.checked_add(4)?;
    let dig_len = get_u16(body, off)? as usize;
    if dig_len != 32 {
        return None;
    }
    let slice = body.get(off + 2..off + 34)?;
    let mut digest = [0u8; 32];
    digest.copy_from_slice(slice);
    Some(digest)
}

/// Build `TPM2_PCR_Extend` for SHA-256 PCR `pcr` with 32-byte `digest` (65 bytes).
pub fn cmd_pcr_extend(pcr: u32, digest: &[u8; 32], out: &mut [u8; 65]) -> Option<usize> {
    if pcr >= PCR_COUNT {
        return None;
    }
    put_u16(out, 0, TPM_ST_SESSIONS);
    put_u32(out, 2, 65);
    put_u32(out, 6, TPM_CC_PCR_EXTEND);
    put_u32(out, 10, pcr); // pcrHandle
    put_u32(out, 14, 9); // authorizationSize = 9 bytes
    put_u32(out, 18, TPM_RS_PW);
    put_u16(out, 22, 0); // nonceCaller = empty
    out[24] = 0; // sessionAttributes
    put_u16(out, 25, 0); // hmac = empty
    put_u32(out, 27, 1); // TPML_DIGEST_VALUES count = 1
    put_u16(out, 31, TPM_ALG_SHA256);
    out[33..65].copy_from_slice(digest);
    Some(65)
}
