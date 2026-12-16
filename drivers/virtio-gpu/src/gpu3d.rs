//! Virtio 1.2 §5.7 3D, Venus, Blob, EDID, and hardware fence wire codecs plus
//! the pure `#![no_std]` per-client isolation, budget, SHM, and O(1) revocation
//! state machine for `silica.gpu.{Device,Context,Buffer,Fence}`.
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`); zero raw transmutes or MMIO.

extern crate alloc;

use crate::{CTRL_HDR_LEN, CtrlHdr, GpuRect, MEM_ENTRY_LEN, MemEntry, ProtoError};
use alloc::vec::Vec;

// ---------------------------------------------------------------------------
// Virtio 1.2 §5.7 Feature Bits & Config Offsets
// ---------------------------------------------------------------------------

/// Virtio-GPU 3D / VirGL feature (`VIRTIO_GPU_F_VIRGL`, bit 0).
pub const F_VIRGL: u64 = 1 << 0;
/// Virtio-GPU EDID feature (`VIRTIO_GPU_F_EDID`, bit 1).
pub const F_EDID: u64 = 1 << 1;
/// Virtio-GPU resource UUID feature (`VIRTIO_GPU_F_RESOURCE_UUID`, bit 2).
pub const F_RESOURCE_UUID: u64 = 1 << 2;
/// Virtio-GPU blob resources (`VIRTIO_GPU_F_RESOURCE_BLOB`, bit 3).
pub const F_RESOURCE_BLOB: u64 = 1 << 3;
/// Virtio-GPU `context_init` capset selection (`VIRTIO_GPU_F_CONTEXT_INIT`, bit 4).
pub const F_CONTEXT_INIT: u64 = 1 << 4;
/// Virtio-GPU explicit blob alignment (`VIRTIO_GPU_F_BLOB_ALIGNMENT`, bit 5).
pub const F_BLOB_ALIGNMENT: u64 = 1 << 5;

/// Optional 3D/Venus/EDID/Blob feature mask passed as `wanted` to `Transport::negotiate`.
pub const WANTED_3D_FEATURES: u64 = F_VIRGL | F_EDID | F_RESOURCE_UUID | F_RESOURCE_BLOB | F_CONTEXT_INIT | F_BLOB_ALIGNMENT;

/// Device config offset: `blob_alignment` (u32, valid when `F_BLOB_ALIGNMENT` is negotiated).
pub const CFG_BLOB_ALIGNMENT: usize = 0x10;
/// Virtio PCI capability kind for shared memory regions (`VIRTIO_PCI_CAP_SHARED_MEMORY_CFG`).
pub const VIRTIO_PCI_CAP_SHM: u8 = 8;
/// Virtio-GPU shared memory region ID for host-visible blobs (`VIRTIO_GPU_SHM_ID_HOST_VISIBLE`).
pub const SHM_ID_HOST_VISIBLE: u8 = 1;

// ---------------------------------------------------------------------------
// Virtio 1.2 §5.7 3D / Venus / Blob / EDID Opcodes & Constants
// ---------------------------------------------------------------------------

pub const CMD_GET_CAPSET_INFO: u32 = 0x0108;
pub const CMD_GET_CAPSET: u32 = 0x0109;
pub const CMD_GET_EDID: u32 = 0x010A;
pub const CMD_RESOURCE_ASSIGN_UUID: u32 = 0x010B;
pub const CMD_RESOURCE_CREATE_BLOB: u32 = 0x010C;
pub const CMD_SET_SCANOUT_BLOB: u32 = 0x010D;

pub const CMD_CTX_CREATE: u32 = 0x0200;
pub const CMD_CTX_DESTROY: u32 = 0x0201;
pub const CMD_CTX_ATTACH_RESOURCE: u32 = 0x0202;
pub const CMD_CTX_DETACH_RESOURCE: u32 = 0x0203;
pub const CMD_RESOURCE_CREATE_3D: u32 = 0x0204;
pub const CMD_TRANSFER_TO_HOST_3D: u32 = 0x0205;
pub const CMD_TRANSFER_FROM_HOST_3D: u32 = 0x0206;
pub const CMD_SUBMIT_3D: u32 = 0x0207;
pub const CMD_RESOURCE_MAP_BLOB: u32 = 0x0208;
pub const CMD_RESOURCE_UNMAP_BLOB: u32 = 0x0209;

pub const RESP_OK_CAPSET_INFO: u32 = 0x1102;
pub const RESP_OK_CAPSET: u32 = 0x1103;
pub const RESP_OK_EDID: u32 = 0x1104;
pub const RESP_OK_RESOURCE_UUID: u32 = 0x1105;
pub const RESP_OK_MAP_INFO: u32 = 0x1106;

pub const FLAG_FENCE: u32 = 1 << 0;
pub const FLAG_INFO_RING_IDX: u32 = 1 << 1;

pub const CAPSET_VIRGL: u32 = 1;
pub const CAPSET_VIRGL2: u32 = 2;
pub const CAPSET_GFXSTREAM_VULKAN: u32 = 3;
pub const CAPSET_VENUS: u32 = 4;
pub const CAPSET_CROSS_DOMAIN: u32 = 5;
pub const CAPSET_DRM: u32 = 6;

pub const CONTEXT_INIT_CAPSET_ID_MASK: u32 = 0x0000_00FF;

pub const BLOB_MEM_GUEST: u32 = 0x0001;
pub const BLOB_MEM_HOST3D: u32 = 0x0002;
pub const BLOB_MEM_HOST3D_GUEST: u32 = 0x0003;

pub const BLOB_FLAG_MAPPABLE: u32 = 0x0001;
pub const BLOB_FLAG_SHAREABLE: u32 = 0x0002;
pub const BLOB_FLAG_CROSS_DEVICE: u32 = 0x0004;

pub const MAP_CACHE_MASK: u32 = 0x0F;
pub const MAP_CACHE_NONE: u32 = 0x00;
pub const MAP_CACHE_CACHED: u32 = 0x01;
pub const MAP_CACHE_UNCACHED: u32 = 0x02;
pub const MAP_CACHE_WC: u32 = 0x03;

// Wire struct lengths
pub const GET_CAPSET_INFO_LEN: usize = CTRL_HDR_LEN + 8; // 32
pub const RESP_CAPSET_INFO_LEN: usize = CTRL_HDR_LEN + 16; // 40
pub const GET_CAPSET_LEN: usize = CTRL_HDR_LEN + 8; // 32
pub const GET_EDID_LEN: usize = CTRL_HDR_LEN + 8; // 32
pub const RESP_EDID_LEN: usize = CTRL_HDR_LEN + 8 + 1024; // 1056
pub const CTX_CREATE_LEN: usize = CTRL_HDR_LEN + 8 + 64; // 96
pub const CTX_DESTROY_LEN: usize = CTRL_HDR_LEN; // 24
pub const CTX_RESOURCE_LEN: usize = CTRL_HDR_LEN + 8; // 32
pub const RESOURCE_CREATE_3D_LEN: usize = CTRL_HDR_LEN + 48; // 72
pub const TRANSFER_HOST_3D_LEN: usize = CTRL_HDR_LEN + 24 + 24; // 72
pub const CMD_SUBMIT_3D_HDR_LEN: usize = CTRL_HDR_LEN + 8; // 32
pub const RESOURCE_CREATE_BLOB_HDR_LEN: usize = CTRL_HDR_LEN + 32; // 56
pub const RESOURCE_MAP_BLOB_LEN: usize = CTRL_HDR_LEN + 16; // 40
pub const RESP_MAP_INFO_LEN: usize = CTRL_HDR_LEN + 8; // 32
pub const RESOURCE_UNMAP_BLOB_LEN: usize = CTRL_HDR_LEN + 8; // 32
pub const SET_SCANOUT_BLOB_LEN: usize = CTRL_HDR_LEN + 16 + 24 + 32; // 96

/// Hard per-command-buffer byte ceiling for `SUBMIT_3D` (256 KiB; prevents hostile DoS).
pub const MAX_SUBMIT_3D_BYTES: u32 = 256 * 1024;
/// Maximum capset descriptor payload size accepted from the device (2 KiB).
pub const MAX_CAPSET_BYTES: usize = 2048;
/// Maximum capsets queried from `num_capsets`.
pub const MAX_CAPSETS: u32 = 16;
/// Maximum contexts allowed per delegated client.
pub const MAX_CONTEXTS_PER_CLIENT: u32 = 16;
/// Maximum total live contexts across all clients.
pub const MAX_TOTAL_CONTEXTS: usize = 64;
/// Maximum total live 3D/blob resources across all clients.
pub const MAX_TOTAL_RESOURCES: usize = 1024;
/// Maximum total live pending fences across all clients.
pub const MAX_TOTAL_FENCES: usize = 256;
/// Maximum fence rings per context (Venus uses multiple timeline rings).
pub const MAX_FENCE_RINGS: usize = 64;
/// Default max single GPU buffer allocation (256 MiB).
pub const MAX_SINGLE_BUFFER_BYTES: u64 = 256 * 1024 * 1024;
/// Base resource ID for 3D/blob resources (disjoint from 2D scanout 1..16 & cursor 100..116).
pub const RES_3D_BASE: u32 = 0x1000;

// ---------------------------------------------------------------------------
// Little-endian wire helpers
// ---------------------------------------------------------------------------

#[inline]
fn put_u32(dst: &mut [u8], off: usize, v: u32) {
    dst[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_u64(dst: &mut [u8], off: usize, v: u64) {
    dst[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn get_u32(src: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]])
}

#[inline]
fn get_u64(src: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3], src[off + 4], src[off + 5], src[off + 6], src[off + 7]])
}

#[inline]
fn write_ctrl_hdr(dst: &mut [u8], kind: u32, flags: u32, fence_id: u64, ctx_id: u32, ring_idx: u8) {
    put_u32(dst, 0, kind);
    put_u32(dst, 4, flags);
    put_u64(dst, 8, fence_id);
    put_u32(dst, 16, ctx_id);
    dst[20] = ring_idx;
    dst[21] = 0;
    dst[22] = 0;
    dst[23] = 0;
}

fn decode_hdr(src: &[u8]) -> Result<CtrlHdr, ProtoError> {
    if src.len() < CTRL_HDR_LEN {
        return Err(ProtoError::Truncated);
    }
    Ok(CtrlHdr { kind: get_u32(src, 0), flags: get_u32(src, 4), fence_id: get_u64(src, 8), ctx_id: get_u32(src, 16), ring_idx: src[20] })
}

fn check_resp(hdr: &CtrlHdr, expected: u32) -> Result<(), ProtoError> {
    if hdr.kind == expected {
        return Ok(());
    }
    if hdr.kind >= 0x1200 && hdr.kind <= 0x12FF {
        return Err(ProtoError::DeviceRefused(hdr.kind));
    }
    Err(ProtoError::UnexpectedResponse(hdr.kind))
}

// ---------------------------------------------------------------------------
// Wire Encoders & Decoders (Virtio 1.2 §5.7)
// ---------------------------------------------------------------------------

/// Decoded `RESP_OK_CAPSET_INFO`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapsetInfoDesc {
    pub capset_id: u32,
    pub max_version: u32,
    pub max_size: u32,
}

/// 3D transfer box.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Box3d {
    pub x: u32,
    pub y: u32,
    pub z: u32,
    pub w: u32,
    pub h: u32,
    pub d: u32,
}

/// Parameters for `RESOURCE_CREATE_3D`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Resource3dSpec {
    pub resource_id: u32,
    pub target: u32,
    pub format: u32,
    pub bind: u32,
    pub width: u32,
    pub height: u32,
    pub depth: u32,
    pub array_size: u32,
    pub last_level: u32,
    pub nr_samples: u32,
    pub flags: u32,
}

/// Parameters for `RESOURCE_CREATE_BLOB`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlobCreateSpec {
    pub ctx_id: u32,
    pub resource_id: u32,
    pub blob_mem: u32,
    pub blob_flags: u32,
    pub blob_id: u64,
    pub size: u64,
}

/// Parameters for `SET_SCANOUT_BLOB`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScanoutBlobSpec {
    pub rect: GpuRect,
    pub scanout_id: u32,
    pub resource_id: u32,
    pub width: u32,
    pub height: u32,
    pub format: u32,
    pub strides: [u32; 4],
    pub offsets: [u32; 4],
}

pub fn encode_get_capset_info(capset_index: u32) -> [u8; GET_CAPSET_INFO_LEN] {
    let mut b = [0u8; GET_CAPSET_INFO_LEN];
    write_ctrl_hdr(&mut b, CMD_GET_CAPSET_INFO, 0, 0, 0, 0);
    put_u32(&mut b, CTRL_HDR_LEN, capset_index);
    b
}

pub fn decode_capset_info(src: &[u8]) -> Result<CapsetInfoDesc, ProtoError> {
    let hdr = decode_hdr(src)?;
    check_resp(&hdr, RESP_OK_CAPSET_INFO)?;
    if src.len() < RESP_CAPSET_INFO_LEN {
        return Err(ProtoError::Truncated);
    }
    Ok(CapsetInfoDesc {
        capset_id: get_u32(src, CTRL_HDR_LEN),
        max_version: get_u32(src, CTRL_HDR_LEN + 4),
        max_size: get_u32(src, CTRL_HDR_LEN + 8),
    })
}

pub fn encode_get_capset(capset_id: u32, capset_version: u32) -> [u8; GET_CAPSET_LEN] {
    let mut b = [0u8; GET_CAPSET_LEN];
    write_ctrl_hdr(&mut b, CMD_GET_CAPSET, 0, 0, 0, 0);
    put_u32(&mut b, CTRL_HDR_LEN, capset_id);
    put_u32(&mut b, CTRL_HDR_LEN + 4, capset_version);
    b
}

pub fn decode_capset(src: &[u8], max_size: usize) -> Result<&[u8], ProtoError> {
    let hdr = decode_hdr(src)?;
    check_resp(&hdr, RESP_OK_CAPSET)?;
    let avail = src.len() - CTRL_HDR_LEN;
    let take = avail.min(max_size).min(MAX_CAPSET_BYTES);
    Ok(&src[CTRL_HDR_LEN..CTRL_HDR_LEN + take])
}

pub fn encode_get_edid(scanout: u32) -> [u8; GET_EDID_LEN] {
    let mut b = [0u8; GET_EDID_LEN];
    write_ctrl_hdr(&mut b, CMD_GET_EDID, 0, 0, 0, 0);
    put_u32(&mut b, CTRL_HDR_LEN, scanout);
    b
}

pub fn decode_edid(src: &[u8]) -> Result<&[u8], ProtoError> {
    let hdr = decode_hdr(src)?;
    check_resp(&hdr, RESP_OK_EDID)?;
    if src.len() < CTRL_HDR_LEN + 8 {
        return Err(ProtoError::Truncated);
    }
    let sz = get_u32(src, CTRL_HDR_LEN) as usize;
    if sz > 1024 || CTRL_HDR_LEN + 8 + sz > src.len() {
        return Err(ProtoError::Truncated);
    }
    Ok(&src[CTRL_HDR_LEN + 8..CTRL_HDR_LEN + 8 + sz])
}

/// Extract preferred timing `(width, height, refresh_mhz)` from a standard 128-byte EDID 1.3/1.4 block.
pub fn parse_edid_preferred_mode(edid: &[u8]) -> Option<(u32, u32, u32)> {
    if edid.len() < 128 {
        return None;
    }
    if edid[0..8] != [0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00] {
        return None;
    }
    // Checksum of first 128 bytes must sum to 0 mod 256.
    let sum = edid[..128].iter().fold(0u8, |acc, &x| acc.wrapping_add(x));
    if sum != 0 {
        return None;
    }
    // First Detailed Timing Descriptor starts at offset 54.
    let dtd = &edid[54..72];
    let pixel_clock_10khz = u32::from(u16::from_le_bytes([dtd[0], dtd[1]]));
    if pixel_clock_10khz == 0 {
        return None;
    }
    let h_active = u32::from(dtd[2]) | (u32::from(dtd[4] >> 4) << 8);
    let h_blank = u32::from(dtd[3]) | (u32::from(dtd[4] & 0x0F) << 8);
    let v_active = u32::from(dtd[5]) | (u32::from(dtd[7] >> 4) << 8);
    let v_blank = u32::from(dtd[6]) | (u32::from(dtd[7] & 0x0F) << 8);
    if h_active == 0 || v_active == 0 {
        return None;
    }
    let total_pixels = u64::from(h_active + h_blank) * u64::from(v_active + v_blank);
    if total_pixels == 0 {
        return None;
    }
    let pixel_clock_hz = u64::from(pixel_clock_10khz) * 10_000;
    let refresh_mhz = ((pixel_clock_hz * 1000) / total_pixels).clamp(24_000, 360_000) as u32;
    Some((h_active, v_active, refresh_mhz))
}

pub fn encode_ctx_create(ctx_id: u32, capset_id: u32, context_init_supported: bool, name: &str) -> [u8; CTX_CREATE_LEN] {
    let mut b = [0u8; CTX_CREATE_LEN];
    write_ctrl_hdr(&mut b, CMD_CTX_CREATE, 0, 0, ctx_id, 0);
    let bytes = name.as_bytes();
    let nlen = bytes.len().min(64);
    put_u32(&mut b, CTRL_HDR_LEN, nlen as u32);
    let ctx_init = if context_init_supported { capset_id & CONTEXT_INIT_CAPSET_ID_MASK } else { 0 };
    put_u32(&mut b, CTRL_HDR_LEN + 4, ctx_init);
    b[CTRL_HDR_LEN + 8..CTRL_HDR_LEN + 8 + nlen].copy_from_slice(&bytes[..nlen]);
    b
}

pub fn encode_ctx_destroy(ctx_id: u32) -> [u8; CTX_DESTROY_LEN] {
    let mut b = [0u8; CTX_DESTROY_LEN];
    write_ctrl_hdr(&mut b, CMD_CTX_DESTROY, 0, 0, ctx_id, 0);
    b
}

pub fn encode_ctx_attach_resource(ctx_id: u32, resource_id: u32) -> [u8; CTX_RESOURCE_LEN] {
    let mut b = [0u8; CTX_RESOURCE_LEN];
    write_ctrl_hdr(&mut b, CMD_CTX_ATTACH_RESOURCE, 0, 0, ctx_id, 0);
    put_u32(&mut b, CTRL_HDR_LEN, resource_id);
    b
}

pub fn encode_ctx_detach_resource(ctx_id: u32, resource_id: u32) -> [u8; CTX_RESOURCE_LEN] {
    let mut b = [0u8; CTX_RESOURCE_LEN];
    write_ctrl_hdr(&mut b, CMD_CTX_DETACH_RESOURCE, 0, 0, ctx_id, 0);
    put_u32(&mut b, CTRL_HDR_LEN, resource_id);
    b
}

pub fn encode_resource_create_3d(spec: &Resource3dSpec) -> [u8; RESOURCE_CREATE_3D_LEN] {
    let mut b = [0u8; RESOURCE_CREATE_3D_LEN];
    write_ctrl_hdr(&mut b, CMD_RESOURCE_CREATE_3D, 0, 0, 0, 0);
    put_u32(&mut b, CTRL_HDR_LEN, spec.resource_id);
    put_u32(&mut b, CTRL_HDR_LEN + 4, spec.target);
    put_u32(&mut b, CTRL_HDR_LEN + 8, spec.format);
    put_u32(&mut b, CTRL_HDR_LEN + 12, spec.bind);
    put_u32(&mut b, CTRL_HDR_LEN + 16, spec.width);
    put_u32(&mut b, CTRL_HDR_LEN + 20, spec.height);
    put_u32(&mut b, CTRL_HDR_LEN + 24, spec.depth);
    put_u32(&mut b, CTRL_HDR_LEN + 28, spec.array_size);
    put_u32(&mut b, CTRL_HDR_LEN + 32, spec.last_level);
    put_u32(&mut b, CTRL_HDR_LEN + 36, spec.nr_samples);
    put_u32(&mut b, CTRL_HDR_LEN + 40, spec.flags);
    b
}

pub fn encode_resource_create_blob(spec: &BlobCreateSpec, entries: &[MemEntry], dst: &mut [u8]) -> Result<usize, ProtoError> {
    let total = RESOURCE_CREATE_BLOB_HDR_LEN
        .checked_add(entries.len().checked_mul(MEM_ENTRY_LEN).ok_or(ProtoError::BufferTooSmall)?)
        .ok_or(ProtoError::BufferTooSmall)?;
    if dst.len() < total {
        return Err(ProtoError::BufferTooSmall);
    }
    dst[..total].fill(0);
    write_ctrl_hdr(dst, CMD_RESOURCE_CREATE_BLOB, 0, 0, spec.ctx_id, 0);
    put_u32(dst, CTRL_HDR_LEN, spec.resource_id);
    put_u32(dst, CTRL_HDR_LEN + 4, spec.blob_mem);
    put_u32(dst, CTRL_HDR_LEN + 8, spec.blob_flags);
    put_u32(dst, CTRL_HDR_LEN + 12, entries.len() as u32);
    put_u64(dst, CTRL_HDR_LEN + 16, spec.blob_id);
    put_u64(dst, CTRL_HDR_LEN + 24, spec.size);
    for (i, e) in entries.iter().enumerate() {
        let off = RESOURCE_CREATE_BLOB_HDR_LEN + i * MEM_ENTRY_LEN;
        put_u64(dst, off, e.addr);
        put_u32(dst, off + 8, e.length);
        put_u32(dst, off + 12, 0);
    }
    Ok(total)
}

pub fn encode_resource_map_blob(resource_id: u32, shm_offset: u64) -> [u8; RESOURCE_MAP_BLOB_LEN] {
    let mut b = [0u8; RESOURCE_MAP_BLOB_LEN];
    write_ctrl_hdr(&mut b, CMD_RESOURCE_MAP_BLOB, 0, 0, 0, 0);
    put_u32(&mut b, CTRL_HDR_LEN, resource_id);
    put_u64(&mut b, CTRL_HDR_LEN + 8, shm_offset);
    b
}

pub fn decode_map_info(src: &[u8]) -> Result<u32, ProtoError> {
    let hdr = decode_hdr(src)?;
    check_resp(&hdr, RESP_OK_MAP_INFO)?;
    if src.len() < RESP_MAP_INFO_LEN {
        return Err(ProtoError::Truncated);
    }
    Ok(get_u32(src, CTRL_HDR_LEN) & MAP_CACHE_MASK)
}

pub fn encode_resource_unmap_blob(resource_id: u32) -> [u8; RESOURCE_UNMAP_BLOB_LEN] {
    let mut b = [0u8; RESOURCE_UNMAP_BLOB_LEN];
    write_ctrl_hdr(&mut b, CMD_RESOURCE_UNMAP_BLOB, 0, 0, 0, 0);
    put_u32(&mut b, CTRL_HDR_LEN, resource_id);
    b
}

pub fn encode_set_scanout_blob(spec: &ScanoutBlobSpec) -> [u8; SET_SCANOUT_BLOB_LEN] {
    let mut b = [0u8; SET_SCANOUT_BLOB_LEN];
    write_ctrl_hdr(&mut b, CMD_SET_SCANOUT_BLOB, 0, 0, 0, 0);
    put_u32(&mut b, CTRL_HDR_LEN, spec.rect.x);
    put_u32(&mut b, CTRL_HDR_LEN + 4, spec.rect.y);
    put_u32(&mut b, CTRL_HDR_LEN + 8, spec.rect.width);
    put_u32(&mut b, CTRL_HDR_LEN + 12, spec.rect.height);
    put_u32(&mut b, CTRL_HDR_LEN + 16, spec.scanout_id);
    put_u32(&mut b, CTRL_HDR_LEN + 20, spec.resource_id);
    put_u32(&mut b, CTRL_HDR_LEN + 24, spec.width);
    put_u32(&mut b, CTRL_HDR_LEN + 28, spec.height);
    put_u32(&mut b, CTRL_HDR_LEN + 32, spec.format);
    put_u32(&mut b, CTRL_HDR_LEN + 36, 0);
    for i in 0..4 {
        put_u32(&mut b, CTRL_HDR_LEN + 40 + i * 4, spec.strides[i]);
        put_u32(&mut b, CTRL_HDR_LEN + 56 + i * 4, spec.offsets[i]);
    }
    b
}

#[allow(clippy::too_many_arguments)]
pub fn encode_transfer_3d(
    to_host: bool,
    ctx_id: u32,
    resource_id: u32,
    b3d: Box3d,
    offset: u64,
    level: u32,
    stride: u32,
    layer_stride: u32,
) -> [u8; TRANSFER_HOST_3D_LEN] {
    let mut b = [0u8; TRANSFER_HOST_3D_LEN];
    let cmd = if to_host { CMD_TRANSFER_TO_HOST_3D } else { CMD_TRANSFER_FROM_HOST_3D };
    write_ctrl_hdr(&mut b, cmd, 0, 0, ctx_id, 0);
    put_u32(&mut b, CTRL_HDR_LEN, b3d.x);
    put_u32(&mut b, CTRL_HDR_LEN + 4, b3d.y);
    put_u32(&mut b, CTRL_HDR_LEN + 8, b3d.z);
    put_u32(&mut b, CTRL_HDR_LEN + 12, b3d.w);
    put_u32(&mut b, CTRL_HDR_LEN + 16, b3d.h);
    put_u32(&mut b, CTRL_HDR_LEN + 20, b3d.d);
    put_u64(&mut b, CTRL_HDR_LEN + 24, offset);
    put_u32(&mut b, CTRL_HDR_LEN + 32, resource_id);
    put_u32(&mut b, CTRL_HDR_LEN + 36, level);
    put_u32(&mut b, CTRL_HDR_LEN + 40, stride);
    put_u32(&mut b, CTRL_HDR_LEN + 44, layer_stride);
    b
}

/// Encode the 32-byte header of `CMD_SUBMIT_3D`; the `payload_len` bytes of Venus/VirGL
/// command stream immediately follow in the next virtqueue scatter-gather descriptor.
pub fn encode_submit_3d_hdr(ctx_id: u32, payload_len: u32, fence_seq: Option<u64>, ring_idx: u8) -> [u8; CMD_SUBMIT_3D_HDR_LEN] {
    let mut b = [0u8; CMD_SUBMIT_3D_HDR_LEN];
    let (flags, fence_id, ridx) = match fence_seq {
        Some(seq) => {
            let f = FLAG_FENCE | if ring_idx > 0 { FLAG_INFO_RING_IDX } else { 0 };
            (f, seq, ring_idx)
        }
        None => (0, 0, 0),
    };
    write_ctrl_hdr(&mut b, CMD_SUBMIT_3D, flags, fence_id, ctx_id, ridx);
    put_u32(&mut b, CTRL_HDR_LEN, payload_len);
    put_u32(&mut b, CTRL_HDR_LEN + 4, 0);
    b
}

// ---------------------------------------------------------------------------
// Host-Visible PCI SHM Range Allocator (first-fit, coalescing, page-aligned)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct ShmAllocator {
    total: u64,
    alignment: u64,
    used: Vec<(u64, u64)>, // sorted non-overlapping (offset, len)
}

impl ShmAllocator {
    pub fn new(total: u64, alignment: u32) -> Self {
        let align = u64::from(alignment).max(4096).next_power_of_two();
        Self { total, alignment: align, used: Vec::new() }
    }

    pub fn total(&self) -> u64 {
        self.total
    }

    pub fn alloc(&mut self, size: u64) -> Option<(u64, u64)> {
        if size == 0 || self.total == 0 {
            return None;
        }
        // Naturally power-of-two sized & aligned so each allocation maps to an
        // isolated Silica `ObjectType::Frame` carved from the PCI SHM BAR Untyped.
        let aligned = size.max(self.alignment).checked_next_power_of_two()?;
        if aligned > self.total {
            return None;
        }
        let mask = aligned - 1;
        let mut cursor = 0u64;
        for (idx, &(start, len)) in self.used.iter().enumerate() {
            let aligned_cursor = cursor.checked_add(mask)? & !mask;
            if aligned_cursor.checked_add(aligned).is_some_and(|end| end <= start) {
                self.used.insert(idx, (aligned_cursor, aligned));
                return Some((aligned_cursor, aligned));
            }
            cursor = start.saturating_add(len);
        }
        let aligned_cursor = cursor.checked_add(mask)? & !mask;
        if aligned_cursor.checked_add(aligned).is_some_and(|end| end <= self.total) {
            self.used.push((aligned_cursor, aligned));
            return Some((aligned_cursor, aligned));
        }
        None
    }

    pub fn free(&mut self, offset: u64) -> bool {
        if let Some(pos) = self.used.iter().position(|&(off, _)| off == offset) {
            self.used.remove(pos);
            true
        } else {
            false
        }
    }
}

// ---------------------------------------------------------------------------
// Per-Client Isolation, Budget, & O(1) Revocation State Machine
// ---------------------------------------------------------------------------

/// Error returned by the pure 3D GPU policy/state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gpu3dError {
    Refused,
    InvalidArg,
    OutOfMemory,
    Unsupported,
    Destroyed,
    Busy,
}

#[derive(Clone, Debug)]
pub struct DelegationRecord {
    pub id: u32,
    pub mem_budget_bytes: u64,
    pub mem_used_bytes: u64,
    pub ctx_count: u32,
    pub revoked: bool,
}

#[derive(Clone, Debug)]
pub struct ContextRecord {
    pub ctx_id: u32,
    pub delegation_id: u32,
    pub capset_id: u32,
    pub completed_fences: [u64; MAX_FENCE_RINGS],
    pub destroyed: bool,
}

#[derive(Clone, Debug)]
pub struct ResourceRecord {
    pub res_id: u32,
    pub owner_delegation: u32,
    pub owner_ctx: u32,
    pub size: u64,
    pub blob_id: u64,
    pub blob_mem: u32,
    pub blob_flags: u32,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: u32,
    pub exported: bool,
    pub shm_range: Option<(u64, u64)>,
    pub map_cache: u32,
    pub attached_ctxs: Vec<u32>,
    pub destroyed: bool,
}

#[derive(Clone, Debug)]
pub struct FenceRecord {
    pub id: u32,
    pub seq: u64,
    pub ctx_id: u32,
    pub delegation_id: u32,
    pub ring_idx: u8,
    pub signaled: bool,
    pub destroyed: bool,
}

/// Hardware cleanup plan returned when a context or delegation is destroyed/revoked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TeardownPlan {
    /// Resources that must be unmapped (`RESOURCE_UNMAP_BLOB`).
    pub unmap_res_ids: Vec<u32>,
    /// `(shm_offset, shm_len)` ranges whose isolated `BarPool` Frames must be revoked.
    pub unmap_shm_ranges: Vec<(u64, u64)>,
    /// `(ctx_id, res_id)` pairs that must be detached (`CTX_DETACH_RESOURCE`).
    pub detach_pairs: Vec<(u32, u32)>,
    /// Owned resources that must be unreffed (`RESOURCE_UNREF`).
    pub unref_res_ids: Vec<u32>,
    /// Contexts that must be destroyed (`CTX_DESTROY`).
    pub destroy_ctx_ids: Vec<u32>,
    /// Fence IDs cancelled/destroyed.
    pub cancelled_fence_ids: Vec<u32>,
}

/// Pure `#![no_std]` state machine enforcing capability isolation, memory budgets,
/// fence progression, and clean per-client teardown on `CapRevoke`.
pub struct Gpu3dState {
    pub supports_3d: bool,
    pub supports_blob: bool,
    pub supports_venus: bool,
    pub supports_context_init: bool,
    pub supports_edid: bool,
    pub blob_alignment: u32,
    pub capsets: Vec<CapsetInfoDesc>,
    pub shm: ShmAllocator,
    delegations: Vec<DelegationRecord>,
    contexts: Vec<ContextRecord>,
    resources: Vec<ResourceRecord>,
    fences: Vec<FenceRecord>,
    next_delegation_id: u32,
    next_ctx_id: u32,
    next_res_id: u32,
    next_fence_id: u32,
    next_fence_seq: u64,
}

impl Gpu3dState {
    pub fn new(
        supports_3d: bool,
        supports_blob: bool,
        supports_context_init: bool,
        supports_edid: bool,
        blob_alignment: u32,
        host_visible_bytes: u64,
        capsets: Vec<CapsetInfoDesc>,
    ) -> Self {
        let supports_venus = capsets.iter().any(|c| c.capset_id == CAPSET_VENUS);
        // Delegation 0 is the root holder (e.g., trusted compositor or devmgr root open).
        let delegations = alloc::vec![DelegationRecord {
            id: 0,
            mem_budget_bytes: host_visible_bytes.max(512 * 1024 * 1024),
            mem_used_bytes: 0,
            ctx_count: 0,
            revoked: false,
        }];
        Self {
            supports_3d,
            supports_blob,
            supports_venus,
            supports_context_init,
            supports_edid,
            blob_alignment: blob_alignment.max(4096),
            capsets,
            shm: ShmAllocator::new(host_visible_bytes, blob_alignment.max(4096)),
            delegations,
            contexts: Vec::new(),
            resources: Vec::new(),
            fences: Vec::new(),
            next_delegation_id: 1,
            next_ctx_id: 1,
            next_res_id: RES_3D_BASE,
            next_fence_id: 1,
            next_fence_seq: 1,
        }
    }

    pub fn create_delegation(&mut self, caller_delegation: u32, mem_budget_bytes: u64) -> Result<u32, Gpu3dError> {
        // Only the root holder (delegation 0) may mint new delegated endpoints.
        if caller_delegation != 0 {
            return Err(Gpu3dError::Refused);
        }
        if mem_budget_bytes == 0 {
            return Err(Gpu3dError::InvalidArg);
        }
        let id = self.next_delegation_id;
        self.next_delegation_id = self.next_delegation_id.checked_add(1).ok_or(Gpu3dError::OutOfMemory)?;
        self.delegations.push(DelegationRecord {
            id,
            mem_budget_bytes: mem_budget_bytes.min(1024 * 1024 * 1024),
            mem_used_bytes: 0,
            ctx_count: 0,
            revoked: false,
        });
        Ok(id)
    }

    fn delegation(&self, id: u32) -> Result<&DelegationRecord, Gpu3dError> {
        let d = self.delegations.iter().find(|d| d.id == id).ok_or(Gpu3dError::Refused)?;
        if d.revoked {
            return Err(Gpu3dError::Refused);
        }
        Ok(d)
    }

    fn delegation_mut(&mut self, id: u32) -> Result<&mut DelegationRecord, Gpu3dError> {
        let d = self.delegations.iter_mut().find(|d| d.id == id).ok_or(Gpu3dError::Refused)?;
        if d.revoked {
            return Err(Gpu3dError::Refused);
        }
        Ok(d)
    }

    pub fn create_context(&mut self, delegation_id: u32, capset_id: u32) -> Result<u32, Gpu3dError> {
        if !self.supports_3d {
            return Err(Gpu3dError::Unsupported);
        }
        if capset_id != 0 && !self.capsets.iter().any(|c| c.capset_id == capset_id) {
            return Err(Gpu3dError::Unsupported);
        }
        let live_ctxs = self.contexts.iter().filter(|c| !c.destroyed).count();
        if live_ctxs >= MAX_TOTAL_CONTEXTS {
            return Err(Gpu3dError::Busy);
        }
        {
            let del = self.delegation_mut(delegation_id)?;
            if del.ctx_count >= MAX_CONTEXTS_PER_CLIENT {
                return Err(Gpu3dError::Busy);
            }
        }
        let ctx_id = self.next_ctx_id;
        self.next_ctx_id = self.next_ctx_id.checked_add(1).ok_or(Gpu3dError::OutOfMemory)?;
        self.delegation_mut(delegation_id)?.ctx_count += 1;
        self.contexts.push(ContextRecord { ctx_id, delegation_id, capset_id, completed_fences: [0; MAX_FENCE_RINGS], destroyed: false });
        Ok(ctx_id)
    }

    pub fn check_context(&self, delegation_id: u32, ctx_id: u32) -> Result<&ContextRecord, Gpu3dError> {
        let _ = self.delegation(delegation_id)?;
        let ctx = self.contexts.iter().find(|c| c.ctx_id == ctx_id).ok_or(Gpu3dError::Destroyed)?;
        if ctx.destroyed {
            return Err(Gpu3dError::Destroyed);
        }
        if ctx.delegation_id != delegation_id {
            return Err(Gpu3dError::Refused);
        }
        Ok(ctx)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn alloc_resource(
        &mut self,
        delegation_id: u32,
        ctx_id: u32,
        size: u64,
        blob_id: u64,
        blob_mem: u32,
        blob_flags: u32,
        width: u32,
        height: u32,
        stride: u32,
        format: u32,
    ) -> Result<u32, Gpu3dError> {
        let _ = self.check_context(delegation_id, ctx_id)?;
        if size == 0 || size > MAX_SINGLE_BUFFER_BYTES {
            return Err(Gpu3dError::InvalidArg);
        }
        if blob_mem != 0 && !matches!(blob_mem, BLOB_MEM_GUEST | BLOB_MEM_HOST3D | BLOB_MEM_HOST3D_GUEST) {
            return Err(Gpu3dError::InvalidArg);
        }
        let live_res = self.resources.iter().filter(|r| !r.destroyed).count();
        if live_res >= MAX_TOTAL_RESOURCES {
            return Err(Gpu3dError::OutOfMemory);
        }
        let next_used = {
            let del = self.delegation(delegation_id)?;
            let next_used = del.mem_used_bytes.checked_add(size).ok_or(Gpu3dError::OutOfMemory)?;
            if next_used > del.mem_budget_bytes {
                return Err(Gpu3dError::OutOfMemory);
            }
            next_used
        };
        let res_id = self.next_res_id;
        self.next_res_id = self.next_res_id.checked_add(1).ok_or(Gpu3dError::OutOfMemory)?;
        self.delegation_mut(delegation_id)?.mem_used_bytes = next_used;

        let attached = alloc::vec![ctx_id];
        self.resources.push(ResourceRecord {
            res_id,
            owner_delegation: delegation_id,
            owner_ctx: ctx_id,
            size,
            blob_id,
            blob_mem,
            blob_flags,
            width,
            height,
            stride,
            format,
            exported: false,
            shm_range: None,
            map_cache: MAP_CACHE_NONE,
            attached_ctxs: attached,
            destroyed: false,
        });
        Ok(res_id)
    }

    pub fn rollback_resource(&mut self, res_id: u32) {
        if let Some(pos) = self.resources.iter().position(|r| r.res_id == res_id) {
            let r = self.resources.remove(pos);
            if let Some(d) = self.delegations.iter_mut().find(|d| d.id == r.owner_delegation) {
                d.mem_used_bytes = d.mem_used_bytes.saturating_sub(r.size);
            }
            if let Some((off, _)) = r.shm_range {
                self.shm.free(off);
            }
        }
    }

    pub fn resource(&self, res_id: u32) -> Result<&ResourceRecord, Gpu3dError> {
        let r = self.resources.iter().find(|r| r.res_id == res_id).ok_or(Gpu3dError::Destroyed)?;
        if r.destroyed {
            return Err(Gpu3dError::Destroyed);
        }
        Ok(r)
    }

    pub fn check_resource_access(&self, caller_delegation: u32, res_id: u32, allow_exported: bool) -> Result<&ResourceRecord, Gpu3dError> {
        let _ = self.delegation(caller_delegation)?;
        let r = self.resource(res_id)?;
        if r.owner_delegation != caller_delegation && !(allow_exported && r.exported) {
            return Err(Gpu3dError::Refused);
        }
        Ok(r)
    }

    pub fn export_resource(
        &mut self,
        caller_delegation: u32,
        res_id: u32,
        width: u32,
        height: u32,
        stride: u32,
        format: u32,
    ) -> Result<(), Gpu3dError> {
        let _ = self.delegation(caller_delegation)?;
        if width == 0 || height == 0 || width > crate::MAX_DIM || height > crate::MAX_DIM || stride < width.saturating_mul(4) {
            return Err(Gpu3dError::InvalidArg);
        }
        let r = self.resources.iter_mut().find(|r| r.res_id == res_id && !r.destroyed).ok_or(Gpu3dError::Destroyed)?;
        if r.owner_delegation != caller_delegation {
            return Err(Gpu3dError::Refused);
        }
        let min_bytes = u64::from(stride).checked_mul(u64::from(height)).ok_or(Gpu3dError::InvalidArg)?;
        if min_bytes > r.size {
            return Err(Gpu3dError::InvalidArg);
        }
        r.width = width;
        r.height = height;
        r.stride = stride;
        r.format = format;
        r.exported = true;
        Ok(())
    }

    pub fn attach_resource_to_ctx(&mut self, caller_delegation: u32, ctx_id: u32, res_id: u32) -> Result<bool, Gpu3dError> {
        let _ = self.check_context(caller_delegation, ctx_id)?;
        let _ = self.check_resource_access(caller_delegation, res_id, true)?;
        let r = self.resources.iter_mut().find(|r| r.res_id == res_id && !r.destroyed).ok_or(Gpu3dError::Destroyed)?;
        if r.attached_ctxs.contains(&ctx_id) {
            return Ok(false);
        }
        r.attached_ctxs.push(ctx_id);
        Ok(true)
    }

    pub fn map_host_blob(&mut self, caller_delegation: u32, res_id: u32) -> Result<(u64, u64, bool), Gpu3dError> {
        let r = self.check_resource_access(caller_delegation, res_id, true)?;
        if (r.blob_flags & BLOB_FLAG_MAPPABLE) == 0 {
            return Err(Gpu3dError::Unsupported);
        }
        if let Some((off, len)) = r.shm_range {
            return Ok((off, len, false));
        }
        let size = r.size;
        let (off, len) = self.shm.alloc(size).ok_or(Gpu3dError::OutOfMemory)?;
        if let Some(r) = self.resources.iter_mut().find(|r| r.res_id == res_id) {
            r.shm_range = Some((off, len));
        }
        Ok((off, len, true))
    }

    pub fn set_resource_map_cache(&mut self, res_id: u32, map_cache: u32) {
        if let Some(r) = self.resources.iter_mut().find(|r| r.res_id == res_id) {
            r.map_cache = map_cache;
        }
    }

    pub fn unmap_host_blob(&mut self, caller_delegation: u32, res_id: u32) -> Result<Option<(u64, u64)>, Gpu3dError> {
        let _ = self.check_resource_access(caller_delegation, res_id, false)?;
        let r = self.resources.iter_mut().find(|r| r.res_id == res_id && !r.destroyed).ok_or(Gpu3dError::Destroyed)?;
        if let Some((off, len)) = r.shm_range.take() {
            self.shm.free(off);
            r.map_cache = MAP_CACHE_NONE;
            Ok(Some((off, len)))
        } else {
            Ok(None)
        }
    }

    pub fn validate_submit_3d(
        &self,
        delegation_id: u32,
        ctx_id: u32,
        offset: u32,
        len: u32,
        frame_bytes: u64,
        ring_idx: u8,
    ) -> Result<(), Gpu3dError> {
        let _ = self.check_context(delegation_id, ctx_id)?;
        if len == 0 || len > MAX_SUBMIT_3D_BYTES || (len & 3) != 0 || (ring_idx as usize) >= MAX_FENCE_RINGS {
            return Err(Gpu3dError::InvalidArg);
        }
        let end = u64::from(offset).checked_add(u64::from(len)).ok_or(Gpu3dError::InvalidArg)?;
        if end > frame_bytes {
            return Err(Gpu3dError::InvalidArg);
        }
        Ok(())
    }

    pub fn alloc_fence(&mut self, delegation_id: u32, ctx_id: u32, ring_idx: u8) -> Result<(u32, u64), Gpu3dError> {
        let _ = self.check_context(delegation_id, ctx_id)?;
        if (ring_idx as usize) >= MAX_FENCE_RINGS {
            return Err(Gpu3dError::InvalidArg);
        }
        // Reap destroyed/signaled fence slots if we approach the cap.
        if self.fences.len() >= MAX_TOTAL_FENCES {
            self.fences.retain(|f| !f.destroyed && !f.signaled);
        }
        if self.fences.len() >= MAX_TOTAL_FENCES {
            return Err(Gpu3dError::Busy);
        }
        let id = self.next_fence_id;
        self.next_fence_id = self.next_fence_id.wrapping_add(1).max(1);
        let seq = self.next_fence_seq;
        self.next_fence_seq = self.next_fence_seq.wrapping_add(1).max(1);
        self.fences.push(FenceRecord { id, seq, ctx_id, delegation_id, ring_idx, signaled: false, destroyed: false });
        Ok((id, seq))
    }

    /// Mark fence `seq` (and any earlier fences on the same `(ctx_id, ring_idx)`) complete.
    /// Returns the list of newly signaled fence IDs so the driver can signal client `Notification`s.
    pub fn complete_fence(&mut self, ctx_id: u32, ring_idx: u8, seq: u64) -> Vec<u32> {
        if let Some(ctx) = self.contexts.iter_mut().find(|c| c.ctx_id == ctx_id)
            && (ring_idx as usize) < MAX_FENCE_RINGS
            && seq > ctx.completed_fences[ring_idx as usize]
        {
            ctx.completed_fences[ring_idx as usize] = seq;
        }
        let mut newly_signaled = Vec::new();
        for f in &mut self.fences {
            if !f.destroyed && !f.signaled && f.ctx_id == ctx_id && f.ring_idx == ring_idx && f.seq <= seq {
                f.signaled = true;
                newly_signaled.push(f.id);
            }
        }
        newly_signaled
    }

    pub fn fence_status(&self, caller_delegation: u32, fence_id: u32) -> Result<(u64, u8, bool), Gpu3dError> {
        let _ = self.delegation(caller_delegation)?;
        let f = self.fences.iter().find(|f| f.id == fence_id && !f.destroyed).ok_or(Gpu3dError::Destroyed)?;
        if f.delegation_id != caller_delegation {
            return Err(Gpu3dError::Refused);
        }
        Ok((f.seq, f.ring_idx, f.signaled))
    }

    pub fn destroy_fence(&mut self, caller_delegation: u32, fence_id: u32) -> Result<(), Gpu3dError> {
        let _ = self.delegation(caller_delegation)?;
        let f = self.fences.iter_mut().find(|f| f.id == fence_id && !f.destroyed).ok_or(Gpu3dError::Destroyed)?;
        if f.delegation_id != caller_delegation {
            return Err(Gpu3dError::Refused);
        }
        f.destroyed = true;
        Ok(())
    }

    pub fn destroy_resource(&mut self, caller_delegation: u32, res_id: u32) -> Result<TeardownPlan, Gpu3dError> {
        let _ = self.delegation(caller_delegation)?;
        let mut plan = TeardownPlan::default();
        let r = self.resources.iter_mut().find(|r| r.res_id == res_id && !r.destroyed).ok_or(Gpu3dError::Destroyed)?;
        if r.owner_delegation != caller_delegation {
            return Err(Gpu3dError::Refused);
        }
        r.destroyed = true;
        let owner = r.owner_delegation;
        let sz = r.size;
        if let Some((off, len)) = r.shm_range.take() {
            self.shm.free(off);
            plan.unmap_res_ids.push(res_id);
            plan.unmap_shm_ranges.push((off, len));
        }
        for &cid in &r.attached_ctxs {
            plan.detach_pairs.push((cid, res_id));
        }
        r.attached_ctxs.clear();
        plan.unref_res_ids.push(res_id);
        if let Some(d) = self.delegations.iter_mut().find(|d| d.id == owner) {
            d.mem_used_bytes = d.mem_used_bytes.saturating_sub(sz);
        }
        Ok(plan)
    }

    pub fn destroy_context(&mut self, caller_delegation: u32, ctx_id: u32) -> Result<TeardownPlan, Gpu3dError> {
        let _ = self.check_context(caller_delegation, ctx_id)?;
        Ok(self.teardown_context_internal(ctx_id))
    }

    fn teardown_context_internal(&mut self, ctx_id: u32) -> TeardownPlan {
        let mut plan = TeardownPlan::default();
        let Some(ctx) = self.contexts.iter_mut().find(|c| c.ctx_id == ctx_id && !c.destroyed) else {
            return plan;
        };
        ctx.destroyed = true;
        let owner = ctx.delegation_id;
        if let Some(d) = self.delegations.iter_mut().find(|d| d.id == owner) {
            d.ctx_count = d.ctx_count.saturating_sub(1);
        }
        let mut freed_bytes = 0u64;
        for r in &mut self.resources {
            if r.destroyed {
                continue;
            }
            if r.owner_ctx == ctx_id {
                r.destroyed = true;
                freed_bytes = freed_bytes.saturating_add(r.size);
                if let Some((off, len)) = r.shm_range.take() {
                    self.shm.free(off);
                    plan.unmap_res_ids.push(r.res_id);
                    plan.unmap_shm_ranges.push((off, len));
                }
                for &cid in &r.attached_ctxs {
                    plan.detach_pairs.push((cid, r.res_id));
                }
                r.attached_ctxs.clear();
                plan.unref_res_ids.push(r.res_id);
            } else if let Some(pos) = r.attached_ctxs.iter().position(|&c| c == ctx_id) {
                r.attached_ctxs.remove(pos);
                plan.detach_pairs.push((ctx_id, r.res_id));
            }
        }
        if let Some(d) = self.delegations.iter_mut().find(|d| d.id == owner) {
            d.mem_used_bytes = d.mem_used_bytes.saturating_sub(freed_bytes);
        }
        for f in &mut self.fences {
            if !f.destroyed && f.ctx_id == ctx_id {
                f.destroyed = true;
                plan.cancelled_fence_ids.push(f.id);
            }
        }
        plan.destroy_ctx_ids.push(ctx_id);
        plan
    }

    /// Revoke a delegated client in O(N_client) upon kernel `CapNotice` (`SIG_GPU_GRANT_REVOKED`).
    /// Never disturbs any other delegation (e.g. compositor or sibling apps).
    pub fn revoke_delegation(&mut self, delegation_id: u32) -> TeardownPlan {
        let mut plan = TeardownPlan::default();
        if delegation_id == 0 {
            return plan;
        }
        if let Some(d) = self.delegations.iter_mut().find(|d| d.id == delegation_id) {
            if d.revoked {
                return plan;
            }
            d.revoked = true;
        } else {
            return plan;
        }
        let ctx_ids: Vec<u32> =
            self.contexts.iter().filter(|c| !c.destroyed && c.delegation_id == delegation_id).map(|c| c.ctx_id).collect();
        for cid in ctx_ids {
            let p = self.teardown_context_internal(cid);
            plan.unmap_res_ids.extend(p.unmap_res_ids);
            plan.unmap_shm_ranges.extend(p.unmap_shm_ranges);
            plan.detach_pairs.extend(p.detach_pairs);
            plan.unref_res_ids.extend(p.unref_res_ids);
            plan.destroy_ctx_ids.extend(p.destroy_ctx_ids);
            plan.cancelled_fence_ids.extend(p.cancelled_fence_ids);
        }
        // Also reap any stray resources owned by this delegation.
        for r in &mut self.resources {
            if !r.destroyed && r.owner_delegation == delegation_id {
                r.destroyed = true;
                if let Some((off, len)) = r.shm_range.take() {
                    self.shm.free(off);
                    plan.unmap_res_ids.push(r.res_id);
                    plan.unmap_shm_ranges.push((off, len));
                }
                for &cid in &r.attached_ctxs {
                    plan.detach_pairs.push((cid, r.res_id));
                }
                r.attached_ctxs.clear();
                plan.unref_res_ids.push(r.res_id);
            }
        }
        if let Some(d) = self.delegations.iter_mut().find(|d| d.id == delegation_id) {
            d.mem_used_bytes = 0;
            d.ctx_count = 0;
        }
        plan
    }

    pub fn mem_used(&self, delegation_id: u32) -> u64 {
        self.delegations.iter().find(|d| d.id == delegation_id).map_or(0, |d| d.mem_used_bytes)
    }

    pub fn active_context_count(&self, delegation_id: u32) -> u32 {
        self.delegations.iter().find(|d| d.id == delegation_id).map_or(0, |d| d.ctx_count)
    }
}

// ---------------------------------------------------------------------------
// Unit & Hostile GPU Client Attack Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn venus_state() -> Gpu3dState {
        Gpu3dState::new(
            true,
            true,
            true,
            true,
            4096,
            64 * 1024 * 1024,
            alloc::vec![CapsetInfoDesc { capset_id: CAPSET_VENUS, max_version: 0, max_size: 256 }],
        )
    }

    #[test]
    fn wire_roundtrip_venus_and_blob_commands() {
        let ci = encode_get_capset_info(0);
        assert_eq!(get_u32(&ci, 0), CMD_GET_CAPSET_INFO);
        let mut ci_resp = [0u8; RESP_CAPSET_INFO_LEN];
        write_ctrl_hdr(&mut ci_resp, RESP_OK_CAPSET_INFO, 0, 0, 0, 0);
        put_u32(&mut ci_resp, CTRL_HDR_LEN, CAPSET_VENUS);
        put_u32(&mut ci_resp, CTRL_HDR_LEN + 4, 0);
        put_u32(&mut ci_resp, CTRL_HDR_LEN + 8, 128);
        let decoded = decode_capset_info(&ci_resp).unwrap();
        assert_eq!(decoded, CapsetInfoDesc { capset_id: CAPSET_VENUS, max_version: 0, max_size: 128 });

        let ctx = encode_ctx_create(7, CAPSET_VENUS, true, "servo-webrender");
        assert_eq!(get_u32(&ctx, 0), CMD_CTX_CREATE);
        assert_eq!(get_u32(&ctx, 16), 7);
        assert_eq!(get_u32(&ctx, CTRL_HDR_LEN), 15);
        assert_eq!(get_u32(&ctx, CTRL_HDR_LEN + 4), CAPSET_VENUS);

        let submit = encode_submit_3d_hdr(7, 64, Some(99), 2);
        assert_eq!(get_u32(&submit, 0), CMD_SUBMIT_3D);
        assert_eq!(get_u32(&submit, 4), FLAG_FENCE | FLAG_INFO_RING_IDX);
        assert_eq!(get_u64(&submit, 8), 99);
        assert_eq!(get_u32(&submit, 16), 7);
        assert_eq!(submit[20], 2);
        assert_eq!(get_u32(&submit, CTRL_HDR_LEN), 64);

        let mut blob_wire = [0u8; 128];
        let spec = BlobCreateSpec {
            ctx_id: 7,
            resource_id: 0x1000,
            blob_mem: BLOB_MEM_HOST3D_GUEST,
            blob_flags: BLOB_FLAG_MAPPABLE | BLOB_FLAG_SHAREABLE,
            blob_id: 42,
            size: 4096,
        };
        let n = encode_resource_create_blob(&spec, &[MemEntry { addr: 0x1000_0000, length: 4096 }], &mut blob_wire).unwrap();
        assert_eq!(n, RESOURCE_CREATE_BLOB_HDR_LEN + MEM_ENTRY_LEN);
        assert_eq!(get_u32(&blob_wire, 0), CMD_RESOURCE_CREATE_BLOB);
        assert_eq!(get_u64(&blob_wire, CTRL_HDR_LEN + 16), 42);
    }

    #[test]
    fn attack_hostile_gpu_client_oom_isolation_and_live_cap_revoke() {
        let mut st = venus_state();
        // Root (delegation 0 = compositor) creates a Venus context and a buffer.
        let comp_ctx = st.create_context(0, CAPSET_VENUS).unwrap();
        let comp_res = st.alloc_resource(0, comp_ctx, 4 * 1024 * 1024, 1, BLOB_MEM_HOST3D, BLOB_FLAG_MAPPABLE, 1280, 720, 5120, 1).unwrap();
        let (_comp_shm, _comp_len, _) = st.map_host_blob(0, comp_res).unwrap();

        // Untrusted app gets an 8 MiB delegated GPU budget.
        let hostile_del = st.create_delegation(0, 8 * 1024 * 1024).unwrap();
        // Attack 1: hostile client cannot re-delegate.
        assert_eq!(st.create_delegation(hostile_del, 4096), Err(Gpu3dError::Refused));

        let hostile_ctx = st.create_context(hostile_del, CAPSET_VENUS).unwrap();
        // Attack 2: hostile client cannot access or destroy compositor's un-exported buffer or context.
        assert_eq!(st.check_resource_access(hostile_del, comp_res, true).err(), Some(Gpu3dError::Refused));
        assert_eq!(st.destroy_resource(hostile_del, comp_res).err(), Some(Gpu3dError::Refused));
        assert_eq!(st.destroy_context(hostile_del, comp_ctx).err(), Some(Gpu3dError::Refused));

        // Attack 3: hostile client tries to blow its 8 MiB budget -> OOM before hardware touch.
        let h_res1 =
            st.alloc_resource(hostile_del, hostile_ctx, 6 * 1024 * 1024, 10, BLOB_MEM_HOST3D, BLOB_FLAG_MAPPABLE, 0, 0, 0, 0).unwrap();
        let (_h_shm, _h_len, _) = st.map_host_blob(hostile_del, h_res1).unwrap();
        assert_eq!(
            st.alloc_resource(hostile_del, hostile_ctx, 4 * 1024 * 1024, 11, BLOB_MEM_HOST3D, 0, 0, 0, 0, 0),
            Err(Gpu3dError::OutOfMemory)
        );

        // Attack 4: hostile malformed SUBMIT_3D (zero len, oversized, unaligned, out-of-bounds).
        assert_eq!(st.validate_submit_3d(hostile_del, hostile_ctx, 0, 0, 4096, 0), Err(Gpu3dError::InvalidArg));
        assert_eq!(st.validate_submit_3d(hostile_del, hostile_ctx, 0, 3, 4096, 0), Err(Gpu3dError::InvalidArg));
        assert_eq!(st.validate_submit_3d(hostile_del, hostile_ctx, 0, MAX_SUBMIT_3D_BYTES + 4, 1 << 20, 0), Err(Gpu3dError::InvalidArg));
        assert_eq!(st.validate_submit_3d(hostile_del, hostile_ctx, 4092, 8, 4096, 0), Err(Gpu3dError::InvalidArg));

        // Hostile client submits a valid command with a pending fence.
        let (f_id, f_seq) = st.alloc_fence(hostile_del, hostile_ctx, 0).unwrap();
        assert_eq!(st.fence_status(hostile_del, f_id).unwrap(), (f_seq, 0, false));

        // Attack 5: live CapRevoke under load tears down ONLY hostile_del and preserves compositor!
        let plan = st.revoke_delegation(hostile_del);
        assert_eq!(plan.unmap_res_ids, alloc::vec![h_res1]);
        assert_eq!(plan.unmap_shm_ranges.len(), 1);
        assert_eq!(plan.unref_res_ids, alloc::vec![h_res1]);
        assert_eq!(plan.destroy_ctx_ids, alloc::vec![hostile_ctx]);
        assert_eq!(plan.cancelled_fence_ids, alloc::vec![f_id]);
        assert_eq!(st.mem_used(hostile_del), 0);
        assert_eq!(st.active_context_count(hostile_del), 0);

        // Post-revocation calls from hostile client are refused immediately.
        assert_eq!(st.create_context(hostile_del, CAPSET_VENUS), Err(Gpu3dError::Refused));
        assert_eq!(st.fence_status(hostile_del, f_id), Err(Gpu3dError::Refused));

        // Compositor's context and buffer remain 100% healthy and untouched!
        assert!(st.check_context(0, comp_ctx).is_ok());
        assert!(st.check_resource_access(0, comp_res, false).is_ok());
        assert_eq!(st.mem_used(0), 4 * 1024 * 1024);
    }

    #[test]
    fn exported_gpu_buffer_attaches_to_compositor_context() {
        let mut st = venus_state();
        let comp_ctx = st.create_context(0, CAPSET_VENUS).unwrap();
        let app_del = st.create_delegation(0, 16 * 1024 * 1024).unwrap();
        let app_ctx = st.create_context(app_del, CAPSET_VENUS).unwrap();
        let buf = st.alloc_resource(app_del, app_ctx, 1280 * 720 * 4, 7, BLOB_MEM_HOST3D_GUEST, BLOB_FLAG_SHAREABLE, 0, 0, 0, 0).unwrap();
        // Before export, compositor cannot attach it.
        assert_eq!(st.attach_resource_to_ctx(0, comp_ctx, buf), Err(Gpu3dError::Refused));
        // After export with valid geometry, compositor attaches it cleanly!
        st.export_resource(app_del, buf, 1280, 720, 1280 * 4, 1).unwrap();
        assert_eq!(st.attach_resource_to_ctx(0, comp_ctx, buf), Ok(true));
        // Hardware fence completion advances completed_fences cleanly.
        let (f1, s1) = st.alloc_fence(app_del, app_ctx, 1).unwrap();
        let (f2, s2) = st.alloc_fence(app_del, app_ctx, 1).unwrap();
        assert_eq!(st.complete_fence(app_ctx, 1, s2), alloc::vec![f1, f2]);
        assert_eq!(st.fence_status(app_del, f1).unwrap(), (s1, 1, true));
    }

    #[test]
    fn edid_preferred_mode_parses_1080p60() {
        let mut edid = [0u8; 128];
        edid[0..8].copy_from_slice(&[0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
        // 1920x1080 @ 60 Hz: pixel clock 148.50 MHz (14850 * 10kHz), h_blank=280, v_blank=45.
        edid[54..56].copy_from_slice(&14850u16.to_le_bytes());
        edid[56] = (1920 & 0xFF) as u8;
        edid[57] = (280 & 0xFF) as u8;
        edid[58] = (((1920 >> 8) & 0xF) << 4 | ((280 >> 8) & 0xF)) as u8;
        edid[59] = (1080 & 0xFF) as u8;
        edid[60] = (45 & 0xFF) as u8;
        edid[61] = (((1080u16 >> 8) & 0xF) << 4) as u8;
        let sum = edid[..127].iter().fold(0u8, |a, &b| a.wrapping_add(b));
        edid[127] = 0u8.wrapping_sub(sum);
        assert_eq!(parse_edid_preferred_mode(&edid), Some((1920, 1080, 60_000)));
    }
}
