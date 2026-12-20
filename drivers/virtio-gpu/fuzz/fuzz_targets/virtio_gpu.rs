//! Any bytes from a hostile Virtio-GPU device or untrusted display client:
//! `decode_nodata_resp`, `decode_display_info`, `OutputTable::from_display_info`,
//! `validate_present`, `can_zero_copy_present`, `build_zero_copy_entries`,
//! `validate_cursor`, `split_row_across_chunks`, and `PresentPool` never panic
//! and enforce strict protocol/geometry invariants.
#![no_main]

use libfuzzer_sys::fuzz_target;
use virtio_gpu::{
    CURSOR_HEIGHT, CURSOR_WIDTH, CursorPos, GpuRect, MAX_DIM, MAX_OUTPUTS, MemEntry, OutputTable, PRESENT_SLOTS,
    PresentPool, RESP_OK_DISPLAY_INFO, RESP_OK_NODATA, TokenMatch, backing_bytes, build_zero_copy_entries,
    can_zero_copy_present, decode_display_info, decode_nodata_resp, encode_move_cursor,
    encode_resource_attach_backing, encode_transfer_to_host_2d, encode_update_cursor, present_slot_offsets,
    rgba_to_bgra_u32, split_row_across_chunks, transfer_offset, validate_cursor, validate_present,
};

fn rd_u32(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

fn rd_u64(data: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
        data[off + 4],
        data[off + 5],
        data[off + 6],
        data[off + 7],
    ])
}

fuzz_target!(|data: &[u8]| {
    // 1. Untrusted controlq RESP_OK_NODATA decoding.
    if let Ok(hdr) = decode_nodata_resp(data) {
        assert_eq!(hdr.kind, RESP_OK_NODATA);
    }

    // 2. Untrusted RESP_OK_DISPLAY_INFO decoding & OutputTable layout invariants.
    if let Ok(info) = decode_display_info(data) {
        assert_eq!(info.hdr.kind, RESP_OK_DISPLAY_INFO);
        let num_scanouts = if data.len() > 408 { u32::from(data[408]) } else { 16 };
        if let Ok(table) = OutputTable::from_display_info(&info, num_scanouts) {
            assert!((1..=MAX_OUTPUTS).contains(&table.len()));
            for out in table.iter() {
                assert!((1..=MAX_DIM).contains(&out.width));
                assert!((1..=MAX_DIM).contains(&out.height));
                assert!(out.backing_bytes().is_some());
                assert!(out.x >= 0 && out.y >= 0);
            }
        }
    }

    // 3. Untrusted geometry, rect clipping, zero-copy backing, and transfer offset checks.
    if data.len() >= 48 {
        let mode_w = rd_u32(data, 0);
        let mode_h = rd_u32(data, 4);
        let rect = GpuRect {
            x: rd_u32(data, 8),
            y: rd_u32(data, 12),
            width: rd_u32(data, 16),
            height: rd_u32(data, 20),
        };
        let offset = rd_u64(data, 24);
        let stride = rd_u32(data, 32);
        let frame_len = rd_u64(data, 36);
        let dma_addr = rd_u64(data, 40);

        if let Ok(non_empty) = validate_present(mode_w, mode_h, rect, offset, stride, frame_len) {
            if non_empty {
                assert!(u64::from(rect.x) + u64::from(rect.width) <= u64::from(mode_w));
                assert!(u64::from(rect.y) + u64::from(rect.height) <= u64::from(mode_h));
                if let Some(off) = transfer_offset(rect, mode_w) {
                    let _ = encode_transfer_to_host_2d(rect, off, 1);
                }
            }
        }

        let attached_len = (frame_len as usize).min(1 << 30);
        let _ = can_zero_copy_present(mode_w, rect, offset, stride, attached_len);

        if let Some(scanout_bytes) = backing_bytes(mode_w, mode_h) {
            let mut entries = [MemEntry::default(); 8];
            if let Ok((count, total)) = build_zero_copy_entries(dma_addr, attached_len, scanout_bytes, &mut entries) {
                assert!(count >= 1 && count <= entries.len());
                assert!(total >= scanout_bytes);
                let mut wire = [0u8; 256];
                let n = encode_resource_attach_backing(1, &entries[..count], &mut wire).unwrap();
                assert_eq!(n, 32 + count * 16);
            }
        }

        // 4. Cursor validation & encoding bounds.
        let cx = rd_u32(data, 8) as i32;
        let cy = rd_u32(data, 12) as i32;
        let hx = rd_u32(data, 16);
        let hy = rd_u32(data, 20);
        let flags = data[44];
        if let Ok(_) = validate_cursor(
            mode_w.min(MAX_DIM),
            mode_h.min(MAX_DIM),
            cx,
            cy,
            hx,
            hy,
            flags & 1 != 0,
            flags & 2 != 0,
            hx & 63,
            hy & 63,
        ) {
            assert!(hx < CURSOR_WIDTH && hy < CURSOR_HEIGHT);
            let pos = CursorPos { scanout_id: u32::from(flags >> 4), x: cx, y: cy };
            let _ = encode_update_cursor(pos, 100, hx, hy);
            let _ = encode_move_cursor(pos, 100, hx, hy);
        }
        let _ = rgba_to_bgra_u32([data[0], data[1], data[2], data[3]]);

        // 5. Fallback chunk row splitter bounds.
        let chunks = [4096usize, 8192usize, 4096usize];
        let _ = split_row_across_chunks(
            &chunks,
            (rd_u32(data, 8) as usize) & 0xFFFF,
            (rd_u32(data, 12) as usize) & 0xFFFF,
            rd_u32(data, 16) & 0xFFF,
            |idx, local, _, px| {
                assert!(idx < chunks.len());
                assert!(local + (px as usize) * 4 <= chunks[idx]);
            },
        );
    }

    // 6. Multi-slot async PresentPool state-machine invariants.
    let mut pool: PresentPool<u8> = PresentPool::new();
    let mut next_tok = 1u64;
    for &b in data.iter().take(64) {
        if b & 1 == 0 {
            let out = u32::from((b >> 1) & 3);
            let t1 = next_tok;
            let t2 = next_tok + 1;
            next_tok += 2;
            if let Some(slot) = pool.alloc(out, t1, t2, next_tok * 10, b) {
                assert!(slot < PRESENT_SLOTS);
                assert!(present_slot_offsets(slot).is_some());
            }
        } else {
            let tok = u64::from(b >> 1) + 1;
            match pool.complete_token(tok, 24) {
                TokenMatch::Unknown => {}
                TokenMatch::Partial { slot_idx } => assert!(slot_idx < PRESENT_SLOTS),
                TokenMatch::Finished(c) => assert!(c.slot_idx < PRESENT_SLOTS),
            }
        }
        assert!(pool.active_count() <= PRESENT_SLOTS);
        assert_eq!(pool.oldest_submitted_at().is_some(), !pool.is_empty());
    }

    // 7. Untrusted Virtio-GPU 3D / Venus / Blob / EDID wire decoders & ShmAllocator.
    {
        use virtio_gpu::gpu3d::{
            self, BLOB_FLAG_MAPPABLE, BLOB_FLAG_SHAREABLE, BLOB_MEM_GUEST, BLOB_MEM_HOST3D, BLOB_MEM_HOST3D_GUEST,
            BlobCreateSpec, Box3d, CAPSET_VENUS, CapsetInfoDesc, Gpu3dState, MAX_CAPSET_BYTES, Resource3dSpec,
            ScanoutBlobSpec, ShmAllocator,
        };
        let _ = gpu3d::decode_capset_info(data);
        let _ = gpu3d::decode_capset(data, MAX_CAPSET_BYTES);
        let _ = gpu3d::decode_edid(data);
        let _ = gpu3d::parse_edid_preferred_mode(data);
        let _ = gpu3d::decode_map_info(data);

        if data.len() >= 32 {
            let mut wire = [0u8; 256];
            let bspec = BlobCreateSpec {
                ctx_id: rd_u32(data, 0),
                resource_id: rd_u32(data, 4),
                blob_mem: rd_u32(data, 8),
                blob_flags: rd_u32(data, 12),
                blob_id: rd_u64(data, 16),
                size: rd_u64(data, 24),
            };
            let _ = gpu3d::encode_resource_create_blob(&bspec, &[MemEntry { addr: 0x1000, length: 4096 }], &mut wire);
            let _ = gpu3d::encode_get_capset_info(bspec.blob_mem);
            let _ = gpu3d::encode_get_capset(CAPSET_VENUS, bspec.blob_flags);
            let _ = gpu3d::encode_get_edid(bspec.ctx_id & 15);
            let _ = gpu3d::encode_ctx_create(bspec.ctx_id, CAPSET_VENUS, true, "fuzz-ctx");
            let _ = gpu3d::encode_ctx_attach_resource(bspec.ctx_id, bspec.resource_id);
            let _ = gpu3d::encode_ctx_detach_resource(bspec.ctx_id, bspec.resource_id);
            let _ = gpu3d::encode_ctx_destroy(bspec.ctx_id);
            let _ = gpu3d::encode_resource_map_blob(bspec.resource_id, bspec.blob_id);
            let _ = gpu3d::encode_resource_unmap_blob(bspec.resource_id);
            let _ = gpu3d::encode_submit_3d_hdr(bspec.ctx_id, rd_u32(data, 8), Some(bspec.blob_id), data[0]);
            let _ = gpu3d::encode_transfer_3d(
                data[0] & 1 != 0,
                bspec.ctx_id,
                bspec.resource_id,
                Box3d { x: 0, y: 0, z: 0, w: 16, h: 16, d: 1 },
                bspec.size,
                0,
                64,
                0,
            );
            let _ = gpu3d::encode_resource_create_3d(&Resource3dSpec {
                resource_id: bspec.resource_id,
                target: 2,
                format: 1,
                bind: 1,
                width: 64,
                height: 64,
                depth: 1,
                array_size: 1,
                last_level: 0,
                nr_samples: 0,
                flags: 0,
            });
            let _ = gpu3d::encode_set_scanout_blob(&ScanoutBlobSpec {
                rect: GpuRect { x: 0, y: 0, width: 64, height: 64 },
                scanout_id: 0,
                resource_id: bspec.resource_id,
                width: 64,
                height: 64,
                format: 1,
                strides: [256, 0, 0, 0],
                offsets: [0; 4],
            });
        }

        // Fuzz ShmAllocator fragmentation & coalescing invariants.
        let mut shm = ShmAllocator::new(1024 * 1024, 4096);
        let mut live_offs = Vec::new();
        for &b in data.iter().take(32) {
            if b & 1 == 0 {
                let sz = u64::from((b >> 1).max(1)) * 4096;
                if let Some((off, len)) = shm.alloc(sz) {
                    assert!(off % 4096 == 0 && off + len <= 1024 * 1024);
                    live_offs.push(off);
                }
            } else if !live_offs.is_empty() {
                let idx = (b as usize >> 1) % live_offs.len();
                let off = live_offs.swap_remove(idx);
                assert!(shm.free(off));
            }
        }

        // Fuzz Gpu3dState hostile client sequences, isolation, budgets & live CapRevoke.
        let mut st = Gpu3dState::new(
            true,
            true,
            true,
            true,
            4096,
            16 * 1024 * 1024,
            vec![CapsetInfoDesc { capset_id: CAPSET_VENUS, max_version: 0, max_size: 256 }],
        );
        let comp_ctx = st.create_context(0, CAPSET_VENUS).unwrap();
        let comp_res = st
            .alloc_resource(0, comp_ctx, 4096, 1, BLOB_MEM_HOST3D, BLOB_FLAG_MAPPABLE, 64, 16, 256, 1)
            .unwrap();
        let d1 = st.create_delegation(0, 2 * 1024 * 1024).unwrap();
        let d2 = st.create_delegation(0, 2 * 1024 * 1024).unwrap();
        let mut ctxs = Vec::new();
        let mut ress = Vec::new();
        let mut fences = Vec::new();
        for chunk in data.chunks(4).take(48) {
            let op = chunk[0] & 7;
            let del = if chunk[0] & 8 == 0 { d1 } else { d2 };
            let a = u32::from(chunk.get(1).copied().unwrap_or(0));
            let b = u32::from(chunk.get(2).copied().unwrap_or(0));
            let c = chunk.get(3).copied().unwrap_or(0);
            match op {
                0 => {
                    if let Ok(cid) = st.create_context(del, if c & 1 == 0 { CAPSET_VENUS } else { a }) {
                        ctxs.push(cid);
                    }
                }
                1 if !ctxs.is_empty() => {
                    let cid = ctxs[(a as usize) % ctxs.len()];
                    let bm = match c % 3 {
                        0 => BLOB_MEM_GUEST,
                        1 => BLOB_MEM_HOST3D,
                        _ => BLOB_MEM_HOST3D_GUEST,
                    };
                    let sz = u64::from(b.max(1)) * 4096;
                    if let Ok(rid) = st.alloc_resource(del, cid, sz, u64::from(a), bm, BLOB_FLAG_MAPPABLE | BLOB_FLAG_SHAREABLE, 0, 0, 0, 0) {
                        ress.push(rid);
                    }
                }
                2 if !ress.is_empty() => {
                    let rid = ress[(a as usize) % ress.len()];
                    let _ = st.export_resource(del, rid, (b & 63).max(1), 16, ((b & 63).max(1)) * 4, 1);
                }
                3 if !ctxs.is_empty() && !ress.is_empty() => {
                    let cid = ctxs[(a as usize) % ctxs.len()];
                    let rid = ress[(b as usize) % ress.len()];
                    let _ = st.attach_resource_to_ctx(del, cid, rid);
                }
                4 if !ctxs.is_empty() => {
                    let cid = ctxs[(a as usize) % ctxs.len()];
                    let _ = st.validate_submit_3d(del, cid, b * 4, (u32::from(c) + 1) * 4, 65536, c & 63);
                    if let Ok(seq) = st.alloc_fence(del, cid, c & 63) {
                        fences.push((cid, c & 63, seq));
                    }
                }
                5 if !fences.is_empty() => {
                    let (cid, ridx, seq) = fences[(a as usize) % fences.len()];
                    let _ = st.complete_fence(cid, ridx, seq, c & 1 == 0);
                    let _ = st.fence_status(seq);
                    if b & 1 != 0 {
                        let _ = st.destroy_fence(seq);
                    }
                }
                6 if !ress.is_empty() => {
                    let rid = ress[(a as usize) % ress.len()];
                    let _ = st.resource(rid);
                    let _ = st.resource_of(u64::from(rid));
                    if st.map_host_blob(del, rid).is_ok() {
                        st.set_resource_map_cache(rid, u32::from(c & 3));
                    }
                    let _ = st.unmap_host_blob(del, rid);
                    if b & 3 == 1 {
                        let _ = st.destroy_resource(del, rid);
                    } else if b & 3 == 2 {
                        st.rollback_resource(rid);
                    }
                }
                _ => {
                    if !ctxs.is_empty() && !ress.is_empty() && (c & 3 == 1) {
                        let cid = ctxs[(a as usize) % ctxs.len()];
                        let rid = ress[(b as usize) % ress.len()];
                        let _ = st.context_of(u64::from(cid));
                        st.detach_resource_from_ctx(cid, rid);
                    } else if !ctxs.is_empty() && (c & 3 == 2) {
                        let cid = ctxs[(a as usize) % ctxs.len()];
                        let _ = st.destroy_context(del, cid);
                    } else {
                        let _ = st.revoke_delegation(del);
                    }
                    let _ = st.mem_used(del);
                    let _ = st.active_context_count(del);
                }
            }
            // Invariant: compositor's root context & buffer are NEVER disrupted by untrusted clients.
            assert!(st.check_context(0, comp_ctx).is_ok());
            assert!(st.check_resource_access(0, comp_res, false).is_ok());
        }
    }
});
