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
            let _ = encode_move_cursor(pos);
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
});
