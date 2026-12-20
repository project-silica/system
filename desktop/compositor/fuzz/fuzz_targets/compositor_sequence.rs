//! Coverage-guided state-machine sequence fuzzer driving the shared `compositor::dst`
//! model harness (`DstOp` + `assert_invariants`). Verifies window lifecycle phases,
//! grab exclusivity, popup parent/lock invariants, pushed a11y splicing, material regions,
//! and `frame_done` delivery across arbitrary hostile operation sequences.
#![no_main]

use compositor::dst::{DstOp, Rng, step};
use compositor::{CompositorCore, OutputGeometry};
use libfuzzer_sys::fuzz_target;

struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn next_u8(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }

    fn u16(&mut self) -> u16 {
        let lo = self.next_u8().unwrap_or(0);
        let hi = self.next_u8().unwrap_or(0);
        u16::from_le_bytes([lo, hi])
    }

    fn i16(&mut self) -> i16 {
        self.u16() as i16
    }
}

fuzz_target!(|data: &[u8]| {
    let mut b = Bytes(data);
    let mut core = CompositorCore::new();
    core.set_outputs(vec![OutputGeometry {
        id: 0,
        x: 0,
        y: 0,
        width: 240,
        height: 160,
        refresh_mhz: 60_000,
        primary: true,
        scale_pct: 100,
    }]);
    let mut fb = Vec::new();
    let mut step_idx = 0u64;

    // Decode direct byte-driven ops (bounded to 96 steps per input so libFuzzer stays fast).
    while step_idx < 96 {
        let Some(tag) = b.next_u8() else {
            break;
        };
        let op = match tag % 19 {
            0 => DstOp::CreateWindow {
                role_idx: b.next_u8().unwrap_or(0) % 4,
                app_idx: b.next_u8().unwrap_or(0) % 5,
                w: b.u16(),
                h: b.u16(),
                min_w: b.u16(),
                min_h: b.u16(),
            },
            1 => DstOp::CreatePanel {
                anchor_idx: b.next_u8().unwrap_or(0) % 5,
                exclusive: b.next_u8().unwrap_or(0),
                w: b.u16(),
                h: b.u16(),
            },
            2 => {
                let parent_pick = b.next_u8().unwrap_or(0);
                let ax = b.i16();
                let ay = b.i16();
                let w = b.u16();
                let h = b.u16();
                let flags = b.next_u8().unwrap_or(0);
                DstOp::CreatePopup {
                    parent_pick,
                    ax,
                    ay,
                    w,
                    h,
                    grab: (flags & 1) == 0,
                    activate: (flags & 2) == 0,
                }
            }
            3 => DstOp::AckConfigure {
                win_pick: b.next_u8().unwrap_or(0),
                serial_mode: b.next_u8().unwrap_or(0) % 4,
            },
            4 => DstOp::Attach {
                win_pick: b.next_u8().unwrap_or(0),
                match_acked: (b.next_u8().unwrap_or(0) & 1) == 0,
                w: b.u16(),
                h: b.u16(),
            },
            5 => DstOp::Present {
                win_pick: b.next_u8().unwrap_or(0),
                stale: (b.next_u8().unwrap_or(0) & 1) != 0,
                with_frame_done: (b.next_u8().unwrap_or(0) & 2) != 0,
            },
            6 => DstOp::SetRegions { win_pick: b.next_u8().unwrap_or(0), mask: b.next_u8().unwrap_or(0) },
            7 => DstOp::PushA11y { win_pick: b.next_u8().unwrap_or(0), count: b.next_u8().unwrap_or(0) % 8 },
            8 => DstOp::A11yPerform { win_pick: b.next_u8().unwrap_or(0) },
            9 => DstOp::RequestAction {
                win_pick: b.next_u8().unwrap_or(0),
                tile_idx: b.next_u8().unwrap_or(0) % 6,
                close: (b.next_u8().unwrap_or(0) & 1) != 0,
            },
            10 => DstOp::PointerMove { x: b.i16(), y: b.i16() },
            11 => DstOp::PointerButton {
                button: 1 + (b.next_u8().unwrap_or(0) % 4),
                pressed: (b.next_u8().unwrap_or(0) & 1) == 0,
            },
            12 => DstOp::Key {
                key_idx: b.next_u8().unwrap_or(0) % 8,
                pressed: (b.next_u8().unwrap_or(0) & 1) == 0,
            },
            13 => DstOp::SetTheme { dark: (b.next_u8().unwrap_or(0) & 1) != 0 },
            14 => DstOp::SetAccent { accent: b.next_u8().unwrap_or(0) },
            15 => DstOp::SetLocked { locked: (b.next_u8().unwrap_or(0) & 1) != 0 },
            16 => DstOp::OutputResize {
                w: 120 + (b.next_u8().unwrap_or(0) as u16),
                h: 96 + (b.next_u8().unwrap_or(0) as u16),
                scale_pct: if (b.next_u8().unwrap_or(0) & 1) == 0 { 100 } else { 200 },
            },
            17 => DstOp::RemoveWindow { win_pick: b.next_u8().unwrap_or(0) },
            _ => DstOp::Compose,
        };
        step(&mut core, &mut fb, op, step_idx);
        step_idx += 1;
    }

    // If the input was short (e.g. a seed), run a short PRNG tail seeded from it, then compose.
    if step_idx < 8 && !data.is_empty() {
        let mut seed = 0u64;
        for &byte in data {
            seed = seed.rotate_left(7) ^ u64::from(byte);
        }
        let mut rng = Rng::new(seed);
        for _ in 0..16 {
            let op = DstOp::random(&mut rng);
            step(&mut core, &mut fb, op, step_idx);
            step_idx += 1;
        }
    }
    step(&mut core, &mut fb, DstOp::Compose, step_idx);
});
