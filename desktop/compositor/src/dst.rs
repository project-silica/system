//! Seeded deterministic simulation testing (DST) model harness for [`CompositorCore`].
//!
//! Shared between host `cargo test` (`dst_compositor_sequence_invariants`) and the
//! `compositor_sequence` libFuzzer target. Drives randomized sequences of window creation,
//! panels, popups, configure/ack/attach/present, regions, pushed a11y, tiling, resize,
//! pointer/keyboard input, lock/unlock, theme/accent, output resize, and sudden client death,
//! asserting every structural and liveness invariant after every single step.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use silica_protocols::ui::a11y::Action as A11yAction;
use silica_protocols::ui::compositor::{Anchor, SurfaceRole};
use silica_protocols::ui::surface::Tile;
use silica_ui::a11y::{A11yNode, ACTION_ACTIVATE, Role as A11yRole};
use silica_ui::gamma::Rect;
use silica_ui::tokens::{MaterialKind, ThemeKind};

use crate::input::Grab;
use crate::layout::OutputGeometry;
use crate::window::MaterialRegionSpec;
use crate::{CompositorCore, hid};

/// Deterministic SplitMix64 PRNG for reproducible host DST runs.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    pub const fn new(seed: u64) -> Self {
        Self(seed.wrapping_add(0x9E37_79B9_7F4A_7C15))
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn range(&mut self, bound: usize) -> usize {
        if bound == 0 { 0 } else { (self.next_u64() as usize) % bound }
    }
}

/// One deterministic transition step driven into [`CompositorCore`].
#[derive(Clone, Copy, Debug)]
pub enum DstOp {
    CreateWindow { role_idx: u8, app_idx: u8, w: u16, h: u16, min_w: u16, min_h: u16 },
    CreatePanel { anchor_idx: u8, exclusive: u8, w: u16, h: u16 },
    CreatePopup { parent_pick: u8, ax: i16, ay: i16, w: u16, h: u16, grab: bool, activate: bool },
    AckConfigure { win_pick: u8, serial_mode: u8 },
    Attach { win_pick: u8, match_acked: bool, w: u16, h: u16 },
    Present { win_pick: u8, stale: bool, with_frame_done: bool },
    SetRegions { win_pick: u8, mask: u8 },
    PushA11y { win_pick: u8, count: u8 },
    A11yPerform { win_pick: u8 },
    RequestAction { win_pick: u8, tile_idx: u8, close: bool },
    PointerMove { x: i16, y: i16 },
    PointerButton { button: u8, pressed: bool },
    Key { key_idx: u8, pressed: bool },
    SetTheme { dark: bool },
    SetAccent { accent: u8 },
    SetLocked { locked: bool },
    OutputResize { w: u16, h: u16, scale_pct: u16 },
    RemoveWindow { win_pick: u8 },
    Compose,
}

impl DstOp {
    /// Generate a random [`DstOp`] from `rng` (weighted toward realistic multi-window workflows).
    pub fn random(rng: &mut Rng) -> Self {
        match rng.range(38) {
            0 | 1 => Self::CreateWindow {
                role_idx: (rng.next_u64() % 4) as u8,
                app_idx: (rng.next_u64() % 5) as u8,
                w: 80 + (rng.next_u64() % 140) as u16,
                h: 60 + (rng.next_u64() % 90) as u16,
                min_w: (rng.next_u64() % 60) as u16,
                min_h: (rng.next_u64() % 40) as u16,
            },
            2 | 3 => Self::CreatePanel {
                anchor_idx: (rng.next_u64() % 5) as u8,
                exclusive: (rng.next_u64() % 32) as u8,
                w: 80 + (rng.next_u64() % 120) as u16,
                h: 20 + (rng.next_u64() % 20) as u16,
            },
            4 | 5 => Self::CreatePopup {
                parent_pick: rng.next_u64() as u8,
                ax: (rng.next_u64() % 80) as i16,
                ay: (rng.next_u64() % 60) as i16,
                w: 40 + (rng.next_u64() % 60) as u16,
                h: 30 + (rng.next_u64() % 50) as u16,
                grab: (rng.next_u64() & 1) == 0,
                activate: (rng.next_u64() & 1) == 0,
            },
            6 | 7 => Self::AckConfigure { win_pick: rng.next_u64() as u8, serial_mode: (rng.next_u64() % 4) as u8 },
            8 | 9 => Self::Attach {
                win_pick: rng.next_u64() as u8,
                match_acked: !rng.next_u64().is_multiple_of(4),
                w: 60 + (rng.next_u64() % 100) as u16,
                h: 40 + (rng.next_u64() % 80) as u16,
            },
            10 | 11 => Self::Present {
                win_pick: rng.next_u64() as u8,
                stale: rng.next_u64().is_multiple_of(5),
                with_frame_done: rng.next_u64().is_multiple_of(2),
            },
            12 | 13 => Self::SetRegions { win_pick: rng.next_u64() as u8, mask: rng.next_u64() as u8 },
            14 | 15 => Self::PushA11y { win_pick: rng.next_u64() as u8, count: (rng.next_u64() % 6) as u8 },
            16 | 17 => Self::A11yPerform { win_pick: rng.next_u64() as u8 },
            18 | 19 => Self::RequestAction {
                win_pick: rng.next_u64() as u8,
                tile_idx: (rng.next_u64() % 6) as u8,
                close: rng.next_u64().is_multiple_of(8),
            },
            20 | 21 => Self::PointerMove { x: (rng.next_u64() % 260) as i16 - 10, y: (rng.next_u64() % 180) as i16 - 10 },
            22 | 23 => Self::PointerButton { button: 1 + (rng.next_u64() % 3) as u8, pressed: (rng.next_u64() & 1) == 0 },
            24 | 25 => Self::Key { key_idx: (rng.next_u64() % 8) as u8, pressed: (rng.next_u64() & 1) == 0 },
            26 | 27 => Self::SetTheme { dark: (rng.next_u64() & 1) == 0 },
            28 | 29 => Self::SetAccent { accent: (rng.next_u64() % 8) as u8 },
            30 | 31 => Self::SetLocked { locked: rng.next_u64().is_multiple_of(6) },
            32 | 33 => Self::OutputResize {
                w: if (rng.next_u64() & 1) == 0 { 240 } else { 200 },
                h: if (rng.next_u64() & 1) == 0 { 160 } else { 140 },
                scale_pct: if (rng.next_u64() & 1) == 0 { 100 } else { 200 },
            },
            34 | 35 => Self::RemoveWindow { win_pick: rng.next_u64() as u8 },
            _ => Self::Compose,
        }
    }
}

/// Assert every structural, grab, focus, buffer, popup, and lifecycle invariant of [`CompositorCore`].
pub fn assert_invariants(core: &CompositorCore) {
    let windows = core.windows();

    // 1. Every live window has consistent phase/visibility and is never Dead.
    for w in windows {
        assert!(!w.phase.is_dead(), "dead window {} remained in active window list", w.id);
        assert_eq!(
            w.phase.is_mapped(),
            w.visible && w.tile != Tile::Minimized,
            "window {} phase {:?} inconsistent with visible={} tile={:?}",
            w.id,
            w.phase,
            w.visible,
            w.tile
        );
        if w.width > 0 || w.height > 0 {
            assert!(w.acked_size.is_some(), "window {} attached buffer without acked_size", w.id);
        }
    }

    // 2. Focus is unique and always on a valid, non-minimized window (Login only when locked).
    let focused: Vec<_> = windows.iter().filter(|w| w.focused).collect();
    assert!(focused.len() <= 1, "multiple focused windows: {:?}", focused.iter().map(|w| w.id).collect::<Vec<_>>());
    if let Some(fw) = focused.first() {
        assert_ne!(fw.tile, Tile::Minimized, "minimized window {} must not hold focus", fw.id);
        let login = fw.role == SurfaceRole::Login;
        assert_eq!(login, core.is_locked(), "window {} (login: {login}) holds focus, locked: {}", fw.id, core.is_locked());
    }

    // 3. No grab names a removed/missing window; popup grab entries are live Popups.
    match core.active_grab() {
        Grab::None => {}
        Grab::Move { window_id, .. } | Grab::Resize { window_id, .. } | Grab::Implicit { window_id, .. } => {
            assert!(windows.iter().any(|w| w.id == *window_id), "grab {:?} names missing window {window_id}", core.active_grab());
        }
        Grab::Popup { stack, pressed_target } => {
            assert!(!stack.is_empty(), "empty Grab::Popup must collapse to Grab::None");
            for &pid in stack {
                let Some(pw) = windows.iter().find(|w| w.id == pid) else {
                    panic!("Grab::Popup names missing popup {pid}");
                };
                assert_eq!(pw.role, SurfaceRole::Popup, "Grab::Popup entry {pid} is not a Popup");
            }
            if let Some((pid, _)) = pressed_target {
                assert!(stack.contains(pid), "Grab::Popup pressed_target {pid} is not in stack");
            }
        }
    }

    // 4. Popups always have an existing parent and never survive lock.
    for w in windows {
        if w.role == SurfaceRole::Popup {
            assert!(!core.is_locked(), "popup {} survived lock screen", w.id);
            let parent_id = w.popup.expect("Popup missing PopupConfig").parent_id;
            assert!(windows.iter().any(|p| p.id == parent_id), "orphan popup {} missing parent {parent_id}", w.id);
        }
    }

    // 5. Hover target always names an existing window if set.
    if let Some(hid_id) = core.hovered_window_id() {
        assert!(windows.iter().any(|w| w.id == hid_id), "hovered_surface names missing window {hid_id}");
    }
}

/// Execute one [`DstOp`] on `core` using a bounded host framebuffer `fb`, then check all invariants.
pub fn step(core: &mut CompositorCore, fb: &mut Vec<u32>, op: DstOp, step_idx: u64) {
    let apps = ["terminal", "files", "settings", "text", "browser"];
    let pick_id = |core: &CompositorCore, pick: u8| -> Option<u32> {
        let ws = core.windows();
        if ws.is_empty() { None } else { Some(ws[(pick as usize) % ws.len()].id) }
    };

    match op {
        DstOp::CreateWindow { role_idx, app_idx, w, h, min_w, min_h } => {
            let role = match role_idx {
                0 => SurfaceRole::Normal,
                1 => SurfaceRole::Dialog,
                2 => SurfaceRole::Overlay,
                _ => SurfaceRole::Login,
            };
            let app = apps[(app_idx as usize) % apps.len()];
            let _ = core.create_window("win", app, role, w as u32, h as u32, min_w as u32, min_h as u32);
        }
        DstOp::CreatePanel { anchor_idx, exclusive, w, h } => {
            let anchor = match anchor_idx {
                1 => Anchor::Top,
                2 => Anchor::Bottom,
                3 => Anchor::Left,
                4 => Anchor::Right,
                _ => Anchor::None,
            };
            let _ = core.create_panel(anchor, exclusive as u32, w as u32, h as u32);
        }
        DstOp::CreatePopup { parent_pick, ax, ay, w, h, grab, activate } => {
            if let Some(pid) = pick_id(core, parent_pick) {
                let _ = core.create_popup_v2(pid, ax as i32, ay as i32, 16, 16, w as u32, h as u32, grab, activate);
            }
        }
        DstOp::AckConfigure { win_pick, serial_mode } => {
            if let Some(id) = pick_id(core, win_pick)
                && let Some(w) = core.window(id)
            {
                let serial = match serial_mode {
                    0 | 1 => w.configure_serial,
                    2 => w.configure_serial.saturating_sub(1),
                    _ => w.configure_serial.saturating_add(7),
                };
                let _ = core.ack_configure(id, serial);
            }
        }
        DstOp::Attach { win_pick, match_acked, w, h } => {
            if let Some(id) = pick_id(core, win_pick)
                && let Some(acked) = core.window(id).map(|win| win.acked_size)
            {
                let (aw, ah) = if match_acked { acked.unwrap_or((w as u32, h as u32)) } else { (w as u32, h as u32) };
                let ok = core.attach_surface(id, aw, ah, aw);
                if !match_acked && acked.is_some_and(|s| s != (aw, ah)) {
                    assert!(ok.is_err(), "mismatched attach size must be refused");
                }
            }
        }
        DstOp::Present { win_pick, stale, with_frame_done } => {
            if let Some(id) = pick_id(core, win_pick)
                && let Some(win) = core.window(id)
            {
                let drawn_for = if stale { win.configure_serial.saturating_sub(1) } else { win.configure_serial };
                let dmg = [Rect::new(0, 0, win.width, win.height)];
                let _ = core.present_surface(id, &dmg, drawn_for);
                if with_frame_done {
                    let _ = core.mark_frame_done_pending(id);
                }
            }
        }
        DstOp::SetRegions { win_pick, mask } => {
            if let Some(id) = pick_id(core, win_pick) {
                let drag = if (mask & 1) != 0 { vec![Rect::new(0, 0, 400, 36)] } else { Vec::new() };
                let controls = if (mask & 2) != 0 { vec![Rect::new(340, 4, 56, 28)] } else { Vec::new() };
                let mat = if (mask & 4) != 0 {
                    vec![MaterialRegionSpec { rect: Rect::new(0, 0, 400, 36), radius: 16, kind: MaterialKind::Toolbar }]
                } else {
                    Vec::new()
                };
                let _ = core.set_regions(id, drag, controls, mat);
            }
        }
        DstOp::PushA11y { win_pick, count } => {
            if let Some(id) = pick_id(core, win_pick) {
                let mut nodes = Vec::new();
                for i in 1..=(count as u32) {
                    nodes.push(
                        A11yNode::new(0, A11yRole::Button, String::from("Btn"), String::new(), Rect::new(8, 8 + i as i32 * 24, 64, 20))
                            .with_actions(ACTION_ACTIVATE),
                    );
                }
                let _ = core.set_pushed_a11y(id, nodes, step_idx + 1);
            }
        }
        DstOp::A11yPerform { win_pick } => {
            if let Some(id) = pick_id(core, win_pick) {
                let _ = core.queue_a11y_perform(id, 1, A11yAction::Activate);
            }
        }
        DstOp::RequestAction { win_pick, tile_idx, close } => {
            if let Some(id) = pick_id(core, win_pick) {
                let tile = match tile_idx {
                    0 => Tile::Floating,
                    1 => Tile::Left,
                    2 => Tile::Right,
                    3 => Tile::Maximized,
                    4 => Tile::Minimized,
                    _ => Tile::Fullscreen,
                };
                core.request_surface_action(id, tile, close, step_idx * 16_000_000);
            }
        }
        DstOp::PointerMove { x, y } => {
            core.handle_pointer_move(x as i32, y as i32, true);
        }
        DstOp::PointerButton { button, pressed } => {
            core.handle_pointer_button(button as u16, pressed, step_idx * 16_000_000);
        }
        DstOp::Key { key_idx, pressed } => {
            let usage = match key_idx {
                0 => hid::KEY_ESC,
                1 => hid::KEY_ENTER,
                2 => hid::KEY_TAB,
                3 => hid::KEY_LEFT,
                4 => hid::KEY_RIGHT,
                5 => hid::KEY_UP,
                6 => hid::KEY_DOWN,
                _ => hid::KEY_A,
            };
            let _ = core.handle_key(usage, pressed, step_idx * 16_000_000);
        }
        DstOp::SetTheme { dark } => {
            core.set_theme(if dark { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz });
        }
        DstOp::SetAccent { accent } => {
            core.set_accent(accent);
        }
        DstOp::SetLocked { locked } => {
            core.set_locked(locked);
        }
        DstOp::OutputResize { w, h, scale_pct } => {
            core.set_outputs(vec![OutputGeometry {
                id: 0,
                x: 0,
                y: 0,
                width: w as u32,
                height: h as u32,
                refresh_mhz: 60_000,
                primary: true,
                scale_pct: scale_pct as u32,
            }]);
        }
        DstOp::RemoveWindow { win_pick } => {
            if let Some(id) = pick_id(core, win_pick) {
                core.remove_surface(id);
            }
        }
        DstOp::Compose => {
            if let Some(out) = core.outputs().first().copied() {
                let len = (out.width as usize).saturating_mul(out.height as usize);
                if fb.len() < len {
                    fb.resize(len, 0xFF20_2428);
                }
                let _ = core.compose_output_rects(0, &mut fb[..len], out.width, true, |_id, _y, _x, dst| {
                    dst.fill(0xFF30_4050);
                    true
                });
                let _ = core.take_frame_done_windows();
                // After Compose + take_frame_done_windows, zero windows may still have pending frame_done.
                for w in core.windows() {
                    assert!(
                        !w.pending_frame_done,
                        "window {} still had pending_frame_done after compose (even occluded/minimized must complete)",
                        w.id
                    );
                }
            }
        }
    }

    let _ = core.drain_surface_events();
    assert_invariants(core);
}

/// Run a complete seeded DST sequence of `steps` random operations over a fresh [`CompositorCore`].
pub fn run_seeded_sequence(seed: u64, steps: usize) {
    let mut rng = Rng::new(seed);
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
    for i in 0..steps {
        let op = DstOp::random(&mut rng);
        step(&mut core, &mut fb, op, i as u64);
    }
    // Always finish with a Compose pass so any pending frame_done is verified delivered.
    step(&mut core, &mut fb, DstOp::Compose, steps as u64);
}
