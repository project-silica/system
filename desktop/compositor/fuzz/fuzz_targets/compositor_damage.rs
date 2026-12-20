//! Any hostile byte stream driving `DamageTracker` and `CompositorCore`:
//! hostile damage rectangles, extreme window geometry, rapid surface
//! create/attach/present/tile/close cycles, keyboard & pointer event storms,
//! lock-screen isolation, animations, software/hardware cursor toggling, and
//! A11y tree aggregation + action dispatch never panic and always uphold
//! strict geometry, locked-mode, and A11y bounds invariants.
#![no_main]

use compositor::{
    CompositorCore, DamageTracker, MAX_DAMAGE_RECTS, MAX_OUTPUTS, MAX_SURFACES, OutputGeometry, hid, theme_to_wire, wire_to_theme,
};
use libfuzzer_sys::fuzz_target;
use silica_protocols::ui::a11y::{Action as A11yAction, Role};
use silica_protocols::ui::compositor::SurfaceRole;
use silica_protocols::ui::events::UiEvent;
use silica_protocols::ui::surface::Tile;
use silica_ui::gamma::Rect;
use silica_ui::tokens::ThemeKind;

/// What every client lends: a pattern fixed per surface and row, so a
/// region composed twice without new damage must come out the same.
fn client_pixels(sid: u32, sy: u32, _sx: u32, dst: &mut [u32]) -> bool {
    dst.fill(0xFF00_0000 | (sid.wrapping_mul(0x0013_579B) ^ sy.wrapping_mul(0x0001_0203)));
    true
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn u8(&mut self) -> Option<u8> {
        let b = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn u16(&mut self) -> u16 {
        let lo = self.u8().unwrap_or(0);
        let hi = self.u8().unwrap_or(0);
        u16::from_le_bytes([lo, hi])
    }

    fn i16(&mut self) -> i16 {
        self.u16() as i16
    }

    fn i32(&mut self) -> i32 {
        let b = [self.u8().unwrap_or(0), self.u8().unwrap_or(0), self.u8().unwrap_or(0), self.u8().unwrap_or(0)];
        i32::from_le_bytes(b)
    }

    fn u32(&mut self) -> u32 {
        self.i32() as u32
    }

    fn hostile_rect(&mut self) -> Rect {
        let mode = self.u8().unwrap_or(0) & 3;
        match mode {
            0 => Rect::new(i32::from(self.i16()), i32::from(self.i16()), u32::from(self.u16()), u32::from(self.u16())),
            1 => Rect::new(self.i32(), self.i32(), self.u32(), self.u32()),
            2 => {
                // Edge extremes: i32::MIN, i32::MAX, u32::MAX, zero dimensions.
                let x = match self.u8().unwrap_or(0) % 4 {
                    0 => i32::MIN,
                    1 => i32::MAX,
                    2 => -1,
                    _ => 0,
                };
                let y = match self.u8().unwrap_or(0) % 4 {
                    0 => i32::MIN,
                    1 => i32::MAX,
                    2 => -1,
                    _ => 0,
                };
                let w = if self.u8().unwrap_or(0) & 1 == 0 { u32::MAX } else { 0 };
                let h = if self.u8().unwrap_or(0) & 1 == 0 { u32::MAX } else { 0 };
                Rect::new(x, y, w, h)
            }
            _ => Rect::new(
                i32::from(self.u8().unwrap_or(0)) * 3 - 40,
                i32::from(self.u8().unwrap_or(0)) * 2 - 40,
                u32::from(self.u8().unwrap_or(0)) * 2 + 1,
                u32::from(self.u8().unwrap_or(0)) * 2 + 1,
            ),
        }
    }
}

fn role_from_byte(b: u8) -> SurfaceRole {
    match b & 3 {
        0 => SurfaceRole::Normal,
        1 => SurfaceRole::Dialog,
        2 => SurfaceRole::Overlay,
        _ => SurfaceRole::Login,
    }
}

fn tile_from_byte(b: u8) -> Tile {
    match b & 3 {
        0 => Tile::Floating,
        1 => Tile::Left,
        2 => Tile::Right,
        _ => Tile::Maximized,
    }
}

fn action_from_byte(b: u8) -> A11yAction {
    match b % 7 {
        0 => A11yAction::Activate,
        1 => A11yAction::Focus,
        2 => A11yAction::ScrollUp,
        3 => A11yAction::ScrollDown,
        4 => A11yAction::Increment,
        5 => A11yAction::Decrement,
        _ => A11yAction::Dismiss,
    }
}

fn key_from_byte(b: u8) -> u16 {
    const INTERESTING: [u16; 24] = [
        hid::KEY_LSUPER,
        hid::KEY_RSUPER,
        hid::KEY_LALT,
        hid::KEY_LCTRL,
        hid::KEY_LSHIFT,
        hid::KEY_CAPS_LOCK,
        hid::KEY_SPACE,
        hid::KEY_TAB,
        hid::KEY_ESC,
        hid::KEY_ENTER,
        hid::KEY_BACKSPACE,
        hid::KEY_L,
        hid::KEY_S,
        hid::KEY_A,
        hid::KEY_Z,
        hid::KEY_1,
        hid::KEY_2,
        hid::KEY_3,
        hid::KEY_4,
        hid::KEY_LEFT,
        hid::KEY_RIGHT,
        hid::KEY_UP,
        hid::KEY_DOWN,
        hid::KEY_SLASH,
    ];
    if b < 192 { INTERESTING[(b as usize) % INTERESTING.len()] } else { u16::from(b) }
}

fn app_id_from_byte(b: u8) -> &'static str {
    match b % 5 {
        0 => "terminal",
        1 => "files",
        2 => "settings",
        3 => "login",
        _ => "rogue-app",
    }
}

fn assert_damage_invariants(dt: &DamageTracker) {
    let bounds = dt.bounds();
    assert!(dt.rects().len() <= MAX_DAMAGE_RECTS);
    assert_eq!(dt.is_dirty(), !dt.rects().is_empty());
    for &r in dt.rects() {
        assert!(!r.is_empty());
        assert!(r.x >= bounds.x && r.y >= bounds.y);
        assert!(r.right() <= bounds.right() && r.bottom() <= bounds.bottom());
    }
    let u = dt.union_rect();
    if dt.is_dirty() {
        assert!(!u.is_empty());
        assert!(u.x >= bounds.x && u.y >= bounds.y);
        assert!(u.right() <= bounds.right() && u.bottom() <= bounds.bottom());
    } else {
        assert!(u.is_empty());
    }
}

fn assert_locked_invariants(core: &CompositorCore) {
    if core.is_locked() {
        // The shell owns Prism and the capability popover. The compositor
        // owns shortcut delivery, popup surfaces and their accessibility.
        assert!(!core.has_pending_hotkey(), "shell shortcut available while locked");
        assert!(core.windows().iter().all(|w| w.role != SurfaceRole::Popup), "popup retained while locked");
        if let Some(fid) = core.focused_window_id() {
            let win = core.window(fid).expect("focused window must exist");
            assert_eq!(win.role, SurfaceRole::Login, "non-Login surface focused while locked");
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut cur = Cursor::new(data);

    // -----------------------------------------------------------------------
    // 1. Standalone hostile DamageTracker fuzzing (compact prefix so the
    //    CompositorCore opcode stream starts within the first few bytes).
    // -----------------------------------------------------------------------
    let dt_w = u32::from(cur.u8().unwrap_or(100)) * 16;
    let dt_h = u32::from(cur.u8().unwrap_or(80)) * 16;
    let mut dt = DamageTracker::new(dt_w, dt_h);
    assert_damage_invariants(&dt);
    let n_rects = (cur.u8().unwrap_or(0) & 3) as usize;
    for _ in 0..n_rects {
        let r = cur.hostile_rect();
        dt.add(r);
        assert_damage_invariants(&dt);
    }
    if let Some(u) = dt.take_union() {
        assert!(!u.is_empty());
        assert!(u.x >= 0 && u.y >= 0 && u.right() <= dt_w as i32 && u.bottom() <= dt_h as i32);
    }
    assert!(!dt.is_dirty());
    dt.resize(dt_w / 2, dt_h / 2);
    assert_damage_invariants(&dt);
    dt.clear();
    assert!(!dt.is_dirty());

    // -----------------------------------------------------------------------
    // 2. Stateful CompositorCore fuzzing (surfaces, damage, input, lock, A11y).
    // -----------------------------------------------------------------------
    let mut core = CompositorCore::new();
    let cfg = cur.u8().unwrap_or(0);
    let primary_w: u32 = if cfg & 1 == 0 { 320 } else { 480 };
    let primary_h: u32 = if cfg & 2 == 0 { 200 } else { 240 };
    let dual = cfg & 4 != 0;

    let mut outputs = vec![OutputGeometry { id: 0, x: 0, y: 0, width: primary_w, height: primary_h, refresh_mhz: 60_000, primary: true, scale_pct: 100 }];
    if dual {
        outputs.push(OutputGeometry { id: 1, x: primary_w as i32, y: 0, width: 120, height: 96, refresh_mhz: 60_000, primary: false, scale_pct: 100 });
    }
    core.set_outputs(outputs);
    assert!(core.outputs().len() <= MAX_OUTPUTS);

    let mut fb0 = vec![0u32; (primary_w * primary_h) as usize];
    let mut fb1 = vec![0u32; 120 * 96];
    let mut surface_ids: Vec<u32> = Vec::new();
    let mut now_ns: u64 = 1_000_000_000;
    let mut composed_once = false;
    // Whether the cursor is on a hardware plane: one mode at a time, as a
    // real output has, changed only where a compose picks it (op 14).
    let mut hw_cursor_mode = false;

    for _ in 0..48 {
        let Some(op) = cur.u8() else { break };
        now_ns = now_ns.saturating_add(u64::from(cur.u8().unwrap_or(1)) * 2_000_000);

        match op % 17 {
            0 => {
                // Create surface with hostile geometry & role.
                let role = role_from_byte(cur.u8().unwrap_or(0));
                let app = app_id_from_byte(cur.u8().unwrap_or(0));
                let w = u32::from(cur.u16());
                let h = u32::from(cur.u16());
                if let Some(id) = core.create_surface(app, app, role, w, h) {
                    surface_ids.push(id);
                }
                assert!(core.windows().len() <= MAX_SURFACES);
            }
            1 => {
                // Attach a buffer: as an honest client (acknowledge the latest
                // configure, lend its size), with a hostile serial, or with an
                // arbitrary size. Only acknowledged sizes may ever stick.
                if let Some(&sid) = surface_ids.get((cur.u8().unwrap_or(0) as usize) % surface_ids.len().max(1)) {
                    let mode = cur.u8().unwrap_or(0) % 3;
                    let (w, h, stride) = match (mode, core.configure_for(sid)) {
                        (0, Some(cfg)) => {
                            let _ = core.ack_configure(sid, cfg.serial);
                            (cfg.width, cfg.height, cfg.width)
                        }
                        (1, Some(cfg)) => {
                            let _ = core.ack_configure(sid, u64::from(cur.u16()));
                            (cfg.width, cfg.height, cfg.width)
                        }
                        _ => {
                            let w = u32::from(cur.u16()).min(2048);
                            let h = u32::from(cur.u16()).min(2048);
                            (w, h, u32::from(cur.u16()).max(w))
                        }
                    };
                    if core.attach_surface(sid, w, h, stride).is_ok() {
                        let win = core.window(sid).expect("attached surface exists");
                        assert_eq!(win.acked_size, Some((w, h)));
                    }
                }
            }
            2 => {
                // Present hostile damage rects, drawn for the latest configure,
                // the serial presented before, or a hostile serial.
                if let Some(&sid) = surface_ids.get((cur.u8().unwrap_or(0) as usize) % surface_ids.len().max(1)) {
                    let cnt = (cur.u8().unwrap_or(0) & 7) as usize;
                    let mut rects = Vec::with_capacity(cnt);
                    for _ in 0..cnt {
                        rects.push(cur.hostile_rect());
                    }
                    let (latest, before) = core.window(sid).map_or((0, 0), |w| (w.configure_serial, w.drawn_for));
                    let drawn_for = match cur.u8().unwrap_or(0) % 3 {
                        0 => latest,
                        1 => before,
                        _ => u64::from(cur.u16()),
                    };
                    let honest = drawn_for != 0 && drawn_for <= latest && drawn_for >= before;
                    match core.present_surface(sid, &rects, drawn_for) {
                        Ok(()) => {
                            assert!(honest, "a serial never sent, or older than one presented, was accepted");
                            let win = core.window(sid).expect("presented surface exists");
                            assert_eq!(win.drawn_for, drawn_for);
                            assert!(win.is_settled() == (win.tile == Tile::Minimized), "a frame not yet composited settled a window");
                            if cur.u8().unwrap_or(0) & 1 != 0 {
                                core.mark_composited();
                                let win = core.window(sid).expect("presented surface exists");
                                assert_eq!(win.is_settled(), win.drawn_for == win.configure_serial || win.tile == Tile::Minimized);
                            }
                        }
                        Err(_) => {
                            assert!(!honest || core.window(sid).is_none(), "an honest present was refused");
                            if let Some(win) = core.window(sid) {
                                assert_eq!(win.drawn_for, before, "a refused present changed what the window shows");
                            }
                        }
                    }
                }
            }
            3 => {
                // Set hostile glass regions.
                if let Some(&sid) = surface_ids.get((cur.u8().unwrap_or(0) as usize) % surface_ids.len().max(1)) {
                    let cnt = (cur.u8().unwrap_or(0) & 7) as usize;
                    let mut rects = Vec::with_capacity(cnt);
                    for _ in 0..cnt {
                        rects.push(cur.hostile_rect());
                    }
                    let _ = core.set_surface_glass_regions(sid, &rects);
                }
            }
            4 => {
                // Title / configure ack.
                if let Some(&sid) = surface_ids.get((cur.u8().unwrap_or(0) as usize) % surface_ids.len().max(1)) {
                    let app = app_id_from_byte(cur.u8().unwrap_or(0));
                    let _ = core.set_surface_title(sid, app);
                    if let Some(cfg) = core.configure_for(sid) {
                        assert_eq!(core.ack_configure(sid, cfg.serial), Ok(()), "the latest configure is always acknowledgeable");
                    }
                }
            }
            5 => {
                // Tile / close action.
                if !surface_ids.is_empty() {
                    let idx = (cur.u8().unwrap_or(0) as usize) % surface_ids.len();
                    let sid = surface_ids[idx];
                    let b = cur.u8().unwrap_or(0);
                    let close = b & 0x80 != 0;
                    let tile = tile_from_byte(b);
                    let _ = core.request_surface_action(sid, tile, close, now_ns);
                    if close {
                        surface_ids.remove(idx);
                    } else if let Some(win) = core.window(sid)
                        && win.role != SurfaceRole::Login
                    {
                        let work = core.work_area();
                        assert!(win.rect.w > 0 && win.rect.h > 0);
                        if matches!(tile, Tile::Left | Tile::Right | Tile::Maximized) {
                            assert!(win.rect.x >= work.x && win.rect.y >= work.y);
                            assert!(win.rect.right() <= work.right() && win.rect.bottom() <= work.bottom());
                        }
                    }
                }
            }
            6 => {
                // Focus or remove surface.
                if !surface_ids.is_empty() {
                    let idx = (cur.u8().unwrap_or(0) as usize) % surface_ids.len();
                    let sid = surface_ids[idx];
                    if cur.u8().unwrap_or(0) & 1 == 0 {
                        let _ = core.focus_window(sid);
                    } else if core.remove_surface(sid) {
                        surface_ids.remove(idx);
                    }
                }
            }
            7 => {
                // Toggle locked mode and assert strict lock invariants.
                let locked = cur.u8().unwrap_or(0) & 1 != 0;
                core.set_locked(locked);
                assert_eq!(core.is_locked(), locked);
                assert_locked_invariants(&core);
            }
            8 => {
                // Switch / round-trip theme.
                let dark = cur.u8().unwrap_or(0) & 1 != 0;
                let kind = if dark { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz };
                assert_eq!(wire_to_theme(theme_to_wire(kind)), kind);
                core.set_theme(kind);
            }
            9 => {
                // Update privacy indicators, accent, transparency preference, and keyboard layout.
                let flags = cur.u8().unwrap_or(0);
                core.set_privacy_indicators(flags & 1 != 0, flags & 2 != 0, flags & 4 != 0);
                core.set_reduce_transparency(flags & 8 != 0);
                core.set_accent(cur.u8().unwrap_or(0) % 8);
                let layout = match cur.u8().unwrap_or(0) % 4 {
                    0 => "us",
                    1 => "gb",
                    2 => "de",
                    _ => "fr",
                };
                core.set_keyboard_layout(layout);
                let _ = core.take_hotkey();
                if let Some(parent) = core.windows().last().map(|w| w.id) {
                    let popup = core.create_popup_v2(parent, 0, 0, 1, 1, 64, 48, flags & 16 != 0, flags & 32 != 0);
                    if core.is_locked() {
                        assert!(popup.is_none(), "popup accepted while locked");
                    }
                }
                assert_locked_invariants(&core);
            }
            10 => {
                // Keyboard event storm + locked-mode keystroke isolation check.
                let _ = core.drain_surface_events();
                let usage = key_from_byte(cur.u8().unwrap_or(0));
                let down = cur.u8().unwrap_or(0) & 1 != 0;
                let _ = core.handle_key(usage, down, now_ns);
                assert_locked_invariants(&core);
                if core.is_locked() {
                    for (target_sid, ev) in core.drain_surface_events() {
                        if matches!(ev, UiEvent::Key { .. })
                            && let Some(win) = core.window(target_sid)
                        {
                            assert_eq!(win.role, SurfaceRole::Login, "keystroke leaked to non-Login surface while locked");
                        }
                    }
                }
            }
            11 => {
                // Pointer move / rel / abs + clamping invariant.
                // Bit 0 once chose the cursor plane here; the output's
                // single mode now does (kept so saved inputs decode alike).
                let mode = cur.u8().unwrap_or(0);
                let hw_cursor = hw_cursor_mode;
                match (mode >> 1) & 3 {
                    0 => core.handle_pointer_move(i32::from(cur.i16()), i32::from(cur.i16()), hw_cursor),
                    1 => core.handle_pointer_rel(i32::from(cur.i16()), i32::from(cur.i16()), hw_cursor),
                    2 => core.handle_pointer_abs(cur.u16(), cur.u16(), hw_cursor),
                    _ => core.handle_pointer_move(cur.i32(), cur.i32(), hw_cursor),
                }
                let bounds = core.desktop_bounds();
                let (cx, cy, vis) = core.cursor();
                if !bounds.is_empty() && vis {
                    assert!(cx >= bounds.x && cx < bounds.right());
                    assert!(cy >= bounds.y && cy < bounds.bottom());
                }
            }
            12 => {
                // Pointer button & wheel.
                let b = cur.u8().unwrap_or(0);
                let btn = if b & 1 == 0 { 1 } else { 2 };
                let pressed = b & 2 != 0;
                let _ = core.handle_pointer_button(btn, pressed, now_ns);
                if b & 4 != 0 {
                    core.handle_pointer_wheel(i32::from(cur.i16()) % 10, i32::from(cur.i16()) % 10);
                }
                assert_locked_invariants(&core);
            }
            13 => {
                // Animation tick & settle invariant (zero idle wakeups once past end_ns).
                let jump = if cur.u8().unwrap_or(0) & 1 == 0 { 20_000_000 } else { 200_000_000 };
                now_ns = now_ns.saturating_add(jump);
                let _ = core.tick_animation(now_ns);
            }
            14 => {
                // Compose outputs and validate dirty rect & A11y tree invariants.
                let hw_cursor = cur.u8().unwrap_or(0) & 1 != 0;
                let out0_bounds = Rect::new(0, 0, primary_w, primary_h);
                // Moving the cursor between the plane and the framebuffer
                // repaints what the software cursor covered (the caller's part).
                if hw_cursor != hw_cursor_mode {
                    core.mark_desktop_damage(out0_bounds);
                }
                hw_cursor_mode = hw_cursor;
                if let Some(dirty) = core.compose_output(0, &mut fb0, primary_w, hw_cursor, client_pixels) {
                    assert!(!dirty.is_empty());
                    assert!(dirty.x >= 0 && dirty.y >= 0);
                    assert!(dirty.right() <= out0_bounds.right() && dirty.bottom() <= out0_bounds.bottom());
                }
                composed_once = true;

                // Verify A11y tree invariants on primary output.
                for node in core.a11y_tree().nodes() {
                    assert_ne!(node.id, 0);
                    assert!(node.bounds.w > 0 && node.bounds.h > 0);
                    if core.is_locked() {
                        assert_ne!(node.role, Role::Dock, "Dock exposed in A11y while locked");
                        assert_ne!(node.role, Role::Popover, "Popover exposed in A11y while locked");
                        assert_ne!(node.role, Role::Dialog, "Command Prism exposed in A11y while locked");
                    }
                }

                if core.outputs().len() > 1 {
                    let out1_bounds = Rect::new(0, 0, 120, 96);
                    if let Some(dirty1) = core.compose_output(1, &mut fb1, 120, hw_cursor, |_sid, _sy, _sx, dst| {
                        dst.fill(0x8020_4060);
                        true
                    }) {
                        assert!(!dirty1.is_empty());
                        assert!(dirty1.x >= 0 && dirty1.y >= 0);
                        assert!(dirty1.right() <= out1_bounds.right() && dirty1.bottom() <= out1_bounds.bottom());
                    }
                }
            }
            15 => {
                // Dispatch A11y action on an existing or arbitrary node ID.
                let nodes = core.a11y_tree().nodes();
                let target_id = if !nodes.is_empty() && cur.u8().unwrap_or(0) & 1 == 0 {
                    nodes[(cur.u8().unwrap_or(0) as usize) % nodes.len()].id
                } else {
                    u32::from(cur.u16())
                };
                let act = action_from_byte(cur.u8().unwrap_or(0));
                let _ = core.perform_a11y_action(target_id, act, now_ns);
                let _ = core.take_hotkey();
                let _ = core.take_windows_changed();
                assert_locked_invariants(&core);
            }
            _ => {
                // Burst >8 disjoint rects into DamageTracker to exercise coalescing & union collapse.
                let mut burst = DamageTracker::new(primary_w, primary_h);
                let count = 1 + ((cur.u8().unwrap_or(10) as usize) % 14);
                for _ in 0..count {
                    burst.add(cur.hostile_rect());
                    assert_damage_invariants(&burst);
                }
            }
        }
    }

    // Settled: no window on screen whose state changed since its last
    // presented frame ever counts as settled.
    let unsettled = core.windows().iter().filter(|w| !w.is_settled()).count() as u32 + u32::from(core.animation_deadline().is_some());
    assert_eq!(core.unsettled(), unsettled);
    for w in core.windows() {
        if w.tile != Tile::Minimized && w.drawn_for != w.configure_serial {
            assert!(!w.is_settled(), "a window whose state changed counts as settled");
        }
    }

    // Any damage history composes to the pixels a full repaint gives: glass
    // samples only layers beneath it composed in the same pass, never what
    // an earlier frame left in the framebuffer.
    if composed_once {
        let hw_cursor = hw_cursor_mode;
        let _ = core.compose_output(0, &mut fb0, primary_w, hw_cursor, client_pixels);
        let mut full = vec![0u32; (primary_w * primary_h) as usize];
        core.mark_desktop_damage(Rect::new(0, 0, primary_w, primary_h));
        let _ = core.compose_output(0, &mut full, primary_w, hw_cursor, client_pixels);
        let differ = fb0.iter().zip(&full).filter(|(a, b)| a != b).count();
        assert_eq!(differ, 0, "a partial repaint differs from a full one in {differ} pixels");
    }

    // Ensure compose runs on sufficiently long inputs even if opcode 14 wasn't picked.
    if !composed_once && data.len() >= 16 && core.any_dirty() {
        let _ = core.compose_output(0, &mut fb0, primary_w, false, |_sid, _sy, _sx, dst| {
            dst.fill(0xFF40_6080);
            true
        });
    }
    if core.animation_deadline().is_some() {
        now_ns = now_ns.saturating_add(500_000_000);
        let _ = core.tick_animation(now_ns);
        assert!(core.animation_deadline().is_none(), "animation failed to settle to zero idle wakeups");
    }
    assert_locked_invariants(&core);
});
