//! Fixed 16-byte tagged UI event records transferred over a `silica.ui.Surface`
//! client-lent `silica_shm::ring` (`attach_events`).
//!
//! Zero allocations, zero `unsafe`, little-endian wire encoding.
//!
//! Format version 3, the only one `silica.ui.Surface` v5 speaks: key
//! `repeat` (`FLAG_REPEAT`), UTF-8 `Text` chunks, high-resolution `1/120`
//! wheel deltas (`FLAG_WHEEL_HI_RES`), and one `Configure` record for all
//! window state — size, focus, theme, tile, `scale_pct` — under one serial,
//! which the client names in `present` to say what its frame was drawn for.
//! Kinds 6 and 7 (the separate focus and theme records of formats 1 and 2)
//! are retired: [`UiEvent::decode`] refuses them.

/// Byte size of one encoded UI event record.
pub const RECORD_SIZE: usize = 16;

/// The ring record format negotiated in `Compositor::create_window` / `create_panel` / `create_popup`.
/// Format 4 adds the seqlock level-triggered [`SurfaceState`] slot at [`STATE_SLOT_OFFSET`]
/// inside the 4 KiB ring page and [`UiEvent::A11yPerform`] (`KIND_A11Y_PERFORM = 11`).
pub const EVENT_RING_VERSION: u32 = 4;

/// Byte offset of the level-triggered [`SurfaceState`] seqlock slot inside the 4 KiB event ring page.
/// Placed past the 128-record ring (`64 + 128 * 16 = 2112` bytes) and aligned to a 64-byte cache line.
pub const STATE_SLOT_OFFSET: usize = 3840;

/// Number of `u32` payload words in the seqlock state slot (`seq` + 8 words = 36 bytes).
pub const STATE_SLOT_WORDS: usize = 8;

/// Event kind discriminants (byte 0). Kinds 6 and 7 are retired.
pub const KIND_KEY: u8 = 1;
pub const KIND_POINTER_MOVE: u8 = 2;
pub const KIND_POINTER_BUTTON: u8 = 3;
pub const KIND_POINTER_WHEEL: u8 = 4;
pub const KIND_CONFIGURE: u8 = 5;
pub const KIND_CLOSE: u8 = 8;
pub const KIND_POINTER_LEAVE: u8 = 9;
pub const KIND_TEXT: u8 = 10;
pub const KIND_A11Y_PERFORM: u8 = 11;
pub const KIND_DRAG_ENTER: u8 = 12;
pub const KIND_DRAG_MOTION: u8 = 13;
pub const KIND_DRAG_LEAVE: u8 = 14;
pub const KIND_DROP: u8 = 15;
pub const KIND_IME_PREEDIT: u8 = 16;
pub const KIND_IME_COMMIT: u8 = 17;
pub const KIND_IME_CANCEL: u8 = 18;
pub const KIND_IME_DELETE_SURROUNDING: u8 = 19;

/// Standard pointer button indices matching `silica_input::BTN_*`.
pub const BTN_LEFT: u16 = 1;
pub const BTN_RIGHT: u16 = 2;
pub const BTN_MIDDLE: u16 = 3;
pub const BTN_BACK: u16 = 4;
pub const BTN_FORWARD: u16 = 5;

/// Modifier bitmask in `flags` (byte 1) for key/pointer events.
pub const MOD_SHIFT: u8 = 1 << 0;
pub const MOD_CTRL: u8 = 1 << 1;
pub const MOD_ALT: u8 = 1 << 2;
pub const MOD_SUPER: u8 = 1 << 3;
/// Key/button state bit in `flags` (byte 1): 1 = pressed, 0 = released.
pub const FLAG_PRESSED: u8 = 1 << 4;
/// Key repeat bit in `flags` (byte 1): 1 = compositor-generated key repeat.
pub const FLAG_REPEAT: u8 = 1 << 5;
/// High-resolution wheel flag in `flags` (byte 1): bytes 12..16 carry `(dx_120, dy_120)` as `i16`.
pub const FLAG_WHEEL_HI_RES: u8 = 1 << 4;

/// `Configure` flags bit: the window has keyboard focus.
pub const CONFIGURE_FOCUSED: u32 = 1 << 0;
/// `Configure` flags bit: the desktop uses the dark appearance.
pub const CONFIGURE_DARK: u32 = 1 << 1;
/// `Configure` flags shift of the 3-bit `silica.ui.Surface.Tile` value.
pub const CONFIGURE_TILE_SHIFT: u32 = 2;
/// `Configure` flags bit: the compositor requested that the window close.
pub const CONFIGURE_CLOSED: u32 = 1 << 5;
/// `Configure` flags mask of the bits format 4 defines.
const CONFIGURE_FLAGS_MASK: u32 = 0x3F;

/// Level-triggered surface state published in place under the seqlock slot at [`STATE_SLOT_OFFSET`].
///
/// Replaces lossy queued configure events: even if an application stalls while pointer motion
/// overflows the edge-event ring, reading the state slot always yields the exact latest
/// size, scale, focus, tile, theme, accent, and close state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SurfaceState {
    pub width: u32,
    pub height: u32,
    pub flags: u32,
    pub serial: u64,
    pub scale_pct: u16,
    pub accent: u8,
    /// Keyboard layout, as its index in `silica_ui::keymap::KeymapId::ALL` (`0`: US).
    /// `Key` records carry no character while Ctrl, Alt or Super is held; a client
    /// that names shortcuts by character looks the key up in this layout.
    pub keymap: u8,
}

impl SurfaceState {
    /// Whether the surface currently has keyboard focus.
    #[inline]
    pub const fn focused(&self) -> bool {
        (self.flags & CONFIGURE_FOCUSED) != 0
    }

    /// Whether the desktop is currently using the dark theme.
    #[inline]
    pub const fn dark(&self) -> bool {
        (self.flags & CONFIGURE_DARK) != 0
    }

    /// Whether the compositor requested that this surface close.
    #[inline]
    pub const fn closed(&self) -> bool {
        (self.flags & CONFIGURE_CLOSED) != 0
    }

    /// Current tile discriminant (`silica.ui.Surface.Tile`).
    #[inline]
    pub const fn tile(&self) -> u32 {
        configure_tile(self.flags)
    }

    /// Encode into the 8 payload words of the seqlock state slot.
    pub const fn encode_words(self) -> [u32; STATE_SLOT_WORDS] {
        let serial_lo = (self.serial & 0xFFFF_FFFF) as u32;
        let serial_hi = (self.serial >> 32) as u32;
        [
            self.width,
            self.height,
            self.flags & CONFIGURE_FLAGS_MASK,
            serial_lo,
            serial_hi,
            self.scale_pct as u32,
            self.accent as u32,
            self.keymap as u32,
        ]
    }

    /// Decode from the 8 payload words of the seqlock state slot, rejecting hostile/invalid states.
    pub const fn decode_words(words: &[u32; STATE_SLOT_WORDS]) -> Option<Self> {
        let width = words[0];
        let height = words[1];
        let flags = words[2];
        let serial = (words[3] as u64) | ((words[4] as u64) << 32);
        let scale_pct = words[5];
        let accent = words[6];
        if serial == 0 || scale_pct == 0 || scale_pct > 1000 || (flags & !CONFIGURE_FLAGS_MASK) != 0 {
            return None;
        }
        Some(Self {
            width,
            height,
            flags,
            serial,
            scale_pct: scale_pct as u16,
            accent: (accent & 0xFF) as u8,
            keymap: (words[7] & 0xFF) as u8,
        })
    }
}

/// Maximum UTF-8 payload bytes in a single [`UiEvent::Text`] record.
pub const MAX_TEXT_CHUNK: usize = 14;

/// Decoded UI event delivered from compositor to a surface client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiEvent {
    /// Keyboard key press or release with USB HID usage `usage`, modifiers,
    /// compositor-generated `repeat` flag, and Unicode scalar (0 if non-printable).
    Key { usage: u16, pressed: bool, repeat: bool, mods: u8, ch: u32 },
    /// Surface-local pointer movement to `(x, y)`.
    PointerMove { x: i32, y: i32, mods: u8 },
    /// Pointer button (`1` left, `2` right, `3` middle, `4` back, `5` forward) press/release at `(x, y)`.
    PointerButton { button: u16, pressed: bool, x: i32, y: i32, mods: u8 },
    /// Pointer scroll wheel deltas `(dx, dy)` in logical steps plus high-res `1/120` detent units.
    PointerWheel { dx: i32, dy: i32, dx_120: i16, dy_120: i16, mods: u8 },
    /// The window's whole state under one `serial`: size, `flags`
    /// ([`CONFIGURE_FOCUSED`], [`CONFIGURE_DARK`], tile at
    /// [`CONFIGURE_TILE_SHIFT`]) and `scale_pct`. A client applies it, draws,
    /// and names `serial` in `present`.
    Configure { width: u32, height: u32, flags: u32, serial: u32, scale_pct: u16 },
    /// Compositor or chrome requested window close.
    Close,
    /// Pointer left the surface (clear hover highlights unless dragging).
    PointerLeave,
    /// Composed / IME UTF-8 text commit (`1..=14` valid UTF-8 bytes).
    Text { len: u8, bytes: [u8; MAX_TEXT_CHUNK] },
    /// Asynchronous accessibility action dispatched from the compositor's `A11y::perform`
    /// without blocking the compositor on the client (format 4).
    A11yPerform { node_id: u32, action: u32 },
    /// Drag-and-drop pointer entered this surface at `(x, y)` (call `drag_types` / `drag_accept`).
    DragEnter { x: i32, y: i32, mods: u8 },
    /// Drag-and-drop pointer moved inside this surface to `(x, y)`.
    DragMotion { x: i32, y: i32, mods: u8 },
    /// Drag-and-drop pointer left this surface (or drag was cancelled).
    DragLeave,
    /// Drag-and-drop payload was dropped on this surface at `(x, y)` (call `drag_read`).
    Drop { x: i32, y: i32, mods: u8 },
    /// IME preedit text updated (`len` UTF-8 bytes available via `Surface::ime_read`).
    ImePreedit { cursor_start: u32, cursor_end: u32, len: u32 },
    /// IME committed text (`len` UTF-8 bytes available via `Surface::ime_read`).
    ImeCommit { len: u32 },
    /// IME composition cancelled; discard any active preedit string.
    ImeCancel,
    /// IME requests deleting `before` / `after` UTF-8 bytes around the caret.
    ImeDeleteSurrounding { before: u32, after: u32 },
}

/// Pack `Configure` flags from window state.
#[inline]
pub const fn configure_flags(focused: bool, dark: bool, tile: u32) -> u32 {
    (if focused { CONFIGURE_FOCUSED } else { 0 }) | (if dark { CONFIGURE_DARK } else { 0 }) | ((tile & 0x7) << CONFIGURE_TILE_SHIFT)
}

/// The tile value carried in `Configure` flags.
#[inline]
pub const fn configure_tile(flags: u32) -> u32 {
    (flags >> CONFIGURE_TILE_SHIFT) & 0x7
}

impl UiEvent {
    /// Build a [`UiEvent::Text`] record from a non-empty UTF-8 slice up to 14 bytes.
    pub fn text(s: &str) -> Option<Self> {
        let raw = s.as_bytes();
        if raw.is_empty() || raw.len() > MAX_TEXT_CHUNK {
            return None;
        }
        let mut bytes = [0u8; MAX_TEXT_CHUNK];
        bytes[..raw.len()].copy_from_slice(raw);
        Some(Self::Text { len: raw.len() as u8, bytes })
    }

    /// Borrow the valid UTF-8 text of a [`UiEvent::Text`] record.
    pub fn text_str(&self) -> Option<&str> {
        let Self::Text { len, bytes } = self else { return None };
        let n = *len as usize;
        if n == 0 || n > MAX_TEXT_CHUNK {
            return None;
        }
        core::str::from_utf8(&bytes[..n]).ok()
    }

    /// Return high-resolution `1/120` detent scroll deltas for a [`UiEvent::PointerWheel`].
    pub const fn wheel_120(dx: i32, dy: i32, dx_120: i16, dy_120: i16) -> (i32, i32) {
        if dx_120 != 0 || dy_120 != 0 { (dx_120 as i32, dy_120 as i32) } else { (dx.saturating_mul(120), dy.saturating_mul(120)) }
    }

    /// Encode this event into a fixed 16-byte little-endian record.
    /// A `Text` record with an invalid length encodes as an all-zero record,
    /// which every decoder refuses.
    pub const fn encode(self) -> [u8; RECORD_SIZE] {
        let mut out = [0u8; RECORD_SIZE];
        if let UiEvent::Text { len, bytes } = self {
            if len == 0 || (len as usize) > MAX_TEXT_CHUNK {
                return out;
            }
            out[0] = KIND_TEXT;
            out[1] = len;
            let mut i = 0;
            while i < MAX_TEXT_CHUNK {
                out[2 + i] = bytes[i];
                i += 1;
            }
            return out;
        }
        let (kind, flags, code, a, b, extra): (u8, u8, u16, i32, i32, u32) = match self {
            UiEvent::Key { usage, pressed, repeat, mods, ch } => {
                let rep_bit = if repeat { FLAG_REPEAT } else { 0 };
                (KIND_KEY, (mods & 0x0F) | if pressed { FLAG_PRESSED } else { 0 } | rep_bit, usage, 0, 0, ch)
            }
            UiEvent::PointerMove { x, y, mods } => (KIND_POINTER_MOVE, mods & 0x0F, 0, x, y, 0),
            UiEvent::PointerButton { button, pressed, x, y, mods } => {
                (KIND_POINTER_BUTTON, (mods & 0x0F) | if pressed { FLAG_PRESSED } else { 0 }, button, x, y, 0)
            }
            UiEvent::PointerWheel { dx, dy, dx_120, dy_120, mods } => {
                if dx_120 != 0 || dy_120 != 0 {
                    let packed = (dx_120 as u16 as u32) | ((dy_120 as u16 as u32) << 16);
                    (KIND_POINTER_WHEEL, (mods & 0x0F) | FLAG_WHEEL_HI_RES, 0, dx, dy, packed)
                } else {
                    (KIND_POINTER_WHEEL, mods & 0x0F, 0, dx, dy, 0)
                }
            }
            UiEvent::Configure { width, height, flags, serial, scale_pct } => {
                (KIND_CONFIGURE, (flags & CONFIGURE_FLAGS_MASK) as u8, scale_pct, width as i32, height as i32, serial)
            }
            UiEvent::Close => (KIND_CLOSE, 0, 0, 0, 0, 0),
            UiEvent::PointerLeave => (KIND_POINTER_LEAVE, 0, 0, 0, 0, 0),
            UiEvent::Text { .. } => return out,
            UiEvent::A11yPerform { node_id, action } => (KIND_A11Y_PERFORM, 0, 0, node_id as i32, action as i32, 0),
            UiEvent::DragEnter { x, y, mods } => (KIND_DRAG_ENTER, mods & 0x0F, 0, x, y, 0),
            UiEvent::DragMotion { x, y, mods } => (KIND_DRAG_MOTION, mods & 0x0F, 0, x, y, 0),
            UiEvent::DragLeave => (KIND_DRAG_LEAVE, 0, 0, 0, 0, 0),
            UiEvent::Drop { x, y, mods } => (KIND_DROP, mods & 0x0F, 0, x, y, 0),
            UiEvent::ImePreedit { cursor_start, cursor_end, len } => (KIND_IME_PREEDIT, 0, 0, cursor_start as i32, cursor_end as i32, len),
            UiEvent::ImeCommit { len } => (KIND_IME_COMMIT, 0, 0, 0, 0, len),
            UiEvent::ImeCancel => (KIND_IME_CANCEL, 0, 0, 0, 0, 0),
            UiEvent::ImeDeleteSurrounding { before, after } => (KIND_IME_DELETE_SURROUNDING, 0, 0, before as i32, after as i32, 0),
        };
        out[0] = kind;
        out[1] = flags;
        let c = code.to_le_bytes();
        out[2] = c[0];
        out[3] = c[1];
        let ab = a.to_le_bytes();
        out[4] = ab[0];
        out[5] = ab[1];
        out[6] = ab[2];
        out[7] = ab[3];
        let bb = b.to_le_bytes();
        out[8] = bb[0];
        out[9] = bb[1];
        out[10] = bb[2];
        out[11] = bb[3];
        let eb = extra.to_le_bytes();
        out[12] = eb[0];
        out[13] = eb[1];
        out[14] = eb[2];
        out[15] = eb[3];
        out
    }

    /// Decode a 16-byte format 3 record; `None` for unknown or retired kinds,
    /// a `Configure` with serial `0`, undefined flag bits or no scale, and
    /// invalid UTF-8 `Text`.
    pub fn decode(raw: &[u8; RECORD_SIZE]) -> Option<Self> {
        let kind = raw[0];
        let flags = raw[1];
        let code = u16::from_le_bytes([raw[2], raw[3]]);
        let a = i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let b = i32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let extra = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        match kind {
            KIND_KEY => Some(UiEvent::Key {
                usage: code,
                pressed: (flags & FLAG_PRESSED) != 0,
                repeat: (flags & FLAG_REPEAT) != 0,
                mods: flags & 0x0F,
                ch: extra,
            }),
            KIND_POINTER_MOVE => Some(UiEvent::PointerMove { x: a, y: b, mods: flags & 0x0F }),
            KIND_POINTER_BUTTON => {
                Some(UiEvent::PointerButton { button: code, pressed: (flags & FLAG_PRESSED) != 0, x: a, y: b, mods: flags & 0x0F })
            }
            KIND_POINTER_WHEEL => {
                let (dx_120, dy_120) = if (flags & FLAG_WHEEL_HI_RES) != 0 {
                    ((extra & 0xFFFF) as u16 as i16, ((extra >> 16) & 0xFFFF) as u16 as i16)
                } else {
                    (0, 0)
                };
                Some(UiEvent::PointerWheel { dx: a, dy: b, dx_120, dy_120, mods: flags & 0x0F })
            }
            KIND_CONFIGURE => {
                let flags = u32::from(flags);
                if extra == 0 || code == 0 || (flags & !CONFIGURE_FLAGS_MASK) != 0 {
                    return None;
                }
                Some(UiEvent::Configure { width: a as u32, height: b as u32, flags, serial: extra, scale_pct: code })
            }
            KIND_CLOSE => Some(UiEvent::Close),
            KIND_POINTER_LEAVE => Some(UiEvent::PointerLeave),
            KIND_TEXT => {
                let len = flags as usize;
                if len == 0 || len > MAX_TEXT_CHUNK {
                    return None;
                }
                let mut bytes = [0u8; MAX_TEXT_CHUNK];
                bytes.copy_from_slice(&raw[2..16]);
                if core::str::from_utf8(&bytes[..len]).is_err() {
                    return None;
                }
                Some(UiEvent::Text { len: flags, bytes })
            }
            KIND_A11Y_PERFORM => {
                let node_id = a as u32;
                let action = b as u32;
                if node_id == 0 || action == 0 {
                    return None;
                }
                Some(UiEvent::A11yPerform { node_id, action })
            }
            KIND_DRAG_ENTER => Some(UiEvent::DragEnter { x: a, y: b, mods: flags & 0x0F }),
            KIND_DRAG_MOTION => Some(UiEvent::DragMotion { x: a, y: b, mods: flags & 0x0F }),
            KIND_DRAG_LEAVE => Some(UiEvent::DragLeave),
            KIND_DROP => Some(UiEvent::Drop { x: a, y: b, mods: flags & 0x0F }),
            KIND_IME_PREEDIT => Some(UiEvent::ImePreedit { cursor_start: a as u32, cursor_end: b as u32, len: extra }),
            KIND_IME_COMMIT => Some(UiEvent::ImeCommit { len: extra }),
            KIND_IME_CANCEL => Some(UiEvent::ImeCancel),
            KIND_IME_DELETE_SURROUNDING => Some(UiEvent::ImeDeleteSurrounding { before: a as u32, after: b as u32 }),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all_ui_events() {
        let cases = [
            UiEvent::Key { usage: 0x04, pressed: true, repeat: false, mods: MOD_CTRL | MOD_SHIFT, ch: 'A' as u32 },
            UiEvent::Key { usage: 0x2A, pressed: true, repeat: true, mods: 0, ch: 0 },
            UiEvent::PointerMove { x: -12, y: 420, mods: MOD_ALT },
            UiEvent::PointerButton { button: BTN_BACK, pressed: true, x: 100, y: 200, mods: MOD_SUPER },
            UiEvent::PointerButton { button: BTN_FORWARD, pressed: false, x: 100, y: 200, mods: 0 },
            UiEvent::PointerWheel { dx: 0, dy: -3, dx_120: 15, dy_120: -360, mods: 0 },
            UiEvent::Configure { width: 1280, height: 800, flags: configure_flags(true, true, 5), serial: 42, scale_pct: 150 },
            UiEvent::Close,
            UiEvent::PointerLeave,
            UiEvent::text("éñü").unwrap(),
            UiEvent::A11yPerform { node_id: 17, action: 1 },
            UiEvent::DragEnter { x: 40, y: 50, mods: MOD_SHIFT },
            UiEvent::DragMotion { x: 45, y: 55, mods: 0 },
            UiEvent::DragLeave,
            UiEvent::Drop { x: 48, y: 60, mods: MOD_CTRL },
            UiEvent::ImePreedit { cursor_start: 2, cursor_end: 5, len: 9 },
            UiEvent::ImeCommit { len: 12 },
            UiEvent::ImeCancel,
            UiEvent::ImeDeleteSurrounding { before: 3, after: 1 },
        ];
        let st = SurfaceState {
            width: 1280,
            height: 800,
            flags: configure_flags(true, true, 4) | CONFIGURE_CLOSED,
            serial: 0x1_0000_002A,
            scale_pct: 200,
            accent: 3,
            keymap: 2,
        };
        assert_eq!(SurfaceState::decode_words(&st.encode_words()), Some(st));
        assert!(st.focused() && st.dark() && st.closed() && st.tile() == 4);
        assert_eq!(SurfaceState::decode_words(&[0; STATE_SLOT_WORDS]), None);
        for ev in cases {
            let enc = ev.encode();
            assert_eq!(UiEvent::decode(&enc), Some(ev));
        }
        assert_eq!(configure_tile(configure_flags(false, true, 5)), 5);
        assert_eq!(UiEvent::text("éñü").unwrap().text_str(), Some("éñü"));
        assert_eq!(UiEvent::decode(&[0u8; RECORD_SIZE]), None);
        assert_eq!(UiEvent::decode(&[99u8; RECORD_SIZE]), None);
    }

    #[test]
    fn retired_and_hostile_records_are_refused() {
        // The separate focus (6) and theme (7) records of formats 1 and 2.
        for kind in [6u8, 7] {
            let mut rec = [0u8; RECORD_SIZE];
            rec[0] = kind;
            rec[1] = 1;
            assert_eq!(UiEvent::decode(&rec), None);
        }
        // A Configure without a serial, without a scale, or with undefined flags.
        let good = UiEvent::Configure { width: 640, height: 480, flags: 1, serial: 7, scale_pct: 100 }.encode();
        let mut no_serial = good;
        no_serial[12..16].fill(0);
        assert_eq!(UiEvent::decode(&no_serial), None);
        let mut no_scale = good;
        no_scale[2..4].fill(0);
        assert_eq!(UiEvent::decode(&no_scale), None);
        let mut bad_flags = good;
        bad_flags[1] = 0x80;
        assert_eq!(UiEvent::decode(&bad_flags), None);

        // Hostile Text records: zero length, length > 14, invalid UTF-8 bytes must all decode to None.
        let mut bad_zero = [0u8; RECORD_SIZE];
        bad_zero[0] = KIND_TEXT;
        assert_eq!(UiEvent::decode(&bad_zero), None);

        let mut bad_over = [0u8; RECORD_SIZE];
        bad_over[0] = KIND_TEXT;
        bad_over[1] = 15;
        assert_eq!(UiEvent::decode(&bad_over), None);

        let mut bad_utf8 = [0u8; RECORD_SIZE];
        bad_utf8[0] = KIND_TEXT;
        bad_utf8[1] = 2;
        bad_utf8[2] = 0xFF;
        bad_utf8[3] = 0xFE;
        assert_eq!(UiEvent::decode(&bad_utf8), None);
    }
}
