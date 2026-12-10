//! Total, panic-free USB HID Report Descriptor parser, stateful multi-Report-ID
//! HID event decoder (6KRO, NKRO, pointer, wheel, tablet, composite), and per-device
//! badge router.
#![forbid(unsafe_code)]

use crate::usb::{HID_PROTO_KEYBOARD, HID_PROTO_MOUSE, HID_SUBCLASS_BOOT};
use silica_input::{BTN_BACK, BTN_FORWARD, BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, Event, normalize_abs};

pub const MAX_REPORT_LAYOUTS: usize = 16;
pub const MAX_KEYS: usize = 12;
pub const MAX_HID_ROUTES: usize = 32;

/// Maximum NKRO key-bitmap width supported (240 keys = 30 bytes, usages `0x00..=0xEF`).
const MAX_NKRO_BYTES: usize = 30;
const MAX_NKRO_BITS: u32 = (MAX_NKRO_BYTES * 8) as u32;

/// Scratch table capacity for distinct Report IDs during descriptor parsing so
/// vendor/consumer/system Report IDs never crowd out active input layouts.
const MAX_PARSE_REPORT_IDS: usize = 32;

/// Maximum supported HID input report length in bits (64 bytes = 512 bits).
const MAX_REPORT_BITS: u32 = 512;

/// USB HID Usage Page 0x07 (Keyboard/Keypad) special error/phantom codes.
pub const KEY_ERR_ROLLOVER: u8 = 0x01;
pub const KEY_POST_FAIL: u8 = 0x02;
pub const KEY_ERR_UNDEFINED: u8 = 0x03;

const USAGE_PAGE_GENERIC_DESKTOP: u16 = 0x01;
const USAGE_PAGE_KEYBOARD: u16 = 0x07;
const USAGE_PAGE_BUTTON: u16 = 0x09;
const USAGE_PAGE_CONSUMER: u16 = 0x0C;

const AX_REL_X: usize = 0;
const AX_REL_Y: usize = 1;
const AX_ABS_X: usize = 2;
const AX_ABS_Y: usize = 3;
const AX_WHEEL_Y: usize = 4;
const AX_WHEEL_X: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HidKind {
    Keyboard,
    Pointer,
    Tablet,
    Composite,
}

impl HidKind {
    /// Returns `(devmgr_driver_name, fallback_display_label)`.
    pub const fn meta(self) -> (&'static str, &'static str) {
        match self {
            Self::Keyboard => ("usbkbd", "USB HID Keyboard"),
            Self::Pointer => ("usbmouse", "USB HID Mouse"),
            Self::Tablet => ("usbtablet", "USB HID Tablet"),
            Self::Composite => ("usbhid", "USB HID Input"),
        }
    }
}

/// Pure per-HID-interface pre-badged capability route entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HidRoute {
    pub badge: u64,
    pub slot_id: u8,
    pub hid_idx: u8,
    pub kind: HidKind,
}

/// Monotonic non-zero badge allocator and lookup table for per-device `Class::Input` routing.
#[derive(Clone, Debug)]
pub struct BadgeRouter {
    next_badge: u64,
    entries: [Option<HidRoute>; MAX_HID_ROUTES],
}

impl Default for BadgeRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl BadgeRouter {
    pub const fn new() -> Self {
        Self { next_badge: 1, entries: [None; MAX_HID_ROUTES] }
    }

    pub fn register(&mut self, slot_id: u8, hid_idx: u8, kind: HidKind) -> Option<u64> {
        let free = self.entries.iter().position(Option::is_none)?;
        let badge = self.next_badge;
        self.next_badge = self.next_badge.checked_add(1)?;
        self.entries[free] = Some(HidRoute { badge, slot_id, hid_idx, kind });
        Some(badge)
    }

    pub fn lookup(&self, badge: u64) -> Option<HidRoute> {
        if badge == 0 {
            return None;
        }
        self.entries.iter().flatten().copied().find(|r| r.badge == badge)
    }

    pub fn unregister_badge(&mut self, badge: u64) -> Option<HidRoute> {
        self.entries.iter_mut().find(|e| e.is_some_and(|r| r.badge == badge))?.take()
    }

    pub fn unregister_slot(&mut self, slot_id: u8) -> usize {
        let mut removed = 0;
        for slot in &mut self.entries {
            if slot.is_some_and(|r| r.slot_id == slot_id) {
                *slot = None;
                removed += 1;
            }
        }
        removed
    }

    pub fn count(&self) -> usize {
        self.entries.iter().filter(|e| e.is_some()).count()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BitField {
    pub bit_offset: u16,
    pub bit_size: u8,
    pub logical_min: i32,
    pub logical_max: i32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReportLayout {
    pub report_id: u8,
    /// Bit offset of 8-bit modifier key bitmap (`0xE0..=0xE7`).
    pub kbd_mods: Option<u16>,
    /// `(bit_offset, count)` of 8-bit keyboard usage array (e.g. 6KRO boot array).
    pub kbd_keys: Option<(u16, u8)>,
    /// `(bit_offset, bit_count, first_usage)` of 1-bit NKRO keyboard bitmap.
    pub kbd_bitmap: Option<(u16, u8, u8)>,
    /// `(bit_offset, count, first_button_usage)` of 1-bit button bitmap.
    pub buttons: Option<(u16, u8, u8)>,
    /// `[RelX, RelY, AbsX, AbsY, WheelY, WheelX]`.
    pub axes: [Option<BitField>; 6],
}

const EMPTY_LAYOUT: ReportLayout =
    ReportLayout { report_id: 0, kbd_mods: None, kbd_keys: None, kbd_bitmap: None, buttons: None, axes: [None; 6] };

impl ReportLayout {
    /// Returns `(has_kbd, has_rel_or_wheel, has_abs_xy, has_buttons)`.
    pub const fn flags(&self) -> (bool, bool, bool, bool) {
        let has_kbd = self.kbd_mods.is_some() || self.kbd_keys.is_some() || self.kbd_bitmap.is_some();
        let has_rel = self.axes[AX_REL_X].is_some()
            || self.axes[AX_REL_Y].is_some()
            || self.axes[AX_WHEEL_Y].is_some()
            || self.axes[AX_WHEEL_X].is_some();
        let has_abs = self.axes[AX_ABS_X].is_some() && self.axes[AX_ABS_Y].is_some();
        let has_btn = self.buttons.is_some();
        (has_kbd, has_rel, has_abs, has_btn)
    }

    pub const fn has_any_input(&self) -> bool {
        let (k, r, a, b) = self.flags();
        k || r || a || b
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HidMap {
    pub uses_report_ids: bool,
    pub count: usize,
    pub layouts: [ReportLayout; MAX_REPORT_LAYOUTS],
}

impl HidMap {
    const fn single(layout: ReportLayout) -> Self {
        let mut layouts = [EMPTY_LAYOUT; MAX_REPORT_LAYOUTS];
        layouts[0] = layout;
        Self { uses_report_ids: layout.report_id != 0, count: 1, layouts }
    }

    pub const fn boot_keyboard() -> Self {
        Self::single(ReportLayout { kbd_mods: Some(0), kbd_keys: Some((16, 6)), ..EMPTY_LAYOUT })
    }

    pub const fn boot_mouse() -> Self {
        const fn axis8(bit_offset: u16) -> Option<BitField> {
            Some(BitField { bit_offset, bit_size: 8, logical_min: -127, logical_max: 127 })
        }
        Self::single(ReportLayout { buttons: Some((0, 5, 1)), axes: [axis8(8), axis8(16), None, None, axis8(24), None], ..EMPTY_LAYOUT })
    }

    pub const fn boot_fallback(subclass: u8, protocol: u8) -> Option<Self> {
        match (subclass, protocol) {
            (HID_SUBCLASS_BOOT, HID_PROTO_KEYBOARD) => Some(Self::boot_keyboard()),
            (HID_SUBCLASS_BOOT, HID_PROTO_MOUSE) => Some(Self::boot_mouse()),
            _ => None,
        }
    }

    pub fn kind(&self) -> Option<HidKind> {
        let mut kbd = false;
        let mut rel = false;
        let mut abs = false;
        let mut btn = false;
        for layout in &self.layouts[..self.count] {
            let (k, r, a, b) = layout.flags();
            kbd |= k;
            rel |= r;
            abs |= a;
            btn |= b;
        }
        match (kbd, rel || btn, abs) {
            (true, true, _) | (true, _, true) => Some(HidKind::Composite),
            (true, false, false) => Some(HidKind::Keyboard),
            (false, _, true) => Some(HidKind::Tablet),
            (false, true, false) => Some(HidKind::Pointer),
            (false, false, false) => None,
        }
    }
}

#[derive(Clone, Copy, Default)]
struct GlobalState {
    usage_page: u16,
    logical_min: i32,
    logical_max: i32,
    logical_max_u: u32,
    report_size: u32,
    report_count: u32,
    report_id: u8,
}

#[derive(Clone, Copy, Default)]
struct LocalState {
    usages: [u32; 32],
    usage_len: usize,
    usage_min: Option<u32>,
    usage_max: Option<u32>,
}

impl LocalState {
    fn usage_for(&self, index: usize, default_page: u16) -> Option<(u16, u16)> {
        let raw = if self.usage_len > 0 {
            self.usages[index.min(self.usage_len - 1)]
        } else {
            let cur = self.usage_min?.saturating_add(index as u32);
            self.usage_max.map_or(cur, |max| cur.min(max))
        };
        let page = if raw > 0xFFFF { (raw >> 16) as u16 } else { default_page };
        Some((page, (raw & 0xFFFF) as u16))
    }
}

#[derive(Clone, Copy)]
struct ParseSlot {
    report_id: u8,
    bit_offset: u16,
    layout: ReportLayout,
}

const EMPTY_PARSE_SLOT: ParseSlot = ParseSlot { report_id: 0, bit_offset: 0, layout: EMPTY_LAYOUT };

struct ParseTable {
    count: usize,
    slots: [ParseSlot; MAX_PARSE_REPORT_IDS],
}

impl ParseTable {
    const fn new() -> Self {
        Self { count: 0, slots: [EMPTY_PARSE_SLOT; MAX_PARSE_REPORT_IDS] }
    }

    fn find_or_insert(&mut self, report_id: u8) -> Option<usize> {
        if let Some(i) = self.slots[..self.count].iter().position(|s| s.report_id == report_id) {
            return Some(i);
        }
        if self.count >= MAX_PARSE_REPORT_IDS {
            return None;
        }
        let idx = self.count;
        self.slots[idx] = ParseSlot { report_id, bit_offset: 0, layout: ReportLayout { report_id, ..EMPTY_LAYOUT } };
        self.count += 1;
        Some(idx)
    }
}

fn read_item_val(d: &[u8]) -> (u32, i32) {
    match d.len() {
        1 => (d[0] as u32, (d[0] as i8) as i32),
        2 => (u16::from_le_bytes([d[0], d[1]]) as u32, i16::from_le_bytes([d[0], d[1]]) as i32),
        4 => {
            let u = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
            (u, u as i32)
        }
        _ => (0, 0),
    }
}

fn record_input_item(layout: &mut ReportLayout, base: u16, uval: u32, g: &GlobalState, local: &LocalState) {
    let is_var = (uval & 2) != 0;
    let is_rel = (uval & 4) != 0;
    let lmax = if g.logical_min >= 0 && g.logical_max < 0 { g.logical_max_u.min(i32::MAX as u32) as i32 } else { g.logical_max };

    if !is_var {
        // Array input: 8-bit keyboard usage array (e.g., standard 6KRO boot array).
        let is_kbd_page =
            g.usage_page == USAGE_PAGE_KEYBOARD || local.usage_for(0, g.usage_page).is_some_and(|(p, _)| p == USAGE_PAGE_KEYBOARD);
        if is_kbd_page && g.report_size == 8 && g.report_count > 0 {
            let count = g.report_count.min(MAX_KEYS as u32) as u8;
            layout.kbd_keys.get_or_insert((base, count));
        }
        return;
    }

    if g.report_size == 0 || g.report_size > 32 || g.report_count == 0 {
        return;
    }

    let first = local.usage_for(0, g.usage_page);

    if g.report_size == 1 {
        if first == Some((USAGE_PAGE_KEYBOARD, 0xE0)) && g.report_count == 8 {
            layout.kbd_mods.get_or_insert(base);
            return;
        }
        if let Some((USAGE_PAGE_KEYBOARD, first_usage)) = first
            && first_usage < 0xE0
        {
            let bits = g.report_count.min(MAX_NKRO_BITS) as u8;
            layout.kbd_bitmap.get_or_insert((base, bits, first_usage as u8));
            return;
        }
        if let Some((USAGE_PAGE_BUTTON, first_btn)) = first
            && first_btn >= 1
        {
            let count = g.report_count.min(16) as u8;
            layout.buttons.get_or_insert((base, count, first_btn.min(255) as u8));
            return;
        }
    }

    let count = g.report_count.min(32) as usize;
    for i in 0..count {
        let Some((page, usage)) = local.usage_for(i, g.usage_page) else {
            continue;
        };
        let axis = match (page, usage, is_rel) {
            (USAGE_PAGE_GENERIC_DESKTOP, 0x30, true) => AX_REL_X,
            (USAGE_PAGE_GENERIC_DESKTOP, 0x31, true) => AX_REL_Y,
            (USAGE_PAGE_GENERIC_DESKTOP, 0x30, false) => AX_ABS_X,
            (USAGE_PAGE_GENERIC_DESKTOP, 0x31, false) => AX_ABS_Y,
            (USAGE_PAGE_GENERIC_DESKTOP, 0x38, true) => AX_WHEEL_Y,
            (USAGE_PAGE_CONSUMER, 0x0238, true) => AX_WHEEL_X,
            _ => continue,
        };
        layout.axes[axis].get_or_insert(BitField {
            bit_offset: base + (i as u16) * (g.report_size as u16),
            bit_size: g.report_size as u8,
            logical_min: g.logical_min,
            logical_max: lmax,
        });
    }
}

/// Total, panic-free USB HID Report Descriptor parser.
///
/// Tracks bit offsets independently for up to 32 distinct Report IDs during
/// parsing and compacts recognized input layouts into `HidMap` (up to
/// `MAX_REPORT_LAYOUTS = 16`), so vendor/consumer/system Report IDs on real
/// wireless receivers and gaming peripherals never crowd out mouse/keyboard reports.
pub fn parse_report_descriptor(desc: &[u8]) -> Option<HidMap> {
    let mut table = ParseTable::new();
    let mut uses_report_ids = false;
    let mut global = GlobalState::default();
    let mut stack = [GlobalState::default(); 8];
    let mut depth = 0usize;
    let mut local = LocalState::default();
    let mut pos = 0usize;

    for _ in 0..2048 {
        if pos >= desc.len() {
            break;
        }
        let head = desc[pos];
        pos += 1;

        // Long item (0xFE): skip data_size + tag byte + payload.
        if head == 0xFE {
            let Some(next) =
                (pos + 2 <= desc.len()).then(|| pos.checked_add(2)?.checked_add(desc[pos] as usize)).flatten().filter(|&n| n <= desc.len())
            else {
                break;
            };
            pos = next;
            continue;
        }

        let size = [0, 1, 2, 4][(head & 3) as usize];
        if pos + size > desc.len() {
            break;
        }
        let (uval, ival) = read_item_val(&desc[pos..pos + size]);
        let item_type = (head >> 2) & 3;
        let tag = (head >> 4) & 0xF;
        pos += size;

        match (item_type, tag) {
            // Global items
            (1, 0) => global.usage_page = uval as u16,
            (1, 1) => global.logical_min = ival,
            (1, 2) => {
                global.logical_max = ival;
                global.logical_max_u = uval;
            }
            (1, 7) => global.report_size = uval,
            (1, 8) => {
                // HID 1.11 §6.2.2.7: Report ID is 1..=255 (0 is reserved).
                if (1..=255).contains(&uval) {
                    global.report_id = uval as u8;
                    uses_report_ids = true;
                }
            }
            (1, 9) => global.report_count = uval,
            (1, 10) if depth < stack.len() => {
                stack[depth] = global;
                depth += 1;
            }
            (1, 11) if depth > 0 => {
                depth -= 1;
                global = stack[depth];
            }
            // Local items
            (2, 0) if local.usage_len < local.usages.len() => {
                local.usages[local.usage_len] = uval;
                local.usage_len += 1;
            }
            (2, 1) => local.usage_min = Some(uval),
            (2, 2) => local.usage_max = Some(uval),
            // Main items (Input = 8, Output = 9, Collection = 10, Feature = 11, End Collection = 12)
            (0, _) => {
                if tag == 8
                    && (!uses_report_ids || global.report_id != 0)
                    && let Some(slot) = table.find_or_insert(global.report_id)
                {
                    let base = table.slots[slot].bit_offset;
                    let total_bits = global.report_size.saturating_mul(global.report_count);
                    let is_data = (uval & 1) == 0;
                    if is_data && total_bits <= MAX_REPORT_BITS && (base as u32) + total_bits <= MAX_REPORT_BITS {
                        record_input_item(&mut table.slots[slot].layout, base, uval, &global, &local);
                    }
                    table.slots[slot].bit_offset = table.slots[slot].bit_offset.saturating_add(total_bits.min(MAX_REPORT_BITS) as u16);
                }
                local = LocalState::default();
            }
            _ => {}
        }
    }

    let mut map = HidMap { uses_report_ids, count: 0, layouts: [EMPTY_LAYOUT; MAX_REPORT_LAYOUTS] };
    for slot in &table.slots[..table.count] {
        if slot.layout.has_any_input() && map.count < MAX_REPORT_LAYOUTS {
            map.layouts[map.count] = slot.layout;
            map.count += 1;
        }
    }

    (map.count > 0 && map.kind().is_some()).then_some(map)
}

pub fn extract_u32(bytes: &[u8], bit_offset: u16, bit_size: u8) -> Option<u32> {
    if bit_size == 0 || bit_size > 32 || (bit_offset as usize).checked_add(bit_size as usize)? > bytes.len().saturating_mul(8) {
        return None;
    }
    let mut val = 0u32;
    for i in 0..(bit_size as usize) {
        let p = bit_offset as usize + i;
        val |= (((bytes[p / 8] >> (p % 8)) & 1) as u32) << i;
    }
    Some(val)
}

pub fn extract_i32(bytes: &[u8], bit_offset: u16, bit_size: u8) -> Option<i32> {
    let raw = extract_u32(bytes, bit_offset, bit_size)?;
    if bit_size == 32 {
        return Some(raw as i32);
    }
    let sign = 1u32 << (bit_size - 1);
    if (raw & sign) != 0 { Some((raw | !((1u32 << bit_size) - 1)) as i32) } else { Some(raw as i32) }
}

const fn usb_button_code(usb_btn: u8) -> u16 {
    const MAP: [u16; 5] = [BTN_LEFT, BTN_RIGHT, BTN_MIDDLE, BTN_BACK, BTN_FORWARD];
    if usb_btn >= 1 && usb_btn <= 5 { MAP[(usb_btn - 1) as usize] } else { usb_btn as u16 }
}

fn emit_bit_diff(prev: &mut u16, cur: u16, count: u8, mut mk: impl FnMut(u8, bool) -> Event, emit: &mut impl FnMut(Event)) {
    let diff = cur ^ *prev;
    for i in 0..count {
        if (diff & (1 << i)) != 0 {
            emit(mk(i, (cur & (1 << i)) != 0));
        }
    }
    *prev = cur;
}

/// Per-Report-ID state so multi-Report-ID composite devices never cross-contaminate
/// held modifiers, keys, NKRO bitmaps, or mouse buttons across distinct Report IDs.
#[derive(Clone, Copy, Debug)]
struct LayoutState {
    prev_mods: u16,
    prev_keys: [u8; MAX_KEYS],
    prev_buttons: u16,
    buttons_first: u8,
    prev_bitmap: [u8; MAX_NKRO_BYTES],
    bitmap_first: u8,
    bitmap_count: u8,
}

const EMPTY_STATE: LayoutState = LayoutState {
    prev_mods: 0,
    prev_keys: [0; MAX_KEYS],
    prev_buttons: 0,
    buttons_first: 1,
    prev_bitmap: [0; MAX_NKRO_BYTES],
    bitmap_first: 0,
    bitmap_count: 0,
};

#[derive(Clone, Debug)]
pub struct HidDecoder {
    map: HidMap,
    states: [LayoutState; MAX_REPORT_LAYOUTS],
}

impl HidDecoder {
    pub const fn new(map: HidMap) -> Self {
        Self { map, states: [EMPTY_STATE; MAX_REPORT_LAYOUTS] }
    }

    pub fn kind(&self) -> Option<HidKind> {
        self.map.kind()
    }

    pub fn decode_report(&mut self, raw: &[u8], mut emit: impl FnMut(Event)) {
        let layouts = &self.map.layouts[..self.map.count];
        let (layout_idx, payload) = if self.map.uses_report_ids {
            let Some((&id, rest)) = raw.split_first() else {
                return;
            };
            let Some(idx) = layouts.iter().position(|l| l.report_id == id) else {
                return;
            };
            (idx, rest)
        } else {
            let Some(idx) = layouts.iter().position(|l| l.report_id == 0).or_else(|| (!layouts.is_empty()).then_some(0)) else {
                return;
            };
            (idx, raw)
        };

        let layout = self.map.layouts[layout_idx];
        let state = &mut self.states[layout_idx];

        // 1. Keyboard modifier bits (0xE0..=0xE7).
        if let Some(mbit) = layout.kbd_mods
            && let Some(mods) = extract_u32(payload, mbit, 8).map(|v| v as u16)
        {
            emit_bit_diff(&mut state.prev_mods, mods, 8, |i, down| Event::Key { usage: 0x00E0 + i as u16, down }, &mut emit);
        }

        // 2. Keyboard usage array (6KRO / boot keyboard) with phantom/error protection.
        //    Any ErrorRollOver (0x01), POSTFail (0x02), or ErrorUndefined (0x03) byte
        //    causes the entire key array to be ignored while preserving currently held keys.
        if let Some((kbit, cnt)) = layout.kbd_keys {
            let n = (cnt as usize).min(MAX_KEYS);
            let mut cur = [0u8; MAX_KEYS];
            let mut phantom = false;
            let mut complete = n > 0;
            for (i, slot) in cur.iter_mut().enumerate().take(n) {
                if let Some(c) = extract_u32(payload, kbit + (i as u16) * 8, 8) {
                    let code = c as u8;
                    *slot = code;
                    if matches!(code, KEY_ERR_ROLLOVER..=KEY_ERR_UNDEFINED) {
                        phantom = true;
                    }
                } else {
                    complete = false;
                    break;
                }
            }
            if complete && !phantom {
                // Deduplicate active keycodes so a malformed report containing the same
                // usage twice never emits duplicate press or duplicate release events.
                for i in 0..n {
                    let code = cur[i];
                    if code < 4 || cur[..i].contains(&code) {
                        cur[i] = 0;
                    }
                }
                for &old in &state.prev_keys[..n] {
                    if old >= 4 && !cur[..n].contains(&old) {
                        emit(Event::Key { usage: old as u16, down: false });
                    }
                }
                for &code in &cur[..n] {
                    if code >= 4 && !state.prev_keys[..n].contains(&code) {
                        emit(Event::Key { usage: code as u16, down: true });
                    }
                }
                state.prev_keys = cur;
            }
        }

        // 3. NKRO keyboard 1-bit usage bitmap.
        if let Some((bbit, bit_count, first_usage)) = layout.kbd_bitmap {
            let total = (bit_count as usize).min(MAX_NKRO_BITS as usize);
            if total > 0 && (bbit as usize) + total <= payload.len().saturating_mul(8) {
                state.bitmap_first = first_usage;
                state.bitmap_count = total as u8;
                for i in 0..total {
                    let cur_down = extract_u32(payload, bbit + i as u16, 1).unwrap_or(0) != 0;
                    let byte_idx = i / 8;
                    let mask = 1u8 << (i % 8);
                    let prev_down = (state.prev_bitmap[byte_idx] & mask) != 0;
                    if cur_down != prev_down {
                        if cur_down {
                            state.prev_bitmap[byte_idx] |= mask;
                        } else {
                            state.prev_bitmap[byte_idx] &= !mask;
                        }
                        let usage = first_usage as u16 + i as u16;
                        if usage >= 4 {
                            emit(Event::Key { usage, down: cur_down });
                        }
                    }
                }
            }
        }

        // 4. Pointer / tablet buttons.
        if let Some((bbit, cnt, first)) = layout.buttons {
            let count = cnt.min(16);
            if let Some(btns) = extract_u32(payload, bbit, count).map(|v| v as u16) {
                state.buttons_first = first;
                emit_bit_diff(
                    &mut state.prev_buttons,
                    btns,
                    count,
                    |i, down| Event::Button { code: usb_button_code(first.saturating_add(i)), down },
                    &mut emit,
                );
            }
        }

        // 5. Relative X/Y motion.
        let clamp_rel = |ax: usize| -> i16 {
            layout.axes[ax]
                .and_then(|b| extract_i32(payload, b.bit_offset, b.bit_size))
                .unwrap_or(0)
                .clamp(i16::MIN as i32, i16::MAX as i32) as i16
        };
        let dx = clamp_rel(AX_REL_X);
        let dy = clamp_rel(AX_REL_Y);
        if dx != 0 || dy != 0 {
            emit(Event::RelMotion { dx, dy });
        }

        // 6. Absolute X/Y motion (tablets / touchscreens).
        let read_abs = |f: BitField| -> Option<i32> {
            if f.logical_min < 0 {
                extract_i32(payload, f.bit_offset, f.bit_size)
            } else {
                extract_u32(payload, f.bit_offset, f.bit_size).map(|v| v.min(i32::MAX as u32) as i32)
            }
        };
        if let (Some(fx), Some(fy)) = (layout.axes[AX_ABS_X], layout.axes[AX_ABS_Y])
            && let (Some(rx), Some(ry)) = (read_abs(fx), read_abs(fy))
        {
            emit(Event::AbsMotion {
                x: normalize_abs(rx, fx.logical_min, fx.logical_max),
                y: normalize_abs(ry, fy.logical_min, fy.logical_max),
            });
        }

        // 7. Vertical & horizontal scroll wheels.
        let wx = clamp_rel(AX_WHEEL_X);
        let wy = clamp_rel(AX_WHEEL_Y);
        if wx != 0 || wy != 0 {
            emit(Event::Wheel { dx: wx, dy: wy });
        }
    }

    pub fn release_all(&mut self, mut emit: impl FnMut(Event)) {
        for idx in 0..self.map.count {
            let state = &mut self.states[idx];
            emit_bit_diff(&mut state.prev_mods, 0, 8, |i, down| Event::Key { usage: 0x00E0 + i as u16, down }, &mut emit);
            for k in core::mem::take(&mut state.prev_keys) {
                if k >= 4 {
                    emit(Event::Key { usage: k as u16, down: false });
                }
            }
            let nkro_total = (state.bitmap_count as usize).min(MAX_NKRO_BITS as usize);
            let nkro_first = state.bitmap_first as u16;
            for i in 0..nkro_total {
                let byte_idx = i / 8;
                let mask = 1u8 << (i % 8);
                if (state.prev_bitmap[byte_idx] & mask) != 0 {
                    state.prev_bitmap[byte_idx] &= !mask;
                    let usage = nkro_first + i as u16;
                    if usage >= 4 {
                        emit(Event::Key { usage, down: false });
                    }
                }
            }
            let first_btn = state.buttons_first.max(1);
            emit_bit_diff(
                &mut state.prev_buttons,
                0,
                16,
                |i, down| Event::Button { code: usb_button_code(first_btn.saturating_add(i)), down },
                &mut emit,
            );
        }
    }
}
