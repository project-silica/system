use alloc::string::String;
use alloc::vec::Vec;
use silica_idl_rt::{Array, CallError, TransportError};
use silica_protocols::ui::compositor::{self, Anchor, SurfaceRole};
use silica_protocols::ui::events::{
    CONFIGURE_CLOSED, CONFIGURE_DARK, CONFIGURE_FOCUSED, EVENT_RING_VERSION, RECORD_SIZE, STATE_SLOT_OFFSET, STATE_SLOT_WORDS,
    SurfaceState, UiEvent, configure_tile,
};
use silica_protocols::ui::surface::{self, Cursor, MaterialKind, MaterialRegion, Rect as WireRect, Tile};
use silica_shm::ring;
use silica_shm::seqlock::SeqSlotReader;

use crate::platform::{Grant, Platform};
use silica_ui::a11y::{A11yNode, A11yTree, encode_a11y_frame};
use silica_ui::gamma::Canvas;

pub const MAX_SURFACE_WIDTH: u32 = silica_protocols::ui::MAX_SURFACE_DIM;
pub const MAX_SURFACE_HEIGHT: u32 = silica_protocols::ui::MAX_SURFACE_DIM;

pub const SIG_COMPOSITOR_RESTART: u64 = 1 << 0;
pub const SIG_SURFACE_EVENTS: u64 = 1 << 16;
pub const SIG_FRAME_DONE: u64 = 1 << 17;
pub const APP_SIGNAL_SHIFT: u32 = 32;

pub const fn app_signal_bit(app_bit: u8) -> Option<u64> {
    if app_bit < 32 { Some(1u64 << (APP_SIGNAL_SHIFT + app_bit as u32)) } else { None }
}

const UI_EVENT_RING_CAP: u32 = 128;

pub const MAX_CLIPBOARD_BYTES: usize = 4096;

pub fn surface_frame_bits(width: u32, height: u32) -> Option<u8> {
    let pixels = (width as usize).checked_mul(height as usize)?;
    let bytes = pixels.checked_mul(4)?;
    let pow2 = bytes.max(4096).checked_next_power_of_two()?;
    Some(pow2.trailing_zeros().max(12) as u8)
}

pub const fn tile_from_configure_flags(flags: u32) -> Tile {
    match configure_tile(flags) {
        2 => Tile::Left,
        3 => Tile::Right,
        4 => Tile::Maximized,
        5 => Tile::Minimized,
        6 => Tile::Fullscreen,
        _ => Tile::Floating,
    }
}

pub const fn next_split_tile(current: Tile) -> Tile {
    match current {
        Tile::Left => Tile::Right,
        Tile::Right => Tile::Floating,
        _ => Tile::Left,
    }
}

pub const fn next_expand_tile(current: Tile) -> Tile {
    match current {
        Tile::Maximized => Tile::Floating,
        _ => Tile::Maximized,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderControl {
    Minimize,
    Split,
    Expand,
    Close,
}

#[derive(Clone, Debug)]
pub struct SurfaceSpec {
    pub title: String,
    pub role: SurfaceRole,
    pub min_width: u32,
    pub min_height: u32,
    pub glass_height: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lost {
    PeerGone,
    Revoked,
}

fn changed_bounds(old: &[u32], new: &[u32], width: usize) -> Option<WireRect> {
    let (mut left, mut top, mut right, mut bottom) = (width, usize::MAX, 0, 0);
    for (y, (a, b)) in old.chunks_exact(width).zip(new.chunks_exact(width)).enumerate() {
        if a == b {
            continue;
        }
        top = top.min(y);
        bottom = y + 1;
        if let Some(x) = a[..left].iter().zip(&b[..left]).position(|(a, b)| a != b) {
            left = x;
        }
        if let Some(x) = a[right..].iter().zip(&b[right..]).rposition(|(a, b)| a != b) {
            right += x + 1;
        }
    }
    (bottom > 0).then(|| WireRect { x: left as i32, y: top as i32, width: (right - left) as u32, height: (bottom - top) as u32 })
}

struct PixelBuffers<P: Platform> {
    bufs: [Option<P::Pixels>; 2],
    bits: u8,
    width: u32,
    height: u32,
    drawing: usize,
    double: bool,
}

impl<P: Platform> PixelBuffers<P> {
    const fn new() -> Self {
        Self { bufs: [None, None], bits: 0, width: 0, height: 0, drawing: 0, double: false }
    }

    fn attach(
        &mut self,
        surf: &mut surface::Client<P::Chan, P::Handle>,
        width: u32,
        height: u32,
        serial: Option<u64>,
    ) -> Result<(), CallError<surface::Error>> {
        let need = surface_frame_bits(width, height).ok_or(CallError::Error(surface::Error::InvalidSize))?;
        let shown = if self.double { self.drawing ^ 1 } else { 0 };
        let old_bits = self.bits;
        let mut kept: Option<P::Pixels> = None;
        if need > self.bits || self.bufs[0].is_none() {
            let mut on_screen = self.bufs[shown].take();
            self.bufs = [None, None];
            P::trim();
            let fresh = match P::pixels(need) {
                Some(b) => b,
                None => {
                    on_screen = None;
                    self.bits = 0;
                    P::trim();
                    P::pixels(need).ok_or(CallError::Error(surface::Error::BadMemory))?
                }
            };
            kept = on_screen;
            self.bufs[0] = Some(fresh);
            self.bits = need;
        }
        let refused = |this: &mut Self, kept: Option<P::Pixels>, e| {
            if let Some(old) = kept {
                this.bits = old_bits;
                this.bufs = [Some(old), None];
            }
            this.double = false;
            this.drawing = 0;
            Err(e)
        };
        let Some(front) = self.bufs[0].as_ref() else {
            return Err(CallError::Error(surface::Error::BadMemory));
        };
        let Some(lent) = P::lend_pixels(front) else {
            return refused(self, kept, CallError::Error(surface::Error::BadMemory));
        };
        if let Some(serial) = serial
            && let Err(e) = surf.ack_configure(serial)
        {
            return refused(self, kept, e);
        }
        if let Err(e) = surf.attach(lent, width, height, width) {
            return refused(self, kept, e);
        }
        drop(kept);
        P::trim();
        self.width = width;
        self.height = height;
        self.drawing = 0;
        self.double = false;

        if self.bufs[1].is_none() {
            self.bufs[1] = P::pixels(self.bits);
        }
        let lent_back = self.bufs[1].as_ref().and_then(|b| P::lend_pixels(b));
        match lent_back.map(|cap| surf.attach_back(cap)) {
            Some(Ok(_)) => {
                self.double = true;
                self.drawing = 1;
            }
            Some(Err(e @ CallError::Transport(TransportError::PeerGone | TransportError::Revoked))) => return Err(e),
            _ => self.bufs[1] = None,
        }
        Ok(())
    }

    fn drawing_words(&mut self) -> Option<&mut [u32]> {
        let px = (self.width as usize).checked_mul(self.height as usize)?;
        self.bufs[self.drawing].as_mut().and_then(|b| P::pixel_words(b).get_mut(..px))
    }

    fn presented(&mut self) {
        if self.double {
            self.drawing ^= 1;
        }
    }
}

struct Conn<P: Platform> {
    surface: surface::Client<P::Chan, P::Handle>,
    pixels: PixelBuffers<P>,
    _event_ring_mem: P::Shared,
    events: ring::Consumer<RECORD_SIZE>,
    state_slot: SeqSlotReader<STATE_SLOT_WORDS>,
    a11y_frame: Option<(P::Shared, u8)>,
    last_a11y_gen: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SurfaceKind {
    Window,
    Panel { anchor: Anchor, exclusive_zone: u32 },
    Popup { parent_surface_id: u32, anchor_x: i32, anchor_y: i32 },
    PopupV2 { parent_surface_id: u32, anchor_x: i32, anchor_y: i32, anchor_w: u32, anchor_h: u32, grab: bool, activate: bool },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImeReadData {
    pub kind: u32,
    pub text: String,
    pub cursor_start: u32,
    pub cursor_end: u32,
    pub delete_before: u32,
    pub delete_after: u32,
}

pub struct Surface<P: Platform> {
    compositor: compositor::Client<P::Chan, P::Handle>,
    make_surface_channel: fn(P::Handle) -> P::Chan,
    event_signal: u64,
    kind: SurfaceKind,
    surface_id: u32,
    spec: SurfaceSpec,
    drag_regions: Vec<WireRect>,
    control_regions: Vec<WireRect>,
    material_regions: Option<Vec<MaterialRegion>>,
    conn: Option<Conn<P>>,
    lost: Option<Lost>,
    width: u32,
    height: u32,
    scale_pct: u32,
    applied: u64,
    drawing_for: u64,
    presented: u64,
    focused: bool,
    dark_theme: bool,
    accent: u8,
    keymap: u8,
    tile: Tile,
    cursor: Cursor,
    gpu_drawn: bool,
    gpu_attached: (u32, u32),
}

impl<P: Platform> Surface<P> {
    pub fn new(compositor: compositor::Client<P::Chan, P::Handle>, spec: SurfaceSpec, width: u32, height: u32) -> Self {
        Self::with_channel_factory(compositor, P::channel_owned, spec, width, height)
    }

    pub fn with_channel_factory(
        compositor: compositor::Client<P::Chan, P::Handle>,
        make_surface_channel: fn(P::Handle) -> P::Chan,
        spec: SurfaceSpec,
        width: u32,
        height: u32,
    ) -> Self {
        let mut s = Self {
            compositor,
            make_surface_channel,
            event_signal: SIG_SURFACE_EVENTS,
            kind: SurfaceKind::Window,
            surface_id: 0,
            spec,
            drag_regions: Vec::new(),
            control_regions: Vec::new(),
            material_regions: None,
            conn: None,
            lost: None,
            width: 0,
            height: 0,
            scale_pct: 100,
            applied: 0,
            drawing_for: 0,
            presented: 0,
            focused: true,
            dark_theme: false,
            accent: 0,
            keymap: 0,
            tile: Tile::Floating,
            cursor: Cursor::Default,
            gpu_drawn: false,
            gpu_attached: (0, 0),
        };
        (s.width, s.height) = Self::clamp(width, height);
        s
    }

    pub const fn set_event_signal(&mut self, bit: u64) {
        self.event_signal = bit;
    }

    pub const fn set_gpu_drawn(&mut self) {
        self.gpu_drawn = true;
    }

    pub const fn set_kind(&mut self, kind: SurfaceKind) {
        self.kind = kind;
    }

    pub const fn surface_id(&self) -> u32 {
        self.surface_id
    }

    pub fn on(cap: P::Cap, spec: SurfaceSpec, width: u32, height: u32) -> Self {
        Self::new(compositor::Client::from(P::channel(cap)), spec, width, height)
    }

    const fn clamp(width: u32, height: u32) -> (u32, u32) {
        let w = if width == 0 {
            1
        } else if width > MAX_SURFACE_WIDTH {
            MAX_SURFACE_WIDTH
        } else {
            width
        };
        let h = if height == 0 {
            1
        } else if height > MAX_SURFACE_HEIGHT {
            MAX_SURFACE_HEIGHT
        } else {
            height
        };
        (w, h)
    }

    pub const fn compositor(&mut self) -> &mut compositor::Client<P::Chan, P::Handle> {
        &mut self.compositor
    }

    pub fn client(&mut self) -> Option<&mut surface::Client<P::Chan, P::Handle>> {
        self.conn.as_mut().map(|c| &mut c.surface)
    }

    pub const fn is_connected(&self) -> bool {
        self.conn.is_some()
    }

    pub const fn lost(&self) -> Option<Lost> {
        self.lost
    }

    pub const fn width(&self) -> u32 {
        self.width
    }

    pub const fn height(&self) -> u32 {
        self.height
    }

    pub const fn scale_pct(&self) -> u32 {
        self.scale_pct
    }

    pub fn scale_factor(&self) -> f32 {
        (self.scale_pct.clamp(100, 400) as f32) / 100.0
    }

    pub const fn behind(&self) -> bool {
        self.conn.is_some() && self.presented != self.applied
    }

    pub const fn focused(&self) -> bool {
        self.focused
    }

    pub const fn dark_theme(&self) -> bool {
        self.dark_theme
    }

    pub const fn accent(&self) -> u8 {
        self.accent
    }

    pub const fn keymap(&self) -> silica_ui::keymap::KeymapId {
        silica_ui::keymap::KeymapId::from_index(self.keymap)
    }

    pub const fn tile(&self) -> Tile {
        self.tile
    }

    pub fn title(&self) -> &str {
        &self.spec.title
    }

    pub const fn set_initial_dark_theme(&mut self, dark: bool) {
        self.dark_theme = dark;
    }

    pub fn disconnect(&mut self) {
        self.conn = None;
        self.cursor = Cursor::Default;
        P::trim();
    }

    fn drop_conn(&mut self, why: Lost) {
        self.conn = None;
        self.lost = Some(why);
        self.cursor = Cursor::Default;
        P::trim();
    }

    fn note<T, E>(&mut self, r: Result<T, CallError<E>>) -> Option<T> {
        match r {
            Ok(v) => Some(v),
            Err(CallError::Transport(TransportError::PeerGone)) => {
                self.drop_conn(Lost::PeerGone);
                None
            }
            Err(CallError::Transport(TransportError::Revoked)) => {
                self.drop_conn(Lost::Revoked);
                None
            }
            Err(_) => None,
        }
    }

    pub fn connect(&mut self) -> bool {
        self.conn = None;
        P::trim();
        let (w, h) = (self.width, self.height);
        let (min_w, min_h) = (self.spec.min_width.min(MAX_SURFACE_WIDTH), self.spec.min_height.min(MAX_SURFACE_HEIGHT));
        let (title, role) = (&self.spec.title, self.spec.role);

        let Some(event_ring_mem) = P::shared(12) else { return false };
        let Some(ring_cap) = P::lend_shared(&event_ring_mem) else { return false };
        let Some(ev_note) = P::derive(P::events(), Grant::Signal, self.event_signal) else { return false };
        let (created_surface, created_id) = match self.kind {
            SurfaceKind::Window => {
                match self.compositor.create_window(title, role, w, h, min_w, min_h, ring_cap, ev_note, EVENT_RING_VERSION) {
                    Ok(c) => (c.surface, c.surface_id),
                    Err(e) => {
                        self.lost =
                            Some(if matches!(e, CallError::Transport(TransportError::Revoked)) { Lost::Revoked } else { Lost::PeerGone });
                        return false;
                    }
                }
            }
            SurfaceKind::Panel { anchor, exclusive_zone } => {
                match self.compositor.create_panel(anchor, exclusive_zone, w, h, ring_cap, ev_note, EVENT_RING_VERSION) {
                    Ok(c) => (c.surface, c.surface_id),
                    Err(e) => {
                        self.lost =
                            Some(if matches!(e, CallError::Transport(TransportError::Revoked)) { Lost::Revoked } else { Lost::PeerGone });
                        return false;
                    }
                }
            }
            SurfaceKind::Popup { parent_surface_id, anchor_x, anchor_y } => {
                match self.compositor.create_popup(parent_surface_id, anchor_x, anchor_y, w, h, ring_cap, ev_note, EVENT_RING_VERSION) {
                    Ok(c) => (c.surface, c.surface_id),
                    Err(e) => {
                        self.lost =
                            Some(if matches!(e, CallError::Transport(TransportError::Revoked)) { Lost::Revoked } else { Lost::PeerGone });
                        return false;
                    }
                }
            }
            SurfaceKind::PopupV2 { parent_surface_id, anchor_x, anchor_y, anchor_w, anchor_h, grab, activate } => {
                match self.compositor.create_popup_v2(
                    parent_surface_id,
                    anchor_x,
                    anchor_y,
                    anchor_w,
                    anchor_h,
                    w,
                    h,
                    grab,
                    activate,
                    ring_cap,
                    ev_note,
                    EVENT_RING_VERSION,
                ) {
                    Ok(c) => (c.surface, c.surface_id),
                    Err(e) => {
                        self.lost =
                            Some(if matches!(e, CallError::Transport(TransportError::Revoked)) { Lost::Revoked } else { Lost::PeerGone });
                        return false;
                    }
                }
            }
        };
        self.surface_id = created_id;
        let mut surf = surface::Client::<P::Chan, P::Handle>::from((self.make_surface_channel)(created_surface));
        let ring_region = P::region(&event_ring_mem);
        let Some(mut events) = ring::Consumer::<RECORD_SIZE>::new(ring_region, UI_EVENT_RING_CAP) else { return false };
        let Some(state_slot) = SeqSlotReader::<STATE_SLOT_WORDS>::new(ring_region, STATE_SLOT_OFFSET) else { return false };

        let ring_init = events.pop().ok().flatten().and_then(|raw| UiEvent::decode(&raw));
        let init_state = state_slot.read().and_then(|(_, w)| SurfaceState::decode_words(&w)).filter(|s| s.serial != 0);
        let (cw, chh, flags, serial, scale_pct, accent, keymap) = if let Some(st) = init_state {
            (st.width, st.height, st.flags, st.serial, st.scale_pct, st.accent, st.keymap)
        } else if let Some(UiEvent::Configure { width: cw, height: chh, flags, serial, scale_pct }) = ring_init {
            (cw, chh, flags, u64::from(serial), scale_pct, 0, 0)
        } else {
            return false;
        };

        (self.applied, self.drawing_for, self.presented) = (serial, serial, 0);
        self.scale_pct = u32::from(scale_pct).clamp(100, 400);
        self.focused = flags & CONFIGURE_FOCUSED != 0;
        self.dark_theme = flags & CONFIGURE_DARK != 0;
        self.accent = accent;
        self.keymap = keymap;
        self.tile = tile_from_configure_flags(flags);
        let (w, h) = if cw > 0 && chh > 0 { Self::clamp(cw, chh) } else { (w, h) };
        let Ok(pending) = events.arm_wakeup() else { return false };
        if pending != 0 && !P::signal_events(self.event_signal) {
            return false;
        }

        let mut pixels = PixelBuffers::<P>::new();
        self.gpu_attached = (0, 0);
        if !self.gpu_drawn && pixels.attach(&mut surf, w, h, Some(serial)).is_err() {
            return false;
        }

        self.conn =
            Some(Conn { surface: surf, pixels, _event_ring_mem: event_ring_mem, events, state_slot, a11y_frame: None, last_a11y_gen: 0 });
        self.lost = None;
        self.width = w;
        self.height = h;
        self.cursor = Cursor::Default;
        self.apply_regions();
        self.conn.is_some()
    }

    fn apply_regions(&mut self) {
        let drag = self.drag_regions.clone();
        let controls = self.control_regions.clone();
        let material = if let Some(explicit) = self.material_regions.as_ref() {
            explicit.clone()
        } else {
            let hh = self.spec.glass_height.min(self.height);
            if hh == 0 {
                Vec::new()
            } else {
                alloc::vec![MaterialRegion { x: 0, y: 0, width: self.width, height: hh, radius: 16, kind: MaterialKind::Toolbar }]
            }
        };
        if drag.is_empty() && controls.is_empty() && material.is_empty() && self.material_regions.is_none() {
            return;
        }
        let Some(conn) = self.conn.as_mut() else { return };
        let r = conn.surface.set_regions(Array::new(&drag), Array::new(&controls), Array::new(&material));
        self.note(r);
    }

    pub fn set_window_header(&mut self, hits: &silica_ui::chrome::WindowHeaderHits) {
        let mut title = hits.header;
        for tab in &hits.tabs {
            let overlap = title.intersect(*tab);
            if !overlap.is_empty() {
                title.h = (overlap.y - title.y) as u32;
            }
        }
        let [drag, minimize, split, expand, close] =
            [title, hits.minimize, hits.split, hits.expand, hits.close].map(|r| WireRect { x: r.x, y: r.y, width: r.w, height: r.h });
        let controls = [minimize, split, expand, close];
        if self.drag_regions.as_slice() != core::slice::from_ref(&drag) || self.control_regions.as_slice() != controls {
            self.drag_regions = alloc::vec![drag];
            self.control_regions = controls.to_vec();
            self.apply_regions();
        }
    }

    pub fn set_regions(&mut self, drag: &[WireRect], controls: &[WireRect], material: &[MaterialRegion]) {
        if self.drag_regions.as_slice() == drag
            && self.control_regions.as_slice() == controls
            && self.material_regions.as_deref() == Some(material)
        {
            return;
        }
        self.drag_regions = drag.to_vec();
        self.control_regions = controls.to_vec();
        self.material_regions = Some(material.to_vec());
        self.apply_regions();
    }

    pub fn set_glass_height(&mut self, height: u32) {
        if self.spec.glass_height != height || self.material_regions.is_some() {
            self.material_regions = None;
            self.spec.glass_height = height;
            if height == 0 && self.drag_regions.is_empty() && self.control_regions.is_empty() {
                if let Some(conn) = self.conn.as_mut() {
                    let r = conn.surface.set_regions(Array::new(&[]), Array::new(&[]), Array::new(&[]));
                    self.note(r);
                }
            } else {
                self.apply_regions();
            }
        }
    }

    pub fn set_glass_regions(&mut self, regions: &[WireRect]) {
        let mats: Vec<MaterialRegion> = regions
            .iter()
            .map(|r| MaterialRegion { x: r.x, y: r.y, width: r.width, height: r.height, radius: 16, kind: MaterialKind::Toolbar })
            .collect();
        if self.material_regions.as_deref() == Some(mats.as_slice()) {
            return;
        }
        self.material_regions = Some(mats);
        self.apply_regions();
    }

    pub fn push_a11y_tree(&mut self, tree: &A11yTree) -> bool {
        self.push_a11y(tree.nodes(), tree.generation())
    }

    pub fn push_a11y_nodes(&mut self, nodes: &[A11yNode]) -> bool {
        self.push_a11y(nodes, 0)
    }

    fn push_a11y(&mut self, nodes: &[A11yNode], generation: u64) -> bool {
        let Some(conn) = self.conn.as_mut() else { return false };
        if generation != 0 && generation == conn.last_a11y_gen {
            return true;
        }
        let encoded = encode_a11y_frame(nodes, 4 * 1024 * 1024);
        if encoded.len() > 4 * 1024 * 1024 {
            return false;
        }
        let need_bits = encoded.len().max(4096).next_power_of_two().trailing_zeros().max(12) as u8;
        let need_alloc = conn.a11y_frame.as_ref().is_none_or(|(_, bits)| *bits < need_bits);
        if need_alloc {
            conn.a11y_frame = None;
            let Some(shm) = P::shared(need_bits) else { return false };
            conn.a11y_frame = Some((shm, need_bits));
        }
        let Some((shm, _)) = conn.a11y_frame.as_ref() else { return false };
        P::region(shm).write_bytes(0, &encoded);
        let Some(cap) = P::lend_shared_ro(shm) else { return false };
        let next_gen = if generation == 0 { conn.last_a11y_gen.saturating_add(1) } else { generation };
        let r = conn.surface.set_a11y_tree(cap, encoded.len() as u32, next_gen);
        if self.note(r).is_some() {
            if let Some(conn) = self.conn.as_mut() {
                conn.last_a11y_gen = next_gen;
            }
            true
        } else {
            false
        }
    }

    fn apply_configure(&mut self, width: u32, height: u32, serial: u32) -> bool {
        let (w, h) = Self::clamp(width, height);
        let serial = Some(u64::from(serial));
        let Some(conn) = self.conn.as_mut() else {
            (self.width, self.height) = (w, h);
            return false;
        };
        let held = if self.gpu_drawn { self.gpu_attached } else { (conn.pixels.width, conn.pixels.height) };
        if self.gpu_drawn && held != (w, h) {
            (self.width, self.height) = (w, h);
            self.apply_regions();
            return self.is_connected();
        }
        if held == (w, h) {
            if let Some(serial) = serial {
                let r = conn.surface.ack_configure(serial);
                self.note(r);
            }
            return self.is_connected();
        }
        let (old_w, old_h) = (conn.pixels.width, conn.pixels.height);
        let r = conn.pixels.attach(&mut conn.surface, w, h, serial);
        if let Err(e) = &r {
            P::log(format_args!("surface: {w}x{h} (configure {serial:?}) not attached: {e:?}"));
        }
        if self.note(r).is_none() {
            if let Some(conn) = self.conn.as_mut() {
                let r = conn.pixels.attach(&mut conn.surface, old_w, old_h, None);
                if let Err(e) = &r {
                    P::log(format_args!("surface: the size before, {old_w}x{old_h}, not attached either: {e:?}"));
                }
                if self.note(r).is_none() && self.conn.is_some() {
                    (self.width, self.height) = (w, h);
                    if !self.connect() {
                        self.drop_conn(Lost::PeerGone);
                    }
                    return self.is_connected();
                }
            }
            return false;
        }
        (self.width, self.height) = (w, h);
        self.apply_regions();
        self.is_connected()
    }

    pub fn poll_events(&mut self, out: &mut Vec<UiEvent>) {
        let start = out.len();
        let mut slot_state: Option<SurfaceState> = None;
        if let Some(conn) = self.conn.as_mut() {
            loop {
                match conn.events.pop() {
                    Ok(Some(raw)) => {
                        if let Some(ev) = UiEvent::decode(&raw) {
                            out.push(ev);
                        }
                    }
                    Ok(None) => {
                        if conn.events.sleep() {
                            break;
                        }
                    }
                    Err(_) => conn.events.skip(),
                }
            }
            slot_state = conn.state_slot.read().and_then(|(_, w)| SurfaceState::decode_words(&w)).filter(|s| s.serial != 0);
        }
        let mut saw_configure = false;
        let mut saw_close = false;
        for ev in &mut out[start..] {
            match *ev {
                UiEvent::Configure { width, height, flags, serial, scale_pct } => {
                    saw_configure = true;
                    self.focused = flags & CONFIGURE_FOCUSED != 0;
                    self.dark_theme = flags & CONFIGURE_DARK != 0;
                    self.tile = tile_from_configure_flags(flags);
                    self.scale_pct = u32::from(scale_pct).clamp(100, 400);
                    self.applied = u64::from(serial);
                    if let Some(st) = slot_state
                        && st.serial >= self.applied
                    {
                        self.accent = st.accent;
                        self.keymap = st.keymap;
                    }
                    if width > 0 && height > 0 {
                        self.apply_configure(width, height, serial);
                    } else if let Some(conn) = self.conn.as_mut() {
                        let r = conn.surface.ack_configure(u64::from(serial));
                        self.note(r);
                    }
                    *ev = UiEvent::Configure { width: self.width, height: self.height, flags, serial, scale_pct: self.scale_pct as u16 };
                }
                UiEvent::Close => saw_close = true,
                _ => {}
            }
        }
        if let Some(st) = slot_state {
            if st.serial > self.applied {
                self.focused = st.flags & CONFIGURE_FOCUSED != 0;
                self.dark_theme = st.flags & CONFIGURE_DARK != 0;
                self.accent = st.accent;
                self.keymap = st.keymap;
                self.tile = tile_from_configure_flags(st.flags);
                self.scale_pct = u32::from(st.scale_pct).clamp(100, 400);
                self.applied = st.serial;
                if st.width > 0 && st.height > 0 {
                    self.apply_configure(st.width, st.height, st.serial as u32);
                } else if let Some(conn) = self.conn.as_mut() {
                    let r = conn.surface.ack_configure(st.serial);
                    self.note(r);
                }
                if !saw_configure {
                    out.push(UiEvent::Configure {
                        width: self.width,
                        height: self.height,
                        flags: st.flags,
                        serial: st.serial as u32,
                        scale_pct: self.scale_pct as u16,
                    });
                }
            }
            if (st.flags & CONFIGURE_CLOSED) != 0 && !saw_close {
                out.push(UiEvent::Close);
            }
        }
    }

    pub fn canvas(&mut self) -> Option<Canvas<'_>> {
        self.drawing_for = self.applied;
        let conn = self.conn.as_mut()?;
        let (w, h) = (conn.pixels.width, conn.pixels.height);
        conn.pixels.drawing_words().map(|words| Canvas::new(words, w, h, w))
    }

    pub fn scaled_canvas(&mut self) -> Option<Canvas<'_>> {
        self.drawing_for = self.applied;
        let scale = self.scale_pct as u16;
        let conn = self.conn.as_mut()?;
        let (w, h) = (conn.pixels.width, conn.pixels.height);
        conn.pixels.drawing_words().map(|words| Canvas::new_scaled(words, w, h, w, scale))
    }

    pub fn frame(&mut self) -> Option<(&mut [u32], u32, u32)> {
        self.drawing_for = self.applied;
        let conn = self.conn.as_mut()?;
        let (w, h) = (conn.pixels.width, conn.pixels.height);
        conn.pixels.drawing_words().map(|words| (words, w, h))
    }

    pub fn frame_damage(&mut self) -> Option<WireRect> {
        let pixels = &mut self.conn.as_mut()?.pixels;
        let (width, height) = (pixels.width, pixels.height);
        if !pixels.double || self.presented == 0 || self.presented != self.drawing_for {
            return Some(WireRect { x: 0, y: 0, width, height });
        }
        let [Some(a), Some(b)] = &mut pixels.bufs else { return None };
        let len = width as usize * height as usize;
        changed_bounds(&P::pixel_words(a)[..len], &P::pixel_words(b)[..len], width as usize)
    }

    pub fn present(&mut self, damage: &[WireRect]) -> bool {
        self.present_inner(damage, None)
    }

    pub fn present_paced(&mut self, damage: &[WireRect], frame_done_bit: u64) -> bool {
        let note = P::derive(P::events(), Grant::Signal, frame_done_bit);
        self.present_inner(damage, note)
    }

    fn present_inner(&mut self, damage: &[WireRect], frame_done: Option<P::Handle>) -> bool {
        let Some(conn) = self.conn.as_mut() else { return false };
        let full = [WireRect { x: 0, y: 0, width: conn.pixels.width, height: conn.pixels.height }];
        let damage = if damage.is_empty() { &full[..] } else { damage };
        let drawn_for = self.drawing_for;
        let r = conn.surface.present(Array::new(damage), frame_done, conn.pixels.drawing as u32, drawn_for);
        if self.note(r).is_none() {
            return false;
        }
        self.presented = drawn_for;
        if let Some(conn) = self.conn.as_mut() {
            conn.pixels.presented();
        }
        true
    }

    pub const fn configured(&self) -> u64 {
        self.applied
    }

    pub fn attach_gpu(&mut self, slot: u32, buffer: P::Handle, stride: u32, format: u32) -> bool {
        self.attach_drawn(slot, |surface, w, h| surface.attach_gpu_buffer(buffer, w, h, stride, format, slot).map(|_| ()))
    }

    pub fn attach_frame(&mut self, slot: u32, frame: P::Handle, stride: u32) -> bool {
        self.attach_drawn(slot, |surface, w, h| match slot {
            0 => surface.attach(frame, w, h, stride / 4).map(|_| ()),
            _ => surface.attach_back(frame).map(|_| ()),
        })
    }

    fn attach_drawn(
        &mut self,
        slot: u32,
        lend: impl FnOnce(&mut surface::Client<P::Chan, P::Handle>, u32, u32) -> Result<(), CallError<surface::Error>>,
    ) -> bool {
        let (w, h) = (self.width, self.height);
        let applied = self.applied;
        let Some(conn) = self.conn.as_mut() else { return false };
        if slot == 0 {
            let r = conn.surface.ack_configure(applied);
            if self.note(r).is_none() {
                return false;
            }
        } else if self.gpu_attached != (w, h) {
            return false;
        }
        let Some(conn) = self.conn.as_mut() else { return false };
        let r = lend(&mut conn.surface, w, h);
        let attached = self.note(r).is_some();
        if attached {
            self.gpu_attached = (w, h);
        }
        attached
    }

    pub fn present_gpu(&mut self, slot: u32, damage: &[WireRect], drawn_for: u64, frame_done_bit: u64) -> bool {
        let note = P::derive(P::events(), Grant::Signal, frame_done_bit);
        let (width, height) = self.gpu_attached;
        let Some(conn) = self.conn.as_mut() else { return false };
        let full = [WireRect { x: 0, y: 0, width, height }];
        let damage = if damage.is_empty() { &full[..] } else { damage };
        let r = conn.surface.present(Array::new(damage), note, slot, drawn_for);
        if self.note(r).is_none() {
            return false;
        }
        self.presented = drawn_for;
        true
    }

    pub fn request_action(&mut self, tile: Tile, close: bool) -> bool {
        let Some(conn) = self.conn.as_mut() else { return false };
        let r = conn.surface.request_action(tile, close);
        let ok = self.note(r).is_some();
        if ok && !close {
            self.tile = tile;
        }
        ok
    }

    pub fn activate(&mut self, control: HeaderControl) -> Option<Tile> {
        let (tile, close) = match control {
            HeaderControl::Minimize => (Tile::Minimized, false),
            HeaderControl::Split => (next_split_tile(self.tile), false),
            HeaderControl::Expand => (next_expand_tile(self.tile), false),
            HeaderControl::Close => (self.tile, true),
        };
        self.request_action(tile, close).then_some(tile)
    }

    pub const fn cursor(&self) -> Cursor {
        self.cursor
    }

    pub fn set_cursor(&mut self, cursor: Cursor) {
        if self.cursor == cursor {
            return;
        }
        let Some(conn) = self.conn.as_mut() else { return };
        let r = conn.surface.set_cursor(cursor);
        if self.note(r).is_some() {
            self.cursor = cursor;
        }
    }

    pub fn set_title(&mut self, title: &str) {
        if self.spec.title == title {
            return;
        }
        self.spec.title = String::from(title);
        let Some(conn) = self.conn.as_mut() else { return };
        let r = conn.surface.set_window_title(&self.spec.title);
        self.note(r);
    }

    pub fn clipboard_set(&mut self, text: &str) -> bool {
        if text.len() > MAX_CLIPBOARD_BYTES {
            return false;
        }
        let Some(conn) = self.conn.as_mut() else { return false };
        let r = conn.surface.clipboard_set(text);
        self.note(r).is_some()
    }

    pub fn clipboard_get(&mut self) -> Option<String> {
        let conn = self.conn.as_mut()?;
        let r = conn.surface.clipboard_get().map(|rep| String::from(rep.text));
        self.note(r)
    }

    pub fn clipboard_offer(&mut self, mime_types: &[&str], payload: &[u8]) -> bool {
        if mime_types.is_empty() || payload.len() > (1 << 20) {
            return false;
        }
        let bits = payload.len().max(4096).next_power_of_two().trailing_zeros().max(12) as u8;
        let Some(shm) = P::shared(bits) else { return false };
        if !payload.is_empty() {
            P::region(&shm).write_bytes(0, payload);
        }
        let Some(cap) = P::lend_shared_ro(&shm) else { return false };
        let Some(conn) = self.conn.as_mut() else { return false };
        let r = conn.surface.clipboard_offer(Array::new(mime_types), cap, payload.len() as u32);
        self.note(r).is_some()
    }

    pub fn clipboard_types(&mut self) -> Option<Vec<String>> {
        let conn = self.conn.as_mut()?;
        let r = conn.surface.clipboard_types().map(|rep| rep.mime_types.iter().map(String::from).collect());
        self.note(r)
    }

    pub fn clipboard_read(&mut self, mime_type: &str, max_bytes: usize) -> Option<Vec<u8>> {
        let cap_bytes = max_bytes.clamp(4096, 1 << 20);
        let bits = cap_bytes.next_power_of_two().trailing_zeros().max(12) as u8;
        let shm = P::shared(bits)?;
        let cap = P::lend_shared(&shm)?;
        let conn = self.conn.as_mut()?;
        let r = conn.surface.clipboard_read(mime_type, cap);
        let rep = self.note(r)?;
        let len = (rep.len as usize).min(1usize << bits);
        let mut out = alloc::vec![0u8; len];
        if len > 0 {
            P::region(&shm).read_bytes(0, &mut out);
        }
        Some(out)
    }

    pub fn start_drag(&mut self, mime_types: &[&str], payload: &[u8]) -> bool {
        if mime_types.is_empty() || payload.len() > (1 << 20) {
            return false;
        }
        let bits = payload.len().max(4096).next_power_of_two().trailing_zeros().max(12) as u8;
        let Some(shm) = P::shared(bits) else { return false };
        if !payload.is_empty() {
            P::region(&shm).write_bytes(0, payload);
        }
        let Some(cap) = P::lend_shared_ro(&shm) else { return false };
        let Some(conn) = self.conn.as_mut() else { return false };
        let r = conn.surface.start_drag(Array::new(mime_types), cap, payload.len() as u32);
        self.note(r).is_some()
    }

    pub fn drag_types(&mut self) -> Option<Vec<String>> {
        let conn = self.conn.as_mut()?;
        let r = conn.surface.drag_types().map(|rep| rep.mime_types.iter().map(String::from).collect());
        self.note(r)
    }

    pub fn drag_read(&mut self, mime_type: &str, max_bytes: usize) -> Option<Vec<u8>> {
        let cap_bytes = max_bytes.clamp(4096, 1 << 20);
        let bits = cap_bytes.next_power_of_two().trailing_zeros().max(12) as u8;
        let shm = P::shared(bits)?;
        let cap = P::lend_shared(&shm)?;
        let conn = self.conn.as_mut()?;
        let r = conn.surface.drag_read(mime_type, cap);
        let rep = self.note(r)?;
        let len = (rep.len as usize).min(1usize << bits);
        let mut out = alloc::vec![0u8; len];
        if len > 0 {
            P::region(&shm).read_bytes(0, &mut out);
        }
        Some(out)
    }

    pub fn drag_accept(&mut self, accepted: bool) -> bool {
        let Some(conn) = self.conn.as_mut() else { return false };
        let r = conn.surface.drag_accept(accepted);
        self.note(r).is_some()
    }

    pub fn set_custom_cursor(&mut self, width: u32, height: u32, hotspot_x: i32, hotspot_y: i32, rgba: &[u8]) -> bool {
        if width == 0 || height == 0 || width > 64 || height > 64 || rgba.len() != (width as usize) * (height as usize) * 4 {
            return false;
        }
        let bits = rgba.len().max(4096).next_power_of_two().trailing_zeros().max(12) as u8;
        let Some(shm) = P::shared(bits) else { return false };
        P::region(&shm).write_bytes(0, rgba);
        let Some(cap) = P::lend_shared_ro(&shm) else { return false };
        let Some(conn) = self.conn.as_mut() else { return false };
        let r = conn.surface.set_custom_cursor(cap, width, height, hotspot_x, hotspot_y);
        if self.note(r).is_some() {
            self.cursor = Cursor::Custom;
            true
        } else {
            false
        }
    }

    pub fn set_text_input(&mut self, enabled: bool, cursor_x: i32, cursor_y: i32, cursor_h: u32, surrounding: &str) -> bool {
        let Some(conn) = self.conn.as_mut() else { return false };
        let r = conn.surface.set_text_input(enabled, cursor_x, cursor_y, cursor_h, surrounding);
        self.note(r).is_some()
    }

    pub fn ime_read(&mut self) -> Option<ImeReadData> {
        let shm = P::shared(12)?;
        let cap = P::lend_shared(&shm)?;
        let conn = self.conn.as_mut()?;
        let r = conn.surface.ime_read(cap);
        let rep = self.note(r)?;
        let len = (rep.len as usize).min(4096);
        let mut raw = alloc::vec![0u8; len];
        if len > 0 {
            P::region(&shm).read_bytes(0, &mut raw);
        }
        let text = String::from_utf8(raw).unwrap_or_default();
        Some(ImeReadData {
            kind: rep.kind,
            text,
            cursor_start: rep.cursor_start,
            cursor_end: rep.cursor_end,
            delete_before: rep.delete_before,
            delete_after: rep.delete_after,
        })
    }

    pub fn displays_v2(&mut self) -> Option<Vec<compositor::DisplayInfoV2>> {
        let r = self.compositor.displays_v2().map(|rep| rep.displays.iter().collect());
        self.note(r)
    }
}

#[cfg(test)]
#[path = "surface_tests.rs"]
mod tests;

#[test]
fn software_damage_tracks_changes_in_either_buffer() {
    let a = [0; 32];
    let mut b = a;
    assert!(changed_bounds(&a, &b, 8).is_none());
    b[14] = 1;
    b[25] = 1;
    for d in [changed_bounds(&a, &b, 8), changed_bounds(&b, &a, 8)] {
        let d = d.unwrap();
        assert_eq!((d.x, d.y, d.width, d.height), (1, 1, 6, 3));
    }
}
