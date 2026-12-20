//! The `silica.ui.Surface` client contract with no event loop and no chrome
//! policy: create, lend pixel and event frames, follow configure, draw into
//! the buffer the compositor is not showing, present it naming the configure
//! it was drawn for, and learn loss of the compositor from the kernel.
//!
//! [`AppWindow`](crate::AppWindow) is built on it, and so is any program that
//! runs its own loop (the desktop's core apps, ports with their own toolkit).
//!
//! Every call goes through a channel with no time limit: the compositor is
//! more trusted than its clients, and its death or a revoked surface ends a
//! call with `peer_gone` / `revoked` from the kernel (invariant 3). Either
//! one drops the connection; [`Surface::lost`] says which, and the caller
//! reconnects when `sessiond` signals that a new compositor is up.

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

/// Largest surface width the compositor configures or accepts, in pixels.
pub const MAX_SURFACE_WIDTH: u32 = silica_protocols::ui::MAX_SURFACE_DIM;
/// Largest surface height the compositor configures or accepts, in pixels.
pub const MAX_SURFACE_HEIGHT: u32 = silica_protocols::ui::MAX_SURFACE_DIM;

/// Notification bit on `slots::EVENTS` that `sessiond` raises when a new compositor is up.
pub const SIG_COMPOSITOR_RESTART: u64 = 1 << 0;
/// Notification bit on `slots::EVENTS` the compositor raises when `UiEvent`s are queued.
pub const SIG_SURFACE_EVENTS: u64 = 1 << 16;
/// Notification bit on `slots::EVENTS` the compositor raises when a paced frame is composited.
pub const SIG_FRAME_DONE: u64 = 1 << 17;
/// First notification bit on `slots::EVENTS` reserved for application-defined signals (`32..64`).
pub const APP_SIGNAL_SHIFT: u32 = 32;

/// Convert an application signal index (`0..32`) into its non-colliding `slots::EVENTS` bitmask.
pub const fn app_signal_bit(app_bit: u8) -> Option<u64> {
    if app_bit < 32 { Some(1u64 << (APP_SIGNAL_SHIFT + app_bit as u32)) } else { None }
}

/// Power-of-two capacity of the 4 KiB shared `UiEvent` ring (`64 + 128 * 16 = 2112 <= 4096`).
const UI_EVENT_RING_CAP: u32 = 128;

/// Longest text `silica.ui.Surface::clipboard_set` accepts, in bytes.
pub const MAX_CLIPBOARD_BYTES: usize = 4096;

/// Compute the smallest power-of-two `SharedMemory` exponent (`>= 12`) large enough
/// to hold a `width * height` `BGRA8888` framebuffer, or `None` on overflow.
pub fn surface_frame_bits(width: u32, height: u32) -> Option<u8> {
    let pixels = (width as usize).checked_mul(height as usize)?;
    let bytes = pixels.checked_mul(4)?;
    let pow2 = bytes.max(4096).checked_next_power_of_two()?;
    Some(pow2.trailing_zeros().max(12) as u8)
}

/// Decode the wire [`Tile`] value carried in `UiEvent::Configure` flags.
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

/// Next tile state when clicking the header Split button (`Floating -> Left -> Right -> Floating`).
pub const fn next_split_tile(current: Tile) -> Tile {
    match current {
        Tile::Left => Tile::Right,
        Tile::Right => Tile::Floating,
        _ => Tile::Left,
    }
}

/// Next tile state when clicking the header Expand button (`Maximized <-> Floating`).
pub const fn next_expand_tile(current: Tile) -> Tile {
    match current {
        Tile::Maximized => Tile::Floating,
        _ => Tile::Maximized,
    }
}

/// One of the four window controls every Silica window header carries,
/// whoever draws them (the SDK's chrome, an app's own header, a port's
/// toolkit).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderControl {
    /// Minimize the window to the Dock.
    Minimize,
    /// Cycle floating / left-half / right-half tiling.
    Split,
    /// Toggle maximized / floating state.
    Expand,
    /// Close the window and exit the application cleanly.
    Close,
}

/// What a [`Surface`] asks the compositor for.
#[derive(Clone, Debug)]
pub struct SurfaceSpec {
    /// Title shown in the header and the Dock.
    pub title: String,
    /// Compositor surface role.
    pub role: SurfaceRole,
    /// Smallest width the application lays out in, told to the compositor:
    /// a floating window is never configured narrower. Maximized and tiled
    /// windows follow the screen and may be smaller on a small one; the
    /// application then lays out in the size it is configured to.
    pub min_width: u32,
    /// Smallest height the application lays out in (see `min_width`).
    pub min_height: u32,
    /// Height of the frosted-glass strip at the top (`0` for none).
    pub glass_height: u32,
}

/// Why the connection to the compositor ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lost {
    /// The compositor exited; a new one may come up (`SIG_COMPOSITOR_RESTART`).
    PeerGone,
    /// The surface or the compositor grant was revoked.
    Revoked,
}

// Bound a software renderer's changes against the actual last presentation.
// Whole-row equality is the common case, including on speculative repaints.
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

/// A surface's client-lent pixel buffers. Against a `silica.ui.Surface` v3
/// compositor there are two and the client always draws into the one not
/// shown, so a half-drawn frame never reaches the screen; against an older
/// one, a single buffer drawn in place.
struct PixelBuffers<P: Platform> {
    bufs: [Option<P::Pixels>; 2],
    bits: u8,
    width: u32,
    height: u32,
    /// Index of the buffer the next frame is drawn into.
    drawing: usize,
    double: bool,
}

impl<P: Platform> PixelBuffers<P> {
    const fn new() -> Self {
        Self { bufs: [None, None], bits: 0, width: 0, height: 0, drawing: 0, double: false }
    }

    /// Lend buffers for a `width x height` surface.
    ///
    /// The buffer on screen is let go of only after the new one is attached,
    /// so a window being maximized or resized never leaves the screen: a
    /// larger size first takes the place of the buffer being drawn into (not
    /// shown), and only when there is no memory for it beside the one shown
    /// is that one given back first (release before grow), so a resize still
    /// fits the app's memory budget. The back buffer follows the attach.
    ///
    /// `serial` is the configure that carried the size: it is acknowledged
    /// only once memory for that size is in hand, right before `attach`, so
    /// when there is none the size already acknowledged stays the one the
    /// compositor accepts. A refused attach leaves the buffer on screen lent
    /// as it was.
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
        // The buffer kept on screen while the new one is lent, if any.
        let mut kept: Option<P::Pixels> = None;
        if need > self.bits || self.bufs[0].is_none() {
            // The buffer being drawn into goes first; the one shown stays.
            let mut on_screen = self.bufs[shown].take();
            self.bufs = [None, None];
            P::trim();
            let fresh = match P::pixels(need) {
                Some(b) => b,
                None => {
                    // No room beside it: give the shown one back too.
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
            // The compositor still shows what it showed: keep drawing there.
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
        // Attached: the compositor let go of the old buffers; so do we.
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
            // An older compositor, or no memory for a second buffer: draw in place.
            _ => self.bufs[1] = None,
        }
        Ok(())
    }

    /// The buffer to draw the next frame into, as `width * height` words.
    fn drawing_words(&mut self) -> Option<&mut [u32]> {
        let px = (self.width as usize).checked_mul(self.height as usize)?;
        self.bufs[self.drawing].as_mut().and_then(|b| P::pixel_words(b).get_mut(..px))
    }

    /// After a successful `present(drawing)`: that buffer is shown, draw into the other.
    fn presented(&mut self) {
        if self.double {
            self.drawing ^= 1;
        }
    }
}

/// Live connection: the surface channel and the frames lent to it.
struct Conn<P: Platform> {
    surface: surface::Client<P::Chan, P::Handle>,
    pixels: PixelBuffers<P>,
    /// Kept alive for the lifetime of `events` and `state_slot`.
    _event_ring_mem: P::Shared,
    events: ring::Consumer<RECORD_SIZE>,
    /// Seqlock reader for level-triggered `SurfaceState` at `STATE_SLOT_OFFSET` in `_event_ring_mem`.
    state_slot: SeqSlotReader<STATE_SLOT_WORDS>,
    /// Reusable shared frame for push-model `Surface::set_a11y_tree`.
    a11y_frame: Option<(P::Shared, u8)>,
    last_a11y_gen: u64,
}

/// Creation path for a [`Surface`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SurfaceKind {
    /// Regular, overlay, or login window (`Compositor::create_window`).
    Window,
    /// Edge-anchored panel surface with an exclusive zone (`Compositor::create_panel`).
    Panel {
        /// Screen edge the panel is anchored to.
        anchor: Anchor,
        /// Logical pixel depth reserved from normal window work areas.
        exclusive_zone: u32,
    },
    /// Transient popup anchored to a parent surface (`Compositor::create_popup`).
    Popup {
        /// Compositor-assigned surface id of the parent surface.
        parent_surface_id: u32,
        /// X offset in parent-local logical pixels.
        anchor_x: i32,
        /// Y offset in parent-local logical pixels.
        anchor_y: i32,
    },
    /// Transient popup anchored to a parent rectangle with automatic edge-flip and explicit
    /// grab/activation policy (`Compositor::create_popup_v2`).
    PopupV2 {
        /// Compositor-assigned surface id of the parent surface.
        parent_surface_id: u32,
        /// Anchor rectangle X offset in parent-local logical pixels.
        anchor_x: i32,
        /// Anchor rectangle Y offset in parent-local logical pixels.
        anchor_y: i32,
        /// Anchor rectangle width in logical pixels (`0` for point anchor).
        anchor_w: u32,
        /// Anchor rectangle height in logical pixels (`0` for point anchor).
        anchor_h: u32,
        /// Whether this popup grabs pointer/keyboard input (dismissed on outside click / Escape).
        grab: bool,
        /// Whether mapping this popup steals keyboard focus from its parent.
        activate: bool,
    },
}

/// Decoded payload returned by [`Surface::ime_read`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImeReadData {
    /// Event kind (`1` preedit, `2` commit, `3` cancel, `4` delete_surrounding).
    pub kind: u32,
    /// UTF-8 composition or commit text.
    pub text: String,
    /// Preedit selection start byte offset.
    pub cursor_start: u32,
    /// Preedit selection end byte offset.
    pub cursor_end: u32,
    /// Bytes to delete before cursor (`kind == 4`).
    pub delete_before: u32,
    /// Bytes to delete after cursor (`kind == 4`).
    pub delete_after: u32,
}

/// One `silica.ui.Surface`, its lent frames, and the state the compositor
/// last configured.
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
    /// Serial of the latest configure applied (`poll_events`).
    applied: u64,
    /// Serial of the configure the frame being drawn reflects: the one
    /// applied when the drawing buffer was last handed out.
    drawing_for: u64,
    /// Serial named by the last successful `present`.
    presented: u64,
    focused: bool,
    dark_theme: bool,
    accent: u8,
    keymap: u8,
    tile: Tile,
    cursor: Cursor,
    /// Frames come from the GPU ([`Surface::set_gpu_drawn`]).
    gpu_drawn: bool,
    /// Size of the GPU buffers the compositor holds (`(0, 0)`: none).
    gpu_attached: (u32, u32),
}

impl<P: Platform> Surface<P> {
    /// A disconnected surface that will ask `compositor` for a `width x height` window,
    /// using `P::channel_owned` (no call time limit) for the created surface channel.
    pub fn new(compositor: compositor::Client<P::Chan, P::Handle>, spec: SurfaceSpec, width: u32, height: u32) -> Self {
        Self::with_channel_factory(compositor, P::channel_owned, spec, width, height)
    }

    /// A disconnected surface using a caller-supplied channel policy for the created
    /// surface handle (for services more trusted than the compositor they supervise,
    /// such as `sessiond`, which bound calls to the compositor).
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

    /// Override the `slots::EVENTS` notification bit used for surface event wakeups
    /// (default [`SIG_SURFACE_EVENTS`]). Must be set before [`Surface::connect`].
    pub const fn set_event_signal(&mut self, bit: u64) {
        self.event_signal = bit;
    }

    /// Say that this program's frames come from a graphics driver, before
    /// [`Surface::connect`]: no pixel memory is set aside, a configured size is
    /// acknowledged when a frame of that size is attached
    /// ([`Surface::attach_gpu`], [`Surface::attach_frame`]), and what was on
    /// screen stays until then.
    pub const fn set_gpu_drawn(&mut self) {
        self.gpu_drawn = true;
    }

    /// Configure this surface as a `SurfaceRole::Panel` (`Compositor::create_panel`)
    /// or `SurfaceRole::Popup` (`Compositor::create_popup`) before calling [`Surface::connect`].
    pub const fn set_kind(&mut self, kind: SurfaceKind) {
        self.kind = kind;
    }

    /// Compositor-assigned surface id (`0` when disconnected or created via `create_window`).
    pub const fn surface_id(&self) -> u32 {
        self.surface_id
    }

    /// A surface on the compositor capability `cap` (no call time limit).
    pub fn on(cap: P::Cap, spec: SurfaceSpec, width: u32, height: u32) -> Self {
        Self::new(compositor::Client::from(P::channel(cap)), spec, width, height)
    }

    /// The compositor decides the size; only the protocol bound applies.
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

    /// The `silica.ui.Compositor` client this surface was created through.
    pub const fn compositor(&mut self) -> &mut compositor::Client<P::Chan, P::Handle> {
        &mut self.compositor
    }

    /// The live `silica.ui.Surface` client, if connected.
    pub fn client(&mut self) -> Option<&mut surface::Client<P::Chan, P::Handle>> {
        self.conn.as_mut().map(|c| &mut c.surface)
    }

    /// Whether a surface is up.
    pub const fn is_connected(&self) -> bool {
        self.conn.is_some()
    }

    /// Why the last connection ended, if it did.
    pub const fn lost(&self) -> Option<Lost> {
        self.lost
    }

    /// Current width in pixels (attached size when connected).
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Current height in pixels.
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Current HiDPI scale percentage from the compositor (`100` = 1.0x, `200` = 2.0x).
    pub const fn scale_pct(&self) -> u32 {
        self.scale_pct
    }

    /// Current HiDPI scale factor (`scale_pct / 100.0`).
    pub fn scale_factor(&self) -> f32 {
        (self.scale_pct.clamp(100, 400) as f32) / 100.0
    }

    /// Whether a configure arrived that no presented frame reflects yet:
    /// the window is not settled until the application draws and presents.
    pub const fn behind(&self) -> bool {
        self.conn.is_some() && self.presented != self.applied
    }

    /// Whether the window holds keyboard focus.
    pub const fn focused(&self) -> bool {
        self.focused
    }

    /// Whether the desktop uses the dark theme.
    pub const fn dark_theme(&self) -> bool {
        self.dark_theme
    }

    /// Current system accent palette index (`0..=7`) published in the seqlock state slot.
    pub const fn accent(&self) -> u8 {
        self.accent
    }

    /// Keyboard layout in use, for naming a key pressed with Ctrl, Alt or Super.
    pub const fn keymap(&self) -> silica_ui::keymap::KeymapId {
        silica_ui::keymap::KeymapId::from_index(self.keymap)
    }

    /// Current tile state.
    pub const fn tile(&self) -> Tile {
        self.tile
    }

    /// Title last sent to the compositor.
    pub fn title(&self) -> &str {
        &self.spec.title
    }

    /// Seed the theme used until the first configure arrives.
    pub const fn set_initial_dark_theme(&mut self, dark: bool) {
        self.dark_theme = dark;
    }

    /// Take the window down, as dropping this would, but keep what it is made
    /// of: [`Surface::connect`] makes it again.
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

    /// Note a failed call; `peer_gone` / `revoked` end the connection.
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

    /// Create the surface (dropping any old one), lend the event ring and
    /// pixel buffers at the configured size, and declare the material/drag/control regions.
    /// Returns `false` if the compositor refused or is gone.
    pub fn connect(&mut self) -> bool {
        self.conn = None;
        P::trim();
        let (w, h) = (self.width, self.height);
        let (min_w, min_h) = (self.spec.min_width.min(MAX_SURFACE_WIDTH), self.spec.min_height.min(MAX_SURFACE_HEIGHT));
        let (title, role) = (&self.spec.title, self.spec.role);

        // The event ring is lent with the window, so the window exists only
        // while this client does; its first `Configure` is in the seqlock & ring
        // before the reply and sizes the pixel buffers, allocated once.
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

        // Read initial configure from the seqlock slot (falling back to the initial ring Configure).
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
        // The caller may go straight back to waiting on its notification.
        // Subscribe before checking for input queued alongside Configure.
        // Leave that input in order for poll_events, and wake the caller
        // even if the compositor never sends another event.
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

    /// Route input to the controls drawn by the glass header on an unscaled
    /// canvas. Keep the existing material and exclude the tab strip from drag.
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

    /// Declare surface-local drag, client control, and optical material regions (`Surface::set_regions @15`).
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

    /// Change the frosted-glass strip height (clears custom material regions set via [`Self::set_glass_regions`]).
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

    /// Declare explicit surface-local frosted-glass backdrop rectangles (empty disables glass).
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

    /// Push the current frame's accessibility tree to the compositor via `Surface::set_a11y_tree @16`.
    /// Uses one reusable client-owned read-only lent frame; skips redundant pushes for unchanged generations.
    pub fn push_a11y_tree(&mut self, tree: &A11yTree) -> bool {
        self.push_a11y(tree.nodes(), tree.generation())
    }

    /// Push a tree the program built in one piece, with its own node ids.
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

    /// Follow a configure: acknowledge it and lend buffers at its size. When
    /// there is no memory for that size the configure is left unacknowledged
    /// and the size already lent stays (the compositor still accepts it and
    /// shows only what it draws) until the next configure.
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
            // The old buffers may already be released for the larger ones: lend the
            // old (still acknowledged) size again.
            if let Some(conn) = self.conn.as_mut() {
                let r = conn.pixels.attach(&mut conn.surface, old_w, old_h, None);
                if let Err(e) = &r {
                    P::log(format_args!("surface: the size before, {old_w}x{old_h}, not attached either: {e:?}"));
                }
                if self.note(r).is_none() && self.conn.is_some() {
                    // The compositor is there and took neither size: this surface is
                    // beyond repair, not the compositor gone. A new one is made at
                    // the configured size, so the window comes back.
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

    /// Drain the event ring into `out` and read the level-triggered seqlock `SurfaceState`
    /// slot, applying each configure (size, focus, theme, accent, tile, scale) to this surface
    /// first. A `Configure` is passed on with the size actually attached.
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
        // Reconcile against the seqlock state slot so ring overflow never loses a configure or close.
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

    /// The buffer the next frame is drawn into, as a full-surface canvas at 1x logical scale.
    /// The compositor is showing the other buffer (or none, before the first
    /// present). What is drawn reflects the configures applied so far.
    pub fn canvas(&mut self) -> Option<Canvas<'_>> {
        self.drawing_for = self.applied;
        let conn = self.conn.as_mut()?;
        let (w, h) = (conn.pixels.width, conn.pixels.height);
        conn.pixels.drawing_words().map(|words| Canvas::new(words, w, h, w))
    }

    /// The buffer the next frame is drawn into, as a full-surface canvas configured with
    /// the compositor's current HiDPI [`Self::scale_pct`].
    pub fn scaled_canvas(&mut self) -> Option<Canvas<'_>> {
        self.drawing_for = self.applied;
        let scale = self.scale_pct as u16;
        let conn = self.conn.as_mut()?;
        let (w, h) = (conn.pixels.width, conn.pixels.height);
        conn.pixels.drawing_words().map(|words| Canvas::new_scaled(words, w, h, w, scale))
    }

    /// The buffer the next frame is drawn into, as `width * height` BGRA
    /// words (row stride `width`), with its width and height: for programs
    /// that rasterize themselves rather than through [`Surface::canvas`].
    pub fn frame(&mut self) -> Option<(&mut [u32], u32, u32)> {
        self.drawing_for = self.applied;
        let conn = self.conn.as_mut()?;
        let (w, h) = (conn.pixels.width, conn.pixels.height);
        conn.pixels.drawing_words().map(|words| (words, w, h))
    }

    /// Compare a complete software repaint to the visible buffer without an
    /// extra frame allocation. None means skip the present (an empty damage
    /// list on the wire means full damage). Always present a new configure.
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

    /// Show the frame drawn since the last present; `damage` empty means the
    /// whole surface. The compositor learns which configure it was drawn for.
    pub fn present(&mut self, damage: &[WireRect]) -> bool {
        self.present_inner(damage, None)
    }

    /// Show the frame drawn since the last present and ask the compositor to raise
    /// `frame_done_bit` on `slots::EVENTS` once this frame is composited (vsync pacing).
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

    /// Serial of the latest configure applied: what a program that draws on
    /// the GPU notes when it starts a frame and names in [`Surface::present_gpu`].
    pub const fn configured(&self) -> u64 {
        self.applied
    }

    /// Lend the GPU buffer `buffer` (a `silica.gpu.Buffer` exported at this
    /// geometry, `stride` in bytes) as buffer `slot`. Buffer `0` comes first
    /// and must have the configured size, which is acknowledged here; buffer
    /// `1` has the geometry of buffer `0`. Attach a buffer once it holds a
    /// frame: buffer `0` is shown at once.
    pub fn attach_gpu(&mut self, slot: u32, buffer: P::Handle, stride: u32, format: u32) -> bool {
        self.attach_drawn(slot, |surface, w, h| surface.attach_gpu_buffer(buffer, w, h, stride, format, slot).map(|_| ()))
    }

    /// Lend `frame`, memory of this program that a software driver draws into
    /// (BGRA8888, `stride` in bytes, readable), as [`Surface::attach_gpu`] lends
    /// a GPU's buffer.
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

    /// Show attached buffer `slot`, drawn for the configure `drawn_for`
    /// ([`Surface::configured`] when the frame was started), and have
    /// `frame_done_bit` raised on `slots::EVENTS` once it is composited.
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

    /// Ask the compositor for a tile transition or a close.
    pub fn request_action(&mut self, tile: Tile, close: bool) -> bool {
        let Some(conn) = self.conn.as_mut() else { return false };
        let r = conn.surface.request_action(tile, close);
        let ok = self.note(r).is_some();
        if ok && !close {
            self.tile = tile;
        }
        ok
    }

    /// Carry out a window control: ask the compositor for the tile the
    /// control leads to from the current one, or to close the window.
    /// Returns the tile asked for when the compositor accepted it (for
    /// `Close`, the current tile; the caller exits either way).
    pub fn activate(&mut self, control: HeaderControl) -> Option<Tile> {
        let (tile, close) = match control {
            HeaderControl::Minimize => (Tile::Minimized, false),
            HeaderControl::Split => (next_split_tile(self.tile), false),
            HeaderControl::Expand => (next_expand_tile(self.tile), false),
            HeaderControl::Close => (self.tile, true),
        };
        self.request_action(tile, close).then_some(tile)
    }

    /// The pointer shape over this window.
    pub const fn cursor(&self) -> Cursor {
        self.cursor
    }

    /// Set the pointer shape over this window (sent only when it changes).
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

    /// Change the title shown in the header and Dock. Which application
    /// the window belongs to is fixed by the `Compositor` capability it was
    /// created through, not by anything the window says.
    pub fn set_title(&mut self, title: &str) {
        if self.spec.title == title {
            return;
        }
        self.spec.title = String::from(title);
        let Some(conn) = self.conn.as_mut() else { return };
        let r = conn.surface.set_window_title(&self.spec.title);
        self.note(r);
    }

    /// Store text in the focus-gated desktop clipboard. Text over
    /// [`MAX_CLIPBOARD_BYTES`] is refused (`false`), never cut short.
    pub fn clipboard_set(&mut self, text: &str) -> bool {
        if text.len() > MAX_CLIPBOARD_BYTES {
            return false;
        }
        let Some(conn) = self.conn.as_mut() else { return false };
        let r = conn.surface.clipboard_set(text);
        self.note(r).is_some()
    }

    /// Read UTF-8 text from the focus-gated desktop clipboard.
    pub fn clipboard_get(&mut self) -> Option<String> {
        let conn = self.conn.as_mut()?;
        let r = conn.surface.clipboard_get().map(|rep| String::from(rep.text));
        self.note(r)
    }

    /// Offer typed clipboard data (`Surface::clipboard_offer @17`, focus-gated).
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

    /// Query MIME types currently offered by the focus-gated clipboard (`Surface::clipboard_types @18`).
    pub fn clipboard_types(&mut self) -> Option<Vec<String>> {
        let conn = self.conn.as_mut()?;
        let r = conn.surface.clipboard_types().map(|rep| rep.mime_types.iter().map(String::from).collect());
        self.note(r)
    }

    /// Read typed clipboard bytes for `mime_type` into a freshly allocated buffer (`Surface::clipboard_read @19`).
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

    /// Start a drag-and-drop session while holding an active pointer grab (`Surface::start_drag @20`).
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

    /// Query MIME types offered by the active drag targeting this surface (`Surface::drag_types @23`).
    pub fn drag_types(&mut self) -> Option<Vec<String>> {
        let conn = self.conn.as_mut()?;
        let r = conn.surface.drag_types().map(|rep| rep.mime_types.iter().map(String::from).collect());
        self.note(r)
    }

    /// Read drag-and-drop payload bytes for `mime_type` (`Surface::drag_read @24`).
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

    /// Accept or reject the active drag hovering over this surface (`Surface::drag_accept @25`).
    pub fn drag_accept(&mut self, accepted: bool) -> bool {
        let Some(conn) = self.conn.as_mut() else { return false };
        let r = conn.surface.drag_accept(accepted);
        self.note(r).is_some()
    }

    /// Upload a custom RGBA8888 cursor image (up to 64x64) and activate `Cursor::Custom` (`Surface::set_custom_cursor @22`).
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

    /// Publish IME text-input caret anchor and surrounding context (`Surface::set_text_input @21`).
    pub fn set_text_input(&mut self, enabled: bool, cursor_x: i32, cursor_y: i32, cursor_h: u32, surrounding: &str) -> bool {
        let Some(conn) = self.conn.as_mut() else { return false };
        let r = conn.surface.set_text_input(enabled, cursor_x, cursor_y, cursor_h, surrounding);
        self.note(r).is_some()
    }

    /// Read the latest IME preedit/commit payload queued for this surface (`Surface::ime_read @26`).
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

    /// Query active display outputs with HiDPI `scale_pct` (`Compositor::displays_v2 @29`).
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
