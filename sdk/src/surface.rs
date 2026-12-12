//! The `silica.ui.Surface` client contract with no event loop and no chrome
//! policy: create, lend pixel and event frames, follow configure, draw into
//! the buffer the compositor is not showing, commit, and learn loss of the
//! compositor from the kernel.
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
use silica_idl_rt::{Array, CallError, CapList, Capability, Header, Status, TransportError, encode_error_reply, refusal, status_reply};
use silica_protocols::paging::PART_BYTES;
use silica_protocols::ui::a11y::{self, Action as A11yAction, Error as A11yError};
use silica_protocols::ui::compositor::{self, SurfaceRole};
use silica_protocols::ui::events::{EVENT_RING_VERSION, EVENT_RING_VERSION_V1, RECORD_SIZE, UiEvent};
use silica_protocols::ui::surface::{self, Cursor, Rect as WireRect, Tile};
use silica_shm::ring;

use crate::platform::{Grant, Platform};
use silica_ui::a11y::A11yTree;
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

/// Decode a wire [`Tile`] value from `UiEvent::Configure::flags` bits `2..5`.
pub const fn tile_from_configure_flags(flags: u32) -> Tile {
    match (flags >> 2) & 0x7 {
        2 => Tile::Left,
        3 => Tile::Right,
        4 => Tile::Maximized,
        5 => Tile::Minimized,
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
    /// Application identifier (`silica-app.toml` `id`).
    pub app_id: String,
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

    /// After a successful `commit(drawing)`: that buffer is shown, draw into the other.
    fn committed(&mut self) {
        if self.double {
            self.drawing ^= 1;
        }
    }
}

/// Live connection: the surface channel and the frames lent to it.
struct Conn<P: Platform> {
    surface: surface::Client<P::Chan, P::Handle>,
    pixels: PixelBuffers<P>,
    /// Kept alive for the lifetime of `events`.
    _event_ring_mem: P::Shared,
    events: ring::Consumer<RECORD_SIZE>,
    /// Revocable gate in front of the application's `silica.ui.A11y` endpoint.
    a11y_gate: Option<P::Handle>,
}

impl<P: Platform> Drop for Conn<P> {
    fn drop(&mut self) {
        if let Some(gate) = self.a11y_gate.take() {
            P::revoke(&gate);
        }
    }
}

/// One `silica.ui.Surface`, its lent frames, and the state the compositor
/// last configured.
pub struct Surface<P: Platform> {
    compositor: compositor::Client<P::Chan, P::Handle>,
    make_surface_channel: fn(P::Handle) -> P::Chan,
    event_signal: u64,
    spec: SurfaceSpec,
    glass_regions: Option<Vec<WireRect>>,
    conn: Option<Conn<P>>,
    lost: Option<Lost>,
    /// The application's `silica.ui.A11y` endpoint and badge the last `connect` was given.
    a11y: Option<(P::Cap, u64)>,
    width: u32,
    height: u32,
    scale_pct: u32,
    ring_version: u32,
    focused: bool,
    dark_theme: bool,
    tile: Tile,
    cursor: Cursor,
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
            spec,
            glass_regions: None,
            conn: None,
            lost: None,
            a11y: None,
            width: 0,
            height: 0,
            scale_pct: 100,
            ring_version: EVENT_RING_VERSION_V1,
            focused: true,
            dark_theme: false,
            tile: Tile::Floating,
            cursor: Cursor::Default,
        };
        (s.width, s.height) = Self::clamp(width, height);
        s
    }

    /// Override the `slots::EVENTS` notification bit used for surface event wakeups
    /// (default [`SIG_SURFACE_EVENTS`]). Must be set before [`Surface::connect`].
    pub const fn set_event_signal(&mut self, bit: u64) {
        self.event_signal = bit;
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

    /// Negotiated `UiEvent` ring record format version (`1` or `2`).
    pub const fn ring_version(&self) -> u32 {
        self.ring_version
    }

    /// Whether the window holds keyboard focus.
    pub const fn focused(&self) -> bool {
        self.focused
    }

    /// Whether the desktop uses the dark theme.
    pub const fn dark_theme(&self) -> bool {
        self.dark_theme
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
    /// pixel buffers at the configured size, declare the glass strip, and
    /// register `a11y` (an endpoint the caller serves) behind a gate that is
    /// revoked when this connection ends. Returns `false` if the compositor
    /// refused or is gone.
    pub fn connect(&mut self, a11y: Option<P::Cap>) -> bool {
        self.connect_badged(a11y.map(|ep| (ep, 0)))
    }

    /// Like [`Surface::connect`], but badges the derived `silica.ui.A11y` capability
    /// with `badge` (for services multiplexing multiple protocols on one endpoint).
    pub fn connect_badged(&mut self, a11y: Option<(P::Cap, u64)>) -> bool {
        self.conn = None;
        self.a11y = a11y;
        P::trim();
        let (w, h) = (self.width, self.height);
        let (min_w, min_h) = (self.spec.min_width.min(MAX_SURFACE_WIDTH), self.spec.min_height.min(MAX_SURFACE_HEIGHT));
        let (title, app_id, role) = (&self.spec.title, &self.spec.app_id, self.spec.role);
        let created = match self.compositor.create_surface(title, app_id, role, w, h, min_w, min_h) {
            // A version 3 compositor does not know the trailing minimum: ask without it.
            Err(CallError::Transport(TransportError::UnknownField)) => self.compositor.create_surface(title, app_id, role, w, h, 0, 0),
            r => r,
        };
        let created = match created {
            Ok(c) => c,
            Err(e) => {
                self.lost = Some(if matches!(e, CallError::Transport(TransportError::Revoked)) { Lost::Revoked } else { Lost::PeerGone });
                return false;
            }
        };
        let mut surf = surface::Client::<P::Chan, P::Handle>::from((self.make_surface_channel)(created.surface));

        // Events first: the first configure sizes the pixel buffers, so they are allocated once.
        let Some(event_ring_mem) = P::shared(12) else { return false };
        let Some(ring_cap) = P::lend_shared(&event_ring_mem) else { return false };
        let Some(ev_note) = P::derive(P::events(), Grant::Signal, self.event_signal) else { return false };
        let att = match surf.attach_events(ring_cap, ev_note, EVENT_RING_VERSION) {
            Ok(a) => a,
            Err(CallError::Transport(TransportError::UnknownField)) => {
                // Older v3 compositor does not know trailing `ring_version`: retry with 0 (omitted on wire).
                let Some(ring_cap) = P::lend_shared(&event_ring_mem) else { return false };
                let Some(ev_note) = P::derive(P::events(), Grant::Signal, self.event_signal) else { return false };
                let Ok(a) = surf.attach_events(ring_cap, ev_note, 0) else { return false };
                a
            }
            Err(_) => return false,
        };
        let cfg = att.configure;
        self.ring_version = if att.ring_version == 0 { EVENT_RING_VERSION_V1 } else { att.ring_version };
        self.scale_pct = if cfg.scale_pct == 0 { 100 } else { cfg.scale_pct.clamp(100, 400) };
        self.focused = cfg.focused;
        self.dark_theme = cfg.dark_theme;
        self.tile = cfg.tile;
        let (w, h) = if cfg.width > 0 && cfg.height > 0 { Self::clamp(cfg.width, cfg.height) } else { (w, h) };

        let Some(mut events) = ring::Consumer::<RECORD_SIZE>::new(P::region(&event_ring_mem), UI_EVENT_RING_CAP) else { return false };
        let _ = events.sleep();

        let mut pixels = PixelBuffers::<P>::new();
        if pixels.attach(&mut surf, w, h, (cfg.serial != 0).then_some(cfg.serial)).is_err() {
            return false;
        }

        let a11y_gate = a11y.and_then(|(ep, _)| P::derive(ep, Grant::Call, 0));
        if let (Some((_, badge)), Some(gate)) = (a11y, a11y_gate.as_ref())
            && let Some(a11y_cap) = P::derive(P::cap(gate), Grant::Call, badge)
        {
            let _ = surf.set_a11y(a11y_cap);
        }

        self.conn = Some(Conn { surface: surf, pixels, _event_ring_mem: event_ring_mem, events, a11y_gate });
        self.lost = None;
        self.width = w;
        self.height = h;
        self.cursor = Cursor::Default;
        self.apply_glass();
        self.conn.is_some()
    }

    fn apply_glass(&mut self) {
        if let Some(regions) = self.glass_regions.as_ref() {
            let regions = regions.clone();
            let Some(conn) = self.conn.as_mut() else { return };
            let r = conn.surface.set_glass_regions(Array::new(&regions));
            self.note(r);
            return;
        }
        let hh = self.spec.glass_height.min(self.height);
        if hh == 0 {
            return;
        }
        let glass = [WireRect { x: 0, y: 0, width: self.width, height: hh }];
        let Some(conn) = self.conn.as_mut() else { return };
        let r = conn.surface.set_glass_regions(Array::new(&glass));
        self.note(r);
    }

    /// Change the frosted-glass strip height (clears custom regions set via [`Self::set_glass_regions`]).
    pub fn set_glass_height(&mut self, height: u32) {
        if self.spec.glass_height != height || self.glass_regions.is_some() {
            self.glass_regions = None;
            self.spec.glass_height = height;
            if height == 0 {
                if let Some(conn) = self.conn.as_mut() {
                    let r = conn.surface.set_glass_regions(Array::new(&[]));
                    self.note(r);
                }
            } else {
                self.apply_glass();
            }
        }
    }

    /// Declare explicit surface-local frosted-glass backdrop rectangles (empty disables glass).
    pub fn set_glass_regions(&mut self, regions: &[WireRect]) {
        if self.glass_regions.as_deref() == Some(regions) {
            return;
        }
        self.glass_regions = Some(regions.to_vec());
        self.apply_glass();
    }

    /// Follow a configure: acknowledge it and lend buffers at its size. When
    /// there is no memory for that size the configure is left unacknowledged
    /// and the size already lent stays (the compositor still accepts it and
    /// shows only what it draws) until the next configure. `serial` is `0`
    /// on a ring v1 compositor, which takes its latest size unacknowledged.
    fn apply_configure(&mut self, width: u32, height: u32, serial: u32) -> bool {
        let (w, h) = Self::clamp(width, height);
        let serial = (serial != 0).then_some(u64::from(serial));
        let Some(conn) = self.conn.as_mut() else {
            (self.width, self.height) = (w, h);
            return false;
        };
        if conn.pixels.width == w && conn.pixels.height == h {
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
                    let a11y = self.a11y;
                    if !self.connect_badged(a11y) {
                        self.drop_conn(Lost::PeerGone);
                    }
                    return self.is_connected();
                }
            }
            return false;
        }
        (self.width, self.height) = (w, h);
        self.apply_glass();
        self.is_connected()
    }

    /// Drain the event ring into `out`, applying configure, focus and theme to
    /// this surface first. A `Configure` is passed on with the size actually
    /// attached, so the application lays out for the pixels it draws into.
    pub fn poll_events(&mut self, out: &mut Vec<UiEvent>) {
        let start = out.len();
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
        }
        for ev in &mut out[start..] {
            match *ev {
                UiEvent::Configure { width, height, flags, serial, scale_pct } => {
                    self.focused = flags & 1 != 0;
                    self.dark_theme = flags & 2 != 0;
                    self.tile = tile_from_configure_flags(flags);
                    if scale_pct != 0 {
                        self.scale_pct = u32::from(scale_pct).clamp(100, 400);
                    }
                    if width > 0 && height > 0 {
                        self.apply_configure(width, height, serial);
                    } else if serial != 0
                        && let Some(conn) = self.conn.as_mut()
                    {
                        let r = conn.surface.ack_configure(u64::from(serial));
                        self.note(r);
                    }
                    *ev = UiEvent::Configure { width: self.width, height: self.height, flags, serial, scale_pct: self.scale_pct as u16 };
                }
                UiEvent::Focus { focused } => self.focused = focused,
                UiEvent::Theme { dark } => self.dark_theme = dark,
                _ => {}
            }
        }
    }

    /// The buffer the next frame is drawn into, as a full-surface canvas.
    /// The compositor is showing the other buffer (or none, before the first commit).
    pub fn canvas(&mut self) -> Option<Canvas<'_>> {
        let conn = self.conn.as_mut()?;
        let (w, h) = (conn.pixels.width, conn.pixels.height);
        conn.pixels.drawing_words().map(|words| Canvas::new(words, w, h, w))
    }

    /// The buffer the next frame is drawn into, as `width * height` BGRA
    /// words (row stride `width`), with its width and height: for programs
    /// that rasterize themselves rather than through [`Surface::canvas`].
    pub fn frame(&mut self) -> Option<(&mut [u32], u32, u32)> {
        let conn = self.conn.as_mut()?;
        let (w, h) = (conn.pixels.width, conn.pixels.height);
        conn.pixels.drawing_words().map(|words| (words, w, h))
    }

    /// Show the frame drawn since the last commit; `damage` empty means the whole surface.
    pub fn commit(&mut self, damage: &[WireRect]) -> bool {
        self.commit_inner(damage, None)
    }

    /// Show the frame drawn since the last commit and ask the compositor to raise
    /// `frame_done_bit` on `slots::EVENTS` once this frame is composited (vsync pacing).
    pub fn commit_paced(&mut self, damage: &[WireRect], frame_done_bit: u64) -> bool {
        let note = P::derive(P::events(), Grant::Signal, frame_done_bit);
        self.commit_inner(damage, note)
    }

    fn commit_inner(&mut self, damage: &[WireRect], frame_done: Option<P::Handle>) -> bool {
        let Some(conn) = self.conn.as_mut() else { return false };
        let full = [WireRect { x: 0, y: 0, width: conn.pixels.width, height: conn.pixels.height }];
        let damage = if damage.is_empty() { &full[..] } else { damage };
        let r = conn.surface.commit(Array::new(damage), frame_done, conn.pixels.drawing as u32);
        if self.note(r).is_none() {
            return false;
        }
        if let Some(conn) = self.conn.as_mut() {
            conn.pixels.committed();
        }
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

    /// Change the title shown in the header and Dock.
    pub fn set_title(&mut self, title: &str) {
        if self.spec.title == title {
            return;
        }
        self.spec.title = String::from(title);
        let Some(conn) = self.conn.as_mut() else { return };
        let r = conn.surface.set_title(&self.spec.title, &self.spec.app_id);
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
}

/// A program's `silica.ui.A11y` side: the tree it publishes and what an
/// action on one of its nodes does.
pub trait A11yServer {
    /// The tree of the last rendered frame.
    fn tree(&self) -> &A11yTree;
    /// Perform `action` on `node`, which is in [`A11yServer::tree`].
    fn perform(&mut self, node: u32, action: A11yAction) -> Result<(), A11yError>;
}

/// Answer one `silica.ui.A11y` request: `snapshot` pages through the
/// server's tree, `perform` on a node in that tree goes to the server and on
/// any other node is refused with `unknown_node`. Returns the reply length.
pub fn answer_a11y<H: Capability, S: A11yServer + ?Sized>(
    request: &[u8],
    caps: CapList<H>,
    reply: &mut [u8],
    reply_caps: &mut CapList<H>,
    server: &mut S,
) -> usize {
    let ordinal = match Header::decode(request) {
        Ok(h) if !h.reply => h.ordinal,
        _ => return status_reply(reply, reply_caps, 0, a11y::VERSION, Status::MalformedRequest),
    };
    match ordinal {
        1 => {
            let req = match a11y::SnapshotRequest::decode_message(request, caps) {
                Ok(r) => r,
                Err(e) => return status_reply(reply, reply_caps, 1, a11y::VERSION, refusal(e)),
            };
            let (page, total, generation) = server.tree().snapshot_page(req.start_index, PART_BYTES);
            let wire_nodes: Vec<a11y::Node<'_>> = page.iter().map(|n| n.to_wire()).collect();
            let rep = a11y::SnapshotReply { nodes: Array::new(&wire_nodes), total, generation };
            rep.encode_message(reply, reply_caps)
                .unwrap_or_else(|_| status_reply(reply, reply_caps, 1, a11y::VERSION, Status::ReplyTooLarge))
        }
        2 => {
            let req = match a11y::PerformRequest::decode_message(request, caps) {
                Ok(r) => r,
                Err(e) => return status_reply(reply, reply_caps, 2, a11y::VERSION, refusal(e)),
            };
            let res = if server.tree().find(req.node_id).is_none() {
                Err(A11yError::UnknownNode)
            } else {
                server.perform(req.node_id, req.action)
            };
            match res {
                Ok(()) => a11y::PerformReply {}.encode_message(reply, reply_caps),
                Err(err) => encode_error_reply(reply, reply_caps, 2, a11y::VERSION, &err),
            }
            .unwrap_or_else(|_| status_reply(reply, reply_caps, 2, a11y::VERSION, Status::ReplyTooLarge))
        }
        _ => status_reply(reply, reply_caps, ordinal, a11y::VERSION, Status::UnknownMethod),
    }
}

#[cfg(test)]
#[path = "surface_tests.rs"]
mod tests;
