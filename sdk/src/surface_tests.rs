//! [`Surface`] against a compositor built to fail: a fake runtime
//! ([`Mock`]) whose channels reach an in-process compositor that can exit
//! (`peer_gone`), revoke the surface, refuse sizes, and write a ring that
//! announces more records than it holds. Every case checks that the
//! surface neither hangs nor draws into the buffer on screen, and reports
//! what the kernel would have told it.

extern crate std;

use super::*;
use alloc::vec;
use core::cell::RefCell;
use silica_idl_rt::CapList;
use silica_idl_rt::{Capability, Inline, MAX_MESSAGE, Transport, TransportError};
use silica_protocols::ui::compositor::{DisplayInfo, Theme};
use silica_protocols::ui::events::UiEvent;
use silica_protocols::ui::surface::Tile;
use silica_shm::mmio::Mmio;
use silica_shm::ring;

use crate::platform::{Grant, Platform};

/// A capability the fake runtime hands out: plain, a lent ring, or lent pixels (their address).
#[derive(Debug)]
enum MockCap {
    /// An endpoint or notification (its kernel object type).
    Plain(&'static str),
    Ring(Mmio),
    Pixels(usize),
}

impl Capability for MockCap {
    fn object_type(&self) -> Option<&str> {
        Some(match self {
            MockCap::Plain(ty) => ty,
            MockCap::Ring(_) | MockCap::Pixels(_) => "Frame",
        })
    }
}

#[derive(Default)]
struct World {
    /// What every call fails with (the compositor exited, or revoked us).
    fail: Option<TransportError>,
    /// Size of the first configure.
    configure: (u32, u32),
    /// Configures sent `(serial, width, height)`; `attach` accepts only the
    /// size of the one last acknowledged, as the compositor does.
    sent: Vec<(u64, u32, u32)>,
    acked_size: Option<(u32, u32)>,
    /// Pixel memory above this size exponent cannot be had (`None`: any).
    pixel_bits_limit: Option<u8>,
    /// The minimum `create_window` carried.
    created_min: Option<(u32, u32)>,
    /// The event ring the client lent.
    ring: Option<Mmio>,
    /// GPU buffers attached: slot, size, stride in bytes.
    gpu_attached: Vec<(u32, u32, u32, u32)>,
    /// Sizes attached, in order.
    attached: Vec<(u32, u32)>,
    front: Option<usize>,
    back: Option<usize>,
    /// Address of the buffer on screen.
    shown: Option<usize>,
    /// Times the buffer on screen was let go of (its window left the screen).
    shown_lost: u32,
    /// Surfaces made, and attaches still to be refused (a compositor that took
    /// neither the new size nor the old).
    creates: u32,
    refuse_attaches: u32,
    presents: Vec<u32>,
    /// The configure serial each present named.
    drawn_for: Vec<u64>,
    acked: Vec<u64>,
    /// Window actions asked for, in order; refused while `refuse_actions`.
    actions: Vec<(Tile, bool)>,
    refuse_actions: bool,
    /// Clipboard texts that reached the compositor.
    clipboard: Vec<String>,
    /// Last glass regions sent to the compositor.
    glass: Vec<Vec<WireRect>>,
    /// Number of presents that carried a `frame_done` notification cap.
    paced_presents: usize,
    /// Badges passed to `derive` when connecting.
    derived_badges: Vec<u64>,
    /// Whether the custom surface-channel factory was invoked.
    custom_factory_used: bool,
    /// Optional extra event pushed into the ring during `create_window` before
    /// `Surface::connect()` arms `events.sleep()`.
    extra_on_create: Option<UiEvent>,
    local_signals: Vec<u64>,
    fail_signal: bool,
}

std::thread_local! {
    static WORLD: RefCell<World> = RefCell::new(World { configure: (800, 600), ..World::default() });
}

fn world<R>(f: impl FnOnce(&mut World) -> R) -> R {
    WORLD.with(|w| f(&mut w.borrow_mut()))
}

#[derive(Clone, Copy)]
enum Target {
    Compositor,
    Surface,
}

struct MockChan(Target);

impl Transport<MockCap> for MockChan {
    type Message = Inline;

    fn message() -> Inline {
        Inline([0; MAX_MESSAGE])
    }

    fn call(
        &mut self,
        message: &mut [u8],
        len: usize,
        caps: CapList<MockCap>,
        reply_caps: &mut CapList<MockCap>,
    ) -> Result<usize, TransportError> {
        let req = message[..len].to_vec();
        WORLD.with(|w| {
            let mut w = w.borrow_mut();
            if let Some(e) = w.fail {
                return Err(e);
            }
            Ok(match self.0 {
                Target::Compositor => compositor::dispatch(&mut *w, &req, caps, message, reply_caps),
                Target::Surface => surface::dispatch(&mut *w, &req, caps, message, reply_caps),
            })
        })
    }
}

struct Pixels(Vec<u32>);

impl Drop for Pixels {
    fn drop(&mut self) {
        let addr = self.0.as_ptr() as usize;
        // A buffer let go of is revoked: the compositor can no longer show it.
        let _ = WORLD.try_with(|w| {
            if let Ok(mut w) = w.try_borrow_mut() {
                if w.shown == Some(addr) {
                    w.shown_lost += 1;
                    w.shown = None;
                }
                if w.front == Some(addr) {
                    w.front = None;
                }
                if w.back == Some(addr) {
                    w.back = None;
                }
            }
        });
    }
}

enum Mock {}

impl Platform for Mock {
    type Handle = MockCap;
    type Cap = u64;
    type Chan = MockChan;
    type Shared = Mmio;
    type Pixels = Pixels;

    fn channel(_: u64) -> MockChan {
        MockChan(Target::Compositor)
    }
    fn channel_owned(_: MockCap) -> MockChan {
        MockChan(Target::Surface)
    }
    fn cap(_: &MockCap) -> u64 {
        1
    }
    fn derive(_: u64, grant: Grant, badge: u64) -> Option<MockCap> {
        world(|w| w.derived_badges.push(badge));
        Some(MockCap::Plain(match grant {
            Grant::Call => "Endpoint",
            Grant::Signal => "Notification",
        }))
    }
    fn revoke(_: &MockCap) {}
    fn events() -> u64 {
        10
    }
    fn signal_events(badge: u64) -> bool {
        world(|w| {
            w.local_signals.push(badge);
            !w.fail_signal
        })
    }
    fn shared(bits: u8) -> Option<Mmio> {
        Some(Mmio::test_region(1 << bits))
    }
    fn region(mem: &Mmio) -> Mmio {
        *mem
    }
    fn lend_shared(mem: &Mmio) -> Option<MockCap> {
        Some(MockCap::Ring(*mem))
    }
    fn pixels(bits: u8) -> Option<Pixels> {
        if world(|w| w.pixel_bits_limit.is_some_and(|limit| bits > limit)) {
            return None;
        }
        Some(Pixels(vec![0; (1usize << bits) / 4]))
    }
    fn lend_pixels(mem: &Pixels) -> Option<MockCap> {
        Some(MockCap::Pixels(mem.0.as_ptr() as usize))
    }
    fn pixel_words(mem: &mut Pixels) -> &mut [u32] {
        &mut mem.0
    }
}

fn mem_of(cap: &MockCap) -> usize {
    match cap {
        MockCap::Pixels(addr) => *addr,
        _ => 0,
    }
}

impl surface::Server<MockCap> for World {
    fn attach(&mut self, pixels: MockCap, width: u32, height: u32, _stride: u32) -> Result<surface::AttachReply, surface::Error> {
        if self.refuse_attaches > 0 {
            self.refuse_attaches -= 1;
            return Err(surface::Error::InvalidSize);
        }
        if self.acked_size != Some((width, height)) {
            return Err(surface::Error::InvalidSize);
        }
        self.attached.push((width, height));
        self.front = Some(mem_of(&pixels));
        self.back = None;
        // The compositor shows the new buffer at once (its last frame until a present).
        self.shown = self.front;
        Ok(surface::AttachReply {})
    }
    fn attach_back(&mut self, pixels: MockCap) -> Result<surface::AttachBackReply, surface::Error> {
        self.back = Some(mem_of(&pixels));
        Ok(surface::AttachBackReply {})
    }
    fn present<'a>(
        &'a mut self,
        _: Array<'a, WireRect>,
        frame_done: Option<MockCap>,
        buffer: u32,
        drawn_for: u64,
    ) -> Result<surface::PresentReply, surface::Error> {
        if !self.sent.iter().any(|c| c.0 == drawn_for) {
            return Err(surface::Error::Outside);
        }
        self.shown = if buffer == 0 { self.front } else { self.back };
        self.presents.push(buffer);
        self.drawn_for.push(drawn_for);
        if frame_done.is_some() {
            self.paced_presents += 1;
        }
        Ok(surface::PresentReply {})
    }
    fn set_window_title<'a>(&'a mut self, _: &'a str) -> Result<surface::SetWindowTitleReply, surface::Error> {
        Ok(surface::SetWindowTitleReply {})
    }
    fn set_regions<'a>(
        &'a mut self,
        _: Array<'a, WireRect>,
        _: Array<'a, WireRect>,
        material: Array<'a, MaterialRegion>,
    ) -> Result<surface::SetRegionsReply, surface::Error> {
        self.glass.push(material.iter().map(|m| WireRect { x: m.x, y: m.y, width: m.width, height: m.height }).collect());
        Ok(surface::SetRegionsReply {})
    }
    fn ack_configure(&mut self, serial: u64) -> Result<surface::AckConfigureReply, surface::Error> {
        let &(_, w, h) = self.sent.iter().find(|c| c.0 == serial).ok_or(surface::Error::Outside)?;
        self.acked_size = Some((w, h));
        self.acked.push(serial);
        Ok(surface::AckConfigureReply {})
    }
    fn request_action(&mut self, tile: Tile, close: bool) -> Result<surface::RequestActionReply, surface::Error> {
        if self.refuse_actions {
            return Err(surface::Error::Denied);
        }
        self.actions.push((tile, close));
        Ok(surface::RequestActionReply {})
    }
    fn set_a11y_tree(&mut self, _: MockCap, _: u32, _: u64) -> Result<surface::SetA11yTreeReply, surface::Error> {
        Ok(surface::SetA11yTreeReply {})
    }
    fn set_cursor(&mut self, _: Cursor) -> Result<surface::SetCursorReply, surface::Error> {
        Ok(surface::SetCursorReply {})
    }
    fn clipboard_set<'a>(&'a mut self, text: &'a str) -> Result<surface::ClipboardSetReply, surface::Error> {
        self.clipboard.push(String::from(text));
        Ok(surface::ClipboardSetReply {})
    }
    fn clipboard_get<'a>(&'a mut self) -> Result<surface::ClipboardGetReply<'a>, surface::Error> {
        Err(surface::Error::Denied)
    }
    fn clipboard_offer<'a>(
        &'a mut self,
        _: Array<'a, &'a str>,
        _: MockCap,
        _: u32,
    ) -> Result<surface::ClipboardOfferReply, surface::Error> {
        Ok(surface::ClipboardOfferReply {})
    }
    fn clipboard_types<'a>(&'a mut self) -> Result<surface::ClipboardTypesReply<'a>, surface::Error> {
        const NONE: [&str; 0] = [];
        Ok(surface::ClipboardTypesReply { mime_types: Array::new(&NONE) })
    }
    fn clipboard_read<'a>(&'a mut self, _: &'a str, _: MockCap) -> Result<surface::ClipboardReadReply, surface::Error> {
        Err(surface::Error::Denied)
    }
    fn start_drag<'a>(&'a mut self, _: Array<'a, &'a str>, _: MockCap, _: u32) -> Result<surface::StartDragReply, surface::Error> {
        Ok(surface::StartDragReply {})
    }
    fn set_text_input<'a>(&'a mut self, _: bool, _: i32, _: i32, _: u32, _: &'a str) -> Result<surface::SetTextInputReply, surface::Error> {
        Ok(surface::SetTextInputReply {})
    }
    fn set_custom_cursor(&mut self, _: MockCap, _: u32, _: u32, _: i32, _: i32) -> Result<surface::SetCustomCursorReply, surface::Error> {
        Ok(surface::SetCustomCursorReply {})
    }
    fn drag_types<'a>(&'a mut self) -> Result<surface::DragTypesReply<'a>, surface::Error> {
        const NONE: [&str; 0] = [];
        Ok(surface::DragTypesReply { mime_types: Array::new(&NONE) })
    }
    fn drag_read<'a>(&'a mut self, _: &'a str, _: MockCap) -> Result<surface::DragReadReply, surface::Error> {
        Err(surface::Error::Denied)
    }
    fn drag_accept(&mut self, _: bool) -> Result<surface::DragAcceptReply, surface::Error> {
        Ok(surface::DragAcceptReply {})
    }
    fn ime_read(&mut self, _: MockCap) -> Result<surface::ImeReadReply, surface::Error> {
        Ok(surface::ImeReadReply { kind: 0, cursor_start: 0, cursor_end: 0, delete_before: 0, delete_after: 0, len: 0 })
    }
    fn attach_gpu_buffer(
        &mut self,
        _: MockCap,
        width: u32,
        height: u32,
        stride: u32,
        _: u32,
        slot: u32,
    ) -> Result<surface::AttachGpuBufferReply, surface::Error> {
        if slot == 0 && self.acked_size != Some((width, height)) {
            return Err(surface::Error::InvalidSize);
        }
        self.gpu_attached.push((slot, width, height, stride));
        Ok(surface::AttachGpuBufferReply {})
    }
    fn present_gpu<'a>(
        &'a mut self,
        damage: Array<'a, surface::Rect>,
        frame_done: Option<MockCap>,
        buffer: u32,
        drawn_for: u64,
        _acquire_fence: Option<MockCap>,
        _release_note: Option<MockCap>,
    ) -> Result<surface::PresentGpuReply, surface::Error> {
        self.present(damage, frame_done, buffer, drawn_for)?;
        Ok(surface::PresentGpuReply {})
    }
    fn lock_pointer(&mut self, _: bool) -> Result<surface::LockPointerReply, surface::Error> {
        Ok(surface::LockPointerReply {})
    }
    fn clipboard_offer_mime<'a>(
        &'a mut self,
        _: &'a str,
        _: MockCap,
        _: u32,
        _: bool,
    ) -> Result<surface::ClipboardOfferMimeReply, surface::Error> {
        Ok(surface::ClipboardOfferMimeReply {})
    }
    fn patch_a11y_tree(&mut self, _: MockCap, _: u32, _: u64, _: u64) -> Result<surface::PatchA11yTreeReply, surface::Error> {
        Ok(surface::PatchA11yTreeReply {})
    }
    fn clipboard_offer_lazy<'a>(
        &'a mut self,
        _: Array<'a, &'a str>,
        _: MockCap,
        _: MockCap,
    ) -> Result<surface::ClipboardOfferLazyReply, surface::Error> {
        Ok(surface::ClipboardOfferLazyReply {})
    }
    fn clipboard_paste_lazy<'a>(
        &'a mut self,
        _: &'a str,
        _: MockCap,
        _: MockCap,
    ) -> Result<surface::ClipboardPasteLazyReply, surface::Error> {
        Err(surface::Error::Denied)
    }
    fn clipboard_fulfill(&mut self, _: u64, _: Option<MockCap>, _: u32) -> Result<surface::ClipboardFulfillReply, surface::Error> {
        Ok(surface::ClipboardFulfillReply {})
    }
    fn clipboard_paste_status(&mut self, _: u64) -> Result<surface::ClipboardPasteStatusReply, surface::Error> {
        Ok(surface::ClipboardPasteStatusReply { done: true, len: 0 })
    }
}

impl compositor::Server<MockCap> for World {
    fn create_window<'a>(
        &'a mut self,
        _: &'a str,
        _: SurfaceRole,
        _: u32,
        _: u32,
        min_width: u32,
        min_height: u32,
        ring: MockCap,
        _: MockCap,
        ring_version: u32,
    ) -> Result<compositor::CreateWindowReply<MockCap>, compositor::Error> {
        if ring_version != EVENT_RING_VERSION {
            return Err(compositor::Error::Unsupported);
        }
        let MockCap::Ring(region) = ring else { return Err(compositor::Error::BadMemory) };
        self.created_min = Some((min_width, min_height));
        self.creates += 1;
        // The window's first `Configure` is in its ring before the reply.
        self.ring = Some(region);
        let (width, height) = self.configure;
        self.sent.push((7, width, height));
        let mut p = ring::Producer::<RECORD_SIZE>::new(region, UI_EVENT_RING_CAP).ok_or(compositor::Error::BadMemory)?;
        let first = UiEvent::Configure { width, height, flags: CONFIGURE_FOCUSED, serial: 7, scale_pct: 100 };
        p.push(&first.encode()).map_err(|_| compositor::Error::BadMemory)?;
        if let Some(extra) = self.extra_on_create.take() {
            p.push(&extra.encode()).map_err(|_| compositor::Error::BadMemory)?;
        }
        Ok(compositor::CreateWindowReply { surface: MockCap::Plain("Endpoint"), surface_id: 1 })
    }
    fn app_grant<'a>(&'a mut self, _: &'a str) -> Result<compositor::AppGrantReply<MockCap>, compositor::Error> {
        Err(compositor::Error::NoIdentity)
    }
    fn displays<'a>(&'a mut self) -> compositor::DisplaysReply<'a> {
        const NONE: [DisplayInfo; 0] = [];
        compositor::DisplaysReply { displays: Array::new(&NONE), theme: Theme::DaylightQuartz }
    }
    fn set_theme(&mut self, _: Theme) -> Result<compositor::SetThemeReply, compositor::Error> {
        Err(compositor::Error::Unsupported)
    }
    fn set_locked(&mut self, _: bool) -> Result<compositor::SetLockedReply, compositor::Error> {
        Err(compositor::Error::Unsupported)
    }
    fn stats(&mut self) -> compositor::StatsReply {
        let stats = compositor::Stats {
            frames_rendered: 0,
            idle_wakeups: 0,
            last_frame_us: 0,
            damage_pixels: 0,
            open_surfaces: 0,
            theme: Theme::DaylightQuartz,
            locked: false,
        };
        compositor::StatsReply { stats }
    }
    fn capture_frame(&mut self, _: u32, _: MockCap) -> Result<compositor::CaptureFrameReply, compositor::Error> {
        Err(compositor::Error::Unsupported)
    }
    fn open_a11y(&mut self) -> Result<compositor::OpenA11yReply<MockCap>, compositor::Error> {
        Err(compositor::Error::Unsupported)
    }
    fn inject_input(&mut self, _: u32, _: u32, _: i32, _: i32) -> Result<compositor::InjectInputReply, compositor::Error> {
        Err(compositor::Error::Unsupported)
    }
    fn settled(&mut self) -> compositor::SettledReply {
        compositor::SettledReply { unsettled: 0 }
    }
    fn watch_settled(&mut self, _: MockCap) -> Result<compositor::WatchSettledReply, compositor::Error> {
        Err(compositor::Error::Unsupported)
    }
    fn windows<'a>(&'a mut self) -> compositor::WindowsReply<'a> {
        const NONE: [compositor::WindowInfo<'static>; 0] = [];
        compositor::WindowsReply { windows: Array::new(&NONE) }
    }
    fn watch_windows(&mut self, _: MockCap) -> Result<compositor::WatchWindowsReply, compositor::Error> {
        Err(compositor::Error::Unsupported)
    }
    fn control_window(&mut self, _: u32, _: compositor::WindowAction) -> Result<compositor::ControlWindowReply, compositor::Error> {
        Err(compositor::Error::Unsupported)
    }
    fn set_keyboard_layout<'a>(&'a mut self, _: &'a str) -> Result<compositor::SetKeyboardLayoutReply, compositor::Error> {
        Err(compositor::Error::Unsupported)
    }
    fn poll_hotkey(&mut self, _: Option<MockCap>) -> compositor::PollHotkeyReply {
        compositor::PollHotkeyReply { hotkey: compositor::ShellHotkey::None }
    }
    fn variable_mode(&mut self, _: u32) -> compositor::VariableModeReply {
        compositor::VariableModeReply { supported: false }
    }
    fn select_mode(&mut self, _: u32, _: u32, _: u32) -> Result<compositor::SelectModeReply, compositor::Error> {
        Err(compositor::Error::Unsupported)
    }
    fn set_scale(&mut self, _: u32) -> Result<compositor::SetScaleReply, compositor::Error> {
        Err(compositor::Error::Unsupported)
    }
    fn set_reduce_transparency(&mut self, _: bool) -> Result<compositor::SetReduceTransparencyReply, compositor::Error> {
        Err(compositor::Error::Unsupported)
    }
    fn displays_v2<'a>(&'a mut self) -> compositor::DisplaysV2Reply<'a> {
        const NONE: [compositor::DisplayInfoV2; 0] = [];
        compositor::DisplaysV2Reply { displays: Array::new(&NONE), theme: Theme::DaylightQuartz }
    }
    fn create_popup_v2(
        &mut self,
        _: u32,
        _: i32,
        _: i32,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: bool,
        _: bool,
        _: MockCap,
        _: MockCap,
        _: u32,
    ) -> Result<compositor::CreatePopupV2Reply<MockCap>, compositor::Error> {
        Err(compositor::Error::Unsupported)
    }
    fn open_screencast(&mut self, _: u32, _: u32, _: MockCap) -> Result<compositor::OpenScreencastReply<MockCap>, compositor::Error> {
        Err(compositor::Error::Unsupported)
    }
    fn inject_ime<'a>(
        &'a mut self,
        _: u32,
        _: &'a str,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
    ) -> Result<compositor::InjectImeReply, compositor::Error> {
        Err(compositor::Error::Unsupported)
    }
    fn create_panel(
        &mut self,
        _: compositor::Anchor,
        _: u32,
        _: u32,
        _: u32,
        _: MockCap,
        _: MockCap,
        _: u32,
    ) -> Result<compositor::CreatePanelReply<MockCap>, compositor::Error> {
        Err(compositor::Error::Unsupported)
    }
    fn create_popup(
        &mut self,
        _: u32,
        _: i32,
        _: i32,
        _: u32,
        _: u32,
        _: MockCap,
        _: MockCap,
        _: u32,
    ) -> Result<compositor::CreatePopupReply<MockCap>, compositor::Error> {
        Err(compositor::Error::Unsupported)
    }
    fn set_accent(&mut self, _: u32) -> Result<compositor::SetAccentReply, compositor::Error> {
        Err(compositor::Error::Unsupported)
    }
    fn set_privacy_indicators(&mut self, _: bool, _: bool, _: bool) -> Result<compositor::SetPrivacyIndicatorsReply, compositor::Error> {
        Err(compositor::Error::Unsupported)
    }
}

fn spec() -> SurfaceSpec {
    SurfaceSpec { title: String::from("t"), role: SurfaceRole::Normal, min_width: 100, min_height: 80, glass_height: 0 }
}

fn connected() -> Surface<Mock> {
    let mut s = Surface::<Mock>::on(0, spec(), 640, 480);
    assert!(s.connect());
    s
}

/// Queue `ev` on the ring the client lent, as the compositor does.
fn send(ev: UiEvent) {
    let ring = world(|w| w.ring).expect("ring lent");
    let mut p = ring::Producer::<RECORD_SIZE>::new(ring, UI_EVENT_RING_CAP).expect("ring");
    p.push(&ev.encode()).expect("room");
}

/// Queue a configure the compositor remembers (so it can be acknowledged).
fn send_configure(width: u32, height: u32, flags: u32, serial: u32, scale_pct: u16) {
    world(|w| w.sent.push((u64::from(serial), width, height)));
    send(UiEvent::Configure { width, height, flags, serial, scale_pct });
}

fn drawing_addr(s: &mut Surface<Mock>) -> usize {
    s.frame().map(|(words, _, _)| words.as_ptr() as usize).expect("connected")
}

#[test]
fn the_first_configure_sizes_the_buffers_which_are_lent_once() {
    let s = connected();
    assert_eq!((s.width(), s.height()), (800, 600));
    assert_eq!(world(|w| w.attached.clone()), [(800, 600)], "no buffers at the requested 640x480 first");
    assert_eq!(world(|w| w.acked.clone()), [7]);
}

#[test]
fn frames_are_drawn_into_the_buffer_not_on_screen() {
    let mut s = connected();
    for _ in 0..4 {
        let drawing = drawing_addr(&mut s);
        assert_ne!(Some(drawing), world(|w| w.shown), "drawing into the buffer the compositor shows");
        assert!(s.present(&[]));
        assert_eq!(world(|w| w.shown), Some(drawing), "the presented buffer is the one drawn");
    }
    assert_eq!(world(|w| w.presents.clone()), [1, 0, 1, 0]);
}

#[test]
fn a_compositor_that_exits_mid_resize_is_reported_not_waited_for() {
    let mut s = connected();
    send_configure(1024, 768, 1, 8, 100);
    world(|w| w.fail = Some(TransportError::PeerGone));
    let mut out = Vec::new();
    s.poll_events(&mut out);
    assert!(!s.is_connected());
    assert_eq!(s.lost(), Some(Lost::PeerGone));
    assert!(s.frame().is_none(), "no buffer to draw into without a compositor");
    assert!(!s.present(&[]));

    // A new compositor comes up (`SIG_COMPOSITOR_RESTART`): connect again.
    world(|w| w.fail = None);
    assert!(s.connect());
    assert_eq!(s.lost(), None);
}

#[test]
fn a_revoked_surface_is_reported_as_revoked() {
    let mut s = connected();
    world(|w| w.fail = Some(TransportError::Revoked));
    assert!(!s.present(&[]));
    assert_eq!(s.lost(), Some(Lost::Revoked));
    assert!(!s.connect());
    assert_eq!(s.lost(), Some(Lost::Revoked));
}

#[test]
fn without_memory_for_a_configured_size_the_acknowledged_one_stays() {
    let mut s = connected();
    // 800x600 fits in 2^21 bytes; 1600x1200 needs 2^23, which cannot be had.
    world(|w| w.pixel_bits_limit = Some(21));
    send_configure(1600, 1200, 1, 8, 100);
    let mut out = Vec::new();
    s.poll_events(&mut out);
    assert!(s.is_connected());
    assert_eq!((s.width(), s.height()), (800, 600));
    assert_eq!(world(|w| w.acked.clone()), [7], "a size it cannot lend is not acknowledged");
    assert_eq!(world(|w| w.attached.last().copied()), Some((800, 600)), "the acknowledged size lent again");
    assert_eq!(out, [UiEvent::Configure { width: 800, height: 600, flags: 1, serial: 8, scale_pct: 100 }]);
    assert!(drawing_addr(&mut s) != 0);

    // Memory back: the next configure is followed.
    world(|w| w.pixel_bits_limit = None);
    send_configure(1600, 1200, 1, 9, 100);
    s.poll_events(&mut out);
    assert_eq!((s.width(), s.height()), (1600, 1200));
    assert_eq!(world(|w| w.acked.clone()), [7, 9]);
}

#[test]
fn the_compositor_is_told_the_minimum_and_its_configure_is_followed() {
    let mut s = connected();
    assert_eq!(world(|w| w.created_min), Some((100, 80)), "the minimum goes to the compositor");
    // Tiled on a small screen: below the minimum, and still the size to draw.
    send_configure(60, 40, 0b10, 9, 200);
    let mut out = Vec::new();
    s.poll_events(&mut out);
    assert_eq!(out, [UiEvent::Configure { width: 60, height: 40, flags: 0b10, serial: 9, scale_pct: 200 }]);
    assert_eq!((s.width(), s.height(), s.scale_pct()), (60, 40, 200));
    assert_eq!(world(|w| w.attached.last().copied()), Some((60, 40)));
    assert_eq!(world(|w| w.acked.clone()), [7, 9]);
    assert!(!s.focused());
    assert!(s.dark_theme());
}

#[test]
fn an_unchanged_size_is_still_acknowledged() {
    let mut s = connected();
    send_configure(800, 600, 0b1, 8, 100);
    let mut out = Vec::new();
    s.poll_events(&mut out);
    assert_eq!(world(|w| w.acked.clone()), [7, 8]);
    assert_eq!(world(|w| w.attached.clone()), [(800, 600)], "no new buffers for the same size");
}

#[test]
fn a_ring_announcing_more_than_it_holds_is_skipped_not_trusted() {
    let mut s = connected();
    send_configure(800, 600, 0, 8, 100);
    // The compositor claims a thousand records in a ring of 128.
    let ring = world(|w| w.ring).expect("ring");
    let tail = ring.read32(0);
    ring.write32(0, tail.wrapping_add(1000));
    let mut out = Vec::new();
    s.poll_events(&mut out);
    assert!(out.is_empty(), "records read from a broken ring: {out:?}");
    assert!(s.is_connected());

    // Once the producer writes sense again, events flow.
    send_configure(800, 600, 0b10, 9, 100);
    s.poll_events(&mut out);
    assert_eq!(out, [UiEvent::Configure { width: 800, height: 600, flags: 0b10, serial: 9, scale_pct: 100 }]);
    assert!(s.dark_theme());
    assert!(!s.focused());
}

#[test]
fn window_controls_ask_for_the_tile_they_lead_to() {
    let mut s = connected();
    assert_eq!(s.activate(HeaderControl::Split), Some(Tile::Left));
    assert_eq!(s.activate(HeaderControl::Split), Some(Tile::Right));
    assert_eq!(s.activate(HeaderControl::Expand), Some(Tile::Maximized));
    assert_eq!(s.activate(HeaderControl::Expand), Some(Tile::Floating));
    assert_eq!(s.activate(HeaderControl::Minimize), Some(Tile::Minimized));
    assert_eq!(s.activate(HeaderControl::Close), Some(Tile::Minimized));
    assert_eq!(
        world(|w| w.actions.clone()),
        [
            (Tile::Left, false),
            (Tile::Right, false),
            (Tile::Maximized, false),
            (Tile::Floating, false),
            (Tile::Minimized, false),
            (Tile::Minimized, true),
        ]
    );
}

#[test]
fn a_refused_window_control_keeps_the_tile() {
    let mut s = connected();
    world(|w| w.refuse_actions = true);
    assert_eq!(s.activate(HeaderControl::Expand), None);
    assert_eq!(s.tile(), Tile::Floating);
    world(|w| w.refuse_actions = false);
    assert_eq!(s.activate(HeaderControl::Expand), Some(Tile::Maximized), "from the tile actually held");
}

#[test]
fn clipboard_text_over_the_limit_is_refused_not_cut() {
    let mut s = connected();
    let over = "é".repeat(MAX_CLIPBOARD_BYTES / 2 + 1);
    assert!(!s.clipboard_set(&over));
    let exact = "a".repeat(MAX_CLIPBOARD_BYTES);
    assert!(s.clipboard_set(&exact));
    assert_eq!(world(|w| w.clipboard.clone()), [exact], "only whole texts reach the compositor");
}

#[test]
fn custom_channel_factory_event_signal_and_seqlock_state_are_used() {
    fn custom_chan(handle: MockCap) -> MockChan {
        world(|w| w.custom_factory_used = true);
        Mock::channel_owned(handle)
    }
    world(|w| *w = World { configure: (800, 600), ..World::default() });
    let mut s = Surface::<Mock>::with_channel_factory(compositor::Client::from(Mock::channel(0)), custom_chan, spec(), 800, 600);
    let custom_sig = 1u64 << 19;
    s.set_event_signal(custom_sig);
    assert!(s.connect());
    assert!(world(|w| w.custom_factory_used));
    let badges = world(|w| w.derived_badges.clone());
    assert!(badges.contains(&custom_sig), "event notification must carry custom signal bit");

    // Seqlock level-triggered state slot delivers configure + accent even without a ring record.
    let ring = world(|w| w.ring).expect("ring");
    world(|w| w.sent.push((12, 900, 700)));
    let mut slot = silica_shm::seqlock::SeqSlotWriter::<STATE_SLOT_WORDS>::new(ring, STATE_SLOT_OFFSET).expect("slot");
    let st = SurfaceState {
        width: 900,
        height: 700,
        flags: CONFIGURE_FOCUSED | CONFIGURE_DARK,
        serial: 12,
        scale_pct: 150,
        accent: 3,
        keymap: 2,
    };
    slot.write(&st.encode_words());
    let mut out = Vec::new();
    s.poll_events(&mut out);
    assert_eq!((s.width(), s.height(), s.scale_pct(), s.accent(), s.dark_theme()), (900, 700, 150, 3, true));
    assert!(out.iter().any(|e| matches!(e, UiEvent::Configure { width: 900, height: 700, serial: 12, scale_pct: 150, .. })));

    // Push-model accessibility tree sends cleanly via set_a11y_tree.
    let mut tree = A11yTree::new();
    tree.push(silica_ui::a11y::A11yNode::new(0, silica_ui::a11y::Role::Button, "OK", "", silica_ui::gamma::Rect::new(0, 0, 40, 24)));
    assert!(s.push_a11y_tree(&tree));
}

#[test]
fn present_paced_and_glass_regions_reach_compositor() {
    let mut s = connected();
    let rect = WireRect { x: 0, y: 0, width: 800, height: 36 };
    s.set_glass_regions(core::slice::from_ref(&rect));
    s.set_glass_regions(&[]);
    assert_eq!(world(|w| w.glass.clone()), vec![vec![rect.clone()], vec![]]);
    assert!(s.present_paced(core::slice::from_ref(&rect), SIG_FRAME_DONE));
    assert_eq!(world(|w| w.paced_presents), 1);
    assert!(world(|w| w.derived_badges.contains(&SIG_FRAME_DONE)));
}

/// Maximize or resize never takes a window off the screen: the buffer
/// shown is let go of only after the buffer of the new size is attached,
/// whichever of the two was shown, growing and shrinking. (It was let go of
/// first, and the compositor took the revoked buffer for the client gone.)
#[test]
fn a_resize_keeps_the_window_on_screen_until_the_new_size_is_attached() {
    for presents in 1..=2 {
        let mut s = connected();
        world(|w| w.shown_lost = 0);
        for _ in 0..presents {
            assert!(s.present(&[]));
        }
        for (serial, (w, h)) in (8..).zip([(1600, 1200), (640, 480), (1920, 1080)]) {
            send_configure(w, h, 0b1, serial, 100);
            let mut out = Vec::new();
            s.poll_events(&mut out);
            assert_eq!(world(|w| w.attached.last().copied()), Some((w, h)));
            assert_eq!(world(|w| w.shown_lost), 0, "{w}x{h} after {presents} presents: the window left the screen");
            assert!(s.present(&[]));
        }
    }
}

/// A compositor that is there but takes neither the new size nor the old
/// one is not a compositor gone: the window is made again, at the size
/// configured, rather than waiting for a restart that never comes.
#[test]
fn a_surface_refused_both_sizes_is_made_again_not_given_up() {
    let mut s = connected();
    let made = world(|w| w.creates);
    world(|w| w.refuse_attaches = 2);
    send_configure(1024, 768, 0b1, 8, 100);
    let mut out = Vec::new();
    s.poll_events(&mut out);
    assert_eq!(s.lost(), None, "a live compositor was reported gone");
    assert!(s.is_connected());
    assert_eq!(world(|w| w.creates), made + 1, "the surface was made again");
    assert!(s.present(&[]));
}

/// Every frame says which configure it was drawn for: the one applied when
/// its buffer was handed out, not one that arrived while it was drawn.
#[test]
fn a_present_names_the_configure_its_frame_was_drawn_for() {
    let mut s = connected();
    assert!(s.present(&[]));
    assert_eq!(world(|w| w.drawn_for.clone()), [7]);
    assert!(!s.behind());

    // Focus and theme arrive in a configure: the window is behind until it presents.
    send_configure(800, 600, 0b10, 8, 100);
    let mut out = Vec::new();
    s.poll_events(&mut out);
    assert!(s.behind());
    let _ = s.frame();
    // A configure applied after the buffer was handed out is not in this frame.
    send_configure(800, 600, 0b11, 9, 100);
    s.poll_events(&mut out);
    assert!(s.present(&[]));
    assert_eq!(world(|w| w.drawn_for.clone()), [7, 8]);
    assert!(s.behind(), "configure 9 is not drawn yet");
    let _ = s.frame();
    assert!(s.present(&[]));
    assert_eq!(world(|w| w.drawn_for.clone()), [7, 8, 9]);
    assert!(!s.behind());
}

#[test]
fn a_gpu_drawn_surface_acknowledges_a_size_with_the_frame_that_has_it() {
    let mut s = Surface::<Mock>::on(1, spec(), 800, 600);
    s.set_gpu_drawn();
    assert!(s.connect());
    assert!(world(|w| w.attached.is_empty() && w.acked.is_empty()), "no pixel memory, nothing acknowledged before a frame");
    let buffer = || MockCap::Plain("Endpoint");

    assert!(!s.attach_gpu(1, buffer(), 3200, 1), "the first buffer comes first");
    let serial = s.configured();
    assert!(s.attach_gpu(0, buffer(), 3200, 1) && s.present_gpu(0, &[], serial, 1 << 40));
    assert!(s.attach_gpu(1, buffer(), 3200, 1) && s.present_gpu(1, &[], serial, 1 << 40));
    assert_eq!(world(|w| (w.gpu_attached.clone(), w.paced_presents)), (vec![(0, 800, 600, 3200), (1, 800, 600, 3200)], 2));
    assert!(!s.behind());

    // A new size: the old frames stay on screen, unacknowledged, until a frame has it.
    send_configure(1000, 700, 0, 8, 100);
    s.poll_events(&mut Vec::new());
    assert_eq!((s.width(), s.height()), (1000, 700));
    assert_eq!(world(|w| w.acked.clone()), vec![serial]);
    assert!(!s.attach_gpu(1, buffer(), 4000, 1), "the second buffer has the first one's size");
    assert!(s.attach_gpu(0, buffer(), 4000, 1) && s.present_gpu(0, &[], s.configured(), 1 << 40));
    assert_eq!(world(|w| w.acked.clone()), vec![serial, 8]);

    // The same size again is acknowledged at once.
    send_configure(1000, 700, 1, 9, 100);
    s.poll_events(&mut Vec::new());
    assert_eq!(world(|w| w.acked.clone()), vec![serial, 8, 9]);
}

#[test]
fn a_surface_drawn_by_a_software_driver_lends_the_drivers_frames() {
    let mut s = Surface::<Mock>::on(1, spec(), 800, 600);
    s.set_gpu_drawn();
    assert!(s.connect());
    let (front, back) = (Mock::pixels(21).unwrap(), Mock::pixels(21).unwrap());
    let lend = |b| Mock::lend_pixels(b).unwrap();

    assert!(!s.attach_frame(1, lend(&back), 3200), "the first frame comes first");
    let serial = s.configured();
    assert!(s.attach_frame(0, lend(&front), 3200) && s.present_gpu(0, &[], serial, 1 << 40));
    assert_eq!(world(|w| (w.attached.clone(), w.acked.clone(), w.shown)), (vec![(800, 600)], vec![serial], world(|w| w.front)));
    assert!(s.attach_frame(1, lend(&back), 3200) && s.present_gpu(1, &[], serial, 1 << 40));
    assert_eq!(world(|w| w.shown), world(|w| w.back));
    assert!(world(|w| w.gpu_attached.is_empty() && w.back.is_some() && w.back != w.front));
}

/// If a second event arrives in the surface's event ring before `Surface::connect()`
/// calls `events.sleep()`, `events.sleep()` clears `SLEEPING` and returns `false`.
/// Ignoring that `false` leaves the ring disarmed so subsequent input (such as
/// clicking Escape on a newly opened Command Prism overlay) never wakes the client.
#[test]
fn connect_keeps_event_wakeups_armed_when_extra_event_arrives_before_sleep() {
    world(|w| {
        w.extra_on_create = Some(UiEvent::PointerMove { x: 10, y: 10, mods: 0 });
    });
    let mut s = Surface::<Mock>::on(1, spec(), 800, 600);
    assert!(s.connect());

    let wake = world(|w| {
        let mut p = ring::Producer::<RECORD_SIZE>::new(w.ring.unwrap(), UI_EVENT_RING_CAP).unwrap();
        let click = UiEvent::PointerButton { button: 1, pressed: true, x: 500, y: 20, mods: 0 };
        p.push(&click.encode()).unwrap();
        p.wake_needed()
    });
    assert!(wake, "Surface::connect() left the event ring disarmed (wake_needed == false); subsequent clicks would never wake the client");
}

#[test]
fn connect_notifies_its_own_badge_and_preserves_queued_input_in_order() {
    let first = UiEvent::PointerMove { x: 10, y: 10, mods: 0 };
    let second = UiEvent::PointerButton { button: 1, pressed: true, x: 500, y: 20, mods: 0 };
    world(|w| w.extra_on_create = Some(first));
    let mut s = Surface::<Mock>::on(1, spec(), 800, 600);
    let badge = 1 << 24;
    s.set_event_signal(badge);
    assert!(s.connect());
    assert_eq!(world(|w| w.local_signals.clone()), [badge]);
    send(second);
    let mut out = Vec::new();
    s.poll_events(&mut out);
    assert_eq!(out, [first, second]);
    out.clear();
    s.poll_events(&mut out);
    assert!(out.is_empty());
}

#[test]
fn connect_refuses_a_stranded_close_and_does_not_signal_an_empty_ring() {
    let mut s = connected();
    assert!(world(|w| w.local_signals.is_empty()));
    world(|w| {
        w.extra_on_create = Some(UiEvent::Close);
        w.fail_signal = true;
    });
    assert!(!s.connect());
    assert!(!s.is_connected());
    assert_eq!(world(|w| w.local_signals.clone()), [SIG_SURFACE_EVENTS]);
}
