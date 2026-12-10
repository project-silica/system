//! Trusted Silica Desktop Browser Chrome (`browser-shell`).
//!
//! Built on `silica-sdk` (`AppWindow`, 12 px rounded Silica chrome, Light/Dark
//! live theme, `A11yTree`, strictly zero idle wakeups):
//! - Full UTF-8 address bar (`silica_ui::widgets::TextInputState`) with caret,
//!   drag/multi-click selection, horizontal scroll clipping, smart URL
//!   normalization (`http://`, `https://`, `about:blank`, `localhost:PORT`,
//!   `#fragment`), and desktop clipboard integration.
//! - Real native renderer navigation (`Tab::go_back`, `go_forward`, `reload`,
//!   `stop`, `ui_state`), truthful TLS verification badge, dynamic window title,
//!   and dismissible status/error banner.
//! - Automatic renderer crash recovery (`PeerGone` / `Cancelled` -> reclaim dead
//!   mappings, show recovery banner, re-attach on preserved `SLOT_BROWSER_TAB`,
//!   and resume navigation).
//! - Responsive input with viewport pointer capture, `PointerLeave`/`Focus`
//!   forwarding, throttled move wakeups (zero dropped clicks), real cursor
//!   shapes, system clipboard bridge (`clipboard_push`/`clipboard_pull`), and
//!   `widgets::ContextMenuState` + `widgets::ButtonState`.
//! - Release-before-grow viewport resizing and 64 KiB streaming atomic downloads
//!   into the user's granted `Downloads` directory capability.
//!
//! Optional browser capability grants (beyond `silica-sdk` canonical `Grants`):
//! - `SLOT_FIRST_DIR` (`slots::FIRST_GRANT + 4`): `Downloads` (`silica.fs.Directory`)
//! - `slots::FIRST_GRANT + 5`: `silica.browser.Net` (`fetch+download+admin`)
//! - `slots::FIRST_GRANT + 6`: `silica.browser.Tab` (isolated `browser-content`)
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use silica_browser::origin::{MAX_URL_LEN, normalize_address_bar_url, sanitize_filename};
use silica_idl_rt::{CallError, TransportError};
use silica_protocols::browser::net as net_proto;
use silica_protocols::browser::tab as tab_proto;
use silica_protocols::fs::directory as dir_proto;
use silica_protocols::fs::file as file_proto;
use silica_protocols::ui::events::{MOD_ALT, MOD_CTRL, RECORD_SIZE, UiEvent};
use silica_protocols::ui::surface::Cursor;
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_rt::mem::{self, SharedMemory};
use silica_rt::ring;
use silica_rt::slots;
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_sdk::ui::a11y::{A11yNode, ACTION_ACTIVATE, ACTION_FOCUS, Role};
use silica_sdk::ui::draw::Icon;
use silica_sdk::ui::font::{FontFamily, Weight, draw_text_truncated};
use silica_sdk::ui::widgets::{
    ButtonState, ButtonStyle, ContextMenuEvent, ContextMenuItem, ContextMenuLayout, ContextMenuState, TextInputAction, TextInputState,
    draw_button, draw_context_menu, draw_text_input, key,
};
use silica_sdk::{
    A11yAction, A11yTree, App, DEFAULT_CALL_LIMIT_NS, DEFAULT_HEADER_HEIGHT, EventCtx, Rect, RenderCtx, WindowConfig, run_app_with_config,
};

silica_sdk::entry!(main);

const SLOT_DOWNLOADS_DIR: u64 = slots::FIRST_GRANT + 4;
const SLOT_BROWSER_NET: u64 = slots::FIRST_GRANT + 5;
const SLOT_BROWSER_TAB: u64 = slots::FIRST_GRANT + 6;

const URL_BAR_HEIGHT: u32 = 46;
const INFO_BANNER_HEIGHT: u32 = 34;
const BANNER_HEIGHT: u32 = 42;
const DOWNLOAD_FRAME_BITS: u8 = 16; // 64 KiB lent download transfer frame
const FILE_WRITE_CHUNK: usize = 3584;
const UI_EVENT_RING_CAP: u32 = 128;
const SIG_TAB_WAKE: u64 = 1 << 17;
const SIG_TAB_RESPAWNED: u64 = 1 << 18;
const BTN_LEFT: u16 = 1;
const BTN_RIGHT: u16 = 2;
const HID_KEY_D: u16 = 0x07;
const HID_KEY_L: u16 = 0x0F;
const HID_KEY_R: u16 = 0x15;
const HID_KEY_F5: u16 = 0x3E;
const MOVE_WAKE_INTERVAL_NS: u64 = 16_000_000; // 16 ms (~60 Hz move wakeup)
const MOVE_WAKE_BATCH: u32 = 12;
const DEFAULT_WIN_W: u32 = 1280;
const DEFAULT_WIN_H: u32 = 760;
const RW: Rights = Rights(Rights::READ.0 | Rights::WRITE.0);

// Context menu item IDs.
const CTX_BACK: u32 = 1;
const CTX_FORWARD: u32 = 2;
const CTX_RELOAD_OR_STOP: u32 = 3;
const CTX_COPY_PAGE: u32 = 4;
const CTX_PASTE_PAGE: u32 = 5;
const CTX_SELECT_ALL_PAGE: u32 = 6;
const CTX_COPY_PAGE_URL: u32 = 7;
const CTX_FOCUS_URL: u32 = 8;
const CTX_URL_CUT: u32 = 10;
const CTX_URL_COPY: u32 = 11;
const CTX_URL_PASTE: u32 = 12;
const CTX_URL_PASTE_GO: u32 = 13;
const CTX_URL_SELECT_ALL: u32 = 14;
const CTX_URL_CLEAR: u32 = 15;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ContextTarget {
    Page,
    UrlBar,
}

fn is_peer_dead<E>(err: &CallError<E>) -> bool {
    matches!(err, CallError::Transport(TransportError::PeerGone | TransportError::Cancelled | TransportError::Revoked))
}

fn cursor_from_u32(ord: u32) -> Cursor {
    match ord {
        2 => Cursor::Text,
        3 => Cursor::Pointer,
        4 => Cursor::Grab,
        5 => Cursor::Grabbing,
        6 => Cursor::ResizeEw,
        7 => Cursor::ResizeNs,
        8 => Cursor::ResizeNwse,
        9 => Cursor::ResizeNesw,
        10 => Cursor::NotAllowed,
        _ => Cursor::Default,
    }
}

struct TabBridge {
    tab: tab_proto::Client<Channel, Handle>,
    pixels: Option<SharedMemory>,
    _events: SharedMemory,
    events_tx: ring::Producer<RECORD_SIZE>,
    width: u32,
    height: u32,
}

impl TabBridge {
    fn connect(cap: Cap, width: u32, height: u32) -> Option<Self> {
        let info = sys::inspect_slot(slots::SPACE, cap.0).ok()??;
        if info.ty != ObjectType::Endpoint {
            return None;
        }
        let w = width.clamp(240, 1920);
        let h = height.clamp(160, 1200);
        let bytes = (w as usize).checked_mul(h as usize)?.checked_mul(4)?;
        let bits = bytes.max(4096).next_power_of_two().trailing_zeros().max(12) as u8;
        let pixels = SharedMemory::new(bits).ok()?;
        let events = SharedMemory::new(12).ok()?;

        let events_tx = ring::Producer::<RECORD_SIZE>::new(events.shared(), UI_EVENT_RING_CAP)?;
        let px_h = derive_handle(pixels.frame(), RW, 0)?;
        let ev_h = derive_handle(events.frame(), RW, 0)?;
        // Signal our own `slots::EVENTS` notification on `SIG_TAB_WAKE` so
        // `AppWindow::run` wakes immediately on every async Servo frame (0 idle wakeups).
        let wk_h = derive_handle(slots::EVENTS, Rights::WRITE, SIG_TAB_WAKE)?;

        let mut tab = tab_proto::Client::from(Channel::within(cap, DEFAULT_CALL_LIMIT_NS));
        tab.attach(px_h, w, h, ev_h, wk_h).ok()?;
        Some(Self { tab, pixels: Some(pixels), _events: events, events_tx, width: w, height: h })
    }

    /// Release-before-grow viewport resize: drops the old `SharedMemory` pixel
    /// frame and trims heap/untyped memory BEFORE allocating the new frame so
    /// resizing up to `1920x1200` inside `browser-shell`'s 64 MiB Untyped
    /// always succeeds. Returns `Err(true)` if the renderer peer died.
    fn resize(&mut self, width: u32, height: u32) -> Result<(), bool> {
        let w = width.clamp(240, 1920);
        let h = height.clamp(160, 1200);
        if w == self.width && h == self.height && self.pixels.is_some() {
            return Ok(());
        }
        let Some(bytes) = (w as usize).checked_mul(h as usize).and_then(|n| n.checked_mul(4)) else {
            return Err(false);
        };
        let bits = bytes.max(4096).next_power_of_two().trailing_zeros().max(12) as u8;

        // Release-before-grow: free old pixel buffer first so large resizes never OOM.
        self.pixels = None;
        let _ = mem::trim();

        let Ok(new_pixels) = SharedMemory::new(bits) else {
            return Err(false);
        };
        let Some(px_h) = derive_handle(new_pixels.frame(), RW, 0) else {
            return Err(false);
        };
        match self.tab.resize(px_h, w, h) {
            Ok(_) => {
                self.pixels = Some(new_pixels);
                self.width = w;
                self.height = h;
                Ok(())
            }
            Err(e) => Err(is_peer_dead(&e)),
        }
    }
}

struct BrowserShell {
    home_url: String,
    committed_url: String,
    url_input: TextInputState,
    loading: bool,
    can_go_back: bool,
    can_go_forward: bool,
    viewport_cursor: Cursor,
    page_title: String,
    last_window_title: String,
    tls_verified: bool,
    error_text: String,
    status_banner: String,
    banner_dismissed: bool,
    tab_crashed: bool,
    pending_recovery_url: Option<String>,
    pending_download_id: u32,
    pending_download_name: String,

    // Capability endpoints & active renderer bridge.
    tab_cap: Option<Cap>,
    tab: Option<TabBridge>,
    net: Option<net_proto::Client<Channel, Handle>>,
    downloads_dir: Option<dir_proto::Client<Channel, Handle>>,

    // Input & capture tracking.
    win_w: u32,
    win_h: u32,
    content_bounds: Rect,
    pointer_x: i32,
    pointer_y: i32,
    pointer_in_viewport: bool,
    viewport_button_down: bool,
    right_click_captured: bool,
    pending_move_events: u32,
    last_move_poll_ns: u64,

    // Interactive widget states.
    back_btn: ButtonState,
    fwd_btn: ButtonState,
    reload_btn: ButtonState,
    home_btn: ButtonState,
    go_btn: ButtonState,
    save_btn: ButtonState,
    dismiss_dl_btn: ButtonState,
    dismiss_banner_btn: ButtonState,
    reconnect_btn: ButtonState,
    context_menu: ContextMenuState,
    context_target: ContextTarget,

    // Persistent scratch row buffer for zero-alloc per-frame viewport blit.
    row_scratch: Vec<u8>,

    // Cached hit rectangles for pointer interaction & A11y actions.
    back_rect: Rect,
    fwd_rect: Rect,
    reload_rect: Rect,
    home_rect: Rect,
    url_rect: Rect,
    go_rect: Rect,
    banner_dismiss_rect: Rect,
    reconnect_rect: Rect,
    viewport_rect: Rect,
    save_btn_rect: Rect,
    dismiss_btn_rect: Rect,

    a11y_back_id: u32,
    a11y_fwd_id: u32,
    a11y_reload_id: u32,
    a11y_url_id: u32,
    a11y_go_id: u32,
    a11y_save_id: u32,
    a11y_dismiss_id: u32,
    a11y_dismiss_banner_id: u32,
}

impl BrowserShell {
    fn new() -> Self {
        let downloads_dir =
            inspect_endpoint(SLOT_DOWNLOADS_DIR).map(|c| dir_proto::Client::from(Channel::within(c, DEFAULT_CALL_LIMIT_NS)));
        let net = inspect_endpoint(SLOT_BROWSER_NET).map(|c| net_proto::Client::from(Channel::within(c, DEFAULT_CALL_LIMIT_NS)));
        let tab_cap = inspect_endpoint(SLOT_BROWSER_TAB);
        let init_vp_h = DEFAULT_WIN_H.saturating_sub(DEFAULT_HEADER_HEIGHT + URL_BAR_HEIGHT).max(160);
        let mut tab = tab_cap.and_then(|c| TabBridge::connect(c, DEFAULT_WIN_W, init_vp_h));

        let startup_opt = silica_rt::option("url");
        let raw_start = startup_opt.unwrap_or("https://example.com/");
        let start_url = normalize_address_bar_url(raw_start).unwrap_or_else(|_| String::from(raw_start));

        let mut url_input = TextInputState::new(MAX_URL_LEN).with_font(FontFamily::Mono, 12, Weight::Regular);
        url_input.set_text(&start_url);

        let mut loading = false;
        let mut tab_crashed = false;
        let mut error_text = String::new();
        let mut pending_recovery_url = None;

        if startup_opt.is_some() {
            if let Some(ref mut bridge) = tab {
                match bridge.tab.navigate(&start_url) {
                    Ok(_) => loading = true,
                    Err(e) if is_peer_dead(&e) => {
                        tab = None;
                        tab_crashed = true;
                        pending_recovery_url = Some(start_url.clone());
                        error_text = String::from("Renderer crashed — reconnecting...");
                    }
                    Err(_) => {
                        error_text = String::from("Initial navigation failed");
                    }
                }
            } else if tab_cap.is_some() {
                tab_crashed = true;
                pending_recovery_url = Some(start_url.clone());
                error_text = String::from("Renderer starting — reconnecting...");
            }
        }

        Self {
            home_url: start_url.clone(),
            committed_url: start_url,
            url_input,
            loading,
            can_go_back: false,
            can_go_forward: false,
            viewport_cursor: Cursor::Default,
            page_title: String::from("Silica Browser"),
            last_window_title: String::from("Silica Browser"),
            tls_verified: false,
            error_text,
            status_banner: String::new(),
            banner_dismissed: false,
            tab_crashed,
            pending_recovery_url,
            pending_download_id: 0,
            pending_download_name: String::new(),
            tab_cap,
            tab,
            net,
            downloads_dir,
            win_w: DEFAULT_WIN_W,
            win_h: DEFAULT_WIN_H,
            content_bounds: Rect::new(0, DEFAULT_HEADER_HEIGHT as i32, DEFAULT_WIN_W, DEFAULT_WIN_H - DEFAULT_HEADER_HEIGHT),
            pointer_x: -1,
            pointer_y: -1,
            pointer_in_viewport: false,
            viewport_button_down: false,
            right_click_captured: false,
            pending_move_events: 0,
            last_move_poll_ns: 0,
            back_btn: ButtonState::new(),
            fwd_btn: ButtonState::new(),
            reload_btn: ButtonState::new(),
            home_btn: ButtonState::new(),
            go_btn: ButtonState::new(),
            save_btn: ButtonState::new(),
            dismiss_dl_btn: ButtonState::new(),
            dismiss_banner_btn: ButtonState::new(),
            reconnect_btn: ButtonState::new(),
            context_menu: ContextMenuState::new(),
            context_target: ContextTarget::Page,
            row_scratch: Vec::new(),
            back_rect: Rect::EMPTY,
            fwd_rect: Rect::EMPTY,
            reload_rect: Rect::EMPTY,
            home_rect: Rect::EMPTY,
            url_rect: Rect::EMPTY,
            go_rect: Rect::EMPTY,
            banner_dismiss_rect: Rect::EMPTY,
            reconnect_rect: Rect::EMPTY,
            viewport_rect: Rect::EMPTY,
            save_btn_rect: Rect::EMPTY,
            dismiss_btn_rect: Rect::EMPTY,
            a11y_back_id: 0,
            a11y_fwd_id: 0,
            a11y_reload_id: 0,
            a11y_url_id: 0,
            a11y_go_id: 0,
            a11y_save_id: 0,
            a11y_dismiss_id: 0,
            a11y_dismiss_banner_id: 0,
        }
    }

    fn has_info_banner(&self) -> bool {
        !self.banner_dismissed && (!self.error_text.is_empty() || !self.status_banner.is_empty())
    }

    fn expected_viewport_size(&self) -> (u32, u32) {
        let mut chrome_h = DEFAULT_HEADER_HEIGHT + URL_BAR_HEIGHT;
        if self.has_info_banner() {
            chrome_h += INFO_BANNER_HEIGHT;
        }
        if self.pending_download_id != 0 {
            chrome_h += BANNER_HEIGHT;
        }
        let w = self.win_w.clamp(240, 1920);
        let h = self.win_h.saturating_sub(chrome_h).clamp(160, 1200);
        (w, h)
    }

    fn sync_viewport_size(&mut self, ctx: &mut EventCtx<'_>) {
        let (w, h) = self.expected_viewport_size();
        let dead = if let Some(ref mut bridge) = self.tab { matches!(bridge.resize(w, h), Err(true)) } else { false };
        if dead {
            self.handle_tab_crash(ctx, None);
        }
    }

    fn update_badge(&self, ctx: &mut EventCtx<'_>) {
        if self.tab_crashed {
            ctx.set_badge("Reconnecting...", false);
        } else if !self.error_text.is_empty() {
            ctx.set_badge("Error", false);
        } else if self.loading {
            ctx.set_badge("Loading...", false);
        } else if self.tls_verified {
            ctx.set_badge("HTTPS", true);
        } else if self.committed_url.starts_with("http://") {
            ctx.set_badge("HTTP", false);
        } else {
            ctx.set_badge("Isolated", false);
        }
    }

    fn update_window_title(&mut self, ctx: &mut EventCtx<'_>) {
        let desired = if self.page_title.is_empty() || self.page_title == "Silica Browser" {
            String::from("Silica Browser")
        } else {
            let mut short = String::new();
            for ch in self.page_title.chars().take(64) {
                short.push(ch);
            }
            format!("{short} — Silica Browser")
        };
        if desired != self.last_window_title {
            self.last_window_title = desired.clone();
            ctx.set_title(desired);
        }
    }

    fn set_error_banner(&mut self, msg: impl Into<String>, ctx: &mut EventCtx<'_>) {
        let had = self.has_info_banner();
        self.error_text = msg.into();
        self.banner_dismissed = false;
        self.update_badge(ctx);
        if had != self.has_info_banner() {
            self.sync_viewport_size(ctx);
        }
        ctx.request_redraw();
    }

    fn set_status_banner(&mut self, msg: impl Into<String>, ctx: &mut EventCtx<'_>) {
        let had = self.has_info_banner();
        self.status_banner = msg.into();
        self.banner_dismissed = false;
        if had != self.has_info_banner() {
            self.sync_viewport_size(ctx);
        }
        ctx.request_redraw();
    }

    fn dismiss_info_banner(&mut self, ctx: &mut EventCtx<'_>) {
        let had = self.has_info_banner();
        self.banner_dismissed = true;
        self.status_banner.clear();
        if !self.tab_crashed {
            self.error_text.clear();
            self.update_badge(ctx);
        }
        if had != self.has_info_banner() {
            self.sync_viewport_size(ctx);
        }
        ctx.request_redraw();
    }

    fn handle_tab_crash(&mut self, ctx: &mut EventCtx<'_>, desired_url: Option<String>) {
        self.tab = None;
        let _ = mem::trim();
        self.tab_crashed = true;
        self.loading = false;
        self.tls_verified = false;
        self.can_go_back = false;
        self.can_go_forward = false;
        self.viewport_button_down = false;
        self.viewport_cursor = Cursor::Default;
        self.pending_move_events = 0;

        if let Some(u) = desired_url {
            self.pending_recovery_url = Some(u);
        } else if self.pending_recovery_url.is_none() && !self.committed_url.is_empty() {
            self.pending_recovery_url = Some(self.committed_url.clone());
        }

        self.error_text = String::from("Renderer crashed — reconnecting...");
        self.status_banner.clear();
        self.banner_dismissed = false;
        self.update_badge(ctx);
        ctx.request_redraw();

        // Immediately try to re-attach on the preserved `SLOT_BROWSER_TAB` endpoint.
        let _ = self.try_reconnect_tab(ctx);
    }

    fn try_reconnect_tab(&mut self, ctx: &mut EventCtx<'_>) -> bool {
        if self.tab.is_some() {
            return true;
        }
        let cap = self.tab_cap.or_else(|| {
            let found = inspect_endpoint(SLOT_BROWSER_TAB);
            self.tab_cap = found;
            found
        });
        let Some(cap) = cap else {
            return false;
        };

        let (w, h) = self.expected_viewport_size();
        let Some(bridge) = TabBridge::connect(cap, w, h) else {
            return false;
        };

        self.tab = Some(bridge);
        self.tab_crashed = false;
        self.error_text.clear();
        self.status_banner = String::from("Renderer reconnected");
        self.banner_dismissed = false;
        self.update_badge(ctx);
        self.sync_viewport_size(ctx);

        if let Some(target) = self.pending_recovery_url.take() {
            self.navigate_to(&target, ctx);
        } else {
            self.poll_tab(ctx);
        }
        ctx.request_redraw();
        true
    }

    fn navigate_url_bar(&mut self, ctx: &mut EventCtx<'_>) {
        self.context_menu.close();
        let raw = self.url_input.text.clone();
        match normalize_address_bar_url(&raw) {
            Ok(canonical) => {
                self.url_input.error = false;
                self.url_input.focused = false;
                self.url_input.dragging = false;
                self.url_input.set_text(&canonical);
                self.navigate_to(&canonical, ctx);
            }
            Err(_) => {
                self.url_input.error = true;
                self.set_error_banner("Blocked invalid or disallowed URL scheme", ctx);
            }
        }
    }

    fn navigate_to(&mut self, canonical: &str, ctx: &mut EventCtx<'_>) {
        self.context_menu.close();
        self.committed_url = String::from(canonical);
        if !self.url_input.focused {
            self.url_input.set_text(canonical);
        }
        self.url_input.error = false;
        self.error_text.clear();
        self.status_banner.clear();
        self.banner_dismissed = false;
        // Truthful TLS badge: never set tls_verified = true before the response arrives!
        self.tls_verified = false;
        self.loading = true;
        self.update_badge(ctx);
        self.sync_viewport_size(ctx);

        if self.tab.is_none() {
            self.pending_recovery_url = Some(String::from(canonical));
            if !self.try_reconnect_tab(ctx) {
                self.loading = false;
                if self.tab_cap.is_some() {
                    self.tab_crashed = true;
                    self.set_error_banner("Renderer crashed — waiting for reconnect...", ctx);
                } else {
                    self.set_status_banner("No attached tab renderer", ctx);
                }
            }
            return;
        }

        let res = if let Some(ref mut bridge) = self.tab { bridge.tab.navigate(canonical) } else { return };
        match res {
            Ok(_) => {
                self.poll_tab(ctx);
            }
            Err(e) if is_peer_dead(&e) => {
                self.handle_tab_crash(ctx, Some(String::from(canonical)));
            }
            Err(_) => {
                self.loading = false;
                self.set_error_banner("Navigation failed", ctx);
            }
        }
    }

    fn go_back(&mut self, ctx: &mut EventCtx<'_>) {
        if !self.can_go_back {
            return;
        }
        self.url_input.focused = false;
        self.context_menu.close();
        let res = if let Some(ref mut bridge) = self.tab { bridge.tab.go_back() } else { return };
        match res {
            Ok(_) => {
                self.loading = true;
                self.tls_verified = false;
                self.update_badge(ctx);
                self.poll_tab(ctx);
            }
            Err(e) if is_peer_dead(&e) => self.handle_tab_crash(ctx, None),
            Err(_) => self.set_error_banner("Back navigation failed", ctx),
        }
    }

    fn go_forward(&mut self, ctx: &mut EventCtx<'_>) {
        if !self.can_go_forward {
            return;
        }
        self.url_input.focused = false;
        self.context_menu.close();
        let res = if let Some(ref mut bridge) = self.tab { bridge.tab.go_forward() } else { return };
        match res {
            Ok(_) => {
                self.loading = true;
                self.tls_verified = false;
                self.update_badge(ctx);
                self.poll_tab(ctx);
            }
            Err(e) if is_peer_dead(&e) => self.handle_tab_crash(ctx, None),
            Err(_) => self.set_error_banner("Forward navigation failed", ctx),
        }
    }

    fn reload_page(&mut self, ctx: &mut EventCtx<'_>) {
        self.url_input.focused = false;
        self.context_menu.close();
        if self.tab.is_none() {
            let target = self.committed_url.clone();
            self.pending_recovery_url = Some(target);
            let _ = self.try_reconnect_tab(ctx);
            return;
        }
        // Always reload the current document via `Tab::reload @9`, NEVER half-typed URL bar text!
        let res = if let Some(ref mut bridge) = self.tab { bridge.tab.reload() } else { return };
        match res {
            Ok(_) => {
                self.loading = true;
                self.tls_verified = false;
                self.error_text.clear();
                self.update_badge(ctx);
                self.poll_tab(ctx);
            }
            Err(e) if is_peer_dead(&e) => {
                let target = self.committed_url.clone();
                self.handle_tab_crash(ctx, Some(target));
            }
            Err(_) => self.set_error_banner("Reload failed", ctx),
        }
    }

    fn stop_loading(&mut self, ctx: &mut EventCtx<'_>) {
        self.context_menu.close();
        let res = if let Some(ref mut bridge) = self.tab { bridge.tab.stop() } else { return };
        match res {
            Ok(_) => {
                self.loading = false;
                self.update_badge(ctx);
                self.poll_tab(ctx);
            }
            Err(e) if is_peer_dead(&e) => self.handle_tab_crash(ctx, None),
            Err(_) => {}
        }
    }

    fn push_event_to_tab(&mut self, ev: UiEvent, wake_now: bool, ctx: &mut EventCtx<'_>) -> bool {
        let encoded = ev.encode();
        let pushed = if let Some(ref mut bridge) = self.tab {
            bridge.events_tx.push(&encoded).is_ok()
        } else {
            return false;
        };
        if !pushed {
            // Ring full: wake the content renderer immediately to drain, then retry once.
            self.poll_tab(ctx);
            self.pending_move_events = 0;
            self.last_move_poll_ns = silica_rt::clock().now();
            if let Some(ref mut bridge) = self.tab {
                let _ = bridge.events_tx.push(&encoded);
            }
        }
        if wake_now {
            self.poll_tab(ctx);
            self.pending_move_events = 0;
            self.last_move_poll_ns = silica_rt::clock().now();
        }
        true
    }

    fn poll_tab(&mut self, ctx: &mut EventCtx<'_>) {
        if self.tab.is_none() {
            return;
        }
        let had_dl = self.pending_download_id != 0;
        let had_banner = self.has_info_banner();

        let poll_res = if let Some(ref mut bridge) = self.tab {
            bridge.tab.poll_frame().map(|rep| {
                (
                    String::from(rep.title),
                    String::from(rep.url),
                    rep.loading,
                    rep.tls_verified,
                    rep.pending_download_id,
                    if rep.pending_download_id != 0 { sanitize_filename(rep.pending_download_name) } else { String::new() },
                )
            })
        } else {
            return;
        };

        match poll_res {
            Ok((new_title, new_url, new_loading, new_tls, dl_id, dl_name)) => {
                if !new_title.is_empty() {
                    self.page_title = new_title;
                    self.update_window_title(ctx);
                }
                if !new_url.is_empty() {
                    self.committed_url = new_url.clone();
                    if !self.url_input.focused && self.url_input.text != new_url {
                        self.url_input.set_text(&new_url);
                    }
                }
                self.loading = new_loading;
                self.tls_verified = new_tls;
                if dl_id != 0 {
                    self.pending_download_id = dl_id;
                    self.pending_download_name = dl_name;
                }
            }
            Err(e) if is_peer_dead(&e) => {
                self.handle_tab_crash(ctx, None);
                return;
            }
            Err(_) => return,
        }

        // Query extended UI state (`Tab::ui_state @12`): cursor, real history flags, error_text.
        let ui_res = if let Some(ref mut bridge) = self.tab {
            bridge.tab.ui_state().map(|u| (u.cursor, u.can_go_back, u.can_go_forward, String::from(u.error_text)))
        } else {
            return;
        };
        match ui_res {
            Ok((cursor, can_back, can_fwd, err_text)) => {
                self.viewport_cursor = cursor_from_u32(cursor);
                self.can_go_back = can_back;
                self.can_go_forward = can_fwd;
                if err_text != self.error_text {
                    if !err_text.is_empty() {
                        self.banner_dismissed = false;
                    }
                    self.error_text = err_text;
                }
            }
            Err(e) if is_peer_dead(&e) => {
                self.handle_tab_crash(ctx, None);
                return;
            }
            Err(CallError::Transport(TransportError::UnknownMethod)) => {}
            Err(_) => {}
        }

        self.update_badge(ctx);
        self.update_cursor(ctx);

        let has_dl = self.pending_download_id != 0;
        let has_banner = self.has_info_banner();
        if had_dl != has_dl || had_banner != has_banner {
            self.sync_viewport_size(ctx);
        }
        ctx.request_redraw();
    }

    fn pull_tab_clipboard(&mut self, ctx: &mut EventCtx<'_>) {
        let res = if let Some(ref mut bridge) = self.tab {
            bridge.tab.clipboard_pull().map(|r| String::from(r.text))
        } else {
            return;
        };
        match res {
            Ok(text) if !text.is_empty() => {
                let _ = ctx.clipboard_set(&text);
            }
            Err(e) if is_peer_dead(&e) => self.handle_tab_crash(ctx, None),
            _ => {}
        }
    }

    fn push_tab_clipboard(&mut self, ctx: &mut EventCtx<'_>) {
        let Some(text) = ctx.clipboard_get() else {
            return;
        };
        let res = if let Some(ref mut bridge) = self.tab { bridge.tab.clipboard_push(&text) } else { return };
        if let Err(e) = res
            && is_peer_dead(&e)
        {
            self.handle_tab_crash(ctx, None);
        }
    }

    fn clear_renderer_download(&mut self, dl_id: u32, ctx: &mut EventCtx<'_>) {
        if dl_id == 0 {
            return;
        }
        let res = if let Some(ref mut bridge) = self.tab { bridge.tab.clear_download(dl_id) } else { return };
        if let Err(e) = res
            && is_peer_dead(&e)
        {
            self.handle_tab_crash(ctx, None);
        }
    }

    fn confirm_download(&mut self, ctx: &mut EventCtx<'_>) {
        let req_id = self.pending_download_id;
        if req_id == 0 {
            return;
        }
        let final_name = sanitize_filename(&self.pending_download_name);
        let (Some(net), Some(dir)) = (self.net.as_mut(), self.downloads_dir.as_mut()) else {
            self.set_error_banner("Download requires Downloads directory + Net:download grant", ctx);
            return;
        };

        match stream_and_save_atomic(net, dir, req_id, &final_name) {
            Ok(total) => {
                self.pending_download_id = 0;
                self.pending_download_name.clear();
                self.clear_renderer_download(req_id, ctx);
                self.set_status_banner(format!("Saved {final_name} ({total} B, atomic+synced)"), ctx);
                self.sync_viewport_size(ctx);
            }
            Err(msg) => {
                self.set_error_banner(format!("Download failed: {msg}"), ctx);
            }
        }
    }

    fn dismiss_download(&mut self, ctx: &mut EventCtx<'_>) {
        let req_id = self.pending_download_id;
        if req_id == 0 {
            return;
        }
        self.pending_download_id = 0;
        self.pending_download_name.clear();
        self.clear_renderer_download(req_id, ctx);
        self.set_status_banner("Download dismissed", ctx);
        self.sync_viewport_size(ctx);
    }

    fn context_menu_items(&self) -> Vec<ContextMenuItem<'static>> {
        match self.context_target {
            ContextTarget::UrlBar => {
                let has_sel = self.url_input.has_selection();
                let has_text = !self.url_input.text.is_empty();
                vec![
                    ContextMenuItem { id: CTX_URL_CUT, label: "Cut", shortcut: "Ctrl+X", enabled: has_sel, separator_after: false },
                    ContextMenuItem { id: CTX_URL_COPY, label: "Copy", shortcut: "Ctrl+C", enabled: has_text, separator_after: false },
                    ContextMenuItem { id: CTX_URL_PASTE, label: "Paste", shortcut: "Ctrl+V", enabled: true, separator_after: false },
                    ContextMenuItem { id: CTX_URL_PASTE_GO, label: "Paste & Go", shortcut: "", enabled: true, separator_after: true },
                    ContextMenuItem {
                        id: CTX_URL_SELECT_ALL,
                        label: "Select All",
                        shortcut: "Ctrl+A",
                        enabled: has_text,
                        separator_after: false,
                    },
                    ContextMenuItem { id: CTX_URL_CLEAR, label: "Clear Address", shortcut: "", enabled: has_text, separator_after: false },
                ]
            }
            ContextTarget::Page => {
                let has_tab = self.tab.is_some();
                let (reload_label, reload_short) = if self.loading { ("Stop", "Esc") } else { ("Reload", "Ctrl+R") };
                vec![
                    ContextMenuItem {
                        id: CTX_BACK,
                        label: "Back",
                        shortcut: "Alt+Left",
                        enabled: has_tab && self.can_go_back,
                        separator_after: false,
                    },
                    ContextMenuItem {
                        id: CTX_FORWARD,
                        label: "Forward",
                        shortcut: "Alt+Right",
                        enabled: has_tab && self.can_go_forward,
                        separator_after: false,
                    },
                    ContextMenuItem {
                        id: CTX_RELOAD_OR_STOP,
                        label: reload_label,
                        shortcut: reload_short,
                        enabled: true,
                        separator_after: true,
                    },
                    ContextMenuItem { id: CTX_COPY_PAGE, label: "Copy", shortcut: "Ctrl+C", enabled: has_tab, separator_after: false },
                    ContextMenuItem { id: CTX_PASTE_PAGE, label: "Paste", shortcut: "Ctrl+V", enabled: has_tab, separator_after: false },
                    ContextMenuItem {
                        id: CTX_SELECT_ALL_PAGE,
                        label: "Select All",
                        shortcut: "Ctrl+A",
                        enabled: has_tab,
                        separator_after: true,
                    },
                    ContextMenuItem {
                        id: CTX_COPY_PAGE_URL,
                        label: "Copy Page URL",
                        shortcut: "",
                        enabled: !self.committed_url.is_empty(),
                        separator_after: false,
                    },
                    ContextMenuItem {
                        id: CTX_FOCUS_URL,
                        label: "Focus Address Bar",
                        shortcut: "Ctrl+L",
                        enabled: true,
                        separator_after: false,
                    },
                ]
            }
        }
    }

    fn context_menu_layout(&self, items: &[ContextMenuItem<'_>]) -> ContextMenuLayout {
        self.context_menu.layout(items, self.content_bounds)
    }

    fn execute_context_action(&mut self, id: u32, ctx: &mut EventCtx<'_>) {
        self.context_menu.close();
        match id {
            CTX_BACK => self.go_back(ctx),
            CTX_FORWARD => self.go_forward(ctx),
            CTX_RELOAD_OR_STOP => {
                if self.loading {
                    self.stop_loading(ctx);
                } else {
                    self.reload_page(ctx);
                }
            }
            CTX_COPY_PAGE => {
                self.url_input.focused = false;
                let down = UiEvent::Key { usage: key::C, pressed: true, mods: MOD_CTRL, ch: 0 };
                let up = UiEvent::Key { usage: key::C, pressed: false, mods: MOD_CTRL, ch: 0 };
                self.push_event_to_tab(down, false, ctx);
                self.push_event_to_tab(up, true, ctx);
                self.pull_tab_clipboard(ctx);
            }
            CTX_PASTE_PAGE => {
                self.url_input.focused = false;
                self.push_tab_clipboard(ctx);
                let down = UiEvent::Key { usage: key::V, pressed: true, mods: MOD_CTRL, ch: 0 };
                let up = UiEvent::Key { usage: key::V, pressed: false, mods: MOD_CTRL, ch: 0 };
                self.push_event_to_tab(down, false, ctx);
                self.push_event_to_tab(up, true, ctx);
            }
            CTX_SELECT_ALL_PAGE => {
                self.url_input.focused = false;
                let down = UiEvent::Key { usage: key::A, pressed: true, mods: MOD_CTRL, ch: 0 };
                let up = UiEvent::Key { usage: key::A, pressed: false, mods: MOD_CTRL, ch: 0 };
                self.push_event_to_tab(down, false, ctx);
                self.push_event_to_tab(up, true, ctx);
            }
            CTX_COPY_PAGE_URL => {
                let url = self.committed_url.clone();
                if ctx.clipboard_set(&url) {
                    self.set_status_banner("Copied URL to clipboard", ctx);
                }
            }
            CTX_FOCUS_URL => {
                self.url_input.focused = true;
                self.url_input.select_all();
            }
            CTX_URL_CUT => {
                if self.url_input.has_selection() {
                    let s = String::from(self.url_input.selected_text());
                    self.url_input.delete_selection();
                    let _ = ctx.clipboard_set(&s);
                }
            }
            CTX_URL_COPY => {
                let s =
                    if self.url_input.has_selection() { String::from(self.url_input.selected_text()) } else { self.url_input.text.clone() };
                if ctx.clipboard_set(&s) {
                    self.set_status_banner("Copied URL to clipboard", ctx);
                }
            }
            CTX_URL_PASTE => {
                if let Some(clip) = ctx.clipboard_get() {
                    self.url_input.focused = true;
                    let _ = self.url_input.insert_text(&clip);
                }
            }
            CTX_URL_PASTE_GO => {
                if let Some(clip) = ctx.clipboard_get() {
                    self.url_input.set_text(&clip);
                    self.navigate_url_bar(ctx);
                }
            }
            CTX_URL_SELECT_ALL => {
                self.url_input.focused = true;
                self.url_input.select_all();
            }
            CTX_URL_CLEAR => {
                self.url_input.set_text("");
                self.url_input.focused = true;
            }
            _ => {}
        }
    }

    fn update_cursor(&self, ctx: &mut EventCtx<'_>) {
        let x = self.pointer_x;
        let y = self.pointer_y;
        let cursor = if self.context_menu.open {
            if self.context_menu.hovered.is_some() { Cursor::Pointer } else { Cursor::Default }
        } else if self.url_input.dragging || self.url_rect.contains(x, y) {
            Cursor::Text
        } else if (self.can_go_back && self.tab.is_some() && self.back_rect.contains(x, y))
            || (self.can_go_forward && self.tab.is_some() && self.fwd_rect.contains(x, y))
            || self.reload_rect.contains(x, y)
            || self.home_rect.contains(x, y)
            || self.go_rect.contains(x, y)
            || (!self.save_btn_rect.is_empty() && self.save_btn_rect.contains(x, y))
            || (!self.dismiss_btn_rect.is_empty() && self.dismiss_btn_rect.contains(x, y))
            || (!self.banner_dismiss_rect.is_empty() && self.banner_dismiss_rect.contains(x, y))
            || (!self.reconnect_rect.is_empty() && self.reconnect_rect.contains(x, y))
        {
            Cursor::Pointer
        } else if self.viewport_button_down || self.viewport_rect.contains(x, y) {
            self.viewport_cursor
        } else {
            Cursor::Default
        };
        ctx.set_cursor(cursor);
    }

    fn cancel_chrome_buttons(&mut self) {
        self.back_btn.cancel();
        self.fwd_btn.cancel();
        self.reload_btn.cancel();
        self.home_btn.cancel();
        self.go_btn.cancel();
        self.save_btn.cancel();
        self.dismiss_dl_btn.cancel();
        self.dismiss_banner_btn.cancel();
        self.reconnect_btn.cancel();
    }

    fn leave_chrome_hover(&mut self) -> bool {
        let mut changed = false;
        changed |= self.back_btn.pointer_leave();
        changed |= self.fwd_btn.pointer_leave();
        changed |= self.reload_btn.pointer_leave();
        changed |= self.home_btn.pointer_leave();
        changed |= self.go_btn.pointer_leave();
        changed |= self.save_btn.pointer_leave();
        changed |= self.dismiss_dl_btn.pointer_leave();
        changed |= self.dismiss_banner_btn.pointer_leave();
        changed |= self.reconnect_btn.pointer_leave();
        if self.url_input.hovered {
            self.url_input.pointer_leave();
            changed = true;
        }
        changed
    }
}

impl App for BrowserShell {
    fn render(&mut self, ctx: &mut RenderCtx<'_>) {
        let area = ctx.content_rect();
        self.content_bounds = area;
        self.win_w = ctx.width;
        self.win_h = ctx.height;
        let th = ctx.theme;

        // Top navigation toolbar (Back + Forward + Reload/Stop + Home + URL bar + Go).
        let bar = Rect::new(area.x, area.y, area.w, URL_BAR_HEIGHT.min(area.h));
        ctx.canvas.fill_rect(bar, th.surface_elevated);
        ctx.canvas.blend_rect(Rect::new(bar.x, bar.bottom() - 1, bar.w, 1), th.divider_hairline);
        if self.loading {
            let prog_w = (bar.w * 2 / 3).max(40);
            ctx.canvas.fill_rect(Rect::new(bar.x, bar.bottom() - 2, prog_w, 2), th.accent_primary);
        }

        let nav_w = 32u32;
        let home_w = 58u32;
        let go_w = 54u32;
        let has_tab = self.tab.is_some();

        self.back_rect = Rect::new(bar.x + 10, bar.y + 8, nav_w, 30);
        draw_button(
            &mut ctx.canvas,
            ctx.atlas,
            self.back_rect,
            "",
            Some(Icon::Back),
            ButtonStyle::Secondary,
            &self.back_btn,
            has_tab && self.can_go_back,
            false,
            th,
        );

        self.fwd_rect = Rect::new(self.back_rect.right() + 4, bar.y + 8, nav_w, 30);
        draw_button(
            &mut ctx.canvas,
            ctx.atlas,
            self.fwd_rect,
            "",
            Some(Icon::Forward),
            ButtonStyle::Secondary,
            &self.fwd_btn,
            has_tab && self.can_go_forward,
            false,
            th,
        );

        self.reload_rect = Rect::new(self.fwd_rect.right() + 6, bar.y + 8, nav_w, 30);
        let reload_icon = if self.loading { Icon::Stop } else { Icon::Reload };
        draw_button(
            &mut ctx.canvas,
            ctx.atlas,
            self.reload_rect,
            "",
            Some(reload_icon),
            ButtonStyle::Secondary,
            &self.reload_btn,
            true,
            false,
            th,
        );

        self.home_rect = Rect::new(self.reload_rect.right() + 6, bar.y + 8, home_w, 30);
        draw_button(&mut ctx.canvas, ctx.atlas, self.home_rect, "Home", None, ButtonStyle::Secondary, &self.home_btn, true, false, th);

        let url_x = self.home_rect.right() + 8;
        let right_edge = bar.right() - go_w as i32 - 18;
        let url_w = (right_edge - url_x).max(80) as u32;
        self.url_rect = Rect::new(url_x, bar.y + 7, url_w, 32);
        draw_text_input(&mut ctx.canvas, ctx.atlas, self.url_rect, &mut self.url_input, "Enter web address...", false, th);

        self.go_rect = Rect::new(self.url_rect.right() + 8, bar.y + 7, go_w, 32);
        draw_button(&mut ctx.canvas, ctx.atlas, self.go_rect, "Go", None, ButtonStyle::Primary, &self.go_btn, true, false, th);

        let mut next_y = bar.bottom();

        // Dismissible status / error / crash-recovery banner directly below toolbar.
        if self.has_info_banner() {
            let banner = Rect::new(area.x, next_y, area.w, INFO_BANNER_HEIGHT);
            let is_err = !self.error_text.is_empty() || self.tab_crashed;
            ctx.canvas.fill_rect(banner, th.surface_primary);
            if is_err {
                ctx.canvas.blend_rect(banner, th.status_danger.with_alpha(38));
                ctx.canvas.fill_rect(Rect::new(banner.x, banner.y, 4, banner.h), th.status_danger);
            } else {
                ctx.canvas.blend_rect(banner, th.accent_tint);
                ctx.canvas.fill_rect(Rect::new(banner.x, banner.y, 4, banner.h), th.accent_primary);
            }
            ctx.canvas.blend_rect(Rect::new(banner.x, banner.bottom() - 1, banner.w, 1), th.divider_hairline);

            self.banner_dismiss_rect = Rect::new(banner.right() - 34, banner.y + 4, 26, 26);
            draw_button(
                &mut ctx.canvas,
                ctx.atlas,
                self.banner_dismiss_rect,
                "",
                Some(Icon::Close),
                ButtonStyle::Ghost,
                &self.dismiss_banner_btn,
                true,
                false,
                th,
            );

            let text_right = if self.tab_crashed {
                self.reconnect_rect = Rect::new(self.banner_dismiss_rect.x - 98, banner.y + 4, 90, 26);
                draw_button(
                    &mut ctx.canvas,
                    ctx.atlas,
                    self.reconnect_rect,
                    "Reconnect",
                    None,
                    ButtonStyle::Primary,
                    &self.reconnect_btn,
                    true,
                    false,
                    th,
                );
                self.reconnect_rect.x - 10
            } else {
                self.reconnect_rect = Rect::EMPTY;
                self.banner_dismiss_rect.x - 10
            };

            let msg = if !self.error_text.is_empty() { self.error_text.as_str() } else { self.status_banner.as_str() };
            let text_x = banner.x + 14;
            let text_max_w = (text_right - text_x).max(40) as u32;
            let mut c = ctx.canvas.with_clip(Rect::new(text_x, banner.y, text_max_w, banner.h));
            draw_text_truncated(
                &mut c,
                ctx.atlas,
                text_x,
                banner.y + 9,
                text_max_w,
                FontFamily::Sans,
                12,
                Weight::Medium,
                th.text_primary,
                msg,
            );
            next_y = banner.bottom();
        } else {
            self.banner_dismiss_rect = Rect::EMPTY;
            self.reconnect_rect = Rect::EMPTY;
        }

        // Optional Download Confirmation banner.
        if self.pending_download_id != 0 {
            let banner = Rect::new(area.x, next_y, area.w, BANNER_HEIGHT);
            ctx.canvas.fill_rect(banner, th.surface_primary);
            ctx.canvas.blend_rect(banner, th.status_ok_tint);
            ctx.canvas.blend_rect(Rect::new(banner.x, banner.bottom() - 1, banner.w, 1), th.divider_hairline);

            self.dismiss_btn_rect = Rect::new(banner.right() - 88, banner.y + 7, 76, 28);
            self.save_btn_rect = Rect::new(self.dismiss_btn_rect.x - 148, banner.y + 7, 138, 28);
            let prompt = format!("Download '{}' to Downloads?", self.pending_download_name);
            let prompt_max_w = (self.save_btn_rect.x - (banner.x + 22)).max(40) as u32;
            {
                let mut c = ctx.canvas.with_clip(Rect::new(banner.x + 14, banner.y, prompt_max_w, banner.h));
                draw_text_truncated(
                    &mut c,
                    ctx.atlas,
                    banner.x + 14,
                    banner.y + 13,
                    prompt_max_w,
                    FontFamily::Sans,
                    13,
                    Weight::Medium,
                    th.text_primary,
                    &prompt,
                );
            }
            draw_button(
                &mut ctx.canvas,
                ctx.atlas,
                self.save_btn_rect,
                "Save to Downloads",
                None,
                ButtonStyle::Primary,
                &self.save_btn,
                true,
                false,
                th,
            );
            draw_button(
                &mut ctx.canvas,
                ctx.atlas,
                self.dismiss_btn_rect,
                "Dismiss",
                None,
                ButtonStyle::Secondary,
                &self.dismiss_dl_btn,
                true,
                false,
                th,
            );
            next_y = banner.bottom();
        } else {
            self.save_btn_rect = Rect::EMPTY;
            self.dismiss_btn_rect = Rect::EMPTY;
        }

        // Content viewport (blitted from browser-content's lent pixel Frame).
        let vp_h = area.bottom().saturating_sub(next_y).max(0) as u32;
        self.viewport_rect = Rect::new(area.x, next_y, area.w, vp_h);
        if let Some(ref bridge) = self.tab
            && let Some(ref pixels) = bridge.pixels
        {
            let copy_w = bridge.width.min(self.viewport_rect.w) as usize;
            let copy_h = bridge.height.min(self.viewport_rect.h) as usize;
            let src_stride = bridge.width as usize;
            let mem_region = pixels.shared();
            let row_bytes = copy_w * 4;
            if self.row_scratch.len() < row_bytes {
                self.row_scratch.resize(row_bytes, 0);
            }
            let row = &mut self.row_scratch[..row_bytes];
            for y in 0..copy_h {
                mem_region.read_bytes(y * src_stride * 4, row);
                let dst_y = (self.viewport_rect.y as usize) + y;
                let dst_row = dst_y * (ctx.canvas.stride as usize) + (self.viewport_rect.x as usize);
                if let Some(dst_slice) = ctx.canvas.pixels.get_mut(dst_row..dst_row + copy_w) {
                    let (chunks, _) = row.as_chunks::<4>();
                    for (dst, &chunk) in dst_slice.iter_mut().zip(chunks) {
                        *dst = u32::from_le_bytes(chunk);
                    }
                }
            }
            // Clear any uncovered edge strip cleanly while a resize is pending.
            if copy_w < self.viewport_rect.w as usize {
                ctx.canvas.fill_rect(
                    Rect::new(
                        self.viewport_rect.x + copy_w as i32,
                        self.viewport_rect.y,
                        self.viewport_rect.w - copy_w as u32,
                        self.viewport_rect.h,
                    ),
                    th.surface_primary,
                );
            }
            if copy_h < self.viewport_rect.h as usize {
                ctx.canvas.fill_rect(
                    Rect::new(
                        self.viewport_rect.x,
                        self.viewport_rect.y + copy_h as i32,
                        self.viewport_rect.w,
                        self.viewport_rect.h - copy_h as u32,
                    ),
                    th.surface_primary,
                );
            }
        } else {
            ctx.canvas.fill_rect(self.viewport_rect, th.surface_primary);
            let mut c = ctx.canvas.with_clip(self.viewport_rect.inset(16));
            let max_w = self.viewport_rect.w.saturating_sub(48);
            let heading = if self.tab_crashed { "Renderer Reconnecting" } else { self.page_title.as_str() };
            let detail = if !self.error_text.is_empty() {
                self.error_text.as_str()
            } else if !self.status_banner.is_empty() {
                self.status_banner.as_str()
            } else {
                "Isolated renderer · zero ambient authority"
            };
            draw_text_truncated(
                &mut c,
                ctx.atlas,
                self.viewport_rect.x + 24,
                self.viewport_rect.y + 28,
                max_w,
                FontFamily::Sans,
                18,
                Weight::SemiBold,
                th.text_primary,
                heading,
            );
            draw_text_truncated(
                &mut c,
                ctx.atlas,
                self.viewport_rect.x + 24,
                self.viewport_rect.y + 58,
                max_w,
                FontFamily::Sans,
                13,
                Weight::Regular,
                th.text_secondary,
                detail,
            );
        }

        // Right-click context menu overlay.
        if self.context_menu.open {
            let items = self.context_menu_items();
            let layout = self.context_menu_layout(&items);
            draw_context_menu(&mut ctx.canvas, ctx.atlas, &layout, &items, &self.context_menu, th);
        }
    }

    fn on_event(&mut self, ev: UiEvent, ctx: &mut EventCtx<'_>) -> bool {
        match ev {
            UiEvent::PointerMove { x, y, mods } => {
                self.pointer_x = x;
                self.pointer_y = y;

                if self.context_menu.open {
                    let items = self.context_menu_items();
                    let layout = self.context_menu_layout(&items);
                    let changed = self.context_menu.pointer_move(x, y, &layout, &items);
                    self.update_cursor(ctx);
                    return changed;
                }

                let mut redraw = false;
                let has_tab = self.tab.is_some();
                if has_tab && self.can_go_back {
                    redraw |= self.back_btn.pointer_move(x, y, self.back_rect);
                } else {
                    redraw |= self.back_btn.pointer_leave();
                }
                if has_tab && self.can_go_forward {
                    redraw |= self.fwd_btn.pointer_move(x, y, self.fwd_rect);
                } else {
                    redraw |= self.fwd_btn.pointer_leave();
                }
                redraw |= self.reload_btn.pointer_move(x, y, self.reload_rect);
                redraw |= self.home_btn.pointer_move(x, y, self.home_rect);
                redraw |= self.go_btn.pointer_move(x, y, self.go_rect);
                redraw |= self.url_input.pointer_move(x, y, self.url_rect);
                if !self.save_btn_rect.is_empty() {
                    redraw |= self.save_btn.pointer_move(x, y, self.save_btn_rect);
                    redraw |= self.dismiss_dl_btn.pointer_move(x, y, self.dismiss_btn_rect);
                }
                if !self.banner_dismiss_rect.is_empty() {
                    redraw |= self.dismiss_banner_btn.pointer_move(x, y, self.banner_dismiss_rect);
                }
                if !self.reconnect_rect.is_empty() {
                    redraw |= self.reconnect_btn.pointer_move(x, y, self.reconnect_rect);
                }

                let in_vp = self.viewport_rect.contains(x, y);
                if self.pointer_in_viewport && !in_vp && !self.viewport_button_down {
                    self.pointer_in_viewport = false;
                    self.push_event_to_tab(UiEvent::PointerLeave, true, ctx);
                }

                if (in_vp || self.viewport_button_down) && !self.url_input.dragging && self.tab.is_some() {
                    self.pointer_in_viewport = in_vp;
                    let local = UiEvent::PointerMove { x: x - self.viewport_rect.x, y: y - self.viewport_rect.y, mods };
                    let now_ns = silica_rt::clock().now();
                    self.pending_move_events += 1;
                    let should_wake = self.pending_move_events >= MOVE_WAKE_BATCH
                        || now_ns.saturating_sub(self.last_move_poll_ns) >= MOVE_WAKE_INTERVAL_NS;
                    self.push_event_to_tab(local, should_wake, ctx);
                }

                self.update_cursor(ctx);
                redraw
            }
            UiEvent::PointerLeave => {
                let mut redraw = self.leave_chrome_hover();
                if self.context_menu.open && self.context_menu.hovered.is_some() {
                    self.context_menu.hovered = None;
                    redraw = true;
                }
                if self.pointer_in_viewport && !self.viewport_button_down {
                    self.pointer_in_viewport = false;
                    self.push_event_to_tab(UiEvent::PointerLeave, true, ctx);
                }
                ctx.set_cursor(Cursor::Default);
                redraw
            }
            UiEvent::PointerWheel { dx, dy, mods } => {
                if self.context_menu.open {
                    self.context_menu.close();
                    self.update_cursor(ctx);
                    return true;
                }
                // Only forward scroll wheel to the web viewport (never over the toolbar!).
                if self.viewport_rect.contains(self.pointer_x, self.pointer_y) && self.tab.is_some() {
                    self.push_event_to_tab(UiEvent::PointerWheel { dx, dy, mods }, true, ctx);
                }
                false
            }
            UiEvent::PointerButton { button, pressed, x, y, mods } => {
                self.pointer_x = x;
                self.pointer_y = y;

                // Right-click opens our context menu and consumes BOTH press and matching release
                // so Servo never receives an unmatched MouseButtonAction::Up!
                if button == BTN_RIGHT {
                    if pressed {
                        self.right_click_captured = true;
                        self.cancel_chrome_buttons();
                        if self.url_rect.contains(x, y) {
                            self.context_target = ContextTarget::UrlBar;
                            self.url_input.focused = true;
                        } else {
                            self.context_target = ContextTarget::Page;
                            self.url_input.focused = false;
                        }
                        self.context_menu.open_at(x, y);
                        self.update_cursor(ctx);
                        return true;
                    } else if self.right_click_captured {
                        self.right_click_captured = false;
                        return false;
                    }
                }

                if button == BTN_LEFT {
                    if pressed {
                        if self.context_menu.open {
                            let items = self.context_menu_items();
                            let layout = self.context_menu_layout(&items);
                            match self.context_menu.pointer_down(x, y, &layout, &items) {
                                ContextMenuEvent::Triggered(id) => self.execute_context_action(id, ctx),
                                ContextMenuEvent::Dismissed | ContextMenuEvent::None => {}
                            }
                            self.update_cursor(ctx);
                            return true;
                        }

                        let has_tab = self.tab.is_some();
                        let hit_chrome = (has_tab && self.can_go_back && self.back_btn.pointer_down(x, y, self.back_rect))
                            || (has_tab && self.can_go_forward && self.fwd_btn.pointer_down(x, y, self.fwd_rect))
                            || self.reload_btn.pointer_down(x, y, self.reload_rect)
                            || self.home_btn.pointer_down(x, y, self.home_rect)
                            || self.go_btn.pointer_down(x, y, self.go_rect)
                            || (!self.save_btn_rect.is_empty() && self.save_btn.pointer_down(x, y, self.save_btn_rect))
                            || (!self.dismiss_btn_rect.is_empty() && self.dismiss_dl_btn.pointer_down(x, y, self.dismiss_btn_rect))
                            || (!self.banner_dismiss_rect.is_empty()
                                && self.dismiss_banner_btn.pointer_down(x, y, self.banner_dismiss_rect))
                            || (!self.reconnect_rect.is_empty() && self.reconnect_btn.pointer_down(x, y, self.reconnect_rect));

                        if hit_chrome {
                            self.url_input.focused = false;
                            self.url_input.dragging = false;
                            self.update_cursor(ctx);
                            return true;
                        }

                        if self.url_rect.contains(x, y) {
                            let now_ns = silica_rt::clock().now();
                            self.url_input.pointer_down(x, y, self.url_rect, now_ns, mods);
                            self.update_cursor(ctx);
                            return true;
                        }

                        // Clicked outside URL bar: blur it.
                        let url_changed = self.url_input.focused || self.url_input.dragging;
                        self.url_input.focused = false;
                        self.url_input.dragging = false;

                        if self.viewport_rect.contains(x, y) {
                            self.viewport_button_down = true;
                            self.pointer_in_viewport = true;
                            if self.tab.is_some() {
                                let local = UiEvent::PointerButton {
                                    button,
                                    pressed: true,
                                    x: x - self.viewport_rect.x,
                                    y: y - self.viewport_rect.y,
                                    mods,
                                };
                                self.push_event_to_tab(local, true, ctx);
                            }
                            self.update_cursor(ctx);
                            return true;
                        }
                        self.update_cursor(ctx);
                        return url_changed;
                    } else {
                        // Left button released.
                        let mut redraw = false;
                        if self.url_input.dragging {
                            self.url_input.pointer_up();
                            redraw = true;
                        }

                        let has_tab = self.tab.is_some();
                        let mut activated = false;
                        if self.back_btn.pointer_up(x, y, self.back_rect) && has_tab && self.can_go_back {
                            self.go_back(ctx);
                            activated = true;
                        } else if self.fwd_btn.pointer_up(x, y, self.fwd_rect) && has_tab && self.can_go_forward {
                            self.go_forward(ctx);
                            activated = true;
                        } else if self.reload_btn.pointer_up(x, y, self.reload_rect) {
                            if self.loading {
                                self.stop_loading(ctx);
                            } else {
                                self.reload_page(ctx);
                            }
                            activated = true;
                        } else if self.home_btn.pointer_up(x, y, self.home_rect) {
                            let home = self.home_url.clone();
                            self.url_input.focused = false;
                            self.url_input.set_text(&home);
                            self.navigate_to(&home, ctx);
                            activated = true;
                        } else if self.go_btn.pointer_up(x, y, self.go_rect) {
                            self.navigate_url_bar(ctx);
                            activated = true;
                        } else if !self.save_btn_rect.is_empty() && self.save_btn.pointer_up(x, y, self.save_btn_rect) {
                            self.confirm_download(ctx);
                            activated = true;
                        } else if !self.dismiss_btn_rect.is_empty() && self.dismiss_dl_btn.pointer_up(x, y, self.dismiss_btn_rect) {
                            self.dismiss_download(ctx);
                            activated = true;
                        } else if !self.banner_dismiss_rect.is_empty() && self.dismiss_banner_btn.pointer_up(x, y, self.banner_dismiss_rect)
                        {
                            self.dismiss_info_banner(ctx);
                            activated = true;
                        } else if !self.reconnect_rect.is_empty() && self.reconnect_btn.pointer_up(x, y, self.reconnect_rect) {
                            let _ = self.try_reconnect_tab(ctx);
                            activated = true;
                        } else {
                            // Clear any other armed button presses if dragged off.
                            self.cancel_chrome_buttons();
                        }

                        if self.viewport_button_down {
                            self.viewport_button_down = false;
                            if self.tab.is_some() {
                                // ALWAYS forward release to Servo even if pointer left the viewport!
                                let local = UiEvent::PointerButton {
                                    button,
                                    pressed: false,
                                    x: x - self.viewport_rect.x,
                                    y: y - self.viewport_rect.y,
                                    mods,
                                };
                                self.push_event_to_tab(local, true, ctx);
                                if !self.viewport_rect.contains(x, y) {
                                    self.pointer_in_viewport = false;
                                    self.push_event_to_tab(UiEvent::PointerLeave, true, ctx);
                                }
                            }
                            self.update_cursor(ctx);
                            return true;
                        }

                        self.update_cursor(ctx);
                        return redraw || activated;
                    }
                }

                // Other mouse buttons (e.g. middle-click) over viewport.
                if pressed {
                    if self.viewport_rect.contains(x, y) && self.tab.is_some() {
                        self.viewport_button_down = true;
                        let local = UiEvent::PointerButton {
                            button,
                            pressed: true,
                            x: x - self.viewport_rect.x,
                            y: y - self.viewport_rect.y,
                            mods,
                        };
                        self.push_event_to_tab(local, true, ctx);
                        return true;
                    }
                } else if self.viewport_button_down || self.viewport_rect.contains(x, y) {
                    self.viewport_button_down = false;
                    if self.tab.is_some() {
                        let local = UiEvent::PointerButton {
                            button,
                            pressed: false,
                            x: x - self.viewport_rect.x,
                            y: y - self.viewport_rect.y,
                            mods,
                        };
                        self.push_event_to_tab(local, true, ctx);
                        return true;
                    }
                }
                false
            }
            UiEvent::Key { pressed, ch, usage, mods } => {
                if self.context_menu.open {
                    if !pressed {
                        return false;
                    }
                    let items = self.context_menu_items();
                    match self.context_menu.handle_key(usage, &items) {
                        ContextMenuEvent::Triggered(id) => self.execute_context_action(id, ctx),
                        ContextMenuEvent::Dismissed | ContextMenuEvent::None => {}
                    }
                    self.update_cursor(ctx);
                    return true;
                }

                let ctrl = (mods & MOD_CTRL) != 0;
                let alt = (mods & MOD_ALT) != 0;

                // Global browser shortcuts (on key press).
                if pressed {
                    if alt && usage == key::LEFT {
                        self.go_back(ctx);
                        return true;
                    }
                    if alt && usage == key::RIGHT {
                        self.go_forward(ctx);
                        return true;
                    }
                    // Ctrl+L or Alt+D focuses URL bar and selects all.
                    if (ctrl && usage == HID_KEY_L) || (alt && usage == HID_KEY_D) {
                        self.url_input.focused = true;
                        self.url_input.select_all();
                        return true;
                    }
                    // Ctrl+R or F5 reloads current document.
                    if (ctrl && usage == HID_KEY_R) || usage == HID_KEY_F5 {
                        self.reload_page(ctx);
                        return true;
                    }
                }

                if self.url_input.focused {
                    if !pressed {
                        return false;
                    }
                    if usage == key::ESC {
                        self.url_input.focused = false;
                        self.url_input.dragging = false;
                        let committed = self.committed_url.clone();
                        self.url_input.set_text(&committed);
                        return true;
                    }
                    let scalar = char::from_u32(ch).unwrap_or('\0');
                    match self.url_input.handle_key(usage, mods, scalar) {
                        TextInputAction::Submit => self.navigate_url_bar(ctx),
                        TextInputAction::Copy(text) | TextInputAction::Cut(text) => {
                            let _ = ctx.clipboard_set(&text);
                        }
                        TextInputAction::RequestPaste => {
                            if let Some(clip) = ctx.clipboard_get() {
                                let _ = self.url_input.insert_text(&clip);
                            }
                        }
                        TextInputAction::Changed | TextInputAction::None => {}
                    }
                    return true;
                }

                // Viewport keyboard input + system clipboard bridge.
                if pressed && usage == key::ESC && self.loading {
                    self.stop_loading(ctx);
                    return true;
                }
                if self.tab.is_some() {
                    if pressed && ctrl && usage == key::V {
                        self.push_tab_clipboard(ctx);
                        self.push_event_to_tab(ev, true, ctx);
                        return true;
                    }
                    if pressed && ctrl && (usage == key::C || usage == key::X) {
                        self.push_event_to_tab(ev, true, ctx);
                        self.pull_tab_clipboard(ctx);
                        return true;
                    }
                    self.push_event_to_tab(ev, true, ctx);
                    return true;
                }
                false
            }
            UiEvent::Focus { focused } => {
                if !focused {
                    self.cancel_chrome_buttons();
                    self.context_menu.close();
                }
                if self.tab.is_some() {
                    self.push_event_to_tab(UiEvent::Focus { focused }, true, ctx);
                }
                true
            }
            UiEvent::Configure { width, height, .. } => {
                self.win_w = width;
                self.win_h = height;
                self.sync_viewport_size(ctx);
                if self.tab.is_some() {
                    self.poll_tab(ctx);
                }
                true
            }
            UiEvent::Theme { dark } => {
                if self.tab.is_some() {
                    self.push_event_to_tab(UiEvent::Theme { dark }, true, ctx);
                }
                true
            }
            _ => false,
        }
    }

    fn on_signal(&mut self, bits: u64, ctx: &mut EventCtx<'_>) -> bool {
        let mut handled = false;
        if bits & SIG_TAB_RESPAWNED != 0 {
            if self.tab.is_none() {
                let _ = self.try_reconnect_tab(ctx);
            }
            handled = true;
        }
        if bits & SIG_TAB_WAKE != 0 {
            if self.tab.is_none() && self.tab_crashed {
                let _ = self.try_reconnect_tab(ctx);
            } else {
                self.poll_tab(ctx);
            }
            handled = true;
        }
        handled
    }

    fn build_a11y(&mut self, tree: &mut A11yTree, window_id: u32) {
        self.a11y_back_id =
            tree.push(A11yNode::new(window_id, Role::Button, "Back", String::new(), self.back_rect).with_actions(ACTION_ACTIVATE));
        self.a11y_fwd_id =
            tree.push(A11yNode::new(window_id, Role::Button, "Forward", String::new(), self.fwd_rect).with_actions(ACTION_ACTIVATE));
        self.a11y_reload_id = tree.push(
            A11yNode::new(window_id, Role::Button, if self.loading { "Stop" } else { "Reload" }, String::new(), self.reload_rect)
                .with_actions(ACTION_ACTIVATE),
        );
        self.a11y_url_id = tree.push(
            A11yNode::new(window_id, Role::TextInput, "Address bar", self.url_input.text.clone(), self.url_rect)
                .with_actions(ACTION_FOCUS | ACTION_ACTIVATE),
        );
        self.a11y_go_id =
            tree.push(A11yNode::new(window_id, Role::Button, "Go", String::new(), self.go_rect).with_actions(ACTION_ACTIVATE));
        if self.has_info_banner() {
            self.a11y_dismiss_banner_id = tree.push(
                A11yNode::new(window_id, Role::Button, "Dismiss Banner", String::new(), self.banner_dismiss_rect)
                    .with_actions(ACTION_ACTIVATE),
            );
        } else {
            self.a11y_dismiss_banner_id = 0;
        }
        if self.pending_download_id != 0 {
            self.a11y_save_id = tree.push(
                A11yNode::new(window_id, Role::Button, "Save to Downloads", self.pending_download_name.clone(), self.save_btn_rect)
                    .with_actions(ACTION_ACTIVATE),
            );
            self.a11y_dismiss_id = tree.push(
                A11yNode::new(window_id, Role::Button, "Dismiss Download", String::new(), self.dismiss_btn_rect)
                    .with_actions(ACTION_ACTIVATE),
            );
        } else {
            self.a11y_save_id = 0;
            self.a11y_dismiss_id = 0;
        }
        let vp_desc = if !self.error_text.is_empty() { self.error_text.clone() } else { self.status_banner.clone() };
        tree.push(A11yNode::new(window_id, Role::Panel, self.page_title.clone(), vp_desc, self.viewport_rect));
    }

    fn on_a11y_action(&mut self, node: u32, action: A11yAction, ctx: &mut EventCtx<'_>) -> bool {
        if node == self.a11y_back_id && action == A11yAction::Activate {
            self.go_back(ctx);
            return true;
        }
        if node == self.a11y_fwd_id && action == A11yAction::Activate {
            self.go_forward(ctx);
            return true;
        }
        if node == self.a11y_reload_id && action == A11yAction::Activate {
            if self.loading {
                self.stop_loading(ctx);
            } else {
                self.reload_page(ctx);
            }
            return true;
        }
        if node == self.a11y_url_id {
            self.url_input.focused = true;
            self.url_input.select_all();
            return true;
        }
        if node == self.a11y_go_id && action == A11yAction::Activate {
            self.navigate_url_bar(ctx);
            return true;
        }
        if node == self.a11y_dismiss_banner_id && node != 0 && action == A11yAction::Activate {
            self.dismiss_info_banner(ctx);
            return true;
        }
        if node == self.a11y_save_id && node != 0 && action == A11yAction::Activate {
            self.confirm_download(ctx);
            return true;
        }
        if node == self.a11y_dismiss_id && node != 0 && action == A11yAction::Activate {
            self.dismiss_download(ctx);
            return true;
        }
        false
    }
}

/// Stream a confirmed download from `browser-net` (`download` scope) directly
/// through a 64 KiB lent `Frame` into `fsd` `File::write` in bounded chunks
/// (zero whole-file RAM buffering), then persist atomically (`sync` -> `rename`
/// -> `sync`) inside the user's granted `Downloads` directory.
fn stream_and_save_atomic(
    net: &mut net_proto::Client<Channel, Handle>,
    dir: &mut dir_proto::Client<Channel, Handle>,
    req_id: u32,
    final_name: &str,
) -> Result<u64, &'static str> {
    let xfer = SharedMemory::new(DOWNLOAD_FRAME_BITS).map_err(|_| "no memory for download frame")?;
    let frame_len = xfer.shared().len() as u32;
    let tmp_name = sanitize_filename(&format!("{final_name}.part"));
    let _ = dir.unlink(&tmp_name);
    let created = dir.create_file(&tmp_name).map_err(|_| "create temp file failed")?;
    let mut file = file_proto::Client::<Channel, Handle>::from(Channel::owned_within(created.file, DEFAULT_CALL_LIMIT_NS));
    let mut write_buf = vec![0u8; FILE_WRITE_CHUNK];
    let mut offset = 0u64;

    loop {
        let Some(lent_frame) = derive_handle(xfer.frame(), RW, 0) else {
            drop(file);
            let _ = dir.unlink(&tmp_name);
            return Err("no cap slot");
        };
        let rep = match net.read_download(req_id, lent_frame, offset, frame_len) {
            Ok(r) => r,
            Err(_) => {
                drop(file);
                let _ = dir.unlink(&tmp_name);
                return Err("read_download failed");
            }
        };
        let n = (rep.read as usize).min(frame_len as usize);
        let mut frame_off = 0usize;
        while frame_off < n {
            let take = (n - frame_off).min(FILE_WRITE_CHUNK);
            xfer.shared().read_bytes(frame_off, &mut write_buf[..take]);
            if file.write(offset.saturating_add(frame_off as u64), &write_buf[..take]).is_err() {
                drop(file);
                let _ = dir.unlink(&tmp_name);
                return Err("file write failed");
            }
            frame_off += take;
        }
        offset = offset.saturating_add(n as u64);
        if rep.done || n == 0 {
            break;
        }
    }

    if file.sync().is_err() {
        drop(file);
        let _ = dir.unlink(&tmp_name);
        return Err("file sync failed");
    }
    drop(file);

    let _ = dir.unlink(final_name);
    if dir.rename(&tmp_name, final_name).is_err() {
        let _ = dir.unlink(&tmp_name);
        return Err("atomic rename failed");
    }
    dir.sync().map_err(|_| "directory sync failed")?;
    Ok(offset)
}

fn inspect_endpoint(slot: u64) -> Option<Cap> {
    let info = sys::inspect_slot(slots::SPACE, slot).ok()??;
    if info.ty == ObjectType::Endpoint { Some(Cap(slot)) } else { None }
}

fn derive_handle(src: Cap, rights: Rights, badge: u64) -> Option<Handle> {
    let slot = free_slot()?;
    if sys::cap_derive(slots::SPACE, slot, src, rights, badge).is_err() {
        release_slot(slot);
        return None;
    }
    Some(Handle::new(Cap(slot)))
}

fn main(info: &'static silica_sdk::rt::ProcessInfo) -> i64 {
    let initial_badge = if silica_rt::option("url").is_some() { "Loading..." } else { "Isolated" };
    let cfg = WindowConfig::new("Silica Browser", DEFAULT_WIN_W, DEFAULT_WIN_H).with_app_id("browser").with_badge(initial_badge, false);
    run_app_with_config(cfg, info, BrowserShell::new())
}
