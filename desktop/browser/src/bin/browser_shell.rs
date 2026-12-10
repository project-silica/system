//! Trusted Silica Desktop Browser Chrome (`browser-shell`).
//!
//! Built on `silica-sdk` (`AppWindow`, 12 px rounded Silica chrome, Light/Dark
//! live theme, `A11yTree`, strictly zero idle wakeups):
//! - URL address bar with strict URL validation (`Url::parse`) and TLS 1.3
//!   verification lock badge (`"TLS 1.3 Verified"` / `"Isolated"`).
//! - Content viewport blitted from isolated `browser-content`'s lent pixel `Frame`.
//! - Download Confirmation banner that streams confirmed downloads via
//!   `browser-net`'s `download`-scoped `read_download` and saves atomically
//!   (`create_file` -> `write` -> `sync` -> `rename` -> `sync`) into the user's
//!   granted `Downloads` directory capability.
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

use silica_browser::origin::{Url, sanitize_filename};
use silica_protocols::browser::net as net_proto;
use silica_protocols::browser::tab as tab_proto;
use silica_protocols::fs::directory as dir_proto;
use silica_protocols::fs::file as file_proto;
use silica_protocols::ui::events::{MOD_ALT, MOD_CTRL, RECORD_SIZE, UiEvent};
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_rt::mem::SharedMemory;
use silica_rt::ring;
use silica_rt::slots;
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_sdk::ui::a11y::{A11yNode, ACTION_ACTIVATE, ACTION_FOCUS, Role};
use silica_sdk::ui::draw::{fill_rounded_rect, stroke_rounded_rect};
use silica_sdk::ui::font::{FontFamily, Weight, draw_text, draw_text_truncated, measure_text};
use silica_sdk::ui::tokens::Color;
use silica_sdk::{A11yAction, A11yTree, App, DEFAULT_CALL_LIMIT_NS, EventCtx, Rect, RenderCtx, WindowConfig, run_app_with_config};

silica_sdk::entry!(main);

const SLOT_DOWNLOADS_DIR: u64 = slots::FIRST_GRANT + 4;
const SLOT_BROWSER_NET: u64 = slots::FIRST_GRANT + 5;
const SLOT_BROWSER_TAB: u64 = slots::FIRST_GRANT + 6;

const URL_BAR_HEIGHT: u32 = 46;
const BANNER_HEIGHT: u32 = 42;
const DOWNLOAD_FRAME_BITS: u8 = 16; // 64 KiB lent download transfer frame
const FILE_WRITE_CHUNK: usize = 3584;
const UI_EVENT_RING_CAP: u32 = 128;
const SIG_TAB_WAKE: u64 = 1 << 17;
const BTN_LEFT: u16 = 1;
const BTN_RIGHT: u16 = 2;
const HID_KEY_A: u16 = 0x04;
const HID_KEY_C: u16 = 0x06;
const HID_KEY_L: u16 = 0x0F;
const HID_KEY_R: u16 = 0x15;
const HID_KEY_V: u16 = 0x19;
const HID_KEY_X: u16 = 0x1B;
const HID_KEY_RIGHT: u16 = 0x4F;
const HID_KEY_LEFT: u16 = 0x50;
const MENU_WIDTH: u32 = 248;
const MENU_ROW_H: u32 = 30;
const MENU_PAD_Y: u32 = 6;
const DEFAULT_WIN_W: u32 = 1280;
const DEFAULT_WIN_H: u32 = 760;
const RW: Rights = Rights(Rights::READ.0 | Rights::WRITE.0);

#[derive(Clone, Copy, PartialEq, Eq)]
enum ContextAction {
    Back,
    Forward,
    Reload,
    Home,
    SelectAllUrl,
    SelectAllPage,
    CopyUrl,
    PasteAndGo,
    ClearUrl,
    FocusUrl,
}

#[derive(Clone, Copy)]
struct ContextItem {
    label: &'static str,
    action: ContextAction,
}

struct ContextMenu {
    x: i32,
    y: i32,
    items: Vec<ContextItem>,
    hovered: Option<usize>,
}

impl ContextMenu {
    fn rect(&self, bounds: Rect) -> Rect {
        let h = MENU_PAD_Y * 2 + (self.items.len() as u32) * MENU_ROW_H;
        let max_x = bounds.right().saturating_sub(MENU_WIDTH as i32 + 4).max(bounds.x + 4);
        let max_y = bounds.bottom().saturating_sub(h as i32 + 4).max(bounds.y + 4);
        let x = self.x.clamp(bounds.x + 4, max_x);
        let y = self.y.clamp(bounds.y + 4, max_y);
        Rect::new(x, y, MENU_WIDTH, h)
    }

    fn item_rect(&self, bounds: Rect, idx: usize) -> Rect {
        let r = self.rect(bounds);
        Rect::new(r.x + 4, r.y + MENU_PAD_Y as i32 + (idx as i32) * (MENU_ROW_H as i32), r.w.saturating_sub(8), MENU_ROW_H)
    }

    fn hit_test(&self, bounds: Rect, px: i32, py: i32) -> Option<usize> {
        (0..self.items.len()).find(|&idx| self.item_rect(bounds, idx).contains(px, py))
    }
}

struct TabBridge {
    tab: tab_proto::Client<Channel, Handle>,
    pixels: SharedMemory,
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
        Some(Self { tab, pixels, _events: events, events_tx, width: w, height: h })
    }

    fn resize(&mut self, width: u32, height: u32) {
        let w = width.clamp(240, 1920);
        let h = height.clamp(160, 1200);
        if w == self.width && h == self.height {
            return;
        }
        let Some(bytes) = (w as usize).checked_mul(h as usize).and_then(|n| n.checked_mul(4)) else {
            return;
        };
        let bits = bytes.max(4096).next_power_of_two().trailing_zeros().max(12) as u8;
        let Ok(new_pixels) = SharedMemory::new(bits) else {
            return;
        };
        let Some(px_h) = derive_handle(new_pixels.frame(), RW, 0) else {
            return;
        };
        if self.tab.resize(px_h, w, h).is_ok() {
            self.pixels = new_pixels;
            self.width = w;
            self.height = h;
        }
    }
}

struct BrowserShell {
    home_url: String,
    url_input: String,
    url_focused: bool,
    url_selected: bool,
    loading: bool,
    history: Vec<String>,
    history_idx: usize,
    navigating_history: bool,
    clipboard: String,
    context_menu: Option<ContextMenu>,
    content_bounds: Rect,
    page_title: String,
    tls_verified: bool,
    status_line: String,
    pending_download_id: u32,
    pending_download_name: String,
    tab: Option<TabBridge>,
    net: Option<net_proto::Client<Channel, Handle>>,
    downloads_dir: Option<dir_proto::Client<Channel, Handle>>,
    // Cached hit rectangles for pointer interaction & A11y actions.
    back_rect: Rect,
    fwd_rect: Rect,
    home_rect: Rect,
    reload_rect: Rect,
    url_rect: Rect,
    go_rect: Rect,
    viewport_rect: Rect,
    save_btn_rect: Rect,
    dismiss_btn_rect: Rect,
    a11y_url_id: u32,
    a11y_go_id: u32,
    a11y_save_id: u32,
    a11y_dismiss_id: u32,
}

impl BrowserShell {
    fn new() -> Self {
        let downloads_dir =
            inspect_endpoint(SLOT_DOWNLOADS_DIR).map(|c| dir_proto::Client::from(Channel::within(c, DEFAULT_CALL_LIMIT_NS)));
        let net = inspect_endpoint(SLOT_BROWSER_NET).map(|c| net_proto::Client::from(Channel::within(c, DEFAULT_CALL_LIMIT_NS)));
        let mut tab = inspect_endpoint(SLOT_BROWSER_TAB).and_then(|c| TabBridge::connect(c, DEFAULT_WIN_W, DEFAULT_WIN_H - 80));
        let start_url = silica_rt::option("url").unwrap_or("https://example.com/");
        if silica_rt::option("url").is_some()
            && let Some(ref mut bridge) = tab
        {
            let _ = bridge.tab.navigate(start_url);
        }
        Self {
            home_url: String::from(start_url),
            url_input: String::from(start_url),
            url_focused: false,
            url_selected: false,
            loading: false,
            history: vec![String::from(start_url)],
            history_idx: 0,
            navigating_history: false,
            clipboard: String::new(),
            context_menu: None,
            content_bounds: Rect::new(0, 34, DEFAULT_WIN_W, DEFAULT_WIN_H - 34),
            page_title: String::from("Silica Browser"),
            tls_verified: false,
            status_line: String::from("Isolated renderer · zero ambient authority"),
            pending_download_id: 0,
            pending_download_name: String::new(),
            tab,
            net,
            downloads_dir,
            back_rect: Rect::EMPTY,
            fwd_rect: Rect::EMPTY,
            home_rect: Rect::EMPTY,
            reload_rect: Rect::EMPTY,
            url_rect: Rect::EMPTY,
            go_rect: Rect::EMPTY,
            viewport_rect: Rect::EMPTY,
            save_btn_rect: Rect::EMPTY,
            dismiss_btn_rect: Rect::EMPTY,
            a11y_url_id: 0,
            a11y_go_id: 0,
            a11y_save_id: 0,
            a11y_dismiss_id: 0,
        }
    }

    fn record_history(&mut self, url: &str) {
        if url.is_empty() || url.starts_with("data:") || url == "about:blank" {
            return;
        }
        if self.history.get(self.history_idx).is_some_and(|cur| cur == url) {
            return;
        }
        if self.history_idx + 1 < self.history.len() {
            self.history.truncate(self.history_idx + 1);
        }
        self.history.push(String::from(url));
        if self.history.len() > 64 {
            self.history.remove(0);
        }
        self.history_idx = self.history.len().saturating_sub(1);
    }

    fn can_go_back(&self) -> bool {
        self.history_idx > 0
    }

    fn can_go_forward(&self) -> bool {
        self.history_idx + 1 < self.history.len()
    }

    fn go_back(&mut self, ctx: &mut EventCtx<'_>) {
        if !self.can_go_back() {
            return;
        }
        self.history_idx -= 1;
        let url = self.history[self.history_idx].clone();
        self.url_input = url;
        self.url_focused = false;
        self.navigating_history = true;
        self.navigate_current(ctx);
    }

    fn go_forward(&mut self, ctx: &mut EventCtx<'_>) {
        if !self.can_go_forward() {
            return;
        }
        self.history_idx += 1;
        let url = self.history[self.history_idx].clone();
        self.url_input = url;
        self.url_focused = false;
        self.navigating_history = true;
        self.navigate_current(ctx);
    }

    fn navigate_current(&mut self, ctx: &mut EventCtx<'_>) {
        self.url_selected = false;
        self.context_menu = None;
        let trimmed = self.url_input.trim();
        let candidate = if !trimmed.contains("://") && !trimmed.contains(':') && trimmed.contains('.') && !trimmed.contains(' ') {
            format!("https://{trimmed}")
        } else {
            String::from(trimmed)
        };
        let Ok(parsed) = Url::parse(&candidate) else {
            self.navigating_history = false;
            self.status_line = String::from("Blocked invalid or disallowed URL scheme");
            ctx.set_badge("Blocked", false);
            return;
        };
        let canonical = parsed.to_canonical_string();
        self.url_input = canonical.clone();
        if !self.navigating_history {
            self.record_history(&canonical);
        }
        self.navigating_history = false;
        self.loading = true;
        if let Some(ref mut bridge) = self.tab {
            match bridge.tab.navigate(&canonical) {
                Ok(_) => {
                    self.status_line = format!("Navigating to {}", parsed.host);
                    self.poll_tab(ctx);
                }
                Err(_) => {
                    self.loading = false;
                    self.status_line = String::from("Navigation failed");
                }
            }
        } else {
            self.loading = false;
            self.status_line = format!("Ready ({}) — no attached tab renderer", parsed.host);
        }
    }

    fn open_context_menu(&mut self, x: i32, y: i32) {
        let items = if self.url_rect.contains(x, y) {
            self.url_focused = true;
            vec![
                ContextItem { label: "Select All          Ctrl+A", action: ContextAction::SelectAllUrl },
                ContextItem { label: "Copy URL            Ctrl+C", action: ContextAction::CopyUrl },
                ContextItem { label: "Paste & Go          Ctrl+V", action: ContextAction::PasteAndGo },
                ContextItem { label: "Clear Address", action: ContextAction::ClearUrl },
            ]
        } else {
            vec![
                ContextItem { label: "Back                Alt+Left", action: ContextAction::Back },
                ContextItem { label: "Forward             Alt+Right", action: ContextAction::Forward },
                ContextItem { label: "Reload Page         Ctrl+R", action: ContextAction::Reload },
                ContextItem { label: "Start Page (Home)", action: ContextAction::Home },
                ContextItem { label: "Select All          Ctrl+A", action: ContextAction::SelectAllPage },
                ContextItem { label: "Copy Page URL", action: ContextAction::CopyUrl },
                ContextItem { label: "Focus Address Bar   Ctrl+L", action: ContextAction::FocusUrl },
            ]
        };
        self.context_menu = Some(ContextMenu { x, y, items, hovered: None });
    }

    fn execute_context_action(&mut self, action: ContextAction, ctx: &mut EventCtx<'_>) {
        self.context_menu = None;
        match action {
            ContextAction::Back => self.go_back(ctx),
            ContextAction::Forward => self.go_forward(ctx),
            ContextAction::Reload => {
                self.url_focused = false;
                self.navigate_current(ctx);
            }
            ContextAction::Home => {
                self.url_input = self.home_url.clone();
                self.url_focused = false;
                self.navigate_current(ctx);
            }
            ContextAction::SelectAllUrl => {
                self.url_focused = true;
                self.url_selected = true;
            }
            ContextAction::SelectAllPage => {
                self.url_focused = false;
                self.url_selected = false;
                if let Some(ref mut bridge) = self.tab {
                    let down = UiEvent::Key { usage: HID_KEY_A, pressed: true, mods: MOD_CTRL, ch: 0 };
                    let up = UiEvent::Key { usage: HID_KEY_A, pressed: false, mods: MOD_CTRL, ch: 0 };
                    let _ = bridge.events_tx.push(&down.encode());
                    let _ = bridge.events_tx.push(&up.encode());
                    self.poll_tab(ctx);
                }
            }
            ContextAction::CopyUrl => {
                self.clipboard = self.url_input.clone();
                self.status_line = String::from("Copied URL to clipboard");
            }
            ContextAction::PasteAndGo => {
                if !self.clipboard.is_empty() {
                    self.url_input = self.clipboard.clone();
                    self.url_focused = false;
                    self.navigate_current(ctx);
                }
            }
            ContextAction::ClearUrl => {
                self.url_input.clear();
                self.url_focused = true;
                self.url_selected = false;
            }
            ContextAction::FocusUrl => {
                self.url_focused = true;
                self.url_selected = true;
            }
        }
    }

    fn poll_tab(&mut self, ctx: &mut EventCtx<'_>) {
        let Some(ref mut bridge) = self.tab else {
            return;
        };
        if let Ok(rep) = bridge.tab.poll_frame() {
            let new_url = String::from(rep.url);
            let new_title = String::from(rep.title);
            let new_loading = rep.loading;
            let new_tls = rep.tls_verified;
            let dl_id = rep.pending_download_id;
            let dl_name = if dl_id != 0 { sanitize_filename(rep.pending_download_name) } else { String::new() };
            if !new_title.is_empty() {
                self.page_title = new_title;
            }
            if !new_url.is_empty() && !self.url_focused {
                self.url_input = new_url.clone();
                if !self.navigating_history {
                    self.record_history(&new_url);
                }
            }
            self.loading = new_loading;
            self.tls_verified = new_tls;
            if new_tls {
                ctx.set_badge("HTTPS Verified", true);
            } else {
                ctx.set_badge("Isolated", false);
            }
            if dl_id != 0 {
                self.pending_download_id = dl_id;
                self.pending_download_name = dl_name;
                self.status_line = format!("Confirm download: {}", self.pending_download_name);
            }
            ctx.request_redraw();
        }
    }

    fn confirm_download(&mut self) {
        let req_id = self.pending_download_id;
        if req_id == 0 {
            return;
        }
        let final_name = sanitize_filename(&self.pending_download_name);
        let (Some(net), Some(dir)) = (self.net.as_mut(), self.downloads_dir.as_mut()) else {
            self.status_line = String::from("Download requires Downloads directory + Net:download grant");
            return;
        };

        match stream_and_save_atomic(net, dir, req_id, &final_name) {
            Ok(total) => {
                self.status_line = format!("Saved {final_name} ({total} B, atomic+synced)");
                self.pending_download_id = 0;
                self.pending_download_name.clear();
            }
            Err(msg) => {
                self.status_line = format!("Download failed: {msg}");
            }
        }
    }
}

impl App for BrowserShell {
    fn render(&mut self, ctx: &mut RenderCtx<'_>) {
        let area = ctx.content_rect();
        self.content_bounds = area;
        let th = ctx.theme;

        // Top navigation toolbar (Back + Forward + Reload + Home + URL bar + Go).
        let bar = Rect::new(area.x, area.y, area.w, URL_BAR_HEIGHT.min(area.h));
        ctx.canvas.fill_rect(bar, th.surface_elevated);
        ctx.canvas.fill_rect(Rect::new(bar.x, bar.bottom() - 1, bar.w, 1), th.divider_hairline);
        if self.loading {
            let prog_w = (bar.w * 2 / 3).max(40);
            ctx.canvas.fill_rect(Rect::new(bar.x, bar.bottom() - 2, prog_w, 2), th.accent_primary);
        }

        let nav_w = 32u32;
        let reload_w = 64u32;
        let home_w = 56u32;
        let go_w = 56u32;

        self.back_rect = Rect::new(bar.x + 10, bar.y + 8, nav_w, 30);
        fill_rounded_rect(&mut ctx.canvas, self.back_rect, 7.0, th.surface_primary);
        stroke_rounded_rect(&mut ctx.canvas, self.back_rect, 7.0, 1.0, th.divider_hairline);
        {
            let mut c = ctx.canvas.with_clip(self.back_rect.inset(2));
            let fg = if self.can_go_back() { th.text_primary } else { th.text_muted };
            let (tw, th_px) = measure_text(FontFamily::Sans, 13, Weight::SemiBold, "<");
            let tx = self.back_rect.x + ((self.back_rect.w as i32 - tw as i32) / 2);
            let ty = self.back_rect.y + ((self.back_rect.h as i32 - th_px as i32) / 2);
            draw_text(&mut c, ctx.atlas, tx, ty, FontFamily::Sans, 13, Weight::SemiBold, fg, "<");
        }

        self.fwd_rect = Rect::new(self.back_rect.right() + 4, bar.y + 8, nav_w, 30);
        fill_rounded_rect(&mut ctx.canvas, self.fwd_rect, 7.0, th.surface_primary);
        stroke_rounded_rect(&mut ctx.canvas, self.fwd_rect, 7.0, 1.0, th.divider_hairline);
        {
            let mut c = ctx.canvas.with_clip(self.fwd_rect.inset(2));
            let fg = if self.can_go_forward() { th.text_primary } else { th.text_muted };
            let (tw, th_px) = measure_text(FontFamily::Sans, 13, Weight::SemiBold, ">");
            let tx = self.fwd_rect.x + ((self.fwd_rect.w as i32 - tw as i32) / 2);
            let ty = self.fwd_rect.y + ((self.fwd_rect.h as i32 - th_px as i32) / 2);
            draw_text(&mut c, ctx.atlas, tx, ty, FontFamily::Sans, 13, Weight::SemiBold, fg, ">");
        }

        self.reload_rect = Rect::new(self.fwd_rect.right() + 6, bar.y + 8, reload_w, 30);
        fill_rounded_rect(&mut ctx.canvas, self.reload_rect, 7.0, th.surface_primary);
        stroke_rounded_rect(&mut ctx.canvas, self.reload_rect, 7.0, 1.0, th.divider_hairline);
        {
            let mut c = ctx.canvas.with_clip(self.reload_rect.inset(2));
            let (tw, th_px) = measure_text(FontFamily::Sans, 12, Weight::Medium, "Reload");
            let tx = self.reload_rect.x + ((self.reload_rect.w as i32 - tw as i32) / 2);
            let ty = self.reload_rect.y + ((self.reload_rect.h as i32 - th_px as i32) / 2);
            draw_text(&mut c, ctx.atlas, tx, ty, FontFamily::Sans, 12, Weight::Medium, th.text_primary, "Reload");
        }

        self.home_rect = Rect::new(self.reload_rect.right() + 6, bar.y + 8, home_w, 30);
        fill_rounded_rect(&mut ctx.canvas, self.home_rect, 7.0, th.surface_primary);
        stroke_rounded_rect(&mut ctx.canvas, self.home_rect, 7.0, 1.0, th.divider_hairline);
        {
            let mut c = ctx.canvas.with_clip(self.home_rect.inset(2));
            let (tw, th_px) = measure_text(FontFamily::Sans, 12, Weight::Medium, "Home");
            let tx = self.home_rect.x + ((self.home_rect.w as i32 - tw as i32) / 2);
            let ty = self.home_rect.y + ((self.home_rect.h as i32 - th_px as i32) / 2);
            draw_text(&mut c, ctx.atlas, tx, ty, FontFamily::Sans, 12, Weight::Medium, th.text_primary, "Home");
        }

        let url_x = self.home_rect.right() + 8;
        let right_edge = bar.right() - go_w as i32 - 18;
        let url_w = (right_edge - url_x).max(80) as u32;
        self.url_rect = Rect::new(url_x, bar.y + 7, url_w, 32);
        fill_rounded_rect(&mut ctx.canvas, self.url_rect, 8.0, th.surface_primary);
        let border = if self.url_focused { th.accent_primary } else { th.divider_hairline };
        stroke_rounded_rect(&mut ctx.canvas, self.url_rect, 8.0, if self.url_focused { 2.0 } else { 1.0 }, border);
        let url_inner =
            Rect::new(self.url_rect.x + 10, self.url_rect.y + 4, self.url_rect.w.saturating_sub(20), self.url_rect.h.saturating_sub(8));
        let (url_tw, url_th) = measure_text(FontFamily::Mono, 12, Weight::Regular, &self.url_input);
        let scroll_x = if self.url_focused && url_tw > url_inner.w { (url_tw - url_inner.w) as i32 } else { 0 };
        if self.url_focused && self.url_selected && !self.url_input.is_empty() {
            let sel_w = (url_tw + 6).min(url_inner.w);
            let sel_rect = Rect::new(url_inner.x - 3, self.url_rect.y + 5, sel_w, self.url_rect.h.saturating_sub(10));
            fill_rounded_rect(&mut ctx.canvas, sel_rect, 4.0, Color::rgba(59, 130, 246, 84));
        }
        {
            let mut c = ctx.canvas.with_clip(url_inner);
            let text_y = self.url_rect.y + ((self.url_rect.h as i32 - url_th as i32) / 2);
            if self.url_focused {
                draw_text(
                    &mut c,
                    ctx.atlas,
                    url_inner.x - scroll_x,
                    text_y,
                    FontFamily::Mono,
                    12,
                    Weight::Regular,
                    th.text_primary,
                    &self.url_input,
                );
            } else {
                draw_text_truncated(
                    &mut c,
                    ctx.atlas,
                    url_inner.x,
                    text_y,
                    url_inner.w,
                    FontFamily::Mono,
                    12,
                    Weight::Regular,
                    th.text_primary,
                    &self.url_input,
                );
            }
        }

        self.go_rect = Rect::new(self.url_rect.right() + 8, bar.y + 7, go_w, 32);
        fill_rounded_rect(&mut ctx.canvas, self.go_rect, 8.0, th.accent_primary);
        {
            let mut c = ctx.canvas.with_clip(self.go_rect.inset(2));
            let (tw, th_px) = measure_text(FontFamily::Sans, 13, Weight::SemiBold, "Go");
            let tx = self.go_rect.x + ((self.go_rect.w as i32 - tw as i32) / 2);
            let ty = self.go_rect.y + ((self.go_rect.h as i32 - th_px as i32) / 2);
            draw_text(&mut c, ctx.atlas, tx, ty, FontFamily::Sans, 13, Weight::SemiBold, Color::rgb(255, 255, 255), "Go");
        }

        // Optional Download Confirmation banner.
        let mut next_y = bar.bottom();
        if self.pending_download_id != 0 {
            let banner = Rect::new(area.x, next_y, area.w, BANNER_HEIGHT);
            ctx.canvas.fill_rect(banner, th.status_ok_tint);
            ctx.canvas.fill_rect(Rect::new(banner.x, banner.bottom() - 1, banner.w, 1), th.divider_hairline);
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
            fill_rounded_rect(&mut ctx.canvas, self.save_btn_rect, 6.0, th.status_ok);
            {
                let mut c = ctx.canvas.with_clip(self.save_btn_rect.inset(2));
                draw_text_truncated(
                    &mut c,
                    ctx.atlas,
                    self.save_btn_rect.x + 10,
                    self.save_btn_rect.y + 6,
                    self.save_btn_rect.w.saturating_sub(20),
                    FontFamily::Sans,
                    12,
                    Weight::SemiBold,
                    Color::rgb(255, 255, 255),
                    "Save to Downloads",
                );
            }
            fill_rounded_rect(&mut ctx.canvas, self.dismiss_btn_rect, 6.0, th.surface_elevated);
            {
                let mut c = ctx.canvas.with_clip(self.dismiss_btn_rect.inset(2));
                draw_text_truncated(
                    &mut c,
                    ctx.atlas,
                    self.dismiss_btn_rect.x + 12,
                    self.dismiss_btn_rect.y + 6,
                    self.dismiss_btn_rect.w.saturating_sub(24),
                    FontFamily::Sans,
                    12,
                    Weight::Medium,
                    th.text_primary,
                    "Dismiss",
                );
            }
            next_y = banner.bottom();
        } else {
            self.save_btn_rect = Rect::EMPTY;
            self.dismiss_btn_rect = Rect::EMPTY;
        }

        // Content viewport (blitted from browser-content's lent pixel Frame).
        let vp_h = area.bottom().saturating_sub(next_y).max(0) as u32;
        self.viewport_rect = Rect::new(area.x, next_y, area.w, vp_h);
        if let Some(ref bridge) = self.tab {
            let copy_w = bridge.width.min(self.viewport_rect.w) as usize;
            let copy_h = bridge.height.min(self.viewport_rect.h) as usize;
            let src_stride = bridge.width as usize;
            let mem = bridge.pixels.shared();
            let mut row = vec![0u8; copy_w * 4];
            for y in 0..copy_h {
                mem.read_bytes(y * src_stride * 4, &mut row);
                let dst_y = (self.viewport_rect.y as usize) + y;
                let dst_row = dst_y * (ctx.canvas.stride as usize) + (self.viewport_rect.x as usize);
                for x in 0..copy_w {
                    let b = x * 4;
                    let px = u32::from_le_bytes([row[b], row[b + 1], row[b + 2], row[b + 3]]);
                    if let Some(slot) = ctx.canvas.pixels.get_mut(dst_row + x) {
                        *slot = px;
                    }
                }
            }
        } else {
            ctx.canvas.fill_rect(self.viewport_rect, th.surface_primary);
            let mut c = ctx.canvas.with_clip(self.viewport_rect.inset(16));
            let max_w = self.viewport_rect.w.saturating_sub(48);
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
                &self.page_title,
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
                &self.status_line,
            );
        }

        // Right-click context menu overlay (clipped cleanly to each row).
        if let Some(ref menu) = self.context_menu {
            let r = menu.rect(area);
            fill_rounded_rect(&mut ctx.canvas, Rect::new(r.x + 2, r.y + 4, r.w, r.h), 10.0, Color::rgba(0, 0, 0, 56));
            fill_rounded_rect(&mut ctx.canvas, r, 10.0, th.surface_elevated);
            stroke_rounded_rect(&mut ctx.canvas, r, 10.0, 1.0, th.divider_hairline);
            for (idx, item) in menu.items.iter().enumerate() {
                let ir = menu.item_rect(area, idx);
                let is_hov = menu.hovered == Some(idx);
                if is_hov {
                    fill_rounded_rect(&mut ctx.canvas, ir, 6.0, th.accent_primary);
                }
                let fg = if is_hov { Color::rgb(255, 255, 255) } else { th.text_primary };
                let mut c = ctx.canvas.with_clip(ir.inset(2));
                draw_text_truncated(
                    &mut c,
                    ctx.atlas,
                    ir.x + 10,
                    ir.y + 7,
                    ir.w.saturating_sub(20),
                    FontFamily::Sans,
                    12,
                    Weight::Medium,
                    fg,
                    item.label,
                );
            }
        }
    }

    fn on_event(&mut self, ev: UiEvent, ctx: &mut EventCtx<'_>) -> bool {
        match ev {
            UiEvent::PointerMove { x, y, mods } => {
                if let Some(ref mut menu) = self.context_menu {
                    let next = menu.hit_test(self.content_bounds, x, y);
                    if next != menu.hovered {
                        menu.hovered = next;
                        return true;
                    }
                    return false;
                }
                if self.viewport_rect.contains(x, y)
                    && let Some(ref mut bridge) = self.tab
                {
                    let local = UiEvent::PointerMove { x: x - self.viewport_rect.x, y: y - self.viewport_rect.y, mods };
                    let _ = bridge.events_tx.push(&local.encode());
                }
                false
            }
            UiEvent::PointerWheel { dx, dy, mods } => {
                if self.context_menu.is_some() {
                    self.context_menu = None;
                    return true;
                }
                if let Some(ref mut bridge) = self.tab {
                    let _ = bridge.events_tx.push(&UiEvent::PointerWheel { dx, dy, mods }.encode());
                    self.poll_tab(ctx);
                }
                false
            }
            UiEvent::PointerButton { button, pressed, x, y, mods } => {
                if button == BTN_RIGHT && pressed {
                    self.open_context_menu(x, y);
                    return true;
                }
                if button == BTN_LEFT && pressed {
                    if let Some(ref menu) = self.context_menu {
                        if let Some(idx) = menu.hit_test(self.content_bounds, x, y) {
                            let action = menu.items[idx].action;
                            self.execute_context_action(action, ctx);
                            return true;
                        }
                        self.context_menu = None;
                        return true;
                    }
                    if self.back_rect.contains(x, y) {
                        self.go_back(ctx);
                        return true;
                    }
                    if self.fwd_rect.contains(x, y) {
                        self.go_forward(ctx);
                        return true;
                    }
                    if self.home_rect.contains(x, y) {
                        self.url_input = self.home_url.clone();
                        self.url_focused = false;
                        self.navigate_current(ctx);
                        return true;
                    }
                    if self.reload_rect.contains(x, y) {
                        self.url_focused = false;
                        self.navigate_current(ctx);
                        return true;
                    }
                    if self.url_rect.contains(x, y) {
                        if !self.url_focused {
                            self.url_focused = true;
                            self.url_selected = true;
                        } else {
                            self.url_selected = !self.url_selected;
                        }
                        return true;
                    }
                    if self.go_rect.contains(x, y) {
                        self.url_focused = false;
                        self.navigate_current(ctx);
                        return true;
                    }
                    if !self.save_btn_rect.is_empty() && self.save_btn_rect.contains(x, y) {
                        self.confirm_download();
                        return true;
                    }
                    if !self.dismiss_btn_rect.is_empty() && self.dismiss_btn_rect.contains(x, y) {
                        self.pending_download_id = 0;
                        self.pending_download_name.clear();
                        self.status_line = String::from("Download dismissed");
                        return true;
                    }
                }
                if self.viewport_rect.contains(x, y) {
                    if pressed {
                        self.url_focused = false;
                        self.url_selected = false;
                    }
                    if let Some(ref mut bridge) = self.tab {
                        let local =
                            UiEvent::PointerButton { button, pressed, x: x - self.viewport_rect.x, y: y - self.viewport_rect.y, mods };
                        let _ = bridge.events_tx.push(&local.encode());
                        self.poll_tab(ctx);
                    }
                    return true;
                }
                false
            }
            UiEvent::Key { pressed, ch, usage, mods } => {
                if pressed && usage == 0x29 && self.context_menu.is_some() {
                    self.context_menu = None;
                    return true;
                }
                let ctrl = (mods & MOD_CTRL) != 0;
                let alt = (mods & MOD_ALT) != 0;
                // Alt+Left / Alt+Right navigate history Back / Forward.
                if pressed && alt && usage == HID_KEY_LEFT {
                    self.go_back(ctx);
                    return true;
                }
                if pressed && alt && usage == HID_KEY_RIGHT {
                    self.go_forward(ctx);
                    return true;
                }
                // Ctrl+L focuses & selects all in the address bar.
                if pressed && ctrl && usage == HID_KEY_L {
                    self.context_menu = None;
                    self.url_focused = true;
                    self.url_selected = true;
                    return true;
                }
                // Ctrl+R reloads current page.
                if pressed && ctrl && usage == HID_KEY_R {
                    self.url_focused = false;
                    self.navigate_current(ctx);
                    return true;
                }
                if self.url_focused {
                    if !pressed {
                        return false;
                    }
                    if ctrl {
                        match usage {
                            HID_KEY_A => {
                                self.url_selected = true;
                                return true;
                            }
                            HID_KEY_C => {
                                self.clipboard = self.url_input.clone();
                                self.status_line = String::from("Copied URL to clipboard");
                                return true;
                            }
                            HID_KEY_X => {
                                self.clipboard = self.url_input.clone();
                                self.url_input.clear();
                                self.url_selected = false;
                                return true;
                            }
                            HID_KEY_V => {
                                if !self.clipboard.is_empty() {
                                    if self.url_selected {
                                        self.url_input.clear();
                                        self.url_selected = false;
                                    }
                                    self.url_input.push_str(&self.clipboard);
                                    if self.url_input.len() > 1024 {
                                        self.url_input.truncate(1024);
                                    }
                                }
                                return true;
                            }
                            _ => return false,
                        }
                    }
                    if usage == 0x29 {
                        self.url_focused = false;
                        self.url_selected = false;
                    } else if usage == 0x2A || ch == 0x08 || ch == 0x7F {
                        if self.url_selected {
                            self.url_input.clear();
                            self.url_selected = false;
                        } else {
                            self.url_input.pop();
                        }
                    } else if usage == 0x28 || ch == '\r' as u32 || ch == '\n' as u32 {
                        self.url_focused = false;
                        self.navigate_current(ctx);
                    } else if let Some(c) = char::from_u32(ch)
                        && !c.is_control()
                        && self.url_input.len() < 1024
                    {
                        if self.url_selected {
                            self.url_input.clear();
                            self.url_selected = false;
                        }
                        self.url_input.push(c);
                    }
                    return true;
                }
                if let Some(ref mut bridge) = self.tab {
                    let _ = bridge.events_tx.push(&ev.encode());
                    self.poll_tab(ctx);
                    return true;
                }
                false
            }
            UiEvent::Configure { width, height, .. } => {
                let bar_h = URL_BAR_HEIGHT + if self.pending_download_id != 0 { BANNER_HEIGHT } else { 0 };
                let vp_h = height.saturating_sub(silica_sdk::DEFAULT_HEADER_HEIGHT + bar_h).max(160);
                if let Some(ref mut bridge) = self.tab {
                    bridge.resize(width, vp_h);
                    self.poll_tab(ctx);
                }
                true
            }
            UiEvent::Theme { dark } => {
                if let Some(ref mut bridge) = self.tab {
                    let _ = bridge.events_tx.push(&UiEvent::Theme { dark }.encode());
                    self.poll_tab(ctx);
                }
                true
            }
            _ => false,
        }
    }

    fn on_signal(&mut self, bits: u64, ctx: &mut EventCtx<'_>) -> bool {
        if bits & SIG_TAB_WAKE != 0 {
            self.poll_tab(ctx);
            return true;
        }
        false
    }

    fn build_a11y(&mut self, tree: &mut A11yTree, window_id: u32) {
        self.a11y_url_id = tree.push(
            A11yNode::new(window_id, Role::TextInput, "Address bar", self.url_input.clone(), self.url_rect)
                .with_actions(ACTION_FOCUS | ACTION_ACTIVATE),
        );
        self.a11y_go_id =
            tree.push(A11yNode::new(window_id, Role::Button, "Go", String::new(), self.go_rect).with_actions(ACTION_ACTIVATE));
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
        tree.push(A11yNode::new(window_id, Role::Panel, self.page_title.clone(), self.status_line.clone(), self.viewport_rect));
    }

    fn on_a11y_action(&mut self, node: u32, action: A11yAction, ctx: &mut EventCtx<'_>) -> bool {
        if node == self.a11y_url_id {
            self.url_focused = true;
            return true;
        }
        if node == self.a11y_go_id && action == A11yAction::Activate {
            self.navigate_current(ctx);
            return true;
        }
        if node == self.a11y_save_id && node != 0 && action == A11yAction::Activate {
            self.confirm_download();
            return true;
        }
        if node == self.a11y_dismiss_id && node != 0 && action == A11yAction::Activate {
            self.pending_download_id = 0;
            self.pending_download_name.clear();
            return true;
        }
        false
    }
}

/// Stream a confirmed download from `browser-net` (`download` scope) into a lent
/// `Frame`, then persist it atomically (`create_file` -> `write` -> `sync` ->
/// `rename` -> `sync`) inside the user's granted `Downloads` directory.
fn stream_and_save_atomic(
    net: &mut net_proto::Client<Channel, Handle>,
    dir: &mut dir_proto::Client<Channel, Handle>,
    req_id: u32,
    final_name: &str,
) -> Result<usize, &'static str> {
    let xfer = SharedMemory::new(DOWNLOAD_FRAME_BITS).map_err(|_| "no memory for download frame")?;
    let mut payload = Vec::new();
    let mut offset = 0u64;
    let frame_len = xfer.shared().len() as u32;
    loop {
        let lent_frame = derive_handle(xfer.frame(), RW, 0).ok_or("no cap slot")?;
        let rep = net.read_download(req_id, lent_frame, offset, frame_len).map_err(|_| "read_download failed")?;
        let n = rep.read as usize;
        if n > 0 {
            let mut chunk = vec![0u8; n];
            xfer.shared().read_bytes(0, &mut chunk);
            payload.extend_from_slice(&chunk);
            offset = offset.saturating_add(n as u64);
        }
        if rep.done || n == 0 {
            break;
        }
    }

    let tmp_name = sanitize_filename(&format!("{final_name}.part"));
    let _ = dir.unlink(&tmp_name);
    let created = dir.create_file(&tmp_name).map_err(|_| "create temp file failed")?;
    let mut file = file_proto::Client::<Channel, Handle>::from(Channel::owned_within(created.file, DEFAULT_CALL_LIMIT_NS));
    let mut written = 0usize;
    while written < payload.len() {
        let end = (written + FILE_WRITE_CHUNK).min(payload.len());
        file.write(written as u64, &payload[written..end]).map_err(|_| "file write failed")?;
        written = end;
    }
    file.sync().map_err(|_| "file sync failed")?;
    drop(file);

    let _ = dir.unlink(final_name);
    dir.rename(&tmp_name, final_name).map_err(|_| "atomic rename failed")?;
    dir.sync().map_err(|_| "directory sync failed")?;
    Ok(payload.len())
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
    let cfg = WindowConfig::new("Silica Browser", DEFAULT_WIN_W, DEFAULT_WIN_H).with_app_id("browser").with_badge("Isolated", false);
    run_app_with_config(cfg, info, BrowserShell::new())
}
