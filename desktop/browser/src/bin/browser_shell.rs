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
use silica_protocols::ui::events::{RECORD_SIZE, UiEvent};
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_rt::mem::SharedMemory;
use silica_rt::ring;
use silica_rt::slots;
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_sdk::ui::a11y::{A11yNode, ACTION_ACTIVATE, ACTION_FOCUS, Role};
use silica_sdk::ui::draw::{fill_rounded_rect, stroke_rounded_rect};
use silica_sdk::ui::font::{FontFamily, Weight, draw_text};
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
const RW: Rights = Rights(Rights::READ.0 | Rights::WRITE.0);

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
    url_input: String,
    url_focused: bool,
    page_title: String,
    tls_verified: bool,
    status_line: String,
    pending_download_id: u32,
    pending_download_name: String,
    tab: Option<TabBridge>,
    net: Option<net_proto::Client<Channel, Handle>>,
    downloads_dir: Option<dir_proto::Client<Channel, Handle>>,
    // Cached hit rectangles for pointer interaction & A11y actions.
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
        let mut tab = inspect_endpoint(SLOT_BROWSER_TAB).and_then(|c| TabBridge::connect(c, 980, 560));
        let start_url = silica_rt::option("url").unwrap_or("https://app.silica.test:8443/login");
        if silica_rt::option("url").is_some()
            && let Some(ref mut bridge) = tab
        {
            let _ = bridge.tab.navigate(start_url);
        }
        Self {
            url_input: String::from(start_url),
            url_focused: false,
            page_title: String::from("Silica Browser"),
            tls_verified: false,
            status_line: String::from("Isolated renderer · zero ambient authority"),
            pending_download_id: 0,
            pending_download_name: String::new(),
            tab,
            net,
            downloads_dir,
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

    fn navigate_current(&mut self, ctx: &mut EventCtx<'_>) {
        let Ok(parsed) = Url::parse(self.url_input.trim()) else {
            self.status_line = String::from("Blocked invalid or disallowed URL scheme");
            ctx.set_badge("Blocked", false);
            return;
        };
        let canonical = parsed.to_canonical_string();
        self.url_input = canonical.clone();
        if let Some(ref mut bridge) = self.tab {
            match bridge.tab.navigate(&canonical) {
                Ok(_) => {
                    self.status_line = format!("Navigating to {}", parsed.host);
                    self.poll_tab(ctx);
                }
                Err(_) => {
                    self.status_line = String::from("Navigation failed");
                }
            }
        } else {
            self.status_line = format!("Ready ({}) — no attached tab renderer", parsed.host);
        }
    }

    fn poll_tab(&mut self, ctx: &mut EventCtx<'_>) {
        let Some(ref mut bridge) = self.tab else {
            return;
        };
        if let Ok(rep) = bridge.tab.poll_frame() {
            if !rep.title.is_empty() {
                self.page_title = String::from(rep.title);
            }
            if !rep.url.is_empty() {
                self.url_input = String::from(rep.url);
            }
            self.tls_verified = rep.tls_verified;
            if rep.tls_verified {
                ctx.set_badge("TLS 1.3 Verified", true);
            } else {
                ctx.set_badge("Isolated", false);
            }
            if rep.pending_download_id != 0 {
                self.pending_download_id = rep.pending_download_id;
                self.pending_download_name = sanitize_filename(rep.pending_download_name);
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
        let th = ctx.theme;

        // Top navigation toolbar (URL bar + TLS badge + Go button).
        let bar = Rect::new(area.x, area.y, area.w, URL_BAR_HEIGHT.min(area.h));
        ctx.canvas.fill_rect(bar, th.surface_elevated);
        ctx.canvas.fill_rect(Rect::new(bar.x, bar.bottom() - 1, bar.w, 1), th.divider_hairline);

        let badge_w = 132u32;
        let go_w = 64u32;
        let url_x = bar.x + 12 + badge_w as i32 + 10;
        let url_w = bar.w.saturating_sub(badge_w + go_w + 46).max(80);
        let pill = Rect::new(bar.x + 12, bar.y + 9, badge_w, 28);
        let (pill_bg, pill_fg, pill_text) = if self.tls_verified {
            (th.status_ok_tint, th.status_ok, "TLS 1.3 Verified")
        } else {
            (th.surface_primary, th.text_secondary, "Isolated Tab")
        };
        fill_rounded_rect(&mut ctx.canvas, pill, 6.0, pill_bg);
        draw_text(&mut ctx.canvas, ctx.atlas, pill.x + 10, pill.y + 7, FontFamily::Sans, 12, Weight::SemiBold, pill_fg, pill_text);

        self.url_rect = Rect::new(url_x, bar.y + 7, url_w, 32);
        fill_rounded_rect(&mut ctx.canvas, self.url_rect, 8.0, th.surface_primary);
        let border = if self.url_focused { th.accent_primary } else { th.divider_hairline };
        stroke_rounded_rect(&mut ctx.canvas, self.url_rect, 8.0, if self.url_focused { 2.0 } else { 1.0 }, border);
        draw_text(
            &mut ctx.canvas,
            ctx.atlas,
            self.url_rect.x + 10,
            self.url_rect.y + 8,
            FontFamily::Mono,
            12,
            Weight::Regular,
            th.text_primary,
            &self.url_input,
        );

        self.go_rect = Rect::new(self.url_rect.right() + 10, bar.y + 7, go_w, 32);
        fill_rounded_rect(&mut ctx.canvas, self.go_rect, 8.0, th.accent_primary);
        draw_text(
            &mut ctx.canvas,
            ctx.atlas,
            self.go_rect.x + 22,
            self.go_rect.y + 8,
            FontFamily::Sans,
            13,
            Weight::SemiBold,
            Color::rgb(255, 255, 255),
            "Go",
        );

        // Optional Download Confirmation banner.
        let mut next_y = bar.bottom();
        if self.pending_download_id != 0 {
            let banner = Rect::new(area.x, next_y, area.w, BANNER_HEIGHT);
            ctx.canvas.fill_rect(banner, th.status_ok_tint);
            ctx.canvas.fill_rect(Rect::new(banner.x, banner.bottom() - 1, banner.w, 1), th.divider_hairline);
            let prompt = format!("Download '{}' to Downloads?", self.pending_download_name);
            draw_text(
                &mut ctx.canvas,
                ctx.atlas,
                banner.x + 14,
                banner.y + 13,
                FontFamily::Sans,
                13,
                Weight::Medium,
                th.text_primary,
                &prompt,
            );

            self.dismiss_btn_rect = Rect::new(banner.right() - 88, banner.y + 7, 76, 28);
            self.save_btn_rect = Rect::new(self.dismiss_btn_rect.x - 148, banner.y + 7, 138, 28);
            fill_rounded_rect(&mut ctx.canvas, self.save_btn_rect, 6.0, th.status_ok);
            draw_text(
                &mut ctx.canvas,
                ctx.atlas,
                self.save_btn_rect.x + 12,
                self.save_btn_rect.y + 6,
                FontFamily::Sans,
                12,
                Weight::SemiBold,
                Color::rgb(255, 255, 255),
                "Save to Downloads",
            );
            fill_rounded_rect(&mut ctx.canvas, self.dismiss_btn_rect, 6.0, th.surface_elevated);
            draw_text(
                &mut ctx.canvas,
                ctx.atlas,
                self.dismiss_btn_rect.x + 14,
                self.dismiss_btn_rect.y + 6,
                FontFamily::Sans,
                12,
                Weight::Medium,
                th.text_primary,
                "Dismiss",
            );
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
            draw_text(
                &mut ctx.canvas,
                ctx.atlas,
                self.viewport_rect.x + 24,
                self.viewport_rect.y + 28,
                FontFamily::Sans,
                18,
                Weight::SemiBold,
                th.text_primary,
                &self.page_title,
            );
            draw_text(
                &mut ctx.canvas,
                ctx.atlas,
                self.viewport_rect.x + 24,
                self.viewport_rect.y + 58,
                FontFamily::Sans,
                13,
                Weight::Regular,
                th.text_secondary,
                &self.status_line,
            );
        }
    }

    fn on_event(&mut self, ev: UiEvent, ctx: &mut EventCtx<'_>) -> bool {
        match ev {
            UiEvent::PointerMove { x, y, mods } => {
                if self.viewport_rect.contains(x, y)
                    && let Some(ref mut bridge) = self.tab
                {
                    let local = UiEvent::PointerMove { x: x - self.viewport_rect.x, y: y - self.viewport_rect.y, mods };
                    let _ = bridge.events_tx.push(&local.encode());
                }
                false
            }
            UiEvent::PointerWheel { dx, dy, mods } => {
                if let Some(ref mut bridge) = self.tab {
                    let _ = bridge.events_tx.push(&UiEvent::PointerWheel { dx, dy, mods }.encode());
                    self.poll_tab(ctx);
                }
                false
            }
            UiEvent::PointerButton { button, pressed, x, y, mods } => {
                if button == 1 && pressed {
                    if self.url_rect.contains(x, y) {
                        self.url_focused = true;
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
                // Ctrl+L focuses & clears the address bar for quick navigation.
                if pressed && (mods & 0x01) != 0 && (ch == 'l' as u32 || ch == 'L' as u32 || usage == 0x0F) {
                    self.url_focused = true;
                    self.url_input.clear();
                    return true;
                }
                if self.url_focused {
                    if !pressed {
                        return false;
                    }
                    if usage == 0x29 {
                        self.url_focused = false;
                    } else if usage == 0x2A || ch == 0x08 || ch == 0x7F {
                        self.url_input.pop();
                    } else if usage == 0x28 || ch == '\r' as u32 || ch == '\n' as u32 {
                        self.url_focused = false;
                        self.navigate_current(ctx);
                    } else if let Some(c) = char::from_u32(ch)
                        && !c.is_control()
                        && self.url_input.len() < 1024
                    {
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
    let cfg = WindowConfig::new("Silica Browser", 980, 650).with_app_id("browser").with_badge("Isolated", false);
    run_app_with_config(cfg, info, BrowserShell::new())
}
