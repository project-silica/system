//! Isolated per-origin browser content renderer (`browser-content`, serving
//! `silica.browser.Tab` v2).
//!
//! Capability grants (`slots::FIRST_GRANT + n`):
//! - `0`: own `silica.browser.Tab` endpoint
//! - `1`: `silica.browser.Net:fetch` (ONLY `fetch` scope! ZERO filesystem,
//!   ZERO direct TCP/DNS, ZERO device, ZERO download/admin capabilities!)
//!
//! Renders HTML5 + inline CSS into `browser-shell`'s lent pixel `Frame`,
//! consumes `UiEvent`s from the lent 4 KiB event ring, exports semantic
//! `TabA11yNode` trees, and runs with strictly zero idle wakeups (`Wait::Forever`).
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use silica_browser::html::{Block, Document, LayoutResult, render_document};
use silica_browser::origin::Url;
use silica_idl_rt::{Array, CallError, CapList, Header, Status, encode_error_reply, refusal, status_reply};
use silica_protocols::browser::net::{self as net_proto, Error as NetError, HeaderPair};
use silica_protocols::browser::tab::{
    self as tab_proto, A11yPerformReply, A11ySnapshotReply, A11ySnapshotRequest, AttachReply, ClearDownloadReply, ClipboardPullReply,
    ClipboardPushReply, Error as TabError, GoBackReply, GoForwardReply, NavigateReply, PollFrameReply, ReloadReply, ResizeReply, StopReply,
    TabA11yNode, UiStateReply,
};
use silica_protocols::ui::a11y::Action as A11yAction;
use silica_protocols::ui::events::{RECORD_SIZE, UiEvent};
use silica_rt::ipc::{Channel, Handle, Listener, free_slot, release_slot};
use silica_rt::mem::{self, Lent, OwnedObject};
use silica_rt::ring;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{ProcessInfo, slots};
use silica_ui::font::GlyphAtlas;
use silica_ui::gamma::Canvas;
use silica_ui::tokens::{ThemeKind, theme};

silica_rt::main!(main);

const ENDPOINT: Cap = Cap(slots::FIRST_GRANT);
const NET_FETCH_CAP: Cap = Cap(slots::FIRST_GRANT + 1);

const MAX_WIDTH: u32 = 1920;
const MAX_HEIGHT: u32 = 1200;
const UI_EVENT_RING_CAP: u32 = 128;
const MAX_DOC_BODY_BYTES: usize = 512 * 1024;
const NET_CALL_LIMIT_NS: u64 = 5_000_000_000;
const RW: Rights = Rights(Rights::READ.0 | Rights::WRITE.0);

struct ActiveFetch {
    req_id: u32,
    target_url: Url,
    body: Vec<u8>,
}

struct AttachedSurface {
    pixels_lent: Lent,
    _pixels_handle: Handle,
    _events_lent: Lent,
    _events_handle: Handle,
    events: ring::Consumer<RECORD_SIZE>,
    wake: Handle,
    width: u32,
    height: u32,
    render_buf: Vec<u32>,
}

struct ContentTab {
    net: net_proto::Client<Channel, Handle>,
    net_note: OwnedObject,
    surface: Option<AttachedSurface>,
    doc: Document,
    layout: LayoutResult,
    atlas: GlyphAtlas,
    theme_kind: ThemeKind,
    current_url: Option<Url>,
    url_text: String,
    title: String,
    loading: bool,
    tls_verified: bool,
    dirty: bool,
    pending_download_id: u32,
    pending_download_name: String,
    in_flight: Option<ActiveFetch>,
    history: Vec<String>,
    history_idx: usize,
    navigating_history: bool,
    error_text: String,
    clipboard: String,
}

impl ContentTab {
    fn new(net_note: OwnedObject) -> Self {
        Self {
            net: net_proto::Client::from(Channel::within(NET_FETCH_CAP, NET_CALL_LIMIT_NS)),
            net_note,
            surface: None,
            doc: Document::parse(
                "<html><head><title>New Tab</title></head><body><h1>Silica Isolated Tab</h1><p>Zero ambient authority.</p></body></html>",
            ),
            layout: LayoutResult::default(),
            atlas: GlyphAtlas::with_capacity(192),
            theme_kind: ThemeKind::DaylightQuartz,
            current_url: None,
            url_text: String::new(),
            title: String::from("New Tab"),
            loading: false,
            tls_verified: false,
            dirty: false,
            pending_download_id: 0,
            pending_download_name: String::new(),
            in_flight: None,
            history: Vec::new(),
            history_idx: 0,
            navigating_history: false,
            error_text: String::new(),
            clipboard: String::new(),
        }
    }

    fn record_history(&mut self, url: &str) {
        if url.is_empty() || self.history.get(self.history_idx).is_some_and(|cur| cur == url) {
            return;
        }
        if !self.history.is_empty() && self.history_idx + 1 < self.history.len() {
            self.history.truncate(self.history_idx + 1);
        }
        self.history.push(String::from(url));
        if self.history.len() > 64 {
            self.history.remove(0);
        }
        self.history_idx = self.history.len().saturating_sub(1);
    }

    fn signal_wake(&self) {
        if let Some(ref s) = self.surface {
            let _ = sys::signal(s.wake.cap());
        }
    }

    fn rerender(&mut self) {
        let Some(ref mut s) = self.surface else {
            return;
        };
        let th = theme(self.theme_kind);
        let mut canvas = Canvas::new(&mut s.render_buf, s.width, s.height, s.width);
        self.layout = render_document(&self.doc, &mut canvas, &mut self.atlas, th);

        // Copy rendered BGRA8888 rows into browser-shell's lent pixel Frame.
        let mem = s.pixels_lent.region();
        let row_px = s.width as usize;
        let mut row_bytes = vec![0u8; row_px * 4];
        for y in 0..(s.height as usize) {
            let start = y * row_px;
            for (i, &px) in s.render_buf[start..start + row_px].iter().enumerate() {
                let le = px.to_le_bytes();
                let o = i * 4;
                row_bytes[o] = le[0];
                row_bytes[o + 1] = le[1];
                row_bytes[o + 2] = le[2];
                row_bytes[o + 3] = le[3];
            }
            mem.write_bytes(y * row_px * 4, &row_bytes);
        }
        self.dirty = true;
    }

    fn start_fetch(&mut self, method: &str, url: Url, content_type: Option<&str>, body: &[u8]) -> Result<(), TabError> {
        if let Some(prev) = self.in_flight.take() {
            let _ = self.net.fetch_cancel(prev.req_id);
        }

        let ready = derive_handle(self.net_note.cap(), Rights::WRITE, 1).ok_or(TabError::LoadFailed)?;
        let origin_str = self.current_url.as_ref().map_or_else(|| url.origin().canonical(), |u| u.origin().canonical());
        let target_str = url.to_canonical_string();
        let mut hdrs = Vec::new();
        if let Some(ct) = content_type {
            hdrs.push(HeaderPair { name: "Content-Type", value: ct });
        }

        let rep = self.net.fetch_start(&origin_str, method, &target_str, Array::new(&hdrs), body, ready).map_err(|e| match e {
            CallError::Error(NetError::Invalid | NetError::Denied) => TabError::Invalid,
            _ => TabError::LoadFailed,
        })?;

        self.in_flight = Some(ActiveFetch { req_id: rep.req_id, target_url: url, body: Vec::new() });
        self.loading = true;
        self.error_text.clear();
        self.pending_download_id = 0;
        self.pending_download_name.clear();
        Ok(())
    }

    fn poll_network(&mut self) {
        let Some(req_id) = self.in_flight.as_ref().map(|f| f.req_id) else {
            return;
        };

        loop {
            match self.net.fetch_poll(req_id) {
                Err(CallError::Error(NetError::WouldBlock)) => break,
                Err(e) => {
                    let msg = match e {
                        CallError::Error(NetError::TlsFailed) => "TLS 1.3 verification failed",
                        CallError::Error(NetError::DnsFailed) => "DNS lookup failed",
                        CallError::Error(NetError::ConnectFailed) => "Connection failed",
                        CallError::Error(NetError::Denied) => "Blocked by origin policy",
                        _ => "Network load failed",
                    };
                    self.in_flight = None;
                    self.loading = false;
                    self.tls_verified = false;
                    self.navigating_history = false;
                    self.error_text = String::from(msg);
                    self.doc = Document::parse(&format!(
                        "<html><head><title>Load Error</title></head><body><h1>Load Error</h1><p>{msg}</p></body></html>"
                    ));
                    self.title = String::from("Load Error");
                    self.rerender();
                    self.signal_wake();
                    break;
                }
                Ok(rep) => {
                    if rep.is_download {
                        self.pending_download_id = req_id;
                        self.pending_download_name = String::from(rep.suggested_filename);
                        self.tls_verified = rep.tls_verified;
                        self.in_flight = None;
                        self.loading = false;
                        self.dirty = true;
                        self.signal_wake();
                        break;
                    }

                    if let Some(ref mut f) = self.in_flight {
                        let rem = MAX_DOC_BODY_BYTES.saturating_sub(f.body.len());
                        let take = rep.body_chunk.len().min(rem);
                        f.body.extend_from_slice(&rep.body_chunk[..take]);
                    }

                    if rep.done {
                        let tls_ok = rep.tls_verified;
                        if let Some(finished) = self.in_flight.take() {
                            let html = String::from_utf8_lossy(&finished.body);
                            let doc = Document::parse(&html);
                            self.title = if doc.title.is_empty() { finished.target_url.host.clone() } else { doc.title.clone() };
                            let canonical = finished.target_url.to_canonical_string();
                            self.url_text = canonical.clone();
                            self.current_url = Some(finished.target_url);
                            if !self.navigating_history {
                                self.record_history(&canonical);
                            }
                            self.navigating_history = false;
                            self.error_text.clear();
                            self.doc = doc;
                            self.tls_verified = tls_ok;
                            self.loading = false;
                            self.rerender();
                            self.signal_wake();
                        }
                        break;
                    }
                }
            }
        }
    }

    fn drain_ui_events(&mut self) {
        let mut events_batch = Vec::new();
        if let Some(ref mut s) = self.surface {
            while let Ok(Some(raw)) = s.events.pop() {
                if let Some(ev) = UiEvent::decode(&raw) {
                    events_batch.push(ev);
                }
            }
            let _ = s.events.sleep();
        }

        let mut changed = false;
        let mut submit_action: Option<(Option<usize>, Option<String>)> = None;

        for ev in events_batch {
            match ev {
                UiEvent::Key { pressed: true, ch, usage, .. } => {
                    if usage == 0x2A || ch == 0x08 || ch == 0x7F {
                        changed |= self.doc.type_char('\x08');
                    } else if usage == 0x28 || ch == '\r' as u32 || ch == '\n' as u32 {
                        let form_idx = self.doc.focused_block.and_then(|idx| match self.doc.blocks.get(idx) {
                            Some(Block::FormField { form_idx, .. }) => *form_idx,
                            _ => None,
                        });
                        submit_action = Some((form_idx, None));
                    } else if let Some(c) = char::from_u32(ch)
                        && ch != 0
                    {
                        changed |= self.doc.type_char(c);
                    }
                }
                UiEvent::PointerButton { button: 1, pressed: true, x, y, .. } => {
                    if let Some(hit) = self.layout.hits.iter().find(|h| h.rect.contains(x, y)).copied() {
                        match self.doc.blocks.get(hit.block_index) {
                            Some(Block::FormField { .. }) => {
                                changed |= self.doc.focus_field(hit.block_index);
                            }
                            Some(Block::Link { href, .. }) => {
                                submit_action = Some((None, Some(href.clone())));
                            }
                            Some(Block::SubmitButton { form_idx, .. }) => {
                                submit_action = Some((*form_idx, None));
                            }
                            _ => {}
                        }
                    }
                }
                UiEvent::Theme { dark } => {
                    let next = if dark { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz };
                    if self.theme_kind != next {
                        self.theme_kind = next;
                        changed = true;
                    }
                }
                _ => {}
            }
        }

        if changed {
            self.rerender();
        }
        if let Some((form_idx, link_href)) = submit_action {
            if let Some(href) = link_href {
                if let Some(base) = self.current_url.as_ref()
                    && let Ok(target) = base.resolve(&href)
                {
                    let _ = self.start_fetch("GET", target, None, &[]);
                }
            } else if let Some(base) = self.current_url.clone()
                && let Some(sub) = self.doc.build_form_submission(form_idx, &base)
                && let Ok(target) = Url::parse(&sub.url)
            {
                let _ = self.start_fetch(&sub.method, target, sub.content_type, &sub.body);
            }
        }
    }

    fn handle_a11y_snapshot(&mut self, start_index: u32, reply: &mut [u8], reply_caps: &mut CapList<Handle>) -> usize {
        self.drain_ui_events();
        let total = self.layout.a11y.len() as u32;
        let start = start_index as usize;
        let mut wire_nodes: Vec<TabA11yNode<'_>> = Vec::new();
        let mut budget = 0usize;
        if start < self.layout.a11y.len() {
            for node in &self.layout.a11y[start..] {
                let est = 44 + node.name.len() + node.value.len();
                if !wire_nodes.is_empty() && budget + est > 3200 {
                    break;
                }
                budget += est;
                wire_nodes.push(node.to_wire());
            }
        }
        let rep = A11ySnapshotReply { nodes: Array::new(&wire_nodes), total };
        rep.encode_message(reply, reply_caps)
            .unwrap_or_else(|_| status_reply(reply, reply_caps, A11ySnapshotRequest::ORDINAL, tab_proto::VERSION, Status::ReplyTooLarge))
    }
}

impl tab_proto::Server<Handle> for ContentTab {
    fn attach(&mut self, pixels: Handle, width: u32, height: u32, events: Handle, wake: Handle) -> Result<AttachReply, TabError> {
        if width == 0 || height == 0 || width > MAX_WIDTH || height > MAX_HEIGHT {
            return Err(TabError::Invalid);
        }
        let need_bytes = (width as usize).checked_mul(height as usize).and_then(|p| p.checked_mul(4)).ok_or(TabError::Invalid)?;

        let px_info = sys::inspect_slot(slots::SPACE, pixels.cap().0).ok().flatten().ok_or(TabError::Invalid)?;
        if px_info.ty != ObjectType::Frame || (1usize << px_info.bits) < need_bytes {
            return Err(TabError::Invalid);
        }
        let ev_info = sys::inspect_slot(slots::SPACE, events.cap().0).ok().flatten().ok_or(TabError::Invalid)?;
        if ev_info.ty != ObjectType::Frame || ev_info.bits < 12 {
            return Err(TabError::Invalid);
        }

        // Drop previous surface first (release-before-grow).
        self.surface = None;
        let _ = mem::trim();

        let pixels_lent = Lent::map(pixels.cap(), px_info.bits, RW).map_err(|_| TabError::Invalid)?;
        let events_lent = Lent::map(events.cap(), ev_info.bits, RW).map_err(|_| TabError::Invalid)?;
        let mut events_consumer = ring::Consumer::<RECORD_SIZE>::new(events_lent.region(), UI_EVENT_RING_CAP).ok_or(TabError::Invalid)?;
        let _ = events_consumer.sleep();

        let mut render_buf = Vec::new();
        render_buf.try_reserve_exact((width as usize) * (height as usize)).map_err(|_| TabError::Invalid)?;
        render_buf.resize((width as usize) * (height as usize), 0u32);

        self.surface = Some(AttachedSurface {
            pixels_lent,
            _pixels_handle: pixels,
            _events_lent: events_lent,
            _events_handle: events,
            events: events_consumer,
            wake,
            width,
            height,
            render_buf,
        });
        self.rerender();
        self.signal_wake();
        Ok(AttachReply {})
    }

    fn navigate<'a>(&'a mut self, url: &'a str) -> Result<NavigateReply, TabError> {
        if self.surface.is_none() {
            return Err(TabError::NotAttached);
        }
        if url.eq_ignore_ascii_case("about:blank") {
            if let Some(prev) = self.in_flight.take() {
                let _ = self.net.fetch_cancel(prev.req_id);
            }
            self.current_url = None;
            self.url_text = String::from("about:blank");
            self.title = String::from("about:blank");
            self.loading = false;
            self.tls_verified = false;
            self.error_text.clear();
            self.doc = Document::parse("<html><head><title>about:blank</title></head><body></body></html>");
            if !self.navigating_history {
                self.record_history("about:blank");
            }
            self.navigating_history = false;
            self.rerender();
            self.signal_wake();
            return Ok(NavigateReply {});
        }
        let parsed = Url::parse(url).map_err(|_| TabError::Invalid)?;
        self.navigating_history = false;
        self.start_fetch("GET", parsed, None, &[])?;
        Ok(NavigateReply {})
    }

    fn resize(&mut self, pixels: Handle, width: u32, height: u32) -> Result<ResizeReply, TabError> {
        if width == 0 || height == 0 || width > MAX_WIDTH || height > MAX_HEIGHT {
            return Err(TabError::Invalid);
        }
        let need_bytes = (width as usize).checked_mul(height as usize).and_then(|p| p.checked_mul(4)).ok_or(TabError::Invalid)?;
        let px_info = sys::inspect_slot(slots::SPACE, pixels.cap().0).ok().flatten().ok_or(TabError::Invalid)?;
        if px_info.ty != ObjectType::Frame || (1usize << px_info.bits) < need_bytes {
            return Err(TabError::Invalid);
        }

        // Release-before-grow: take existing surface, drop old render_buf + old pixel Frame first!
        let old = self.surface.take().ok_or(TabError::NotAttached)?;
        let (_events_lent, _events_handle, events, wake) = (old._events_lent, old._events_handle, old.events, old.wake);
        drop(old.render_buf);
        drop(old.pixels_lent);
        drop(old._pixels_handle);
        let _ = mem::trim();

        let pixels_lent = Lent::map(pixels.cap(), px_info.bits, RW).map_err(|_| TabError::Invalid)?;
        let mut render_buf = Vec::new();
        render_buf.try_reserve_exact((width as usize) * (height as usize)).map_err(|_| TabError::Invalid)?;
        render_buf.resize((width as usize) * (height as usize), 0u32);

        self.surface = Some(AttachedSurface {
            pixels_lent,
            _pixels_handle: pixels,
            _events_lent,
            _events_handle,
            events,
            wake,
            width,
            height,
            render_buf,
        });
        self.rerender();
        self.signal_wake();
        Ok(ResizeReply {})
    }

    fn poll_frame<'a>(&'a mut self) -> Result<PollFrameReply<'a>, TabError> {
        if self.surface.is_none() {
            return Err(TabError::NotAttached);
        }
        self.drain_ui_events();
        let (w, h) = self.surface.as_ref().map_or((0, 0), |s| (s.width, s.height));
        let dirty = self.dirty;
        self.dirty = false;
        Ok(PollFrameReply {
            dirty,
            title: self.title.as_str(),
            url: self.url_text.as_str(),
            loading: self.loading,
            tls_verified: self.tls_verified,
            damage_x: 0,
            damage_y: 0,
            damage_w: if dirty { w } else { 0 },
            damage_h: if dirty { h } else { 0 },
            pending_download_id: self.pending_download_id,
            pending_download_name: self.pending_download_name.as_str(),
        })
    }

    fn a11y_snapshot<'a>(&'a mut self, _start_index: u32) -> Result<A11ySnapshotReply<'a>, TabError> {
        // Handled directly in dispatch loop for dynamic wire slice construction.
        Err(TabError::NotAttached)
    }

    fn a11y_perform(&mut self, node_id: u32, action: u32) -> Result<A11yPerformReply, TabError> {
        if self.surface.is_none() {
            return Err(TabError::NotAttached);
        }
        self.drain_ui_events();
        let node = self.layout.a11y.iter().find(|n| n.id == node_id).cloned().ok_or(TabError::UnknownNode)?;
        let block_idx = node.block_index.ok_or(TabError::UnknownNode)?;

        let is_activate = action == A11yAction::Activate.raw();
        let is_focus = action == A11yAction::Focus.raw();
        if !is_activate && !is_focus {
            return Err(TabError::UnknownNode);
        }

        match self.doc.blocks.get(block_idx).cloned() {
            Some(Block::FormField { .. }) => {
                self.doc.focus_field(block_idx);
                self.rerender();
                self.signal_wake();
                Ok(A11yPerformReply {})
            }
            Some(Block::Link { href, .. }) if is_activate => {
                let base = self.current_url.clone().ok_or(TabError::LoadFailed)?;
                let target = base.resolve(&href).map_err(|_| TabError::Invalid)?;
                self.start_fetch("GET", target, None, &[])?;
                Ok(A11yPerformReply {})
            }
            Some(Block::SubmitButton { form_idx, .. }) if is_activate => {
                let base = self.current_url.clone().ok_or(TabError::LoadFailed)?;
                let sub = self.doc.build_form_submission(form_idx, &base).ok_or(TabError::Invalid)?;
                let target = Url::parse(&sub.url).map_err(|_| TabError::Invalid)?;
                self.start_fetch(&sub.method, target, sub.content_type, &sub.body)?;
                Ok(A11yPerformReply {})
            }
            _ => Err(TabError::UnknownNode),
        }
    }

    fn go_back(&mut self) -> Result<GoBackReply, TabError> {
        if self.surface.is_none() {
            return Err(TabError::NotAttached);
        }
        if self.history_idx > 0 {
            self.history_idx -= 1;
            let url = self.history[self.history_idx].clone();
            self.navigating_history = true;
            if url.eq_ignore_ascii_case("about:blank") {
                let _ = self.navigate("about:blank");
            } else if let Ok(parsed) = Url::parse(&url) {
                let _ = self.start_fetch("GET", parsed, None, &[]);
            }
        }
        Ok(GoBackReply {})
    }

    fn go_forward(&mut self) -> Result<GoForwardReply, TabError> {
        if self.surface.is_none() {
            return Err(TabError::NotAttached);
        }
        if self.history_idx + 1 < self.history.len() {
            self.history_idx += 1;
            let url = self.history[self.history_idx].clone();
            self.navigating_history = true;
            if url.eq_ignore_ascii_case("about:blank") {
                let _ = self.navigate("about:blank");
            } else if let Ok(parsed) = Url::parse(&url) {
                let _ = self.start_fetch("GET", parsed, None, &[]);
            }
        }
        Ok(GoForwardReply {})
    }

    fn reload(&mut self) -> Result<ReloadReply, TabError> {
        if self.surface.is_none() {
            return Err(TabError::NotAttached);
        }
        if let Some(url) = self.current_url.clone() {
            self.navigating_history = true;
            let _ = self.start_fetch("GET", url, None, &[]);
        } else if self.url_text.eq_ignore_ascii_case("about:blank") {
            self.rerender();
            self.signal_wake();
        }
        Ok(ReloadReply {})
    }

    fn stop(&mut self) -> Result<StopReply, TabError> {
        if self.surface.is_none() {
            return Err(TabError::NotAttached);
        }
        if let Some(prev) = self.in_flight.take() {
            let _ = self.net.fetch_cancel(prev.req_id);
        }
        self.loading = false;
        self.navigating_history = false;
        self.dirty = true;
        self.signal_wake();
        Ok(StopReply {})
    }

    fn clear_download(&mut self, download_id: u32) -> Result<ClearDownloadReply, TabError> {
        if self.surface.is_none() {
            return Err(TabError::NotAttached);
        }
        if download_id == 0 || self.pending_download_id == download_id {
            self.pending_download_id = 0;
            self.pending_download_name.clear();
        }
        Ok(ClearDownloadReply {})
    }

    fn ui_state<'a>(&'a mut self) -> Result<UiStateReply<'a>, TabError> {
        if self.surface.is_none() {
            return Err(TabError::NotAttached);
        }
        Ok(UiStateReply {
            cursor: 1, // Cursor::Default
            can_go_back: self.history_idx > 0,
            can_go_forward: self.history_idx + 1 < self.history.len(),
            error_text: self.error_text.as_str(),
        })
    }

    fn clipboard_push<'a>(&'a mut self, text: &'a str) -> Result<ClipboardPushReply, TabError> {
        if self.surface.is_none() {
            return Err(TabError::NotAttached);
        }
        let mut s = String::new();
        for ch in text.chars() {
            if s.len() + ch.len_utf8() > 4096 {
                break;
            }
            s.push(ch);
        }
        self.clipboard = s;
        Ok(ClipboardPushReply {})
    }

    fn clipboard_pull<'a>(&'a mut self) -> Result<ClipboardPullReply<'a>, TabError> {
        if self.surface.is_none() {
            return Err(TabError::NotAttached);
        }
        Ok(ClipboardPullReply { text: self.clipboard.as_str() })
    }
}

fn derive_handle(src: Cap, rights: Rights, badge: u64) -> Option<Handle> {
    let slot = free_slot()?;
    if sys::cap_derive(slots::SPACE, slot, src, rights, badge).is_err() {
        release_slot(slot);
        return None;
    }
    Some(Handle::new(Cap(slot)))
}

fn main(_info: &'static ProcessInfo) -> i64 {
    let Ok(net_note) = OwnedObject::new(ObjectType::Notification, 0) else {
        return -1;
    };
    let mut tab = ContentTab::new(net_note);
    let mut listener = Listener::new(ENDPOINT);

    loop {
        let note_cap = tab.net_note.cap();
        let msg = match listener.recv_listening(note_cap, Wait::Forever) {
            Ok(m) => m,
            Err(_) => return -3,
        };

        if msg.signals().is_some() {
            tab.poll_network();
            continue;
        }

        listener.answer(&msg, |request, caps, reply, reply_caps| {
            if let Ok(hdr) = Header::decode(request)
                && !hdr.reply
                && hdr.ordinal == A11ySnapshotRequest::ORDINAL
            {
                if tab.surface.is_none() {
                    return encode_error_reply(reply, reply_caps, A11ySnapshotRequest::ORDINAL, tab_proto::VERSION, &TabError::NotAttached)
                        .unwrap_or_else(|_| {
                            status_reply(reply, reply_caps, A11ySnapshotRequest::ORDINAL, tab_proto::VERSION, Status::ReplyTooLarge)
                        });
                }
                let req = match A11ySnapshotRequest::decode_message(request, caps) {
                    Ok(r) => r,
                    Err(e) => {
                        return status_reply(reply, reply_caps, A11ySnapshotRequest::ORDINAL, tab_proto::VERSION, refusal(e));
                    }
                };
                return tab.handle_a11y_snapshot(req.start_index, reply, reply_caps);
            }
            tab_proto::dispatch(&mut tab, request, caps, reply, reply_caps)
        });
    }
}
