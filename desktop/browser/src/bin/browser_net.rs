//! Isolated browser network broker (`browser-net`, serving `silica.browser.Net` v2).
//!
//! Capability grants (`slots::FIRST_GRANT + n`):
//! - `0`: own `silica.browser.Net` endpoint
//! - `1`: `silica.net.Tcp` (`connect+dns`)
//! - `2`: read-only `ca-certs` `Frame` (DER or PEM Ed25519 trust anchors)
//! - `3`: optional `profile` directory capability
//!
//! Strictly enforces scopes via `dispatch_scoped`:
//! - `fetch`: `fetch_start`, `fetch_poll`, `fetch_cancel` (`browser-content`)
//! - `download`: `read_download` (`browser-shell` only)
//! - `admin`: `clear_origin` (`browser-shell` only)
//!
//! Runs full RFC 8446 TLS 1.3 (`silica_tls::ClientConn`) with explicit
//! `TrustAnchors`, origin-partitioned `CookieJar`, and zero idle wakeups.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use silica_browser::http::{HttpResponse, ResponseParser, encode_request};
use silica_browser::origin::{CookieJar, Origin, Scheme, Url, validate_header, validate_method};
use silica_idl_rt::{Array, Caller, CapList, Header, Status, encode_error_reply, refusal, status_reply};
use silica_net::dns::DnsResolver;
use silica_net::tcp::{Peer, Read, Stream, Tcp};
use silica_protocols::browser::net::{
    self as net_proto, ClearOriginReply, Error as NetError, FetchCancelReply, FetchFinalUrlReply, FetchPollReply, FetchPollRequest,
    FetchStartFrameReply, FetchStartReply, HeaderPair, ReadDownloadReply,
};
use silica_protocols::scope;
use silica_rt::ipc::{Handle, Listener};
use silica_rt::mem::{Lent, OwnedObject};
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{ProcessInfo, slots};
use silica_tls::x509::{TrustAnchors, parse_ipv4};
use silica_tls::{ClientConfig, ClientConn};

silica_rt::main!(main);

const ENDPOINT: Cap = Cap(slots::FIRST_GRANT);
const TCP_CAP: Cap = Cap(slots::FIRST_GRANT + 1);
const CA_CERTS_CAP: Cap = Cap(slots::FIRST_GRANT + 2);

const MAX_REQS: usize = 16;
const MAX_POLL_CHUNK: usize = 3072;
const SIG_DNS: u64 = 1 << 0;
const TCP_FIRST_BIT: u32 = 1;
const MILLI: u64 = 1_000_000;
const RW: Rights = Rights(Rights::READ.0 | Rights::WRITE.0);

/// Fallback Unix timestamp (2026-01-01T00:00:00Z) when no wall-clock page is mapped.
const FALLBACK_NOW_SECS: i64 = 1_767_225_600;

const _: () = {
    assert!(net_proto::scope::FETCH == scope::BROWSER_NET_FETCH);
    assert!(net_proto::scope::DOWNLOAD == scope::BROWSER_NET_DOWNLOAD);
    assert!(net_proto::scope::ADMIN == scope::BROWSER_NET_ADMIN);
};

#[allow(clippy::large_enum_variant)]
enum ReqState {
    PendingStart,
    ResolvingDns { query_id: u32 },
    Plain { stream: Stream, tx_pending: Vec<u8>, tx_off: usize, parser: ResponseParser },
    Tls { stream: Stream, tls: ClientConn, req_bytes: Vec<u8>, req_sent: bool, tx_pending: Vec<u8>, tx_off: usize, parser: ResponseParser },
    Done { resp: HttpResponse, body_sent: usize, headers_sent: bool, tls_verified: bool },
    DownloadHeld { resp: HttpResponse },
    Failed(NetError),
}

struct RequestSlot {
    id: u32,
    owner: u64,
    url: Url,
    final_url: String,
    method: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    ready: Handle,
    state: ReqState,
}

impl RequestSlot {
    fn signal_ready(&self) {
        let _ = sys::signal(self.ready.cap());
    }

    fn is_in_flight(&self) -> bool {
        matches!(self.state, ReqState::PendingStart | ReqState::ResolvingDns { .. } | ReqState::Plain { .. } | ReqState::Tls { .. })
    }
}

struct NetBroker {
    note: OwnedObject,
    tcp: Option<Tcp>,
    dns: Option<DnsResolver>,
    trust_anchors: TrustAnchors,
    cookies: CookieJar,
    reqs: Vec<RequestSlot>,
    next_id: u32,
    caller_owner: u64,
}

impl NetBroker {
    fn new(note: OwnedObject, trust_anchors: TrustAnchors) -> Self {
        let tcp = Tcp::on(TCP_CAP, 19, note.cap(), TCP_FIRST_BIT, 0).or_else(|_| Tcp::on(TCP_CAP, 18, note.cap(), TCP_FIRST_BIT, 0)).ok();
        let dns = DnsResolver::open_on(TCP_CAP, note.cap(), SIG_DNS).ok();
        Self { note, tcp, dns, trust_anchors, cookies: CookieJar::new(), reqs: Vec::with_capacity(MAX_REQS), next_id: 1, caller_owner: 0 }
    }

    fn ensure_network(&mut self) {
        if self.tcp.is_none() {
            self.tcp = Tcp::on(TCP_CAP, 19, self.note.cap(), TCP_FIRST_BIT, 0)
                .or_else(|_| Tcp::on(TCP_CAP, 18, self.note.cap(), TCP_FIRST_BIT, 0))
                .ok();
        }
        if self.dns.is_none() {
            self.dns = DnsResolver::open_on(TCP_CAP, self.note.cap(), SIG_DNS).ok();
        }
    }

    fn has_in_flight(&self) -> bool {
        self.reqs.iter().any(RequestSlot::is_in_flight)
    }

    fn has_pending_start(&self) -> bool {
        self.reqs.iter().any(|r| matches!(r.state, ReqState::PendingStart))
    }

    fn step_all(&mut self) {
        let mut idx = 0usize;
        while idx < self.reqs.len() {
            self.step_one(idx);
            idx += 1;
        }
    }

    fn step_one(&mut self, idx: usize) {
        let phase = match &self.reqs[idx].state {
            ReqState::PendingStart => 0,
            ReqState::ResolvingDns { .. } => 1,
            ReqState::Plain { .. } => 2,
            ReqState::Tls { .. } => 3,
            ReqState::Done { .. } | ReqState::DownloadHeld { .. } | ReqState::Failed(_) => return,
        };

        match phase {
            0 => self.start_request(idx),
            1 => self.step_dns(idx),
            2 => self.step_plain(idx),
            3 => self.step_tls(idx),
            _ => {}
        }
    }

    fn start_request(&mut self, idx: usize) {
        self.ensure_network();
        let host = self.reqs[idx].url.host.clone();
        if let Some(ip) = parse_ipv4(&host) {
            self.connect_ip(idx, u32::from_be_bytes(ip));
            return;
        }
        let Some(dns) = self.dns.as_mut() else {
            self.reqs[idx].state = ReqState::Failed(NetError::DnsFailed);
            self.reqs[idx].signal_ready();
            return;
        };
        match dns.query(&host) {
            Ok(query_id) => {
                self.reqs[idx].state = ReqState::ResolvingDns { query_id };
                self.step_dns(idx);
            }
            Err(_) => {
                self.reqs[idx].state = ReqState::Failed(NetError::DnsFailed);
                self.reqs[idx].signal_ready();
            }
        }
    }

    fn step_dns(&mut self, idx: usize) {
        let query_id = match self.reqs[idx].state {
            ReqState::ResolvingDns { query_id } => query_id,
            _ => return,
        };
        let Some(dns) = self.dns.as_mut() else {
            self.reqs[idx].state = ReqState::Failed(NetError::DnsFailed);
            self.reqs[idx].signal_ready();
            return;
        };
        match dns.poll(query_id) {
            Ok(None) => {}
            Ok(Some(resolved)) => {
                if let Some(&addr) = resolved.addrs().first() {
                    self.connect_ip(idx, addr);
                } else {
                    self.reqs[idx].state = ReqState::Failed(NetError::DnsFailed);
                    self.reqs[idx].signal_ready();
                }
            }
            Err(_) => {
                self.reqs[idx].state = ReqState::Failed(NetError::DnsFailed);
                self.reqs[idx].signal_ready();
            }
        }
    }

    fn connect_ip(&mut self, idx: usize, addr: u32) {
        let Some(tcp) = self.tcp.as_mut() else {
            self.reqs[idx].state = ReqState::Failed(NetError::ConnectFailed);
            self.reqs[idx].signal_ready();
            return;
        };
        let port = self.reqs[idx].url.port;
        let stream = match tcp.connect(Peer { address: addr, port }) {
            Ok(s) => s,
            Err(_) => {
                self.reqs[idx].state = ReqState::Failed(NetError::ConnectFailed);
                self.reqs[idx].signal_ready();
                return;
            }
        };

        let origin = self.reqs[idx].url.origin();
        let is_https = self.reqs[idx].url.scheme == Scheme::Https;
        let cookie_hdr = self.cookies.cookie_header(&origin, &self.reqs[idx].url.path, is_https);
        let req_bytes = encode_request(
            &self.reqs[idx].method,
            &self.reqs[idx].url,
            &self.reqs[idx].headers,
            cookie_hdr.as_deref(),
            &self.reqs[idx].body,
        );

        if is_https {
            let mut random = [0u8; 32];
            let mut ephemeral = [0u8; 32];
            silica_rt::random::fill(&mut random);
            silica_rt::random::fill(&mut ephemeral);

            let cfg = ClientConfig {
                server_name: self.reqs[idx].url.host.clone(),
                alpn: vec![b"http/1.1".to_vec()],
                trust_anchors: self.trust_anchors.clone(),
                now_secs: current_unix_secs(),
            };
            let mut tls = match ClientConn::new(cfg, random, ephemeral) {
                Ok(c) => c,
                Err(_) => {
                    if let Some(tcp) = self.tcp.as_mut() {
                        let _ = tcp.close(stream);
                    }
                    self.reqs[idx].state = ReqState::Failed(NetError::TlsFailed);
                    self.reqs[idx].signal_ready();
                    return;
                }
            };
            let tx_pending = tls.take_outgoing();
            self.reqs[idx].state =
                ReqState::Tls { stream, tls, req_bytes, req_sent: false, tx_pending, tx_off: 0, parser: ResponseParser::new() };
            self.step_tls(idx);
        } else {
            self.reqs[idx].state = ReqState::Plain { stream, tx_pending: req_bytes, tx_off: 0, parser: ResponseParser::new() };
            self.step_plain(idx);
        }
    }

    fn step_plain(&mut self, idx: usize) {
        let mut outcome: Option<Result<HttpResponse, NetError>> = None;
        if let ReqState::Plain { stream, tx_pending, tx_off, parser } = &mut self.reqs[idx].state {
            if flush_tx(stream, tx_pending, tx_off).is_err() {
                outcome = Some(Err(NetError::ConnectFailed));
            }
            if outcome.is_none() {
                let mut buf = [0u8; 2048];
                let mut eof = false;
                loop {
                    match stream.read(&mut buf) {
                        Ok(Read::Bytes(n)) if n > 0 => {
                            if parser.push(&buf[..n]).is_err() {
                                outcome = Some(Err(NetError::Protocol));
                                break;
                            }
                        }
                        Ok(Read::Bytes(_)) | Ok(Read::Empty) => break,
                        Ok(Read::Closed(_)) | Err(_) => {
                            eof = true;
                            break;
                        }
                    }
                }
                if outcome.is_none() {
                    match parser.try_finish(eof) {
                        Ok(Some(resp)) => outcome = Some(Ok(resp)),
                        Ok(None) => {
                            let _ = stream.sleep_read();
                            if *tx_off < tx_pending.len() {
                                let _ = stream.sleep_write();
                            }
                        }
                        Err(_) => outcome = Some(Err(NetError::Protocol)),
                    }
                }
            }
        }
        if let Some(res) = outcome {
            self.finish_request(idx, res, false);
        }
    }

    fn step_tls(&mut self, idx: usize) {
        let mut outcome: Option<Result<HttpResponse, NetError>> = None;
        if let ReqState::Tls { stream, tls, req_bytes, req_sent, tx_pending, tx_off, parser } = &mut self.reqs[idx].state {
            if flush_tx(stream, tx_pending, tx_off).is_err() {
                outcome = Some(Err(NetError::ConnectFailed));
            }
            if outcome.is_none() {
                let mut buf = [0u8; 2048];
                let mut tcp_eof = false;
                loop {
                    match stream.read(&mut buf) {
                        Ok(Read::Bytes(n)) if n > 0 => {
                            if tls.feed(&buf[..n]).is_err() {
                                outcome = Some(Err(NetError::TlsFailed));
                                break;
                            }
                            let out = tls.take_outgoing();
                            if !out.is_empty() {
                                append_tx(tx_pending, tx_off, &out);
                            }
                        }
                        Ok(Read::Bytes(_)) | Ok(Read::Empty) => break,
                        Ok(Read::Closed(_)) | Err(_) => {
                            tcp_eof = true;
                            break;
                        }
                    }
                }

                if outcome.is_none() && tls.is_handshake_complete() && !*req_sent {
                    if tls.write_app_data(req_bytes).is_err() {
                        outcome = Some(Err(NetError::TlsFailed));
                    } else {
                        *req_sent = true;
                        let out = tls.take_outgoing();
                        if !out.is_empty() {
                            append_tx(tx_pending, tx_off, &out);
                        }
                    }
                }

                if outcome.is_none() && flush_tx(stream, tx_pending, tx_off).is_err() {
                    outcome = Some(Err(NetError::ConnectFailed));
                }

                if outcome.is_none() {
                    let app = tls.read_app_data();
                    if !app.is_empty() && parser.push(&app).is_err() {
                        outcome = Some(Err(NetError::Protocol));
                    }
                }

                if outcome.is_none() {
                    if !tls.is_handshake_complete() {
                        if tcp_eof {
                            outcome = Some(Err(NetError::TlsFailed));
                        } else {
                            let _ = stream.sleep_read();
                            if *tx_off < tx_pending.len() {
                                let _ = stream.sleep_write();
                            }
                        }
                    } else {
                        let eof = tcp_eof || tls.is_peer_closed();
                        match parser.try_finish(eof) {
                            Ok(Some(resp)) => outcome = Some(Ok(resp)),
                            Ok(None) => {
                                let _ = stream.sleep_read();
                                if *tx_off < tx_pending.len() {
                                    let _ = stream.sleep_write();
                                }
                            }
                            Err(_) => outcome = Some(Err(NetError::Protocol)),
                        }
                    }
                }
            }
        }
        if let Some(res) = outcome {
            self.finish_request(idx, res, true);
        }
    }

    fn finish_request(&mut self, idx: usize, outcome: Result<HttpResponse, NetError>, tls_verified: bool) {
        let old = core::mem::replace(&mut self.reqs[idx].state, ReqState::Failed(NetError::Protocol));
        match old {
            ReqState::Plain { stream, .. } | ReqState::Tls { stream, .. } => {
                if let Some(tcp) = self.tcp.as_mut() {
                    let _ = tcp.close(stream);
                }
            }
            ReqState::ResolvingDns { query_id } => {
                if let Some(dns) = self.dns.as_mut() {
                    let _ = dns.cancel(query_id);
                }
            }
            _ => {}
        }
        match outcome {
            Ok(resp) => {
                let origin = self.reqs[idx].url.origin();
                for sc in resp.header_values("set-cookie") {
                    self.cookies.ingest_set_cookie(&origin, sc);
                }
                self.reqs[idx].state = ReqState::Done { resp, body_sent: 0, headers_sent: false, tls_verified };
            }
            Err(e) => {
                self.reqs[idx].state = ReqState::Failed(e);
            }
        }
        self.reqs[idx].signal_ready();
    }

    fn cancel_slot(&mut self, idx: usize) {
        let slot = self.reqs.remove(idx);
        match slot.state {
            ReqState::Plain { stream, .. } | ReqState::Tls { stream, .. } => {
                if let Some(tcp) = self.tcp.as_mut() {
                    let _ = tcp.close(stream);
                }
            }
            ReqState::ResolvingDns { query_id } => {
                if let Some(dns) = self.dns.as_mut() {
                    let _ = dns.cancel(query_id);
                }
            }
            _ => {}
        }
    }

    fn handle_fetch_poll(&mut self, req_id: u32, reply: &mut [u8], reply_caps: &mut CapList<Handle>) -> usize {
        let err_reply = |reply: &mut [u8], reply_caps: &mut CapList<Handle>, err: &NetError| {
            encode_error_reply(reply, reply_caps, FetchPollRequest::ORDINAL, net_proto::VERSION, err)
                .unwrap_or_else(|_| status_reply(reply, reply_caps, FetchPollRequest::ORDINAL, net_proto::VERSION, Status::ReplyTooLarge))
        };
        let Some(idx) = self.reqs.iter().position(|r| r.id == req_id && r.owner == self.caller_owner) else {
            return err_reply(reply, reply_caps, &NetError::NoSuch);
        };

        match &self.reqs[idx].state {
            ReqState::PendingStart | ReqState::ResolvingDns { .. } | ReqState::Plain { .. } | ReqState::Tls { .. } => {
                err_reply(reply, reply_caps, &NetError::WouldBlock)
            }
            ReqState::Failed(e) => {
                let err = *e;
                self.reqs.remove(idx);
                err_reply(reply, reply_caps, &err)
            }
            ReqState::DownloadHeld { .. } => err_reply(reply, reply_caps, &NetError::NoSuch),
            ReqState::Done { .. } => {
                let mut remove_after = false;
                let mut promote_download = false;
                let n = if let ReqState::Done { resp, body_sent, headers_sent, tls_verified } = &mut self.reqs[idx].state {
                    let send_headers = !*headers_sent;
                    *headers_sent = true;
                    let wire_headers: Vec<HeaderPair<'_>> = if send_headers {
                        resp.headers
                            .iter()
                            .take(16)
                            .filter(|(k, _)| !k.eq_ignore_ascii_case("set-cookie"))
                            .map(|(k, v)| HeaderPair { name: k.as_str(), value: v.as_str() })
                            .collect()
                    } else {
                        Vec::new()
                    };

                    if resp.is_download {
                        promote_download = true;
                        let rep = FetchPollReply {
                            status: resp.status,
                            headers: Array::new(&wire_headers),
                            body_chunk: &[],
                            done: true,
                            tls_verified: *tls_verified,
                            is_download: true,
                            suggested_filename: resp.suggested_filename.as_str(),
                        };
                        rep.encode_message(reply, reply_caps).unwrap_or_else(|_| {
                            status_reply(reply, reply_caps, FetchPollRequest::ORDINAL, net_proto::VERSION, Status::ReplyTooLarge)
                        })
                    } else {
                        let start = *body_sent;
                        let end = (start + MAX_POLL_CHUNK).min(resp.body.len());
                        let chunk = &resp.body[start..end];
                        *body_sent = end;
                        let done = end >= resp.body.len();
                        if done {
                            remove_after = true;
                        }
                        let rep = FetchPollReply {
                            status: resp.status,
                            headers: Array::new(&wire_headers),
                            body_chunk: chunk,
                            done,
                            tls_verified: *tls_verified,
                            is_download: false,
                            suggested_filename: "",
                        };
                        rep.encode_message(reply, reply_caps).unwrap_or_else(|_| {
                            status_reply(reply, reply_caps, FetchPollRequest::ORDINAL, net_proto::VERSION, Status::ReplyTooLarge)
                        })
                    }
                } else {
                    0
                };

                if promote_download {
                    let old = core::mem::replace(&mut self.reqs[idx].state, ReqState::Failed(NetError::NoSuch));
                    if let ReqState::Done { resp, .. } = old {
                        self.reqs[idx].state = ReqState::DownloadHeld { resp };
                    }
                } else if remove_after {
                    self.reqs.remove(idx);
                }
                n
            }
        }
    }
}

impl net_proto::Server<Handle> for NetBroker {
    fn fetch_start<'a>(
        &'a mut self,
        origin: &'a str,
        method: &'a str,
        url: &'a str,
        headers: Array<'a, HeaderPair<'a>>,
        body: &'a [u8],
        ready: Handle,
    ) -> Result<FetchStartReply, NetError> {
        if !validate_method(method) {
            return Err(NetError::Invalid);
        }
        let parsed_url = Url::parse(url).map_err(|e| match e {
            silica_browser::origin::UrlError::DisallowedScheme => NetError::Denied,
            _ => NetError::Invalid,
        })?;
        if !origin.is_empty() && Origin::parse(origin).is_err() {
            return Err(NetError::Invalid);
        }
        if body.len() > 64 * 1024 {
            return Err(NetError::Invalid);
        }

        let mut clean_headers = Vec::new();
        for pair in headers.iter() {
            if !validate_header(pair.name, pair.value) {
                return Err(NetError::Invalid);
            }
            if clean_headers.len() < 32 {
                clean_headers.push((String::from(pair.name), String::from(pair.value)));
            }
        }

        if self.reqs.len() >= MAX_REQS {
            return Err(NetError::NoRoom);
        }

        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let final_url = parsed_url.to_canonical_string();
        self.reqs.push(RequestSlot {
            id,
            owner: self.caller_owner,
            url: parsed_url,
            final_url,
            method: String::from(method),
            headers: clean_headers,
            body: body.to_vec(),
            ready,
            state: ReqState::PendingStart,
        });
        Ok(FetchStartReply { req_id: id })
    }

    fn fetch_poll<'a>(&'a mut self, _req_id: u32) -> Result<FetchPollReply<'a>, NetError> {
        // Handled directly in `dispatch_call` to encode dynamic header slices cleanly.
        Err(NetError::NoSuch)
    }

    fn fetch_cancel(&mut self, req_id: u32) -> Result<FetchCancelReply, NetError> {
        let Some(idx) = self.reqs.iter().position(|r| r.id == req_id && r.owner == self.caller_owner) else {
            return Err(NetError::NoSuch);
        };
        self.cancel_slot(idx);
        Ok(FetchCancelReply {})
    }

    fn read_download(&mut self, req_id: u32, frame: Handle, offset: u64, len: u32) -> Result<ReadDownloadReply, NetError> {
        let Some(idx) = self.reqs.iter().position(|r| r.id == req_id && matches!(r.state, ReqState::DownloadHeld { .. })) else {
            return Err(NetError::NoSuch);
        };
        let info = sys::inspect_slot(slots::SPACE, frame.cap().0).ok().flatten().ok_or(NetError::Invalid)?;
        if info.ty != ObjectType::Frame {
            return Err(NetError::Invalid);
        }
        let lent = Lent::map(frame.cap(), info.bits, RW).map_err(|_| NetError::Invalid)?;
        let (read, done) = if let ReqState::DownloadHeld { resp } = &self.reqs[idx].state {
            let off = usize::try_from(offset).map_err(|_| NetError::Invalid)?;
            if off >= resp.body.len() {
                (0u32, true)
            } else {
                let avail = resp.body.len() - off;
                let max_out = (len as usize).min(lent.region().len());
                let n = avail.min(max_out);
                if n > 0 {
                    lent.region().write_bytes(0, &resp.body[off..off + n]);
                }
                (n as u32, off + n >= resp.body.len())
            }
        } else {
            return Err(NetError::NoSuch);
        };
        if done {
            self.reqs.remove(idx);
        }
        Ok(ReadDownloadReply { read, done })
    }

    fn clear_origin<'a>(&'a mut self, origin: &'a str) -> Result<ClearOriginReply, NetError> {
        if !origin.is_empty() && Origin::parse(origin).is_err() {
            return Err(NetError::Invalid);
        }
        self.cookies.clear_origin(origin);
        Ok(ClearOriginReply {})
    }

    fn fetch_start_frame<'a>(
        &'a mut self,
        origin: &'a str,
        method: &'a str,
        url: &'a str,
        payload: Handle,
        payload_len: u32,
        ready: Handle,
    ) -> Result<FetchStartFrameReply, NetError> {
        if !validate_method(method) {
            return Err(NetError::Invalid);
        }
        let parsed_url = Url::parse(url).map_err(|e| match e {
            silica_browser::origin::UrlError::DisallowedScheme => NetError::Denied,
            _ => NetError::Invalid,
        })?;
        if !origin.is_empty() && Origin::parse(origin).is_err() {
            return Err(NetError::Invalid);
        }
        let info = sys::inspect_slot(slots::SPACE, payload.cap().0).ok().flatten().ok_or(NetError::Invalid)?;
        if info.ty != ObjectType::Frame {
            return Err(NetError::Invalid);
        }
        let lent = Lent::map(payload.cap(), info.bits, Rights::READ).map_err(|_| NetError::Invalid)?;
        let plen = payload_len as usize;
        if plen > lent.region().len() || plen > 256 * 1024 {
            return Err(NetError::Invalid);
        }
        let mut raw = vec![0u8; plen];
        if plen > 0 {
            lent.region().read_bytes(0, &mut raw);
        }

        let (clean_headers, body) = decode_fetch_payload(&raw).ok_or(NetError::Invalid)?;
        if body.len() > 64 * 1024 {
            return Err(NetError::Invalid);
        }
        if self.reqs.len() >= MAX_REQS {
            return Err(NetError::NoRoom);
        }

        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let final_url = parsed_url.to_canonical_string();
        self.reqs.push(RequestSlot {
            id,
            owner: self.caller_owner,
            url: parsed_url,
            final_url,
            method: String::from(method),
            headers: clean_headers,
            body,
            ready,
            state: ReqState::PendingStart,
        });
        Ok(FetchStartFrameReply { req_id: id })
    }

    fn fetch_final_url<'a>(&'a mut self, req_id: u32) -> Result<FetchFinalUrlReply<'a>, NetError> {
        let Some(idx) = self.reqs.iter().position(|r| r.id == req_id && r.owner == self.caller_owner) else {
            return Err(NetError::NoSuch);
        };
        Ok(FetchFinalUrlReply { final_url: self.reqs[idx].final_url.as_str() })
    }
}

type DecodedPayload = (Vec<(String, String)>, Vec<u8>);

fn decode_fetch_payload(raw: &[u8]) -> Option<DecodedPayload> {
    if raw.is_empty() {
        return Some((Vec::new(), Vec::new()));
    }
    let read_u32 = |buf: &[u8], pos: &mut usize| -> Option<u32> {
        let end = pos.checked_add(4)?;
        let slice = buf.get(*pos..end)?;
        *pos = end;
        Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    };
    let mut pos = 0usize;
    let header_count = read_u32(raw, &mut pos)? as usize;
    if header_count > 64 {
        return None;
    }
    let mut headers = Vec::with_capacity(header_count.min(32));
    for _ in 0..header_count {
        let name_len = read_u32(raw, &mut pos)? as usize;
        let name_end = pos.checked_add(name_len)?;
        let name = core::str::from_utf8(raw.get(pos..name_end)?).ok()?;
        pos = name_end;

        let val_len = read_u32(raw, &mut pos)? as usize;
        let val_end = pos.checked_add(val_len)?;
        let val = core::str::from_utf8(raw.get(pos..val_end)?).ok()?;
        pos = val_end;

        if !validate_header(name, val) {
            return None;
        }
        if headers.len() < 32 {
            headers.push((String::from(name), String::from(val)));
        }
    }
    let body_len = read_u32(raw, &mut pos)? as usize;
    let body_end = pos.checked_add(body_len)?;
    let body = raw.get(pos..body_end)?.to_vec();
    Some((headers, body))
}

fn append_tx(tx_pending: &mut Vec<u8>, tx_off: &mut usize, data: &[u8]) {
    if *tx_off > 0 {
        if *tx_off >= tx_pending.len() {
            tx_pending.clear();
            *tx_off = 0;
        } else {
            tx_pending.drain(..*tx_off);
            *tx_off = 0;
        }
    }
    tx_pending.extend_from_slice(data);
}

fn flush_tx(stream: &mut Stream, tx_pending: &mut Vec<u8>, tx_off: &mut usize) -> Result<(), ()> {
    while *tx_off < tx_pending.len() {
        match stream.write(&tx_pending[*tx_off..]) {
            Ok(0) => break,
            Ok(n) => *tx_off += n,
            Err(_) => return Err(()),
        }
    }
    if *tx_off >= tx_pending.len() {
        tx_pending.clear();
        *tx_off = 0;
    }
    Ok(())
}

fn current_unix_secs() -> i64 {
    silica_rt::time::now().map_or(FALLBACK_NOW_SECS, |w| (w.ns / 1_000_000_000) as i64)
}

fn load_trust_anchors() -> TrustAnchors {
    let Ok(Some(info)) = sys::inspect_slot(slots::SPACE, CA_CERTS_CAP.0) else {
        return TrustAnchors::new();
    };
    if info.ty != ObjectType::Frame {
        return TrustAnchors::new();
    }
    let Ok(lent) = Lent::map(CA_CERTS_CAP, info.bits, Rights::READ) else {
        return TrustAnchors::new();
    };
    let len = lent.region().len().min(256 * 1024);
    let mut raw = vec![0u8; len];
    lent.region().read_bytes(0, &mut raw);

    if raw.windows(27).any(|w| w == b"-----BEGIN CERTIFICATE-----") {
        return TrustAnchors::from_pem(&raw).unwrap_or_else(|_| TrustAnchors::new());
    }

    // Parse one or more concatenated DER X.509 certificates (ignoring trailing zero padding).
    let mut ta = TrustAnchors::new();
    let mut pos = 0usize;
    while pos < raw.len() && raw[pos] == 0x30 {
        let Some(tlv_len) = der_tlv_total_len(&raw[pos..]) else {
            break;
        };
        if pos + tlv_len > raw.len() {
            break;
        }
        if ta.add_der(&raw[pos..pos + tlv_len]).is_err() {
            break;
        }
        pos += tlv_len;
    }
    ta
}

fn der_tlv_total_len(slice: &[u8]) -> Option<usize> {
    if slice.len() < 2 || slice[0] != 0x30 {
        return None;
    }
    let b1 = slice[1];
    if b1 < 0x80 {
        Some(2 + usize::from(b1))
    } else {
        let n = usize::from(b1 & 0x7f);
        if n == 0 || n > 4 || slice.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for &b in &slice[2..2 + n] {
            len = (len << 8) | usize::from(b);
        }
        2usize.checked_add(n)?.checked_add(len)
    }
}

fn main(_info: &'static ProcessInfo) -> i64 {
    let Ok(note) = OwnedObject::new(ObjectType::Notification, 0) else {
        return -1;
    };
    let trust_anchors = load_trust_anchors();
    let mut broker = NetBroker::new(note, trust_anchors);
    let mut listener = Listener::new(ENDPOINT);

    loop {
        if broker.has_pending_start() {
            broker.step_all();
        }
        let wait = if broker.has_in_flight() { Wait::Until(silica_rt::clock().now().saturating_add(15 * MILLI)) } else { Wait::Forever };
        let note_cap = broker.note.cap();
        let msg = match listener.recv_listening(note_cap, wait) {
            Ok(m) => m,
            Err(silica_rt::sys::Error::Timeout) => {
                broker.step_all();
                continue;
            }
            Err(_) => return -3,
        };

        if let Some(bits) = msg.signals() {
            if let Some(tcp) = broker.tcp.as_mut() {
                tcp.signalled(bits);
            }
            broker.step_all();
            continue;
        }

        let badge = msg.badge;
        let scopes = scope::of(badge);
        broker.caller_owner = badge & 0xFFFF_FFFF;
        let caller = Caller::new(scopes);

        listener.answer(&msg, |request, caps, reply, reply_caps| {
            if let Ok(hdr) = Header::decode(request)
                && !hdr.reply
                && hdr.ordinal == FetchPollRequest::ORDINAL
            {
                if !caller.has(net_proto::scope::FETCH) {
                    return status_reply(reply, reply_caps, FetchPollRequest::ORDINAL, net_proto::VERSION, Status::PermissionDenied);
                }
                let req = match FetchPollRequest::decode_message(request, caps) {
                    Ok(r) => r,
                    Err(e) => {
                        return status_reply(reply, reply_caps, FetchPollRequest::ORDINAL, net_proto::VERSION, refusal(e));
                    }
                };
                return broker.handle_fetch_poll(req.req_id, reply, reply_caps);
            }
            net_proto::dispatch_scoped(&mut broker, caller, request, caps, reply, reply_caps)
        });
    }
}
