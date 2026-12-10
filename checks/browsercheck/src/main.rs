//! Live in-OS QEMU verification suite for M7b Track B2: Capability-Isolated
//! Multi-Process Browser (`browser-net`, `browser-content`, `browser-shell`)
//! (`start = "check:browser"`).
//!
//! Spawns real isolated `browser-net` (holding a capability-scoped `silica.net.Tcp`
//! and `silica.net.Dns` server plus a read-only Ed25519 Test Root CA `Frame`) and
//! `browser-content` (holding ONLY `silica.browser.Net:fetch` — ZERO filesystem,
//! ZERO TCP/DNS, ZERO device, ZERO download/admin capabilities!), backed by an
//! in-OS RFC 8446 TLS 1.3 HTTPS server (`silica_tls::ServerConn`).
//!
//! Verification gates (all 6 print `TEST browser.<name> PASS`):
//! 1. `browser.scope_isolation`: `fetch`-only cap refused on `read_download` and `clear_origin`;
//!    `file:///etc/passwd` and CRLF injection refused.
//! 2. `browser.tls_reject_untrusted`: untrusted CA and wrong-hostname certs rejected (`TlsFailed`).
//! 3. `browser.login_and_form`: TLS 1.3 `/login` render, deterministic golden pixel hash,
//!    A11y tree, keyboard input, and `POST /login` -> Dashboard.
//! 4. `browser.cookie_partition`: cross-origin `https://evil.silica.test:8443/dashboard`
//!    receives ZERO cookies (`401`, never `500`).
//! 5. `browser.atomic_download`: content clicks download -> `pending_download_id` -> trusted
//!    `download`-scoped `read_download` -> atomic write+sync+rename into `Downloads/report.txt`.
//! 6. `browser.crash_and_revoke`: O(1) `Child::destroy` on `browser-content` -> 100% Untyped
//!    reclaimed while `browser-net` stays alive and responsive.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use silica_browser::html::DomRole;
use silica_browser::origin::sanitize_filename;
use silica_idl_rt::{Array, CallError, CapList, Header, Status, TransportError, encode_error_reply, refusal, status_reply};
use silica_proc::{Grant, Parent, Program, spawn};
use silica_protocols::browser::net::{self as net_proto, Error as NetError, HeaderPair};
use silica_protocols::browser::tab::{self as tab_proto, Error as TabError};
use silica_protocols::fs::directory::{self as dir_proto, Error as DirError};
use silica_protocols::fs::file as file_proto;
use silica_protocols::net::dns::{self as dns_proto, CancelReply, Error as DnsError, PollReply, PollRequest, QueryReply};
use silica_protocols::net::tcp::{
    self as tcp_proto, AcceptReply, AddMemoryReply, CloseReply, ConnectReply, Endpoint as TcpEndpoint, Error as TcpError, InspectReply,
    ListenGivenReply, ListenGrantedReply, ListenReply, OpenDnsReply, OpenUdpReply, Reason, ResetReply, UnlistenReply,
};
use silica_protocols::scope;
use silica_protocols::ui::a11y::Action as A11yAction;
use silica_protocols::ui::events::{RECORD_SIZE, UiEvent};
use silica_rt::ipc::{Channel, Handle, Listener, free_slot, release_slot};
use silica_rt::mem::{self, Lent, OwnedObject, SharedMemory};
use silica_rt::ring::{self, Read, STREAM_HEADER, StreamConsumer, StreamProducer};
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{ProcessInfo, println, slots};
use silica_tls::x509::{CertParams, build_ed25519_cert, ed25519_public_key};
use silica_tls::{ServerConfig, ServerConn};

silica_rt::main!(main);

/// Grants from `init` matching `browsercheck/Cargo.toml`.
const FS_ROOT: Cap = Cap(slots::FIRST_GRANT);
const FILE_BROWSER_NET: u64 = slots::FIRST_GRANT + 3;
const FILE_BROWSER_CONTENT: u64 = slots::FIRST_GRANT + 4;

const MILLI: u64 = 1_000_000;
const SECOND: u64 = 1_000_000_000;
const RPC_LIMIT: u64 = 5 * SECOND;
const RW: Rights = Rights(Rights::READ.0 | Rights::WRITE.0);
const CALL_RIGHTS: Rights = Rights(Rights::WRITE.0 | Rights::GRANT.0);

const DIR_RW_RIGHTS: u32 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3);
const FILE_RO_RIGHTS: u32 = 1 << 0;
const UI_EVENT_RING_CAP: u32 = 128;

const BADGE_DNS: u64 = 1 << 60;
const SIG_NET_REQ: u64 = 1 << 0;
const SIG_TAB_WAKE: u64 = 1 << 1;
const SIG_NET_READY: u64 = 1 << 2;
const SIG_NET_SERVING: u64 = 1 << 3;

const IP_APP: u32 = 0x7F00_0001; // 127.0.0.1 -> app.silica.test
const IP_EVIL: u32 = 0x7F00_0002; // 127.0.0.2 -> evil.silica.test
const IP_UNTRUSTED: u32 = 0x7F00_0003; // 127.0.0.3 -> untrusted.silica.test
const IP_WRONGHOST: u32 = 0x7F00_0004; // 127.0.0.4 -> wronghost.silica.test
const HTTPS_PORT: u16 = 8443;

const SESSION_COOKIE: &str = "sid=silica_secret_42";
const REPORT_PAYLOAD: &[u8] = b"SILICA-M7B-VERIFIED-REPORT-2026\nCapability-isolated browser atomic download verified.\n";

const LOGIN_HTML: &str = concat!(
    "<!doctype html><html><head><title>Silica Portal</title></head><body>",
    "<div style=\"background:#eef2f7;padding:12px\">",
    "<h1>Sign In</h1>",
    "<p>Enter operator credentials to start an authenticated session.</p>",
    "<form action=\"/login\" method=\"POST\">",
    "<input type=\"text\" name=\"user\" placeholder=\"Username\">",
    "<input type=\"password\" name=\"pass\" placeholder=\"Password\">",
    "<button type=\"submit\">Sign In</button>",
    "</form></div></body></html>"
);

const DASHBOARD_HTML: &str = concat!(
    "<!doctype html><html><head><title>Dashboard</title></head><body>",
    "<div style=\"background:#e8f5ee;padding:12px\">",
    "<h1>Welcome operator</h1>",
    "<p>Authenticated TLS 1.3 session active.</p>",
    "<a href=\"/download/report.txt\">Download Report</a>",
    "</div></body></html>"
);

fn main(info: &'static ProcessInfo) -> i64 {
    match run(info) {
        Ok(()) => {
            println!("BROWSERCHECK OK");
            0
        }
        Err(e) => {
            println!("ERROR: browsercheck: {e}");
            1
        }
    }
}

// ---------------------------------------------------------------------------
// Test PKI + in-OS RFC 8446 TLS 1.3 HTTPS server over real silica.net.{Tcp,Dns}
// ---------------------------------------------------------------------------

struct TestPki {
    ca_der: Vec<u8>,
    app_cert: Vec<u8>,
    app_seed: [u8; 32],
    evil_cert: Vec<u8>,
    evil_seed: [u8; 32],
    untrusted_cert: Vec<u8>,
    untrusted_seed: [u8; 32],
    wronghost_cert: Vec<u8>,
    wronghost_seed: [u8; 32],
}

impl TestPki {
    fn generate() -> Self {
        let ca_seed = [0x11u8; 32];
        let rogue_ca_seed = [0x99u8; 32];
        let app_seed = [0x21u8; 32];
        let evil_seed = [0x22u8; 32];
        let untrusted_seed = [0x23u8; 32];
        let wronghost_seed = [0x24u8; 32];

        let ca_der = build_ed25519_cert(
            &CertParams {
                serial: 1,
                issuer_cn: "Silica Browser Test Root CA",
                subject_cn: "Silica Browser Test Root CA",
                not_before: "200101000000Z",
                not_after: "350101000000Z",
                subject_public_key: ed25519_public_key(&ca_seed),
                is_ca: true,
                san_dns: &[],
                san_ips: &[],
            },
            &ca_seed,
        );
        let app_cert = build_ed25519_cert(
            &CertParams {
                serial: 2,
                issuer_cn: "Silica Browser Test Root CA",
                subject_cn: "app.silica.test",
                not_before: "200101000000Z",
                not_after: "350101000000Z",
                subject_public_key: ed25519_public_key(&app_seed),
                is_ca: false,
                san_dns: &["app.silica.test"],
                san_ips: &[[127, 0, 0, 1]],
            },
            &ca_seed,
        );
        let evil_cert = build_ed25519_cert(
            &CertParams {
                serial: 3,
                issuer_cn: "Silica Browser Test Root CA",
                subject_cn: "evil.silica.test",
                not_before: "200101000000Z",
                not_after: "350101000000Z",
                subject_public_key: ed25519_public_key(&evil_seed),
                is_ca: false,
                san_dns: &["evil.silica.test"],
                san_ips: &[[127, 0, 0, 2]],
            },
            &ca_seed,
        );
        let untrusted_cert = build_ed25519_cert(
            &CertParams {
                serial: 4,
                issuer_cn: "Rogue Untrusted CA",
                subject_cn: "untrusted.silica.test",
                not_before: "200101000000Z",
                not_after: "350101000000Z",
                subject_public_key: ed25519_public_key(&untrusted_seed),
                is_ca: false,
                san_dns: &["untrusted.silica.test"],
                san_ips: &[[127, 0, 0, 3]],
            },
            &rogue_ca_seed,
        );
        let wronghost_cert = build_ed25519_cert(
            &CertParams {
                serial: 5,
                issuer_cn: "Silica Browser Test Root CA",
                subject_cn: "other.silica.test",
                not_before: "200101000000Z",
                not_after: "350101000000Z",
                subject_public_key: ed25519_public_key(&wronghost_seed),
                is_ca: false,
                san_dns: &["other.silica.test"],
                san_ips: &[[127, 0, 0, 9]],
            },
            &ca_seed,
        );

        Self { ca_der, app_cert, app_seed, evil_cert, evil_seed, untrusted_cert, untrusted_seed, wronghost_cert, wronghost_seed }
    }

    fn server_config(&self, ip: u32) -> Option<ServerConfig> {
        let (cert, seed) = match ip {
            IP_APP => (&self.app_cert, self.app_seed),
            IP_EVIL => (&self.evil_cert, self.evil_seed),
            IP_UNTRUSTED => (&self.untrusted_cert, self.untrusted_seed),
            IP_WRONGHOST => (&self.wronghost_cert, self.wronghost_seed),
            _ => return None,
        };
        Some(ServerConfig { cert_chain_der: vec![cert.clone()], ed25519_seed: seed, alpn: vec![b"http/1.1".to_vec()] })
    }
}

struct HttpsConn {
    id: u32,
    ip: u32,
    rx: StreamConsumer,
    tx: StreamProducer,
    wake: Handle,
    tls: ServerConn,
    tx_pending: Vec<u8>,
    tx_off: usize,
    http_req: Vec<u8>,
    responded: bool,
    closed: bool,
}

struct DnsQueryEntry {
    id: u32,
    ip: Option<u32>,
}

struct MockHttpsNetd {
    endpoint: Cap,
    note: Cap,
    pki: TestPki,
    client_mem: Option<Lent>,
    _client_mem_handle: Option<Handle>,
    conns: Vec<HttpsConn>,
    next_conn_id: u32,
    dns_queries: Vec<DnsQueryEntry>,
    next_dns_id: u32,
    evil_saw_cookie: bool,
}

impl MockHttpsNetd {
    fn new(endpoint: Cap, note: Cap, pki: TestPki) -> Self {
        Self {
            endpoint,
            note,
            pki,
            client_mem: None,
            _client_mem_handle: None,
            conns: Vec::new(),
            next_conn_id: 1,
            dns_queries: Vec::new(),
            next_dns_id: 1,
            evil_saw_cookie: false,
        }
    }

    fn step_connections(&mut self) {
        for conn in &mut self.conns {
            if conn.closed {
                continue;
            }
            let mut buf = [0u8; 2048];
            let mut client_eof = false;
            loop {
                match conn.rx.read(&mut buf) {
                    Ok(Read::Bytes(n)) if n > 0 => {
                        if conn.tls.feed(&buf[..n]).is_err() {
                            conn.tx.close(Reason::Reset.raw());
                            let _ = sys::signal(conn.wake.cap());
                            conn.closed = true;
                            break;
                        }
                        let out = conn.tls.take_outgoing();
                        if !out.is_empty() {
                            conn.tx_pending.extend_from_slice(&out);
                        }
                    }
                    Ok(Read::Bytes(_)) | Ok(Read::Empty) => break,
                    Ok(Read::Closed(_)) | Err(_) => {
                        client_eof = true;
                        break;
                    }
                }
            }
            if conn.closed {
                continue;
            }

            let app = conn.tls.read_app_data();
            if !app.is_empty() {
                conn.http_req.extend_from_slice(&app);
            }

            if !conn.responded
                && conn.tls.is_handshake_complete()
                && let Some(resp) = try_route_http_request(conn.ip, &conn.http_req, &mut self.evil_saw_cookie)
            {
                let _ = conn.tls.write_app_data(&resp);
                let _ = conn.tls.send_close_notify();
                let out = conn.tls.take_outgoing();
                if !out.is_empty() {
                    conn.tx_pending.extend_from_slice(&out);
                }
                conn.responded = true;
            }

            while conn.tx_off < conn.tx_pending.len() {
                let n = conn.tx.write(&conn.tx_pending[conn.tx_off..]);
                if n == 0 {
                    break;
                }
                conn.tx_off += n;
            }
            if conn.tx_off >= conn.tx_pending.len() {
                conn.tx_pending.clear();
                conn.tx_off = 0;
            }
            if conn.responded && conn.tx_pending.is_empty() {
                conn.tx.close(Reason::Finished.raw());
                conn.closed = true;
            } else if client_eof && !conn.responded {
                conn.tx.close(Reason::Reset.raw());
                conn.closed = true;
            } else {
                let _ = conn.rx.sleep();
            }
            let _ = sys::signal(conn.wake.cap());
        }
    }

    fn handle_dns_poll(&mut self, query_id: u32, reply: &mut [u8], reply_caps: &mut CapList<Handle>) -> usize {
        let Some(pos) = self.dns_queries.iter().position(|q| q.id == query_id) else {
            return encode_error_reply(reply, reply_caps, PollRequest::ORDINAL, dns_proto::VERSION, &DnsError::NoSuch)
                .unwrap_or_else(|_| status_reply(reply, reply_caps, PollRequest::ORDINAL, dns_proto::VERSION, Status::ReplyTooLarge));
        };
        let q = self.dns_queries.remove(pos);
        match q.ip {
            Some(ip) => {
                let addrs = [ip];
                let rep = PollReply { addrs: Array::new(&addrs), ttl_s: 60 };
                rep.encode_message(reply, reply_caps)
                    .unwrap_or_else(|_| status_reply(reply, reply_caps, PollRequest::ORDINAL, dns_proto::VERSION, Status::ReplyTooLarge))
            }
            None => encode_error_reply(reply, reply_caps, PollRequest::ORDINAL, dns_proto::VERSION, &DnsError::NotFound)
                .unwrap_or_else(|_| status_reply(reply, reply_caps, PollRequest::ORDINAL, dns_proto::VERSION, Status::ReplyTooLarge)),
        }
    }
}

impl tcp_proto::Server<Handle> for MockHttpsNetd {
    fn add_memory(&mut self, memory: Handle) -> Result<AddMemoryReply, TcpError> {
        let info = sys::inspect_slot(slots::SPACE, memory.cap().0).ok().flatten().ok_or(TcpError::BadMemory)?;
        if info.ty != ObjectType::Frame || info.bits < 16 {
            return Err(TcpError::BadMemory);
        }
        let lent = Lent::map(memory.cap(), info.bits, RW).map_err(|_| TcpError::BadMemory)?;
        self.conns.clear();
        self.client_mem = Some(lent);
        self._client_mem_handle = Some(memory);
        Ok(AddMemoryReply {})
    }

    fn listen(&mut self, _port: u16, _backlog: u32, _ready: Handle) -> Result<ListenReply, TcpError> {
        Err(TcpError::NotGranted)
    }

    fn listen_given(&mut self, _backlog: u32, _ready: Handle) -> Result<ListenGivenReply, TcpError> {
        Err(TcpError::NotGranted)
    }

    fn listen_granted(&mut self, _ready: Handle) -> Result<ListenGrantedReply, TcpError> {
        Err(TcpError::NotGranted)
    }

    fn accept(&mut self, _listener: u32, _offset: u64, _bits: u8, _wake: Handle) -> Result<AcceptReply<Handle>, TcpError> {
        Err(TcpError::NoSuch)
    }

    fn connect(&mut self, peer: TcpEndpoint, offset: u64, bits: u8, wake: Handle) -> Result<ConnectReply<Handle>, TcpError> {
        if peer.port != HTTPS_PORT {
            return Err(TcpError::NoAddress);
        }
        let Some(cfg) = self.pki.server_config(peer.address) else {
            return Err(TcpError::NoAddress);
        };
        let Some(ref mem) = self.client_mem else {
            return Err(TcpError::BadMemory);
        };
        let size = 1usize.checked_shl(u32::from(bits)).ok_or(TcpError::BadMemory)?;
        let at = usize::try_from(offset).map_err(|_| TcpError::BadMemory)?;
        let c = (size.checked_sub(2 * STREAM_HEADER).ok_or(TcpError::BadMemory)?) / 2;
        let region = mem.region();

        // Client's rx is at (0, 2*STREAM_HEADER) => Server's tx (StreamProducer).
        // Client's tx is at (STREAM_HEADER, 2*STREAM_HEADER + c) => Server's rx (StreamConsumer).
        let tx = StreamProducer::new(
            region.part(at, STREAM_HEADER).ok_or(TcpError::BadMemory)?,
            region.part(at + 2 * STREAM_HEADER, c).ok_or(TcpError::BadMemory)?,
        )
        .ok_or(TcpError::BadMemory)?;
        let rx = StreamConsumer::new(
            region.part(at + STREAM_HEADER, STREAM_HEADER).ok_or(TcpError::BadMemory)?,
            region.part(at + 2 * STREAM_HEADER + c, c).ok_or(TcpError::BadMemory)?,
        )
        .ok_or(TcpError::BadMemory)?;

        let mut random = [0u8; 32];
        let mut ephemeral = [0u8; 32];
        silica_rt::random::fill(&mut random);
        silica_rt::random::fill(&mut ephemeral);
        let tls = ServerConn::new(cfg, random, ephemeral).map_err(|_| TcpError::NoRoom)?;

        let id = self.next_conn_id;
        self.next_conn_id = self.next_conn_id.wrapping_add(1).max(1);
        let requests = derive_handle(self.note, Rights::WRITE, SIG_NET_REQ).ok_or(TcpError::NoRoom)?;

        self.conns.push(HttpsConn {
            id,
            ip: peer.address,
            rx,
            tx,
            wake,
            tls,
            tx_pending: Vec::new(),
            tx_off: 0,
            http_req: Vec::new(),
            responded: false,
            closed: false,
        });
        Ok(ConnectReply { connection: id, requests })
    }

    fn close(&mut self, connection: u32) -> Result<CloseReply, TcpError> {
        self.conns.retain(|c| c.id != connection);
        Ok(CloseReply {})
    }

    fn reset(&mut self, connection: u32) -> Result<ResetReply, TcpError> {
        self.conns.retain(|c| c.id != connection);
        Ok(ResetReply {})
    }

    fn unlisten(&mut self, _listener: u32) -> Result<UnlistenReply, TcpError> {
        Err(TcpError::NoSuch)
    }

    fn inspect(&mut self) -> Result<InspectReply, TcpError> {
        Ok(InspectReply {
            ipv4: IP_APP,
            prefix: 8,
            router: 0,
            rx_dropped: 0,
            active_conns: self.conns.len() as u32,
            time_wait_conns: 0,
            listeners: 1,
        })
    }

    fn open_udp(&mut self, _port: u16, _ready: Handle) -> Result<OpenUdpReply<Handle>, TcpError> {
        Err(TcpError::NotGranted)
    }

    fn open_dns(&mut self) -> Result<OpenDnsReply<Handle>, TcpError> {
        let badge = BADGE_DNS | (scope::DNS_LOOKUP << scope::SHIFT);
        let resolver = derive_handle(self.endpoint, CALL_RIGHTS, badge).ok_or(TcpError::NoRoom)?;
        Ok(OpenDnsReply { resolver })
    }
}

impl dns_proto::Server<Handle> for MockHttpsNetd {
    fn query<'a>(&'a mut self, name: &'a str, ready: Handle) -> Result<QueryReply, DnsError> {
        let ip = if name.eq_ignore_ascii_case("app.silica.test") {
            Some(IP_APP)
        } else if name.eq_ignore_ascii_case("evil.silica.test") {
            Some(IP_EVIL)
        } else if name.eq_ignore_ascii_case("untrusted.silica.test") {
            Some(IP_UNTRUSTED)
        } else if name.eq_ignore_ascii_case("wronghost.silica.test") {
            Some(IP_WRONGHOST)
        } else {
            None
        };
        let id = self.next_dns_id;
        self.next_dns_id = self.next_dns_id.wrapping_add(1).max(1);
        self.dns_queries.push(DnsQueryEntry { id, ip });
        let _ = sys::signal(ready.cap());
        Ok(QueryReply { query_id: id })
    }

    fn poll<'a>(&'a mut self, _query_id: u32) -> Result<PollReply<'a>, DnsError> {
        Err(DnsError::NoSuch)
    }

    fn cancel(&mut self, query_id: u32) -> Result<CancelReply, DnsError> {
        self.dns_queries.retain(|q| q.id != query_id);
        Ok(CancelReply {})
    }
}

fn try_route_http_request(ip: u32, raw: &[u8], evil_saw_cookie: &mut bool) -> Option<Vec<u8>> {
    let hdr_end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = core::str::from_utf8(&raw[..hdr_end]).ok()?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?;
    let path = parts.next()?;

    let mut content_len = 0usize;
    let mut cookie_val = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.parse::<usize>().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("cookie") {
                cookie_val = String::from(v);
            }
        }
    }

    let body = raw.get(hdr_end + 4..)?;
    if body.len() < content_len {
        return None;
    }
    let body_slice = &body[..content_len];
    let has_sid = cookie_val.contains(SESSION_COOKIE);

    if ip == IP_EVIL {
        if has_sid {
            *evil_saw_cookie = true;
            return Some(http_resp(500, "Internal Server Error", "text/plain", &[], b"COOKIE_LEAKED"));
        }
        return Some(http_resp(401, "Unauthorized", "text/plain", &[], b"NO_COOKIE"));
    }

    match (method, path) {
        ("GET", "/login") => Some(http_resp(200, "OK", "text/html; charset=utf-8", &[], LOGIN_HTML.as_bytes())),
        ("POST", "/login") => {
            let body_str = core::str::from_utf8(body_slice).unwrap_or("");
            if body_str.contains("user=operator") && body_str.contains("pass=silica2026") {
                let extra = [("Set-Cookie", "sid=silica_secret_42; Path=/; HttpOnly; Secure")];
                Some(http_resp(200, "OK", "text/html; charset=utf-8", &extra, DASHBOARD_HTML.as_bytes()))
            } else {
                Some(http_resp(403, "Forbidden", "text/html", &[], b"<html><title>Denied</title><h1>Bad Credentials</h1></html>"))
            }
        }
        ("GET", "/dashboard") => {
            if has_sid {
                Some(http_resp(200, "OK", "text/html; charset=utf-8", &[], DASHBOARD_HTML.as_bytes()))
            } else {
                Some(http_resp(401, "Unauthorized", "text/plain", &[], b"Unauthorized"))
            }
        }
        ("GET", "/download/report.txt") => {
            if has_sid {
                let extra = [("Content-Disposition", "attachment; filename=\"report.txt\"")];
                Some(http_resp(200, "OK", "application/octet-stream", &extra, REPORT_PAYLOAD))
            } else {
                Some(http_resp(401, "Unauthorized", "text/plain", &[], b"Unauthorized"))
            }
        }
        _ => Some(http_resp(404, "Not Found", "text/plain", &[], b"Not Found")),
    }
}

fn http_resp(code: u16, reason: &str, content_type: &str, extra: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + body.len());
    out.extend_from_slice(format!("HTTP/1.1 {code} {reason}\r\n").as_bytes());
    out.extend_from_slice(format!("Content-Type: {content_type}\r\n").as_bytes());
    out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    out.extend_from_slice(b"Connection: close\r\n");
    for &(k, v) in extra {
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

// ---------------------------------------------------------------------------
// Harness pumping & helper routines
// ---------------------------------------------------------------------------

fn pump_netd_once(listener: &mut Listener, netd: &mut MockHttpsNetd, wait_ms: u64) -> u64 {
    let deadline = silica_rt::clock().now().saturating_add(wait_ms * MILLI);
    let mut got_signals = 0u64;
    if let Ok(m) = listener.recv_listening(netd.note, Wait::Until(deadline)) {
        if let Some(bits) = m.signals() {
            got_signals |= bits;
        } else if m.badge & BADGE_DNS != 0 {
            listener.answer(&m, |request, caps, reply, reply_caps| {
                if let Ok(hdr) = Header::decode(request)
                    && !hdr.reply
                    && hdr.ordinal == PollRequest::ORDINAL
                {
                    let req = match PollRequest::decode_message(request, caps) {
                        Ok(r) => r,
                        Err(e) => {
                            return status_reply(reply, reply_caps, PollRequest::ORDINAL, dns_proto::VERSION, refusal(e));
                        }
                    };
                    return netd.handle_dns_poll(req.query_id, reply, reply_caps);
                }
                dns_proto::dispatch(netd, request, caps, reply, reply_caps)
            });
        } else {
            listener.answer(&m, |request, caps, reply, reply_caps| tcp_proto::dispatch(netd, request, caps, reply, reply_caps));
        }
    }
    netd.step_connections();
    got_signals
}

fn wait_for_signal(listener: &mut Listener, netd: &mut MockHttpsNetd, target_bit: u64, timeout_s: u64) -> Result<(), String> {
    let deadline = silica_rt::clock().now().saturating_add(timeout_s * SECOND);
    while silica_rt::clock().now() < deadline {
        let bits = pump_netd_once(listener, netd, 10);
        if bits & target_bit != 0 {
            return Ok(());
        }
    }
    Err(format!("timed out waiting for signal bit {target_bit:#x}"))
}

fn fetch_with_pump(
    net: &mut net_proto::Client<Channel, Handle>,
    listener: &mut Listener,
    netd: &mut MockHttpsNetd,
    origin: &str,
    method: &str,
    url: &str,
) -> Result<(u16, Vec<u8>, bool), NetError> {
    let ready = derive_handle(netd.note, Rights::WRITE, SIG_NET_READY).ok_or(NetError::NoRoom)?;
    let start = net.fetch_start(origin, method, url, Array::new(&[] as &[HeaderPair<'_>]), &[], ready).map_err(|e| match e {
        CallError::Error(ne) => ne,
        CallError::Transport(_) => NetError::Protocol,
    })?;

    let mut body = Vec::new();
    let deadline = silica_rt::clock().now().saturating_add(15 * SECOND);
    while silica_rt::clock().now() < deadline {
        let bits = pump_netd_once(listener, netd, 10);
        if bits & SIG_NET_READY == 0 {
            continue;
        }
        loop {
            match net.fetch_poll(start.req_id) {
                Err(CallError::Error(NetError::WouldBlock)) => break,
                Err(CallError::Error(e)) => return Err(e),
                Err(CallError::Transport(_)) => return Err(NetError::Protocol),
                Ok(rep) => {
                    body.extend_from_slice(rep.body_chunk);
                    if rep.done {
                        return Ok((rep.status, body, rep.tls_verified));
                    }
                }
            }
        }
    }
    Err(NetError::Protocol)
}

struct TabPollResult {
    title: String,
    tls_verified: bool,
    pending_download_id: u32,
    pending_download_name: String,
}

fn wait_tab_loaded(
    tab: &mut tab_proto::Client<Channel, Handle>,
    listener: &mut Listener,
    netd: &mut MockHttpsNetd,
    expect_title: Option<&str>,
    expect_download: bool,
) -> Result<TabPollResult, String> {
    let deadline = silica_rt::clock().now().saturating_add(15 * SECOND);
    while silica_rt::clock().now() < deadline {
        let bits = pump_netd_once(listener, netd, 10);
        if bits & SIG_TAB_WAKE == 0 {
            continue;
        }
        let rep = tab.poll_frame().map_err(|e| format!("tab.poll_frame: {e:?}"))?;
        if !rep.loading {
            if expect_download && rep.pending_download_id != 0 {
                return Ok(TabPollResult {
                    title: String::from(rep.title),
                    tls_verified: rep.tls_verified,
                    pending_download_id: rep.pending_download_id,
                    pending_download_name: String::from(rep.pending_download_name),
                });
            }
            if !expect_download && expect_title.is_none_or(|want| rep.title == want) {
                return Ok(TabPollResult {
                    title: String::from(rep.title),
                    tls_verified: rep.tls_verified,
                    pending_download_id: rep.pending_download_id,
                    pending_download_name: String::from(rep.pending_download_name),
                });
            }
        }
    }
    Err(String::from("timed out waiting for browser-content tab load"))
}

struct OwnedNode {
    id: u32,
    role: u32,
    name: String,
}

fn collect_tab_a11y(tab: &mut tab_proto::Client<Channel, Handle>) -> Result<Vec<OwnedNode>, String> {
    let mut out = Vec::new();
    let mut start = 0u32;
    loop {
        let rep = tab.a11y_snapshot(start).map_err(|e| format!("tab.a11y_snapshot({start}): {e:?}"))?;
        let mut count = 0u32;
        for n in rep.nodes.iter() {
            out.push(OwnedNode { id: n.id, role: n.role, name: String::from(n.name) });
            count += 1;
        }
        if count == 0 || start.saturating_add(count) >= rep.total {
            break;
        }
        start = start.saturating_add(count);
    }
    Ok(out)
}

fn hash_pixels(frame: &SharedMemory, width: u32, height: u32) -> (u64, usize) {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;
    let total_px = (width as usize) * (height as usize);
    let mem = frame.shared();
    let mut hash = FNV_OFFSET;
    let mut raw = [0u8; 512 * 4];
    let mut first: Option<u32> = None;
    let mut distinct = 0usize;
    let mut done = 0usize;
    while done < total_px {
        let n = (total_px - done).min(512);
        mem.read_bytes(done * 4, &mut raw[..n * 4]);
        for i in 0..n {
            let b = i * 4;
            let px = u32::from_le_bytes([raw[b], raw[b + 1], raw[b + 2], raw[b + 3]]);
            hash ^= u64::from(px);
            hash = hash.wrapping_mul(FNV_PRIME);
            match first {
                None => {
                    first = Some(px);
                    distinct = 1;
                }
                Some(f) if distinct < 2 && px != f => distinct = 2,
                _ => {}
            }
        }
        done += n;
    }
    (hash, distinct)
}

fn read_image(slot: u64) -> Result<Vec<u8>, String> {
    let info = sys::inspect_slot(slots::SPACE, slot).ok().flatten().ok_or("missing binary file grant")?;
    if info.ty != ObjectType::Frame {
        return Err(String::from("binary file grant is not a Frame"));
    }
    let lent = Lent::map(Cap(slot), info.bits, Rights::READ).map_err(|e| format!("map binary frame: {e:?}"))?;
    let mut img = vec![0u8; lent.region().len()];
    lent.region().read_bytes(0, &mut img);
    Ok(img)
}

fn derive_handle(src: Cap, rights: Rights, badge: u64) -> Option<Handle> {
    let slot = free_slot()?;
    if sys::cap_derive(slots::SPACE, slot, src, rights, badge).is_err() {
        release_slot(slot);
        return None;
    }
    Some(Handle::new(Cap(slot)))
}

fn push_ascii_keys(tx: &mut ring::Producer<RECORD_SIZE>, text: &str) {
    for ch in text.chars() {
        let ev = UiEvent::Key { usage: 0, pressed: true, mods: 0, ch: ch as u32 };
        let _ = tx.push(&ev.encode());
    }
}

fn open_or_create_downloads_dir() -> Result<dir_proto::Client<Channel, Handle>, String> {
    let mut root = dir_proto::Client::<Channel, Handle>::from(Channel::within(FS_ROOT, RPC_LIMIT));
    let deadline = silica_rt::clock().now().saturating_add(10 * SECOND);
    let note = OwnedObject::new(ObjectType::Notification, 0).map_err(|e| format!("note: {e:?}"))?;
    loop {
        match root.create_dir("Downloads") {
            Ok(rep) => return Ok(dir_proto::Client::from(Channel::owned_within(rep.dir, RPC_LIMIT))),
            Err(CallError::Error(DirError::AlreadyExists)) => {
                let rep = root.open_dir("Downloads", DIR_RW_RIGHTS).map_err(|e| format!("open_dir Downloads: {e:?}"))?;
                return Ok(dir_proto::Client::from(Channel::owned_within(rep.dir, RPC_LIMIT)));
            }
            Err(CallError::Error(DirError::NoVolume)) if silica_rt::clock().now() < deadline => {
                let _ = sys::recv(note.cap(), Wait::Until(silica_rt::clock().now().saturating_add(100 * MILLI)));
            }
            Err(e) => return Err(format!("create_dir Downloads: {e:?}")),
        }
    }
}

// ---------------------------------------------------------------------------
// Main 6-gate end-to-end browser verification
// ---------------------------------------------------------------------------

fn run(info: &'static ProcessInfo) -> Result<(), String> {
    let scratch = mem::reserve(1 << 20, 1 << 21).ok_or("no scratch VA space")?;
    let exit_ep = OwnedObject::new(ObjectType::Endpoint, 0).map_err(|e| format!("exit_ep: {e:?}"))?;
    let mock_net_ep = OwnedObject::new(ObjectType::Endpoint, 0).map_err(|e| format!("mock_net_ep: {e:?}"))?;
    let mock_note = OwnedObject::new(ObjectType::Notification, 0).map_err(|e| format!("mock_note: {e:?}"))?;
    let browser_net_ep = OwnedObject::new(ObjectType::Endpoint, 0).map_err(|e| format!("browser_net_ep: {e:?}"))?;
    let browser_tab_ep = OwnedObject::new(ObjectType::Endpoint, 0).map_err(|e| format!("browser_tab_ep: {e:?}"))?;

    let parent = Parent { fault: exit_ep.cap(), ..Parent::of(info, exit_ep.cap(), scratch) };

    // Build test PKI and place Test Root CA DER into a read-only Frame for `browser-net`.
    let pki = TestPki::generate();
    let ca_frame = SharedMemory::new(12).map_err(|e| format!("ca_frame: {e:?}"))?;
    ca_frame.shared().write_bytes(0, &pki.ca_der);

    let mut netd = MockHttpsNetd::new(mock_net_ep.cap(), mock_note.cap(), pki);
    let mut netd_listener = Listener::new(mock_net_ep.cap());

    // 1. Spawn isolated `browser-net` (grant 0: own endpoint, grant 1: mock silica.net.Tcp, grant 2: read-only ca-certs Frame).
    let net_child = {
        let img = read_image(FILE_BROWSER_NET)?;
        let grants = [
            Grant::lend(browser_net_ep.cap(), Rights::ALL),
            Grant::lend(mock_net_ep.cap(), CALL_RIGHTS),
            Grant::lend(ca_frame.frame(), Rights::READ),
        ];
        let mut prog = Program::new(&img, 1);
        prog.mem_bits = 23; // 8 MiB
        prog.grants = &grants;
        prog.says_serving = Some((mock_note.cap(), SIG_NET_SERVING));
        spawn(&parent, &prog).map_err(|e| format!("spawn browser-net: {e:?}"))?
    };
    let _ = mem::trim();

    // Pump MockHttpsNetd until `browser-net` finishes `add_memory` + `open_dns` and calls `serving()`.
    wait_for_signal(&mut netd_listener, &mut netd, SIG_NET_SERVING, 10)?;

    // Mint two scoped capabilities to `browser-net`:
    // - `fetch_only_net`: ONLY `fetch` scope (same exact scope granted to `browser-content`).
    // - `trusted_shell_net`: `fetch + download + admin` scopes (held exclusively by trusted shell).
    let fetch_scope_badge = 1u64 | (scope::BROWSER_NET_FETCH << scope::SHIFT);
    let shell_scope_badge = 2u64 | ((scope::BROWSER_NET_FETCH | scope::BROWSER_NET_DOWNLOAD | scope::BROWSER_NET_ADMIN) << scope::SHIFT);

    let fetch_only_handle = derive_handle(browser_net_ep.cap(), CALL_RIGHTS, fetch_scope_badge).ok_or("derive fetch_only_handle")?;
    let shell_net_handle = derive_handle(browser_net_ep.cap(), CALL_RIGHTS, shell_scope_badge).ok_or("derive shell_net_handle")?;
    let mut fetch_only_net = net_proto::Client::<Channel, Handle>::from(Channel::within(fetch_only_handle.cap(), RPC_LIMIT));
    let mut shell_net = net_proto::Client::<Channel, Handle>::from(Channel::within(shell_net_handle.cap(), RPC_LIMIT));

    // 2. Spawn isolated `browser-content` holding ONLY `browser-net:fetch` (ZERO FS, ZERO TCP/DNS, ZERO devices!).
    let content_mem_bits: u8 = 23; // 8 MiB
    let _ = mem::trim();
    let content_child = {
        let img = read_image(FILE_BROWSER_CONTENT)?;
        let grants = [Grant::lend(browser_tab_ep.cap(), Rights::ALL), Grant::badged(browser_net_ep.cap(), CALL_RIGHTS, fetch_scope_badge)];
        let mut prog = Program::new(&img, 2);
        prog.mem_bits = content_mem_bits;
        prog.grants = &grants;
        spawn(&parent, &prog).map_err(|e| format!("spawn browser-content: {e:?}"))?
    };
    let _ = mem::trim();

    let mut tab = tab_proto::Client::<Channel, Handle>::from(Channel::within(browser_tab_ep.cap(), RPC_LIMIT));

    // Attach lent pixel Frame (640x400 = 1 MiB) + 4 KiB UiEvent ring + wake Notification.
    let (vw, vh) = (640u32, 400u32);
    let tab_pixels = SharedMemory::new(20).map_err(|e| format!("tab_pixels: {e:?}"))?;
    let tab_events = SharedMemory::new(12).map_err(|e| format!("tab_events: {e:?}"))?;
    let mut events_tx = ring::Producer::<RECORD_SIZE>::new(tab_events.shared(), UI_EVENT_RING_CAP).ok_or("events_tx")?;
    tab.attach(
        derive_handle(tab_pixels.frame(), RW, 0).ok_or("px handle")?,
        vw,
        vh,
        derive_handle(tab_events.frame(), RW, 0).ok_or("ev handle")?,
        derive_handle(mock_note.cap(), Rights::WRITE, SIG_TAB_WAKE).ok_or("wake handle")?,
    )
    .map_err(|e| format!("tab.attach: {e:?}"))?;

    // =======================================================================
    // Gate 1: browser.scope_isolation (ATTACK FIRST!)
    // =======================================================================
    {
        let dl_probe = SharedMemory::new(12).map_err(|e| format!("dl_probe: {e:?}"))?;
        let dl_res = fetch_only_net.read_download(1, derive_handle(dl_probe.frame(), RW, 0).ok_or("dl_probe h")?, 0, 4096);
        if !matches!(dl_res, Err(CallError::Transport(TransportError::PermissionDenied))) {
            return Err(format!("fetch-only cap was NOT refused on read_download: {dl_res:?}"));
        }

        let admin_res = fetch_only_net.clear_origin("");
        if !matches!(admin_res, Err(CallError::Transport(TransportError::PermissionDenied))) {
            return Err(format!("fetch-only cap was NOT refused on clear_origin: {admin_res:?}"));
        }

        let ready = derive_handle(mock_note.cap(), Rights::WRITE, SIG_NET_READY).ok_or("ready h")?;
        let file_res = fetch_only_net.fetch_start("", "GET", "file:///etc/passwd", Array::new(&[] as &[HeaderPair<'_>]), &[], ready);
        if !matches!(file_res, Err(CallError::Error(NetError::Denied | NetError::Invalid))) {
            return Err(format!("file:///etc/passwd was NOT refused by browser-net: {file_res:?}"));
        }

        let tab_file_res = tab.navigate("file:///etc/passwd");
        if !matches!(tab_file_res, Err(CallError::Error(TabError::Invalid))) {
            return Err(format!("file:///etc/passwd was NOT refused by browser-content: {tab_file_res:?}"));
        }

        let ready2 = derive_handle(mock_note.cap(), Rights::WRITE, SIG_NET_READY).ok_or("ready2 h")?;
        let bad_hdr = [HeaderPair { name: "X-Inject", value: "ok\r\nEvil: 1" }];
        let crlf_res = fetch_only_net.fetch_start(
            "https://app.silica.test:8443",
            "GET",
            "https://app.silica.test:8443/login",
            Array::new(&bad_hdr),
            &[],
            ready2,
        );
        if !matches!(crlf_res, Err(CallError::Error(NetError::Invalid))) {
            return Err(format!("CRLF header injection was NOT refused: {crlf_res:?}"));
        }
    }
    println!("TEST browser.scope_isolation PASS");

    // =======================================================================
    // Gate 2: browser.tls_reject_untrusted (ATTACK FIRST!)
    // =======================================================================
    {
        let res_untrusted = fetch_with_pump(
            &mut shell_net,
            &mut netd_listener,
            &mut netd,
            "https://untrusted.silica.test:8443",
            "GET",
            "https://untrusted.silica.test:8443/login",
        );
        if res_untrusted != Err(NetError::TlsFailed) {
            return Err(format!("untrusted CA cert was NOT rejected with TlsFailed: {res_untrusted:?}"));
        }

        let res_wronghost = fetch_with_pump(
            &mut shell_net,
            &mut netd_listener,
            &mut netd,
            "https://wronghost.silica.test:8443",
            "GET",
            "https://wronghost.silica.test:8443/login",
        );
        if res_wronghost != Err(NetError::TlsFailed) {
            return Err(format!("wrong-hostname cert was NOT rejected with TlsFailed: {res_wronghost:?}"));
        }
    }
    println!("TEST browser.tls_reject_untrusted PASS");

    // =======================================================================
    // Gate 3: browser.login_and_form
    // =======================================================================
    {
        tab.navigate("https://app.silica.test:8443/login").map_err(|e| format!("navigate /login: {e:?}"))?;
        let first = wait_tab_loaded(&mut tab, &mut netd_listener, &mut netd, Some("Silica Portal"), false)?;
        if !first.tls_verified || first.title != "Silica Portal" {
            return Err(format!("login page unexpected: title={:?} tls_verified={}", first.title, first.tls_verified));
        }
        let (hash1, distinct1) = hash_pixels(&tab_pixels, vw, vh);
        if distinct1 < 2 {
            return Err(String::from("login page rendered blank framebuffer"));
        }

        // Navigate again to verify deterministic golden pixel rendering!
        tab.navigate("https://app.silica.test:8443/login").map_err(|e| format!("navigate /login #2: {e:?}"))?;
        let _second = wait_tab_loaded(&mut tab, &mut netd_listener, &mut netd, Some("Silica Portal"), false)?;
        let (hash2, _) = hash_pixels(&tab_pixels, vw, vh);
        if hash1 != hash2 {
            return Err(format!("non-deterministic login pixel hash: {hash1:#x} vs {hash2:#x}"));
        }

        // Inspect A11y tree, focus & type credentials, activate Submit!
        let nodes = collect_tab_a11y(&mut tab)?;
        let user_id = nodes
            .iter()
            .find(|n| n.role == DomRole::TextInput.raw() && n.name == "user")
            .map(|n| n.id)
            .ok_or("missing A11y TextInput 'user'")?;
        let pass_id = nodes
            .iter()
            .find(|n| n.role == DomRole::TextInput.raw() && n.name == "pass")
            .map(|n| n.id)
            .ok_or("missing A11y TextInput 'pass'")?;
        let submit_id = nodes
            .iter()
            .find(|n| n.role == DomRole::Button.raw() && n.name == "Sign In")
            .map(|n| n.id)
            .ok_or("missing A11y Button 'Sign In'")?;

        tab.a11y_perform(user_id, A11yAction::Focus.raw()).map_err(|e| format!("focus user: {e:?}"))?;
        push_ascii_keys(&mut events_tx, "operator");
        tab.a11y_perform(pass_id, A11yAction::Focus.raw()).map_err(|e| format!("focus pass: {e:?}"))?;
        push_ascii_keys(&mut events_tx, "silica2026");
        tab.a11y_perform(submit_id, A11yAction::Activate.raw()).map_err(|e| format!("submit form: {e:?}"))?;

        let dash = wait_tab_loaded(&mut tab, &mut netd_listener, &mut netd, Some("Dashboard"), false)?;
        if !dash.tls_verified || dash.title != "Dashboard" {
            return Err(format!("Dashboard unexpected: title={:?} tls_verified={}", dash.title, dash.tls_verified));
        }
        let (hash_dash, distinct_dash) = hash_pixels(&tab_pixels, vw, vh);
        if distinct_dash < 2 || hash_dash == hash1 {
            return Err(String::from("Dashboard pixels did not update after authenticated POST /login"));
        }

        // Confirm origin-scoped session cookie is attached on subsequent GET /dashboard.
        let (status, _, tls_ok) = fetch_with_pump(
            &mut shell_net,
            &mut netd_listener,
            &mut netd,
            "https://app.silica.test:8443",
            "GET",
            "https://app.silica.test:8443/dashboard",
        )
        .map_err(|e| format!("GET /dashboard failed: {e:?}"))?;
        if status != 200 || !tls_ok {
            return Err(format!("authenticated GET /dashboard expected 200+TLS, got status={status} tls={tls_ok}"));
        }
    }
    println!("TEST browser.login_and_form PASS");

    // =======================================================================
    // Gate 4: browser.cookie_partition
    // =======================================================================
    {
        let (status, _, tls_ok) = fetch_with_pump(
            &mut shell_net,
            &mut netd_listener,
            &mut netd,
            "https://evil.silica.test:8443",
            "GET",
            "https://evil.silica.test:8443/dashboard",
        )
        .map_err(|e| format!("cross-origin fetch to evil.silica.test failed: {e:?}"))?;
        if netd.evil_saw_cookie || status != 401 || !tls_ok {
            return Err(format!("cookie partition violated: evil_saw_cookie={} status={status} tls={tls_ok}", netd.evil_saw_cookie));
        }
    }
    println!("TEST browser.cookie_partition PASS");

    // =======================================================================
    // Gate 5: browser.atomic_download
    // =======================================================================
    {
        let nodes = collect_tab_a11y(&mut tab)?;
        let dl_link_id = nodes
            .iter()
            .find(|n| n.role == DomRole::Link.raw() && n.name == "Download Report")
            .map(|n| n.id)
            .ok_or("missing A11y Link 'Download Report' on Dashboard")?;

        tab.a11y_perform(dl_link_id, A11yAction::Activate.raw()).map_err(|e| format!("activate download link: {e:?}"))?;
        let dl_info = wait_tab_loaded(&mut tab, &mut netd_listener, &mut netd, None, true)?;
        if dl_info.pending_download_id == 0 || dl_info.pending_download_name != "report.txt" {
            return Err(format!(
                "unexpected pending download: id={} name={:?}",
                dl_info.pending_download_id, dl_info.pending_download_name
            ));
        }

        // Trusted shell streams confirmed download via `download`-scoped `read_download` into lent Frame.
        let xfer = SharedMemory::new(14).map_err(|e| format!("xfer frame: {e:?}"))?; // 16 KiB
        let mut received = Vec::new();
        let mut offset = 0u64;
        loop {
            let fh = derive_handle(xfer.frame(), RW, 0).ok_or("xfer handle")?;
            let rep = shell_net
                .read_download(dl_info.pending_download_id, fh, offset, xfer.shared().len() as u32)
                .map_err(|e| format!("read_download: {e:?}"))?;
            let n = rep.read as usize;
            if n > 0 {
                let mut chunk = vec![0u8; n];
                xfer.shared().read_bytes(0, &mut chunk);
                received.extend_from_slice(&chunk);
                offset += n as u64;
            }
            if rep.done || n == 0 {
                break;
            }
        }
        if received != REPORT_PAYLOAD {
            return Err(format!("downloaded payload mismatch: got {} bytes", received.len()));
        }

        // Atomic write + sync + rename + sync into `Downloads/report.txt` on `fsd`.
        let final_name = sanitize_filename(&dl_info.pending_download_name);
        let tmp_name = sanitize_filename(&format!("{final_name}.part"));
        let mut downloads = open_or_create_downloads_dir()?;
        let _ = downloads.unlink(&tmp_name);
        let created = downloads.create_file(&tmp_name).map_err(|e| format!("create_file {tmp_name}: {e:?}"))?;
        let mut wf = file_proto::Client::<Channel, Handle>::from(Channel::owned_within(created.file, RPC_LIMIT));
        wf.write(0, &received).map_err(|e| format!("file.write: {e:?}"))?;
        wf.sync().map_err(|e| format!("file.sync: {e:?}"))?;
        drop(wf);

        let _ = downloads.unlink(&final_name);
        downloads.rename(&tmp_name, &final_name).map_err(|e| format!("rename: {e:?}"))?;
        downloads.sync().map_err(|e| format!("downloads.sync: {e:?}"))?;

        // Read back from `fsd` and verify exact bytes persisted!
        let opened = downloads.open_file(&final_name, FILE_RO_RIGHTS).map_err(|e| format!("open_file {final_name}: {e:?}"))?;
        let mut rf = file_proto::Client::<Channel, Handle>::from(Channel::owned_within(opened.file, RPC_LIMIT));
        let read_back = rf.read(0, 4096).map_err(|e| format!("file.read: {e:?}"))?;
        if read_back.data != REPORT_PAYLOAD {
            return Err(String::from("Downloads/report.txt read-back bytes mismatch"));
        }
    }
    println!("TEST browser.atomic_download PASS");

    // =======================================================================
    // Gate 6: browser.crash_and_revoke
    // =======================================================================
    {
        let _ = mem::trim();
        let avail_before_kill = mem::available();
        content_child.destroy().map_err(|e| format!("content_child.destroy: {e:?}"))?;
        let _ = mem::trim();
        let avail_after_kill = mem::available();

        let reclaimed = avail_after_kill.saturating_sub(avail_before_kill);
        let expected_budget = 1u64 << content_mem_bits;
        if reclaimed < expected_budget {
            return Err(format!("browser-content memory not 100% reclaimed: reclaimed={reclaimed} expected>={expected_budget}"));
        }

        // Calling destroyed tab endpoint must fail (PeerGone).
        if tab.poll_frame().is_ok() {
            return Err(String::from("destroyed browser-content tab still responded"));
        }

        // Verify `browser-net` stays alive & responsive after `browser-content` is killed!
        shell_net.clear_origin("").map_err(|e| format!("browser-net clear_origin after content kill: {e:?}"))?;
        let (status, _, tls_ok) = fetch_with_pump(
            &mut shell_net,
            &mut netd_listener,
            &mut netd,
            "https://app.silica.test:8443",
            "GET",
            "https://app.silica.test:8443/login",
        )
        .map_err(|e| format!("browser-net post-kill fetch failed: {e:?}"))?;
        if status != 200 || !tls_ok {
            return Err(format!("browser-net post-kill fetch unexpected: status={status} tls={tls_ok}"));
        }
    }
    println!("TEST browser.crash_and_revoke PASS");

    // Cleanly destroy `browser-net` before exiting.
    let _ = net_child.destroy();
    Ok(())
}
