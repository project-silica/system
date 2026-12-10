//! Capability-scoped `wasi:http/types@0.2.*` and
//! `wasi:http/outgoing-handler@0.2.*` over `silica-net` (`http://`) and
//! `silica-tls` (`https://`).
//!
//! Default-deny: unless BOTH `http=1` AND `tcp=<grant>` are explicitly granted,
//! every outgoing HTTP request fails closed immediately (`HTTP-request-denied`)
//! without touching DNS, TCP, or any ambient authority. HTTPS trusts ONLY root
//! CAs loaded from an explicit `ca=<grant>` read-only frame/file capability.

use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;
use silica_net::dns::{DnsResolver, Error as DnsError, Failure as DnsFailure};
use silica_net::tcp::{Error as TcpError, Failure as TcpFailure, Peer, Read, Stream as TcpStream, Tcp};
use silica_protocols::fs::file;
use silica_rt::ipc::Channel;
use silica_rt::mem::Lent;
use silica_rt::slots;
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_tls::{ClientConfig, ClientConn, Error as TlsError, TrustAnchors};

/// Maximum HTTP response header section size (16 KiB).
pub const MAX_RESPONSE_HEADER_BYTES: usize = 16 * 1024;
/// Maximum HTTP response body size buffered in a single response (16 MiB).
pub const MAX_RESPONSE_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Maximum HTTP request body size buffered (4 MiB).
pub const MAX_REQUEST_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of headers allowed in a [`Fields`] map.
pub const MAX_HEADERS: usize = 128;
/// Maximum size of a `ca=<grant>` trust-anchor file/frame (256 KiB).
const MAX_CA_BYTES: usize = 256 * 1024;

/// `wasi:http/types::header-error` discriminants.
pub mod header_error {
    pub const INVALID_SYNTAX: u8 = 0;
    pub const FORBIDDEN: u8 = 1;
    pub const IMMUTABLE: u8 = 2;
}

/// `wasi:http/types::error-code` discriminants (WASI 0.2.0).
#[allow(dead_code)]
pub mod error_code {
    pub const DNS_TIMEOUT: u8 = 0;
    pub const DNS_ERROR: u8 = 1;
    pub const DESTINATION_NOT_FOUND: u8 = 2;
    pub const DESTINATION_UNAVAILABLE: u8 = 3;
    pub const DESTINATION_IP_PROHIBITED: u8 = 4;
    pub const DESTINATION_IP_UNROUTABLE: u8 = 5;
    pub const CONNECTION_REFUSED: u8 = 6;
    pub const CONNECTION_TERMINATED: u8 = 7;
    pub const CONNECTION_TIMEOUT: u8 = 8;
    pub const CONNECTION_READ_TIMEOUT: u8 = 9;
    pub const CONNECTION_WRITE_TIMEOUT: u8 = 10;
    pub const CONNECTION_LIMIT_REACHED: u8 = 11;
    pub const TLS_PROTOCOL_ERROR: u8 = 12;
    pub const TLS_CERTIFICATE_ERROR: u8 = 13;
    pub const TLS_ALERT_RECEIVED: u8 = 14;
    pub const HTTP_REQUEST_DENIED: u8 = 15;
    pub const HTTP_REQUEST_LENGTH_REQUIRED: u8 = 16;
    pub const HTTP_REQUEST_BODY_SIZE: u8 = 17;
    pub const HTTP_REQUEST_TRAILER_SIZE: u8 = 18;
    pub const HTTP_REQUEST_TRAILER_SECTION_SIZE: u8 = 19;
    pub const HTTP_RESPONSE_INCOMPLETE: u8 = 20;
    pub const HTTP_RESPONSE_HEADER_SECTION_SIZE: u8 = 21;
    pub const HTTP_RESPONSE_HEADER_SIZE: u8 = 22;
    pub const HTTP_RESPONSE_BODY_SIZE: u8 = 23;
    pub const HTTP_RESPONSE_TRAILER_SECTION_SIZE: u8 = 24;
    pub const HTTP_RESPONSE_TRAILER_SIZE: u8 = 25;
    pub const HTTP_RESPONSE_TRANSFER_CODING: u8 = 26;
    pub const HTTP_RESPONSE_CONTENT_CODING: u8 = 27;
    pub const HTTP_RESPONSE_TIMEOUT: u8 = 28;
    pub const HTTP_UPGRADE_FAILED: u8 = 29;
    pub const HTTP_PROTOCOL_ERROR: u8 = 30;
    pub const LOOP_DETECTED: u8 = 31;
    pub const CONFIGURATION_ERROR: u8 = 32;
    pub const INTERNAL_ERROR: u8 = 33;
}

/// Structured WASI HTTP error mapped onto canonical ABI `error-code`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HttpError {
    DnsTimeout,
    DnsError,
    DestinationNotFound,
    DestinationIpUnroutable,
    ConnectionRefused,
    ConnectionTerminated,
    ConnectionTimeout,
    ConnectionReadTimeout,
    ConnectionWriteTimeout,
    ConnectionLimitReached,
    TlsProtocolError,
    TlsCertificateError,
    TlsAlertReceived(u8),
    HttpRequestDenied,
    HttpResponseIncomplete,
    HttpResponseHeaderSectionSize(u32),
    HttpResponseBodySize(u64),
    HttpProtocolError,
    ConfigurationError,
    InternalError(String),
}

impl HttpError {
    /// Canonical ABI discriminant in `wasi:http/types::error-code`.
    pub fn tag(&self) -> u8 {
        match self {
            HttpError::DnsTimeout => error_code::DNS_TIMEOUT,
            HttpError::DnsError => error_code::DNS_ERROR,
            HttpError::DestinationNotFound => error_code::DESTINATION_NOT_FOUND,
            HttpError::DestinationIpUnroutable => error_code::DESTINATION_IP_UNROUTABLE,
            HttpError::ConnectionRefused => error_code::CONNECTION_REFUSED,
            HttpError::ConnectionTerminated => error_code::CONNECTION_TERMINATED,
            HttpError::ConnectionTimeout => error_code::CONNECTION_TIMEOUT,
            HttpError::ConnectionReadTimeout => error_code::CONNECTION_READ_TIMEOUT,
            HttpError::ConnectionWriteTimeout => error_code::CONNECTION_WRITE_TIMEOUT,
            HttpError::ConnectionLimitReached => error_code::CONNECTION_LIMIT_REACHED,
            HttpError::TlsProtocolError => error_code::TLS_PROTOCOL_ERROR,
            HttpError::TlsCertificateError => error_code::TLS_CERTIFICATE_ERROR,
            HttpError::TlsAlertReceived(_) => error_code::TLS_ALERT_RECEIVED,
            HttpError::HttpRequestDenied => error_code::HTTP_REQUEST_DENIED,
            HttpError::HttpResponseIncomplete => error_code::HTTP_RESPONSE_INCOMPLETE,
            HttpError::HttpResponseHeaderSectionSize(_) => error_code::HTTP_RESPONSE_HEADER_SECTION_SIZE,
            HttpError::HttpResponseBodySize(_) => error_code::HTTP_RESPONSE_BODY_SIZE,
            HttpError::HttpProtocolError => error_code::HTTP_PROTOCOL_ERROR,
            HttpError::ConfigurationError => error_code::CONFIGURATION_ERROR,
            HttpError::InternalError(_) => error_code::INTERNAL_ERROR,
        }
    }
}

/// WASI HTTP method (`wasi:http/types::method`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Head,
    Post,
    Put,
    Delete,
    Connect,
    Options,
    Trace,
    Patch,
    Other(String),
}

impl HttpMethod {
    pub fn as_str(&self) -> &str {
        match self {
            HttpMethod::Get => "GET",
            HttpMethod::Head => "HEAD",
            HttpMethod::Post => "POST",
            HttpMethod::Put => "PUT",
            HttpMethod::Delete => "DELETE",
            HttpMethod::Connect => "CONNECT",
            HttpMethod::Options => "OPTIONS",
            HttpMethod::Trace => "TRACE",
            HttpMethod::Patch => "PATCH",
            HttpMethod::Other(s) => s.as_str(),
        }
    }

    pub fn disc(&self) -> u8 {
        match self {
            HttpMethod::Get => 0,
            HttpMethod::Head => 1,
            HttpMethod::Post => 2,
            HttpMethod::Put => 3,
            HttpMethod::Delete => 4,
            HttpMethod::Connect => 5,
            HttpMethod::Options => 6,
            HttpMethod::Trace => 7,
            HttpMethod::Patch => 8,
            HttpMethod::Other(_) => 9,
        }
    }

    pub fn from_abi(disc: u32, other: Option<&str>) -> Option<Self> {
        match disc {
            0 => Some(HttpMethod::Get),
            1 => Some(HttpMethod::Head),
            2 => Some(HttpMethod::Post),
            3 => Some(HttpMethod::Put),
            4 => Some(HttpMethod::Delete),
            5 => Some(HttpMethod::Connect),
            6 => Some(HttpMethod::Options),
            7 => Some(HttpMethod::Trace),
            8 => Some(HttpMethod::Patch),
            9 => {
                let s = other?;
                if !is_valid_token(s.as_bytes()) {
                    return None;
                }
                Some(HttpMethod::Other(String::from(s)))
            }
            _ => None,
        }
    }
}

/// WASI HTTP scheme (`wasi:http/types::scheme`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HttpScheme {
    Http,
    Https,
    Other(String),
}

impl HttpScheme {
    pub fn disc(&self) -> u8 {
        match self {
            HttpScheme::Http => 0,
            HttpScheme::Https => 1,
            HttpScheme::Other(_) => 2,
        }
    }

    pub fn from_abi(disc: u32, other: Option<&str>) -> Option<Self> {
        match disc {
            0 => Some(HttpScheme::Http),
            1 => Some(HttpScheme::Https),
            2 => {
                let s = other?;
                if s.is_empty() || !s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
                    return None;
                }
                Some(HttpScheme::Other(String::from(s)))
            }
            _ => None,
        }
    }
}

/// RFC 9110 HTTP token byte (`tchar`).
pub fn is_valid_token(b: &[u8]) -> bool {
    !b.is_empty()
        && b.len() <= 256
        && b.iter().all(|&c| {
            c.is_ascii_alphanumeric()
                || matches!(c, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
        })
}

/// Validate an HTTP header value: strictly forbids `\r`, `\n`, and `\0`
/// (prevents CRLF header injection / request splitting).
pub fn is_valid_header_value(v: &[u8]) -> bool {
    if v.len() > 8192 {
        return false;
    }
    v.iter().all(|&b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

/// Validate a request `path-with-query` (must start with `/` or be `*`, no
/// whitespace, CTL, `\r`, `\n`, or `\0`).
pub fn is_valid_path_with_query(p: &str) -> bool {
    if p.is_empty() || p.len() > 8192 {
        return false;
    }
    if !p.starts_with('/') && p != "*" {
        return false;
    }
    p.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Validate an HTTP `authority` (`host` or `host:port`) and return `(host, port)`.
pub fn parse_authority(authority: &str, default_port: u16) -> Result<(&str, u16), HttpError> {
    if authority.is_empty() || authority.len() > 512 {
        return Err(HttpError::HttpProtocolError);
    }
    if !authority.bytes().all(|b| (0x21..=0x7e).contains(&b))
        || authority.contains('@')
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('[')
        || authority.contains(']')
    {
        return Err(HttpError::HttpProtocolError);
    }
    if let Some((host, port_s)) = authority.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return Err(HttpError::HttpProtocolError);
        }
        let port = port_s.parse::<u16>().map_err(|_| HttpError::HttpProtocolError)?;
        if port == 0 {
            return Err(HttpError::HttpProtocolError);
        }
        Ok((host, port))
    } else {
        Ok((authority, default_port))
    }
}

/// Check forbidden request/response header names per WASI HTTP 0.2.
fn is_forbidden_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-authenticate")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("upgrade")
}

/// WASI HTTP `fields` resource (`headers` / `trailers`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fields {
    entries: Vec<(String, Vec<u8>)>,
    pub immutable: bool,
}

impl Fields {
    pub fn new() -> Self {
        Self { entries: Vec::new(), immutable: false }
    }

    pub fn from_list(entries: Vec<(String, Vec<u8>)>) -> Result<Self, u8> {
        let mut f = Self::new();
        for (k, v) in entries {
            f.append(&k, v)?;
        }
        Ok(f)
    }

    pub fn get(&self, name: &str) -> Vec<Vec<u8>> {
        self.entries.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone()).collect()
    }

    pub fn has(&self, name: &str) -> bool {
        self.entries.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
    }

    pub fn set(&mut self, name: &str, values: Vec<Vec<u8>>) -> Result<(), u8> {
        if self.immutable {
            return Err(header_error::IMMUTABLE);
        }
        if !is_valid_token(name.as_bytes()) {
            return Err(header_error::INVALID_SYNTAX);
        }
        if is_forbidden_header(name) {
            return Err(header_error::FORBIDDEN);
        }
        for v in &values {
            if !is_valid_header_value(v) {
                return Err(header_error::INVALID_SYNTAX);
            }
        }
        self.entries.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        if self.entries.len().saturating_add(values.len()) > MAX_HEADERS {
            return Err(header_error::INVALID_SYNTAX);
        }
        let lower = name.to_ascii_lowercase();
        for v in values {
            self.entries.push((lower.clone(), v));
        }
        Ok(())
    }

    pub fn delete(&mut self, name: &str) -> Result<(), u8> {
        if self.immutable {
            return Err(header_error::IMMUTABLE);
        }
        if !is_valid_token(name.as_bytes()) {
            return Err(header_error::INVALID_SYNTAX);
        }
        self.entries.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        Ok(())
    }

    pub fn append(&mut self, name: &str, value: Vec<u8>) -> Result<(), u8> {
        if self.immutable {
            return Err(header_error::IMMUTABLE);
        }
        if !is_valid_token(name.as_bytes()) || !is_valid_header_value(&value) {
            return Err(header_error::INVALID_SYNTAX);
        }
        if is_forbidden_header(name) {
            return Err(header_error::FORBIDDEN);
        }
        if self.entries.len() >= MAX_HEADERS {
            return Err(header_error::INVALID_SYNTAX);
        }
        self.entries.push((name.to_ascii_lowercase(), value));
        Ok(())
    }

    /// Insert a response header parsed from the wire (allows hop-by-hop headers
    /// returned by the peer while still enforcing syntax & bounds).
    fn push_response_header(&mut self, name: &str, value: Vec<u8>) -> Result<(), HttpError> {
        if !is_valid_token(name.as_bytes()) || !is_valid_header_value(&value) || self.entries.len() >= MAX_HEADERS {
            return Err(HttpError::HttpProtocolError);
        }
        self.entries.push((name.to_ascii_lowercase(), value));
        Ok(())
    }

    pub fn entries(&self) -> &[(String, Vec<u8>)] {
        &self.entries
    }

    pub fn clone_mutable(&self) -> Self {
        Self { entries: self.entries.clone(), immutable: false }
    }
}

/// Shared request body buffer written through `wasi:io/streams::output-stream`.
pub type BodyBuf = Rc<RefCell<Vec<u8>>>;

/// WASI HTTP `outgoing-request` resource.
pub struct OutgoingRequest {
    pub method: HttpMethod,
    pub path_with_query: Option<String>,
    pub scheme: Option<HttpScheme>,
    pub authority: Option<String>,
    pub headers: Rc<RefCell<Fields>>,
    pub body_buf: BodyBuf,
    pub body_taken: bool,
}

impl OutgoingRequest {
    pub fn new(headers: Fields) -> Self {
        Self {
            method: HttpMethod::Get,
            path_with_query: None,
            scheme: None,
            authority: None,
            headers: Rc::new(RefCell::new(headers)),
            body_buf: Rc::new(RefCell::new(Vec::new())),
            body_taken: false,
        }
    }
}

/// WASI HTTP `outgoing-body` resource.
pub struct OutgoingBody {
    pub buf: BodyBuf,
    pub stream_taken: bool,
}

/// WASI HTTP `request-options` resource (durations in nanoseconds).
#[derive(Clone, Debug, Default)]
pub struct RequestOptions {
    pub connect_timeout: Option<u64>,
    pub first_byte_timeout: Option<u64>,
    pub between_bytes_timeout: Option<u64>,
}

/// WASI HTTP `incoming-response` resource.
#[derive(Debug, PartialEq, Eq)]
pub struct IncomingResponse {
    pub status: u16,
    pub headers: Fields,
    pub body: Option<Vec<u8>>,
}

/// WASI HTTP `incoming-body` resource.
pub struct IncomingBody {
    pub body: Option<Vec<u8>>,
}

/// WASI HTTP `future-incoming-response` resource.
pub struct FutureIncomingResponse {
    pub result: Option<Result<IncomingResponse, HttpError>>,
}

/// WASI HTTP `future-trailers` resource.
pub struct FutureTrailers {
    pub consumed: bool,
}

// ---------------------------------------------------------------------------
// Strict HTTP/1.1 request serializer & bounded response parser
// ---------------------------------------------------------------------------

/// Serialize an [`OutgoingRequest`] into strict HTTP/1.1 wire bytes.
///
/// Re-validates method, path-with-query, authority, and every header name/value
/// to guarantee CRLF injection and request smuggling are impossible.
pub fn serialize_http1_request(req: &OutgoingRequest) -> Result<(String, u16, bool, Vec<u8>), HttpError> {
    let is_https = match &req.scheme {
        Some(HttpScheme::Http) => false,
        Some(HttpScheme::Https) | None => true,
        Some(HttpScheme::Other(_)) => return Err(HttpError::HttpProtocolError),
    };
    let default_port = if is_https { 443 } else { 80 };
    let authority = req.authority.as_deref().ok_or(HttpError::HttpProtocolError)?;
    let (host, port) = parse_authority(authority, default_port)?;

    let method = req.method.as_str();
    if !is_valid_token(method.as_bytes()) {
        return Err(HttpError::HttpProtocolError);
    }

    let path = req.path_with_query.as_deref().unwrap_or("/");
    if !is_valid_path_with_query(path) {
        return Err(HttpError::HttpProtocolError);
    }

    let body = req.body_buf.borrow();
    if body.len() > MAX_REQUEST_BODY_BYTES {
        return Err(HttpError::HttpProtocolError);
    }

    let mut wire = Vec::with_capacity(256 + body.len());
    wire.extend_from_slice(method.as_bytes());
    wire.push(b' ');
    wire.extend_from_slice(path.as_bytes());
    wire.extend_from_slice(b" HTTP/1.1\r\n");

    let headers = req.headers.borrow();
    let mut has_host = false;
    let mut has_content_length = false;
    let mut header_bytes = wire.len();

    for (k, v) in headers.entries() {
        if !is_valid_token(k.as_bytes()) || !is_valid_header_value(v) || is_forbidden_header(k) {
            return Err(HttpError::HttpProtocolError);
        }
        if k.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        if k.eq_ignore_ascii_case("content-length") {
            has_content_length = true;
        }
        header_bytes = header_bytes.saturating_add(k.len() + 2 + v.len() + 2);
        if header_bytes > MAX_RESPONSE_HEADER_BYTES {
            return Err(HttpError::HttpProtocolError);
        }
        wire.extend_from_slice(k.as_bytes());
        wire.extend_from_slice(b": ");
        wire.extend_from_slice(v);
        wire.extend_from_slice(b"\r\n");
    }

    if !has_host {
        wire.extend_from_slice(b"host: ");
        wire.extend_from_slice(authority.as_bytes());
        wire.extend_from_slice(b"\r\n");
    }
    if !has_content_length && !body.is_empty() {
        let cl = format!("content-length: {}\r\n", body.len());
        wire.extend_from_slice(cl.as_bytes());
    }
    wire.extend_from_slice(b"connection: close\r\n\r\n");
    wire.extend_from_slice(&body);

    Ok((String::from(host), port, is_https, wire))
}

/// Parsed HTTP/1.1 response head.
struct ParsedHead {
    status: u16,
    headers: Fields,
    content_length: Option<usize>,
    chunked: bool,
    body_start: usize,
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_response_head(buf: &[u8]) -> Result<Option<ParsedHead>, HttpError> {
    let Some(end) = find_header_end(buf) else {
        if buf.len() > MAX_RESPONSE_HEADER_BYTES {
            return Err(HttpError::HttpResponseHeaderSectionSize(buf.len() as u32));
        }
        return Ok(None);
    };
    let head_len = end + 4;
    if head_len > MAX_RESPONSE_HEADER_BYTES {
        return Err(HttpError::HttpResponseHeaderSectionSize(head_len as u32));
    }

    let head_bytes = &buf[..end];
    let head_str = core::str::from_utf8(head_bytes).map_err(|_| HttpError::HttpProtocolError)?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().ok_or(HttpError::HttpProtocolError)?;
    if status_line.contains('\r') || status_line.contains('\n') {
        return Err(HttpError::HttpProtocolError);
    }

    // Status-line: HTTP/1.x SP 3DIGIT [SP reason-phrase]
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().ok_or(HttpError::HttpProtocolError)?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(HttpError::HttpProtocolError);
    }
    let code_s = parts.next().ok_or(HttpError::HttpProtocolError)?;
    if code_s.len() != 3 || !code_s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HttpError::HttpProtocolError);
    }
    let status = code_s.parse::<u16>().map_err(|_| HttpError::HttpProtocolError)?;
    if !(100..=599).contains(&status) {
        return Err(HttpError::HttpProtocolError);
    }

    let mut headers = Fields::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;

    for line in lines {
        if line.is_empty() || line.contains('\r') || line.contains('\n') {
            return Err(HttpError::HttpProtocolError);
        }
        let (name, val_raw) = line.split_once(':').ok_or(HttpError::HttpProtocolError)?;
        // Reject obs-fold or whitespace in header name (RFC 9112 §5.1).
        if !is_valid_token(name.as_bytes()) {
            return Err(HttpError::HttpProtocolError);
        }
        let val = val_raw.trim_matches(|c| c == ' ' || c == '\t');
        if !is_valid_header_value(val.as_bytes()) {
            return Err(HttpError::HttpProtocolError);
        }
        if name.eq_ignore_ascii_case("content-length") {
            let parsed = val.parse::<usize>().map_err(|_| HttpError::HttpProtocolError)?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                // Conflicting Content-Length headers -> reject (smuggling).
                return Err(HttpError::HttpProtocolError);
            }
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") && val.split(',').any(|t| t.trim().eq_ignore_ascii_case("chunked")) {
            chunked = true;
        }
        headers.push_response_header(name, val.as_bytes().to_vec())?;
    }

    if chunked && content_length.is_some() {
        // RFC 9112 §6.3: reject ambiguous Transfer-Encoding + Content-Length.
        return Err(HttpError::HttpProtocolError);
    }
    headers.immutable = true;
    Ok(Some(ParsedHead { status, headers, content_length, chunked, body_start: head_len }))
}

/// Decode a complete RFC 9112 §7.1 `Transfer-Encoding: chunked` body.
/// Returns `Ok(Some(decoded))` when the terminating `0\r\n` chunk is complete,
/// `Ok(None)` if more bytes are needed, or `Err` on syntax/size errors.
fn decode_chunked(raw: &[u8]) -> Result<Option<Vec<u8>>, HttpError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(crlf_rel) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let size_line = core::str::from_utf8(&raw[pos..pos + crlf_rel]).map_err(|_| HttpError::HttpProtocolError)?;
        // Strip optional chunk extension (`;ext=val`).
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || size_hex.len() > 16 || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(HttpError::HttpProtocolError);
        }
        let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| HttpError::HttpProtocolError)?;
        pos += crlf_rel + 2;

        if chunk_len == 0 {
            // Expect empty trailer (`\r\n`) or trailers ending with `\r\n\r\n`.
            if raw[pos..].starts_with(b"\r\n") {
                return Ok(Some(out));
            }
            if raw[pos..].windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(Some(out));
            }
            return Ok(None);
        }

        if out.len().checked_add(chunk_len).is_none_or(|n| n > MAX_RESPONSE_BODY_BYTES) {
            return Err(HttpError::HttpResponseBodySize(MAX_RESPONSE_BODY_BYTES as u64));
        }
        let chunk_end = pos.checked_add(chunk_len).ok_or(HttpError::HttpProtocolError)?;
        let need_end = chunk_end.checked_add(2).ok_or(HttpError::HttpProtocolError)?;
        if raw.len() < need_end {
            return Ok(None);
        }
        if &raw[chunk_end..need_end] != b"\r\n" {
            return Err(HttpError::HttpProtocolError);
        }
        out.extend_from_slice(&raw[pos..chunk_end]);
        pos = need_end;
    }
}

/// Byte stream transport used by [`execute_http`] and [`execute_https`].
pub trait HttpTransport {
    fn write_all(&mut self, data: &[u8]) -> Result<(), HttpError>;
    /// Read up to `max` bytes; `Ok(None)` means clean EOF.
    fn read_some(&mut self, max: usize) -> Result<Option<Vec<u8>>, HttpError>;
}

fn read_http_response<T: HttpTransport>(transport: &mut T, method_is_head: bool) -> Result<IncomingResponse, HttpError> {
    let mut raw = Vec::new();
    let head = loop {
        if let Some(h) = parse_response_head(&raw)? {
            break h;
        }
        match transport.read_some(4096)? {
            Some(chunk) if !chunk.is_empty() => raw.extend_from_slice(&chunk),
            Some(_) => continue,
            None => return Err(HttpError::HttpResponseIncomplete),
        }
    };

    if method_is_head || matches!(head.status, 100..=199 | 204 | 304) {
        return Ok(IncomingResponse { status: head.status, headers: head.headers, body: Some(Vec::new()) });
    }

    let mut body_raw = raw.split_off(head.body_start);

    if head.chunked {
        loop {
            if let Some(decoded) = decode_chunked(&body_raw)? {
                return Ok(IncomingResponse { status: head.status, headers: head.headers, body: Some(decoded) });
            }
            if body_raw.len() > MAX_RESPONSE_BODY_BYTES + 65_536 {
                return Err(HttpError::HttpResponseBodySize(MAX_RESPONSE_BODY_BYTES as u64));
            }
            match transport.read_some(4096)? {
                Some(chunk) if !chunk.is_empty() => body_raw.extend_from_slice(&chunk),
                Some(_) => continue,
                None => return Err(HttpError::HttpResponseIncomplete),
            }
        }
    }

    if let Some(cl) = head.content_length {
        if cl > MAX_RESPONSE_BODY_BYTES {
            return Err(HttpError::HttpResponseBodySize(cl as u64));
        }
        while body_raw.len() < cl {
            match transport.read_some((cl - body_raw.len()).min(8192))? {
                Some(chunk) if !chunk.is_empty() => body_raw.extend_from_slice(&chunk),
                Some(_) => continue,
                None => return Err(HttpError::HttpResponseIncomplete),
            }
        }
        body_raw.truncate(cl);
        return Ok(IncomingResponse { status: head.status, headers: head.headers, body: Some(body_raw) });
    }

    // Close-delimited response body.
    loop {
        match transport.read_some(8192)? {
            Some(chunk) if !chunk.is_empty() => {
                if body_raw.len().saturating_add(chunk.len()) > MAX_RESPONSE_BODY_BYTES {
                    return Err(HttpError::HttpResponseBodySize(MAX_RESPONSE_BODY_BYTES as u64));
                }
                body_raw.extend_from_slice(&chunk);
            }
            Some(_) => continue,
            None => break,
        }
    }
    Ok(IncomingResponse { status: head.status, headers: head.headers, body: Some(body_raw) })
}

fn map_tls_error(e: TlsError) -> HttpError {
    match e {
        TlsError::InvalidCertificate
        | TlsError::UntrustedCertificate
        | TlsError::CertificateExpired
        | TlsError::HostnameMismatch
        | TlsError::BadSignature => HttpError::TlsCertificateError,
        TlsError::Alert(desc) => HttpError::TlsAlertReceived(desc),
        _ => HttpError::TlsProtocolError,
    }
}

/// Execute a plaintext `http://` request/response over `transport`.
pub fn execute_http<T: HttpTransport>(req: &OutgoingRequest, transport: &mut T) -> Result<IncomingResponse, HttpError> {
    let (_, _, _, wire) = serialize_http1_request(req)?;
    transport.write_all(&wire)?;
    read_http_response(transport, req.method == HttpMethod::Head)
}

/// Transport adapter running `silica_tls::ClientConn` over an underlying
/// byte-stream [`HttpTransport`].
struct TlsTransport<'a, T: HttpTransport> {
    inner: &'a mut T,
    tls: ClientConn,
    pending_app: Vec<u8>,
}

impl<'a, T: HttpTransport> TlsTransport<'a, T> {
    fn connect(
        inner: &'a mut T,
        server_name: String,
        trust_anchors: TrustAnchors,
        now_secs: i64,
        random: [u8; 32],
        ephemeral_secret: [u8; 32],
    ) -> Result<Self, HttpError> {
        let cfg = ClientConfig { server_name, alpn: vec![b"http/1.1".to_vec()], trust_anchors, now_secs };
        let mut tls = ClientConn::new(cfg, random, ephemeral_secret).map_err(map_tls_error)?;
        let out = tls.take_outgoing();
        inner.write_all(&out)?;

        while !tls.is_handshake_complete() {
            let chunk = match inner.read_some(4096)? {
                Some(c) if !c.is_empty() => c,
                Some(_) => continue,
                None => return Err(HttpError::TlsProtocolError),
            };
            tls.feed(&chunk).map_err(map_tls_error)?;
            let reply = tls.take_outgoing();
            if !reply.is_empty() {
                inner.write_all(&reply)?;
            }
        }
        let pending_app = tls.read_app_data();
        Ok(Self { inner, tls, pending_app })
    }
}

impl<T: HttpTransport> HttpTransport for TlsTransport<'_, T> {
    fn write_all(&mut self, data: &[u8]) -> Result<(), HttpError> {
        self.tls.write_app_data(data).map_err(map_tls_error)?;
        let out = self.tls.take_outgoing();
        if !out.is_empty() {
            self.inner.write_all(&out)?;
        }
        Ok(())
    }

    fn read_some(&mut self, max: usize) -> Result<Option<Vec<u8>>, HttpError> {
        loop {
            if !self.pending_app.is_empty() {
                let take = max.min(self.pending_app.len());
                let chunk: Vec<u8> = self.pending_app.drain(..take).collect();
                return Ok(Some(chunk));
            }
            if self.tls.is_peer_closed() {
                return Ok(None);
            }
            match self.inner.read_some(4096)? {
                Some(wire) if !wire.is_empty() => {
                    self.tls.feed(&wire).map_err(map_tls_error)?;
                    let reply = self.tls.take_outgoing();
                    if !reply.is_empty() {
                        self.inner.write_all(&reply)?;
                    }
                    self.pending_app.extend_from_slice(&self.tls.read_app_data());
                }
                Some(_) => continue,
                None => return Ok(None),
            }
        }
    }
}

/// Execute a TLS 1.3 `https://` request/response over `transport` verified
/// against explicit capability-scoped `trust_anchors`.
pub fn execute_https<T: HttpTransport>(
    req: &OutgoingRequest,
    transport: &mut T,
    trust_anchors: TrustAnchors,
    now_secs: i64,
    random: [u8; 32],
    ephemeral_secret: [u8; 32],
) -> Result<IncomingResponse, HttpError> {
    let (host, _, _, wire) = serialize_http1_request(req)?;
    let mut tls_io = TlsTransport::connect(transport, host, trust_anchors, now_secs, random, ephemeral_secret)?;
    tls_io.write_all(&wire)?;
    let resp = read_http_response(&mut tls_io, req.method == HttpMethod::Head)?;
    let _ = tls_io.tls.send_close_notify();
    let close = tls_io.tls.take_outgoing();
    if !close.is_empty() {
        let _ = tls_io.inner.write_all(&close);
    }
    Ok(resp)
}

// ---------------------------------------------------------------------------
// Silica capability-scoped TCP / DNS / CA transport
// ---------------------------------------------------------------------------

/// Load capability-scoped [`TrustAnchors`] from a `ca=<grant>` read-only frame
/// or `silica.fs.File` capability. Returns an empty (default-deny) store on any
/// missing or unreadable capability.
pub fn load_trust_anchors(ca_cap: Option<Cap>) -> TrustAnchors {
    let Some(cap) = ca_cap else {
        return TrustAnchors::new();
    };
    let Ok(Some(info)) = sys::inspect_slot(slots::SPACE, cap.0) else {
        return TrustAnchors::new();
    };
    let bytes = match info.ty {
        ObjectType::Frame => {
            let Ok(lent) = Lent::map(cap, info.bits, Rights::READ) else {
                return TrustAnchors::new();
            };
            let len = lent.region().len().min(MAX_CA_BYTES);
            let mut b = vec![0u8; len];
            lent.region().read_bytes(0, &mut b);
            b
        }
        ObjectType::Endpoint => {
            let mut f = file::Client::<Channel, silica_rt::ipc::Handle>::from(Channel::new(cap));
            let mut b = Vec::new();
            let mut off = 0u64;
            while b.len() < MAX_CA_BYTES {
                let want = (MAX_CA_BYTES - b.len()).min(4096) as u32;
                match f.read(off, want) {
                    Ok(r) if r.data.is_empty() => break,
                    Ok(r) => {
                        off = off.saturating_add(r.data.len() as u64);
                        b.extend_from_slice(r.data);
                    }
                    Err(_) => break,
                }
            }
            b
        }
        _ => return TrustAnchors::new(),
    };

    if bytes.windows(27).any(|w| w == b"-----BEGIN CERTIFICATE-----") {
        let trimmed = match bytes.iter().position(|&b| b == 0) {
            Some(i) => &bytes[..i],
            None => &bytes,
        };
        TrustAnchors::from_pem(trimmed).unwrap_or_else(|_| TrustAnchors::new())
    } else {
        TrustAnchors::from_der(&bytes).unwrap_or_else(|_| TrustAnchors::new())
    }
}

fn map_tcp_failure(f: TcpFailure) -> HttpError {
    match f {
        TcpFailure::Refused(TcpError::NotGranted) => HttpError::HttpRequestDenied,
        TcpFailure::Refused(TcpError::NoAddress) => HttpError::DestinationIpUnroutable,
        TcpFailure::Refused(TcpError::NoRoom) => HttpError::ConnectionLimitReached,
        TcpFailure::NoRoom => HttpError::ConnectionLimitReached,
        _ => HttpError::ConnectionRefused,
    }
}

fn map_dns_failure(f: DnsFailure) -> HttpError {
    match f {
        DnsFailure::Refused(DnsError::TimedOut) => HttpError::DnsTimeout,
        DnsFailure::Refused(DnsError::NotFound) => HttpError::DestinationNotFound,
        _ => HttpError::DnsError,
    }
}

struct SilicaTcpTransport {
    tcp: Tcp,
    stream: Option<TcpStream>,
    write_timeout: Option<u64>,
    read_timeout: Option<u64>,
}

impl SilicaTcpTransport {
    fn connect(tcp_cap: Cap, addr: u32, port: u16, opts: &RequestOptions) -> Result<Self, HttpError> {
        let mut tcp = Tcp::new(tcp_cap, 18).map_err(map_tcp_failure)?;
        let stream = tcp.connect(Peer { address: addr, port }).map_err(map_tcp_failure)?;
        Ok(Self {
            tcp,
            stream: Some(stream),
            write_timeout: opts.connect_timeout,
            read_timeout: opts.first_byte_timeout.or(opts.between_bytes_timeout),
        })
    }
}

impl Drop for SilicaTcpTransport {
    fn drop(&mut self) {
        if let Some(mut s) = self.stream.take() {
            s.finish();
            let _ = self.tcp.close(s);
        }
    }
}

impl HttpTransport for SilicaTcpTransport {
    fn write_all(&mut self, mut data: &[u8]) -> Result<(), HttpError> {
        let deadline = self.write_timeout.map(|d| silica_rt::clock().now().saturating_add(d));
        let stream = self.stream.as_mut().ok_or(HttpError::ConnectionTerminated)?;
        while !data.is_empty() {
            match stream.write(data) {
                Ok(0) => {
                    if let Some(dl) = deadline
                        && silica_rt::clock().now() >= dl
                    {
                        return Err(HttpError::ConnectionWriteTimeout);
                    }
                    if stream.sleep_write() {
                        self.tcp.wait(deadline);
                    }
                }
                Ok(n) => data = &data[n..],
                Err(_) => return Err(HttpError::ConnectionTerminated),
            }
        }
        Ok(())
    }

    fn read_some(&mut self, max: usize) -> Result<Option<Vec<u8>>, HttpError> {
        let deadline = self.read_timeout.map(|d| silica_rt::clock().now().saturating_add(d));
        let stream = self.stream.as_mut().ok_or(HttpError::ConnectionTerminated)?;
        let mut buf = vec![0u8; max.clamp(1, 16_384)];
        loop {
            match stream.read(&mut buf) {
                Ok(Read::Bytes(n)) => {
                    buf.truncate(n);
                    return Ok(Some(buf));
                }
                Ok(Read::Closed(0)) => return Ok(None),
                Ok(Read::Closed(_)) => return Err(HttpError::ConnectionTerminated),
                Ok(Read::Empty) => {
                    if let Some(dl) = deadline
                        && silica_rt::clock().now() >= dl
                    {
                        return Err(HttpError::ConnectionReadTimeout);
                    }
                    if stream.sleep_read() {
                        self.tcp.wait(deadline);
                    }
                }
                Err(_) => return Err(HttpError::ConnectionTerminated),
            }
        }
    }
}

fn resolve_ipv4(dns_cap: Option<Cap>, host: &str, timeout_ns: Option<u64>) -> Result<u32, HttpError> {
    if let Some(octets) = silica_tls::x509::parse_ipv4(host) {
        return Ok(u32::from_be_bytes(octets));
    }
    let Some(cap) = dns_cap else {
        return Err(HttpError::DnsError);
    };
    let mut resolver = DnsResolver::from_cap(cap).map_err(map_dns_failure)?;
    let deadline = timeout_ns.map(|d| silica_rt::clock().now().saturating_add(d));
    let resolved = resolver.resolve(host, deadline).map_err(map_dns_failure)?;
    resolved.addrs().first().copied().ok_or(HttpError::DestinationNotFound)
}

/// Execute an outgoing WASI HTTP request over capability-scoped Silica
/// `tcp=`, `dns=`, and optional `ca=` grants.
///
/// Fails closed with [`HttpError::HttpRequestDenied`] if `http_enabled` is
/// `false` or `tcp_cap` is `None`.
pub fn perform_outgoing(
    http_enabled: bool,
    tcp_cap: Option<Cap>,
    dns_cap: Option<Cap>,
    ca_cap: Option<Cap>,
    req: &OutgoingRequest,
    opts: &RequestOptions,
) -> Result<IncomingResponse, HttpError> {
    if !http_enabled {
        return Err(HttpError::HttpRequestDenied);
    }
    let Some(tcp_cap) = tcp_cap else {
        return Err(HttpError::HttpRequestDenied);
    };

    let (host, port, is_https, _) = serialize_http1_request(req)?;
    let ip = resolve_ipv4(dns_cap, &host, opts.connect_timeout)?;
    let mut transport = SilicaTcpTransport::connect(tcp_cap, ip, port, opts)?;

    if !is_https {
        execute_http(req, &mut transport)
    } else {
        let anchors = load_trust_anchors(ca_cap);
        let now_secs = silica_rt::time::now().map_or(0, |w| (w.ns / 1_000_000_000) as i64);
        let mut random = [0u8; 32];
        let mut ephemeral = [0u8; 32];
        silica_rt::random::fill(&mut random);
        silica_rt::random::fill(&mut ephemeral);
        execute_https(req, &mut transport, anchors, now_secs, random, ephemeral)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use silica_tls::{CertParams, ServerConfig, ServerConn, build_ed25519_cert};

    const TEST_NOW: i64 = 1_767_225_600;

    struct ScriptedTransport {
        sent: Vec<u8>,
        recv: Vec<u8>,
        pos: usize,
    }

    impl ScriptedTransport {
        fn new(response: &[u8]) -> Self {
            Self { sent: Vec::new(), recv: response.to_vec(), pos: 0 }
        }
    }

    impl HttpTransport for ScriptedTransport {
        fn write_all(&mut self, data: &[u8]) -> Result<(), HttpError> {
            self.sent.extend_from_slice(data);
            Ok(())
        }

        fn read_some(&mut self, max: usize) -> Result<Option<Vec<u8>>, HttpError> {
            if self.pos >= self.recv.len() {
                return Ok(None);
            }
            let take = max.min(self.recv.len() - self.pos).min(13);
            let out = self.recv[self.pos..self.pos + take].to_vec();
            self.pos += take;
            Ok(Some(out))
        }
    }

    #[test]
    fn attack_crlf_injection_and_oversized_or_smuggled_responses_rejected() {
        // 1. Header CRLF injection rejected in Fields::append and Fields::set.
        let mut f = Fields::new();
        assert_eq!(f.append("x-test", b"ok\r\nEvil: 1".to_vec()), Err(header_error::INVALID_SYNTAX));
        assert_eq!(f.append("x-test", b"ok\nEvil: 1".to_vec()), Err(header_error::INVALID_SYNTAX));
        assert_eq!(f.append("x-test", b"ok\0bad".to_vec()), Err(header_error::INVALID_SYNTAX));
        assert_eq!(f.append("bad\r\nname", b"ok".to_vec()), Err(header_error::INVALID_SYNTAX));
        assert_eq!(f.set("x-test", vec![b"good".to_vec(), b"bad\r\ninject".to_vec()]), Err(header_error::INVALID_SYNTAX));
        assert_eq!(f.append("transfer-encoding", b"chunked".to_vec()), Err(header_error::FORBIDDEN));

        // 2. Method / path / authority CRLF injection rejected.
        assert!(HttpMethod::from_abi(9, Some("GET\r\n")).is_none());
        assert!(!is_valid_path_with_query("/ok\r\nHost: evil.com"));
        assert!(parse_authority("good.test\r\nX: 1", 80).is_err());

        // 3. Oversized response headers (> 16 KiB) rejected cleanly.
        let mut huge = b"HTTP/1.1 200 OK\r\nX-Big: ".to_vec();
        huge.resize(MAX_RESPONSE_HEADER_BYTES + 128, b'A');
        huge.extend_from_slice(b"\r\n\r\n");
        let mut req = OutgoingRequest::new(Fields::new());
        req.scheme = Some(HttpScheme::Http);
        req.authority = Some(String::from("example.test"));
        let mut tr = ScriptedTransport::new(&huge);
        assert!(matches!(execute_http(&req, &mut tr), Err(HttpError::HttpResponseHeaderSectionSize(_))));

        // 4. Conflicting duplicate Content-Length rejected (response smuggling).
        let smuggled = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello";
        let mut tr2 = ScriptedTransport::new(smuggled);
        assert_eq!(execute_http(&req, &mut tr2), Err(HttpError::HttpProtocolError));
    }

    #[test]
    fn attack_ungranted_http_fails_closed_with_zero_network_access() {
        let mut req = OutgoingRequest::new(Fields::new());
        req.scheme = Some(HttpScheme::Http);
        req.authority = Some(String::from("127.0.0.1:80"));
        let opts = RequestOptions::default();

        assert_eq!(perform_outgoing(false, None, None, None, &req, &opts), Err(HttpError::HttpRequestDenied));
        assert_eq!(perform_outgoing(true, None, None, None, &req, &opts), Err(HttpError::HttpRequestDenied));
        assert_eq!(perform_outgoing(false, Some(Cap(99)), None, None, &req, &opts), Err(HttpError::HttpRequestDenied));
    }

    #[test]
    fn valid_http11_request_and_chunked_response_roundtrip() {
        let mut headers = Fields::new();
        headers.append("x-client", b"silica-wasi".to_vec()).unwrap();
        let mut req = OutgoingRequest::new(headers);
        req.method = HttpMethod::Post;
        req.scheme = Some(HttpScheme::Http);
        req.authority = Some(String::from("api.silica.test:8080"));
        req.path_with_query = Some(String::from("/v1/echo?q=1"));
        req.body_buf.borrow_mut().extend_from_slice(b"ping");

        let resp_wire = b"HTTP/1.1 201 Created\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n7\r\n silica\r\n0\r\n\r\n";
        let mut tr = ScriptedTransport::new(resp_wire);
        let resp = execute_http(&req, &mut tr).unwrap();
        assert_eq!(resp.status, 201);
        assert_eq!(resp.headers.get("content-type"), vec![b"text/plain".to_vec()]);
        assert_eq!(resp.body.as_deref(), Some(&b"hello silica"[..]));

        let sent = core::str::from_utf8(&tr.sent).unwrap();
        assert!(sent.starts_with("POST /v1/echo?q=1 HTTP/1.1\r\n"));
        assert!(sent.contains("x-client: silica-wasi\r\n"));
        assert!(sent.contains("host: api.silica.test:8080\r\n"));
        assert!(sent.contains("content-length: 4\r\n"));
        assert!(sent.ends_with("\r\n\r\nping"));
    }

    /// Loopback transport wired directly to a real `silica_tls::ServerConn`
    /// serving an HTTP/1.1 response over encrypted RFC 8446 TLS 1.3!
    struct TlsLoopbackServer {
        server: ServerConn,
        server_to_client: Vec<u8>,
        responded: bool,
        received_http: Vec<u8>,
    }

    impl TlsLoopbackServer {
        fn new(server: ServerConn) -> Self {
            Self { server, server_to_client: Vec::new(), responded: false, received_http: Vec::new() }
        }
    }

    impl HttpTransport for TlsLoopbackServer {
        fn write_all(&mut self, data: &[u8]) -> Result<(), HttpError> {
            self.server.feed(data).map_err(map_tls_error)?;
            self.server_to_client.extend_from_slice(&self.server.take_outgoing());
            if self.server.is_handshake_complete() {
                let app = self.server.read_app_data();
                self.received_http.extend_from_slice(&app);
                if !self.responded && self.received_http.windows(4).any(|w| w == b"\r\n\r\n") {
                    self.responded = true;
                    let http_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 18\r\nX-Tls: 1.3\r\n\r\nencrypted-ok-body!";
                    self.server.write_app_data(http_resp).map_err(map_tls_error)?;
                    self.server.send_close_notify().map_err(map_tls_error)?;
                    self.server_to_client.extend_from_slice(&self.server.take_outgoing());
                }
            }
            Ok(())
        }

        fn read_some(&mut self, max: usize) -> Result<Option<Vec<u8>>, HttpError> {
            if self.server_to_client.is_empty() {
                return Ok(None);
            }
            let take = max.min(self.server_to_client.len());
            let chunk: Vec<u8> = self.server_to_client.drain(..take).collect();
            Ok(Some(chunk))
        }
    }

    #[test]
    fn https_tls13_loopback_roundtrip_and_untrusted_ca_rejected() {
        let ca_seed = [0x51u8; 32];
        let leaf_seed = [0x62u8; 32];
        let ca_pk = silica_tls::ed25519_public_key(&ca_seed);
        let leaf_pk = silica_tls::ed25519_public_key(&leaf_seed);
        let ca_der = build_ed25519_cert(
            &CertParams {
                serial: 1,
                issuer_cn: "Wasi Test Root",
                subject_cn: "Wasi Test Root",
                not_before: "250101000000Z",
                not_after: "300101000000Z",
                subject_public_key: ca_pk,
                is_ca: true,
                san_dns: &[],
                san_ips: &[],
            },
            &ca_seed,
        );
        let leaf_der = build_ed25519_cert(
            &CertParams {
                serial: 2,
                issuer_cn: "Wasi Test Root",
                subject_cn: "secure.silica.test",
                not_before: "250101000000Z",
                not_after: "280101000000Z",
                subject_public_key: leaf_pk,
                is_ca: false,
                san_dns: &["secure.silica.test"],
                san_ips: &[],
            },
            &ca_seed,
        );

        let mut req = OutgoingRequest::new(Fields::new());
        req.scheme = Some(HttpScheme::Https);
        req.authority = Some(String::from("secure.silica.test"));
        req.path_with_query = Some(String::from("/secret"));

        // 1. Valid HTTPS request with explicit TrustAnchors succeeds end-to-end!
        let ta = TrustAnchors::from_der(&ca_der).unwrap();
        let s_cfg = ServerConfig { cert_chain_der: vec![leaf_der.clone()], ed25519_seed: leaf_seed, alpn: vec![b"http/1.1".to_vec()] };
        let server = ServerConn::new(s_cfg, [0x33; 32], [0x44; 32]).unwrap();
        let mut loop_tr = TlsLoopbackServer::new(server);
        let resp = execute_https(&req, &mut loop_tr, ta, TEST_NOW, [0x11; 32], [0x22; 32]).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.headers.get("x-tls"), vec![b"1.3".to_vec()]);
        assert_eq!(resp.body.as_deref(), Some(&b"encrypted-ok-body!"[..]));
        assert!(core::str::from_utf8(&loop_tr.received_http).unwrap().starts_with("GET /secret HTTP/1.1\r\n"));

        // 2. Same HTTPS request with empty TrustAnchors (no `ca=` grant) fails closed!
        let s_cfg2 = ServerConfig { cert_chain_der: vec![leaf_der], ed25519_seed: leaf_seed, alpn: vec![b"http/1.1".to_vec()] };
        let server2 = ServerConn::new(s_cfg2, [0x33; 32], [0x44; 32]).unwrap();
        let mut loop_tr2 = TlsLoopbackServer::new(server2);
        assert_eq!(
            execute_https(&req, &mut loop_tr2, TrustAnchors::new(), TEST_NOW, [0x11; 32], [0x22; 32]),
            Err(HttpError::TlsCertificateError)
        );
    }
}
