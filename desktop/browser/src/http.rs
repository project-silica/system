//! Minimal, total `#![no_std]` HTTP/1.1 request encoder and response parser.
//!
//! Supports `Content-Length`, `Transfer-Encoding: chunked`, and EOF-terminated
//! responses with strict memory bounds and zero panics on untrusted bytes.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::origin::{Url, extract_content_disposition_filename, is_attachment_disposition, sanitize_filename, validate_header};

/// Maximum HTTP response header block size (16 KiB).
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Maximum HTTP response body size buffered in `browser-net` (1 MiB).
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
/// Maximum number of response headers retained.
pub const MAX_RESPONSE_HEADERS: usize = 64;

/// Parsed HTTP/1.1 response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub is_download: bool,
    pub suggested_filename: String,
}

impl HttpResponse {
    /// Return all values for a header name (case-insensitive).
    pub fn header_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers.iter().filter(move |(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

/// Why HTTP response parsing failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpError {
    Malformed,
    TooLarge,
}

/// Encode an HTTP/1.1 request with `Host`, `Connection: close`, optional
/// `Cookie`, caller-supplied validated headers, and optional `Content-Length` + body.
pub fn encode_request(method: &str, url: &Url, extra_headers: &[(String, String)], cookie_header: Option<&str>, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + body.len());
    let target = url.request_target();
    let host = url.host_header();
    out.extend_from_slice(format!("{method} {target} HTTP/1.1\r\n").as_bytes());
    out.extend_from_slice(format!("Host: {host}\r\n").as_bytes());
    out.extend_from_slice(b"User-Agent: SilicaBrowser/1.0\r\n");
    out.extend_from_slice(b"Accept: text/html,application/xhtml+xml,*/*;q=0.8\r\n");
    out.extend_from_slice(b"Connection: close\r\n");

    let mut has_content_len = false;
    for (name, val) in extra_headers {
        // Never allow untrusted callers to smuggle Host, Connection, or Cookie headers.
        if name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("cookie")
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        if name.eq_ignore_ascii_case("content-length") {
            has_content_len = true;
        }
        if validate_header(name, val) {
            out.extend_from_slice(format!("{name}: {val}\r\n").as_bytes());
        }
    }

    if let Some(cookie) = cookie_header
        && validate_header("Cookie", cookie)
    {
        out.extend_from_slice(format!("Cookie: {cookie}\r\n").as_bytes());
    }

    if !body.is_empty() && !has_content_len {
        out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }

    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

/// Incremental HTTP/1.1 response parser.
#[derive(Clone, Debug, Default)]
pub struct ResponseParser {
    buf: Vec<u8>,
    headers_done: bool,
    status: u16,
    headers: Vec<(String, String)>,
    content_length: Option<usize>,
    chunked: bool,
    is_download: bool,
    suggested_filename: String,
    body_offset: usize,
}

impl ResponseParser {
    pub const fn new() -> Self {
        Self {
            buf: Vec::new(),
            headers_done: false,
            status: 0,
            headers: Vec::new(),
            content_length: None,
            chunked: false,
            is_download: false,
            suggested_filename: String::new(),
            body_offset: 0,
        }
    }

    /// Feed newly received response bytes.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), HttpError> {
        if self.buf.len().saturating_add(bytes.len()) > MAX_HEADER_BYTES + MAX_BODY_BYTES {
            return Err(HttpError::TooLarge);
        }
        self.buf.extend_from_slice(bytes);
        if !self.headers_done {
            self.try_parse_headers()?;
        }
        Ok(())
    }

    /// Attempt to complete parsing (pass `eof = true` when the peer closed the stream).
    pub fn try_finish(&mut self, eof: bool) -> Result<Option<HttpResponse>, HttpError> {
        if !self.headers_done {
            self.try_parse_headers()?;
        }
        if !self.headers_done {
            return if eof { Err(HttpError::Malformed) } else { Ok(None) };
        }

        let raw_body = self.buf.get(self.body_offset..).unwrap_or(&[]);
        if self.chunked {
            match decode_chunked(raw_body)? {
                Some(body) => Ok(Some(self.build_response(body))),
                None if eof => Err(HttpError::Malformed),
                None => Ok(None),
            }
        } else if let Some(cl) = self.content_length {
            if raw_body.len() >= cl {
                Ok(Some(self.build_response(raw_body[..cl].to_vec())))
            } else if eof {
                Err(HttpError::Malformed)
            } else {
                Ok(None)
            }
        } else if eof {
            if raw_body.len() > MAX_BODY_BYTES {
                return Err(HttpError::TooLarge);
            }
            Ok(Some(self.build_response(raw_body.to_vec())))
        } else {
            Ok(None)
        }
    }

    fn try_parse_headers(&mut self) -> Result<(), HttpError> {
        let Some(end) = find_header_end(&self.buf) else {
            if self.buf.len() > MAX_HEADER_BYTES {
                return Err(HttpError::TooLarge);
            }
            return Ok(());
        };
        if end > MAX_HEADER_BYTES {
            return Err(HttpError::TooLarge);
        }

        let head_str = core::str::from_utf8(&self.buf[..end]).map_err(|_| HttpError::Malformed)?;
        let mut lines = head_str.split("\r\n");
        let status_line = lines.next().ok_or(HttpError::Malformed)?;
        let mut parts = status_line.splitn(3, ' ');
        let version = parts.next().ok_or(HttpError::Malformed)?;
        if !version.starts_with("HTTP/1.") {
            return Err(HttpError::Malformed);
        }
        let code_str = parts.next().ok_or(HttpError::Malformed)?;
        let status = code_str.parse::<u16>().map_err(|_| HttpError::Malformed)?;
        if !(100..=599).contains(&status) {
            return Err(HttpError::Malformed);
        }

        self.status = status;
        self.headers.clear();
        self.content_length = None;
        self.chunked = false;
        self.is_download = false;
        self.suggested_filename.clear();

        for line in lines {
            if line.is_empty() {
                continue;
            }
            let Some((raw_k, raw_v)) = line.split_once(':') else {
                return Err(HttpError::Malformed);
            };
            let k = raw_k.trim();
            let v = raw_v.trim();
            if k.is_empty() {
                return Err(HttpError::Malformed);
            }
            if k.eq_ignore_ascii_case("content-length") {
                let cl = v.parse::<usize>().map_err(|_| HttpError::Malformed)?;
                if cl > MAX_BODY_BYTES {
                    return Err(HttpError::TooLarge);
                }
                self.content_length = Some(cl);
            } else if k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked") {
                self.chunked = true;
            } else if k.eq_ignore_ascii_case("content-disposition") && is_attachment_disposition(v) {
                self.is_download = true;
                let fname = extract_content_disposition_filename(v).unwrap_or("download.bin");
                self.suggested_filename = sanitize_filename(fname);
            }
            if self.headers.len() < MAX_RESPONSE_HEADERS {
                self.headers.push((String::from(k), String::from(v)));
            }
        }

        self.body_offset = end + 4;
        self.headers_done = true;
        Ok(())
    }

    fn build_response(&mut self, body: Vec<u8>) -> HttpResponse {
        HttpResponse {
            status: self.status,
            headers: core::mem::take(&mut self.headers),
            body,
            is_download: self.is_download,
            suggested_filename: core::mem::take(&mut self.suggested_filename),
        }
    }
}

/// Convenience one-shot response parser (useful for host tests and fuzzing).
pub fn parse_response(raw: &[u8]) -> Result<HttpResponse, HttpError> {
    let mut p = ResponseParser::new();
    p.push(raw)?;
    p.try_finish(true)?.ok_or(HttpError::Malformed)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn decode_chunked(data: &[u8]) -> Result<Option<Vec<u8>>, HttpError> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    loop {
        let rest = data.get(pos..).ok_or(HttpError::Malformed)?;
        let Some(crlf) = rest.windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let size_line = core::str::from_utf8(&rest[..crlf]).map_err(|_| HttpError::Malformed)?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| HttpError::Malformed)?;
        pos += crlf + 2;

        if chunk_len == 0 {
            // Require trailing CRLF (or trailers ending in CRLF).
            let tail = data.get(pos..).unwrap_or(&[]);
            if tail.len() >= 2 && &tail[..2] == b"\r\n" {
                return Ok(Some(out));
            }
            if tail.windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(Some(out));
            }
            return Ok(None);
        }

        if out.len().saturating_add(chunk_len) > MAX_BODY_BYTES {
            return Err(HttpError::TooLarge);
        }
        let end = pos.checked_add(chunk_len).and_then(|e| e.checked_add(2)).ok_or(HttpError::TooLarge)?;
        if end > data.len() {
            return Ok(None);
        }
        if &data[pos + chunk_len..pos + chunk_len + 2] != b"\r\n" {
            return Err(HttpError::Malformed);
        }
        out.extend_from_slice(&data[pos..pos + chunk_len]);
        pos = end;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_request_blocks_smuggled_headers() {
        let url = Url::parse("https://app.silica.test:8443/login?a=1").unwrap();
        let extra = alloc::vec![
            (String::from("Host"), String::from("evil.com")),
            (String::from("Cookie"), String::from("sid=forged")),
            (String::from("Content-Type"), String::from("application/x-www-form-urlencoded")),
        ];
        let req = encode_request("POST", &url, &extra, Some("sid=real_42"), b"user=op");
        let text = core::str::from_utf8(&req).unwrap();
        assert!(text.starts_with("POST /login?a=1 HTTP/1.1\r\nHost: app.silica.test:8443\r\n"));
        assert!(text.contains("Cookie: sid=real_42\r\n"));
        assert!(!text.contains("sid=forged"));
        assert!(!text.contains("evil.com"));
        assert!(text.contains("Content-Length: 7\r\n"));
        assert!(text.ends_with("\r\n\r\nuser=op"));
    }

    #[test]
    fn parse_content_length_chunked_and_download() {
        let raw = b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=42; Secure\r\nContent-Disposition: attachment; filename=\"../report.txt\"\r\nContent-Length: 5\r\n\r\nHELLO";
        let resp = parse_response(raw).unwrap();
        assert_eq!(resp.status, 200);
        assert!(resp.is_download);
        assert_eq!(resp.suggested_filename, "report.txt");
        assert_eq!(resp.body, b"HELLO");
        assert_eq!(resp.header_values("Set-Cookie").next(), Some("sid=42; Secure"));

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nSil\r\n3\r\nica\r\n0\r\n\r\n";
        let resp2 = parse_response(chunked).unwrap();
        assert_eq!(resp2.body, b"Silica");
    }
}
