//! Strict URL parsing, RFC 6454 origin canonicalization, bounded per-origin
//! partitioned cookie jar, Content-Disposition filename sanitization, and
//! `application/x-www-form-urlencoded` form encoding.
//!
//! Zero `unsafe`, zero panics on untrusted input, bounded memory (Move #3).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Maximum accepted URL length in bytes (prevents attacker memory bloat).
pub const MAX_URL_LEN: usize = 2048;
/// Maximum distinct origins retained in a [`CookieJar`].
pub const MAX_ORIGINS: usize = 64;
/// Maximum cookies retained per origin in a [`CookieJar`].
pub const MAX_COOKIES_PER_ORIGIN: usize = 32;
/// Maximum cookie name length in bytes.
pub const MAX_COOKIE_NAME: usize = 128;
/// Maximum cookie value length in bytes.
pub const MAX_COOKIE_VALUE: usize = 1024;
/// Maximum sanitized download filename length in bytes (well below `silica_fs::MAX_NAME` = 255).
pub const MAX_FILENAME_LEN: usize = 128;

/// Allowed network URL schemes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    /// Canonical lowercase scheme name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
        }
    }

    /// Standard default TCP port for this scheme.
    pub const fn default_port(self) -> u16 {
        match self {
            Scheme::Http => 80,
            Scheme::Https => 443,
        }
    }

    /// Whether this scheme requires TLS 1.3 transport encryption.
    pub const fn is_https(self) -> bool {
        matches!(self, Scheme::Https)
    }
}

/// Why a URL or origin was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UrlError {
    /// Input was empty or exceeded [`MAX_URL_LEN`].
    Length,
    /// Input contained CR, LF, NUL, or another forbidden control character.
    ControlChar,
    /// Scheme is missing or disallowed (e.g. `file://`, `javascript:`, `data:`).
    DisallowedScheme,
    /// Authority (host/port) is missing, contains userinfo (`@`), or has invalid characters.
    InvalidAuthority,
    /// Port number is invalid or zero.
    InvalidPort,
}

/// Canonical RFC 6454 origin tuple `(scheme, lowercase host, port)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Origin {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
}

impl Origin {
    /// Parse an origin string (e.g. `"https://app.silica.test:8443"` or full URL).
    pub fn parse(input: &str) -> Result<Self, UrlError> {
        let url = Url::parse(input)?;
        Ok(url.origin())
    }

    /// Canonical RFC 6454 origin serialization (omits default port 80/443).
    pub fn canonical(&self) -> String {
        if self.port == self.scheme.default_port() {
            format!("{}://{}", self.scheme.as_str(), self.host)
        } else {
            format!("{}://{}:{}", self.scheme.as_str(), self.host, self.port)
        }
    }
}

/// Strictly validated HTTP/HTTPS URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    /// Normalized path starting with `'/'` (never empty).
    pub path: String,
    /// Optional query string without leading `'?'`.
    pub query: Option<String>,
}

impl Url {
    /// Strictly parse an `http://` or `https://` URL.
    ///
    /// Rejects CR/LF/NUL/control characters, `file://`, `javascript:`, `data:`,
    /// embedded credentials (`user:pass@host`), empty hosts, and port 0.
    pub fn parse(input: &str) -> Result<Self, UrlError> {
        if input.is_empty() || input.len() > MAX_URL_LEN {
            return Err(UrlError::Length);
        }
        if has_forbidden_url_chars(input) {
            return Err(UrlError::ControlChar);
        }

        let (scheme_raw, rest) = input.split_once("://").ok_or(UrlError::DisallowedScheme)?;
        let scheme = if scheme_raw.eq_ignore_ascii_case("http") {
            Scheme::Http
        } else if scheme_raw.eq_ignore_ascii_case("https") {
            Scheme::Https
        } else {
            return Err(UrlError::DisallowedScheme);
        };

        // Strip `#fragment` (never sent on the wire).
        let before_frag = rest.split_once('#').map_or(rest, |(lhs, _)| lhs);

        // Split authority from path/query.
        let auth_end = before_frag.find(['/', '?']).unwrap_or(before_frag.len());
        let authority = &before_frag[..auth_end];
        let tail = &before_frag[auth_end..];

        if authority.is_empty() || authority.contains('@') {
            return Err(UrlError::InvalidAuthority);
        }

        let (host_raw, port) = if let Some((h, p)) = authority.split_once(':') {
            if p.is_empty() || p.contains(':') {
                return Err(UrlError::InvalidPort);
            }
            let parsed = p.parse::<u16>().map_err(|_| UrlError::InvalidPort)?;
            if parsed == 0 {
                return Err(UrlError::InvalidPort);
            }
            (h, parsed)
        } else {
            (authority, scheme.default_port())
        };

        if !valid_host(host_raw) {
            return Err(UrlError::InvalidAuthority);
        }
        let host = host_raw.to_ascii_lowercase();

        let (path_raw, query) = if let Some((p, q)) = tail.split_once('?') { (p, Some(String::from(q))) } else { (tail, None) };
        let path = if path_raw.is_empty() {
            String::from("/")
        } else if path_raw.starts_with('/') {
            String::from(path_raw)
        } else {
            format!("/{path_raw}")
        };

        Ok(Self { scheme, host, port, path, query })
    }

    /// Resolve a link `href` or form `action` against this base URL.
    pub fn resolve(&self, href: &str) -> Result<Self, UrlError> {
        let trimmed = href.trim();
        if trimmed.is_empty() {
            return Ok(self.clone());
        }
        if has_forbidden_url_chars(trimmed) {
            return Err(UrlError::ControlChar);
        }
        if trimmed.contains("://") {
            return Self::parse(trimmed);
        }
        // Reject scheme-like relative inputs such as `javascript:alert(1)` or `data:...`.
        if let Some((prefix, _)) = trimmed.split_once(':')
            && !prefix.is_empty()
            && !prefix.contains('/')
            && !prefix.contains('?')
            && !prefix.contains('#')
        {
            return Err(UrlError::DisallowedScheme);
        }

        let before_frag = trimmed.split_once('#').map_or(trimmed, |(lhs, _)| lhs);
        if before_frag.is_empty() {
            return Ok(self.clone());
        }

        let candidate = if before_frag.starts_with('/') {
            format!("{}{}", self.origin().canonical(), before_frag)
        } else if before_frag.starts_with('?') {
            format!("{}{}{}", self.origin().canonical(), self.path, before_frag)
        } else {
            let dir = match self.path.rfind('/') {
                Some(idx) => &self.path[..=idx],
                None => "/",
            };
            format!("{}{}{}", self.origin().canonical(), dir, before_frag)
        };
        Self::parse(&candidate)
    }

    /// Canonical [`Origin`] of this URL.
    pub fn origin(&self) -> Origin {
        Origin { scheme: self.scheme, host: self.host.clone(), port: self.port }
    }

    /// HTTP/1.1 request-target (`path` + optional `?query`).
    pub fn request_target(&self) -> String {
        match &self.query {
            Some(q) => format!("{}?{q}", self.path),
            None => self.path.clone(),
        }
    }

    /// HTTP/1.1 `Host` header value (`host` or `host:port`).
    pub fn host_header(&self) -> String {
        if self.port == self.scheme.default_port() { self.host.clone() } else { format!("{}:{}", self.host, self.port) }
    }

    /// Full canonical URL string.
    pub fn to_canonical_string(&self) -> String {
        format!("{}{}", self.origin().canonical(), self.request_target())
    }
}

fn has_forbidden_url_chars(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

fn is_ipv4_literal(host: &str) -> bool {
    let mut parts = host.split('.');
    for _ in 0..4 {
        let Some(octet) = parts.next() else {
            return false;
        };
        if octet.is_empty() || octet.len() > 3 || !octet.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if octet.parse::<u8>().is_err() {
            return false;
        }
    }
    parts.next().is_none()
}

fn is_local_http_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host.to_ascii_lowercase().ends_with(".localhost") || is_ipv4_literal(host)
}

/// Normalize user-entered address-bar input into a canonical navigable URL.
///
/// - Allows `http://`, `https://`, and `about:blank`.
/// - Preserves optional `#fragment` identifiers.
/// - Auto-prepends `http://` for `localhost`, `*.localhost`, and IPv4 literals
///   (e.g. `localhost:8080`, `10.0.2.2:18080`, `127.0.0.1`), and `https://` for
///   bare domains (e.g. `example.com`, `wikipedia.org/wiki/Rust#History`).
/// - Strictly rejects disallowed schemes (`file://`, `javascript:`, `data:`,
///   `ftp://`, etc.), control characters, spaces, and invalid authorities.
pub fn normalize_address_bar_url(input: &str) -> Result<String, UrlError> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_URL_LEN {
        return Err(UrlError::Length);
    }
    if has_forbidden_url_chars(trimmed) {
        return Err(UrlError::ControlChar);
    }
    if trimmed.eq_ignore_ascii_case("about:blank") {
        return Ok(String::from("about:blank"));
    }

    let (base, fragment) = match trimmed.split_once('#') {
        Some((lhs, rhs)) => (lhs, Some(rhs)),
        None => (trimmed, None),
    };
    if base.is_empty() {
        return Err(UrlError::InvalidAuthority);
    }

    let parsed = if base.contains("://") {
        Url::parse(base)?
    } else {
        // Distinguish `scheme:rest` (disallowed) from `host:port[/path]` (allowed).
        let auth_end = base.find(['/', '?']).unwrap_or(base.len());
        let authority = &base[..auth_end];
        if let Some((lhs, rhs)) = authority.split_once(':') {
            if lhs.is_empty() || rhs.is_empty() || !rhs.bytes().all(|b| b.is_ascii_digit()) {
                return Err(UrlError::DisallowedScheme);
            }
            let scheme = if is_local_http_host(lhs) { "http" } else { "https" };
            Url::parse(&format!("{scheme}://{base}"))?
        } else {
            if !authority.contains('.') && !is_local_http_host(authority) {
                return Err(UrlError::InvalidAuthority);
            }
            let scheme = if is_local_http_host(authority) { "http" } else { "https" };
            Url::parse(&format!("{scheme}://{base}"))?
        }
    };

    let mut out = parsed.to_canonical_string();
    if let Some(frag) = fragment {
        out.push('#');
        out.push_str(frag);
    }
    if out.len() > MAX_URL_LEN {
        return Err(UrlError::Length);
    }
    Ok(out)
}

/// Validate an HTTP request method (strictly `GET`, `POST`, or `HEAD`).
pub fn validate_method(method: &str) -> bool {
    matches!(method, "GET" | "POST" | "HEAD")
}

/// Validate an HTTP header name/value pair free of CR/LF/NUL injection.
pub fn validate_header(name: &str, value: &str) -> bool {
    if name.is_empty() || name.len() > 128 || value.len() > 4096 {
        return false;
    }
    let name_ok = name.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
    });
    let val_ok = value.bytes().all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f));
    name_ok && val_ok
}

/// One stored HTTP cookie scoped to a single [`Origin`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    pub path: String,
    pub http_only: bool,
    pub secure: bool,
}

#[derive(Clone, Debug)]
struct OriginCookies {
    origin: Origin,
    cookies: Vec<Cookie>,
}

/// Strictly origin-partitioned, memory-bounded HTTP cookie jar.
///
/// Cookies ingested from origin `A` are NEVER returned for origin `B`, even if
/// `A` and `B` share a parent domain, host (with different port), or scheme.
#[derive(Clone, Debug, Default)]
pub struct CookieJar {
    partitions: Vec<OriginCookies>,
}

impl CookieJar {
    /// Create an empty partitioned cookie jar.
    pub const fn new() -> Self {
        Self { partitions: Vec::new() }
    }

    /// Number of origins currently stored.
    pub fn origin_count(&self) -> usize {
        self.partitions.len()
    }

    /// Total number of cookies across all origins.
    pub fn total_cookies(&self) -> usize {
        self.partitions.iter().map(|p| p.cookies.len()).sum()
    }

    /// Parse and store (or delete on `Max-Age <= 0`) one `Set-Cookie` header
    /// strictly inside `origin`'s partition.
    pub fn ingest_set_cookie(&mut self, origin: &Origin, header_value: &str) {
        if header_value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return;
        }
        let mut parts = header_value.split(';');
        let Some(first) = parts.next() else {
            return;
        };
        let Some((raw_name, raw_val)) = first.split_once('=') else {
            return;
        };
        let name = raw_name.trim();
        let value = raw_val.trim();
        if name.is_empty() || name.len() > MAX_COOKIE_NAME || value.len() > MAX_COOKIE_VALUE || !validate_header(name, value) {
            return;
        }

        let mut path = String::from("/");
        let mut http_only = false;
        let mut secure = false;
        let mut delete = false;

        for attr in parts {
            let attr = attr.trim();
            if attr.is_empty() {
                continue;
            }
            if let Some((k, v)) = attr.split_once('=') {
                let k = k.trim();
                let v = v.trim();
                if k.eq_ignore_ascii_case("Path") {
                    if v.starts_with('/') && v.len() <= 256 && !v.bytes().any(|b| b < 0x20 || b == 0x7f) {
                        path = String::from(v);
                    }
                } else if k.eq_ignore_ascii_case("Max-Age")
                    && let Ok(secs) = v.parse::<i64>()
                    && secs <= 0
                {
                    delete = true;
                }
            } else if attr.eq_ignore_ascii_case("HttpOnly") {
                http_only = true;
            } else if attr.eq_ignore_ascii_case("Secure") {
                secure = true;
            }
        }

        if delete {
            if let Some(pos) = self.partitions.iter().position(|p| &p.origin == origin) {
                self.partitions[pos].cookies.retain(|c| !(c.name == name && c.path == path));
                if self.partitions[pos].cookies.is_empty() {
                    self.partitions.remove(pos);
                }
            }
            return;
        }

        let part_idx = if let Some(pos) = self.partitions.iter().position(|p| &p.origin == origin) {
            pos
        } else {
            if self.partitions.len() >= MAX_ORIGINS {
                self.partitions.remove(0);
            }
            self.partitions.push(OriginCookies { origin: origin.clone(), cookies: Vec::new() });
            self.partitions.len() - 1
        };

        let bucket = &mut self.partitions[part_idx].cookies;
        let cookie = Cookie { name: String::from(name), value: String::from(value), path, http_only, secure };
        if let Some(existing) = bucket.iter_mut().find(|c| c.name == cookie.name && c.path == cookie.path) {
            *existing = cookie;
        } else {
            if bucket.len() >= MAX_COOKIES_PER_ORIGIN {
                bucket.remove(0);
            }
            bucket.push(cookie);
        }
    }

    /// Build the `Cookie` request header strictly for `origin`, `path`, and
    /// transport security `is_https`.
    pub fn cookie_header(&self, origin: &Origin, path: &str, is_https: bool) -> Option<String> {
        let part = self.partitions.iter().find(|p| &p.origin == origin)?;
        let mut out = String::new();
        for c in &part.cookies {
            if c.secure && !is_https {
                continue;
            }
            if !cookie_path_matches(&c.path, path) {
                continue;
            }
            if !out.is_empty() {
                out.push_str("; ");
            }
            out.push_str(&c.name);
            out.push('=');
            out.push_str(&c.value);
        }
        if out.is_empty() { None } else { Some(out) }
    }

    /// Clear stored cookies for one `origin_str`, or ALL origins when empty.
    pub fn clear_origin(&mut self, origin_str: &str) {
        if origin_str.is_empty() {
            self.partitions.clear();
            return;
        }
        if let Ok(origin) = Origin::parse(origin_str) {
            self.partitions.retain(|p| p.origin != origin);
        }
    }
}

fn cookie_path_matches(cookie_path: &str, req_path: &str) -> bool {
    if cookie_path == req_path {
        return true;
    }
    if req_path.starts_with(cookie_path) {
        return cookie_path.ends_with('/') || req_path.as_bytes().get(cookie_path.len()) == Some(&b'/');
    }
    false
}

/// Whether a `Content-Disposition` header value requests a file download (`attachment`).
pub fn is_attachment_disposition(header_val: &str) -> bool {
    let first = header_val.split(';').next().unwrap_or("").trim();
    first.eq_ignore_ascii_case("attachment")
}

/// Extract the raw `filename=` parameter from a `Content-Disposition` header value.
pub fn extract_content_disposition_filename(header_val: &str) -> Option<&str> {
    for param in header_val.split(';').skip(1) {
        let param = param.trim();
        let Some((k, v)) = param.split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("filename") {
            let v = v.trim();
            let unquoted = v.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(v);
            return Some(unquoted);
        }
    }
    None
}

/// Check single-component Silica filename validity (matching `silica_fs::valid_name`).
pub fn is_valid_fs_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 255 && name != "." && name != ".." && !name.bytes().any(|b| b == b'/' || b < 0x20 || b == 0x7f)
}

/// Sanitize an untrusted download filename (or `Content-Disposition` filename)
/// into a safe single-component filename guaranteed to pass [`is_valid_fs_name`].
///
/// Strips directory traversal (`/` / `\` / `..`), control characters, and
/// leading/trailing dots; falls back to `"download.bin"`.
pub fn sanitize_filename(raw: &str) -> String {
    // Take only the final path component across both `/` and `\`.
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let mut clean = String::new();
    for ch in base.chars() {
        if ch.is_control() || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
            continue;
        }
        if clean.len() + ch.len_utf8() > MAX_FILENAME_LEN {
            break;
        }
        clean.push(ch);
    }
    // Remove any `..` traversal sequences and trim leading/trailing dots & spaces.
    while clean.contains("..") {
        clean = clean.replace("..", ".");
    }
    let trimmed = clean.trim_matches(|c: char| c == '.' || c.is_whitespace());
    if trimmed.is_empty() || !is_valid_fs_name(trimmed) { String::from("download.bin") } else { String::from(trimmed) }
}

/// Encode `(name, value)` form fields as `application/x-www-form-urlencoded`.
pub fn url_encode_form(pairs: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        push_form_component(&mut out, k);
        out.push('=');
        push_form_component(&mut out, v);
    }
    out
}

fn push_form_component(out: &mut String, s: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'*') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_parse_and_origin_canonicalization() {
        let u = Url::parse("HTTPS://App.Silica.Test:8443/login?next=/home#frag").unwrap();
        assert_eq!(u.scheme, Scheme::Https);
        assert_eq!(u.host, "app.silica.test");
        assert_eq!(u.port, 8443);
        assert_eq!(u.path, "/login");
        assert_eq!(u.query.as_deref(), Some("next=/home"));
        assert_eq!(u.origin().canonical(), "https://app.silica.test:8443");
        assert_eq!(u.request_target(), "/login?next=/home");
        assert_eq!(u.host_header(), "app.silica.test:8443");

        let def = Url::parse("https://Example.COM").unwrap();
        assert_eq!(def.port, 443);
        assert_eq!(def.path, "/");
        assert_eq!(def.origin().canonical(), "https://example.com");
        assert_eq!(def.host_header(), "example.com");

        let resolved = u.resolve("/download/report.txt").unwrap();
        assert_eq!(resolved.to_canonical_string(), "https://app.silica.test:8443/download/report.txt");
    }

    #[test]
    fn attack_reject_disallowed_schemes_and_crlf() {
        assert_eq!(Url::parse("file:///etc/passwd"), Err(UrlError::DisallowedScheme));
        assert_eq!(Url::parse("javascript:alert(1)"), Err(UrlError::DisallowedScheme));
        assert_eq!(Url::parse("data:text/html,<h1>hi</h1>"), Err(UrlError::DisallowedScheme));
        assert_eq!(Url::parse("ftp://example.com/a"), Err(UrlError::DisallowedScheme));
        assert_eq!(Url::parse("http://a.test/\r\nX-Injected: 1"), Err(UrlError::ControlChar));
        assert_eq!(Url::parse("https://user:pass@a.test/"), Err(UrlError::InvalidAuthority));
        assert_eq!(Url::parse("https://a.test:0/"), Err(UrlError::InvalidPort));
        assert!(!validate_header("X-Test", "ok\r\nEvil: 1"));
        assert!(!validate_header("Bad Header", "val"));
        assert!(validate_header("Content-Type", "application/x-www-form-urlencoded"));

        let base = Url::parse("https://app.silica.test:8443/login").unwrap();
        assert_eq!(base.resolve("javascript:alert(1)"), Err(UrlError::DisallowedScheme));
    }

    #[test]
    fn attack_cookie_jar_strict_origin_partition_and_bounds() {
        let mut jar = CookieJar::new();
        let app = Origin::parse("https://app.silica.test:8443").unwrap();
        let evil = Origin::parse("https://evil.silica.test:8443").unwrap();
        let app_http = Origin::parse("http://app.silica.test:8443").unwrap();
        let app_other_port = Origin::parse("https://app.silica.test:443").unwrap();

        jar.ingest_set_cookie(&app, "sid=silica_secret_42; Path=/; HttpOnly; Secure");
        jar.ingest_set_cookie(&app, "prefs=dark; Path=/dashboard");

        // Same origin + HTTPS + matching path gets cookie.
        assert_eq!(jar.cookie_header(&app, "/dashboard", true).as_deref(), Some("sid=silica_secret_42; prefs=dark"));
        assert_eq!(jar.cookie_header(&app, "/login", true).as_deref(), Some("sid=silica_secret_42"));

        // Secure cookie withheld over non-HTTPS transport.
        assert_eq!(jar.cookie_header(&app, "/login", false), None);

        // Cross-origin, cross-scheme, and cross-port NEVER see `app`'s cookies!
        assert_eq!(jar.cookie_header(&evil, "/dashboard", true), None);
        assert_eq!(jar.cookie_header(&app_http, "/dashboard", false), None);
        assert_eq!(jar.cookie_header(&app_other_port, "/dashboard", true), None);

        // Max-Age=0 deletes cookie.
        jar.ingest_set_cookie(&app, "sid=deleted; Path=/; Max-Age=0");
        assert_eq!(jar.cookie_header(&app, "/login", true), None);

        // CRLF injection in Set-Cookie is silently rejected.
        jar.ingest_set_cookie(&app, "bad=1\r\nX-Injected: 2");
        assert_eq!(jar.cookie_header(&app, "/", true), None);

        // Bounded origins and cookies per origin prevent unbounded attacker growth.
        for i in 0..(MAX_ORIGINS + 10) {
            let o = Origin::parse(&format!("https://o{i}.test")).unwrap();
            for j in 0..(MAX_COOKIES_PER_ORIGIN + 5) {
                jar.ingest_set_cookie(&o, &format!("k{j}=v{j}"));
            }
        }
        assert!(jar.origin_count() <= MAX_ORIGINS);
        assert!(jar.total_cookies() <= MAX_ORIGINS * MAX_COOKIES_PER_ORIGIN);

        // clear_origin clears one origin or all.
        let last = Origin::parse(&format!("https://o{}.test", MAX_ORIGINS + 9)).unwrap();
        assert!(jar.cookie_header(&last, "/", true).is_some());
        jar.clear_origin(&last.canonical());
        assert!(jar.cookie_header(&last, "/", true).is_none());
        jar.clear_origin("");
        assert_eq!(jar.origin_count(), 0);
    }

    #[test]
    fn attack_download_filename_sanitization() {
        for (raw, expected) in [
            ("../../etc/passwd", "passwd"),
            ("..\\..\\windows\\system32\\cmd.exe", "cmd.exe"),
            ("report.txt", "report.txt"),
            ("..", "download.bin"),
            (".", "download.bin"),
            ("   ", "download.bin"),
            ("/\x00\x1f/../../", "download.bin"),
            ("a..b..txt", "a.b.txt"),
            ("evil\r\nname.bin", "evilname.bin"),
        ] {
            let safe = sanitize_filename(raw);
            assert_eq!(safe, expected, "raw={raw:?}");
            assert!(is_valid_fs_name(&safe), "sanitized name {safe:?} must pass valid_name");
        }

        let cd = "attachment; filename=\"../../etc/report.txt\"";
        assert!(is_attachment_disposition(cd));
        let extracted = extract_content_disposition_filename(cd).unwrap();
        assert_eq!(sanitize_filename(extracted), "report.txt");
    }

    #[test]
    fn form_url_encoding() {
        let encoded = url_encode_form(&[("user", "operator"), ("pass", "a+b&c=1 2")]);
        assert_eq!(encoded, "user=operator&pass=a%2Bb%26c%3D1+2");
    }

    #[test]
    fn normalize_address_bar_smart_urls_and_fragments() {
        assert_eq!(normalize_address_bar_url("about:blank").unwrap(), "about:blank");
        assert_eq!(normalize_address_bar_url("  ABOUT:BLANK  ").unwrap(), "about:blank");
        assert_eq!(normalize_address_bar_url("example.com").unwrap(), "https://example.com/");
        assert_eq!(normalize_address_bar_url("wikipedia.org/wiki/Rust#History").unwrap(), "https://wikipedia.org/wiki/Rust#History");
        assert_eq!(normalize_address_bar_url("localhost").unwrap(), "http://localhost/");
        assert_eq!(normalize_address_bar_url("localhost:8080").unwrap(), "http://localhost:8080/");
        assert_eq!(normalize_address_bar_url("localhost:8080/api?x=1#top").unwrap(), "http://localhost:8080/api?x=1#top");
        assert_eq!(normalize_address_bar_url("10.0.2.2:18080").unwrap(), "http://10.0.2.2:18080/");
        assert_eq!(normalize_address_bar_url("127.0.0.1:8000/test").unwrap(), "http://127.0.0.1:8000/test");
        assert_eq!(normalize_address_bar_url("10.0.2.2").unwrap(), "http://10.0.2.2/");
        assert_eq!(normalize_address_bar_url("https://example.com/docs?q=1#sec-2").unwrap(), "https://example.com/docs?q=1#sec-2");

        // Disallowed schemes and injections remain strictly blocked.
        assert_eq!(normalize_address_bar_url("file:///etc/passwd"), Err(UrlError::DisallowedScheme));
        assert_eq!(normalize_address_bar_url("javascript:alert(1)"), Err(UrlError::DisallowedScheme));
        assert_eq!(normalize_address_bar_url("data:text/html,<h1>hi</h1>"), Err(UrlError::DisallowedScheme));
        assert_eq!(normalize_address_bar_url("ftp://example.com/"), Err(UrlError::DisallowedScheme));
        assert_eq!(normalize_address_bar_url("http://a.test/\r\nX: 1"), Err(UrlError::ControlChar));
        assert_eq!(normalize_address_bar_url("   "), Err(UrlError::Length));
    }
}
