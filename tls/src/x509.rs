//! Strict total DER ASN.1 and X.509 v3 certificate parser, Ed25519 chain
//! verifier, RFC 6125 hostname matcher, and capability-scoped [`TrustAnchors`].
//!
//! Zero `unsafe`, zero ambient trust roots, zero panics on arbitrary bytes.

use crate::Error;
use alloc::string::String;
use alloc::vec::Vec;
use silica_formats::ed25519;

// DER ASN.1 tag constants.
const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_UTF8_STRING: u8 = 0x0c;
const TAG_PRINTABLE_STRING: u8 = 0x13;
const TAG_IA5_STRING: u8 = 0x16;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;

/// Ed25519 OID (`1.3.101.112`).
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
/// CommonName OID (`2.5.4.3`).
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// SubjectAltName OID (`2.5.29.17`).
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
/// BasicConstraints OID (`2.5.29.19`).
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];

/// Maximum certificate chain length accepted during verification.
const MAX_CHAIN_LEN: usize = 8;

/// Strict total DER ASN.1 cursor.
struct DerReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    /// Read one DER TLV, returning `(tag, raw_tlv_slice, value_slice)`.
    fn read_tlv(&mut self) -> Result<(u8, &'a [u8], &'a [u8]), Error> {
        let start = self.pos;
        let tag = *self.data.get(self.pos).ok_or(Error::InvalidCertificate)?;
        // High-tag-number form (low 5 bits all 1s) is unused in X.509 profiles here.
        if (tag & 0x1f) == 0x1f {
            return Err(Error::InvalidCertificate);
        }
        self.pos += 1;

        let len_byte = *self.data.get(self.pos).ok_or(Error::InvalidCertificate)?;
        self.pos += 1;

        let len: usize = if len_byte < 0x80 {
            usize::from(len_byte)
        } else {
            let num_bytes = usize::from(len_byte & 0x7f);
            // Indefinite length (0) or > 4 length octets rejected in strict DER.
            if num_bytes == 0 || num_bytes > 4 {
                return Err(Error::InvalidCertificate);
            }
            let end_len = self.pos.checked_add(num_bytes).ok_or(Error::InvalidCertificate)?;
            let len_slice = self.data.get(self.pos..end_len).ok_or(Error::InvalidCertificate)?;
            // Strict DER: no leading zero octet in multi-byte length.
            if len_slice[0] == 0 {
                return Err(Error::InvalidCertificate);
            }
            let mut val: usize = 0;
            for &b in len_slice {
                val = (val << 8) | usize::from(b);
            }
            // Strict DER: long form must only be used for lengths >= 128.
            if val < 128 {
                return Err(Error::InvalidCertificate);
            }
            self.pos = end_len;
            val
        };

        let val_start = self.pos;
        let val_end = val_start.checked_add(len).ok_or(Error::InvalidCertificate)?;
        if val_end > self.data.len() {
            return Err(Error::InvalidCertificate);
        }
        self.pos = val_end;
        Ok((tag, &self.data[start..val_end], &self.data[val_start..val_end]))
    }

    fn expect_tag(&mut self, expected: u8) -> Result<(&'a [u8], &'a [u8]), Error> {
        let (tag, raw, val) = self.read_tlv()?;
        if tag != expected {
            return Err(Error::InvalidCertificate);
        }
        Ok((raw, val))
    }

    fn read_sequence(&mut self) -> Result<(&'a [u8], DerReader<'a>), Error> {
        let (raw, val) = self.expect_tag(TAG_SEQUENCE)?;
        Ok((raw, DerReader::new(val)))
    }

    fn read_oid(&mut self) -> Result<&'a [u8], Error> {
        let (_, val) = self.expect_tag(TAG_OID)?;
        if val.is_empty() {
            return Err(Error::InvalidCertificate);
        }
        Ok(val)
    }

    fn read_bit_string_bytes(&mut self) -> Result<&'a [u8], Error> {
        let (_, val) = self.expect_tag(TAG_BIT_STRING)?;
        // First octet is unused-bits count; must be 0 for byte-aligned keys/signatures.
        if val.is_empty() || val[0] != 0 {
            return Err(Error::InvalidCertificate);
        }
        Ok(&val[1..])
    }

    fn read_small_nonneg_int(&mut self) -> Result<u32, Error> {
        let (_, val) = self.expect_tag(TAG_INTEGER)?;
        if val.is_empty() || val.len() > 5 {
            return Err(Error::InvalidCertificate);
        }
        // Negative integer rejected.
        if val[0] & 0x80 != 0 {
            return Err(Error::InvalidCertificate);
        }
        // Strict DER minimal encoding check.
        if val.len() > 1 && val[0] == 0 && (val[1] & 0x80) == 0 {
            return Err(Error::InvalidCertificate);
        }
        let mut out: u64 = 0;
        for &b in val {
            out = (out << 8) | u64::from(b);
        }
        u32::try_from(out).map_err(|_| Error::InvalidCertificate)
    }

    fn finish(self) -> Result<(), Error> {
        if self.is_empty() { Ok(()) } else { Err(Error::InvalidCertificate) }
    }
}

/// Parsed X.509 v3 Ed25519 certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    /// Raw DER encoding of `TBSCertificate` (what the issuer signs).
    pub tbs_der: Vec<u8>,
    /// Raw DER encoding of `issuer` Name.
    pub issuer_der: Vec<u8>,
    /// Raw DER encoding of `subject` Name.
    pub subject_der: Vec<u8>,
    /// Extracted CommonName (CN) values from `subject`.
    pub common_names: Vec<String>,
    /// Extracted `dNSName` entries from SubjectAltName (`2.5.29.17`).
    pub san_dns: Vec<String>,
    /// Extracted IPv4 `iPAddress` entries from SubjectAltName (`2.5.29.17`).
    pub san_ips: Vec<[u8; 4]>,
    /// Validity `notBefore` (Unix epoch seconds).
    pub not_before: i64,
    /// Validity `notAfter` (Unix epoch seconds).
    pub not_after: i64,
    /// BasicConstraints `cA` flag (default `false`).
    pub is_ca: bool,
    /// BasicConstraints optional `pathLenConstraint`.
    pub path_len: Option<u32>,
    /// Subject's 32-byte Ed25519 public key.
    pub public_key: [u8; ed25519::PUBLIC_KEY],
    /// 64-byte Ed25519 signature over `tbs_der`.
    pub signature: [u8; ed25519::SIGNATURE],
}

impl Certificate {
    /// Strictly parse a single DER-encoded X.509 certificate.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        let mut outer = DerReader::new(der);
        let (_, mut cert) = outer.read_sequence()?;
        outer.finish()?;

        let (tbs_raw, mut tbs) = cert.read_sequence()?;
        let outer_alg = parse_ed25519_alg_id(&mut cert)?;
        let sig_bytes = cert.read_bit_string_bytes()?;
        cert.finish()?;

        if sig_bytes.len() != ed25519::SIGNATURE {
            return Err(Error::InvalidCertificate);
        }
        let mut signature = [0u8; ed25519::SIGNATURE];
        signature.copy_from_slice(sig_bytes);

        // Optional [0] EXPLICIT version (default v1 = 0, v3 = 2).
        let mut version = 0u32;
        if tbs.peek_tag() == Some(0xa0) {
            let (_, ver_bytes) = tbs.expect_tag(0xa0)?;
            let mut vr = DerReader::new(ver_bytes);
            version = vr.read_small_nonneg_int()?;
            vr.finish()?;
            if version > 2 {
                return Err(Error::InvalidCertificate);
            }
        }

        // serialNumber: INTEGER (any non-empty DER integer).
        let (_, serial) = tbs.expect_tag(TAG_INTEGER)?;
        if serial.is_empty() {
            return Err(Error::InvalidCertificate);
        }

        // signature AlgorithmIdentifier (must match outer).
        let tbs_alg = parse_ed25519_alg_id(&mut tbs)?;
        if tbs_alg != outer_alg {
            return Err(Error::InvalidCertificate);
        }

        // issuer Name.
        let (issuer_raw, mut issuer_seq) = tbs.read_sequence()?;
        validate_name(&mut issuer_seq, None)?;

        // validity SEQUENCE { notBefore, notAfter }.
        let (_, mut validity) = tbs.read_sequence()?;
        let not_before = parse_time(&mut validity)?;
        let not_after = parse_time(&mut validity)?;
        validity.finish()?;
        if not_after < not_before {
            return Err(Error::InvalidCertificate);
        }

        // subject Name (also extract CNs).
        let (subject_raw, mut subject_seq) = tbs.read_sequence()?;
        let mut common_names = Vec::new();
        validate_name(&mut subject_seq, Some(&mut common_names))?;

        // subjectPublicKeyInfo SEQUENCE { algorithm, subjectPublicKey }.
        let (_, mut spki) = tbs.read_sequence()?;
        parse_ed25519_alg_id(&mut spki)?;
        let pk_bytes = spki.read_bit_string_bytes()?;
        spki.finish()?;
        if pk_bytes.len() != ed25519::PUBLIC_KEY {
            return Err(Error::InvalidCertificate);
        }
        let mut public_key = [0u8; ed25519::PUBLIC_KEY];
        public_key.copy_from_slice(pk_bytes);

        // Optional [1] issuerUniqueID, [2] subjectUniqueID (v2+).
        if tbs.peek_tag() == Some(0x81) {
            let _ = tbs.expect_tag(0x81)?;
        }
        if tbs.peek_tag() == Some(0x82) {
            let _ = tbs.expect_tag(0x82)?;
        }

        // Optional [3] EXPLICIT extensions (v3 only).
        let mut san_dns = Vec::new();
        let mut san_ips = Vec::new();
        let mut is_ca = false;
        let mut path_len = None;
        if tbs.peek_tag() == Some(0xa3) {
            if version < 2 {
                return Err(Error::InvalidCertificate);
            }
            let (_, ext_wrapper) = tbs.expect_tag(0xa3)?;
            let mut ew = DerReader::new(ext_wrapper);
            let (_, mut exts) = ew.read_sequence()?;
            ew.finish()?;
            while !exts.is_empty() {
                let (_, mut ext) = exts.read_sequence()?;
                let oid = ext.read_oid()?;
                let mut critical = false;
                if ext.peek_tag() == Some(TAG_BOOLEAN) {
                    let (_, bval) = ext.expect_tag(TAG_BOOLEAN)?;
                    if bval.len() != 1 || (bval[0] != 0x00 && bval[0] != 0xff) {
                        return Err(Error::InvalidCertificate);
                    }
                    critical = bval[0] == 0xff;
                }
                let (_, ext_val) = ext.expect_tag(TAG_OCTET_STRING)?;
                ext.finish()?;

                if oid == OID_SAN {
                    parse_san_extension(ext_val, &mut san_dns, &mut san_ips)?;
                } else if oid == OID_BASIC_CONSTRAINTS {
                    let (ca, plen) = parse_basic_constraints(ext_val)?;
                    is_ca = ca;
                    path_len = plen;
                } else if critical {
                    // Reject unknown critical extensions per RFC 5280 §4.2 (except KeyUsage/EKU).
                    const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
                    const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
                    if oid != OID_KEY_USAGE && oid != OID_EXT_KEY_USAGE {
                        return Err(Error::InvalidCertificate);
                    }
                }
            }
        }
        tbs.finish()?;

        Ok(Certificate {
            tbs_der: tbs_raw.to_vec(),
            issuer_der: issuer_raw.to_vec(),
            subject_der: subject_raw.to_vec(),
            common_names,
            san_dns,
            san_ips,
            not_before,
            not_after,
            is_ca,
            path_len,
            public_key,
            signature,
        })
    }

    /// Check whether `now_secs` falls within `[not_before, not_after]`.
    pub fn is_valid_at(&self, now_secs: i64) -> bool {
        now_secs >= self.not_before && now_secs <= self.not_after
    }

    /// Verify that `self` was issued and signed by `issuer` (requiring
    /// `issuer.is_ca` and matching DN + valid Ed25519 signature).
    pub fn verify_issued_by(&self, issuer: &Certificate) -> Result<(), Error> {
        if !issuer.is_ca {
            return Err(Error::UntrustedCertificate);
        }
        if self.issuer_der != issuer.subject_der {
            return Err(Error::UntrustedCertificate);
        }
        if !ed25519::verify(&issuer.public_key, &[&self.tbs_der], &self.signature) {
            return Err(Error::BadSignature);
        }
        Ok(())
    }

    /// Check whether this certificate matches `host` per RFC 6125.
    ///
    /// - IPv4 literals match `san_ips` only (never wildcards).
    /// - When `san_dns` is non-empty, ONLY `san_dns` is checked (CN is ignored).
    /// - When `san_dns` is empty, `common_names` is checked as fallback.
    /// - Single-label wildcards (`*.example.com`) match one DNS label only.
    pub fn matches_hostname(&self, host: &str) -> bool {
        if host.is_empty() {
            return false;
        }
        if let Some(ip) = parse_ipv4(host) {
            return self.san_ips.contains(&ip);
        }
        if !self.san_dns.is_empty() {
            return self.san_dns.iter().any(|pat| dns_pattern_matches(pat, host));
        }
        self.common_names.iter().any(|cn| dns_pattern_matches(cn, host))
    }
}

/// Capability-scoped set of trusted root CA certificates.
///
/// Constructed ONLY from explicit caller-provided PEM or DER bytes — NEVER
/// ambient. An empty [`TrustAnchors`] rejects every server certificate.
#[derive(Clone, Debug, Default)]
pub struct TrustAnchors {
    anchors: Vec<Certificate>,
}

impl TrustAnchors {
    /// Create an empty trust store (default-deny: trusts nothing).
    pub fn new() -> Self {
        Self { anchors: Vec::new() }
    }

    /// Number of loaded root CA certificates.
    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    /// Whether the trust store is empty.
    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }

    /// Parse and add a single DER-encoded CA certificate.
    pub fn add_der(&mut self, der: &[u8]) -> Result<(), Error> {
        let cert = Certificate::from_der(der)?;
        if !cert.is_ca {
            return Err(Error::InvalidCertificate);
        }
        self.anchors.push(cert);
        Ok(())
    }

    /// Construct a [`TrustAnchors`] from one DER-encoded CA certificate.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        let mut ta = Self::new();
        ta.add_der(der)?;
        Ok(ta)
    }

    /// Parse and add all `-----BEGIN CERTIFICATE-----` PEM blocks from `pem`.
    /// Returns the number of certificates added.
    pub fn add_pem(&mut self, pem: &[u8]) -> Result<usize, Error> {
        let mut count = 0usize;
        let begin = b"-----BEGIN CERTIFICATE-----";
        let end = b"-----END CERTIFICATE-----";
        let mut rest = pem;
        while let Some(start_idx) = find_subslice(rest, begin) {
            rest = &rest[start_idx + begin.len()..];
            let end_idx = find_subslice(rest, end).ok_or(Error::InvalidCertificate)?;
            let b64_block = &rest[..end_idx];
            rest = &rest[end_idx + end.len()..];
            let der = decode_base64(b64_block)?;
            self.add_der(&der)?;
            count += 1;
        }
        if count == 0 {
            return Err(Error::InvalidCertificate);
        }
        Ok(count)
    }

    /// Construct a [`TrustAnchors`] from PEM-encoded CA certificate(s).
    pub fn from_pem(pem: &[u8]) -> Result<Self, Error> {
        let mut ta = Self::new();
        ta.add_pem(pem)?;
        Ok(ta)
    }

    /// Verify a peer's certificate chain against these trust anchors,
    /// `server_name`, and wall-clock `now_secs`.
    pub fn verify_chain(&self, chain_der: &[Vec<u8>], server_name: &str, now_secs: i64) -> Result<Certificate, Error> {
        if chain_der.is_empty() || chain_der.len() > MAX_CHAIN_LEN {
            return Err(Error::InvalidCertificate);
        }
        if self.anchors.is_empty() {
            return Err(Error::UntrustedCertificate);
        }

        let mut chain = Vec::with_capacity(chain_der.len());
        for der in chain_der {
            chain.push(Certificate::from_der(der)?);
        }

        let leaf = &chain[0];
        if !leaf.matches_hostname(server_name) {
            return Err(Error::HostnameMismatch);
        }
        if !leaf.is_valid_at(now_secs) {
            return Err(Error::CertificateExpired);
        }

        // Direct anchor match (e.g., pinned self-signed CA cert) or chain walk.
        for depth in 0..chain.len() {
            let cur = &chain[depth];
            // Check if any trusted anchor directly issued `cur` (or matches `cur`).
            for anchor in &self.anchors {
                if !anchor.is_valid_at(now_secs) {
                    continue;
                }
                if let Some(max_inter) = anchor.path_len
                    && depth > max_inter as usize
                {
                    continue;
                }
                if cur.verify_issued_by(anchor).is_ok() {
                    return Ok(chain.swap_remove(0));
                }
            }
            // Otherwise verify link to next intermediate in chain.
            if depth + 1 < chain.len() {
                let issuer = &chain[depth + 1];
                if !issuer.is_valid_at(now_secs) {
                    return Err(Error::CertificateExpired);
                }
                if let Some(max_inter) = issuer.path_len
                    && depth > max_inter as usize
                {
                    return Err(Error::UntrustedCertificate);
                }
                cur.verify_issued_by(issuer)?;
            }
        }

        Err(Error::UntrustedCertificate)
    }
}

fn parse_ed25519_alg_id<'a>(r: &mut DerReader<'a>) -> Result<&'a [u8], Error> {
    let (_, mut seq) = r.read_sequence()?;
    let oid = seq.read_oid()?;
    seq.finish()?;
    if oid != OID_ED25519 {
        return Err(Error::UnsupportedAlgorithm);
    }
    Ok(oid)
}

fn validate_name(seq: &mut DerReader<'_>, mut cns: Option<&mut Vec<String>>) -> Result<(), Error> {
    while !seq.is_empty() {
        let (_, set_bytes) = seq.expect_tag(TAG_SET)?;
        let mut set = DerReader::new(set_bytes);
        while !set.is_empty() {
            let (_, mut atv) = set.read_sequence()?;
            let oid = atv.read_oid()?;
            let (vtag, _, vbytes) = atv.read_tlv()?;
            atv.finish()?;
            if oid == OID_COMMON_NAME
                && let Some(out) = cns.as_deref_mut()
                && matches!(vtag, TAG_UTF8_STRING | TAG_PRINTABLE_STRING | TAG_IA5_STRING)
            {
                let s = core::str::from_utf8(vbytes).map_err(|_| Error::InvalidCertificate)?;
                out.push(String::from(s));
            }
        }
    }
    Ok(())
}

fn parse_san_extension(ext_val: &[u8], dns_out: &mut Vec<String>, ip_out: &mut Vec<[u8; 4]>) -> Result<(), Error> {
    let mut r = DerReader::new(ext_val);
    let (_, mut seq) = r.read_sequence()?;
    r.finish()?;
    while !seq.is_empty() {
        let (tag, _, val) = seq.read_tlv()?;
        match tag {
            // [2] dNSName IMPLICIT IA5String
            0x82 => {
                if !val.iter().all(|&b| b.is_ascii() && !b.is_ascii_control()) {
                    return Err(Error::InvalidCertificate);
                }
                let s = core::str::from_utf8(val).map_err(|_| Error::InvalidCertificate)?;
                dns_out.push(String::from(s));
            }
            // [7] iPAddress IMPLICIT OCTET STRING
            0x87 if val.len() == 4 => {
                ip_out.push([val[0], val[1], val[2], val[3]]);
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_basic_constraints(ext_val: &[u8]) -> Result<(bool, Option<u32>), Error> {
    let mut r = DerReader::new(ext_val);
    let (_, mut seq) = r.read_sequence()?;
    r.finish()?;
    let mut is_ca = false;
    let mut path_len = None;
    if seq.peek_tag() == Some(TAG_BOOLEAN) {
        let (_, bval) = seq.expect_tag(TAG_BOOLEAN)?;
        if bval.len() != 1 || (bval[0] != 0x00 && bval[0] != 0xff) {
            return Err(Error::InvalidCertificate);
        }
        is_ca = bval[0] == 0xff;
    }
    if seq.peek_tag() == Some(TAG_INTEGER) {
        path_len = Some(seq.read_small_nonneg_int()?);
    }
    seq.finish()?;
    Ok((is_ca, path_len))
}

fn parse_two_digits(b: &[u8]) -> Result<u32, Error> {
    if b.len() != 2 || !b[0].is_ascii_digit() || !b[1].is_ascii_digit() {
        return Err(Error::InvalidCertificate);
    }
    Ok(u32::from(b[0] - b'0') * 10 + u32::from(b[1] - b'0'))
}

fn parse_time(r: &mut DerReader<'_>) -> Result<i64, Error> {
    let (tag, _, val) = r.read_tlv()?;
    let (year, rest) = match tag {
        TAG_UTC_TIME => {
            // YYMMDDHHMMSSZ (13 bytes)
            if val.len() != 13 || val[12] != b'Z' {
                return Err(Error::InvalidCertificate);
            }
            let yy = parse_two_digits(&val[0..2])?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy } as i64;
            (year, &val[2..12])
        }
        TAG_GENERALIZED_TIME => {
            // YYYYMMDDHHMMSSZ (15 bytes)
            if val.len() != 15 || val[14] != b'Z' {
                return Err(Error::InvalidCertificate);
            }
            let hi = parse_two_digits(&val[0..2])?;
            let lo = parse_two_digits(&val[2..4])?;
            let year = (hi * 100 + lo) as i64;
            (year, &val[4..14])
        }
        _ => return Err(Error::InvalidCertificate),
    };
    let month = parse_two_digits(&rest[0..2])?;
    let day = parse_two_digits(&rest[2..4])?;
    let hour = parse_two_digits(&rest[4..6])?;
    let min = parse_two_digits(&rest[6..8])?;
    let sec = parse_two_digits(&rest[8..10])?;
    if !(1..=12).contains(&month) || hour > 23 || min > 59 || sec > 59 {
        return Err(Error::InvalidCertificate);
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return Err(Error::InvalidCertificate);
    }
    let days = days_from_civil(year, month, day);
    Ok(days * 86_400 + i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec))
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = u64::from(if m > 2 { m - 3 } else { m + 9 });
    let doy = (153 * mp + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// Strict RFC 6125 DNS matching (exact or single-label `*.suffix`).
pub fn dns_pattern_matches(pattern: &str, host: &str) -> bool {
    if pattern.is_empty() || host.is_empty() {
        return false;
    }
    if pattern.eq_ignore_ascii_case(host) {
        return true;
    }
    // Wildcard must be strictly `*.` at the leftmost label, with at least two
    // labels remaining in the suffix (e.g. `*.example.com`, never `*.com`).
    let Some(suffix) = pattern.strip_prefix("*.") else {
        return false;
    };
    if suffix.contains('*') || !suffix.contains('.') || suffix.starts_with('.') || suffix.ends_with('.') {
        return false;
    }
    // Host must have exactly one non-empty label before `.suffix`.
    let Some((first_label, rest)) = host.split_once('.') else {
        return false;
    };
    if first_label.is_empty() || first_label.contains('*') {
        return false;
    }
    rest.eq_ignore_ascii_case(suffix)
}

/// Parse an IPv4 dotted-quad literal (`a.b.c.d`).
pub fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut parts = s.split('.');
    let mut out = [0u8; 4];
    for slot in &mut out {
        let p = parts.next()?;
        if p.is_empty() || (p.len() > 1 && p.starts_with('0')) {
            return None;
        }
        *slot = p.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn decode_base64(input: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4];
    let mut n = 0usize;
    let mut ended = false;
    for &b in input {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        if ended {
            return Err(Error::InvalidCertificate);
        }
        buf[n] = b;
        n += 1;
        if n == 4 {
            let mut vals = [0u8; 4];
            let mut pad = 0usize;
            for i in 0..4 {
                if buf[i] == b'=' {
                    if i < 2 || (i == 2 && buf[3] != b'=') {
                        return Err(Error::InvalidCertificate);
                    }
                    pad += 1;
                } else {
                    if pad > 0 {
                        return Err(Error::InvalidCertificate);
                    }
                    vals[i] = match buf[i] {
                        b'A'..=b'Z' => buf[i] - b'A',
                        b'a'..=b'z' => buf[i] - b'a' + 26,
                        b'0'..=b'9' => buf[i] - b'0' + 52,
                        b'+' => 62,
                        b'/' => 63,
                        _ => return Err(Error::InvalidCertificate),
                    };
                }
            }
            out.push((vals[0] << 2) | (vals[1] >> 4));
            if pad < 2 {
                out.push((vals[1] << 4) | (vals[2] >> 2));
            }
            if pad == 0 {
                out.push((vals[2] << 6) | vals[3]);
            } else {
                ended = true;
            }
            n = 0;
        }
    }
    if n != 0 || out.is_empty() {
        return Err(Error::InvalidCertificate);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// DER X.509 v3 Ed25519 certificate builder (for Silica services & tests)
// ---------------------------------------------------------------------------

/// Parameters for generating a standards-compliant DER X.509 v3 Ed25519
/// certificate via [`build_ed25519_cert`].
pub struct CertParams<'a> {
    pub serial: u64,
    pub issuer_cn: &'a str,
    pub subject_cn: &'a str,
    /// UTCTime `"YYMMDDHHMMSSZ"` or GeneralizedTime `"YYYYMMDDHHMMSSZ"`.
    pub not_before: &'a str,
    /// UTCTime `"YYMMDDHHMMSSZ"` or GeneralizedTime `"YYYYMMDDHHMMSSZ"`.
    pub not_after: &'a str,
    pub subject_public_key: [u8; ed25519::PUBLIC_KEY],
    pub is_ca: bool,
    pub san_dns: &'a [&'a str],
    pub san_ips: &'a [[u8; 4]],
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    let len = content.len();
    if len < 128 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(content);
    out
}

fn der_ed25519_alg_id() -> Vec<u8> {
    der_tlv(TAG_SEQUENCE, &der_tlv(TAG_OID, OID_ED25519))
}

fn der_name_cn(cn: &str) -> Vec<u8> {
    let mut atv = der_tlv(TAG_OID, OID_COMMON_NAME);
    atv.extend_from_slice(&der_tlv(TAG_UTF8_STRING, cn.as_bytes()));
    der_tlv(TAG_SEQUENCE, &der_tlv(TAG_SET, &der_tlv(TAG_SEQUENCE, &atv)))
}

fn der_time(s: &str) -> Vec<u8> {
    let tag = if s.len() == 13 { TAG_UTC_TIME } else { TAG_GENERALIZED_TIME };
    der_tlv(tag, s.as_bytes())
}

fn der_uint(v: u64) -> Vec<u8> {
    let be = v.to_be_bytes();
    let first = be.iter().position(|&b| b != 0).unwrap_or(7);
    let mut bytes = Vec::with_capacity(9);
    if be[first] & 0x80 != 0 {
        bytes.push(0);
    }
    bytes.extend_from_slice(&be[first..]);
    der_tlv(TAG_INTEGER, &bytes)
}

/// Derive the 32-byte Ed25519 public key corresponding to `seed`.
pub fn ed25519_public_key(seed: &[u8; ed25519::sign::SEED]) -> [u8; ed25519::PUBLIC_KEY] {
    ed25519::sign::public_key(seed)
}

/// Build and sign a DER-encoded X.509 v3 Ed25519 certificate using
/// `issuer_seed`.
pub fn build_ed25519_cert(params: &CertParams<'_>, issuer_seed: &[u8; ed25519::sign::SEED]) -> Vec<u8> {
    let mut tbs_body = Vec::new();
    // [0] EXPLICIT version = v3 (2)
    tbs_body.extend_from_slice(&der_tlv(0xa0, &der_uint(2)));
    // serialNumber
    tbs_body.extend_from_slice(&der_uint(params.serial));
    // signature AlgorithmIdentifier
    tbs_body.extend_from_slice(&der_ed25519_alg_id());
    // issuer
    tbs_body.extend_from_slice(&der_name_cn(params.issuer_cn));
    // validity
    let mut val = der_time(params.not_before);
    val.extend_from_slice(&der_time(params.not_after));
    tbs_body.extend_from_slice(&der_tlv(TAG_SEQUENCE, &val));
    // subject
    tbs_body.extend_from_slice(&der_name_cn(params.subject_cn));
    // subjectPublicKeyInfo
    let mut spki = der_ed25519_alg_id();
    let mut pk_bs = Vec::with_capacity(33);
    pk_bs.push(0);
    pk_bs.extend_from_slice(&params.subject_public_key);
    spki.extend_from_slice(&der_tlv(TAG_BIT_STRING, &pk_bs));
    tbs_body.extend_from_slice(&der_tlv(TAG_SEQUENCE, &spki));

    // [3] EXPLICIT extensions
    let mut exts = Vec::new();
    // BasicConstraints (critical = true)
    {
        let mut bc_seq = Vec::new();
        if params.is_ca {
            bc_seq.extend_from_slice(&der_tlv(TAG_BOOLEAN, &[0xff]));
        }
        let bc_val = der_tlv(TAG_SEQUENCE, &bc_seq);
        let mut ext = der_tlv(TAG_OID, OID_BASIC_CONSTRAINTS);
        ext.extend_from_slice(&der_tlv(TAG_BOOLEAN, &[0xff]));
        ext.extend_from_slice(&der_tlv(TAG_OCTET_STRING, &bc_val));
        exts.extend_from_slice(&der_tlv(TAG_SEQUENCE, &ext));
    }
    // SubjectAltName
    if !params.san_dns.is_empty() || !params.san_ips.is_empty() {
        let mut names = Vec::new();
        for dns in params.san_dns {
            names.extend_from_slice(&der_tlv(0x82, dns.as_bytes()));
        }
        for ip in params.san_ips {
            names.extend_from_slice(&der_tlv(0x87, ip));
        }
        let san_val = der_tlv(TAG_SEQUENCE, &names);
        let mut ext = der_tlv(TAG_OID, OID_SAN);
        ext.extend_from_slice(&der_tlv(TAG_OCTET_STRING, &san_val));
        exts.extend_from_slice(&der_tlv(TAG_SEQUENCE, &ext));
    }
    tbs_body.extend_from_slice(&der_tlv(0xa3, &der_tlv(TAG_SEQUENCE, &exts)));

    let tbs_der = der_tlv(TAG_SEQUENCE, &tbs_body);
    let sig = ed25519::sign::sign(issuer_seed, &[&tbs_der]);

    let mut cert_body = tbs_der;
    cert_body.extend_from_slice(&der_ed25519_alg_id());
    let mut sig_bs = Vec::with_capacity(65);
    sig_bs.push(0);
    sig_bs.extend_from_slice(&sig);
    cert_body.extend_from_slice(&der_tlv(TAG_BIT_STRING, &sig_bs));
    der_tlv(TAG_SEQUENCE, &cert_body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::slice::from_ref;

    const TEST_NOW: i64 = 1_767_225_600; // 2026-01-01T00:00:00Z

    fn make_ca_and_leaf(
        ca_seed: &[u8; 32],
        leaf_seed: &[u8; 32],
        san_dns: &[&str],
        not_before: &str,
        not_after: &str,
    ) -> (Vec<u8>, Vec<u8>) {
        let ca_pk = ed25519::sign::public_key(ca_seed);
        let leaf_pk = ed25519::sign::public_key(leaf_seed);
        let ca = build_ed25519_cert(
            &CertParams {
                serial: 1,
                issuer_cn: "Silica Test Root CA",
                subject_cn: "Silica Test Root CA",
                not_before: "250101000000Z",
                not_after: "300101000000Z",
                subject_public_key: ca_pk,
                is_ca: true,
                san_dns: &[],
                san_ips: &[],
            },
            ca_seed,
        );
        let leaf = build_ed25519_cert(
            &CertParams {
                serial: 2,
                issuer_cn: "Silica Test Root CA",
                subject_cn: "fallback.invalid",
                not_before,
                not_after,
                subject_public_key: leaf_pk,
                is_ca: false,
                san_dns,
                san_ips: &[[127, 0, 0, 1]],
            },
            ca_seed,
        );
        (ca, leaf)
    }

    fn encode_pem(der: &[u8]) -> Vec<u8> {
        const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = b"-----BEGIN CERTIFICATE-----\n".to_vec();
        for chunk in der.chunks(3) {
            let b0 = chunk[0];
            let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
            out.push(TABLE[(b0 >> 2) as usize]);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize]);
            out.push(if chunk.len() > 1 { TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] } else { b'=' });
            out.push(if chunk.len() > 2 { TABLE[(b2 & 0x3f) as usize] } else { b'=' });
        }
        out.extend_from_slice(b"\n-----END CERTIFICATE-----\n");
        out
    }

    #[test]
    fn valid_chain_pem_and_wildcard_matching() {
        let ca_seed = [0x11u8; 32];
        let leaf_seed = [0x22u8; 32];
        let (ca_der, leaf_der) =
            make_ca_and_leaf(&ca_seed, &leaf_seed, &["api.silica.test", "*.sub.silica.test"], "250101000000Z", "280101000000Z");

        let pem = encode_pem(&ca_der);
        let ta = TrustAnchors::from_pem(&pem).unwrap();
        assert_eq!(ta.len(), 1);

        let verified = ta.verify_chain(from_ref(&leaf_der), "api.silica.test", TEST_NOW).unwrap();
        assert_eq!(verified.public_key, ed25519::sign::public_key(&leaf_seed));
        assert!(ta.verify_chain(from_ref(&leaf_der), "API.SILICA.TEST", TEST_NOW).is_ok());
        assert!(ta.verify_chain(from_ref(&leaf_der), "foo.sub.silica.test", TEST_NOW).is_ok());
        assert!(ta.verify_chain(from_ref(&leaf_der), "127.0.0.1", TEST_NOW).is_ok());

        // Multi-label wildcard and apex must NOT match *.sub.silica.test!
        assert_eq!(ta.verify_chain(from_ref(&leaf_der), "a.b.sub.silica.test", TEST_NOW), Err(Error::HostnameMismatch));
        assert_eq!(ta.verify_chain(from_ref(&leaf_der), "sub.silica.test", TEST_NOW), Err(Error::HostnameMismatch));
        // SAN overrides CN (fallback.invalid must NOT match when SAN is present).
        assert_eq!(ta.verify_chain(from_ref(&leaf_der), "fallback.invalid", TEST_NOW), Err(Error::HostnameMismatch));
    }

    #[test]
    fn attack_untrusted_expired_non_ca_and_tampered_cert_rejected() {
        let ca_seed = [0x31u8; 32];
        let rogue_seed = [0x32u8; 32];
        let leaf_seed = [0x33u8; 32];
        let (ca_der, leaf_der) = make_ca_and_leaf(&ca_seed, &leaf_seed, &["good.test"], "250101000000Z", "270101000000Z");
        let (_, rogue_leaf) = make_ca_and_leaf(&rogue_seed, &leaf_seed, &["good.test"], "250101000000Z", "270101000000Z");
        let ta = TrustAnchors::from_der(&ca_der).unwrap();

        // 1. Empty TrustAnchors fails closed (zero ambient roots).
        assert_eq!(TrustAnchors::new().verify_chain(from_ref(&leaf_der), "good.test", TEST_NOW), Err(Error::UntrustedCertificate));

        // 2. Cert signed by untrusted/self-signed issuer rejected.
        assert_eq!(ta.verify_chain(from_ref(&rogue_leaf), "good.test", TEST_NOW), Err(Error::UntrustedCertificate));

        // 3. Expired and not-yet-valid certificates rejected.
        assert_eq!(ta.verify_chain(from_ref(&leaf_der), "good.test", 1_900_000_000), Err(Error::CertificateExpired));
        assert_eq!(ta.verify_chain(from_ref(&leaf_der), "good.test", 1_700_000_000), Err(Error::CertificateExpired));

        // 4. Non-CA leaf cannot sign another cert as an intermediate.
        let sub_leaf = build_ed25519_cert(
            &CertParams {
                serial: 99,
                issuer_cn: "fallback.invalid",
                subject_cn: "evil.test",
                not_before: "250101000000Z",
                not_after: "270101000000Z",
                subject_public_key: ed25519::sign::public_key(&rogue_seed),
                is_ca: false,
                san_dns: &["evil.test"],
                san_ips: &[],
            },
            &leaf_seed,
        );
        assert_eq!(ta.verify_chain(&[sub_leaf, leaf_der.clone()], "evil.test", TEST_NOW), Err(Error::UntrustedCertificate));

        // 5. Tampered signature byte rejected.
        let mut tampered = leaf_der.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x80;
        assert_eq!(ta.verify_chain(&[tampered], "good.test", TEST_NOW), Err(Error::UntrustedCertificate));

        // 6. Non-canonical DER length rejected without panic.
        assert_eq!(Certificate::from_der(&[0x30, 0x80, 0x00, 0x00]), Err(Error::InvalidCertificate));
        assert_eq!(Certificate::from_der(&[0x30, 0x81, 0x05, 0, 0, 0, 0, 0]), Err(Error::InvalidCertificate));
        assert_eq!(Certificate::from_der(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]), Err(Error::InvalidCertificate));
    }
}
