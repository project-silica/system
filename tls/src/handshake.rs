//! RFC 8446 TLS 1.3 handshake state machines ([`ClientConn`] and
//! [`ServerConn`]) over `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`), X25519
//! (`0x001d`), and Ed25519 (`0x0807`).
//!
//! Pure-Rust `#![no_std]`, `#![forbid(unsafe_code)]`, sans-I/O byte-oriented
//! design, zero ambient RNG/clock/trust anchors, and zero panics on arbitrary
//! network input.

use crate::Error;
use crate::hkdf::{self, HandshakeSecrets};
use crate::record::{
    self, CONTENT_ALERT, CONTENT_APPLICATION_DATA, CONTENT_CHANGE_CIPHER_SPEC, CONTENT_HANDSHAKE, LEGACY_RECORD_VERSION, MAX_CIPHERTEXT,
    MAX_PLAINTEXT, RECORD_HEADER_LEN, RecordCipher, TLS10_RECORD_VERSION,
};
use crate::x509::{TrustAnchors, parse_ipv4};
use alloc::string::String;
use alloc::vec::Vec;
use silica_crypto::sha256::Sha256;
use silica_crypto::{equal, wipe, x25519};
use silica_formats::ed25519;

/// TLS 1.3 protocol version wire value (`0x0304`).
pub const TLS_VERSION_1_3: u16 = 0x0304;
/// TLS 1.2 legacy version wire value (`0x0303`).
pub const TLS_VERSION_1_2: u16 = 0x0303;
/// `TLS_CHACHA20_POLY1305_SHA256` cipher suite (RFC 8446 Appendix B.4).
pub const CIPHER_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
/// X25519 named group (RFC 8446 §4.2.7).
pub const GROUP_X25519: u16 = 0x001d;
/// Ed25519 signature scheme (RFC 8446 §4.2.3).
pub const SIG_ED25519: u16 = 0x0807;

// Handshake message types (RFC 8446 §4).
const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_NEW_SESSION_TICKET: u8 = 4;
const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const HS_CERTIFICATE: u8 = 11;
const HS_CERTIFICATE_VERIFY: u8 = 15;
const HS_FINISHED: u8 = 20;

// Extension types (RFC 8446 §4.2).
const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_KEY_SHARE: u16 = 0x0033;

/// RFC 8446 §4.1.3 HelloRetryRequest sentinel random.
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb,
    0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];
/// RFC 8446 §4.1.3 TLS 1.2 / 1.1 downgrade detection suffixes.
const DOWNGRADE_TLS12: [u8; 8] = [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01];
const DOWNGRADE_TLS11: [u8; 8] = [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x00];

/// RFC 8446 §4.4.3 server CertificateVerify context string.
const SERVER_CERT_VERIFY_CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify\0";
/// RFC 8446 §4.4.3 64-byte ASCII space prefix.
const CERT_VERIFY_PAD: [u8; 64] = [0x20; 64];

/// Maximum single handshake message size (64 KiB).
const MAX_HS_MSG: usize = 65_536;
/// Maximum buffered unparsed wire bytes before rejecting malformed peers.
const MAX_RX_RAW: usize = 4 * MAX_CIPHERTEXT;
/// TLS `close_notify` alert description.
const ALERT_CLOSE_NOTIFY: u8 = 0;
const ALERT_WARNING: u8 = 1;

/// Configuration for a TLS 1.3 client connection.
#[derive(Clone, Debug)]
pub struct ClientConfig {
    /// Expected server hostname (used for SNI and certificate hostname check).
    pub server_name: String,
    /// Optional ALPN protocols (e.g. `[b"http/1.1".to_vec()]`).
    pub alpn: Vec<Vec<u8>>,
    /// Explicit capability-scoped root CA certificates.
    pub trust_anchors: TrustAnchors,
    /// Caller-provided wall-clock time in Unix seconds for certificate validity.
    pub now_secs: i64,
}

/// Configuration for a TLS 1.3 server connection.
pub struct ServerConfig {
    /// DER-encoded certificate chain (leaf first, optional intermediates).
    pub cert_chain_der: Vec<Vec<u8>>,
    /// 32-byte Ed25519 private signing seed matching the leaf certificate.
    pub ed25519_seed: [u8; ed25519::sign::SEED],
    /// Optional supported ALPN protocols in server preference order.
    pub alpn: Vec<Vec<u8>>,
}

impl Drop for ServerConfig {
    fn drop(&mut self) {
        wipe(&mut self.ed25519_seed);
    }
}

/// Safe bounds-checked wire reader (zero panics on arbitrary bytes).
struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn read_u8(&mut self) -> Result<u8, Error> {
        let b = *self.buf.get(self.pos).ok_or(Error::DecodeError)?;
        self.pos += 1;
        Ok(b)
    }

    fn read_u16(&mut self) -> Result<u16, Error> {
        let s = self.read_exact(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn read_u24(&mut self) -> Result<usize, Error> {
        let s = self.read_exact(3)?;
        Ok((usize::from(s[0]) << 16) | (usize::from(s[1]) << 8) | usize::from(s[2]))
    }

    fn read_exact(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(n).ok_or(Error::DecodeError)?;
        let slice = self.buf.get(self.pos..end).ok_or(Error::DecodeError)?;
        self.pos = end;
        Ok(slice)
    }

    fn read_vec_u8(&mut self) -> Result<&'a [u8], Error> {
        let n = usize::from(self.read_u8()?);
        self.read_exact(n)
    }

    fn read_vec_u16(&mut self) -> Result<&'a [u8], Error> {
        let n = usize::from(self.read_u16()?);
        self.read_exact(n)
    }

    fn read_vec_u24(&mut self) -> Result<&'a [u8], Error> {
        let n = self.read_u24()?;
        self.read_exact(n)
    }

    fn finish(self) -> Result<(), Error> {
        if self.is_empty() { Ok(()) } else { Err(Error::DecodeError) }
    }
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_u24(out: &mut Vec<u8>, v: usize) -> Result<(), Error> {
    if v > 0x00ff_ffff {
        return Err(Error::RecordOverflow);
    }
    out.push(((v >> 16) & 0xff) as u8);
    out.push(((v >> 8) & 0xff) as u8);
    out.push((v & 0xff) as u8);
    Ok(())
}

fn push_ext(out: &mut Vec<u8>, ext_type: u16, body: &[u8]) -> Result<(), Error> {
    if body.len() > u16::MAX as usize {
        return Err(Error::RecordOverflow);
    }
    push_u16(out, ext_type);
    push_u16(out, body.len() as u16);
    out.extend_from_slice(body);
    Ok(())
}

fn wrap_handshake(msg_type: u8, body: &[u8]) -> Result<Vec<u8>, Error> {
    let mut msg = Vec::with_capacity(4 + body.len());
    msg.push(msg_type);
    push_u24(&mut msg, body.len())?;
    msg.extend_from_slice(body);
    Ok(msg)
}

fn encode_encrypted_chunks(cipher: &mut RecordCipher, content_type: u8, data: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    if data.is_empty() {
        return Ok(());
    }
    for chunk in data.chunks(MAX_PLAINTEXT) {
        cipher.encrypt(content_type, chunk, out)?;
    }
    Ok(())
}

fn pull_handshake_message(hs_buf: &mut Vec<u8>) -> Result<Option<(u8, Vec<u8>)>, Error> {
    if hs_buf.len() < 4 {
        return Ok(None);
    }
    let msg_type = hs_buf[0];
    let body_len = (usize::from(hs_buf[1]) << 16) | (usize::from(hs_buf[2]) << 8) | usize::from(hs_buf[3]);
    if body_len > MAX_HS_MSG {
        return Err(Error::RecordOverflow);
    }
    let total = 4 + body_len;
    if hs_buf.len() < total {
        return Ok(None);
    }
    let raw = hs_buf.drain(..total).collect();
    Ok(Some((msg_type, raw)))
}

fn handle_alert(payload: &[u8], peer_closed: &mut bool) -> Result<(), Error> {
    if payload.len() != 2 {
        return Err(Error::DecodeError);
    }
    let desc = payload[1];
    if desc == ALERT_CLOSE_NOTIFY {
        *peer_closed = true;
        Ok(())
    } else {
        Err(Error::Alert(desc))
    }
}

// ---------------------------------------------------------------------------
// TLS 1.3 ClientConn
// ---------------------------------------------------------------------------

enum ClientState {
    ExpectServerHello,
    ExpectEncryptedExtensions { hs: HandshakeSecrets },
    ExpectCertificate { hs: HandshakeSecrets },
    ExpectCertificateVerify { hs: HandshakeSecrets, server_pub: [u8; ed25519::PUBLIC_KEY] },
    ExpectFinished { hs: HandshakeSecrets },
    Connected,
    Failed,
}

/// Sans-I/O RFC 8446 TLS 1.3 client connection.
pub struct ClientConn {
    config: ClientConfig,
    ephemeral_secret: [u8; 32],
    state: ClientState,
    transcript: Sha256,
    rx_cipher: Option<RecordCipher>,
    tx_cipher: Option<RecordCipher>,
    rx_raw: Vec<u8>,
    hs_buf: Vec<u8>,
    rx_app: Vec<u8>,
    tx_out: Vec<u8>,
    negotiated_alpn: Option<Vec<u8>>,
    peer_closed: bool,
}

impl Drop for ClientConn {
    fn drop(&mut self) {
        wipe(&mut self.ephemeral_secret);
    }
}

impl ClientConn {
    /// Start a new TLS 1.3 client handshake.
    ///
    /// `random` and `ephemeral_secret` MUST be fresh cryptographically random
    /// bytes provided by the caller (no ambient RNG).
    pub fn new(config: ClientConfig, random: [u8; 32], ephemeral_secret: [u8; 32]) -> Result<Self, Error> {
        let client_pub = x25519::public(&ephemeral_secret);
        let ch_msg = build_client_hello(&config, &random, &client_pub)?;

        let mut transcript = Sha256::new();
        transcript.update(&ch_msg);

        let mut tx_out = Vec::new();
        record::encode_plaintext_record(CONTENT_HANDSHAKE, TLS10_RECORD_VERSION, &ch_msg, &mut tx_out)?;

        Ok(Self {
            config,
            ephemeral_secret,
            state: ClientState::ExpectServerHello,
            transcript,
            rx_cipher: None,
            tx_cipher: None,
            rx_raw: Vec::new(),
            hs_buf: Vec::new(),
            rx_app: Vec::new(),
            tx_out,
            negotiated_alpn: None,
            peer_closed: false,
        })
    }

    /// Take pending encrypted/handshake wire bytes to send to the peer.
    pub fn take_outgoing(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.tx_out)
    }

    /// Whether the TLS 1.3 handshake is complete and application data may flow.
    pub fn is_handshake_complete(&self) -> bool {
        matches!(self.state, ClientState::Connected)
    }

    /// Whether the peer sent a `close_notify` alert.
    pub fn is_peer_closed(&self) -> bool {
        self.peer_closed
    }

    /// Negotiated ALPN protocol, if any.
    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.negotiated_alpn.as_deref()
    }

    /// Queue application data for encryption and transmission.
    pub fn write_app_data(&mut self, data: &[u8]) -> Result<(), Error> {
        if !self.is_handshake_complete() {
            return Err(Error::HandshakeIncomplete);
        }
        let cipher = self.tx_cipher.as_mut().ok_or(Error::HandshakeIncomplete)?;
        encode_encrypted_chunks(cipher, CONTENT_APPLICATION_DATA, data, &mut self.tx_out)
    }

    /// Drain decrypted application data received from the peer.
    pub fn read_app_data(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.rx_app)
    }

    /// Queue an encrypted `close_notify` alert to cleanly terminate the session.
    pub fn send_close_notify(&mut self) -> Result<(), Error> {
        if let Some(cipher) = self.tx_cipher.as_mut() {
            cipher.encrypt(CONTENT_ALERT, &[ALERT_WARNING, ALERT_CLOSE_NOTIFY], &mut self.tx_out)
        } else {
            record::encode_plaintext_record(CONTENT_ALERT, LEGACY_RECORD_VERSION, &[ALERT_WARNING, ALERT_CLOSE_NOTIFY], &mut self.tx_out)
        }
    }

    /// Feed raw wire bytes received from the peer into the TLS state machine.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if matches!(self.state, ClientState::Failed) {
            return Err(Error::ConnectionFailed);
        }
        if self.rx_raw.len().saturating_add(bytes.len()) > MAX_RX_RAW {
            self.state = ClientState::Failed;
            return Err(Error::RecordOverflow);
        }
        self.rx_raw.extend_from_slice(bytes);

        let res = self.process_records();
        if res.is_err() {
            self.state = ClientState::Failed;
        }
        res
    }

    fn process_records(&mut self) -> Result<(), Error> {
        loop {
            let max_len = if self.rx_cipher.is_some() { MAX_CIPHERTEXT } else { MAX_PLAINTEXT };
            let Some(hdr) = record::parse_record_header(&self.rx_raw, max_len)? else {
                break;
            };
            let total = RECORD_HEADER_LEN + hdr.length;
            if self.rx_raw.len() < total {
                break;
            }
            let payload: Vec<u8> = self.rx_raw.drain(..total).skip(RECORD_HEADER_LEN).collect();

            // RFC 8446 §5: ignore middlebox compatibility ChangeCipherSpec during handshake.
            if hdr.content_type == CONTENT_CHANGE_CIPHER_SPEC {
                if self.is_handshake_complete() || payload != [1] {
                    return Err(Error::UnexpectedMessage);
                }
                continue;
            }

            let complete = self.is_handshake_complete();
            let (inner_ct, inner_data) = if let Some(cipher) = self.rx_cipher.as_mut() {
                if hdr.content_type == CONTENT_ALERT && !complete {
                    handle_alert(&payload, &mut self.peer_closed)?;
                    continue;
                }
                cipher.decrypt(hdr.raw, &payload)?
            } else {
                if hdr.legacy_version != LEGACY_RECORD_VERSION {
                    return Err(Error::UnsupportedVersion);
                }
                if hdr.content_type == CONTENT_APPLICATION_DATA {
                    return Err(Error::UnexpectedMessage);
                }
                (hdr.content_type, payload)
            };

            match inner_ct {
                CONTENT_ALERT => handle_alert(&inner_data, &mut self.peer_closed)?,
                CONTENT_HANDSHAKE => {
                    if self.hs_buf.len().saturating_add(inner_data.len()) > MAX_HS_MSG * 2 {
                        return Err(Error::RecordOverflow);
                    }
                    self.hs_buf.extend_from_slice(&inner_data);
                    self.process_handshake_messages()?;
                }
                CONTENT_APPLICATION_DATA => {
                    if !self.is_handshake_complete() {
                        return Err(Error::UnexpectedMessage);
                    }
                    self.rx_app.extend_from_slice(&inner_data);
                }
                _ => return Err(Error::UnexpectedMessage),
            }
        }
        Ok(())
    }

    fn process_handshake_messages(&mut self) -> Result<(), Error> {
        while let Some((msg_type, raw_msg)) = pull_handshake_message(&mut self.hs_buf)? {
            let body = &raw_msg[4..];
            let state = core::mem::replace(&mut self.state, ClientState::Failed);
            match state {
                ClientState::ExpectServerHello => {
                    if msg_type != HS_SERVER_HELLO {
                        return Err(Error::UnexpectedMessage);
                    }
                    // RFC 8446 §5.1: ServerHello must not be followed by plaintext bytes in the same record.
                    if !self.hs_buf.is_empty() {
                        return Err(Error::UnexpectedMessage);
                    }
                    let server_pub = parse_server_hello(body)?;
                    let mut shared = x25519::exchange(&self.ephemeral_secret, &server_pub).map_err(|_| Error::KeyExchangeFailed)?;
                    wipe(&mut self.ephemeral_secret);

                    self.transcript.update(&raw_msg);
                    let th_ch_sh = self.transcript.clone().finish();
                    let hs = hkdf::derive_handshake_secrets(&shared, &th_ch_sh);
                    wipe(&mut shared);

                    let c_hs_keys = hkdf::derive_traffic_keys(&hs.client_handshake_traffic);
                    let s_hs_keys = hkdf::derive_traffic_keys(&hs.server_handshake_traffic);
                    self.tx_cipher = Some(RecordCipher::new(&c_hs_keys));
                    self.rx_cipher = Some(RecordCipher::new(&s_hs_keys));
                    self.state = ClientState::ExpectEncryptedExtensions { hs };
                }
                ClientState::ExpectEncryptedExtensions { hs } => {
                    if msg_type != HS_ENCRYPTED_EXTENSIONS {
                        return Err(Error::UnexpectedMessage);
                    }
                    self.negotiated_alpn = parse_encrypted_extensions(body)?;
                    self.transcript.update(&raw_msg);
                    self.state = ClientState::ExpectCertificate { hs };
                }
                ClientState::ExpectCertificate { hs } => {
                    if msg_type != HS_CERTIFICATE {
                        return Err(Error::UnexpectedMessage);
                    }
                    let certs = parse_certificate_msg(body)?;
                    let server_cert = self.config.trust_anchors.verify_chain(&certs, &self.config.server_name, self.config.now_secs)?;
                    self.transcript.update(&raw_msg);
                    self.state = ClientState::ExpectCertificateVerify { hs, server_pub: server_cert.public_key };
                }
                ClientState::ExpectCertificateVerify { hs, server_pub } => {
                    if msg_type != HS_CERTIFICATE_VERIFY {
                        return Err(Error::UnexpectedMessage);
                    }
                    let sig = parse_certificate_verify(body)?;
                    let th_before_cv = self.transcript.clone().finish();
                    if !ed25519::verify(&server_pub, &[&CERT_VERIFY_PAD, SERVER_CERT_VERIFY_CONTEXT, &th_before_cv], &sig) {
                        return Err(Error::BadSignature);
                    }
                    self.transcript.update(&raw_msg);
                    self.state = ClientState::ExpectFinished { hs };
                }
                ClientState::ExpectFinished { hs } => {
                    if msg_type != HS_FINISHED {
                        return Err(Error::UnexpectedMessage);
                    }
                    if body.len() != 32 {
                        return Err(Error::DecodeError);
                    }
                    // No trailing handshake bytes may share a record across key switch.
                    if !self.hs_buf.is_empty() {
                        return Err(Error::UnexpectedMessage);
                    }
                    let th_before_sf = self.transcript.clone().finish();
                    let expected = hkdf::compute_verify_data(&hs.server_finished_key, &th_before_sf);
                    if !equal(&expected, body) {
                        return Err(Error::BadFinished);
                    }
                    self.transcript.update(&raw_msg);
                    let th_ch_sf = self.transcript.clone().finish();

                    // Send client Finished encrypted under client handshake key.
                    let client_verify = hkdf::compute_verify_data(&hs.client_finished_key, &th_ch_sf);
                    let client_fin_msg = wrap_handshake(HS_FINISHED, &client_verify)?;
                    let tx = self.tx_cipher.as_mut().ok_or(Error::HandshakeIncomplete)?;
                    encode_encrypted_chunks(tx, CONTENT_HANDSHAKE, &client_fin_msg, &mut self.tx_out)?;

                    // Switch both directions to application traffic keys.
                    let app = hkdf::derive_app_secrets(&hs.handshake_secret, &th_ch_sf);
                    let c_ap_keys = hkdf::derive_traffic_keys(&app.client_app_traffic);
                    let s_ap_keys = hkdf::derive_traffic_keys(&app.server_app_traffic);
                    self.tx_cipher = Some(RecordCipher::new(&c_ap_keys));
                    self.rx_cipher = Some(RecordCipher::new(&s_ap_keys));
                    self.state = ClientState::Connected;
                }
                ClientState::Connected => {
                    // RFC 8446 §4.6.1: servers may send post-handshake NewSessionTicket.
                    if msg_type == HS_NEW_SESSION_TICKET {
                        self.state = ClientState::Connected;
                    } else {
                        return Err(Error::UnexpectedMessage);
                    }
                }
                ClientState::Failed => return Err(Error::ConnectionFailed),
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// TLS 1.3 ServerConn
// ---------------------------------------------------------------------------

enum ServerState {
    ExpectClientHello,
    ExpectClientFinished { hs: HandshakeSecrets, transcript_ch_sf: [u8; 32] },
    Connected,
    Failed,
}

/// Sans-I/O RFC 8446 TLS 1.3 server connection (for Silica HTTPS services and
/// end-to-end loopback tests).
pub struct ServerConn {
    config: ServerConfig,
    server_random: [u8; 32],
    ephemeral_secret: [u8; 32],
    state: ServerState,
    transcript: Sha256,
    rx_cipher: Option<RecordCipher>,
    tx_cipher: Option<RecordCipher>,
    rx_raw: Vec<u8>,
    hs_buf: Vec<u8>,
    rx_app: Vec<u8>,
    tx_out: Vec<u8>,
    client_sni: Option<String>,
    negotiated_alpn: Option<Vec<u8>>,
    peer_closed: bool,
}

impl Drop for ServerConn {
    fn drop(&mut self) {
        wipe(&mut self.ephemeral_secret);
    }
}

impl ServerConn {
    /// Create a new TLS 1.3 server connection waiting for `ClientHello`.
    pub fn new(config: ServerConfig, server_random: [u8; 32], ephemeral_secret: [u8; 32]) -> Result<Self, Error> {
        if config.cert_chain_der.is_empty() {
            return Err(Error::InvalidCertificate);
        }
        Ok(Self {
            config,
            server_random,
            ephemeral_secret,
            state: ServerState::ExpectClientHello,
            transcript: Sha256::new(),
            rx_cipher: None,
            tx_cipher: None,
            rx_raw: Vec::new(),
            hs_buf: Vec::new(),
            rx_app: Vec::new(),
            tx_out: Vec::new(),
            client_sni: None,
            negotiated_alpn: None,
            peer_closed: false,
        })
    }

    pub fn take_outgoing(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.tx_out)
    }

    pub fn is_handshake_complete(&self) -> bool {
        matches!(self.state, ServerState::Connected)
    }

    pub fn is_peer_closed(&self) -> bool {
        self.peer_closed
    }

    pub fn client_sni(&self) -> Option<&str> {
        self.client_sni.as_deref()
    }

    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.negotiated_alpn.as_deref()
    }

    pub fn write_app_data(&mut self, data: &[u8]) -> Result<(), Error> {
        if !self.is_handshake_complete() {
            return Err(Error::HandshakeIncomplete);
        }
        let cipher = self.tx_cipher.as_mut().ok_or(Error::HandshakeIncomplete)?;
        encode_encrypted_chunks(cipher, CONTENT_APPLICATION_DATA, data, &mut self.tx_out)
    }

    pub fn read_app_data(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.rx_app)
    }

    pub fn send_close_notify(&mut self) -> Result<(), Error> {
        if let Some(cipher) = self.tx_cipher.as_mut() {
            cipher.encrypt(CONTENT_ALERT, &[ALERT_WARNING, ALERT_CLOSE_NOTIFY], &mut self.tx_out)
        } else {
            record::encode_plaintext_record(CONTENT_ALERT, LEGACY_RECORD_VERSION, &[ALERT_WARNING, ALERT_CLOSE_NOTIFY], &mut self.tx_out)
        }
    }

    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if matches!(self.state, ServerState::Failed) {
            return Err(Error::ConnectionFailed);
        }
        if self.rx_raw.len().saturating_add(bytes.len()) > MAX_RX_RAW {
            self.state = ServerState::Failed;
            return Err(Error::RecordOverflow);
        }
        self.rx_raw.extend_from_slice(bytes);

        let res = self.process_records();
        if res.is_err() {
            self.state = ServerState::Failed;
        }
        res
    }

    fn process_records(&mut self) -> Result<(), Error> {
        loop {
            let max_len = if self.rx_cipher.is_some() { MAX_CIPHERTEXT } else { MAX_PLAINTEXT };
            let Some(hdr) = record::parse_record_header(&self.rx_raw, max_len)? else {
                break;
            };
            let total = RECORD_HEADER_LEN + hdr.length;
            if self.rx_raw.len() < total {
                break;
            }
            let payload: Vec<u8> = self.rx_raw.drain(..total).skip(RECORD_HEADER_LEN).collect();

            if hdr.content_type == CONTENT_CHANGE_CIPHER_SPEC {
                if self.is_handshake_complete() || payload != [1] {
                    return Err(Error::UnexpectedMessage);
                }
                continue;
            }

            let complete = self.is_handshake_complete();
            let (inner_ct, inner_data) = if let Some(cipher) = self.rx_cipher.as_mut() {
                if hdr.content_type == CONTENT_ALERT && !complete {
                    handle_alert(&payload, &mut self.peer_closed)?;
                    continue;
                }
                cipher.decrypt(hdr.raw, &payload)?
            } else {
                if hdr.legacy_version != TLS10_RECORD_VERSION && hdr.legacy_version != LEGACY_RECORD_VERSION {
                    return Err(Error::UnsupportedVersion);
                }
                if hdr.content_type == CONTENT_APPLICATION_DATA {
                    return Err(Error::UnexpectedMessage);
                }
                (hdr.content_type, payload)
            };

            match inner_ct {
                CONTENT_ALERT => handle_alert(&inner_data, &mut self.peer_closed)?,
                CONTENT_HANDSHAKE => {
                    if self.hs_buf.len().saturating_add(inner_data.len()) > MAX_HS_MSG * 2 {
                        return Err(Error::RecordOverflow);
                    }
                    self.hs_buf.extend_from_slice(&inner_data);
                    self.process_handshake_messages()?;
                }
                CONTENT_APPLICATION_DATA => {
                    if !self.is_handshake_complete() {
                        return Err(Error::UnexpectedMessage);
                    }
                    self.rx_app.extend_from_slice(&inner_data);
                }
                _ => return Err(Error::UnexpectedMessage),
            }
        }
        Ok(())
    }

    fn process_handshake_messages(&mut self) -> Result<(), Error> {
        while let Some((msg_type, raw_msg)) = pull_handshake_message(&mut self.hs_buf)? {
            let body = &raw_msg[4..];
            let state = core::mem::replace(&mut self.state, ServerState::Failed);
            match state {
                ServerState::ExpectClientHello => {
                    if msg_type != HS_CLIENT_HELLO || !self.hs_buf.is_empty() {
                        return Err(Error::UnexpectedMessage);
                    }
                    let ch = parse_client_hello(body)?;
                    self.client_sni = ch.sni;
                    // Select first server ALPN that client offered.
                    self.negotiated_alpn = self.config.alpn.iter().find(|p| ch.alpn.iter().any(|cp| cp == *p)).cloned();

                    let server_pub = x25519::public(&self.ephemeral_secret);
                    let mut shared = x25519::exchange(&self.ephemeral_secret, &ch.client_x25519).map_err(|_| Error::KeyExchangeFailed)?;
                    wipe(&mut self.ephemeral_secret);

                    self.transcript.update(&raw_msg);

                    // 1. ServerHello (plaintext)
                    let sh_msg = build_server_hello(&self.server_random, &ch.session_id, &server_pub)?;
                    record::encode_plaintext_record(CONTENT_HANDSHAKE, LEGACY_RECORD_VERSION, &sh_msg, &mut self.tx_out)?;
                    self.transcript.update(&sh_msg);

                    let th_ch_sh = self.transcript.clone().finish();
                    let hs = hkdf::derive_handshake_secrets(&shared, &th_ch_sh);
                    wipe(&mut shared);

                    let c_hs_keys = hkdf::derive_traffic_keys(&hs.client_handshake_traffic);
                    let s_hs_keys = hkdf::derive_traffic_keys(&hs.server_handshake_traffic);
                    let mut tx_hs = RecordCipher::new(&s_hs_keys);
                    self.rx_cipher = Some(RecordCipher::new(&c_hs_keys));

                    // 2. EncryptedExtensions
                    let ee_msg = build_encrypted_extensions(self.negotiated_alpn.as_deref())?;
                    self.transcript.update(&ee_msg);

                    // 3. Certificate
                    let cert_msg = build_certificate_msg(&self.config.cert_chain_der)?;
                    self.transcript.update(&cert_msg);

                    // 4. CertificateVerify
                    let th_before_cv = self.transcript.clone().finish();
                    let sig =
                        ed25519::sign::sign(&self.config.ed25519_seed, &[&CERT_VERIFY_PAD, SERVER_CERT_VERIFY_CONTEXT, &th_before_cv]);
                    let cv_msg = build_certificate_verify(&sig)?;
                    self.transcript.update(&cv_msg);

                    // 5. Server Finished
                    let th_before_sf = self.transcript.clone().finish();
                    let verify_data = hkdf::compute_verify_data(&hs.server_finished_key, &th_before_sf);
                    let fin_msg = wrap_handshake(HS_FINISHED, &verify_data)?;
                    self.transcript.update(&fin_msg);
                    let th_ch_sf = self.transcript.clone().finish();

                    // Coalesce encrypted handshake flight into records under s_hs_traffic.
                    let mut flight = Vec::with_capacity(ee_msg.len() + cert_msg.len() + cv_msg.len() + fin_msg.len());
                    flight.extend_from_slice(&ee_msg);
                    flight.extend_from_slice(&cert_msg);
                    flight.extend_from_slice(&cv_msg);
                    flight.extend_from_slice(&fin_msg);
                    encode_encrypted_chunks(&mut tx_hs, CONTENT_HANDSHAKE, &flight, &mut self.tx_out)?;

                    // Switch server TX to s_ap_traffic immediately; keep RX on c_hs_traffic until client Finished.
                    let app = hkdf::derive_app_secrets(&hs.handshake_secret, &th_ch_sf);
                    let s_ap_keys = hkdf::derive_traffic_keys(&app.server_app_traffic);
                    self.tx_cipher = Some(RecordCipher::new(&s_ap_keys));
                    self.state = ServerState::ExpectClientFinished { hs, transcript_ch_sf: th_ch_sf };
                }
                ServerState::ExpectClientFinished { hs, transcript_ch_sf } => {
                    if msg_type != HS_FINISHED || body.len() != 32 || !self.hs_buf.is_empty() {
                        return Err(Error::UnexpectedMessage);
                    }
                    let expected = hkdf::compute_verify_data(&hs.client_finished_key, &transcript_ch_sf);
                    if !equal(&expected, body) {
                        return Err(Error::BadFinished);
                    }
                    let app = hkdf::derive_app_secrets(&hs.handshake_secret, &transcript_ch_sf);
                    let c_ap_keys = hkdf::derive_traffic_keys(&app.client_app_traffic);
                    self.rx_cipher = Some(RecordCipher::new(&c_ap_keys));
                    self.state = ServerState::Connected;
                }
                ServerState::Connected => return Err(Error::UnexpectedMessage),
                ServerState::Failed => return Err(Error::ConnectionFailed),
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Wire message builders & parsers
// ---------------------------------------------------------------------------

fn build_client_hello(config: &ClientConfig, random: &[u8; 32], client_pub: &[u8; 32]) -> Result<Vec<u8>, Error> {
    let mut body = Vec::with_capacity(256);
    push_u16(&mut body, TLS_VERSION_1_2);
    body.extend_from_slice(random);
    // legacy_session_id = empty
    body.push(0);
    // cipher_suites = [TLS_CHACHA20_POLY1305_SHA256]
    push_u16(&mut body, 2);
    push_u16(&mut body, CIPHER_CHACHA20_POLY1305_SHA256);
    // legacy_compression_methods = [0]
    body.push(1);
    body.push(0);

    let mut exts = Vec::with_capacity(128);
    // SNI (skip for IPv4 literals per RFC 6066 §3)
    if !config.server_name.is_empty() && parse_ipv4(&config.server_name).is_none() {
        let name_bytes = config.server_name.as_bytes();
        if name_bytes.len() > u16::MAX as usize - 5 {
            return Err(Error::InvalidInput);
        }
        let mut sni = Vec::with_capacity(5 + name_bytes.len());
        push_u16(&mut sni, (3 + name_bytes.len()) as u16);
        sni.push(0); // host_name
        push_u16(&mut sni, name_bytes.len() as u16);
        sni.extend_from_slice(name_bytes);
        push_ext(&mut exts, EXT_SERVER_NAME, &sni)?;
    }
    // supported_groups: [x25519]
    push_ext(&mut exts, EXT_SUPPORTED_GROUPS, &[0x00, 0x02, 0x00, 0x1d])?;
    // signature_algorithms: [ed25519]
    push_ext(&mut exts, EXT_SIGNATURE_ALGORITHMS, &[0x00, 0x02, 0x08, 0x07])?;
    // supported_versions: [TLS 1.3]
    push_ext(&mut exts, EXT_SUPPORTED_VERSIONS, &[0x02, 0x03, 0x04])?;
    // key_share: [x25519, 32 bytes]
    {
        let mut ks = Vec::with_capacity(38);
        push_u16(&mut ks, 36);
        push_u16(&mut ks, GROUP_X25519);
        push_u16(&mut ks, 32);
        ks.extend_from_slice(client_pub);
        push_ext(&mut exts, EXT_KEY_SHARE, &ks)?;
    }
    // ALPN
    if !config.alpn.is_empty() {
        let mut list = Vec::new();
        for proto in &config.alpn {
            if proto.is_empty() || proto.len() > 255 {
                return Err(Error::InvalidInput);
            }
            list.push(proto.len() as u8);
            list.extend_from_slice(proto);
        }
        if list.len() > u16::MAX as usize {
            return Err(Error::InvalidInput);
        }
        let mut alpn = Vec::with_capacity(2 + list.len());
        push_u16(&mut alpn, list.len() as u16);
        alpn.extend_from_slice(&list);
        push_ext(&mut exts, EXT_ALPN, &alpn)?;
    }

    if exts.len() > u16::MAX as usize {
        return Err(Error::InvalidInput);
    }
    push_u16(&mut body, exts.len() as u16);
    body.extend_from_slice(&exts);
    wrap_handshake(HS_CLIENT_HELLO, &body)
}

struct ParsedClientHello {
    session_id: Vec<u8>,
    client_x25519: [u8; 32],
    sni: Option<String>,
    alpn: Vec<Vec<u8>>,
}

fn parse_client_hello(body: &[u8]) -> Result<ParsedClientHello, Error> {
    let mut r = WireReader::new(body);
    let legacy_version = r.read_u16()?;
    if legacy_version != TLS_VERSION_1_2 {
        return Err(Error::UnsupportedVersion);
    }
    let _random = r.read_exact(32)?;
    let session_id = r.read_vec_u8()?.to_vec();
    if session_id.len() > 32 {
        return Err(Error::DecodeError);
    }
    let suites_bytes = r.read_vec_u16()?;
    if suites_bytes.is_empty() || suites_bytes.len() % 2 != 0 {
        return Err(Error::DecodeError);
    }
    let mut has_chacha = false;
    let mut sr = WireReader::new(suites_bytes);
    while !sr.is_empty() {
        if sr.read_u16()? == CIPHER_CHACHA20_POLY1305_SHA256 {
            has_chacha = true;
        }
    }
    if !has_chacha {
        return Err(Error::UnsupportedAlgorithm);
    }
    let comp = r.read_vec_u8()?;
    if !comp.contains(&0) {
        return Err(Error::DecodeError);
    }

    let exts_bytes = r.read_vec_u16()?;
    r.finish()?;

    let mut er = WireReader::new(exts_bytes);
    let mut has_tls13 = false;
    let mut has_ed25519 = false;
    let mut client_x25519 = None;
    let mut sni = None;
    let mut alpn = Vec::new();

    while !er.is_empty() {
        let ext_type = er.read_u16()?;
        let ext_data = er.read_vec_u16()?;
        match ext_type {
            EXT_SUPPORTED_VERSIONS => {
                let mut vr = WireReader::new(ext_data);
                let list = vr.read_vec_u8()?;
                vr.finish()?;
                if list.len() % 2 != 0 {
                    return Err(Error::DecodeError);
                }
                let mut lr = WireReader::new(list);
                while !lr.is_empty() {
                    if lr.read_u16()? == TLS_VERSION_1_3 {
                        has_tls13 = true;
                    }
                }
            }
            EXT_SIGNATURE_ALGORITHMS => {
                let mut vr = WireReader::new(ext_data);
                let list = vr.read_vec_u16()?;
                vr.finish()?;
                if list.len() % 2 != 0 {
                    return Err(Error::DecodeError);
                }
                let mut lr = WireReader::new(list);
                while !lr.is_empty() {
                    if lr.read_u16()? == SIG_ED25519 {
                        has_ed25519 = true;
                    }
                }
            }
            EXT_KEY_SHARE => {
                let mut kr = WireReader::new(ext_data);
                let entries = kr.read_vec_u16()?;
                kr.finish()?;
                let mut lr = WireReader::new(entries);
                while !lr.is_empty() {
                    let group = lr.read_u16()?;
                    let key_bytes = lr.read_vec_u16()?;
                    if group == GROUP_X25519 && key_bytes.len() == 32 {
                        let mut pk = [0u8; 32];
                        pk.copy_from_slice(key_bytes);
                        client_x25519 = Some(pk);
                    }
                }
            }
            EXT_SERVER_NAME => {
                let mut nr = WireReader::new(ext_data);
                let list = nr.read_vec_u16()?;
                nr.finish()?;
                let mut lr = WireReader::new(list);
                while !lr.is_empty() {
                    let kind = lr.read_u8()?;
                    let name = lr.read_vec_u16()?;
                    if kind == 0 {
                        let s = core::str::from_utf8(name).map_err(|_| Error::DecodeError)?;
                        sni = Some(String::from(s));
                    }
                }
            }
            EXT_ALPN => {
                let mut ar = WireReader::new(ext_data);
                let list = ar.read_vec_u16()?;
                ar.finish()?;
                let mut lr = WireReader::new(list);
                while !lr.is_empty() {
                    let p = lr.read_vec_u8()?;
                    if p.is_empty() {
                        return Err(Error::DecodeError);
                    }
                    alpn.push(p.to_vec());
                }
            }
            _ => {}
        }
    }

    if !has_tls13 {
        return Err(Error::UnsupportedVersion);
    }
    if !has_ed25519 {
        return Err(Error::UnsupportedAlgorithm);
    }
    let client_x25519 = client_x25519.ok_or(Error::KeyExchangeFailed)?;
    Ok(ParsedClientHello { session_id, client_x25519, sni, alpn })
}

fn build_server_hello(random: &[u8; 32], session_id: &[u8], server_pub: &[u8; 32]) -> Result<Vec<u8>, Error> {
    let mut body = Vec::with_capacity(128);
    push_u16(&mut body, TLS_VERSION_1_2);
    body.extend_from_slice(random);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    push_u16(&mut body, CIPHER_CHACHA20_POLY1305_SHA256);
    body.push(0); // compression = null

    let mut exts = Vec::with_capacity(48);
    // supported_versions: TLS 1.3
    push_ext(&mut exts, EXT_SUPPORTED_VERSIONS, &[0x03, 0x04])?;
    // key_share: x25519 + 32 bytes
    let mut ks = Vec::with_capacity(36);
    push_u16(&mut ks, GROUP_X25519);
    push_u16(&mut ks, 32);
    ks.extend_from_slice(server_pub);
    push_ext(&mut exts, EXT_KEY_SHARE, &ks)?;

    push_u16(&mut body, exts.len() as u16);
    body.extend_from_slice(&exts);
    wrap_handshake(HS_SERVER_HELLO, &body)
}

fn parse_server_hello(body: &[u8]) -> Result<[u8; 32], Error> {
    let mut r = WireReader::new(body);
    let legacy_version = r.read_u16()?;
    if legacy_version != TLS_VERSION_1_2 {
        return Err(Error::UnsupportedVersion);
    }
    let random = r.read_exact(32)?;
    if random == HRR_RANDOM {
        return Err(Error::UnsupportedAlgorithm);
    }
    // RFC 8446 §4.1.3 downgrade detection sentinels.
    if random[24..32] == DOWNGRADE_TLS12 || random[24..32] == DOWNGRADE_TLS11 {
        return Err(Error::UnsupportedVersion);
    }
    let session_id = r.read_vec_u8()?;
    if !session_id.is_empty() {
        return Err(Error::DecodeError);
    }
    let cipher = r.read_u16()?;
    if cipher != CIPHER_CHACHA20_POLY1305_SHA256 {
        return Err(Error::UnsupportedAlgorithm);
    }
    let compression = r.read_u8()?;
    if compression != 0 {
        return Err(Error::DecodeError);
    }
    // TLS 1.2 servers may omit extensions completely -> reject as UnsupportedVersion!
    if r.is_empty() {
        return Err(Error::UnsupportedVersion);
    }
    let exts_bytes = r.read_vec_u16()?;
    r.finish()?;

    let mut er = WireReader::new(exts_bytes);
    let mut negotiated_tls13 = false;
    let mut server_pub = None;

    while !er.is_empty() {
        let ext_type = er.read_u16()?;
        let ext_data = er.read_vec_u16()?;
        match ext_type {
            EXT_SUPPORTED_VERSIONS => {
                if ext_data != [0x03, 0x04] {
                    return Err(Error::UnsupportedVersion);
                }
                negotiated_tls13 = true;
            }
            EXT_KEY_SHARE => {
                let mut kr = WireReader::new(ext_data);
                let group = kr.read_u16()?;
                let key_bytes = kr.read_vec_u16()?;
                kr.finish()?;
                if group != GROUP_X25519 || key_bytes.len() != 32 {
                    return Err(Error::KeyExchangeFailed);
                }
                let mut pk = [0u8; 32];
                pk.copy_from_slice(key_bytes);
                server_pub = Some(pk);
            }
            _ => return Err(Error::UnexpectedMessage),
        }
    }

    if !negotiated_tls13 {
        return Err(Error::UnsupportedVersion);
    }
    server_pub.ok_or(Error::KeyExchangeFailed)
}

fn build_encrypted_extensions(alpn: Option<&[u8]>) -> Result<Vec<u8>, Error> {
    let mut exts = Vec::new();
    if let Some(proto) = alpn {
        if proto.is_empty() || proto.len() > 255 {
            return Err(Error::InvalidInput);
        }
        let mut data = Vec::with_capacity(3 + proto.len());
        push_u16(&mut data, (1 + proto.len()) as u16);
        data.push(proto.len() as u8);
        data.extend_from_slice(proto);
        push_ext(&mut exts, EXT_ALPN, &data)?;
    }
    let mut body = Vec::with_capacity(2 + exts.len());
    push_u16(&mut body, exts.len() as u16);
    body.extend_from_slice(&exts);
    wrap_handshake(HS_ENCRYPTED_EXTENSIONS, &body)
}

fn parse_encrypted_extensions(body: &[u8]) -> Result<Option<Vec<u8>>, Error> {
    let mut r = WireReader::new(body);
    let exts_bytes = r.read_vec_u16()?;
    r.finish()?;

    let mut er = WireReader::new(exts_bytes);
    let mut alpn = None;
    while !er.is_empty() {
        let ext_type = er.read_u16()?;
        let ext_data = er.read_vec_u16()?;
        if ext_type == EXT_ALPN {
            let mut ar = WireReader::new(ext_data);
            let list = ar.read_vec_u16()?;
            ar.finish()?;
            let mut lr = WireReader::new(list);
            let proto = lr.read_vec_u8()?;
            lr.finish()?;
            if proto.is_empty() {
                return Err(Error::DecodeError);
            }
            alpn = Some(proto.to_vec());
        }
    }
    Ok(alpn)
}

fn build_certificate_msg(chain_der: &[Vec<u8>]) -> Result<Vec<u8>, Error> {
    let mut entries = Vec::new();
    for der in chain_der {
        push_u24(&mut entries, der.len())?;
        entries.extend_from_slice(der);
        push_u16(&mut entries, 0); // extensions empty
    }
    let mut body = Vec::with_capacity(4 + entries.len());
    body.push(0); // certificate_request_context = empty
    push_u24(&mut body, entries.len())?;
    body.extend_from_slice(&entries);
    wrap_handshake(HS_CERTIFICATE, &body)
}

fn parse_certificate_msg(body: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let mut r = WireReader::new(body);
    let ctx = r.read_vec_u8()?;
    if !ctx.is_empty() {
        return Err(Error::DecodeError);
    }
    let list_bytes = r.read_vec_u24()?;
    r.finish()?;

    let mut lr = WireReader::new(list_bytes);
    let mut certs = Vec::new();
    while !lr.is_empty() {
        let cert_data = lr.read_vec_u24()?;
        let _exts = lr.read_vec_u16()?;
        certs.push(cert_data.to_vec());
    }
    if certs.is_empty() {
        return Err(Error::InvalidCertificate);
    }
    Ok(certs)
}

fn build_certificate_verify(sig: &[u8; ed25519::SIGNATURE]) -> Result<Vec<u8>, Error> {
    let mut body = Vec::with_capacity(4 + sig.len());
    push_u16(&mut body, SIG_ED25519);
    push_u16(&mut body, sig.len() as u16);
    body.extend_from_slice(sig);
    wrap_handshake(HS_CERTIFICATE_VERIFY, &body)
}

fn parse_certificate_verify(body: &[u8]) -> Result<[u8; ed25519::SIGNATURE], Error> {
    let mut r = WireReader::new(body);
    let alg = r.read_u16()?;
    if alg != SIG_ED25519 {
        return Err(Error::UnsupportedAlgorithm);
    }
    let sig_bytes = r.read_vec_u16()?;
    r.finish()?;
    if sig_bytes.len() != ed25519::SIGNATURE {
        return Err(Error::BadSignature);
    }
    let mut sig = [0u8; ed25519::SIGNATURE];
    sig.copy_from_slice(sig_bytes);
    Ok(sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509::{CertParams, build_ed25519_cert};
    use alloc::vec;

    const NOW: i64 = 1_767_225_600; // 2026-01-01T00:00:00Z

    fn fixture(san: &[&str], not_before: &str, not_after: &str) -> (TrustAnchors, Vec<Vec<u8>>, [u8; 32]) {
        let ca_seed = [0xa1u8; 32];
        let leaf_seed = [0xb2u8; 32];
        let ca_der = build_ed25519_cert(
            &CertParams {
                serial: 1,
                issuer_cn: "Silica Root",
                subject_cn: "Silica Root",
                not_before: "250101000000Z",
                not_after: "300101000000Z",
                subject_public_key: ed25519::sign::public_key(&ca_seed),
                is_ca: true,
                san_dns: &[],
                san_ips: &[],
            },
            &ca_seed,
        );
        let leaf_der = build_ed25519_cert(
            &CertParams {
                serial: 2,
                issuer_cn: "Silica Root",
                subject_cn: "server.silica.test",
                not_before,
                not_after,
                subject_public_key: ed25519::sign::public_key(&leaf_seed),
                is_ca: false,
                san_dns: san,
                san_ips: &[[127, 0, 0, 1]],
            },
            &ca_seed,
        );
        (TrustAnchors::from_der(&ca_der).unwrap(), vec![leaf_der], leaf_seed)
    }

    fn make_pair(server_name: &str, now_secs: i64, ta: TrustAnchors, chain: Vec<Vec<u8>>, leaf_seed: [u8; 32]) -> (ClientConn, ServerConn) {
        let c_cfg = ClientConfig { server_name: String::from(server_name), alpn: vec![b"http/1.1".to_vec()], trust_anchors: ta, now_secs };
        let s_cfg = ServerConfig { cert_chain_der: chain, ed25519_seed: leaf_seed, alpn: vec![b"http/1.1".to_vec()] };
        let client = ClientConn::new(c_cfg, [0x11; 32], [0x22; 32]).unwrap();
        let server = ServerConn::new(s_cfg, [0x33; 32], [0x44; 32]).unwrap();
        (client, server)
    }

    #[test]
    fn full_tls13_handshake_and_large_bidirectional_app_data() {
        let (ta, chain, leaf_seed) = fixture(&["api.silica.test"], "250101000000Z", "280101000000Z");
        let (mut client, mut server) = make_pair("api.silica.test", NOW, ta, chain, leaf_seed);

        // Flight 1: ClientHello -> Server
        let ch = client.take_outgoing();
        assert!(!ch.is_empty());
        server.feed(&ch).unwrap();
        assert_eq!(server.client_sni(), Some("api.silica.test"));
        assert_eq!(server.negotiated_alpn(), Some(&b"http/1.1"[..]));

        // Flight 2: ServerHello + EncryptedExtensions + Certificate + CertificateVerify + Finished -> Client
        // Feed 17 bytes at a time to test fragmented record reassembly!
        let s_flight = server.take_outgoing();
        for chunk in s_flight.chunks(17) {
            client.feed(chunk).unwrap();
        }
        assert!(client.is_handshake_complete());
        assert_eq!(client.negotiated_alpn(), Some(&b"http/1.1"[..]));

        // Flight 3: Client Finished -> Server
        let c_fin = client.take_outgoing();
        server.feed(&c_fin).unwrap();
        assert!(server.is_handshake_complete());

        // Bidirectional large multi-record payload (> 32 KiB = 40_000 bytes -> 3 TLS records each way).
        let req_payload: Vec<u8> = (0..40_000u32).map(|i| (i.wrapping_mul(31) ^ 0x5a) as u8).collect();
        client.write_app_data(&req_payload).unwrap();
        let wire_req = client.take_outgoing();
        server.feed(&wire_req).unwrap();
        assert_eq!(server.read_app_data(), req_payload);

        let resp_payload: Vec<u8> = (0..38_500u32).map(|i| (i.wrapping_mul(17) ^ 0xa5) as u8).collect();
        server.write_app_data(&resp_payload).unwrap();
        let wire_resp = server.take_outgoing();
        client.feed(&wire_resp).unwrap();
        assert_eq!(client.read_app_data(), resp_payload);

        // Clean close_notify alert.
        server.send_close_notify().unwrap();
        client.feed(&server.take_outgoing()).unwrap();
        assert!(client.is_peer_closed());
    }

    #[test]
    fn attack_tls12_downgrade_rejected() {
        let (ta, _, _) = fixture(&["api.silica.test"], "250101000000Z", "280101000000Z");
        let cfg = ClientConfig { server_name: String::from("api.silica.test"), alpn: vec![], trust_anchors: ta, now_secs: NOW };
        let mut client = ClientConn::new(cfg, [0x11; 32], [0x22; 32]).unwrap();
        let _ = client.take_outgoing();

        // Craft a TLS 1.2 ServerHello (missing supported_versions=0x0304 + downgrade sentinel in random).
        let mut sh_body = Vec::new();
        push_u16(&mut sh_body, TLS_VERSION_1_2);
        let mut rnd = [0x55u8; 32];
        rnd[24..32].copy_from_slice(&DOWNGRADE_TLS12);
        sh_body.extend_from_slice(&rnd);
        sh_body.push(0); // session_id
        push_u16(&mut sh_body, CIPHER_CHACHA20_POLY1305_SHA256);
        sh_body.push(0); // compression
        let sh_msg = wrap_handshake(HS_SERVER_HELLO, &sh_body).unwrap();
        let mut rec = Vec::new();
        record::encode_plaintext_record(CONTENT_HANDSHAKE, LEGACY_RECORD_VERSION, &sh_msg, &mut rec).unwrap();
        assert_eq!(client.feed(&rec), Err(Error::UnsupportedVersion));

        // Also test TLS 1.2 ServerHello without sentinel (just missing supported_versions extension).
        let (ta2, _, _) = fixture(&["api.silica.test"], "250101000000Z", "280101000000Z");
        let mut client2 = ClientConn::new(
            ClientConfig { server_name: String::from("api.silica.test"), alpn: vec![], trust_anchors: ta2, now_secs: NOW },
            [0x11; 32],
            [0x22; 32],
        )
        .unwrap();
        let _ = client2.take_outgoing();
        let mut sh_body2 = Vec::new();
        push_u16(&mut sh_body2, TLS_VERSION_1_2);
        sh_body2.extend_from_slice(&[0x77u8; 32]);
        sh_body2.push(0);
        push_u16(&mut sh_body2, CIPHER_CHACHA20_POLY1305_SHA256);
        sh_body2.push(0);
        let sh_msg2 = wrap_handshake(HS_SERVER_HELLO, &sh_body2).unwrap();
        let mut rec2 = Vec::new();
        record::encode_plaintext_record(CONTENT_HANDSHAKE, LEGACY_RECORD_VERSION, &sh_msg2, &mut rec2).unwrap();
        assert_eq!(client2.feed(&rec2), Err(Error::UnsupportedVersion));
    }

    #[test]
    fn attack_wrong_hostname_untrusted_and_expired_cert_rejected() {
        let (ta, chain, leaf_seed) = fixture(&["api.silica.test"], "250101000000Z", "280101000000Z");

        // 1. Wrong hostname
        let (mut c, mut s) = make_pair("evil.silica.test", NOW, ta.clone(), chain.clone(), leaf_seed);
        s.feed(&c.take_outgoing()).unwrap();
        assert_eq!(c.feed(&s.take_outgoing()), Err(Error::HostnameMismatch));

        // 2. Untrusted/self-signed cert not in TrustAnchors
        let (mut c, mut s) = make_pair("api.silica.test", NOW, TrustAnchors::new(), chain.clone(), leaf_seed);
        s.feed(&c.take_outgoing()).unwrap();
        assert_eq!(c.feed(&s.take_outgoing()), Err(Error::UntrustedCertificate));

        // 3. Expired cert
        let (mut c, mut s) = make_pair("api.silica.test", 1_900_000_000, ta, chain, leaf_seed);
        s.feed(&c.take_outgoing()).unwrap();
        assert_eq!(c.feed(&s.take_outgoing()), Err(Error::CertificateExpired));
    }

    #[test]
    fn attack_tampered_certificate_verify_rejected() {
        let (ta, chain, _leaf_seed) = fixture(&["api.silica.test"], "250101000000Z", "280101000000Z");
        // Server signs CertificateVerify with a DIFFERENT Ed25519 private key than the leaf cert!
        let wrong_seed = [0xffu8; 32];
        let (mut c, mut s) = make_pair("api.silica.test", NOW, ta, chain, wrong_seed);
        s.feed(&c.take_outgoing()).unwrap();
        assert_eq!(c.feed(&s.take_outgoing()), Err(Error::BadSignature));
    }

    #[test]
    fn attack_tampered_finished_and_ciphertext_rejected() {
        let (ta, chain, leaf_seed) = fixture(&["api.silica.test"], "250101000000Z", "280101000000Z");
        let (mut c, mut s) = make_pair("api.silica.test", NOW, ta, chain, leaf_seed);

        // Complete handshake up to client Finished.
        s.feed(&c.take_outgoing()).unwrap();
        let s_flight = s.take_outgoing();
        // Flip a byte in the encrypted server flight -> BadRecordMac.
        let mut c_clone = ClientConn::new(
            ClientConfig {
                server_name: String::from("api.silica.test"),
                alpn: vec![b"http/1.1".to_vec()],
                trust_anchors: fixture(&["api.silica.test"], "250101000000Z", "280101000000Z").0,
                now_secs: NOW,
            },
            [0x11; 32],
            [0x22; 32],
        )
        .unwrap();
        let _ = c_clone.take_outgoing();
        let mut tampered_flight = s_flight.clone();
        let last = tampered_flight.len() - 1;
        tampered_flight[last] ^= 0x01;
        assert_eq!(c_clone.feed(&tampered_flight), Err(Error::BadRecordMac));

        // Now complete cleanly on `c`, then craft a tampered client Finished verify_data encrypted validly under c_hs_traffic!
        c.feed(&s_flight).unwrap();
        let mut c_fin_wire = c.take_outgoing();
        // Tamper ciphertext byte on client Finished -> BadRecordMac on server.
        let mut s_bad_mac = {
            let (ta2, chain2, leaf_seed2) = fixture(&["api.silica.test"], "250101000000Z", "280101000000Z");
            let (mut c2, mut s2) = make_pair("api.silica.test", NOW, ta2, chain2, leaf_seed2);
            s2.feed(&c2.take_outgoing()).unwrap();
            let _ = s2.take_outgoing();
            s2
        };
        c_fin_wire[10] ^= 0x04;
        assert_eq!(s_bad_mac.feed(&c_fin_wire), Err(Error::BadRecordMac));

        // Also test a validly-encrypted Finished message whose 32-byte verify_data is wrong -> BadFinished!
        let (ta3, chain3, leaf_seed3) = fixture(&["api.silica.test"], "250101000000Z", "280101000000Z");
        let (mut c3, mut s3) = make_pair("api.silica.test", NOW, ta3, chain3, leaf_seed3);
        let ch3 = c3.take_outgoing();
        s3.feed(&ch3).unwrap();
        let _ = s3.take_outgoing();
        // Server-side: validly encrypted client Finished with tampered verify_data -> BadFinished.
        let forged_fin = wrap_handshake(HS_FINISHED, &[0xde; 32]).unwrap();
        let mut forged_rec = Vec::new();
        if let ServerState::ExpectClientFinished { ref hs, .. } = s3.state {
            let mut fake_tx = RecordCipher::new(&hkdf::derive_traffic_keys(&hs.client_handshake_traffic));
            fake_tx.encrypt(CONTENT_HANDSHAKE, &forged_fin, &mut forged_rec).unwrap();
        }
        assert_eq!(s3.feed(&forged_rec), Err(Error::BadFinished));

        // Client-side: validly encrypted server Finished with tampered verify_data -> BadFinished.
        let (ta4, chain4, leaf_seed4) = fixture(&["api.silica.test"], "250101000000Z", "280101000000Z");
        let (mut c4, mut s4) = make_pair("api.silica.test", NOW, ta4, chain4.clone(), leaf_seed4);
        let ch4 = c4.take_outgoing();
        s4.feed(&ch4).unwrap();
        // Take only the ServerHello record from s4's outgoing flight and feed it to c4.
        let s4_out = s4.take_outgoing();
        let sh_hdr = record::parse_record_header(&s4_out, MAX_PLAINTEXT).unwrap().unwrap();
        let sh_end = RECORD_HEADER_LEN + sh_hdr.length;
        c4.feed(&s4_out[..sh_end]).unwrap();
        // Now c4 is in ExpectEncryptedExtensions with s_hs_traffic; replay valid EE, Cert, CV, then bad Finished!
        let mut s_hs_tx = match c4.state {
            ClientState::ExpectEncryptedExtensions { ref hs } => {
                RecordCipher::new(&hkdf::derive_traffic_keys(&hs.server_handshake_traffic))
            }
            _ => panic!("expected ExpectEncryptedExtensions"),
        };
        let mut tr = c4.transcript.clone();
        let ee = build_encrypted_extensions(Some(b"http/1.1")).unwrap();
        tr.update(&ee);
        let cert_m = build_certificate_msg(&chain4).unwrap();
        tr.update(&cert_m);
        let th_cv = tr.clone().finish();
        let sig = ed25519::sign::sign(&leaf_seed4, &[&CERT_VERIFY_PAD, SERVER_CERT_VERIFY_CONTEXT, &th_cv]);
        let cv_m = build_certificate_verify(&sig).unwrap();
        tr.update(&cv_m);
        let bad_sf = wrap_handshake(HS_FINISHED, &[0xba; 32]).unwrap();
        let mut evil_flight = Vec::new();
        let mut plain = Vec::new();
        plain.extend_from_slice(&ee);
        plain.extend_from_slice(&cert_m);
        plain.extend_from_slice(&cv_m);
        plain.extend_from_slice(&bad_sf);
        encode_encrypted_chunks(&mut s_hs_tx, CONTENT_HANDSHAKE, &plain, &mut evil_flight).unwrap();
        assert_eq!(c4.feed(&evil_flight), Err(Error::BadFinished));
    }
}
