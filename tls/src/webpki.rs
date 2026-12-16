//! Production WebPKI TLS 1.3 (and optional TLS 1.2) engine backed by
//! `rustls` + `ring` (allowlisted in `spec/SPEC.md` §4) over capability-scoped
//! trust anchors loaded from the signed `certs:ro` bundle (`ca-certificates.pem`).
//!
//! Zero ambient root certificates, zero `unsafe` code: callers MUST explicitly
//! provide trust anchors from their `certs:ro` directory capability (or PEM
//! slice read from it). Empty trust stores fail closed.

use crate::Error;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use std::io::{Read, Write};
use std::path::Path;

/// Capability-scoped WebPKI root CA store loaded exclusively from `certs:ro`.
#[derive(Clone)]
pub struct WebPkiRootStore {
    roots: RootCertStore,
}

impl WebPkiRootStore {
    /// Parse all X.509 `CERTIFICATE` blocks from a PEM bundle (e.g.
    /// `certs:ro/ca-certificates.pem`). Fails closed if zero valid roots load.
    pub fn from_pem(pem: &[u8]) -> Result<Self, Error> {
        let mut roots = RootCertStore::empty();
        let mut loaded = 0usize;
        for cert in CertificateDer::pem_slice_iter(pem) {
            let der = cert.map_err(|_| Error::InvalidCertificate)?;
            if roots.add(der).is_ok() {
                loaded += 1;
            }
        }
        if loaded == 0 {
            return Err(Error::UntrustedCertificate);
        }
        Ok(Self { roots })
    }

    /// Load `ca-certificates.pem` from a mounted `certs:ro` directory capability
    /// (e.g. `/certs/ca-certificates.pem`).
    pub fn from_certs_file(path: &Path) -> Result<Self, Error> {
        let bytes = std::fs::read(path).map_err(|_| Error::UntrustedCertificate)?;
        Self::from_pem(&bytes)
    }

    /// Number of verified root CAs loaded into this store.
    pub fn len(&self) -> usize {
        self.roots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }
}

/// WebPKI TLS client configuration using `rustls` + `ring` and explicit
/// `certs:ro` roots. Supports RSA, ECDSA (P-256/P-384), and Ed25519 leaf &
/// CA certificates, X25519/P-256/P-384 ECDHE, and AES-GCM/ChaCha20-Poly1305.
#[derive(Clone)]
pub struct WebPkiClientConfig {
    inner: Arc<ClientConfig>,
}

impl WebPkiClientConfig {
    /// Build a strict TLS 1.3 WebPKI client configuration.
    pub fn tls13(roots: WebPkiRootStore, alpn: &[&[u8]]) -> Result<Self, Error> {
        Self::build(roots, alpn, &[&rustls::version::TLS13])
    }

    /// Build a WebPKI client configuration accepting TLS 1.3 (preferred) and TLS 1.2.
    pub fn tls13_and_12(roots: WebPkiRootStore, alpn: &[&[u8]]) -> Result<Self, Error> {
        Self::build(roots, alpn, &[&rustls::version::TLS13, &rustls::version::TLS12])
    }

    fn build(roots: WebPkiRootStore, alpn: &[&[u8]], versions: &[&'static rustls::SupportedProtocolVersion]) -> Result<Self, Error> {
        if roots.is_empty() {
            return Err(Error::UntrustedCertificate);
        }
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .map_err(|_| Error::UnsupportedVersion)?
            .with_root_certificates(roots.roots)
            .with_no_client_auth();
        cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Ok(Self { inner: Arc::new(cfg) })
    }

    /// Access the underlying `rustls::ClientConfig` (for `hyper`/`reqwest`/Servo).
    pub fn as_rustls(&self) -> &Arc<ClientConfig> {
        &self.inner
    }
}

/// WebPKI TLS server configuration (for tests and native TLS servers).
#[derive(Clone)]
pub struct WebPkiServerConfig {
    inner: Arc<ServerConfig>,
}

impl WebPkiServerConfig {
    pub fn tls13(cert_chain_pem: &[u8], key_pem: &[u8], alpn: &[&[u8]]) -> Result<Self, Error> {
        let chain: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(cert_chain_pem).collect::<Result<Vec<_>, _>>().map_err(|_| Error::InvalidCertificate)?;
        if chain.is_empty() {
            return Err(Error::InvalidCertificate);
        }
        let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|_| Error::InvalidInput)?;
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| Error::UnsupportedVersion)?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(|_| Error::InvalidCertificate)?;
        cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Ok(Self { inner: Arc::new(cfg) })
    }
}

fn map_rustls_error(e: rustls::Error) -> Error {
    match e {
        rustls::Error::InvalidCertificate(cert_err) => match cert_err {
            rustls::CertificateError::Expired | rustls::CertificateError::NotValidYet => Error::CertificateExpired,
            rustls::CertificateError::NotValidForName | rustls::CertificateError::NotValidForNameContext { .. } => Error::HostnameMismatch,
            rustls::CertificateError::UnknownIssuer => Error::UntrustedCertificate,
            rustls::CertificateError::BadSignature => Error::BadSignature,
            _ => Error::InvalidCertificate,
        },
        rustls::Error::AlertReceived(alert) => Error::Alert(alert.into()),
        rustls::Error::DecryptError => Error::BadRecordMac,
        rustls::Error::InappropriateMessage { .. } | rustls::Error::InappropriateHandshakeMessage { .. } => Error::UnexpectedMessage,
        _ => Error::DecodeError,
    }
}

/// Active WebPKI TLS client connection (sans-I/O framing over any transport).
pub struct WebPkiClientConn {
    conn: ClientConnection,
}

impl WebPkiClientConn {
    pub fn new(cfg: &WebPkiClientConfig, server_name: &str) -> Result<Self, Error> {
        let name = ServerName::try_from(server_name.to_owned()).map_err(|_| Error::InvalidInput)?;
        let conn = ClientConnection::new(Arc::clone(&cfg.inner), name).map_err(map_rustls_error)?;
        Ok(Self { conn })
    }

    pub fn is_handshaking(&self) -> bool {
        self.conn.is_handshaking()
    }

    pub fn wants_write(&self) -> bool {
        self.conn.wants_write()
    }

    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.conn.alpn_protocol()
    }

    pub fn write_tls(&mut self, dst: &mut Vec<u8>) -> Result<usize, Error> {
        self.conn.write_tls(dst).map_err(|_| Error::ConnectionFailed)
    }

    pub fn read_tls(&mut self, mut src: &[u8]) -> Result<usize, Error> {
        self.conn.read_tls(&mut src).map_err(|_| Error::ConnectionFailed)
    }

    pub fn process_new_packets(&mut self) -> Result<usize, Error> {
        let st = self.conn.process_new_packets().map_err(map_rustls_error)?;
        Ok(st.plaintext_bytes_to_read())
    }

    pub fn write_plaintext(&mut self, data: &[u8]) -> Result<usize, Error> {
        self.conn.writer().write(data).map_err(|_| Error::ConnectionFailed)
    }

    pub fn read_plaintext(&mut self, out: &mut [u8]) -> Result<usize, Error> {
        match self.conn.reader().read(out) {
            Ok(n) => Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(0),
            Err(_) => Err(Error::ConnectionFailed),
        }
    }
}

/// Active WebPKI TLS server connection.
pub struct WebPkiServerConn {
    conn: ServerConnection,
}

impl WebPkiServerConn {
    pub fn new(cfg: &WebPkiServerConfig) -> Result<Self, Error> {
        let conn = ServerConnection::new(Arc::clone(&cfg.inner)).map_err(map_rustls_error)?;
        Ok(Self { conn })
    }

    pub fn is_handshaking(&self) -> bool {
        self.conn.is_handshaking()
    }

    pub fn wants_write(&self) -> bool {
        self.conn.wants_write()
    }

    pub fn write_tls(&mut self, dst: &mut Vec<u8>) -> Result<usize, Error> {
        self.conn.write_tls(dst).map_err(|_| Error::ConnectionFailed)
    }

    pub fn read_tls(&mut self, mut src: &[u8]) -> Result<usize, Error> {
        self.conn.read_tls(&mut src).map_err(|_| Error::ConnectionFailed)
    }

    pub fn process_new_packets(&mut self) -> Result<usize, Error> {
        let st = self.conn.process_new_packets().map_err(map_rustls_error)?;
        Ok(st.plaintext_bytes_to_read())
    }

    pub fn write_plaintext(&mut self, data: &[u8]) -> Result<usize, Error> {
        self.conn.writer().write(data).map_err(|_| Error::ConnectionFailed)
    }

    pub fn read_plaintext(&mut self, out: &mut [u8]) -> Result<usize, Error> {
        match self.conn.reader().read(out) {
            Ok(n) => Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(0),
            Err(_) => Err(Error::ConnectionFailed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509::{CertParams, build_ed25519_cert};
    use silica_formats::ed25519;

    fn pem_block(label: &str, der: &[u8]) -> Vec<u8> {
        const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = Vec::new();
        out.extend_from_slice(b"-----BEGIN ");
        out.extend_from_slice(label.as_bytes());
        out.extend_from_slice(b"-----\n");
        let mut i = 0;
        let mut col = 0;
        while i < der.len() {
            let b0 = der[i];
            let b1 = if i + 1 < der.len() { der[i + 1] } else { 0 };
            let b2 = if i + 2 < der.len() { der[i + 2] } else { 0 };
            let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
            let chars = [
                B64[((n >> 18) & 0x3f) as usize],
                B64[((n >> 12) & 0x3f) as usize],
                if i + 1 < der.len() { B64[((n >> 6) & 0x3f) as usize] } else { b'=' },
                if i + 2 < der.len() { B64[(n & 0x3f) as usize] } else { b'=' },
            ];
            out.extend_from_slice(&chars);
            col += 4;
            if col == 64 {
                out.push(b'\n');
                col = 0;
            }
            i += 3;
        }
        if col != 0 {
            out.push(b'\n');
        }
        out.extend_from_slice(b"-----END ");
        out.extend_from_slice(label.as_bytes());
        out.extend_from_slice(b"-----\n");
        out
    }

    /// Encode a 32-byte Ed25519 seed into RFC 8410 PKCS#8 v1 DER (`PRIVATE KEY`).
    fn ed25519_pkcs8_pem(seed: &[u8; 32]) -> Vec<u8> {
        let mut der = Vec::with_capacity(48);
        der.extend_from_slice(&[
            0x30, 0x2e, // SEQUENCE (46 bytes)
            0x02, 0x01, 0x00, // INTEGER 0 (v1)
            0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, // AlgorithmIdentifier (Ed25519)
            0x04, 0x22, // OCTET STRING (34 bytes)
            0x04, 0x20, // inner OCTET STRING (32 bytes)
        ]);
        der.extend_from_slice(seed);
        pem_block("PRIVATE KEY", &der)
    }

    fn drive_handshake(client: &mut WebPkiClientConn, server: &mut WebPkiServerConn) -> Result<(), Error> {
        for _ in 0..16 {
            let mut c2s = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut c2s)?;
            }
            if !c2s.is_empty() {
                server.read_tls(&c2s)?;
                server.process_new_packets()?;
            }
            let mut s2c = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut s2c)?;
            }
            if !s2c.is_empty() {
                client.read_tls(&s2c)?;
                client.process_new_packets()?;
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(());
            }
        }
        Err(Error::HandshakeIncomplete)
    }

    #[test]
    fn loads_real_mozilla_certs_ro_bundle_and_rejects_empty() {
        // Empty PEM must fail closed (zero ambient roots).
        assert_eq!(WebPkiRootStore::from_pem(b"").err(), Some(Error::UntrustedCertificate));

        // Verify the shipped signed OS `certs:ro` Mozilla CA bundle parses cleanly.
        let bundle_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../os/assets/certs/ca-certificates.pem");
        if bundle_path.exists() {
            let store = WebPkiRootStore::from_certs_file(&bundle_path).expect("ca-certificates.pem parses");
            assert!(store.len() >= 100, "expected >=100 WebPKI Mozilla CAs, got {}", store.len());
        }
    }

    #[test]
    fn webpki_tls13_handshake_alpn_and_attack_rejections() {
        let ca_seed = [0x41u8; 32];
        let rogue_seed = [0x42u8; 32];
        let leaf_seed = [0x43u8; 32];

        let ca_der = build_ed25519_cert(
            &CertParams {
                serial: 1,
                issuer_cn: "Silica Test Root CA",
                subject_cn: "Silica Test Root CA",
                not_before: "240101000000Z",
                not_after: "350101000000Z",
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
                issuer_cn: "Silica Test Root CA",
                subject_cn: "web.silica.test",
                not_before: "240101000000Z",
                not_after: "350101000000Z",
                subject_public_key: ed25519::sign::public_key(&leaf_seed),
                is_ca: false,
                san_dns: &["web.silica.test"],
                san_ips: &[],
            },
            &ca_seed,
        );
        let rogue_leaf_der = build_ed25519_cert(
            &CertParams {
                serial: 3,
                issuer_cn: "Rogue CA",
                subject_cn: "web.silica.test",
                not_before: "240101000000Z",
                not_after: "350101000000Z",
                subject_public_key: ed25519::sign::public_key(&leaf_seed),
                is_ca: false,
                san_dns: &["web.silica.test"],
                san_ips: &[],
            },
            &rogue_seed,
        );

        let ca_pem = pem_block("CERTIFICATE", &ca_der);
        let leaf_pem = pem_block("CERTIFICATE", &leaf_der);
        let rogue_pem = pem_block("CERTIFICATE", &rogue_leaf_der);
        let key_pem = ed25519_pkcs8_pem(&leaf_seed);

        let roots = WebPkiRootStore::from_pem(&ca_pem).expect("valid root PEM");
        let client_cfg = WebPkiClientConfig::tls13(roots.clone(), &[b"h2", b"http/1.1"]).expect("client cfg");
        let server_cfg = WebPkiServerConfig::tls13(&leaf_pem, &key_pem, &[b"h2"]).expect("server cfg");

        // 1. Valid TLS 1.3 handshake + ALPN + bidirectional application data.
        let mut client = WebPkiClientConn::new(&client_cfg, "web.silica.test").unwrap();
        let mut server = WebPkiServerConn::new(&server_cfg).unwrap();
        drive_handshake(&mut client, &mut server).expect("WebPKI TLS 1.3 handshake succeeds");
        assert_eq!(client.alpn_protocol(), Some(&b"h2"[..]));

        client.write_plaintext(b"GET / HTTP/2\r\n").unwrap();
        let mut wire = Vec::new();
        client.write_tls(&mut wire).unwrap();
        server.read_tls(&wire).unwrap();
        server.process_new_packets().unwrap();
        let mut recv = [0u8; 64];
        let n = server.read_plaintext(&mut recv).unwrap();
        assert_eq!(&recv[..n], b"GET / HTTP/2\r\n");

        // 2. Attack: hostname mismatch rejected.
        let mut bad_host_client = WebPkiClientConn::new(&client_cfg, "evil.silica.test").unwrap();
        let mut server2 = WebPkiServerConn::new(&server_cfg).unwrap();
        assert_eq!(drive_handshake(&mut bad_host_client, &mut server2), Err(Error::HostnameMismatch));

        // 3. Attack: untrusted CA rejected.
        let rogue_server_cfg = WebPkiServerConfig::tls13(&rogue_pem, &key_pem, &[b"h2"]).expect("rogue server cfg");
        let mut client3 = WebPkiClientConn::new(&client_cfg, "web.silica.test").unwrap();
        let mut rogue_server = WebPkiServerConn::new(&rogue_server_cfg).unwrap();
        assert_eq!(drive_handshake(&mut client3, &mut rogue_server), Err(Error::UntrustedCertificate));
    }
}
