//! Pure-Rust `#![no_std]` `#![forbid(unsafe_code)]` RFC 8446 TLS 1.3 engine.
//!
//! Supports `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`), X25519 key exchange
//! (`0x001d`), and Ed25519 X.509 v3 certificates (`0x0807`) over explicit
//! capability-scoped [`TrustAnchors`]. Zero ambient randomness, zero ambient
//! clocks, zero ambient root CAs, and zero panics on untrusted bytes.
#![cfg_attr(not(any(test, feature = "webpki")), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod dot;
pub mod handshake;
pub mod hkdf;
pub mod record;
#[cfg(feature = "webpki")]
pub mod webpki;
pub mod x509;

pub use handshake::{
    CIPHER_CHACHA20_POLY1305_SHA256, ClientConfig, ClientConn, GROUP_X25519, SIG_ED25519, ServerConfig, ServerConn, TLS_VERSION_1_3,
};
pub use x509::{CertParams, Certificate, TrustAnchors, build_ed25519_cert, ed25519_public_key};

/// Errors produced by TLS 1.3 framing, X.509 verification, or handshake state
/// transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Caller-supplied configuration or parameter is invalid.
    InvalidInput,
    /// Allocation failed under memory pressure.
    OutOfMemory,
    /// Wire framing or handshake message encoding is malformed.
    DecodeError,
    /// Record or handshake message exceeded RFC 8446 length limits.
    RecordOverflow,
    /// AEAD authentication tag verification failed (tampered ciphertext/AAD).
    BadRecordMac,
    /// Record sequence number reached `u64::MAX` and cannot wrap.
    SequenceOverflow,
    /// Peer offered an unsupported TLS version or attempted a TLS 1.2 downgrade.
    UnsupportedVersion,
    /// Peer offered an unsupported cipher suite, group, or signature scheme.
    UnsupportedAlgorithm,
    /// X25519 key share missing or low-order point rejected.
    KeyExchangeFailed,
    /// Unexpected TLS record type or out-of-order handshake message.
    UnexpectedMessage,
    /// X.509 DER structure is malformed or violates strict DER rules.
    InvalidCertificate,
    /// Certificate chain does not chain to any explicit [`TrustAnchors`] entry.
    UntrustedCertificate,
    /// Certificate is expired or not yet valid at the supplied wall-clock time.
    CertificateExpired,
    /// Certificate SAN/CN does not match the requested server hostname.
    HostnameMismatch,
    /// Ed25519 signature verification failed (`Certificate` or `CertificateVerify`).
    BadSignature,
    /// TLS 1.3 `Finished` HMAC verification failed.
    BadFinished,
    /// Peer sent a fatal TLS alert with the given RFC 8446 alert description.
    Alert(u8),
    /// Application data was written before the handshake completed.
    HandshakeIncomplete,
    /// Connection previously entered a fatal error state.
    ConnectionFailed,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::InvalidInput => write!(f, "invalid TLS input"),
            Error::OutOfMemory => write!(f, "out of memory"),
            Error::DecodeError => write!(f, "TLS decode error"),
            Error::RecordOverflow => write!(f, "TLS record overflow"),
            Error::BadRecordMac => write!(f, "TLS bad record MAC"),
            Error::SequenceOverflow => write!(f, "TLS record sequence overflow"),
            Error::UnsupportedVersion => write!(f, "unsupported TLS version or downgrade rejected"),
            Error::UnsupportedAlgorithm => write!(f, "unsupported TLS cipher or signature algorithm"),
            Error::KeyExchangeFailed => write!(f, "TLS key exchange failed"),
            Error::UnexpectedMessage => write!(f, "unexpected TLS message"),
            Error::InvalidCertificate => write!(f, "invalid X.509 certificate"),
            Error::UntrustedCertificate => write!(f, "untrusted X.509 certificate"),
            Error::CertificateExpired => write!(f, "expired or not-yet-valid X.509 certificate"),
            Error::HostnameMismatch => write!(f, "X.509 hostname mismatch"),
            Error::BadSignature => write!(f, "bad Ed25519 signature"),
            Error::BadFinished => write!(f, "bad TLS Finished MAC"),
            Error::Alert(d) => write!(f, "TLS fatal alert ({d})"),
            Error::HandshakeIncomplete => write!(f, "TLS handshake incomplete"),
            Error::ConnectionFailed => write!(f, "TLS connection failed"),
        }
    }
}
