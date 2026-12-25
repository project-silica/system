#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod dot;
pub mod handshake;
pub mod hkdf;
pub mod record;
pub mod signature;
pub mod x509;

pub use handshake::{CIPHER_CHACHA20_POLY1305_SHA256, ClientConfig, ClientConn, GROUP_X25519, ServerConfig, ServerConn, TLS_VERSION_1_3};
pub use signature::SIG_ED25519;
pub use x509::{CertParams, Certificate, Loaded, TrustAnchors, build_ed25519_cert, ed25519_public_key};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidInput,
    OutOfMemory,
    DecodeError,
    RecordOverflow,
    BadRecordMac,
    SequenceOverflow,
    UnsupportedVersion,
    UnsupportedAlgorithm,
    KeyExchangeFailed,
    UnexpectedMessage,
    InvalidCertificate,
    UntrustedCertificate,
    CertificateExpired,
    HostnameMismatch,
    BadSignature,
    BadFinished,
    Alert(u8),
    HandshakeIncomplete,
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
            Error::BadSignature => write!(f, "bad signature"),
            Error::BadFinished => write!(f, "bad TLS Finished MAC"),
            Error::Alert(d) => write!(f, "TLS fatal alert ({d})"),
            Error::HandshakeIncomplete => write!(f, "TLS handshake incomplete"),
            Error::ConnectionFailed => write!(f, "TLS connection failed"),
        }
    }
}
