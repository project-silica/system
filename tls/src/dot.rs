//! RFC 7858 DNS-over-TLS (DoT) framing and TLS 1.3 session wrappers.
//!
//! Runs strictly over a capability-scoped TLS 1.3 connection (`ClientConn` /
//! `ServerConn`) with explicit [`TrustAnchors`], ALPN `"dot"`, and RFC 7858
//! 2-byte big-endian length-prefixed DNS message framing (TCP port 853).
//! Zero ambient root CAs, zero ambient clocks, and zero `unsafe`.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::{ClientConfig, ClientConn, Error, ServerConfig, ServerConn, TrustAnchors};

/// Standard RFC 7858 DNS-over-TLS TCP port.
pub const DOT_PORT: u16 = 853;
/// RFC 7858 / IANA ALPN protocol identifier for DNS-over-TLS.
pub const DOT_ALPN: &[u8] = b"dot";
/// Maximum RFC 1035 / RFC 7858 DNS message length over TCP/TLS.
pub const MAX_DNS_MSG: usize = 65_535;
/// Hard cap on buffered unread plaintext inside [`DotFramer`] to bound untrusted input.
const MAX_FRAMER_BUF: usize = 2 * (MAX_DNS_MSG + 2);

/// Encode one raw DNS wire message with its RFC 7858 2-byte big-endian length prefix.
pub fn encode_frame(dns_msg: &[u8]) -> Result<Vec<u8>, Error> {
    if dns_msg.is_empty() || dns_msg.len() > MAX_DNS_MSG {
        return Err(Error::InvalidInput);
    }
    let mut out = Vec::new();
    out.try_reserve_exact(2 + dns_msg.len()).map_err(|_| Error::OutOfMemory)?;
    out.extend_from_slice(&(dns_msg.len() as u16).to_be_bytes());
    out.extend_from_slice(dns_msg);
    Ok(out)
}

/// Incremental RFC 7858 stream deframer (handles arbitrary TCP/TLS record splits
/// and pipelined queries/responses without panicking on untrusted input).
#[derive(Default)]
pub struct DotFramer {
    buf: Vec<u8>,
}

impl DotFramer {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Append decrypted TLS application bytes into the framer.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if self.buf.len().saturating_add(bytes.len()) > MAX_FRAMER_BUF {
            return Err(Error::RecordOverflow);
        }
        self.buf.try_reserve(bytes.len()).map_err(|_| Error::OutOfMemory)?;
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// Pop the next complete DNS wire message, if one has arrived.
    pub fn pop_message(&mut self) -> Result<Option<Vec<u8>>, Error> {
        if self.buf.len() < 2 {
            return Ok(None);
        }
        let msg_len = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
        if msg_len == 0 {
            return Err(Error::DecodeError);
        }
        if self.buf.len() < 2 + msg_len {
            return Ok(None);
        }
        let mut msg = Vec::new();
        msg.try_reserve_exact(msg_len).map_err(|_| Error::OutOfMemory)?;
        msg.extend_from_slice(&self.buf[2..2 + msg_len]);
        self.buf.drain(..2 + msg_len);
        Ok(Some(msg))
    }
}

/// RFC 7858 DNS-over-TLS client wrapping a verified TLS 1.3 [`ClientConn`].
pub struct DotClient {
    conn: ClientConn,
    framer: DotFramer,
}

impl DotClient {
    /// Start a DNS-over-TLS 1.3 handshake against `server_name` (SNI + X.509
    /// hostname check) with ALPN `"dot"` and explicit capability-scoped `trust_anchors`.
    pub fn new(
        server_name: String,
        trust_anchors: TrustAnchors,
        now_secs: i64,
        random: [u8; 32],
        ephemeral_secret: [u8; 32],
    ) -> Result<Self, Error> {
        let cfg = ClientConfig { server_name, alpn: vec![DOT_ALPN.to_vec()], trust_anchors, now_secs };
        let conn = ClientConn::new(cfg, random, ephemeral_secret)?;
        Ok(Self { conn, framer: DotFramer::new() })
    }

    /// Drain outgoing encrypted TLS records to write to the TCP port 853 socket.
    pub fn take_outgoing(&mut self) -> Vec<u8> {
        self.conn.take_outgoing()
    }

    /// True once TLS 1.3 mutual transcript verification completed.
    pub fn is_ready(&self) -> bool {
        self.conn.is_handshake_complete()
    }

    /// Feed incoming encrypted bytes from the TCP port 853 socket.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.conn.feed(bytes)?;
        let plain = self.conn.read_app_data();
        if !plain.is_empty() {
            self.framer.push(&plain)?;
        }
        Ok(())
    }

    /// Enqueue one DNS wire query over the established TLS 1.3 session.
    pub fn send_query(&mut self, dns_query: &[u8]) -> Result<(), Error> {
        let framed = encode_frame(dns_query)?;
        self.conn.write_app_data(&framed)
    }

    /// Pop the next complete DNS wire response received over TLS.
    pub fn next_response(&mut self) -> Result<Option<Vec<u8>>, Error> {
        self.framer.pop_message()
    }

    /// Gracefully close the TLS session (`close_notify`).
    pub fn close(&mut self) -> Result<(), Error> {
        self.conn.send_close_notify()
    }
}

/// RFC 7858 DNS-over-TLS server session wrapper for local DoT endpoints & tests.
pub struct DotServer {
    conn: ServerConn,
    framer: DotFramer,
}

impl DotServer {
    pub fn new(
        cert_chain_der: Vec<Vec<u8>>,
        ed25519_seed: [u8; 32],
        server_random: [u8; 32],
        ephemeral_secret: [u8; 32],
    ) -> Result<Self, Error> {
        let cfg = ServerConfig { cert_chain_der, ed25519_seed, alpn: vec![DOT_ALPN.to_vec()] };
        let conn = ServerConn::new(cfg, server_random, ephemeral_secret)?;
        Ok(Self { conn, framer: DotFramer::new() })
    }

    pub fn take_outgoing(&mut self) -> Vec<u8> {
        self.conn.take_outgoing()
    }

    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.conn.feed(bytes)?;
        let plain = self.conn.read_app_data();
        if !plain.is_empty() {
            self.framer.push(&plain)?;
        }
        Ok(())
    }

    pub fn next_query(&mut self) -> Result<Option<Vec<u8>>, Error> {
        self.framer.pop_message()
    }

    pub fn send_response(&mut self, dns_response: &[u8]) -> Result<(), Error> {
        let framed = encode_frame(dns_response)?;
        self.conn.write_app_data(&framed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CertParams, build_ed25519_cert, ed25519_public_key};

    #[test]
    fn dot_tls13_end_to_end_query_and_split_frame_roundtrip() {
        let ca_seed = [0x11u8; 32];
        let leaf_seed = [0x22u8; 32];
        let ca_der = build_ed25519_cert(
            &CertParams {
                serial: 1,
                issuer_cn: "Silica DoT Root",
                subject_cn: "Silica DoT Root",
                subject_public_key: ed25519_public_key(&ca_seed),
                san_dns: &[],
                san_ips: &[],
                not_before: "20240101000000Z",
                not_after: "20350101000000Z",
                is_ca: true,
            },
            &ca_seed,
        );
        let leaf_der = build_ed25519_cert(
            &CertParams {
                serial: 2,
                issuer_cn: "Silica DoT Root",
                subject_cn: "dns.silica.test",
                subject_public_key: ed25519_public_key(&leaf_seed),
                san_dns: &["dns.silica.test"],
                san_ips: &[],
                not_before: "20240101000000Z",
                not_after: "20350101000000Z",
                is_ca: false,
            },
            &ca_seed,
        );

        let mut anchors = TrustAnchors::new();
        anchors.add_der(&ca_der).unwrap();

        let mut client = DotClient::new(String::from("dns.silica.test"), anchors, 1_750_000_000, [0x33; 32], [0x44; 32]).unwrap();
        let mut server = DotServer::new(vec![leaf_der, ca_der], leaf_seed, [0x55; 32], [0x66; 32]).unwrap();

        // Complete TLS 1.3 handshake with ALPN "dot".
        let ch = client.take_outgoing();
        server.feed(&ch).unwrap();
        let sh = server.take_outgoing();
        client.feed(&sh).unwrap();
        let cf = client.take_outgoing();
        server.feed(&cf).unwrap();
        assert!(client.is_ready());
        assert_eq!(client.conn.negotiated_alpn(), Some(DOT_ALPN));

        // Send a synthetic DNS query and receive a response over encrypted TLS 1.3.
        let dns_q = [0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        client.send_query(&dns_q).unwrap();
        let enc_q = client.take_outgoing();
        // Deliver byte-by-byte to prove split-record deframing.
        for b in &enc_q {
            server.feed(&[*b]).unwrap();
        }
        assert_eq!(server.next_query().unwrap().as_deref(), Some(&dns_q[..]));

        let dns_r = [0xAB, 0xCD, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 1, 2, 3, 4];
        server.send_response(&dns_r).unwrap();
        let enc_r = server.take_outgoing();
        client.feed(&enc_r).unwrap();
        assert_eq!(client.next_response().unwrap().as_deref(), Some(&dns_r[..]));
        assert_eq!(client.next_response().unwrap(), None);
    }

    #[test]
    fn dot_rejects_zero_length_frame_and_empty_query() {
        assert_eq!(encode_frame(&[]), Err(Error::InvalidInput));
        let mut f = DotFramer::new();
        f.push(&[0, 0]).unwrap();
        assert_eq!(f.pop_message(), Err(Error::DecodeError));
    }
}
