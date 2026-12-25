use crate::Error;
use crate::hkdf::{TrafficKeys, record_nonce};
use alloc::vec::Vec;
use silica_crypto::aead;
use silica_crypto::wipe;

pub const CONTENT_CHANGE_CIPHER_SPEC: u8 = 20;
pub const CONTENT_ALERT: u8 = 21;
pub const CONTENT_HANDSHAKE: u8 = 22;
pub const CONTENT_APPLICATION_DATA: u8 = 23;

pub const LEGACY_RECORD_VERSION: [u8; 2] = [0x03, 0x03];
pub const TLS10_RECORD_VERSION: [u8; 2] = [0x03, 0x01];

pub const RECORD_HEADER_LEN: usize = 5;
pub const AEAD_TAG_LEN: usize = aead::TAG;
pub const MAX_PLAINTEXT: usize = 16_384;
pub const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordHeader {
    pub content_type: u8,
    pub legacy_version: [u8; 2],
    pub length: usize,
    pub raw: [u8; RECORD_HEADER_LEN],
}

pub fn parse_record_header(buf: &[u8], max_len: usize) -> Result<Option<RecordHeader>, Error> {
    if buf.len() < RECORD_HEADER_LEN {
        return Ok(None);
    }
    let raw: [u8; 5] = [buf[0], buf[1], buf[2], buf[3], buf[4]];
    let length = usize::from(u16::from_be_bytes([raw[3], raw[4]]));
    if length > max_len {
        return Err(Error::RecordOverflow);
    }
    Ok(Some(RecordHeader { content_type: raw[0], legacy_version: [raw[1], raw[2]], length, raw }))
}

pub fn encode_plaintext_record(content_type: u8, legacy_version: [u8; 2], payload: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    if payload.len() > MAX_PLAINTEXT {
        return Err(Error::RecordOverflow);
    }
    let len = (payload.len() as u16).to_be_bytes();
    out.try_reserve(RECORD_HEADER_LEN + payload.len()).map_err(|_| Error::OutOfMemory)?;
    out.push(content_type);
    out.extend_from_slice(&legacy_version);
    out.extend_from_slice(&len);
    out.extend_from_slice(payload);
    Ok(())
}

pub struct RecordCipher {
    key: [u8; 32],
    iv: [u8; 12],
    seq: u64,
}

impl Drop for RecordCipher {
    fn drop(&mut self) {
        wipe(&mut self.key);
        wipe(&mut self.iv);
    }
}

impl RecordCipher {
    pub fn new(keys: &TrafficKeys) -> Self {
        Self { key: keys.key, iv: keys.iv, seq: 0 }
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn encrypt(&mut self, content_type: u8, plaintext: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        if plaintext.len() > MAX_PLAINTEXT {
            return Err(Error::RecordOverflow);
        }
        if self.seq == u64::MAX {
            return Err(Error::SequenceOverflow);
        }
        let body_len = plaintext.len() + 1 + AEAD_TAG_LEN;
        if body_len > MAX_CIPHERTEXT {
            return Err(Error::RecordOverflow);
        }
        let header =
            [CONTENT_APPLICATION_DATA, LEGACY_RECORD_VERSION[0], LEGACY_RECORD_VERSION[1], (body_len >> 8) as u8, (body_len & 0xff) as u8];
        let nonce = record_nonce(&self.iv, self.seq);

        out.try_reserve(RECORD_HEADER_LEN + body_len).map_err(|_| Error::OutOfMemory)?;
        out.extend_from_slice(&header);
        let start = out.len();
        out.extend_from_slice(plaintext);
        out.push(content_type);
        out.extend_from_slice(&[0u8; AEAD_TAG_LEN]);
        aead::seal(&self.key, &nonce, &header, &mut out[start..start + body_len]);
        self.seq += 1;
        Ok(())
    }

    pub fn decrypt(&mut self, header: [u8; RECORD_HEADER_LEN], ciphertext: &[u8]) -> Result<(u8, Vec<u8>), Error> {
        if header[0] != CONTENT_APPLICATION_DATA || header[1..3] != LEGACY_RECORD_VERSION {
            return Err(Error::UnexpectedMessage);
        }
        let declared_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if declared_len != ciphertext.len() {
            return Err(Error::DecodeError);
        }
        if ciphertext.len() > MAX_CIPHERTEXT {
            return Err(Error::RecordOverflow);
        }
        if ciphertext.len() < 1 + AEAD_TAG_LEN {
            return Err(Error::BadRecordMac);
        }
        if self.seq == u64::MAX {
            return Err(Error::SequenceOverflow);
        }

        let mut buf = Vec::new();
        buf.try_reserve_exact(ciphertext.len()).map_err(|_| Error::OutOfMemory)?;
        buf.extend_from_slice(ciphertext);

        let nonce = record_nonce(&self.iv, self.seq);
        let inner_len = aead::open(&self.key, &nonce, &header, &mut buf).map_err(|_| Error::BadRecordMac)?;
        self.seq += 1;
        buf.truncate(inner_len);

        while buf.last() == Some(&0) {
            buf.pop();
        }
        let content_type = buf.pop().ok_or(Error::UnexpectedMessage)?;
        if buf.len() > MAX_PLAINTEXT {
            return Err(Error::RecordOverflow);
        }
        Ok((content_type, buf))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_keys() -> TrafficKeys {
        TrafficKeys { key: [0x42; 32], iv: [0x11; 12] }
    }

    #[test]
    fn encrypt_decrypt_roundtrip_and_padding_strip() {
        let keys = test_keys();
        let mut tx = RecordCipher::new(&keys);
        let mut rx = RecordCipher::new(&keys);

        let mut wire = Vec::new();
        tx.encrypt(CONTENT_APPLICATION_DATA, b"hello silica tls 1.3", &mut wire).unwrap();
        let hdr = parse_record_header(&wire, MAX_CIPHERTEXT).unwrap().unwrap();
        assert_eq!(hdr.content_type, CONTENT_APPLICATION_DATA);
        assert_eq!(hdr.legacy_version, LEGACY_RECORD_VERSION);
        assert_eq!(hdr.length, wire.len() - RECORD_HEADER_LEN);
        let (ct, pt) = rx.decrypt(hdr.raw, &wire[RECORD_HEADER_LEN..]).unwrap();
        assert_eq!(ct, CONTENT_APPLICATION_DATA);
        assert_eq!(pt, b"hello silica tls 1.3");
        assert_eq!(tx.seq(), 1);
        assert_eq!(rx.seq(), 1);

        let mut padded = b"padded".to_vec();
        padded.push(CONTENT_HANDSHAKE);
        padded.extend_from_slice(&[0u8; 17]);
        let body_len = padded.len() + AEAD_TAG_LEN;
        let header = [CONTENT_APPLICATION_DATA, 0x03, 0x03, (body_len >> 8) as u8, (body_len & 0xff) as u8];
        padded.extend_from_slice(&[0u8; AEAD_TAG_LEN]);
        let nonce = record_nonce(&keys.iv, 1);
        aead::seal(&keys.key, &nonce, &header, &mut padded);
        let (ct2, pt2) = rx.decrypt(header, &padded).unwrap();
        assert_eq!(ct2, CONTENT_HANDSHAKE);
        assert_eq!(pt2, b"padded");
    }

    #[test]
    fn attack_tampered_ciphertext_aad_truncated_oversized_and_seq_overflow() {
        let keys = test_keys();
        let mut tx = RecordCipher::new(&keys);
        let mut wire = Vec::new();
        tx.encrypt(CONTENT_APPLICATION_DATA, b"secret payload", &mut wire).unwrap();
        let hdr = parse_record_header(&wire, MAX_CIPHERTEXT).unwrap().unwrap();

        for i in RECORD_HEADER_LEN..wire.len() {
            let mut tampered = wire.clone();
            tampered[i] ^= 0x01;
            let mut rx = RecordCipher::new(&keys);
            assert_eq!(rx.decrypt(hdr.raw, &tampered[RECORD_HEADER_LEN..]), Err(Error::BadRecordMac));
        }

        {
            let mut rx = RecordCipher::new(&keys);
            assert_eq!(rx.decrypt(hdr.raw, &wire[RECORD_HEADER_LEN..wire.len() - 1]), Err(Error::DecodeError));
            let short_hdr = [CONTENT_APPLICATION_DATA, 0x03, 0x03, 0x00, 0x05];
            assert_eq!(rx.decrypt(short_hdr, &[0u8; 5]), Err(Error::BadRecordMac));
        }

        let oversized = [CONTENT_APPLICATION_DATA, 0x03, 0x03, 0xff, 0xff];
        assert_eq!(parse_record_header(&oversized, MAX_CIPHERTEXT), Err(Error::RecordOverflow));

        let mut overflow = RecordCipher { key: keys.key, iv: keys.iv, seq: u64::MAX };
        let mut out = Vec::new();
        assert_eq!(overflow.encrypt(CONTENT_APPLICATION_DATA, b"x", &mut out), Err(Error::SequenceOverflow));
        assert_eq!(overflow.decrypt(hdr.raw, &wire[RECORD_HEADER_LEN..]), Err(Error::SequenceOverflow));
    }
}
