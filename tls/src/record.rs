use crate::Error;
use crate::hkdf::{expand, record_nonce};
use alloc::boxed::Box;
use alloc::vec::Vec;
use silica_crypto::wipe;
use silica_crypto::{aead, aes_gcm};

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

const UPDATE_AFTER: u64 = 1 << 24;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    Aes128GcmSha256,
    ChaCha20Poly1305Sha256,
}

impl Suite {
    pub fn by_preference() -> [Suite; 2] {
        if aes_gcm::in_hardware() {
            [Suite::Aes128GcmSha256, Suite::ChaCha20Poly1305Sha256]
        } else {
            [Suite::ChaCha20Poly1305Sha256, Suite::Aes128GcmSha256]
        }
    }

    pub const fn code(self) -> u16 {
        match self {
            Suite::Aes128GcmSha256 => 0x1301,
            Suite::ChaCha20Poly1305Sha256 => 0x1303,
        }
    }

    pub fn from_code(code: u16) -> Option<Suite> {
        [Suite::Aes128GcmSha256, Suite::ChaCha20Poly1305Sha256].into_iter().find(|s| s.code() == code)
    }
}

enum Key {
    Aes(Box<aes_gcm::Key>),
    ChaCha([u8; 32]),
}

impl Drop for Key {
    fn drop(&mut self) {
        if let Key::ChaCha(key) = self {
            wipe(key);
        }
    }
}

pub struct RecordCipher {
    suite: Suite,
    secret: [u8; 32],
    key: Key,
    iv: [u8; 12],
    seq: u64,
}

impl Drop for RecordCipher {
    fn drop(&mut self) {
        wipe(&mut self.secret);
        wipe(&mut self.iv);
    }
}

impl RecordCipher {
    pub fn new(suite: Suite, traffic_secret: &[u8; 32]) -> Self {
        let key = match suite {
            Suite::Aes128GcmSha256 => {
                let mut key = expand(traffic_secret, b"key");
                let made = Key::Aes(Box::new(aes_gcm::Key::new(&key)));
                wipe(&mut key);
                made
            }
            Suite::ChaCha20Poly1305Sha256 => Key::ChaCha(expand(traffic_secret, b"key")),
        };
        Self { suite, secret: *traffic_secret, key, iv: expand(traffic_secret, b"iv"), seq: 0 }
    }

    pub fn suite(&self) -> Suite {
        self.suite
    }

    pub fn update(&mut self) {
        let mut next = expand(&self.secret, b"traffic upd");
        *self = Self::new(self.suite, &next);
        wipe(&mut next);
    }

    pub fn is_spent(&self) -> bool {
        self.seq >= UPDATE_AFTER
    }

    fn seal(&self, header: &[u8], record: &mut [u8]) {
        let nonce = record_nonce(&self.iv, self.seq);
        match &self.key {
            Key::Aes(key) => key.seal(&nonce, header, record),
            Key::ChaCha(key) => aead::seal(key, &nonce, header, record),
        }
    }

    fn open(&self, header: &[u8], record: &mut [u8]) -> Result<usize, Error> {
        let nonce = record_nonce(&self.iv, self.seq);
        match &self.key {
            Key::Aes(key) => key.open(&nonce, header, record),
            Key::ChaCha(key) => aead::open(key, &nonce, header, record),
        }
        .map_err(|_| Error::BadRecordMac)
    }

    #[cfg(test)]
    pub(crate) fn spend(&mut self) {
        self.seq = UPDATE_AFTER;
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

        out.try_reserve(RECORD_HEADER_LEN + body_len).map_err(|_| Error::OutOfMemory)?;
        out.extend_from_slice(&header);
        let start = out.len();
        out.extend_from_slice(plaintext);
        out.push(content_type);
        out.extend_from_slice(&[0u8; AEAD_TAG_LEN]);
        self.seal(&header, &mut out[start..start + body_len]);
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

        let inner_len = self.open(&header, &mut buf)?;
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

    const SECRET: [u8; 32] = [0x42; 32];
    const SUITES: [Suite; 2] = [Suite::Aes128GcmSha256, Suite::ChaCha20Poly1305Sha256];

    #[test]
    fn a_suite_is_known_by_its_code() {
        for suite in SUITES {
            assert_eq!(Suite::from_code(suite.code()), Some(suite));
            assert!(Suite::by_preference().contains(&suite));
        }
        assert_eq!(Suite::from_code(0x1302), None);
    }

    #[test]
    fn encrypt_decrypt_roundtrip_and_padding_strip() {
        for suite in SUITES {
            let mut tx = RecordCipher::new(suite, &SECRET);
            let mut rx = RecordCipher::new(suite, &SECRET);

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
            tx.seal(&header, &mut padded);
            let (ct2, pt2) = rx.decrypt(header, &padded).unwrap();
            assert_eq!(ct2, CONTENT_HANDSHAKE);
            assert_eq!(pt2, b"padded");
        }
    }

    #[test]
    fn an_updated_key_opens_only_what_it_sealed() {
        for suite in SUITES {
            let mut tx = RecordCipher::new(suite, &SECRET);
            let mut rx = RecordCipher::new(suite, &SECRET);
            tx.update();
            let mut wire = Vec::new();
            tx.encrypt(CONTENT_APPLICATION_DATA, b"later", &mut wire).unwrap();
            let hdr = parse_record_header(&wire, MAX_CIPHERTEXT).unwrap().unwrap();
            assert_eq!(rx.decrypt(hdr.raw, &wire[RECORD_HEADER_LEN..]), Err(Error::BadRecordMac));
            rx.update();
            assert_eq!(rx.decrypt(hdr.raw, &wire[RECORD_HEADER_LEN..]).unwrap().1, b"later");
        }
    }

    #[test]
    fn attack_tampered_ciphertext_aad_truncated_oversized_and_seq_overflow() {
        for suite in SUITES {
            let mut tx = RecordCipher::new(suite, &SECRET);
            let mut wire = Vec::new();
            tx.encrypt(CONTENT_APPLICATION_DATA, b"secret payload", &mut wire).unwrap();
            let hdr = parse_record_header(&wire, MAX_CIPHERTEXT).unwrap().unwrap();

            for i in RECORD_HEADER_LEN..wire.len() {
                let mut tampered = wire.clone();
                tampered[i] ^= 0x01;
                let mut rx = RecordCipher::new(suite, &SECRET);
                assert_eq!(rx.decrypt(hdr.raw, &tampered[RECORD_HEADER_LEN..]), Err(Error::BadRecordMac));
            }

            let mut rx = RecordCipher::new(suite, &SECRET);
            assert_eq!(rx.decrypt(hdr.raw, &wire[RECORD_HEADER_LEN..wire.len() - 1]), Err(Error::DecodeError));
            let short_hdr = [CONTENT_APPLICATION_DATA, 0x03, 0x03, 0x00, 0x05];
            assert_eq!(rx.decrypt(short_hdr, &[0u8; 5]), Err(Error::BadRecordMac));

            let mut overflow = RecordCipher::new(suite, &SECRET);
            overflow.seq = u64::MAX;
            let mut out = Vec::new();
            assert_eq!(overflow.encrypt(CONTENT_APPLICATION_DATA, b"x", &mut out), Err(Error::SequenceOverflow));
            assert_eq!(overflow.decrypt(hdr.raw, &wire[RECORD_HEADER_LEN..]), Err(Error::SequenceOverflow));
        }

        let oversized = [CONTENT_APPLICATION_DATA, 0x03, 0x03, 0xff, 0xff];
        assert_eq!(parse_record_header(&oversized, MAX_CIPHERTEXT), Err(Error::RecordOverflow));
    }
}
