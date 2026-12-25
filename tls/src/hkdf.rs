use crate::Error;
use silica_crypto::sha256::{self, LEN as HASH_LEN};
use silica_crypto::wipe;

pub const EMPTY_HASH: [u8; HASH_LEN] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b,
    0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

const ZERO_SECRET: [u8; HASH_LEN] = [0u8; HASH_LEN];

const LABEL_PREFIX: &[u8] = b"tls13 ";

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; HASH_LEN] {
    sha256::hmac(key, &[data])
}

pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; HASH_LEN] {
    let salt = if salt.is_empty() { &ZERO_SECRET[..] } else { salt };
    sha256::hmac(salt, &[ikm])
}

pub fn hkdf_expand(prk: &[u8; HASH_LEN], info: &[u8], out: &mut [u8]) -> Result<(), Error> {
    if out.len() > 255 * HASH_LEN {
        return Err(Error::InvalidInput);
    }
    let mut prev = [0u8; HASH_LEN];
    let mut has_prev = false;
    let mut counter: u8 = 1;
    let mut offset = 0;

    while offset < out.len() {
        let ctr = [counter];
        let mut block = if has_prev { sha256::hmac(prk, &[&prev, info, &ctr]) } else { sha256::hmac(prk, &[info, &ctr]) };
        let take = (out.len() - offset).min(HASH_LEN);
        out[offset..offset + take].copy_from_slice(&block[..take]);
        prev = block;
        wipe(&mut block);
        has_prev = true;
        offset += take;
        counter = counter.wrapping_add(1);
    }
    wipe(&mut prev);
    Ok(())
}

pub fn hkdf_expand_label(secret: &[u8; HASH_LEN], label: &[u8], context: &[u8], out: &mut [u8]) -> Result<(), Error> {
    let full_label_len = LABEL_PREFIX.len().checked_add(label.len()).ok_or(Error::InvalidInput)?;
    if full_label_len > 255 || context.len() > 255 || out.len() > u16::MAX as usize {
        return Err(Error::InvalidInput);
    }
    let mut info = [0u8; 2 + 1 + 255 + 1 + 255];
    let mut pos = 0;
    let len_bytes = (out.len() as u16).to_be_bytes();
    info[pos..pos + 2].copy_from_slice(&len_bytes);
    pos += 2;
    info[pos] = full_label_len as u8;
    pos += 1;
    info[pos..pos + LABEL_PREFIX.len()].copy_from_slice(LABEL_PREFIX);
    pos += LABEL_PREFIX.len();
    info[pos..pos + label.len()].copy_from_slice(label);
    pos += label.len();
    info[pos] = context.len() as u8;
    pos += 1;
    info[pos..pos + context.len()].copy_from_slice(context);
    pos += context.len();

    let res = hkdf_expand(secret, &info[..pos], out);
    wipe(&mut info[..pos]);
    res
}

pub fn derive_secret(secret: &[u8; HASH_LEN], label: &[u8], transcript_hash: &[u8; HASH_LEN]) -> [u8; HASH_LEN] {
    let mut out = [0u8; HASH_LEN];
    let _ = hkdf_expand_label(secret, label, transcript_hash, &mut out);
    out
}

#[derive(Clone)]
pub struct TrafficKeys {
    pub key: [u8; 32],
    pub iv: [u8; 12],
}

impl Drop for TrafficKeys {
    fn drop(&mut self) {
        wipe(&mut self.key);
        wipe(&mut self.iv);
    }
}

pub fn derive_traffic_keys(traffic_secret: &[u8; HASH_LEN]) -> TrafficKeys {
    let mut key = [0u8; 32];
    let mut iv = [0u8; 12];
    let _ = hkdf_expand_label(traffic_secret, b"key", b"", &mut key);
    let _ = hkdf_expand_label(traffic_secret, b"iv", b"", &mut iv);
    TrafficKeys { key, iv }
}

pub fn derive_finished_key(base_secret: &[u8; HASH_LEN]) -> [u8; HASH_LEN] {
    let mut fk = [0u8; HASH_LEN];
    let _ = hkdf_expand_label(base_secret, b"finished", b"", &mut fk);
    fk
}

pub fn compute_verify_data(finished_key: &[u8; HASH_LEN], transcript_hash: &[u8; HASH_LEN]) -> [u8; HASH_LEN] {
    sha256::hmac(finished_key, &[transcript_hash])
}

pub fn record_nonce(iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut nonce = *iv;
    let seq_be = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_be[i];
    }
    nonce
}

pub struct HandshakeSecrets {
    pub handshake_secret: [u8; HASH_LEN],
    pub client_handshake_traffic: [u8; HASH_LEN],
    pub server_handshake_traffic: [u8; HASH_LEN],
    pub client_finished_key: [u8; HASH_LEN],
    pub server_finished_key: [u8; HASH_LEN],
}

impl Drop for HandshakeSecrets {
    fn drop(&mut self) {
        wipe(&mut self.handshake_secret);
        wipe(&mut self.client_handshake_traffic);
        wipe(&mut self.server_handshake_traffic);
        wipe(&mut self.client_finished_key);
        wipe(&mut self.server_finished_key);
    }
}

pub struct AppSecrets {
    pub master_secret: [u8; HASH_LEN],
    pub client_app_traffic: [u8; HASH_LEN],
    pub server_app_traffic: [u8; HASH_LEN],
}

impl Drop for AppSecrets {
    fn drop(&mut self) {
        wipe(&mut self.master_secret);
        wipe(&mut self.client_app_traffic);
        wipe(&mut self.server_app_traffic);
    }
}

pub fn early_secret() -> [u8; HASH_LEN] {
    hkdf_extract(&ZERO_SECRET, &ZERO_SECRET)
}

pub fn derive_handshake_secrets(shared_secret: &[u8; 32], transcript_ch_sh: &[u8; HASH_LEN]) -> HandshakeSecrets {
    let mut early = early_secret();
    let mut derived_early = derive_secret(&early, b"derived", &EMPTY_HASH);
    wipe(&mut early);
    let handshake_secret = hkdf_extract(&derived_early, shared_secret);
    wipe(&mut derived_early);

    let client_handshake_traffic = derive_secret(&handshake_secret, b"c hs traffic", transcript_ch_sh);
    let server_handshake_traffic = derive_secret(&handshake_secret, b"s hs traffic", transcript_ch_sh);
    let client_finished_key = derive_finished_key(&client_handshake_traffic);
    let server_finished_key = derive_finished_key(&server_handshake_traffic);

    HandshakeSecrets { handshake_secret, client_handshake_traffic, server_handshake_traffic, client_finished_key, server_finished_key }
}

pub fn derive_app_secrets(handshake_secret: &[u8; HASH_LEN], transcript_ch_sf: &[u8; HASH_LEN]) -> AppSecrets {
    let mut derived_hs = derive_secret(handshake_secret, b"derived", &EMPTY_HASH);
    let master_secret = hkdf_extract(&derived_hs, &ZERO_SECRET);
    wipe(&mut derived_hs);

    let client_app_traffic = derive_secret(&master_secret, b"c ap traffic", transcript_ch_sf);
    let server_app_traffic = derive_secret(&master_secret, b"s ap traffic", transcript_ch_sf);

    AppSecrets { master_secret, client_app_traffic, server_app_traffic }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn hex(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut hi = None;
        for c in s.bytes().filter(u8::is_ascii_hexdigit) {
            let v = (c as char).to_digit(16).unwrap() as u8;
            match hi.take() {
                None => hi = Some(v),
                Some(h) => out.push((h << 4) | v),
            }
        }
        out
    }

    fn hex32(s: &str) -> [u8; 32] {
        hex(s).try_into().unwrap()
    }

    #[test]
    fn rfc5869_hkdf_sha256_case1_and_case3() {
        let ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let salt = hex("000102030405060708090a0b0c");
        let info = hex("f0f1f2f3f4f5f6f7f8f9");
        let prk = hkdf_extract(&salt, &ikm);
        assert_eq!(prk, hex32("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"));
        let mut okm = [0u8; 42];
        hkdf_expand(&prk, &info, &mut okm).unwrap();
        assert_eq!(okm[..], hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"));

        let prk3 = hkdf_extract(&[], &ikm);
        assert_eq!(prk3, hex32("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"));
        let mut okm3 = [0u8; 42];
        hkdf_expand(&prk3, &[], &mut okm3).unwrap();
        assert_eq!(okm3[..], hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"));
    }

    #[test]
    fn rfc8448_section3_key_schedule_vectors() {
        assert_eq!(EMPTY_HASH, sha256::hash(&[b""]));
        let early = early_secret();
        assert_eq!(early, hex32("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"));
        let derived_early = derive_secret(&early, b"derived", &EMPTY_HASH);
        assert_eq!(derived_early, hex32("6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"));

        let shared = hex32("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
        let hs = derive_handshake_secrets(&shared, &EMPTY_HASH);
        assert_eq!(hs.handshake_secret, hex32("1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac"));

        let derived_hs = derive_secret(&hs.handshake_secret, b"derived", &EMPTY_HASH);
        assert_eq!(derived_hs, hex32("43de77e0c77713859a944db9db2590b53190a65b3ee2e4f12dd7a0bb7ce254b4"));

        let app = derive_app_secrets(&hs.handshake_secret, &EMPTY_HASH);
        assert_eq!(app.master_secret, hex32("18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919"));

        let c_hs = hex32("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21");
        let mut key16 = [0u8; 16];
        hkdf_expand_label(&c_hs, b"key", b"", &mut key16).unwrap();
        assert_eq!(key16[..], hex("dbfaa693d1762c5b666af5d950258d01"));
        let tk = derive_traffic_keys(&c_hs);
        assert_eq!(tk.iv[..], hex("5bd3c71b836e0b76bb73265f"));
    }

    #[test]
    fn record_nonce_xors_big_endian_seq() {
        let iv = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c];
        assert_eq!(record_nonce(&iv, 0), iv);
        let mut expected = iv;
        expected[11] ^= 1;
        assert_eq!(record_nonce(&iv, 1), expected);
        let mut expected2 = iv;
        expected2[10] ^= 0x01;
        expected2[11] ^= 0x02;
        assert_eq!(record_nonce(&iv, 0x0102), expected2);
    }
}
