use crate::Error;
use crate::x509::{DerReader, TAG_INTEGER};
use alloc::vec::Vec;
use silica_crypto::ecdsa::{self, Curve};
use silica_crypto::hash::Hash;
use silica_crypto::rsa;
use silica_formats::ed25519;

const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];
const OID_RSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11];
const OID_RSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 12];
const OID_RSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 13];
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0, 34];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2];
const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 3];
const OID_ECDSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 4];
const NULL: &[u8] = &[5, 0];

pub const SIG_ED25519: u16 = 0x0807;
const SIG_ECDSA_P256_SHA256: u16 = 0x0403;
const SIG_ECDSA_P384_SHA384: u16 = 0x0503;
const SIG_RSA_PSS_SHA256: u16 = 0x0804;
const SIG_RSA_PSS_SHA384: u16 = 0x0805;
const SIG_RSA_PSS_SHA512: u16 = 0x0806;
const SIG_RSA_PKCS1_SHA256: u16 = 0x0401;
const SIG_RSA_PKCS1_SHA384: u16 = 0x0501;
const SIG_RSA_PKCS1_SHA512: u16 = 0x0601;

pub(crate) const OFFERED: [u16; 9] = [
    SIG_ED25519,
    SIG_ECDSA_P256_SHA256,
    SIG_ECDSA_P384_SHA384,
    SIG_RSA_PSS_SHA256,
    SIG_RSA_PSS_SHA384,
    SIG_RSA_PSS_SHA512,
    SIG_RSA_PKCS1_SHA256,
    SIG_RSA_PKCS1_SHA384,
    SIG_RSA_PKCS1_SHA512,
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    Ed25519([u8; ed25519::PUBLIC_KEY]),
    Ecdsa(Curve, Vec<u8>),
    Rsa { modulus: Vec<u8>, exponent: u32 },
    Unsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Ed25519,
    Ecdsa(Hash),
    RsaPkcs1(Hash),
    Unsupported,
}

struct Algorithm<'a> {
    raw: &'a [u8],
    oid: &'a [u8],
    parameters: &'a [u8],
}

fn algorithm<'a>(r: &mut DerReader<'a>) -> Result<Algorithm<'a>, Error> {
    let (raw, mut seq) = r.read_sequence()?;
    let oid = seq.read_oid()?;
    Ok(Algorithm { raw, oid, parameters: seq.rest() })
}

impl Scheme {
    pub(crate) fn read<'a>(r: &mut DerReader<'a>) -> Result<(&'a [u8], Scheme), Error> {
        let Algorithm { raw, oid, parameters } = algorithm(r)?;
        let rsa = matches!(parameters, NULL | []);
        let scheme = match oid {
            OID_ED25519 if parameters.is_empty() => Scheme::Ed25519,
            OID_ECDSA_SHA256 if parameters.is_empty() => Scheme::Ecdsa(Hash::Sha256),
            OID_ECDSA_SHA384 if parameters.is_empty() => Scheme::Ecdsa(Hash::Sha384),
            OID_ECDSA_SHA512 if parameters.is_empty() => Scheme::Ecdsa(Hash::Sha512),
            OID_RSA_SHA256 if rsa => Scheme::RsaPkcs1(Hash::Sha256),
            OID_RSA_SHA384 if rsa => Scheme::RsaPkcs1(Hash::Sha384),
            OID_RSA_SHA512 if rsa => Scheme::RsaPkcs1(Hash::Sha512),
            _ => Scheme::Unsupported,
        };
        Ok((raw, scheme))
    }
}

fn ecdsa_verified(curve: Curve, key: &[u8], digest: &[u8], signature: &[u8]) -> bool {
    let numbers = || {
        let mut outer = DerReader::new(signature);
        let (_, mut seq) = outer.read_sequence()?;
        outer.finish()?;
        let (r, s) = (seq.read_positive()?, seq.read_positive()?);
        seq.finish()?;
        Ok::<_, Error>((r, s))
    };
    numbers().is_ok_and(|(r, s)| ecdsa::verify(curve, key, digest, r, s))
}

impl PublicKey {
    pub fn from_der(spki: &[u8]) -> Result<PublicKey, Error> {
        let mut r = DerReader::new(spki);
        let key = PublicKey::read(&mut r)?;
        r.finish()?;
        Ok(key)
    }

    pub(crate) fn read(r: &mut DerReader<'_>) -> Result<PublicKey, Error> {
        let (_, mut spki) = r.read_sequence()?;
        let Algorithm { oid, parameters, .. } = algorithm(&mut spki)?;
        let key = spki.read_bit_string_bytes()?;
        spki.finish()?;
        Ok(match oid {
            OID_ED25519 if parameters.is_empty() => PublicKey::Ed25519(key.try_into().map_err(|_| Error::InvalidCertificate)?),
            OID_EC => match DerReader::new(parameters).read_oid()? {
                OID_P256 => PublicKey::Ecdsa(Curve::P256, key.to_vec()),
                OID_P384 => PublicKey::Ecdsa(Curve::P384, key.to_vec()),
                _ => PublicKey::Unsupported,
            },
            OID_RSA if parameters == NULL => {
                let mut outer = DerReader::new(key);
                let (_, mut seq) = outer.read_sequence()?;
                outer.finish()?;
                let modulus = seq.read_positive()?.to_vec();
                let exponent =
                    seq.peek_tag().filter(|tag| *tag == TAG_INTEGER).ok_or(Error::InvalidCertificate).and(seq.read_small_nonneg_int())?;
                seq.finish()?;
                PublicKey::Rsa { modulus, exponent }
            }
            _ => PublicKey::Unsupported,
        })
    }

    pub fn verify(&self, scheme: Scheme, message: &[&[u8]], signature: &[u8]) -> Result<(), Error> {
        let good = match (self, scheme) {
            (PublicKey::Ed25519(key), Scheme::Ed25519) => signature.try_into().is_ok_and(|s| ed25519::verify(key, message, s)),
            (PublicKey::Ecdsa(curve, key), Scheme::Ecdsa(hash)) => ecdsa_verified(*curve, key, &hash.of(message), signature),
            (PublicKey::Rsa { modulus, exponent }, Scheme::RsaPkcs1(hash)) => {
                let key = rsa::PublicKey::new(modulus, *exponent).ok_or(Error::UnsupportedAlgorithm)?;
                key.verify_pkcs1(hash, &hash.of(message), signature)
            }
            _ => return Err(Error::UnsupportedAlgorithm),
        };
        if good { Ok(()) } else { Err(Error::BadSignature) }
    }

    pub(crate) fn verify_handshake(&self, scheme: u16, message: &[&[u8]], signature: &[u8]) -> Result<(), Error> {
        let pss = |hash: Hash| {
            let PublicKey::Rsa { modulus, exponent } = self else { return Err(Error::UnsupportedAlgorithm) };
            let key = rsa::PublicKey::new(modulus, *exponent).ok_or(Error::UnsupportedAlgorithm)?;
            if key.verify_pss(hash, &hash.of(message), signature) { Ok(()) } else { Err(Error::BadSignature) }
        };
        match (scheme, self) {
            (SIG_ED25519, _) => self.verify(Scheme::Ed25519, message, signature),
            (SIG_ECDSA_P256_SHA256, PublicKey::Ecdsa(Curve::P256, _)) => self.verify(Scheme::Ecdsa(Hash::Sha256), message, signature),
            (SIG_ECDSA_P384_SHA384, PublicKey::Ecdsa(Curve::P384, _)) => self.verify(Scheme::Ecdsa(Hash::Sha384), message, signature),
            (SIG_RSA_PSS_SHA256, _) => pss(Hash::Sha256),
            (SIG_RSA_PSS_SHA384, _) => pss(Hash::Sha384),
            (SIG_RSA_PSS_SHA512, _) => pss(Hash::Sha512),
            _ => Err(Error::UnsupportedAlgorithm),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn each(vectors: &str, tests: usize, check: impl Fn(&[u8], &[u8], &[u8]) -> bool) {
        let (mut key, mut message, mut signature, mut id, mut seen) = (Vec::new(), Vec::new(), Vec::new(), "", 0);
        for line in vectors.lines() {
            let Some((name, value)) = line.trim().trim_end_matches(',').split_once(": ") else { continue };
            let text = value.trim_matches('"');
            match name.trim_matches('"') {
                "publicKeyDer" => key = unhex(text),
                "tcId" => id = text,
                "msg" => message = unhex(text),
                "sig" => signature = unhex(text),
                "result" => {
                    let good = check(&key, &message, &signature);
                    assert!(good == (text == "valid") || (text == "acceptable" && !good), "test {id} is {text}, and was found {good}");
                    seen += 1;
                }
                _ => {}
            }
        }
        assert_eq!(seen, tests);
    }

    fn key(der: &[u8]) -> PublicKey {
        PublicKey::from_der(der).unwrap()
    }

    fn certificates(vectors: &str, tests: usize, scheme: Scheme) {
        each(vectors, tests, |der, message, signature| key(der).verify(scheme, &[message], signature).is_ok());
    }

    fn handshakes(vectors: &str, tests: usize, scheme: u16) {
        each(vectors, tests, |der, message, signature| key(der).verify_handshake(scheme, &[message], signature).is_ok());
    }

    #[test]
    fn ecdsa_vectors() {
        certificates(include_str!("../vectors/ecdsa_secp256r1_sha256_test.json"), 484, Scheme::Ecdsa(Hash::Sha256));
        certificates(include_str!("../vectors/ecdsa_secp384r1_sha256_test.json"), 472, Scheme::Ecdsa(Hash::Sha256));
        certificates(include_str!("../vectors/ecdsa_secp384r1_sha384_test.json"), 504, Scheme::Ecdsa(Hash::Sha384));
    }

    #[test]
    fn rsa_pkcs1_vectors() {
        certificates(include_str!("../vectors/rsa_signature_2048_sha256_test.json"), 259, Scheme::RsaPkcs1(Hash::Sha256));
        certificates(include_str!("../vectors/rsa_signature_3072_sha384_test.json"), 259, Scheme::RsaPkcs1(Hash::Sha384));
        certificates(include_str!("../vectors/rsa_signature_4096_sha512_test.json"), 259, Scheme::RsaPkcs1(Hash::Sha512));
    }

    #[test]
    fn rsa_pss_vectors() {
        handshakes(include_str!("../vectors/rsa_pss_2048_sha256_mgf1_32_test.json"), 108, SIG_RSA_PSS_SHA256);
        handshakes(include_str!("../vectors/rsa_pss_3072_sha256_mgf1_32_test.json"), 108, SIG_RSA_PSS_SHA256);
        handshakes(include_str!("../vectors/rsa_pss_4096_sha512_mgf1_64_test.json"), 179, SIG_RSA_PSS_SHA512);
    }
}
