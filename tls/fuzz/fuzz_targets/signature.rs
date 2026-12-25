#![no_main]

use libfuzzer_sys::fuzz_target;
use silica_crypto::hash::Hash;
use silica_crypto::rsa;
use silica_tls::signature::{PublicKey, Scheme};

fn part<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (size, rest) = data.split_at_checked(2)?;
    let (part, rest) = rest.split_at_checked(u16::from_be_bytes([size[0], size[1]]) as usize)?;
    *data = rest;
    Some(part)
}

fuzz_target!(|data: &[u8]| {
    let Some((&chosen, mut data)) = data.split_first() else { return };
    let hash = [Hash::Sha256, Hash::Sha384, Hash::Sha512][chosen as usize % 3];
    let (Some(key), Some(signature)) = (part(&mut data), part(&mut data)) else { return };
    let Ok(key) = PublicKey::from_der(key) else { return };
    for scheme in [Scheme::Ed25519, Scheme::Ecdsa(hash), Scheme::RsaPkcs1(hash)] {
        let whole = key.verify(scheme, &[data], signature).is_ok();
        let (a, b) = data.split_at(data.len() / 2);
        assert_eq!(whole, key.verify(scheme, &[a, b], signature).is_ok());
        if whole && let Some((last, rest)) = data.split_last() {
            assert!(key.verify(scheme, &[rest, &[last ^ 1]], signature).is_err());
        }
    }
    if let PublicKey::Rsa { modulus, exponent } = &key
        && let Some(key) = rsa::PublicKey::new(modulus, *exponent)
    {
        let _ = key.verify_pss(hash, &hash.of(&[data]), signature);
    }
});
