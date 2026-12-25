use crate::aead::{self, TAG};
use crate::blake2s::{self, LEN};
use crate::x25519::{self, Public, Secret};

pub const NAME: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";
pub const FIRST: usize = 32 + 32 + TAG + TAG;
pub const SECOND: usize = 32 + TAG;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Length,
    Forged,
    LowOrder,
    Exhausted,
}

impl From<aead::Forged> for Error {
    fn from(_: aead::Forged) -> Self {
        Error::Forged
    }
}

impl From<x25519::LowOrder> for Error {
    fn from(_: x25519::LowOrder) -> Self {
        Error::LowOrder
    }
}

#[derive(Clone)]
pub struct Keypair {
    pub secret: Secret,
    pub public: Public,
}

impl Keypair {
    pub fn new(secret: Secret) -> Keypair {
        Keypair { public: x25519::public(&secret), secret }
    }
}

impl Drop for Keypair {
    fn drop(&mut self) {
        crate::wipe(&mut self.secret);
    }
}

pub struct Cipher {
    key: [u8; 32],
    n: u64,
}

impl Cipher {
    fn nonce(&self) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&self.n.to_le_bytes());
        nonce
    }

    pub fn seal(&mut self, ad: &[u8], buf: &mut [u8]) -> Result<(), Error> {
        if self.n == u64::MAX {
            return Err(Error::Exhausted);
        }
        if buf.len() < TAG {
            return Err(Error::Length);
        }
        aead::seal(&self.key, &self.nonce(), ad, buf);
        self.n += 1;
        Ok(())
    }

    pub fn open(&mut self, ad: &[u8], buf: &mut [u8]) -> Result<usize, Error> {
        if self.n == u64::MAX {
            return Err(Error::Exhausted);
        }
        let n = aead::open(&self.key, &self.nonce(), ad, buf)?;
        self.n += 1;
        Ok(n)
    }
}

impl Drop for Cipher {
    fn drop(&mut self) {
        crate::wipe(&mut self.key);
    }
}

struct Symmetric {
    ck: [u8; LEN],
    h: [u8; LEN],
    k: Option<Cipher>,
}

impl Drop for Symmetric {
    fn drop(&mut self) {
        self.forget();
    }
}

impl Symmetric {
    fn forget(&mut self) {
        crate::wipe(&mut self.ck);
        self.k = None;
    }

    fn new(prologue: &[u8]) -> Self {
        let h = blake2s::hash(&[NAME]);
        let mut s = Symmetric { ck: h, h, k: None };
        s.mix_hash(prologue);
        s
    }

    fn mix_hash(&mut self, data: &[u8]) {
        self.h = blake2s::hash(&[&self.h, data]);
    }

    fn mix_key(&mut self, ikm: &mut [u8; 32]) {
        let (ck, k) = blake2s::hkdf2(&self.ck, ikm);
        crate::wipe(ikm);
        self.ck = ck;
        self.k = Some(Cipher { key: k, n: 0 });
    }

    fn encrypt_and_hash(&mut self, buf: &mut [u8]) -> Result<(), Error> {
        let h = self.h;
        self.k.as_mut().ok_or(Error::Forged)?.seal(&h, buf)?;
        self.mix_hash(buf);
        Ok(())
    }

    fn decrypt_and_hash(&mut self, buf: &mut [u8]) -> Result<usize, Error> {
        let h = self.h;
        let next = blake2s::hash(&[&self.h, buf]);
        let n = self.k.as_mut().ok_or(Error::Forged)?.open(&h, buf)?;
        self.h = next;
        Ok(n)
    }

    fn split(mut self) -> (Cipher, Cipher, [u8; LEN]) {
        let (a, b) = blake2s::hkdf2(&self.ck, &[]);
        crate::wipe(&mut self.ck);
        (Cipher { key: a, n: 0 }, Cipher { key: b, n: 0 }, self.h)
    }
}

pub struct Transport {
    pub send: Cipher,
    pub receive: Cipher,
    pub hash: [u8; LEN],
}

impl Transport {
    pub fn seal(&mut self, buf: &mut [u8]) -> Result<(), Error> {
        self.send.seal(&[], buf)
    }

    pub fn open(&mut self, buf: &mut [u8]) -> Result<usize, Error> {
        self.receive.open(&[], buf)
    }
}

pub struct Initiator {
    sym: Symmetric,
    s: Secret,
    e: Secret,
}

impl Initiator {
    pub fn start(
        prologue: &[u8],
        s: &Keypair,
        rs: &Public,
        e: &mut Secret,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<(Initiator, usize), Error> {
        let mut e_local = *e;
        crate::wipe(e);
        let res = (|| {
            let len = FIRST + payload.len();
            if out.len() < len {
                return Err(Error::Length);
            }
            let mut sym = Symmetric::new(prologue);
            sym.mix_hash(rs);
            let e_pub = x25519::public(&e_local);
            out[..32].copy_from_slice(&e_pub);
            sym.mix_hash(&e_pub);
            let mut es = x25519::exchange(&e_local, rs)?;
            sym.mix_key(&mut es);
            out[32..64].copy_from_slice(&s.public);
            sym.encrypt_and_hash(&mut out[32..64 + TAG])?;
            let mut ss = x25519::exchange(&s.secret, rs)?;
            sym.mix_key(&mut ss);
            out[64 + TAG..len - TAG].copy_from_slice(payload);
            sym.encrypt_and_hash(&mut out[64 + TAG..len])?;
            Ok((Initiator { sym, s: s.secret, e: e_local }, len))
        })();
        crate::wipe(&mut e_local);
        res
    }

    pub fn finish(mut self, msg: &mut [u8]) -> Result<(Transport, usize), Error> {
        if msg.len() < SECOND {
            return Err(Error::Length);
        }
        let re: Public = msg[..32].try_into().map_err(|_| Error::Length)?;
        self.sym.mix_hash(&re);
        let mut ee = x25519::exchange(&self.e, &re)?;
        self.sym.mix_key(&mut ee);
        let mut se = x25519::exchange(&self.s, &re)?;
        self.sym.mix_key(&mut se);
        let n = self.sym.decrypt_and_hash(&mut msg[32..])?;
        msg.copy_within(32..32 + n, 0);
        let sym = core::mem::replace(&mut self.sym, Symmetric { ck: [0; LEN], h: [0; LEN], k: None });
        let (i2r, r2i, hash) = sym.split();
        Ok((Transport { send: i2r, receive: r2i, hash }, n))
    }
}

impl Drop for Initiator {
    fn drop(&mut self) {
        crate::wipe(&mut self.s);
        crate::wipe(&mut self.e);
    }
}

pub struct Responder {
    sym: Symmetric,
    re: Public,
    rs: Public,
}

impl Responder {
    pub fn read(prologue: &[u8], s: &Keypair, msg: &mut [u8]) -> Result<(Responder, usize), Error> {
        if msg.len() < FIRST {
            return Err(Error::Length);
        }
        let mut sym = Symmetric::new(prologue);
        sym.mix_hash(&s.public);
        let re: Public = msg[..32].try_into().map_err(|_| Error::Length)?;
        sym.mix_hash(&re);
        let mut es = x25519::exchange(&s.secret, &re)?;
        sym.mix_key(&mut es);
        let k = sym.decrypt_and_hash(&mut msg[32..64 + TAG])?;
        debug_assert_eq!(k, 32);
        let rs: Public = msg[32..64].try_into().map_err(|_| Error::Length)?;
        let mut ss = x25519::exchange(&s.secret, &rs)?;
        sym.mix_key(&mut ss);
        let n = sym.decrypt_and_hash(&mut msg[64 + TAG..])?;
        msg.copy_within(64 + TAG..64 + TAG + n, 0);
        Ok((Responder { sym, re, rs }, n))
    }

    pub fn peer(&self) -> &Public {
        &self.rs
    }

    pub fn answer(mut self, e: &mut Secret, payload: &[u8], out: &mut [u8]) -> Result<(Transport, usize), Error> {
        let len = SECOND + payload.len();
        if out.len() < len {
            crate::wipe(e);
            return Err(Error::Length);
        }
        let e_pub = x25519::public(e);
        out[..32].copy_from_slice(&e_pub);
        self.sym.mix_hash(&e_pub);
        let ee = x25519::exchange(e, &self.re);
        let se = x25519::exchange(e, &self.rs);
        crate::wipe(e);
        let (mut ee, mut se) = match (ee, se) {
            (Ok(ee), Ok(se)) => (ee, se),
            (Ok(mut x), Err(l)) | (Err(l), Ok(mut x)) => {
                crate::wipe(&mut x);
                return Err(l.into());
            }
            (Err(l), Err(_)) => return Err(l.into()),
        };
        self.sym.mix_key(&mut ee);
        self.sym.mix_key(&mut se);
        out[32..len - TAG].copy_from_slice(payload);
        self.sym.encrypt_and_hash(&mut out[32..len])?;
        let (i2r, r2i, hash) = self.sym.split();
        Ok((Transport { send: r2i, receive: i2r, hash }, len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROLOGUE: &[u8] = b"test";

    fn keys(seed: u8) -> (Keypair, Public) {
        let k = Keypair::new(core::array::from_fn(|i| seed.wrapping_mul(31).wrapping_add(i as u8)));
        let p = k.public;
        (k, p)
    }

    fn eph(seed: u8) -> Secret {
        keys(seed).0.secret
    }

    #[test]
    fn initiator_start_wipes_the_callers_ephemeral_secret() {
        let (is, _) = keys(1);
        let (_, rp) = keys(2);
        for (out_len, peer) in [(FIRST, rp), (FIRST - 1, rp), (FIRST, [0u8; 32])] {
            let mut m1 = [0u8; 256];
            let mut e = eph(3);
            let _ = Initiator::start(PROLOGUE, &is, &peer, &mut e, b"", &mut m1[..out_len]);
            assert_eq!(e, [0; 32], "start into {out_len} bytes left the ephemeral secret");
        }
    }

    #[test]
    fn the_answer_wipes_the_callers_ephemeral_secret() {
        for out_len in [SECOND, SECOND - 1] {
            let (is, _) = keys(1);
            let (rs, rp) = keys(2);
            let mut m1 = [0u8; 256];
            let (_, n1) = Initiator::start(PROLOGUE, &is, &rp, &mut eph(3), b"", &mut m1).unwrap();
            let (resp, _) = Responder::read(PROLOGUE, &rs, &mut m1[..n1]).unwrap();
            let mut e = eph(4);
            let _ = resp.answer(&mut e, b"", &mut [0u8; 256][..out_len]);
            assert_eq!(e, [0; 32], "an answer into {out_len} bytes left the ephemeral secret");
        }
    }

    fn handshake() -> (Transport, Transport) {
        let (is, _) = keys(1);
        let (rs, rp) = keys(2);
        let mut m1 = [0u8; 256];
        let (init, n1) = Initiator::start(PROLOGUE, &is, &rp, &mut eph(3), b"hello", &mut m1).unwrap();
        let (resp, p) = Responder::read(PROLOGUE, &rs, &mut m1[..n1]).unwrap();
        assert_eq!(&m1[..p], b"hello");
        assert_eq!(resp.peer(), &keys(1).1);
        let mut m2 = [0u8; 256];
        let (rt, n2) = resp.answer(&mut eph(4), b"hi", &mut m2).unwrap();
        let (it, p) = init.finish(&mut m2[..n2]).unwrap();
        assert_eq!(&m2[..p], b"hi");
        assert_eq!(it.hash, rt.hash);
        (it, rt)
    }

    #[test]
    fn both_sides_agree_and_talk() {
        let (mut i, mut r) = handshake();
        for round in 0..5u8 {
            let mut b = [round; 40 + TAG];
            i.seal(&mut b).unwrap();
            assert_eq!(r.open(&mut b), Ok(40));
            assert_eq!(b[..40], [round; 40]);
            let mut b = [round ^ 0xff; 7 + TAG];
            r.seal(&mut b).unwrap();
            assert_eq!(i.open(&mut b), Ok(7));
        }
    }

    #[test]
    fn a_message_out_of_order_or_repeated_is_refused() {
        let (mut i, mut r) = handshake();
        let mut a = [1u8; 8 + TAG];
        let mut b = [2u8; 8 + TAG];
        i.seal(&mut a).unwrap();
        i.seal(&mut b).unwrap();
        let mut b2 = b;
        assert_eq!(r.open(&mut b2), Err(Error::Forged));
        let (mut i, mut r) = handshake();
        let mut a = [1u8; 8 + TAG];
        i.seal(&mut a).unwrap();
        let mut again = a;
        assert_eq!(r.open(&mut a), Ok(8));
        assert_eq!(r.open(&mut again), Err(Error::Forged));
    }

    #[test]
    fn the_wrong_machine_key_fails_the_first_message() {
        let (is, _) = keys(1);
        let (_, rp) = keys(2);
        let (other, _) = keys(9);
        let mut m1 = [0u8; 128];
        let (_, n1) = Initiator::start(PROLOGUE, &is, &rp, &mut eph(3), b"", &mut m1).unwrap();
        assert!(matches!(Responder::read(PROLOGUE, &other, &mut m1[..n1]), Err(Error::Forged)));
    }

    #[test]
    fn a_different_prologue_fails() {
        let (is, _) = keys(1);
        let (rs, rp) = keys(2);
        let mut m1 = [0u8; 128];
        let (_, n1) = Initiator::start(b"one", &is, &rp, &mut eph(3), b"", &mut m1).unwrap();
        assert!(matches!(Responder::read(b"two", &rs, &mut m1[..n1]), Err(Error::Forged)));
    }

    #[test]
    fn every_changed_byte_is_refused() {
        let (is, _) = keys(1);
        let (rs, rp) = keys(2);
        let mut m1 = [0u8; 128];
        let (init, n1) = Initiator::start(PROLOGUE, &is, &rp, &mut eph(3), b"x", &mut m1).unwrap();
        for k in 0..n1 {
            let mut m = m1;
            m[k] ^= 0x20;
            assert!(Responder::read(PROLOGUE, &rs, &mut m[..n1]).is_err(), "first message, byte {k}");
        }
        let (resp, _) = Responder::read(PROLOGUE, &rs, &mut { m1 }[..n1]).unwrap();
        let mut m2 = [0u8; 128];
        let (_, n2) = resp.answer(&mut eph(4), b"y", &mut m2).unwrap();
        drop(init);
        for k in 0..n2 {
            let mut m = m2;
            m[k] ^= 0x20;
            let mut fresh = [0u8; 128];
            let (init, _) = Initiator::start(PROLOGUE, &is, &rp, &mut eph(3), b"x", &mut fresh).unwrap();
            assert!(init.finish(&mut m[..n2]).is_err(), "second message, byte {k}");
        }
        for short in 0..FIRST {
            assert!(matches!(Responder::read(PROLOGUE, &rs, &mut { m1 }[..short]), Err(Error::Length)));
        }
    }

    #[test]
    fn the_chaining_key_is_zeroed_when_the_handshake_state_goes() {
        let mut s = Symmetric::new(PROLOGUE);
        let mut ikm = [7; 32];
        s.mix_key(&mut ikm);
        assert_eq!(ikm, [0; 32], "mix_key wipes the DH secret in place");
        assert!(s.ck.iter().any(|b| *b != 0) && s.k.is_some());
        s.forget();
        assert!(s.ck.iter().all(|b| *b == 0) && s.k.is_none());
    }

    #[test]
    fn a_replayed_first_message_gives_the_replayer_nothing() {
        let (is, _) = keys(1);
        let (rs, rp) = keys(2);
        let mut m1 = [0u8; 128];
        let (_, n1) = Initiator::start(PROLOGUE, &is, &rp, &mut eph(3), b"", &mut m1).unwrap();
        let (r1, _) = Responder::read(PROLOGUE, &rs, &mut { m1 }[..n1]).unwrap();
        let (r2, _) = Responder::read(PROLOGUE, &rs, &mut { m1 }[..n1]).unwrap();
        let (t1, _) = r1.answer(&mut eph(4), b"", &mut [0u8; 64]).unwrap();
        let (t2, _) = r2.answer(&mut eph(5), b"", &mut [0u8; 64]).unwrap();
        assert_ne!(t1.hash, t2.hash);
    }

    #[test]
    fn cacophony_vector() {
        use crate::hex;
        fn h32(s: &str) -> [u8; 32] {
            hex(s)[..32].try_into().unwrap()
        }
        fn bytes(s: &str) -> ([u8; 256], usize) {
            (hex(s), s.len() / 2)
        }
        let prologue = &hex("4a6f686e2047616c74")[..9];
        let is = Keypair::new(h32("e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1"));
        let mut ie = h32("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a");
        let rs = Keypair::new(h32("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893"));
        let re = h32("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b");
        assert_eq!(rs.public, h32("31e0303fd6418d2f8c0e78b91f22e8caed0fbe48656dcf4767e4834f701b8f62"));
        let messages = [
            (
                "4c756477696720766f6e204d69736573",
                "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79440b03ddc7aac5123d06a1b23b71670e32e76c28239a7ca4ac8f784de7e44c1adbfc6e83fef7352a58d9d56157400c0a737b1d171ce368229c7b752ac25b8faf4eca690f6d896f543be02c996ab2b86b76",
            ),
            (
                "4d757272617920526f746862617264",
                "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843d9b5a8927f0ac9655ef76833bc7e5561f42e691ac8404efd6fbd6308b6a27c",
            ),
            ("462e20412e20486179656b", "2c256ed08fcd08c2980f954ee4beaccb61c9581340f5dd2fd1cf3b"),
            ("4361726c204d656e676572", "d6033f70eee20945c7c9dba304e397ee3b284ff5e00fd9efb095d3"),
            ("4a65616e2d426170746973746520536179", "a9c068ca5d8babf72560652d8e851adbfac35c8a66e810d560863173e96adf4cfe"),
            ("457567656e2042f6686d20766f6e2042617765726b", "2a09d8f459e5927e40fdd2eddc99bdafb04e13a26f145cb5cfe9e6ba34c94331ebc17d5156"),
        ];
        let (p, pn) = bytes(messages[0].0);
        let (c, cn) = bytes(messages[0].1);
        let mut out = [0u8; 256];
        let (init, n) = Initiator::start(prologue, &is, &rs.public, &mut ie, &p[..pn], &mut out).unwrap();
        assert_eq!(out[..n], c[..cn], "first message");
        let (resp, k) = Responder::read(prologue, &rs, &mut out[..n]).unwrap();
        assert_eq!(out[..k], p[..pn]);
        assert_eq!(resp.peer(), &is.public);
        let (p, pn) = bytes(messages[1].0);
        let (c, cn) = bytes(messages[1].1);
        let (mut rt, n) = resp.answer(&mut re.clone(), &p[..pn], &mut out).unwrap();
        assert_eq!(out[..n], c[..cn], "second message");
        let (mut it, k) = init.finish(&mut out[..n]).unwrap();
        assert_eq!(out[..k], p[..pn]);
        assert_eq!(it.hash, h32("48f3cb8bc9319da4ba1e9933991b1c4ed4034f1f126a76d3a1fbcfd7f94248d4"));
        assert_eq!(rt.hash, it.hash);
        for (m, (payload, cipher)) in messages.iter().enumerate().skip(2) {
            let (p, pn) = bytes(payload);
            let (c, cn) = bytes(cipher);
            let (from, to) = if m % 2 == 0 { (&mut it, &mut rt) } else { (&mut rt, &mut it) };
            let mut b = [0u8; 256];
            b[..pn].copy_from_slice(&p[..pn]);
            from.seal(&mut b[..pn + TAG]).unwrap();
            assert_eq!(b[..cn], c[..cn], "message {m}");
            assert_eq!(to.open(&mut b[..cn]), Ok(pn));
            assert_eq!(b[..pn], p[..pn]);
        }
    }

    #[test]
    fn a_low_order_ephemeral_is_refused() {
        let (rs, _) = keys(2);
        let mut m = [0u8; FIRST];
        assert!(matches!(Responder::read(PROLOGUE, &rs, &mut m), Err(Error::LowOrder)));
    }
}
