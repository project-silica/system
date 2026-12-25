use silica_crypto::{aead, blake2s, siphash};

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::sb::{SLOTS, Slot};
use crate::{Access, BLOCK, Error};

pub const LIMIT: u64 = 1 << 48;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Ptr {
    pub addr: u64,
    pub txg: u64,
    pub tag: [u8; 16],
}

impl Ptr {
    pub const LEN: usize = 28;
    pub const NULL: Ptr = Ptr { addr: 0, txg: 0, tag: [0; 16] };

    pub fn is_null(&self) -> bool {
        self.addr == 0
    }

    pub fn encode(&self, out: &mut [u8]) {
        out[..6].copy_from_slice(&self.addr.to_le_bytes()[..6]);
        out[6..12].copy_from_slice(&self.txg.to_le_bytes()[..6]);
        out[12..28].copy_from_slice(&self.tag);
    }

    pub fn decode(b: &[u8]) -> Ptr {
        let six = |at: usize| {
            let mut w = [0u8; 8];
            w[..6].copy_from_slice(&b[at..at + 6]);
            u64::from_le_bytes(w)
        };
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&b[12..28]);
        Ptr { addr: six(0), txg: six(6), tag }
    }
}

fn nonce(addr: u64, txg: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..6].copy_from_slice(&addr.to_le_bytes()[..6]);
    n[6..].copy_from_slice(&txg.to_le_bytes()[..6]);
    n
}

pub struct Keys {
    block: [u8; 32],
    name: [u8; 32],
}

impl Keys {
    pub fn derive(volume: &[u8; 32]) -> Keys {
        Keys { block: blake2s::hmac(volume, &[b"silicafs 2 block"]), name: blake2s::hmac(volume, &[b"silicafs 2 name"]) }
    }

    #[cfg(fuzzing)]
    pub fn seal(&self, _addr: u64, _txg: u64, _ad: &[u8], _text: &mut [u8]) -> [u8; 16] {
        [0; 16]
    }

    #[cfg(fuzzing)]
    pub fn open(&self, _ptr: &Ptr, _ad: &[u8], _text: &mut [u8]) -> Result<(), Error> {
        Ok(())
    }

    #[cfg(not(fuzzing))]
    pub fn seal(&self, addr: u64, txg: u64, ad: &[u8], text: &mut [u8]) -> [u8; 16] {
        #[cfg(test)]
        nonces::once(&self.block, addr, txg, ad, text);
        debug_assert!(addr < LIMIT && txg < LIMIT);
        aead::seal_detached(&self.block, &nonce(addr, txg), ad, text)
    }

    #[cfg(not(fuzzing))]
    pub fn open(&self, ptr: &Ptr, ad: &[u8], text: &mut [u8]) -> Result<(), Error> {
        aead::open_detached(&self.block, &nonce(ptr.addr, ptr.txg), ad, text, &ptr.tag).map_err(|_| Error::Corrupt)
    }

    pub fn names(&self) -> [u8; 32] {
        self.name
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        silica_crypto::wipe(&mut self.block);
        silica_crypto::wipe(&mut self.name);
    }
}

pub fn name_hash(key: &[u8; 32], version: u32, dir: u64, name: &[u8]) -> u64 {
    if version == 2 {
        let h = blake2s::hash(&[key, &dir.to_le_bytes(), name]);
        return u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]);
    }
    let key: &[u8; 16] = key[..16].try_into().unwrap_or(&[0; 16]);
    siphash::siphash24_prefixed(key, dir, name)
}

pub trait Keeper {
    fn unlock(&mut self, uuid: &[u8; 16], slots: &[Slot; SLOTS]) -> Result<bool, Error>;
    fn seal(&mut self, addr: u64, txg: u64, ad: &[u8], text: &mut [u8]) -> Result<[u8; 16], Error>;
    fn open(&mut self, ptr: &Ptr, ad: &[u8], text: &mut [u8]) -> Result<(), Error>;
    fn open_many(&mut self, ptrs: &[Ptr], texts: &mut [Box<[u8; BLOCK]>]) -> Result<(), Error> {
        ptrs.iter().zip(texts).try_for_each(|(ptr, text)| self.open(ptr, &[], &mut text[..]))
    }
    fn names(&mut self) -> Result<[u8; 32], Error>;
    fn slot(&mut self, _uuid: &[u8; 16], _access: &Access) -> Result<Slot, Error> {
        Err(Error::Invalid)
    }
}

struct Kek([u8; 32]);

impl Drop for Kek {
    fn drop(&mut self) {
        silica_crypto::wipe(&mut self.0);
    }
}

pub struct Local {
    keys: Option<Keys>,
    volume: Option<Kek>,
    opens: Option<Kek>,
}

impl Local {
    pub fn new(access: &Access) -> Local {
        let opens = match access {
            Access::Clear => None,
            Access::Kek(kek, _) => Some(Kek(**kek)),
        };
        Local { keys: None, volume: None, opens }
    }

    pub fn with_key(volume: &[u8; 32], access: &Access) -> Local {
        let mut local = Local::new(access);
        local.set(volume);
        local
    }

    fn set(&mut self, volume: &[u8; 32]) {
        self.keys = Some(Keys::derive(volume));
        self.volume = Some(Kek(*volume));
    }

    fn keys(&self) -> Result<&Keys, Error> {
        self.keys.as_ref().ok_or(Error::Locked)
    }
}

impl Keeper for Local {
    fn unlock(&mut self, uuid: &[u8; 16], slots: &[Slot; SLOTS]) -> Result<bool, Error> {
        let found = slots.iter().find_map(|slot| match (slot, &self.opens) {
            (Slot::Clear(key), None) => Some(*key),
            (Slot::Wrapped(nonce, wrapped), Some(kek)) => unwrap(&kek.0, nonce, uuid, wrapped),
            _ => None,
        });
        let Some(mut volume) = found else { return Ok(false) };
        self.set(&volume);
        silica_crypto::wipe(&mut volume);
        Ok(true)
    }

    fn seal(&mut self, addr: u64, txg: u64, ad: &[u8], text: &mut [u8]) -> Result<[u8; 16], Error> {
        Ok(self.keys()?.seal(addr, txg, ad, text))
    }

    fn open(&mut self, ptr: &Ptr, ad: &[u8], text: &mut [u8]) -> Result<(), Error> {
        self.keys()?.open(ptr, ad, text)
    }

    fn names(&mut self) -> Result<[u8; 32], Error> {
        Ok(self.keys()?.names())
    }

    fn slot(&mut self, uuid: &[u8; 16], access: &Access) -> Result<Slot, Error> {
        let volume = &self.volume.as_ref().ok_or(Error::Locked)?.0;
        Ok(match access {
            Access::Clear => Slot::Clear(*volume),
            Access::Kek(kek, nonce) => Slot::Wrapped(*nonce, wrap(kek, nonce, uuid, volume)),
        })
    }
}
pub fn wrap(kek: &[u8; 32], nonce: &[u8; 12], uuid: &[u8; 16], volume: &[u8; 32]) -> [u8; 48] {
    let mut out = [0u8; 48];
    out[..32].copy_from_slice(volume);
    aead::seal(kek, nonce, uuid, &mut out);
    out
}

pub fn unwrap(kek: &[u8; 32], nonce: &[u8; 12], uuid: &[u8; 16], wrapped: &[u8; 48]) -> Option<[u8; 32]> {
    let mut buf = *wrapped;
    aead::open(kek, nonce, uuid, &mut buf).ok()?;
    let mut key = [0u8; 32];
    key.copy_from_slice(&buf[..32]);
    silica_crypto::wipe(&mut buf);
    Some(key)
}

pub struct Dev<D> {
    pub disk: D,
    pub keeper: Box<dyn Keeper>,
    pub names: [u8; 32],
    pub version: u32,
    pub total: u64,
}

impl<D: crate::Disk> Dev<D> {
    pub fn read(&mut self, ptr: &Ptr) -> Result<Box<[u8; BLOCK]>, Error> {
        if ptr.addr == 0 || ptr.addr >= self.total {
            return Err(Error::Corrupt);
        }
        let mut buf = crate::zeroed();
        self.disk.read(ptr.addr, &mut buf)?;
        self.keeper.open(ptr, &[], &mut buf[..])?;
        Ok(buf)
    }

    pub fn read_many(&mut self, ptrs: &[Ptr]) -> Result<Vec<Box<[u8; BLOCK]>>, Error> {
        if ptrs.iter().any(|ptr| ptr.addr == 0 || ptr.addr >= self.total) {
            return Err(Error::Corrupt);
        }
        let blocks: Vec<u64> = ptrs.iter().map(|ptr| ptr.addr).collect();
        let mut texts: Vec<_> = ptrs.iter().map(|_| crate::zeroed()).collect();
        self.disk.read_many(&blocks, &mut texts)?;
        self.keeper.open_many(ptrs, &mut texts)?;
        Ok(texts)
    }

    pub fn write(&mut self, addr: u64, txg: u64, buf: &mut [u8; BLOCK]) -> Result<Ptr, Error> {
        let tag = self.keeper.seal(addr, txg, &[], &mut buf[..])?;
        self.disk.write(addr, buf)?;
        Ok(Ptr { addr, txg, tag })
    }
}

#[cfg(test)]
pub mod nonces {
    extern crate std;
    use std::cell::RefCell;
    use std::collections::HashMap;

    type Seen = HashMap<([u8; 32], u64, u64), ([u8; 32], usize)>;

    std::thread_local! {
        static MAIN: RefCell<(Seen, usize)> = RefCell::new((HashMap::new(), 0));
        static BRANCH: RefCell<Option<(usize, Seen)>> = const { RefCell::new(None) };
        static OFF: RefCell<bool> = const { RefCell::new(false) };
    }

    pub fn reset() {
        MAIN.with(|m| *m.borrow_mut() = (HashMap::new(), 0));
        branch(None);
    }

    pub fn seals() -> usize {
        MAIN.with(|m| m.borrow().1)
    }

    pub fn branch(upto: Option<usize>) {
        BRANCH.with(|b| *b.borrow_mut() = upto.map(|n| (n, HashMap::new())));
    }

    pub fn off() {
        OFF.with(|o| *o.borrow_mut() = true);
    }

    pub fn once(key: &[u8; 32], addr: u64, txg: u64, ad: &[u8], text: &[u8]) {
        if OFF.with(|o| *o.borrow()) {
            return;
        }
        let digest = silica_crypto::blake2s::hash(&[ad, text]);
        let at = (*key, addr, txg);
        let clash = |was: Option<&([u8; 32], usize)>, upto: usize| was.is_some_and(|(d, n)| *n < upto && *d != digest);
        let bad = BRANCH.with(|b| match b.borrow_mut().as_mut() {
            Some((upto, seen)) => MAIN.with(|m| clash(m.borrow().0.get(&at), *upto)) || clash(seen.insert(at, (digest, 0)).as_ref(), 1),
            None => MAIN.with(|m| {
                let mut m = m.borrow_mut();
                let n = m.1;
                m.1 += 1;
                clash(m.0.insert(at, (digest, n)).as_ref(), n)
            }),
        });
        assert!(!bad, "block {addr} sealed twice in transaction {txg} with different contents");
    }
}
