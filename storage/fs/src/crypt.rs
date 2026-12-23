//! What the volume key does: every block is sealed with ChaCha20-Poly1305
//! under a nonce no other write shares, and its tag is kept by whatever
//! points at it.
//!
//! The nonce of a block is where it lies and the transaction that wrote it
//! (48 bits each). A block address is written at most once in a transaction
//! (a freed block is not handed out again before the transaction that freed
//! it is durable), and a transaction number is never used by two sessions
//! (`Fs::start_writing` moves past whatever a crashed session may have
//! used before anything else is written), so no two writes share a nonce
//! unless they are the same bytes.

use silica_crypto::{aead, blake2s, siphash};

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::sb::{SLOTS, Slot};
use crate::{Access, BLOCK, Error};

/// Most blocks a volume can have, and the most transactions it can commit:
/// both are 48 bits of the nonce.
pub const LIMIT: u64 = 1 << 48;

/// Where a block lies, the transaction that wrote it, and its tag: all it
/// takes to read it and know it is the block that was written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Ptr {
    pub addr: u64,
    pub txg: u64,
    pub tag: [u8; 16],
}

impl Ptr {
    /// Bytes of an encoded pointer.
    pub const LEN: usize = 28;
    /// Points at nothing: block 0 holds a superblock, never anything
    /// pointed at.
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

/// The keys a volume key is made into, each for one purpose. Wiped when
/// dropped.
pub struct Keys {
    block: [u8; 32],
    name: [u8; 32],
}

impl Keys {
    pub fn derive(volume: &[u8; 32]) -> Keys {
        Keys { block: blake2s::hmac(volume, &[b"silicafs 2 block"]), name: blake2s::hmac(volume, &[b"silicafs 2 name"]) }
    }

    /// Under a fuzzer nothing is sealed and everything opens: the fuzzer's
    /// bytes reach every decoder as blocks that passed their tag, which
    /// is what someone who has the key (or a volume whose key is in the
    /// clear) can make them. `cfg(fuzzing)` is set by `cargo fuzz` alone.
    #[cfg(fuzzing)]
    pub fn seal(&self, _addr: u64, _txg: u64, _ad: &[u8], _text: &mut [u8]) -> [u8; 16] {
        [0; 16]
    }

    #[cfg(fuzzing)]
    pub fn open(&self, _ptr: &Ptr, _ad: &[u8], _text: &mut [u8]) -> Result<(), Error> {
        Ok(())
    }

    /// Seal `text` in place as the block at `addr` written in `txg`: its
    /// tag.
    #[cfg(not(fuzzing))]
    pub fn seal(&self, addr: u64, txg: u64, ad: &[u8], text: &mut [u8]) -> [u8; 16] {
        #[cfg(test)]
        nonces::once(&self.block, addr, txg, ad, text);
        debug_assert!(addr < LIMIT && txg < LIMIT);
        aead::seal_detached(&self.block, &nonce(addr, txg), ad, text)
    }

    /// Open in place what `ptr` points at; anything else is
    /// [`Error::Corrupt`] and `text` is left as it came.
    #[cfg(not(fuzzing))]
    pub fn open(&self, ptr: &Ptr, ad: &[u8], text: &mut [u8]) -> Result<(), Error> {
        aead::open_detached(&self.block, &nonce(ptr.addr, ptr.txg), ad, text, &ptr.tag).map_err(|_| Error::Corrupt)
    }

    /// The key entries are placed by ([`name_hash`]).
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

/// Where the entry `name` of directory `dir` sorts, under the volume's
/// key for that ([`Keys::names`]). Keyed, so a program that chooses names
/// cannot choose where they land (many names in one place would make that
/// directory slow for everyone): SipHash-2-4, the function made for that,
/// under the key's first 16 bytes, of the directory's number and the name
/// (since version 3: BLAKE2s, under the whole key, of the same, cost six
/// times as much, and every operation on a name hashes it; a volume of
/// version 2 keeps it).
pub fn name_hash(key: &[u8; 32], version: u32, dir: u64, name: &[u8]) -> u64 {
    if version == 2 {
        let h = blake2s::hash(&[key, &dir.to_le_bytes(), name]);
        return u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]);
    }
    let key: &[u8; 16] = key[..16].try_into().unwrap_or(&[0; 16]);
    siphash::siphash24_prefixed(key, dir, name)
}

/// What holds a volume's key: everything done with the key is done
/// through this, so it can live where the rest of the volume's work does
/// not. [`Local`] holds it in the engine's own memory; the machine's
/// filesystem service has a process of its own hold it (`fskey`), whose
/// address space is isolated, while the service's own, which every
/// program's calls enter, is not.
///
/// An error other than [`Error::Corrupt`] from [`Keeper::seal`] or
/// [`Keeper::open`] is the keeper's failure, not the block's, and is
/// treated as the device's.
pub trait Keeper {
    /// Take the volume key out of the first of `slots` this keeper opens:
    /// false when none does. What follows a `true` uses that key.
    fn unlock(&mut self, uuid: &[u8; 16], slots: &[Slot; SLOTS]) -> Result<bool, Error>;
    /// Seal `text` in place as the block at `addr` written in `txg`,
    /// binding `ad` to it: its tag.
    fn seal(&mut self, addr: u64, txg: u64, ad: &[u8], text: &mut [u8]) -> Result<[u8; 16], Error>;
    /// Open in place what `ptr` points at, with `ad` bound to it; anything
    /// else is [`Error::Corrupt`] and `text` is left as it came.
    fn open(&mut self, ptr: &Ptr, ad: &[u8], text: &mut [u8]) -> Result<(), Error>;
    /// Open in place what each of `ptrs` points at, nothing else bound to
    /// any: all of them, or an error, and then `texts` are of no use.
    fn open_many(&mut self, ptrs: &[Ptr], texts: &mut [Box<[u8; BLOCK]>]) -> Result<(), Error> {
        ptrs.iter().zip(texts).try_for_each(|(ptr, text)| self.open(ptr, &[], &mut text[..]))
    }
    /// The key entries are placed by ([`Keys::names`]).
    fn names(&mut self) -> Result<[u8; 32], Error>;
    /// A slot whoever `access` names opens the volume `uuid` with
    /// ([`Error::Invalid`]: this keeper makes its slots another way).
    fn slot(&mut self, _uuid: &[u8; 16], _access: &Access) -> Result<Slot, Error> {
        Err(Error::Invalid)
    }
}

/// A key-encryption key, wiped when dropped.
struct Kek([u8; 32]);

impl Drop for Kek {
    fn drop(&mut self) {
        silica_crypto::wipe(&mut self.0);
    }
}

/// The volume key in the engine's own memory, opened with one
/// [`Access`].
pub struct Local {
    keys: Option<Keys>,
    volume: Option<Kek>,
    /// What opens a slot: a key-encryption key, or `None` for the clear
    /// slot.
    opens: Option<Kek>,
}

impl Local {
    /// A keeper that opens what `access` opens, holding no key yet.
    pub fn new(access: &Access) -> Local {
        let opens = match access {
            Access::Clear => None,
            Access::Kek(kek, _) => Some(Kek(**kek)),
        };
        Local { keys: None, volume: None, opens }
    }

    /// A keeper holding the volume key `volume` (a new volume's).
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
/// Wrap the volume key under a key-encryption key (what a TPM unseals, or
/// a recovery key): 32 bytes and their tag.
pub fn wrap(kek: &[u8; 32], nonce: &[u8; 12], uuid: &[u8; 16], volume: &[u8; 32]) -> [u8; 48] {
    let mut out = [0u8; 48];
    out[..32].copy_from_slice(volume);
    aead::seal(kek, nonce, uuid, &mut out);
    out
}

/// The volume key out of a slot `kek` wraps; `None` when it does not.
pub fn unwrap(kek: &[u8; 32], nonce: &[u8; 12], uuid: &[u8; 16], wrapped: &[u8; 48]) -> Option<[u8; 32]> {
    let mut buf = *wrapped;
    aead::open(kek, nonce, uuid, &mut buf).ok()?;
    let mut key = [0u8; 32];
    key.copy_from_slice(&buf[..32]);
    silica_crypto::wipe(&mut buf);
    Some(key)
}

/// A device the volume lies on, with the keeper of its key, and the key
/// its entries are placed by.
pub struct Dev<D> {
    pub disk: D,
    pub keeper: Box<dyn Keeper>,
    pub names: [u8; 32],
    /// The volume's format version (how its names are placed).
    pub version: u32,
    pub total: u64,
}

impl<D: crate::Disk> Dev<D> {
    /// Read and open the block `ptr` points at.
    pub fn read(&mut self, ptr: &Ptr) -> Result<Box<[u8; BLOCK]>, Error> {
        if ptr.addr == 0 || ptr.addr >= self.total {
            return Err(Error::Corrupt);
        }
        let mut buf = crate::zeroed();
        self.disk.read(ptr.addr, &mut buf)?;
        self.keeper.open(ptr, &[], &mut buf[..])?;
        Ok(buf)
    }

    /// Read and open the blocks `ptrs` point at: all of them, or an error
    /// that may be any one's.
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

    /// Seal `buf` in place and write it at `addr`.
    pub fn write(&mut self, addr: u64, txg: u64, buf: &mut [u8; BLOCK]) -> Result<Ptr, Error> {
        let tag = self.keeper.seal(addr, txg, &[], &mut buf[..])?;
        self.disk.write(addr, buf)?;
        Ok(Ptr { addr, txg, tag })
    }
}

/// The test of the rule this module rests on: under one key, a nonce seals
/// one plaintext, ever. Every seal a test thread makes is checked against
/// all it made before, across the crashes and mounts the test stages.
///
/// A test that cuts the power and carries on from there starts a branch:
/// the device's history up to the cut ([`branch`] with the count [`seals`]
/// gave then), and whatever is sealed after.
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

    /// A new device: nothing was sealed on it.
    pub fn reset() {
        MAIN.with(|m| *m.borrow_mut() = (HashMap::new(), 0));
        branch(None);
    }

    /// Seals made on the main line so far.
    pub fn seals() -> usize {
        MAIN.with(|m| m.borrow().1)
    }

    /// From here on, seals are checked against the first `upto` of the
    /// main line and each other; `None` returns to the main line.
    pub fn branch(upto: Option<usize>) {
        BRANCH.with(|b| *b.borrow_mut() = upto.map(|n| (n, HashMap::new())));
    }

    /// Stop checking, for a measurement.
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
