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

use silica_crypto::{aead, blake2s};

use crate::{BLOCK, Error};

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

/// The keys a mounted volume works with, each derived from the volume key
/// for one purpose. Wiped when dropped.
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
    pub fn seal(&self, addr: u64, txg: u64, _ad: &[u8], _text: &mut [u8]) -> Ptr {
        Ptr { addr, txg, tag: [0; 16] }
    }

    #[cfg(fuzzing)]
    pub fn open(&self, _ptr: &Ptr, _ad: &[u8], _text: &mut [u8]) -> Result<(), Error> {
        Ok(())
    }

    /// Seal `text` in place as the block at `addr` written in `txg`.
    #[cfg(not(fuzzing))]
    pub fn seal(&self, addr: u64, txg: u64, ad: &[u8], text: &mut [u8]) -> Ptr {
        #[cfg(test)]
        nonces::once(&self.block, addr, txg, ad, text);
        debug_assert!(addr < LIMIT && txg < LIMIT);
        Ptr { addr, txg, tag: aead::seal_detached(&self.block, &nonce(addr, txg), ad, text) }
    }

    /// Open in place what `ptr` points at; anything else is
    /// [`Error::Corrupt`] and `text` is left as it came.
    #[cfg(not(fuzzing))]
    pub fn open(&self, ptr: &Ptr, ad: &[u8], text: &mut [u8]) -> Result<(), Error> {
        aead::open_detached(&self.block, &nonce(ptr.addr, ptr.txg), ad, text, &ptr.tag).map_err(|_| Error::Corrupt)
    }

    /// Where the entry `name` of directory `dir` sorts. Keyed, so a program
    /// that chooses names cannot choose where they land (many names in one
    /// place would make that directory slow for everyone).
    pub fn name_hash(&self, dir: u64, name: &[u8]) -> u64 {
        let h = blake2s::hash(&[&self.name, &dir.to_le_bytes(), name]);
        u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]])
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        silica_crypto::wipe(&mut self.block);
        silica_crypto::wipe(&mut self.name);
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

/// A device the volume lies on, with the keys to read and write it.
pub struct Dev<D> {
    pub disk: D,
    pub keys: Keys,
    pub total: u64,
}

impl<D: crate::Disk> Dev<D> {
    /// Read and open the block `ptr` points at.
    pub fn read(&mut self, ptr: &Ptr) -> Result<alloc::boxed::Box<[u8; BLOCK]>, Error> {
        if ptr.addr == 0 || ptr.addr >= self.total {
            return Err(Error::Corrupt);
        }
        let mut buf = crate::zeroed();
        self.disk.read(ptr.addr, &mut buf)?;
        self.keys.open(ptr, &[], &mut buf[..])?;
        Ok(buf)
    }

    /// Seal `buf` in place and write it at `addr`.
    pub fn write(&mut self, addr: u64, txg: u64, buf: &mut [u8; BLOCK]) -> Result<Ptr, Error> {
        let ptr = self.keys.seal(addr, txg, &[], &mut buf[..]);
        self.disk.write(addr, buf)?;
        Ok(ptr)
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
