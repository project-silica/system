//! The volume's key, as the engine reaches it: in `fskey`, a process of
//! its own whose address space is isolated (`silica.fs.Seal`). Blocks are
//! sealed and opened in a page this service lends it; nothing here ever
//! holds the key.

use core::sync::atomic::{AtomicBool, Ordering};

use silica_fs::{BLOCK, Error, FETCH_MOST, Keeper, Ptr, SLOTS, Slot};
use silica_idl_rt::CallError;
use silica_protocols::fs::seal::{self, Error as SealError};
use silica_rt::alloc::boxed::Box;
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_rt::mem::Memory;
use silica_rt::sys::{self, Cap, Rights};
use silica_rt::{println, slots};

/// The key holder's endpoint.
pub const SEAL: Cap = Cap(slots::FIRST_GRANT + 3);

/// Room for the most blocks a file is read in at once.
const PAGES_BITS: u8 = (FETCH_MOST as usize * BLOCK).trailing_zeros() as u8;

/// The key holder said the machine has no key to seal a volume to.
pub static NO_KEY: AtomicBool = AtomicBool::new(false);

pub type Client = seal::Client<Channel, Handle>;

pub fn client() -> Client {
    seal::Client::from(Channel::new(SEAL))
}

/// The key holder failed in a way no block explains (it was started
/// again, holding no key): this service starts again too, and mounts the
/// volume afresh. Nothing that `sync` returned for is lost.
fn lost(why: CallError<SealError>) -> ! {
    println!("ERROR: fsd: the volume's key holder failed ({why:?}); starting again");
    silica_rt::exit(1)
}

pub struct Remote {
    client: Client,
    /// Where blocks are sealed and opened, lent to the key holder: room for
    /// as many as are opened at once.
    page: Memory,
    names: [u8; 32],
    /// A recovery key to open the volume with, instead of the machine's.
    recovery: Option<[u8; 32]>,
}

impl Remote {
    pub fn new(recovery: Option<&[u8; 32]>) -> Result<Remote, &'static str> {
        let page = Memory::new(PAGES_BITS).map_err(|_| "no memory for the pages the volume's key holder works in")?;
        let mut client = client();
        let slot = free_slot().ok_or("no free slot")?;
        if sys::cap_derive(slots::SPACE, slot, page.frame(), Rights(Rights::READ.0 | Rights::WRITE.0), 0).is_err() {
            release_slot(slot);
            return Err("the pages for the volume's key holder cannot be lent");
        }
        client.attach(Handle::new(Cap(slot))).map_err(|_| "the volume's key holder does not answer")?;
        Ok(Remote { client, page, names: [0; 32], recovery: recovery.copied() })
    }

    /// A new volume key for the new volume `uuid`: the slot that opens it
    /// on this machine.
    pub fn create(&mut self, uuid: &[u8; 16]) -> Result<Slot, SealError> {
        let r = self.client.create(uuid).map_err(|e| match e {
            CallError::Error(e) => e,
            e => lost(e),
        })?;
        self.names.copy_from_slice(r.names);
        Slot::decode(r.slot).ok_or(SealError::Invalid)
    }

    /// Copy `ad` and `text` into the page: their lengths.
    fn lend(&self, ad: &[u8], text: &[u8]) -> (u32, u32) {
        let page = self.page.shared();
        page.write_bytes(0, ad);
        page.write_bytes(ad.len(), text);
        (ad.len() as u32, text.len() as u32)
    }
}

impl Drop for Remote {
    fn drop(&mut self) {
        if let Some(key) = self.recovery.as_mut() {
            silica_crypto::wipe(key);
        }
    }
}

impl Keeper for Remote {
    fn unlock(&mut self, uuid: &[u8; 16], slots: &[Slot; SLOTS]) -> Result<bool, Error> {
        let mut bytes = [0u8; SLOTS * Slot::LEN];
        for (i, s) in slots.iter().enumerate() {
            s.encode(&mut bytes[i * Slot::LEN..]);
        }
        let recovery: &[u8] = self.recovery.as_ref().map_or(&[], |k| &k[..]);
        match self.client.unlock(uuid, &bytes, recovery) {
            Ok(r) => {
                self.names.copy_from_slice(r.names);
                Ok(true)
            }
            Err(CallError::Error(SealError::WrongKey)) => Ok(false),
            Err(CallError::Error(SealError::NoKey)) => {
                NO_KEY.store(true, Ordering::Relaxed);
                Ok(false)
            }
            Err(e) => lost(e),
        }
    }

    fn seal(&mut self, addr: u64, txg: u64, ad: &[u8], text: &mut [u8]) -> Result<[u8; 16], Error> {
        let (a, n) = self.lend(ad, text);
        let tag = match self.client.seal(addr, txg, a, n) {
            Ok(r) => r.tag.try_into().map_err(|_| Error::Io)?,
            Err(e) => lost(e),
        };
        // What goes to the disk is what came back sealed, or nothing: a
        // page the holder did not seal (one it reads as zeros, its
        // mapping gone) still holds the clear bytes, and they would be
        // written as they are.
        let mut clear = [0u8; 32];
        let n = text.len().min(clear.len());
        clear[..n].copy_from_slice(&text[..n]);
        self.page.shared().read_bytes(ad.len(), text);
        if n == clear.len() && text[..n] == clear {
            silica_crypto::wipe(&mut clear);
            println!("ERROR: fsd: the volume's key holder left a block unsealed; starting again");
            silica_rt::exit(1);
        }
        silica_crypto::wipe(&mut clear);
        Ok(tag)
    }

    fn open(&mut self, ptr: &Ptr, ad: &[u8], text: &mut [u8]) -> Result<(), Error> {
        let (a, n) = self.lend(ad, text);
        match self.client.open(ptr.addr, ptr.txg, &ptr.tag, a, n) {
            Ok(_) => {}
            Err(CallError::Error(SealError::Corrupt)) => return Err(Error::Corrupt),
            Err(e) => lost(e),
        }
        self.page.shared().read_bytes(ad.len(), text);
        Ok(())
    }

    fn open_many(&mut self, ptrs: &[Ptr], texts: &mut [Box<[u8; BLOCK]>]) -> Result<(), Error> {
        let page = self.page.shared();
        for (ptrs, texts) in ptrs.chunks(FETCH_MOST as usize).zip(texts.chunks_mut(FETCH_MOST as usize)) {
            let mut blocks = [0u8; FETCH_MOST as usize * Ptr::LEN];
            for (i, (ptr, text)) in ptrs.iter().zip(texts.iter()).enumerate() {
                ptr.encode(&mut blocks[i * Ptr::LEN..][..Ptr::LEN]);
                page.write_bytes(i * BLOCK, &text[..]);
            }
            match self.client.open_blocks(&blocks[..ptrs.len() * Ptr::LEN]) {
                Ok(_) => {}
                Err(CallError::Error(SealError::Corrupt)) => return Err(Error::Corrupt),
                Err(e) => lost(e),
            }
            for (i, text) in texts.iter_mut().enumerate() {
                page.read_bytes(i * BLOCK, &mut text[..]);
            }
        }
        Ok(())
    }

    fn names(&mut self) -> Result<[u8; 32], Error> {
        Ok(self.names)
    }
}
