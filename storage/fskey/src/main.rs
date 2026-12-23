//! The key of the machine's volume, in a process of its own
//! (`silica.fs.Seal`, for the filesystem service alone).
//!
//! The volume key opens every block the volume ever wrote. The
//! filesystem service is the address space every program's calls enter:
//! isolated, it paid two predictor flushes a call; holding the key, it put
//! the key where attacks land most. So the key is here, in a process
//! that holds it and the machine's key it is wrapped under and nothing
//! else, isolated (`secrets`), and the filesystem service, not isolated,
//! asks it to seal and open the blocks it writes and reads, in a frame it
//! lends. A cached read or a lookup reaches no key at all.
//!
//! Which keys open the volume is decided here, not by the service: this
//! machine's (`key`, made from the machine's secret), a recovery key a
//! caller gives, or none when the image says the volume is to be in the
//! clear (`clear=1`). The service learns the key entries are placed by,
//! derived from the volume key for that alone.
//!
//! Started again, the process holds no key: the service's next call is
//! refused (`locked`) and the service starts again too, mounting the
//! volume afresh.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::boxed::Box;
use silica_fs::{Access, BLOCK, Error as FsError, Keeper, Local, Ptr, SLOTS, Slot};
use silica_idl_rt::{Caller, CapList};
use silica_protocols::fs::seal::{self, AttachReply, CreateReply, Error, OpenBlocksReply, OpenReply, SealReply, SlotReply, UnlockReply};
use silica_rt::ipc::Handle;
use silica_rt::mem::Lent;
use silica_rt::sys::{self, Cap, Rights};
use silica_rt::{ProcessInfo, slots};

silica_rt::main!(main);

/// Grants: the service's endpoint, then its key.
const ENDPOINT: Cap = Cap(slots::FIRST_GRANT);
const KEY: u64 = slots::FIRST_GRANT + 1;
/// The most transactions and blocks a volume has (`silica-fs`'s nonces).
const LIMIT: u64 = 1 << 48;

/// A key, wiped when dropped.
struct Secret([u8; 32]);

impl Drop for Secret {
    fn drop(&mut self) {
        silica_crypto::wipe(&mut self.0);
    }
}

struct Service {
    /// This machine's key, made from its secret (none on a machine
    /// without one).
    machine: Option<Secret>,
    /// The image says the volume is in the clear.
    clear: bool,
    /// The volume's key, once a slot was opened or a volume made.
    volume: Option<Local>,
    /// The frame the filesystem service lent, mapped; the capability it
    /// came in (deleted, the mapping would read zeros); its length.
    frame: Option<(Lent, Handle, usize)>,
    /// Where a block is sealed or opened: the frame is the service's, and
    /// changes under a reader.
    block: Box<[u8; BLOCK]>,
    /// The bytes of the last reply.
    out: [u8; Slot::LEN + 32],
}

impl Service {
    /// What opens this machine's slot, or makes one (with a nonce never
    /// used before).
    fn machine(&self, uuid: &[u8; 16], volume: &mut Local) -> Result<Slot, Error> {
        let mut nonce = [0u8; 12];
        silica_rt::random::fill(&mut nonce);
        let made = match (&self.machine, self.clear) {
            (_, true) => volume.slot(uuid, &Access::Clear),
            (Some(key), false) => volume.slot(uuid, &Access::Kek(&key.0, nonce)),
            (None, false) => return Err(Error::NoKey),
        };
        made.map_err(|_| Error::Locked)
    }

    fn opener(&self) -> Result<Local, Error> {
        match (&self.machine, self.clear) {
            (_, true) => Ok(Local::new(&Access::Clear)),
            (Some(key), false) => Ok(Local::new(&Access::Kek(&key.0, [0; 12]))),
            (None, false) => Err(Error::NoKey),
        }
    }

    /// The frame's first `ad + len` bytes, copied into `block`.
    fn take(&mut self, ad: u32, len: u32) -> Result<(usize, usize), Error> {
        let (ad, len) = (ad as usize, len as usize);
        let (frame, _, size) = self.frame.as_ref().ok_or(Error::Invalid)?;
        let end = ad.checked_add(len).filter(|e| *e <= *size && *e <= BLOCK).ok_or(Error::Invalid)?;
        frame.region().read_bytes(0, &mut self.block[..end]);
        Ok((ad, end))
    }

    fn put(&self, ad: usize, end: usize) {
        if let Some((frame, _, _)) = &self.frame {
            frame.region().write_bytes(ad, &self.block[ad..end]);
        }
    }
}

fn uuid(b: &[u8]) -> Result<[u8; 16], Error> {
    b.try_into().map_err(|_| Error::Invalid)
}

impl seal::Server<Handle> for Service {
    fn attach(&mut self, frame: Handle) -> Result<AttachReply, Error> {
        self.frame = None;
        let info = sys::inspect_slot(slots::SPACE, frame.cap().0).ok().flatten().ok_or(Error::Invalid)?;
        if info.ty != sys::ObjectType::Frame {
            return Err(Error::Invalid);
        }
        let lent = Lent::map(frame.cap(), info.bits, Rights(Rights::READ.0 | Rights::WRITE.0)).map_err(|_| Error::Invalid)?;
        let size = lent.region().len();
        self.frame = Some((lent, frame, size));
        Ok(AttachReply {})
    }

    fn unlock<'a>(&'a mut self, uuid_: &'a [u8], slots_: &'a [u8], recovery: &'a [u8]) -> Result<UnlockReply<'a>, Error> {
        let uuid = uuid(uuid_)?;
        if slots_.len() != SLOTS * Slot::LEN {
            return Err(Error::Invalid);
        }
        let mut slots = [Slot::Empty; SLOTS];
        for (i, s) in slots.iter_mut().enumerate() {
            *s = Slot::decode(&slots_[i * Slot::LEN..]).ok_or(Error::Invalid)?;
        }
        let mut opener = match recovery.len() {
            0 => self.opener()?,
            32 => {
                let key = Secret(recovery.try_into().map_err(|_| Error::Invalid)?);
                Local::new(&Access::Kek(&key.0, [0; 12]))
            }
            _ => return Err(Error::Invalid),
        };
        if !opener.unlock(&uuid, &slots).map_err(|_| Error::Invalid)? {
            return Err(Error::WrongKey);
        }
        self.out[..32].copy_from_slice(&opener.names().map_err(|_| Error::Locked)?);
        self.volume = Some(opener);
        Ok(UnlockReply { names: &self.out[..32] })
    }

    fn create<'a>(&'a mut self, uuid_: &'a [u8]) -> Result<CreateReply<'a>, Error> {
        let uuid = uuid(uuid_)?;
        let mut key = Secret([0; 32]);
        silica_rt::random::fill(&mut key.0);
        let mut volume = Local::with_key(&key.0, &Access::Clear);
        let slot = self.machine(&uuid, &mut volume)?;
        slot.encode(&mut self.out[..Slot::LEN]);
        self.out[Slot::LEN..].copy_from_slice(&volume.names().map_err(|_| Error::Locked)?);
        self.volume = Some(volume);
        Ok(CreateReply { slot: &self.out[..Slot::LEN], names: &self.out[Slot::LEN..] })
    }

    fn slot<'a>(&'a mut self, uuid_: &'a [u8], recovery: bool) -> Result<SlotReply<'a>, Error> {
        let uuid = uuid(uuid_)?;
        let mut volume = self.volume.take().ok_or(Error::Locked)?;
        let made = if recovery {
            let (mut key, mut nonce) = (Secret([0; 32]), [0u8; 12]);
            silica_rt::random::fill(&mut key.0);
            silica_rt::random::fill(&mut nonce);
            let slot = volume.slot(&uuid, &Access::Kek(&key.0, nonce)).map_err(|_| Error::Locked);
            self.out[Slot::LEN..].copy_from_slice(&key.0);
            slot.map(|s| (s, 32))
        } else {
            self.machine(&uuid, &mut volume).map(|s| (s, 0))
        };
        self.volume = Some(volume);
        let (slot, key) = made?;
        slot.encode(&mut self.out[..Slot::LEN]);
        Ok(SlotReply { slot: &self.out[..Slot::LEN], key: &self.out[Slot::LEN..Slot::LEN + key] })
    }

    fn seal<'a>(&'a mut self, addr: u64, txg: u64, ad: u32, len: u32) -> Result<SealReply<'a>, Error> {
        if addr >= LIMIT || txg >= LIMIT {
            return Err(Error::Invalid);
        }
        let (ad, end) = self.take(ad, len)?;
        let volume = self.volume.as_mut().ok_or(Error::Locked)?;
        let (head, text) = self.block[..end].split_at_mut(ad);
        let tag = volume.seal(addr, txg, head, text).map_err(|_| Error::Locked)?;
        self.put(ad, end);
        self.out[..16].copy_from_slice(&tag);
        Ok(SealReply { tag: &self.out[..16] })
    }

    fn open<'a>(&'a mut self, addr: u64, txg: u64, tag: &'a [u8], ad: u32, len: u32) -> Result<OpenReply, Error> {
        let tag: [u8; 16] = tag.try_into().map_err(|_| Error::Invalid)?;
        let (ad, end) = self.take(ad, len)?;
        let volume = self.volume.as_mut().ok_or(Error::Locked)?;
        let (head, text) = self.block[..end].split_at_mut(ad);
        match volume.open(&Ptr { addr, txg, tag }, head, text) {
            Ok(()) => {
                self.put(ad, end);
                Ok(OpenReply {})
            }
            Err(FsError::Corrupt) => Err(Error::Corrupt),
            Err(_) => Err(Error::Locked),
        }
    }

    fn open_blocks<'a>(&'a mut self, blocks: &'a [u8]) -> Result<OpenBlocksReply, Error> {
        let volume = self.volume.as_mut().ok_or(Error::Locked)?;
        let (frame, _, size) = self.frame.as_ref().ok_or(Error::Invalid)?;
        let (blocks, []) = blocks.as_chunks::<{ Ptr::LEN }>() else { return Err(Error::Invalid) };
        if blocks.len() > size / BLOCK {
            return Err(Error::Invalid);
        }
        for (i, ptr) in blocks.iter().enumerate() {
            frame.region().read_bytes(i * BLOCK, &mut self.block[..]);
            match volume.open(&Ptr::decode(ptr), &[], &mut self.block[..]) {
                Ok(()) => frame.region().write_bytes(i * BLOCK, &self.block[..]),
                Err(FsError::Corrupt) => return Err(Error::Corrupt),
                Err(_) => return Err(Error::Locked),
            }
        }
        Ok(OpenBlocksReply {})
    }
}

/// This machine's key, when it has a secret to make it from.
fn machine_key() -> Option<Secret> {
    let info = sys::inspect_slot(slots::SPACE, KEY).ok()??;
    let lent = Lent::map(Cap(KEY), info.bits, Rights::READ).ok()?;
    let mut key = Secret([0; 32]);
    if lent.region().len() < key.0.len() {
        return None;
    }
    lent.region().read_bytes(0, &mut key.0);
    Some(key)
}

fn main(_info: &'static ProcessInfo) -> i64 {
    let mut service = Service {
        machine: machine_key(),
        clear: silica_rt::option("clear").is_some(),
        volume: None,
        frame: None,
        block: Box::new([0; BLOCK]),
        out: [0; Slot::LEN + 32],
    };
    // A reply may carry a recovery key: once it is sent, no copy of it
    // stays here (`serve_secret` wipes the loop's).
    silica_rt::ipc::serve_secret(ENDPOINT, |badge, request, caps: CapList<Handle>, reply, reply_caps| {
        let n = seal::dispatch_scoped(&mut service, Caller::new(badge), request, caps, reply, reply_caps);
        service.out.fill(0);
        core::hint::black_box(&service.out);
        n
    })
}
