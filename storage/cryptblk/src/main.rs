//! Isolated block-layer AEAD full-disk encryption filter (`cryptblk`).
//!
//! Runs in `ASPACE_ISOLATED` (Invariant #8: secrets live only where needed and
//! are wiped after use). Consumes an underlying `silica.block.Device` capability
//! (and optionally a `silica.tpm.Device` capability for PCR-bound unsealing) and
//! exposes an encrypted `silica.block.Device` over `silica_block::service::Service`.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::BTreeMap;
use silica_block::client::Disk;
use silica_block::device::{Error as DevError, Info};
use silica_block::service::{CLIENT, Completions, Device, Refusal, Service, Ticket};
use silica_block::{Op, Request, Status};
use silica_crypt::{BLOCK_SIZE, CryptError, CryptVolume, RawBlockStore};
use silica_crypto::wipe;
use silica_protocols::tpm::device::Client as TpmClient;
use silica_rt::ipc::{Channel, Handle, free_slot, serve_events};
use silica_rt::mem::{Lent, Memory, Object};
use silica_rt::slots;
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::{ProcessInfo, println};

silica_rt::main!(main);

/// Granted capability slots:
/// - `FIRST_GRANT + 0`: service endpoint (`silica.block.Device`)
/// - `FIRST_GRANT + 1`: backing raw `silica.block.Device`
/// - `FIRST_GRANT + 2`: `silica.tpm.Device` (for PCR-sealed unseal)
const ENDPOINT: Cap = Cap(slots::FIRST_GRANT);
const BACKING_DEV: Cap = Cap(slots::FIRST_GRANT + 1);
const TPM_DEV: Cap = Cap(slots::FIRST_GRANT + 2);
const IO_LIMIT_NS: u64 = 5_000_000_000;
const DONE_SIGNAL: u64 = 1 << 1;

fn deadline() -> u64 {
    silica_rt::clock().now() + IO_LIMIT_NS
}

struct BackingStore {
    disk: Disk,
    buf: Memory,
    sectors_per_block: u32,
    total_blocks: u64,
    tag: u64,
}

impl BackingStore {
    fn new(mut disk: Disk) -> Result<Self, &'static str> {
        let info = disk.info();
        if info.block_size == 0 || !BLOCK_SIZE.is_multiple_of(info.block_size as usize) {
            return Err("unsupported backing block size");
        }
        let sectors_per_block = (BLOCK_SIZE / info.block_size as usize) as u32;
        let total_blocks = info.blocks / sectors_per_block as u64;
        let buf = Memory::new(12).map_err(|_| "no memory for backing I/O buffer")?;
        disk.add_memory(0, &buf, true).map_err(|_| "cannot register backing I/O buffer")?;
        Ok(Self { disk, buf, sectors_per_block, total_blocks, tag: 1 })
    }

    fn next_tag(&mut self) -> u64 {
        let t = self.tag;
        self.tag = self.tag.wrapping_add(1).max(1);
        t
    }
}

impl RawBlockStore for BackingStore {
    fn blocks(&self) -> u64 {
        self.total_blocks
    }

    fn read_block(&mut self, block: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), CryptError> {
        let tag = self.next_tag();
        let req = Request {
            op: Op::Read,
            memory: 0,
            offset: 0,
            block: block * self.sectors_per_block as u64,
            blocks: self.sectors_per_block,
            tag,
        };
        self.disk.run(&req, Some(deadline())).map_err(|_| CryptError::Io)?;
        self.buf.shared().read_bytes(0, out);
        Ok(())
    }

    fn write_block(&mut self, block: u64, data: &[u8; BLOCK_SIZE]) -> Result<(), CryptError> {
        self.buf.shared().write_bytes(0, data);
        let tag = self.next_tag();
        let req = Request {
            op: Op::Write,
            memory: 0,
            offset: 0,
            block: block * self.sectors_per_block as u64,
            blocks: self.sectors_per_block,
            tag,
        };
        self.disk.run(&req, Some(deadline())).map_err(|_| CryptError::Io)?;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), CryptError> {
        let tag = self.next_tag();
        let req = Request { op: Op::Flush, memory: 0, offset: 0, block: 0, blocks: 0, tag };
        self.disk.run(&req, Some(deadline())).map_err(|_| CryptError::Io)?;
        Ok(())
    }
}

struct CryptDevice {
    vol: CryptVolume<BackingStore>,
    info: Info,
    next_id: u64,
    mappings: BTreeMap<u64, Lent>,
    pending: alloc::vec::Vec<(Ticket, Result<(), Status>)>,
    notify_done: Cap,
}

impl Device for CryptDevice {
    type Mapping = u64;

    fn info(&self) -> Info {
        self.info.clone()
    }

    fn map(&mut self, frame: Cap, bits: u8, writable: bool) -> Result<(u64, u64), DevError> {
        let rights = if writable { Rights(Rights::READ.0 | Rights::WRITE.0) } else { Rights::READ };
        let lent = Lent::map(frame, bits, rights).map_err(|_| DevError::NoRoom)?;
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.mappings.insert(id, lent);
        Ok((id, id))
    }

    fn unmap(&mut self, m: u64) {
        self.mappings.remove(&m);
    }

    fn start(&mut self, r: &Request, address: u64, ticket: Ticket) -> Result<(), Refusal> {
        let res = match r.op {
            Op::Flush => self.vol.flush().map_err(|_| Status::Io),
            Op::Read => {
                let Some(lent) = self.mappings.get(&address) else {
                    self.pending.push((ticket, Err(Status::Io)));
                    return Ok(());
                };
                let mut ok = Ok(());
                let mut buf = [0u8; BLOCK_SIZE];
                for i in 0..r.blocks as u64 {
                    if self.vol.read_logical(r.block + i, &mut buf).is_err() {
                        ok = Err(Status::Io);
                        break;
                    }
                    let off = r.offset as usize + (i as usize) * BLOCK_SIZE;
                    lent.region().write_bytes(off, &buf);
                }
                wipe(&mut buf);
                ok
            }
            Op::Write => {
                let Some(lent) = self.mappings.get(&address) else {
                    self.pending.push((ticket, Err(Status::Io)));
                    return Ok(());
                };
                let mut ok = Ok(());
                let mut buf = [0u8; BLOCK_SIZE];
                for i in 0..r.blocks as u64 {
                    let off = r.offset as usize + (i as usize) * BLOCK_SIZE;
                    lent.region().read_bytes(off, &mut buf);
                    if self.vol.write_logical(r.block + i, &buf).is_err() {
                        ok = Err(Status::Io);
                        break;
                    }
                }
                wipe(&mut buf);
                ok
            }
        };
        self.pending.push((ticket, res));
        Ok(())
    }

    fn kick(&mut self) {
        if !self.pending.is_empty() {
            let _ = sys::signal(self.notify_done);
        }
    }

    fn signals(&mut self, _bits: u64, done: &mut Completions<'_>) {
        for (ticket, res) in self.pending.drain(..) {
            done(ticket, res);
        }
    }
}

fn unseal_via_tpm(tpm_cap: Cap, blob: &[u8]) -> Result<[u8; 32], CryptError> {
    let mut client = TpmClient::<Channel, Handle>::from(Channel::new(tpm_cap));
    let reply = client.unseal(blob).map_err(|_| CryptError::WrongKey)?;
    let bytes = reply.secret;
    if bytes.len() != 32 {
        return Err(CryptError::WrongKey);
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(bytes);
    Ok(key)
}

fn mint_signal(notify: Cap, badge: u64) -> Option<Cap> {
    let slot = free_slot()?;
    sys::cap_derive(slots::SPACE, slot, notify, Rights::WRITE, badge).ok()?;
    Some(Cap(slot))
}

fn main(_info: &'static ProcessInfo) -> i64 {
    let Ok(disk) = Disk::open(BACKING_DEV, 0) else {
        println!("cryptblk: cannot open backing block device");
        return 1;
    };
    let Ok(store) = BackingStore::new(disk) else {
        println!("cryptblk: cannot initialise backing store");
        return 1;
    };

    let vol = match CryptVolume::open_with_tpm(store, |_pcr_mask, blob| unseal_via_tpm(TPM_DEV, blob)) {
        Ok(v) => v,
        Err(e) => {
            println!("cryptblk: TPM2 unseal failed: {e:?}");
            return 1;
        }
    };

    let Ok(notify) = Object::new(ObjectType::Notification, 0) else {
        println!("cryptblk: cannot create notification");
        return 1;
    };
    let Some(client_sig) = mint_signal(notify.cap(), CLIENT) else {
        return 1;
    };
    let Some(done_sig) = mint_signal(notify.cap(), DONE_SIGNAL) else {
        return 1;
    };

    let info = Info { block_size: BLOCK_SIZE as u32, blocks: vol.logical_blocks(), max_blocks: 16, read_only: false, write_cache: true };

    let dev = CryptDevice { vol, info, next_id: 1, mappings: BTreeMap::new(), pending: alloc::vec::Vec::new(), notify_done: done_sig };
    let mut service = Service::new(dev, client_sig, ENDPOINT);
    serve_events(ENDPOINT, notify.cap(), &mut service)
}
