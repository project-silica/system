//! The TPM 2.0 driver: `silica.tpm.Device` over a TPM's command/response
//! buffer interface (CRB; TCG PC Client Platform TPM Profile).
//!
//! What it offers is the TPM's own, not an imitation beside it:
//! - `seal` makes an object in the TPM (under a storage key derived from
//!   the TPM's owner seed) whose policy is "the chosen PCRs have the values
//!   they have now"; `unseal` loads it and asks the TPM for its content
//!   through a policy session. A machine whose measured boot differs gets
//!   `policy_mismatch` from the TPM itself; no key that could open the
//!   blob is ever in this driver's memory, on any disk, or in any other
//!   machine's TPM.
//! - `quote` is the TPM's signature (ECDSA P-256, a key derived from the
//!   endorsement seed, usable for nothing but statements the TPM makes
//!   itself) over the PCRs and the caller's nonce; `attestation_key` is
//!   the key a verifier checks it with.
//!
//! The driver keeps nothing loaded in the TPM between calls: each call
//! derives the key it needs (the same every time) and flushes it. A
//! driver ended in the middle of a call leaves at most what its successor
//! flushes when it starts.
//!
//! Not done here: the secret crosses the TPM's bus in the clear (no
//! parameter encryption). On a firmware TPM there is no bus; on a discrete
//! one, whoever taps the bus while the machine boots reads it.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use silica_driver::{Device, DeviceError, grant, granted};
use silica_formats::tpm2::{self as cmd, Command, Response};
use silica_idl_rt::CapList;
use silica_protocols::tpm::device::{
    self as tpm, AttestationKeyReply, Error, GetRandomReply, Info, InfoReply, PcrExtendReply, PcrReadReply, QuoteReply, SealReply,
    UnsealReply,
};
use silica_rt::ipc::{Events, Handle, serve_events};
use silica_rt::mmio::Mmio;
use silica_rt::{ProcessInfo, println};

silica_rt::main!(main);

/// CRB registers (locality 0).
const LOC_CTRL: usize = 0x08;
const LOC_STS: usize = 0x0C;
const CTRL_REQ: usize = 0x40;
const CTRL_STS: usize = 0x44;
const CTRL_START: usize = 0x4C;
const DATA: usize = 0x80;
const DATA_SIZE: usize = 0x1000 - DATA;
/// How long the TPM has for a command: the specification's longest
/// (TPM2_CreatePrimary may make a key), judged because the TPM is hardware.
const TIMEOUT_NS: u64 = 10_000_000_000;

/// What a sealed blob starts with: its format and the PCRs of its policy.
const BLOB: [u8; 4] = *b"TPM2";

struct Tpm {
    mmio: Mmio,
    info: Info,
    out: Vec<u8>,
    sig: [u8; 64],
    point: [u8; 64],
    rsp: [u8; cmd::MAX],
}

fn refused(e: cmd::Error) -> Error {
    if e.policy() { Error::PolicyMismatch } else { Error::Hardware }
}

impl Tpm {
    /// Send a command and wait for its response, which is `self.rsp[..n]`.
    fn run(&mut self, mut command: Command) -> Result<usize, Error> {
        let bytes = command.finish().map_err(|_| Error::Invalid)?;
        if bytes.len() > DATA_SIZE || self.mmio.read32(CTRL_STS) & 1 != 0 {
            return Err(Error::Hardware);
        }
        for (i, b) in bytes.iter().enumerate() {
            self.mmio.write8(DATA + i, *b);
        }
        silica_driver::dma::write_barrier();
        self.mmio.write32(CTRL_START, 1);
        silica_driver::settle(TIMEOUT_NS, "a TPM command", || Ok(self.mmio.read32(CTRL_START) & 1 == 0)).map_err(|_| Error::Busy)?;
        silica_driver::dma::read_barrier();
        if self.mmio.read32(CTRL_STS) & 1 != 0 {
            return Err(Error::Hardware);
        }
        for i in 0..10 {
            self.rsp[i] = self.mmio.read8(DATA + i);
        }
        // The size is the TPM's word: nothing past the buffers is read.
        let size = u32::from_be_bytes([self.rsp[2], self.rsp[3], self.rsp[4], self.rsp[5]]) as usize;
        if !(10..=cmd::MAX.min(DATA_SIZE)).contains(&size) {
            return Err(Error::Hardware);
        }
        for i in 10..size {
            self.rsp[i] = self.mmio.read8(DATA + i);
        }
        Ok(size)
    }

    /// A command whose response has nothing to read but its success.
    fn done(&mut self, command: Command, tag: u16) -> Result<(), cmd::Error> {
        let n = self.run(command).map_err(|_| cmd::Error::Malformed)?;
        Response::new(&self.rsp[..n], tag, 0).map(|_| ())
    }

    fn flush(&mut self, handle: u32) {
        let _ = self.done(cmd::flush_context(handle), cmd::ST_NO_SESSIONS);
    }

    /// A key derived from a hierarchy's seed, loaded: its handle, and its
    /// public point in `self.point`.
    fn primary(&mut self, hierarchy: u32, sign: bool) -> Result<u32, Error> {
        let n = self.run(cmd::create_primary(hierarchy, sign))?;
        let (handle, public) = cmd::parse_create_primary(&self.rsp[..n]).map_err(refused)?;
        match cmd::ecc_point(public) {
            Ok((x, y)) => {
                self.point[..32].copy_from_slice(&x);
                self.point[32..].copy_from_slice(&y);
                Ok(handle)
            }
            Err(_) => {
                self.flush(handle);
                Err(Error::Hardware)
            }
        }
    }

    /// A session whose policy is "the PCRs in `mask` are as they are now".
    fn session(&mut self, trial: bool, mask: u32) -> Result<u32, Error> {
        let mut nonce = [0u8; 16];
        silica_rt::random::fill(&mut nonce);
        let n = self.run(cmd::start_session(trial, &nonce))?;
        let session = cmd::parse_start_session(&self.rsp[..n]).map_err(refused)?;
        if let Err(e) = self.done(cmd::policy_pcr(session, mask), cmd::ST_NO_SESSIONS) {
            self.flush(session);
            return Err(refused(e));
        }
        Ok(session)
    }

    fn seal_under(&mut self, parent: u32, mask: u32, secret: &[u8]) -> Result<(), Error> {
        let trial = self.session(true, mask)?;
        let digest = self.run(cmd::policy_get_digest(trial)).and_then(|n| cmd::parse_policy_get_digest(&self.rsp[..n]).map_err(refused));
        self.flush(trial);
        let n = self.run(cmd::create_sealed(parent, &digest?, secret))?;
        let (private, public) = cmd::parse_create(&self.rsp[..n]).map_err(refused)?;
        self.out.clear();
        self.out.extend_from_slice(&BLOB);
        self.out.extend_from_slice(&mask.to_le_bytes());
        for part in [private, public] {
            self.out.extend_from_slice(&(part.len() as u16).to_le_bytes());
            self.out.extend_from_slice(part);
        }
        Ok(())
    }

    fn unseal_under(&mut self, parent: u32, mask: u32, private: &[u8], public: &[u8]) -> Result<(), Error> {
        let n = self.run(cmd::load(parent, private, public))?;
        // A blob the TPM does not take as its own was not sealed by it.
        let object = cmd::parse_load(&self.rsp[..n]).map_err(|_| Error::PolicyMismatch)?;
        let r = self.session(false, mask).and_then(|session| {
            let r = self.run(cmd::unseal(object, session)).and_then(|n| {
                let secret = cmd::parse_unseal(&self.rsp[..n]).map_err(refused)?;
                self.out.clear();
                self.out.extend_from_slice(secret);
                Ok(())
            });
            // The session ended with a command that used it; one that
            // was refused left it.
            if r.is_err() {
                self.flush(session);
            }
            r
        });
        self.flush(object);
        silica_crypto::wipe(&mut self.rsp);
        r
    }
}

fn mask_ok(mask: u32) -> bool {
    mask != 0 && mask >> cmd::PCRS == 0
}

impl tpm::Server<Handle> for Tpm {
    fn info(&mut self) -> InfoReply {
        InfoReply { info: self.info.clone() }
    }

    fn get_random(&mut self, count: u32) -> Result<GetRandomReply<'_>, Error> {
        if count == 0 || count > 64 {
            return Err(Error::Invalid);
        }
        self.out.clear();
        // A TPM may give fewer bytes than asked.
        while self.out.len() < count as usize {
            let n = self.run(cmd::get_random((count as usize - self.out.len()) as u16))?;
            let bytes = cmd::parse_get_random(&self.rsp[..n]).map_err(refused)?;
            if bytes.is_empty() || bytes.len() > count as usize - self.out.len() {
                return Err(Error::Hardware);
            }
            self.out.extend_from_slice(bytes);
        }
        Ok(GetRandomReply { bytes: &self.out })
    }

    fn pcr_read(&mut self, pcr: u32) -> Result<PcrReadReply<'_>, Error> {
        if pcr >= cmd::PCRS {
            return Err(Error::Invalid);
        }
        let n = self.run(cmd::pcr_read(pcr))?;
        let digest = cmd::parse_pcr_read(&self.rsp[..n]).map_err(refused)?;
        self.out.clear();
        self.out.extend_from_slice(&digest);
        Ok(PcrReadReply { digest: &self.out })
    }

    fn pcr_extend(&mut self, pcr: u32, digest: &[u8]) -> Result<PcrExtendReply, Error> {
        let digest: &[u8; 32] = digest.try_into().map_err(|_| Error::Invalid)?;
        if pcr >= cmd::PCRS {
            return Err(Error::Invalid);
        }
        self.done(cmd::pcr_extend(pcr, digest), cmd::ST_SESSIONS).map_err(refused)?;
        Ok(PcrExtendReply {})
    }

    fn seal(&mut self, pcr_mask: u32, secret: &[u8]) -> Result<SealReply<'_>, Error> {
        if secret.is_empty() || secret.len() > 128 || !mask_ok(pcr_mask) {
            return Err(Error::Invalid);
        }
        let parent = self.primary(cmd::RH_OWNER, false)?;
        let r = self.seal_under(parent, pcr_mask, secret);
        self.flush(parent);
        r?;
        Ok(SealReply { blob: &self.out })
    }

    fn unseal(&mut self, blob: &[u8]) -> Result<UnsealReply<'_>, Error> {
        let mut r = Blob(blob);
        if r.take(4)? != BLOB {
            return Err(Error::Invalid);
        }
        let mask = u32::from_le_bytes(r.take(4)?.try_into().map_err(|_| Error::Invalid)?);
        let (private, public) = (r.sized()?, r.sized()?);
        if !r.0.is_empty() || !mask_ok(mask) {
            return Err(Error::Invalid);
        }
        let parent = self.primary(cmd::RH_OWNER, false)?;
        let r = self.unseal_under(parent, mask, private, public);
        self.flush(parent);
        r?;
        Ok(UnsealReply { secret: &self.out })
    }

    fn quote(&mut self, pcr_mask: u32, nonce: &[u8]) -> Result<QuoteReply<'_>, Error> {
        if nonce.is_empty() || nonce.len() > 64 || !mask_ok(pcr_mask) {
            return Err(Error::Invalid);
        }
        let key = self.primary(cmd::RH_ENDORSEMENT, true)?;
        let r = self.run(cmd::quote(key, nonce, pcr_mask)).and_then(|n| {
            let cmd::Quote { attest, r, s } = cmd::parse_quote(&self.rsp[..n]).map_err(refused)?;
            if r.len() > 32 || s.len() > 32 {
                return Err(Error::Hardware);
            }
            // Fixed width: r and s, each 32 bytes, big-endian.
            self.sig = [0; 64];
            self.sig[32 - r.len()..32].copy_from_slice(r);
            self.sig[64 - s.len()..].copy_from_slice(s);
            self.out.clear();
            self.out.extend_from_slice(attest);
            Ok(())
        });
        self.flush(key);
        r?;
        Ok(QuoteReply { attest: &self.out, sig: &self.sig })
    }

    fn attestation_key(&mut self) -> Result<AttestationKeyReply<'_>, Error> {
        let key = self.primary(cmd::RH_ENDORSEMENT, true)?;
        self.flush(key);
        Ok(AttestationKeyReply { point: &self.point })
    }
}

/// A sealed blob being read: lengths are a client's, and checked.
struct Blob<'a>(&'a [u8]);

impl<'a> Blob<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(Error::Invalid)?;
        self.0 = tail;
        Ok(head)
    }

    fn sized(&mut self) -> Result<&'a [u8], Error> {
        let n = self.take(2)?;
        self.take(u16::from_le_bytes([n[0], n[1]]) as usize)
    }
}

impl Events for Tpm {
    fn call(&mut self, badge: u64, request: &[u8], caps: CapList<Handle>, reply: &mut [u8], reply_caps: &mut CapList<Handle>) -> usize {
        let caller = silica_idl_rt::Caller(silica_protocols::scope::of(badge));
        let n = tpm::dispatch_scoped(self, caller, request, caps, reply, reply_caps);
        // What was unsealed is in the reply now, and nowhere else here.
        silica_crypto::wipe(&mut self.out);
        self.out.clear();
        n
    }

    fn signals(&mut self, _bits: u64) {}
}

fn main(info: &ProcessInfo) -> i64 {
    match run(info) {
        Ok(never) => match never {},
        Err(e) => {
            println!("ERROR: tpm2: {e:?}");
            1
        }
    }
}

fn run(info: &ProcessInfo) -> Result<core::convert::Infallible, DeviceError> {
    let (mmio, _starts) = Device::platform(info)?;
    if mmio.len() < 0x1000 {
        return Err(DeviceError::Missing("4 KiB of TPM registers"));
    }
    // Locality 0, and the interface out of idle.
    mmio.write32(LOC_CTRL, 1);
    silica_driver::settle(TIMEOUT_NS, "the TPM's locality 0", || Ok(mmio.read32(LOC_STS) & 1 != 0))?;
    mmio.write32(CTRL_REQ, 1);
    silica_driver::settle(TIMEOUT_NS, "the TPM to be ready", || Ok(mmio.read32(CTRL_REQ) & 1 == 0))?;
    // A driver ended in the middle of a command left the TPM at work on
    // it: its answer is no one's, and the next command waits for it.
    silica_driver::settle(TIMEOUT_NS, "the command of the driver before", || Ok(mmio.read32(CTRL_START) & 1 == 0))?;
    let mut tpm = Tpm {
        mmio,
        info: Info { manufacturer: 0, pcr_count: cmd::PCRS, interface: 1 },
        out: Vec::new(),
        sig: [0; 64],
        point: [0; 64],
        rsp: [0; cmd::MAX],
    };
    // The firmware has started the TPM on any machine that measures its
    // boot; one it has not is started here.
    match tpm.done(cmd::startup(), cmd::ST_NO_SESSIONS) {
        Ok(()) | Err(cmd::Error::Tpm(cmd::RC_INITIALIZE)) => {}
        Err(_) => return Err(DeviceError::Protocol("the TPM does not start")),
    }
    // What a driver before this one left loaded when it was ended.
    // A TPM has room for a handful; one that names more each time it is
    // asked is not waited on for ever.
    for kind in [cmd::HT_TRANSIENT, cmd::HT_LOADED_SESSION] {
        for _ in 0..8 {
            let Ok(n) = tpm.run(cmd::handles(kind)) else { break };
            let Ok((handles, count)) = cmd::parse_handles(&tpm.rsp[..n]) else { break };
            if count == 0 {
                break;
            }
            for h in &handles[..count] {
                tpm.flush(*h);
            }
        }
    }
    if let Ok(n) = tpm.run(cmd::get_property(cmd::PT_MANUFACTURER))
        && let Ok(m) = cmd::parse_get_property(&tpm.rsp[..n])
    {
        tpm.info.manufacturer = m;
    }
    let m = tpm.info.manufacturer.to_be_bytes().map(|b| if b.is_ascii_graphic() { b as char } else { '.' });
    println!("tpm2: TPM 2.0 by {}{}{}{}, {} SHA-256 PCRs", m[0], m[1], m[2], m[3], cmd::PCRS);
    let signals = silica_driver::irq::Signals::new()?;
    serve_events(granted(grant::SERVICE), signals.listen(), &mut tpm)
}
