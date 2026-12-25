#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use silica_driver::{Device, DeviceError, grant, granted};
use silica_formats::tpm2::{self as cmd, Command};
use silica_idl_rt::CapList;
use silica_protocols::tpm::device::{
    self as tpm, AttestationKeyReply, Error, GetRandomReply, Info, InfoReply, PcrExtendReply, PcrReadReply, QuoteReply, SealAuthReply,
    SealReply, UnsealAuthReply, UnsealReply,
};
use silica_rt::ipc::{Events, Handle, serve_events};
use silica_rt::mmio::Mmio;
use silica_rt::{ProcessInfo, println};

silica_rt::main!(main);

const LOC_STATE: usize = 0x00;
const LOC_CTRL: usize = 0x08;
const LOC_STS: usize = 0x0C;
const CTRL_REQ: usize = 0x40;
const CTRL_STS: usize = 0x44;
const CTRL_CANCEL: usize = 0x48;
const CTRL_START: usize = 0x4C;
const CTRL_CMD_SIZE: usize = 0x58;
const CTRL_CMD_LADDR: usize = 0x5C;
const CTRL_CMD_HADDR: usize = 0x60;
const CTRL_RSP_SIZE: usize = 0x64;
const CTRL_RSP_ADDR: usize = 0x68;
const DATA: usize = 0x80;
const HEADER_SIZE: usize = 10;

const LOC_STATE_ASSIGNED: u32 = 1 << 1;
const LOC_STATE_ACTIVE_MASK: u32 = 0x7 << 2;
const LOC_STATE_VALID: u32 = 1 << 7;
const LOC_CTRL_REQUEST: u32 = 1 << 0;
const LOC_STS_GRANTED: u32 = 1 << 0;
const CTRL_REQ_CMD_READY: u32 = 1 << 0;
const CTRL_REQ_GO_IDLE: u32 = 1 << 1;
const CTRL_STS_ERROR: u32 = 1 << 0;

const TIMEOUT_NS: u64 = 10_000_000_000;
const CTRL_TIMEOUT_NS: u64 = 2_000_000_000;

fn locality_ready(mmio: &Mmio) -> Result<bool, DeviceError> {
    let state = mmio.read32(LOC_STATE);
    let sts = mmio.read32(LOC_STS);
    if state == u32::MAX || sts == u32::MAX {
        return Err(DeviceError::Protocol("the TPM registers read as all ones"));
    }
    Ok(sts & LOC_STS_GRANTED != 0
        && state & (LOC_STATE_VALID | LOC_STATE_ASSIGNED | LOC_STATE_ACTIVE_MASK) == LOC_STATE_VALID | LOC_STATE_ASSIGNED)
}

fn ensure_locality(mmio: &Mmio) -> Result<(), DeviceError> {
    if locality_ready(mmio)? {
        return Ok(());
    }
    mmio.write32(LOC_CTRL, LOC_CTRL_REQUEST);
    silica_driver::settle(CTRL_TIMEOUT_NS, "the TPM's locality 0", || locality_ready(mmio))
}

fn cancel_inflight(mmio: &Mmio) -> Result<(), DeviceError> {
    let start = mmio.read32(CTRL_START);
    if start == u32::MAX {
        return Err(DeviceError::Protocol("the TPM registers read as all ones"));
    }
    if start & 1 == 0 {
        return Ok(());
    }
    mmio.write32(CTRL_CANCEL, 1);
    let settled = silica_driver::settle(CTRL_TIMEOUT_NS, "the TPM to cancel a command", || {
        let v = mmio.read32(CTRL_START);
        if v == u32::MAX {
            return Err(DeviceError::Protocol("the TPM registers read as all ones"));
        }
        Ok(v & 1 == 0)
    });
    mmio.write32(CTRL_CANCEL, 0);
    settled
}

fn cmd_ready(mmio: &Mmio) -> Result<(), DeviceError> {
    mmio.write32(CTRL_REQ, CTRL_REQ_CMD_READY);
    silica_driver::settle(CTRL_TIMEOUT_NS, "the TPM to be ready", || {
        let req = mmio.read32(CTRL_REQ);
        let sts = mmio.read32(CTRL_STS);
        if req == u32::MAX || sts == u32::MAX {
            return Err(DeviceError::Protocol("the TPM registers read as all ones"));
        }
        if sts & CTRL_STS_ERROR != 0 {
            return Err(DeviceError::Protocol("the TPM reported an unrecoverable error"));
        }
        Ok(req & CTRL_REQ_CMD_READY == 0)
    })
}

fn go_idle(mmio: &Mmio) {
    mmio.write32(CTRL_REQ, CTRL_REQ_GO_IDLE);
    let _ = silica_driver::settle(CTRL_TIMEOUT_NS, "the TPM to go idle", || {
        let req = mmio.read32(CTRL_REQ);
        Ok(req == u32::MAX || req & CTRL_REQ_GO_IDLE == 0)
    });
}

fn crb_buffers(mmio: &Mmio, mapped_base: u64) -> Result<(Mmio, Mmio), DeviceError> {
    let cmd_size_raw = mmio.read32(CTRL_CMD_SIZE);
    let cmd_lo = mmio.read32(CTRL_CMD_LADDR);
    let cmd_hi = mmio.read32(CTRL_CMD_HADDR);
    let rsp_size_raw = mmio.read32(CTRL_RSP_SIZE);
    let rsp_lo = mmio.read32(CTRL_RSP_ADDR);
    let rsp_hi = mmio.read32(CTRL_RSP_ADDR + 4);
    if cmd_size_raw == u32::MAX || rsp_size_raw == u32::MAX {
        return Err(DeviceError::Protocol("the TPM buffer registers read as all ones"));
    }
    let cmd_addr = u64::from(cmd_lo) | (u64::from(cmd_hi) << 32);
    let rsp_addr = u64::from(rsp_lo) | (u64::from(rsp_hi) << 32);
    if cmd_addr == u64::MAX || rsp_addr == u64::MAX {
        return Err(DeviceError::Protocol("the TPM buffer addresses read as all ones"));
    }
    if cmd_addr == 0 && cmd_size_raw == 0 && rsp_addr == 0 && rsp_size_raw == 0 {
        let fallback_len = mmio.len().saturating_sub(DATA);
        if fallback_len < HEADER_SIZE {
            return Err(DeviceError::Missing("a CRB data buffer inside the TPM window"));
        }
        let buf = mmio.part(DATA, fallback_len).ok_or(DeviceError::Missing("a CRB data buffer inside the TPM window"))?;
        return Ok((buf, buf));
    }
    if cmd_addr == 0 || rsp_addr == 0 {
        return Err(DeviceError::Protocol("the TPM CRB buffer address is zero"));
    }
    let cmd_size = cmd_size_raw as usize;
    let rsp_size = rsp_size_raw as usize;
    if cmd_size < HEADER_SIZE || rsp_size < HEADER_SIZE {
        return Err(DeviceError::Protocol("the TPM CRB buffer size is smaller than a TPM header"));
    }
    if cmd_addr.checked_add(cmd_size as u64).is_none() || rsp_addr.checked_add(rsp_size as u64).is_none() {
        return Err(DeviceError::Protocol("the TPM CRB buffer address overflows"));
    }
    let win_len = mmio.len() as u64;
    let page_mask = !(win_len - 1);
    if (cmd_addr & page_mask) != (rsp_addr & page_mask) {
        return Err(DeviceError::Protocol("the TPM CRB command and response buffers lie outside one mapped window"));
    }
    if mapped_base != 0 && ((cmd_addr & page_mask) != mapped_base || (rsp_addr & page_mask) != mapped_base) {
        return Err(DeviceError::Protocol("the TPM CRB buffer lies outside the mapped control-area page"));
    }
    let cmd_off = (cmd_addr & (win_len - 1)) as usize;
    let rsp_off = (rsp_addr & (win_len - 1)) as usize;
    if cmd_off < DATA || rsp_off < DATA {
        return Err(DeviceError::Protocol("the TPM CRB buffer overlaps the control area"));
    }
    let cmd_buf =
        mmio.part(cmd_off, cmd_size).ok_or(DeviceError::Protocol("the TPM CRB command buffer extends outside the mapped MMIO window"))?;
    let rsp_buf =
        mmio.part(rsp_off, rsp_size).ok_or(DeviceError::Protocol("the TPM CRB response buffer extends outside the mapped MMIO window"))?;
    Ok((cmd_buf, rsp_buf))
}

struct Crb {
    mmio: Mmio,
    cmd: Mmio,
    rsp: Mmio,
    failed: Option<Error>,
}

impl Crb {
    fn exchange(&mut self, bytes: &[u8], answer: &mut [u8; cmd::MAX]) -> Result<usize, Error> {
        if bytes.len() > self.cmd.len() {
            return Err(Error::Hardware);
        }
        ensure_locality(&self.mmio).map_err(|_| Error::Hardware)?;
        match cancel_inflight(&self.mmio) {
            Ok(()) => {}
            Err(DeviceError::Protocol(_)) => return Err(Error::Hardware),
            Err(_) => return Err(Error::Busy),
        }
        cmd_ready(&self.mmio).map_err(|e| match e {
            DeviceError::Timeout(_) => Error::Busy,
            _ => Error::Hardware,
        })?;
        for (i, b) in bytes.iter().enumerate() {
            self.cmd.write8(i, *b);
        }
        silica_driver::dma::write_barrier();
        self.mmio.write32(CTRL_START, 1);
        let done = silica_driver::settle(TIMEOUT_NS, "a TPM command", || {
            let s = self.mmio.read32(CTRL_START);
            if s == u32::MAX {
                return Err(DeviceError::Protocol("the TPM registers read as all ones"));
            }
            Ok(s & 1 == 0)
        });
        if let Err(e) = done {
            if matches!(e, DeviceError::Protocol(_)) {
                return Err(Error::Hardware);
            }
            let _ = cancel_inflight(&self.mmio);
            go_idle(&self.mmio);
            let _ = cmd_ready(&self.mmio);
            return Err(Error::Busy);
        }
        silica_driver::dma::read_barrier();
        let sts = self.mmio.read32(CTRL_STS);
        if sts == u32::MAX || sts & CTRL_STS_ERROR != 0 {
            go_idle(&self.mmio);
            return Err(Error::Hardware);
        }
        for (i, b) in answer.iter_mut().enumerate().take(HEADER_SIZE) {
            *b = self.rsp.read8(i);
        }
        let size = u32::from_be_bytes([answer[2], answer[3], answer[4], answer[5]]) as usize;
        if !(HEADER_SIZE..=cmd::MAX.min(self.rsp.len())).contains(&size) {
            go_idle(&self.mmio);
            return Err(Error::Hardware);
        }
        for (i, b) in answer.iter_mut().enumerate().take(size).skip(HEADER_SIZE) {
            *b = self.rsp.read8(i);
        }
        go_idle(&self.mmio);
        Ok(size)
    }
}

impl cmd::Transport for Crb {
    fn run(&mut self, command: &[u8], answer: &mut [u8; cmd::MAX]) -> Result<usize, cmd::Error> {
        self.failed = None;
        self.exchange(command, answer).map_err(|e| {
            self.failed = Some(e);
            cmd::Error::Malformed
        })
    }
}

struct Tpm {
    tpm: cmd::Tpm<Crb>,
    info: Info,
    out: Vec<u8>,
    sig: [u8; 64],
    point: [u8; 64],
}

fn refused(e: cmd::Error) -> Error {
    if e.policy() { Error::PolicyMismatch } else { Error::Hardware }
}

impl Tpm {
    fn why(&mut self, or: Error) -> Error {
        self.tpm.transport.failed.take().unwrap_or(or)
    }

    fn run(&mut self, command: Command) -> Result<usize, Error> {
        match self.tpm.run(command) {
            Ok(n) => Ok(n),
            Err(cmd::Error::TooLarge) => Err(Error::Invalid),
            Err(_) => Err(self.why(Error::Hardware)),
        }
    }

    fn done(&mut self, command: Command, tag: u16) -> Result<(), cmd::Error> {
        self.tpm.done(command, tag)
    }

    fn flush(&mut self, handle: u32) {
        self.tpm.flush(handle);
    }

    fn primary(&mut self, hierarchy: u32, sign: bool) -> Result<u32, Error> {
        let n = self.run(cmd::create_primary(hierarchy, sign))?;
        let (handle, public) = cmd::parse_create_primary(&self.tpm.answer[..n]).map_err(refused)?;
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
        while self.out.len() < count as usize {
            let n = self.run(cmd::get_random((count as usize - self.out.len()) as u16))?;
            let bytes = cmd::parse_get_random(&self.tpm.answer[..n]).map_err(refused)?;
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
        let digest = cmd::parse_pcr_read(&self.tpm.answer[..n]).map_err(refused)?;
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
        if secret.is_empty() || secret.len() > cmd::SECRET_MAX || !mask_ok(pcr_mask) {
            return Err(Error::Invalid);
        }
        let mut nonce = [0u8; 16];
        silica_rt::random::fill(&mut nonce);
        self.out.clear();
        self.out.resize(cmd::MAX, 0);
        match self.tpm.seal(pcr_mask, secret, &nonce, &mut self.out) {
            Ok(n) => {
                self.out.truncate(n);
                Ok(SealReply { blob: &self.out })
            }
            Err(e) => Err(self.why(refused(e))),
        }
    }

    fn unseal(&mut self, blob: &[u8]) -> Result<UnsealReply<'_>, Error> {
        let mut nonce = [0u8; 16];
        silica_rt::random::fill(&mut nonce);
        self.out.clear();
        self.out.resize(cmd::SECRET_MAX, 0);
        match self.tpm.unseal(blob, &nonce, &mut self.out) {
            Ok(n) => {
                self.out.truncate(n);
                Ok(UnsealReply { secret: &self.out })
            }
            Err(cmd::Error::Tpm(_)) => Err(Error::PolicyMismatch),
            Err(cmd::Error::TooLarge) => Err(Error::Invalid),
            Err(cmd::Error::Malformed) => Err(self.why(Error::Invalid)),
        }
    }

    fn quote(&mut self, pcr_mask: u32, nonce: &[u8]) -> Result<QuoteReply<'_>, Error> {
        if nonce.is_empty() || nonce.len() > 64 || !mask_ok(pcr_mask) {
            return Err(Error::Invalid);
        }
        let key = self.primary(cmd::RH_ENDORSEMENT, true)?;
        let r = self.run(cmd::quote(key, nonce, pcr_mask)).and_then(|n| {
            let cmd::Quote { attest, r, s } = cmd::parse_quote(&self.tpm.answer[..n]).map_err(refused)?;
            if r.len() > 32 || s.len() > 32 {
                return Err(Error::Hardware);
            }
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

    fn seal_auth(&mut self, auth: &[u8], secret: &[u8]) -> Result<SealAuthReply<'_>, Error> {
        if auth.is_empty() || auth.len() > cmd::AUTH_MAX || secret.is_empty() || secret.len() > cmd::SECRET_MAX {
            return Err(Error::Invalid);
        }
        self.out.clear();
        self.out.resize(cmd::MAX, 0);
        match self.tpm.seal_auth(auth, secret, &mut self.out) {
            Ok(n) => {
                self.out.truncate(n);
                Ok(SealAuthReply { blob: &self.out })
            }
            Err(e) if e.lockout() => Err(Error::Lockout),
            Err(e) => Err(self.why(refused(e))),
        }
    }

    fn unseal_auth(&mut self, blob: &[u8], auth: &[u8]) -> Result<UnsealAuthReply<'_>, Error> {
        if auth.is_empty() || auth.len() > cmd::AUTH_MAX {
            return Err(Error::Invalid);
        }
        self.out.clear();
        self.out.resize(cmd::SECRET_MAX, 0);
        match self.tpm.unseal_auth(blob, auth, &mut self.out) {
            Ok(n) => {
                self.out.truncate(n);
                Ok(UnsealAuthReply { secret: &self.out })
            }
            Err(e) if e.lockout() => Err(Error::Lockout),
            Err(e) if e.auth_failed() => Err(Error::AuthFailed),
            Err(cmd::Error::Tpm(_)) => Err(Error::PolicyMismatch),
            Err(cmd::Error::TooLarge) => Err(Error::Invalid),
            Err(cmd::Error::Malformed) => Err(self.why(Error::Invalid)),
        }
    }
}

impl Events for Tpm {
    fn call(
        &mut self,
        badge: u64,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut dyn silica_idl_rt::ReplyBuf,
        reply_caps: &mut CapList<Handle>,
    ) -> usize {
        let caller = silica_idl_rt::Caller(silica_protocols::scope::of(badge));
        let n = tpm::dispatch_scoped(self, caller, request, caps, reply, reply_caps);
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
    if mmio.len() < 0x1000 || !mmio.len().is_power_of_two() {
        return Err(DeviceError::Missing("4 KiB of TPM registers"));
    }
    mmio.write32(LOC_CTRL, LOC_CTRL_REQUEST);
    silica_driver::settle(CTRL_TIMEOUT_NS, "the TPM's locality 0", || locality_ready(&mmio))?;
    cancel_inflight(&mmio)?;
    cmd_ready(&mmio)?;
    let mapped_base = info.args[1];
    let (cmd_buf, rsp_buf) = crb_buffers(&mmio, mapped_base)?;
    let mut tpm = Tpm {
        tpm: cmd::Tpm::new(Crb { mmio, cmd: cmd_buf, rsp: rsp_buf, failed: None }),
        info: Info { manufacturer: 0, pcr_count: cmd::PCRS, interface: 1 },
        out: Vec::new(),
        sig: [0; 64],
        point: [0; 64],
    };
    match tpm.done(cmd::startup(), cmd::ST_NO_SESSIONS) {
        Ok(()) | Err(cmd::Error::Tpm(cmd::RC_INITIALIZE)) => {}
        Err(_) => return Err(DeviceError::Protocol("the TPM does not start")),
    }
    for kind in [cmd::HT_TRANSIENT, cmd::HT_LOADED_SESSION] {
        for _ in 0..8 {
            let Ok(n) = tpm.run(cmd::handles(kind)) else { break };
            let Ok((handles, count)) = cmd::parse_handles(&tpm.tpm.answer[..n]) else { break };
            if count == 0 {
                break;
            }
            for h in &handles[..count] {
                tpm.flush(*h);
            }
        }
    }
    if let Ok(n) = tpm.run(cmd::get_property(cmd::PT_MANUFACTURER))
        && let Ok(m) = cmd::parse_get_property(&tpm.tpm.answer[..n])
    {
        tpm.info.manufacturer = m;
    }
    let m = tpm.info.manufacturer.to_be_bytes().map(|b| if b.is_ascii_graphic() { b as char } else { '.' });
    println!("tpm2: TPM 2.0 by {}{}{}{}, {} SHA-256 PCRs", m[0], m[1], m[2], m[3], cmd::PCRS);
    let signals = silica_driver::irq::Signals::new()?;
    serve_events(granted(grant::SERVICE), signals.listen(), &mut tpm)
}
