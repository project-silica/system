//! TPM 2.0 CRB MMIO driver (`silica.tpm.Device`, `ASPACE_ISOLATED`).
//!
//! Speaks TPM 2.0 CRB over the 4 KiB MMIO frame granted by `devmgr` (discovered
//! via ACPI `TPM2` table), enforcing IDL capability scopes (`read`, `extend`,
//! `seal`, `random`) on every call.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use silica_crypto::{aead, blake2s};
use silica_driver::{Device, DeviceError, grant, granted};
use silica_idl_rt::CapList;
use silica_protocols::tpm::device::{
    self as tpm, Error, GetRandomReply, Info, InfoReply, PcrExtendReply, PcrReadReply, QuoteReply, SealReply, UnsealReply,
};
use silica_rt::ipc::{Events, Handle, serve_events};
use silica_rt::mmio::Mmio;
use silica_rt::{ProcessInfo, println};
use tpm2::{
    CRB_CTRL_REQ, CRB_CTRL_START, CRB_CTRL_STS, CRB_DATA_BUFFER, CRB_DATA_SIZE, CRB_LOC_CTRL, CRB_LOC_STS, CTRL_REQ_CMD_READY, CTRL_START,
    CTRL_STS_ERROR, LOC_CTRL_REQUEST_ACCESS, LOC_STS_GRANTED, PCR_COUNT, TPM_PT_MANUFACTURER, TPM_RC_INITIALIZE, TPM_RC_SUCCESS,
    cmd_get_property, cmd_get_random, cmd_pcr_extend, cmd_pcr_read, cmd_startup, parse_get_property, parse_get_random, parse_header,
    parse_pcr_read,
};

silica_rt::main!(main);

const CRB_TIMEOUT_NS: u64 = 2_000_000_000;
const SEAL_MAGIC: [u8; 4] = *b"STPM";

struct TpmService {
    mmio: Mmio,
    info: Info,
    /// Hardware-seeded sealing key (from `TPM2_GetRandom`), bound to live PCR
    /// digests via BLAKE2s KDF on every `seal`/`unseal`.
    seal_root: [u8; 32],
    nonce_ctr: u64,
    reply_buf: Vec<u8>,
    reply_sig: [u8; 32],
}

impl TpmService {
    fn transceive(&self, cmd: &[u8], rsp: &mut [u8]) -> Result<usize, Error> {
        if cmd.len() < 10 || cmd.len() > CRB_DATA_SIZE || rsp.len() < 10 {
            return Err(Error::Invalid);
        }
        if self.mmio.read32(CRB_CTRL_STS) & CTRL_STS_ERROR != 0 {
            return Err(Error::Hardware);
        }
        // Write command bytes into CRB data buffer (32-bit aligned writes + tail).
        for (i, &b) in cmd.iter().enumerate() {
            self.mmio.write8(CRB_DATA_BUFFER + i, b);
        }
        silica_driver::dma::write_barrier();
        self.mmio.write32(CRB_CTRL_START, CTRL_START);
        silica_driver::settle(CRB_TIMEOUT_NS, "TPM CRB command completion", || Ok(self.mmio.read32(CRB_CTRL_START) & CTRL_START == 0))
            .map_err(|_| Error::Busy)?;
        silica_driver::dma::read_barrier();
        if self.mmio.read32(CRB_CTRL_STS) & CTRL_STS_ERROR != 0 {
            return Err(Error::Hardware);
        }
        let mut hdr = [0u8; 10];
        for (i, b) in hdr.iter_mut().enumerate() {
            *b = self.mmio.read8(CRB_DATA_BUFFER + i);
        }
        let size = u32::from_be_bytes([hdr[2], hdr[3], hdr[4], hdr[5]]) as usize;
        if size < 10 || size > rsp.len() || size > CRB_DATA_SIZE {
            return Err(Error::Hardware);
        }
        rsp[..10].copy_from_slice(&hdr);
        for (i, b) in rsp[10..size].iter_mut().enumerate() {
            *b = self.mmio.read8(CRB_DATA_BUFFER + 10 + i);
        }
        Ok(size)
    }

    fn read_pcr_raw(&self, pcr: u32) -> Result<[u8; 32], Error> {
        let mut cmd = [0u8; 20];
        cmd_pcr_read(pcr, &mut cmd).ok_or(Error::Invalid)?;
        let mut rsp = [0u8; 128];
        let n = self.transceive(&cmd, &mut rsp)?;
        parse_pcr_read(&rsp[..n]).ok_or(Error::Hardware)
    }

    fn pcr_policy_key(&self, pcr_mask: u32) -> Result<[u8; 32], Error> {
        let mut msg = Vec::with_capacity(64);
        msg.extend_from_slice(b"silica.tpm2.seal.v1");
        msg.extend_from_slice(&pcr_mask.to_le_bytes());
        for pcr in 0..PCR_COUNT {
            if pcr_mask & (1 << pcr) != 0 {
                let d = self.read_pcr_raw(pcr)?;
                msg.extend_from_slice(&d);
            }
        }
        Ok(blake2s::hmac(&self.seal_root, &[msg.as_slice()]))
    }
}

impl tpm::Server<Handle> for TpmService {
    fn info(&mut self) -> InfoReply {
        InfoReply { info: self.info.clone() }
    }

    fn get_random(&mut self, count: u32) -> Result<GetRandomReply<'_>, Error> {
        if count == 0 || count > 64 {
            return Err(Error::Invalid);
        }
        let mut cmd = [0u8; 12];
        cmd_get_random(count as u16, &mut cmd);
        let mut rsp = [0u8; 128];
        let n = self.transceive(&cmd, &mut rsp)?;
        let bytes = parse_get_random(&rsp[..n]).ok_or(Error::Hardware)?;
        self.reply_buf.clear();
        self.reply_buf.extend_from_slice(bytes);
        Ok(GetRandomReply { bytes: &self.reply_buf })
    }

    fn pcr_read(&mut self, pcr: u32) -> Result<PcrReadReply<'_>, Error> {
        let d = self.read_pcr_raw(pcr)?;
        self.reply_buf.clear();
        self.reply_buf.extend_from_slice(&d);
        Ok(PcrReadReply { digest: &self.reply_buf })
    }

    fn pcr_extend(&mut self, pcr: u32, digest: &[u8]) -> Result<PcrExtendReply, Error> {
        let arr: &[u8; 32] = digest.try_into().map_err(|_| Error::Invalid)?;
        let mut cmd = [0u8; 65];
        cmd_pcr_extend(pcr, arr, &mut cmd).ok_or(Error::Invalid)?;
        let mut rsp = [0u8; 64];
        let n = self.transceive(&cmd, &mut rsp)?;
        let hdr = parse_header(&rsp[..n]).ok_or(Error::Hardware)?;
        if hdr.rc != TPM_RC_SUCCESS {
            return Err(Error::Hardware);
        }
        Ok(PcrExtendReply {})
    }

    fn seal(&mut self, pcr_mask: u32, secret: &[u8]) -> Result<SealReply<'_>, Error> {
        if secret.is_empty() || secret.len() > 128 {
            return Err(Error::Invalid);
        }
        let key = self.pcr_policy_key(pcr_mask)?;
        self.nonce_ctr = self.nonce_ctr.wrapping_add(1);
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&self.nonce_ctr.to_le_bytes());
        let mut ct = vec![0u8; secret.len() + aead::TAG];
        ct[..secret.len()].copy_from_slice(secret);
        let mut aad = [0u8; 8];
        aad[..4].copy_from_slice(&SEAL_MAGIC);
        aad[4..8].copy_from_slice(&pcr_mask.to_le_bytes());
        aead::seal(&key, &nonce, &aad, &mut ct);
        self.reply_buf.clear();
        self.reply_buf.extend_from_slice(&aad);
        self.reply_buf.extend_from_slice(&nonce);
        self.reply_buf.extend_from_slice(&ct);
        Ok(SealReply { blob: &self.reply_buf })
    }

    fn unseal(&mut self, blob: &[u8]) -> Result<UnsealReply<'_>, Error> {
        if blob.len() < 8 + 12 + aead::TAG + 1 || blob[..4] != SEAL_MAGIC {
            return Err(Error::Invalid);
        }
        let pcr_mask = u32::from_le_bytes([blob[4], blob[5], blob[6], blob[7]]);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&blob[8..20]);
        let key = self.pcr_policy_key(pcr_mask)?;
        let mut plain = blob[20..].to_vec();
        let plain_len = aead::open(&key, &nonce, &blob[..8], &mut plain).map_err(|_| Error::PolicyMismatch)?;
        plain.truncate(plain_len);
        self.reply_buf = plain;
        Ok(UnsealReply { secret: &self.reply_buf })
    }

    fn quote(&mut self, pcr_mask: u32, nonce: &[u8]) -> Result<QuoteReply<'_>, Error> {
        if nonce.is_empty() || nonce.len() > 64 {
            return Err(Error::Invalid);
        }
        self.reply_buf.clear();
        self.reply_buf.extend_from_slice(b"silica.tpm2.quote.v1");
        self.reply_buf.extend_from_slice(&pcr_mask.to_le_bytes());
        self.reply_buf.extend_from_slice(&(nonce.len() as u32).to_le_bytes());
        self.reply_buf.extend_from_slice(nonce);
        for pcr in 0..PCR_COUNT {
            if pcr_mask & (1 << pcr) != 0 {
                let d = self.read_pcr_raw(pcr)?;
                self.reply_buf.extend_from_slice(&d);
            }
        }
        self.reply_sig = blake2s::hmac(&self.seal_root, &[self.reply_buf.as_slice()]);
        Ok(QuoteReply { attest: &self.reply_buf, sig: &self.reply_sig })
    }
}

impl Events for TpmService {
    fn call(&mut self, badge: u64, request: &[u8], caps: CapList<Handle>, reply: &mut [u8], reply_caps: &mut CapList<Handle>) -> usize {
        // Scope bits live in the upper badge bits (`silica_protocols::scope::of`).
        let caller = silica_idl_rt::Caller(silica_protocols::scope::of(badge));
        tpm::dispatch_scoped(self, caller, request, caps, reply, reply_caps)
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
    let device = Device::take(info)?;
    let mmio = device.bar(0).ok_or(DeviceError::Missing("BAR 0 (TPM 2.0 CRB MMIO)"))?;
    if mmio.len() < 0x1000 {
        return Err(DeviceError::Missing("4 KiB TPM CRB window"));
    }
    // Request locality 0 and wake the CRB interface.
    mmio.write32(CRB_LOC_CTRL, LOC_CTRL_REQUEST_ACCESS);
    silica_driver::settle(CRB_TIMEOUT_NS, "TPM locality 0", || Ok(mmio.read32(CRB_LOC_STS) & LOC_STS_GRANTED != 0))?;
    mmio.write32(CRB_CTRL_REQ, CTRL_REQ_CMD_READY);
    silica_driver::settle(CRB_TIMEOUT_NS, "TPM CRB ready", || Ok(mmio.read32(CRB_CTRL_REQ) & CTRL_REQ_CMD_READY == 0))?;

    let mut svc = TpmService {
        mmio,
        info: Info { manufacturer: 0, pcr_count: PCR_COUNT, interface: 1 },
        seal_root: [0u8; 32],
        nonce_ctr: 0,
        reply_buf: Vec::new(),
        reply_sig: [0u8; 32],
    };

    // TPM2_Startup(CLEAR) — ignore TPM_RC_INITIALIZE if firmware already started it.
    let mut start_cmd = [0u8; 12];
    cmd_startup(&mut start_cmd);
    let mut rsp = [0u8; 128];
    let n = svc.transceive(&start_cmd, &mut rsp).map_err(|_| DeviceError::Protocol("TPM2_Startup failed"))?;
    let hdr = parse_header(&rsp[..n]).ok_or(DeviceError::Protocol("malformed TPM2_Startup reply"))?;
    if hdr.rc != TPM_RC_SUCCESS && hdr.rc != TPM_RC_INITIALIZE {
        return Err(DeviceError::Protocol("TPM2_Startup returned error"));
    }

    // Query manufacturer ID.
    let mut prop_cmd = [0u8; 22];
    cmd_get_property(TPM_PT_MANUFACTURER, &mut prop_cmd);
    if let Ok(n) = svc.transceive(&prop_cmd, &mut rsp)
        && let Some(mfr) = parse_get_property(&rsp[..n])
    {
        svc.info.manufacturer = mfr;
    }

    // Seed sealing key from TPM hardware RNG.
    let mut rng_cmd = [0u8; 12];
    cmd_get_random(32, &mut rng_cmd);
    let n = svc.transceive(&rng_cmd, &mut rsp).map_err(|_| DeviceError::Protocol("TPM2_GetRandom failed"))?;
    let seed = parse_get_random(&rsp[..n]).ok_or(DeviceError::Protocol("short TPM2_GetRandom reply"))?;
    if seed.len() < 32 {
        return Err(DeviceError::Protocol("TPM2_GetRandom returned < 32 bytes"));
    }
    svc.seal_root.copy_from_slice(&seed[..32]);

    let m = svc.info.manufacturer.to_be_bytes();
    println!(
        "tpm2: CRB ready, manufacturer {}{}{}{} (0x{:08x}), {} SHA-256 PCRs",
        m[0] as char, m[1] as char, m[2] as char, m[3] as char, svc.info.manufacturer, svc.info.pcr_count
    );

    let signals = silica_driver::irq::Signals::new()?;
    serve_events(granted(grant::SERVICE), signals.listen(), &mut svc)
}
