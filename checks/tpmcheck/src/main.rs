//! The TPM, checked (`checks=tpm`; the machine has a TPM 2.0): through the
//! device manager and its driver, as any program holding the `tpm` scope
//! meets it.
//!
//! - `device`: the device manager lists it; it says what it is.
//! - `measured`: the PCRs the loader extends (8: the command line, 9: the
//!   signed statement of what booted, 11: closed behind the machine's
//!   secret) are not as the firmware left them; printed, for the harness
//!   to compare with the image.
//! - `random`: bits that differ; counts outside 1..=64 are refused.
//! - `extend`: a PCR after `pcr_extend` is SHA-256(before || digest); a PCR
//!   or a digest that is not one is refused.
//! - `seal`: a secret sealed to PCRs comes back; the blob does not hold it.
//! - `tamper`: the blob with any one byte changed, cut short, or made of
//!   nothing is refused, and never opens.
//! - `policy`: after one of its PCRs is extended the blob is refused, by
//!   the TPM (`policy_mismatch`); a new one sealed now opens.
//! - `quote`: the TPM's statement names the caller's nonce and the digest
//!   of the PCRs read through the driver; statement, signature and key are
//!   printed for a verifier outside the machine (the test harness checks
//!   the signature with another implementation).
//! - `restart`: the driver restarted under its clients: the capability
//!   opened before still answers, and what was sealed before still opens
//!   (the key is the TPM's; the driver holds none).
//! - `scopes`: a capability to the device manager without `tpm` sees the
//!   TPM listed and cannot open it.
//!
//! Prints `TEST tpm.<name> PASS` per check and `TPMCHECK OK`.
//!
//! Grants: 0 the device manager (`tpm`, `control`), 1 the device manager
//! (`block`, `list`).
#![no_std]
#![no_main]

use silica_crypto::sha256;
use silica_idl_rt::CallError;
use silica_protocols::device::manager;
use silica_protocols::tpm::device::{self as tpm, Error};
use silica_rt::alloc::format;
use silica_rt::alloc::string::String;
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{Channel, Handle};
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{ProcessInfo, println, slots};

silica_rt::main!(main);

const SECOND: u64 = 1_000_000_000;
/// The PCR the checks extend: the one the platform leaves to whoever runs
/// (TCG PC Client profile: 16, "debug").
const PCR: u32 = 16;
/// What the secret is sealed to: the PCR above and the firmware's
/// secure-boot state.
const MASK: u32 = 1 << PCR | 1 << 7;

type Tpm = tpm::Client<Channel, Handle>;
type Devices = manager::Client<Channel, Handle>;

fn main(_info: &'static ProcessInfo) -> i64 {
    match run() {
        Ok(()) => {
            println!("TPMCHECK OK");
            0
        }
        Err(e) => {
            println!("ERROR: tpmcheck: {e}");
            1
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write;
    let mut s = String::new();
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// The TPM's identity at the device manager, waited for on the device
/// manager's word (`watch`, then `list`): its driver is started after the
/// buses are walked. The bound is a backstop: past it the machine has no
/// TPM, which is this test's failure.
fn find(devices: &mut Devices) -> Result<u32, String> {
    let changed = silica_rt::mem::Object::new(ObjectType::Notification, 0).map_err(|_| "no memory for a notification")?;
    let slot = silica_rt::ipc::free_slot().ok_or("no free slot")?;
    sys::cap_derive(slots::SPACE, slot, changed.cap(), Rights::WRITE, 0).map_err(|_| "the notification cannot be lent")?;
    devices.watch(manager::Class::Tpm, Handle::new(Cap(slot))).map_err(|e| format!("watch: {e:?}"))?;
    let deadline = silica_rt::clock().now() + 30 * SECOND;
    loop {
        let r = devices.list(manager::Class::Tpm, 0).map_err(|e| format!("list: {e:?}"))?;
        if let Some(d) = r.devices.iter().next() {
            println!("tpmcheck: the TPM is device {:#x}, driven by {}", d.id, d.driver);
            return Ok(d.id);
        }
        if sys::recv(changed.cap(), Wait::Until(deadline)).is_err() {
            return Err(String::from("the device manager listed no TPM in 30 s"));
        }
    }
}

fn read(t: &mut Tpm, pcr: u32) -> Result<[u8; 32], String> {
    let r = t.pcr_read(pcr).map_err(|e| format!("pcr_read {pcr}: {e:?}"))?;
    r.digest.try_into().map_err(|_| format!("PCR {pcr} read as {} bytes", r.digest.len()))
}

fn seal(t: &mut Tpm, secret: &[u8]) -> Result<Vec<u8>, String> {
    Ok(t.seal(MASK, secret).map_err(|e| format!("seal: {e:?}"))?.blob.to_vec())
}

/// What `unseal` says of `blob`: the secret, or the driver's refusal.
fn unseal(t: &mut Tpm, blob: &[u8]) -> Result<Result<Vec<u8>, Error>, String> {
    match t.unseal(blob) {
        Ok(r) => Ok(Ok(r.secret.to_vec())),
        Err(CallError::Error(e)) => Ok(Err(e)),
        Err(e) => Err(format!("unseal was not answered: {e:?}")),
    }
}

/// `r` was refused as an argument that is not one.
fn invalid<T>(what: &str, r: Result<T, CallError<Error>>) -> Result<(), String> {
    match r {
        Err(CallError::Error(Error::Invalid)) => Ok(()),
        Err(e) => Err(format!("{what}: {e:?}, not `invalid`")),
        Ok(_) => Err(format!("{what} was answered")),
    }
}

fn run() -> Result<(), String> {
    let pass = |name: &str| println!("TEST tpm.{name} PASS");
    let mut devices = Devices::from(Channel::new(Cap(slots::FIRST_GRANT)));
    let mut others = Devices::from(Channel::new(Cap(slots::FIRST_GRANT + 1)));
    let id = find(&mut devices)?;
    let driver = devices.open(id, None).map_err(|e| format!("open: {e:?}"))?.driver;
    let mut t = Tpm::from(Channel::new(driver.cap()));
    let info = t.info().map_err(|e| format!("info: {e:?}"))?.info;
    let maker = info.manufacturer.to_be_bytes();
    println!("tpmcheck: made by {:?}, {} PCRs, interface {}", core::str::from_utf8(&maker).unwrap_or("?"), info.pcr_count, info.interface);
    if info.pcr_count != 24 || info.interface != 1 || info.manufacturer == 0 {
        return Err(String::from("not a TPM 2.0 with 24 PCRs behind a command/response buffer"));
    }
    pass("device");

    // What the loader measured (a machine with a TPM boots measured): the
    // command line, the signed statement of what booted, and the door it
    // closed behind the machine's secret. Printed for the test harness,
    // which knows what each must be.
    for pcr in [8, 9, 11] {
        let value = read(&mut t, pcr)?;
        if value == [0; 32] {
            return Err(format!("PCR {pcr} is as the firmware left it: the loader measured nothing into it"));
        }
        println!("tpmcheck: pcr {pcr} {}", hex(&value));
    }
    pass("measured");

    let mut seen: Vec<Vec<u8>> = Vec::new();
    for count in [1u32, 32, 64, 64, 64] {
        let r = t.get_random(count).map_err(|e| format!("get_random {count}: {e:?}"))?;
        if r.bytes.len() != count as usize {
            return Err(format!("{} random bytes when {count} were asked for", r.bytes.len()));
        }
        if count >= 32 && (r.bytes.iter().all(|b| *b == r.bytes[0]) || seen.iter().any(|s| s == r.bytes)) {
            return Err(String::from("random bytes that are constant or were given before"));
        }
        seen.push(r.bytes.to_vec());
    }
    invalid("0 random bytes", t.get_random(0))?;
    invalid("65 random bytes", t.get_random(65))?;
    invalid("4 GiB of random bytes", t.get_random(u32::MAX))?;
    pass("random");

    let before = read(&mut t, PCR)?;
    let digest = sha256::hash(&[b"tpmcheck: the first measurement"]);
    t.pcr_extend(PCR, &digest).map_err(|e| format!("pcr_extend: {e:?}"))?;
    let after = read(&mut t, PCR)?;
    if after != sha256::hash(&[&before, &digest]) {
        return Err(format!("PCR {PCR} was {}, was extended with {}, and is {}", hex(&before), hex(&digest), hex(&after)));
    }
    invalid("PCR 24 read", t.pcr_read(24))?;
    invalid("PCR 2^32-1 read", t.pcr_read(u32::MAX))?;
    invalid("PCR 24 extended", t.pcr_extend(24, &digest))?;
    invalid("a digest of 31 bytes", t.pcr_extend(PCR, &digest[..31]))?;
    invalid("a digest of 64 bytes", t.pcr_extend(PCR, &[0; 64]))?;
    if read(&mut t, PCR)? != after {
        return Err(String::from("a refused extend changed the PCR"));
    }
    pass("extend");

    let secret = sha256::hash(&[b"tpmcheck: a secret", &seen[4]]);
    let blob = seal(&mut t, &secret)?;
    if blob.windows(8).any(|w| secret.windows(8).any(|s| s == w)) {
        return Err(String::from("the blob holds part of the secret in the clear"));
    }
    match unseal(&mut t, &blob)? {
        Ok(s) if s == secret => {}
        r => return Err(format!("what was sealed came back as {r:?}")),
    }
    // The longest and the shortest secret; what is neither.
    for n in [1usize, 128] {
        let long: Vec<u8> = (0..n).map(|i| i as u8 ^ 0x5a).collect();
        let b = seal(&mut t, &long)?;
        if unseal(&mut t, &b)? != Ok(long) {
            return Err(format!("a secret of {n} bytes did not come back"));
        }
    }
    invalid("an empty secret", t.seal(MASK, &[]))?;
    invalid("a secret of 129 bytes", t.seal(MASK, &[7; 129]))?;
    invalid("a secret sealed to no PCR", t.seal(0, &secret))?;
    invalid("a secret sealed to PCR 24", t.seal(1 << 24, &secret))?;
    println!("tpmcheck: a secret of 32 bytes is a blob of {}", blob.len());
    pass("seal");

    // One byte changed, everywhere in the blob: its header, its sizes,
    // the TPM's private part (integrity-protected by the TPM) and its
    // public part (bound to the private one by name).
    let mut refused = [0u32; 2];
    for at in 0..blob.len() {
        let mut bad = blob.clone();
        bad[at] ^= 1 << (at % 8);
        match unseal(&mut t, &bad)? {
            Err(Error::PolicyMismatch) => refused[0] += 1,
            Err(Error::Invalid) => refused[1] += 1,
            Ok(s) => return Err(format!("the blob with byte {at} changed opened ({} bytes, the secret: {})", s.len(), s == secret)),
            Err(e) => return Err(format!("the blob with byte {at} changed: {e:?}")),
        }
    }
    for n in [0, 1, 4, 9, blob.len() / 2, blob.len() - 1] {
        if let Ok(s) = unseal(&mut t, &blob[..n])? {
            return Err(format!("the first {n} bytes of the blob opened ({} bytes)", s.len()));
        }
    }
    let mut longer = blob.clone();
    longer.push(0);
    if unseal(&mut t, &longer)?.is_ok() || unseal(&mut t, &[0xff; 512])?.is_ok() {
        return Err(String::from("a blob with more after it, or one of nothing, opened"));
    }
    if unseal(&mut t, &blob)? != Ok(secret.to_vec()) {
        return Err(String::from("the blob no longer opens after changed ones were refused"));
    }
    println!("tpmcheck: {} changed blobs refused by the TPM, {} by the driver", refused[0], refused[1]);
    pass("tamper");

    t.pcr_extend(PCR, &sha256::hash(&[b"tpmcheck: another program was started"])).map_err(|e| format!("pcr_extend: {e:?}"))?;
    match unseal(&mut t, &blob)? {
        Err(Error::PolicyMismatch) => {}
        r => return Err(format!("sealed to PCR {PCR}, which has changed since, the blob was answered {:?}", r.map(|s| s == secret))),
    }
    let blob = seal(&mut t, &secret)?;
    if unseal(&mut t, &blob)? != Ok(secret.to_vec()) {
        return Err(String::from("a secret sealed to the PCRs as they are now does not open"));
    }
    pass("policy");

    let nonce = sha256::hash(&[b"tpmcheck: a verifier's nonce", &seen[3]]);
    let key = t.attestation_key().map_err(|e| format!("attestation_key: {e:?}"))?.point.to_vec();
    let (attest, sig) = {
        let q = t.quote(MASK, &nonce).map_err(|e| format!("quote: {e:?}"))?;
        (q.attest.to_vec(), q.sig.to_vec())
    };
    if key.len() != 64 || sig.len() != 64 {
        return Err(format!("a key of {} bytes and a signature of {}", key.len(), sig.len()));
    }
    // TPMS_ATTEST: magic, type (quote), who signed, the caller's nonce,
    // clock, firmware, then the PCR selection and the digest of the PCRs.
    let said = statement(&attest).ok_or_else(|| format!("not a quote: {}", hex(&attest)))?;
    if said.nonce != nonce {
        return Err(format!("the quote names the nonce {}, not the caller's", hex(said.nonce)));
    }
    let (a, b) = (read(&mut t, 7)?, read(&mut t, PCR)?);
    if said.digest != sha256::hash(&[&a, &b]) {
        return Err(format!("the quote's PCR digest {} is not that of PCRs 7 and {PCR} as read", hex(said.digest)));
    }
    if said.selection != [0x00, 0x0b, 3, 0x80, 0x00, 0x01] {
        return Err(format!("the quote covers {}, not SHA-256 PCRs 7 and {PCR}", hex(said.selection)));
    }
    if t.attestation_key().map_err(|e| format!("attestation_key: {e:?}"))?.point != key {
        return Err(String::from("the attestation key is another each time it is asked for"));
    }
    invalid("a quote of no PCR", t.quote(0, &nonce))?;
    invalid("a quote with no nonce", t.quote(MASK, &[]))?;
    invalid("a quote with a nonce of 65 bytes", t.quote(MASK, &[1; 65]))?;
    println!("tpmcheck: quote key {}", hex(&key));
    println!("tpmcheck: quote attest {}", hex(&attest));
    println!("tpmcheck: quote sig {}", hex(&sig));
    pass("quote");

    // The driver, restarted three times under its client.
    for round in 0..3 {
        devices.restart(id).map_err(|e| format!("restart: {e:?}"))?;
        let start = silica_rt::clock().now();
        match unseal(&mut t, &blob)? {
            Ok(s) if s == secret => {}
            r => return Err(format!("after its driver's restart {round}, what was sealed before: {:?}", r.map(|s| s.len()))),
        }
        let took = silica_rt::clock().now() - start;
        if took > 5 * SECOND {
            return Err(format!("the TPM took {} ms to answer after its driver's restart", took / 1_000_000));
        }
    }
    if t.attestation_key().map_err(|e| format!("attestation_key: {e:?}"))?.point != key || read(&mut t, PCR)? != b {
        return Err(String::from("the attestation key or a PCR changed with the driver"));
    }
    pass("restart");

    // Without the `tpm` scope: listed, not opened; and not restarted.
    let listed = others.list(manager::Class::Tpm, 0).map_err(|e| format!("list: {e:?}"))?.devices.iter().any(|d| d.id == id);
    if !listed {
        return Err(String::from("a capability with `list` does not see the TPM"));
    }
    match others.open(id, None) {
        Err(CallError::Error(manager::Error::Refused)) => {}
        r => return Err(format!("a capability without the `tpm` scope opening the TPM: {:?}", r.map(|_| "opened"))),
    }
    match others.restart(id) {
        Err(CallError::Error(manager::Error::Refused)) => {}
        r => return Err(format!("a capability without `control` restarting the TPM's driver: {:?}", r.map(|_| "restarted"))),
    }
    pass("scopes");
    Ok(())
}

struct Statement<'a> {
    nonce: &'a [u8],
    selection: &'a [u8],
    digest: &'a [u8],
}

/// The parts of a quote's `TPMS_ATTEST` (TPM 2.0 Part 2, 10.12.12).
fn statement(a: &[u8]) -> Option<Statement<'_>> {
    fn take<'a>(a: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        let (head, tail) = a.split_at_checked(n)?;
        *a = tail;
        Some(head)
    }
    fn sized<'a>(a: &mut &'a [u8]) -> Option<&'a [u8]> {
        let n = take(a, 2)?;
        take(a, u16::from_be_bytes([n[0], n[1]]) as usize)
    }
    let mut a = a;
    if take(&mut a, 6)? != [0xff, b'T', b'C', b'G', 0x80, 0x18] {
        return None;
    }
    let _signer = sized(&mut a)?;
    let nonce = sized(&mut a)?;
    let _clock_and_firmware = take(&mut a, 17 + 8)?;
    if take(&mut a, 4)? != [0, 0, 0, 1] {
        return None;
    }
    let selection = take(&mut a, 6)?;
    let digest = sized(&mut a)?;
    a.is_empty().then_some(Statement { nonce, selection, digest })
}
