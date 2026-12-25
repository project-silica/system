#![no_std]
#![no_main]

use silica_idl_rt::CallError;
use silica_protocols::system::manager as system;
use silica_rt::alloc::format;
use silica_rt::alloc::string::String;
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{Channel, Handle};
use silica_rt::sys::{self, Cap, Rights};
use silica_rt::{ProcessInfo, println, slots};

silica_rt::main!(main);

const OWN: u64 = slots::FIRST_GRANT;
const OWNERS_FILE: u64 = slots::FIRST_GRANT + 1;
const OWNER_BLOCK: u64 = slots::FIRST_GRANT + 2;
const WIDTH: u64 = 4;

fn main(_info: &'static ProcessInfo) -> i64 {
    match run() {
        Ok(()) => {
            println!("REMOTE ROGUE OK");
            0
        }
        Err(e) => {
            println!("ERROR: remote-rogue: {e}");
            1
        }
    }
}

type Manager = system::Client<Channel, Handle>;

fn owners() -> Result<usize, String> {
    let info = sys::inspect_slot(slots::SPACE, OWNERS_FILE).ok().flatten().ok_or("no owners file")?;
    let region = silica_rt::mem::peer(Cap(OWNERS_FILE), info.bits, Rights::READ).map_err(|e| format!("owners file: {e:?}"))?;
    let mut bytes = Vec::new();
    let mut b = [0u8; 1];
    for at in 0..region.len() {
        region.read_bytes(at, &mut b);
        if b[0] == 0 {
            break;
        }
        bytes.push(b[0]);
    }
    let text = core::str::from_utf8(&bytes).map_err(|_| "owners file is not text")?;
    Ok(silica_remote::parse_owners(text).filter(Result::is_ok).count())
}

fn managers(n: usize) -> Vec<Manager> {
    (0..n as u64)
        .map(|o| OWNER_BLOCK + o * WIDTH)
        .filter(|s| matches!(sys::inspect_slot(slots::SPACE, *s), Ok(Some(_))))
        .map(|s| Manager::from(Channel::new(Cap(s))))
        .collect()
}

fn refused<T: core::fmt::Debug>(what: &str, r: Result<T, CallError<system::Error>>) -> Result<(), String> {
    match r {
        Err(CallError::Error(system::Error::Refused)) => Ok(()),
        r => Err(format!("{what} through a capability minted for an observer was not refused: {r:?}")),
    }
}

fn described(m: &mut Manager, name: &str) -> Result<String, CallError<system::Error>> {
    let (mut all, mut from) = (String::new(), 0);
    loop {
        let r = m.describe(name, from)?;
        all.push_str(r.text);
        if r.next == 0 {
            return Ok(all);
        }
        from = r.next;
    }
}

fn run() -> Result<(), String> {
    let n = owners()?;
    let mut all = managers(n);
    if n != 1 || all.len() != 1 {
        return Err(format!(
            "{n} owners named and {} service manager capabilities minted for them; this check wants one of each",
            all.len()
        ));
    }
    for m in all.iter_mut() {
        refused("restart logd", m.restart("logd"))?;
        refused("stop logd", m.stop("logd"))?;
        refused("revert logd", m.revert("logd"))?;
        refused("program", m.program(4096).map(|_| ()))?;
        refused("shutdown", m.shutdown(false))?;
        refused("freeze", m.policy(system::PolicyAction::UnfreezeRemote))?;
        m.list(0).map_err(|e| format!("an observer's list was not answered: {e:?}"))?;
    }
    println!("TEST remote_rogue.an_observer_cannot_be_used_to_change_the_system PASS");

    let mut own = Manager::from(Channel::new(Cap(OWN)));
    for s in ["remote", "entropy"] {
        for m in all.iter_mut() {
            refused(&format!("describe {s}"), described(m, s))?;
        }
        let text = described(&mut own, s).map_err(|e| format!("describe {s} through a service's own capability: {e:?}"))?;
        if !text.lines().any(|l| l.contains("AddressSpace") && l.contains("isolated against speculation")) {
            return Err(format!("{s} holds secrets but its address space is not isolated against speculation"));
        }
    }
    let text = described(&mut all[0], "netd").map_err(|e| format!("an observer's describe of netd: {e:?}"))?;
    if text.lines().any(|l| l.contains("AddressSpace") && l.contains("isolated against speculation")) {
        return Err(String::from("netd's address space is isolated though it declares no secrets"));
    }
    println!("TEST remote_rogue.an_owner_sees_nothing_of_what_holds_secrets PASS");
    Ok(())
}
