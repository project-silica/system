//! A compromised remote management service (`checks=remote-rogue`): it holds
//! what `remote` is given and calls with it as a program an attacker runs in
//! `remote`'s place would. The image's only owner (`remote.owners`) may
//! observe and nothing more, so nothing it holds may change the system: every
//! mutation must be refused by the provider, not by `remote`'s own checks.
//! Prints `TEST remote_rogue.<name> PASS` per check and `REMOTE ROGUE OK`.
#![no_std]
#![no_main]

use silica_idl_rt::CallError;
use silica_protocols::system::manager as system;
use silica_rt::alloc::format;
use silica_rt::alloc::string::String;
use silica_rt::ipc::{Channel, Handle};
use silica_rt::sys::Cap;
use silica_rt::{ProcessInfo, println, slots};

silica_rt::main!(main);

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

/// The service manager capabilities this program holds, as `remote` would.
fn managers() -> silica_rt::alloc::vec::Vec<Manager> {
    silica_rt::alloc::vec![Manager::from(Channel::new(Cap(slots::FIRST_GRANT)))]
}

/// `what` was refused by the service manager.
fn refused<T: core::fmt::Debug>(what: &str, r: Result<T, CallError<system::Error>>) -> Result<(), String> {
    match r {
        Err(CallError::Error(system::Error::Refused)) => Ok(()),
        r => Err(format!("{what} through a capability held for an observer was not refused: {r:?}")),
    }
}

fn run() -> Result<(), String> {
    let mut all = managers();
    if all.is_empty() {
        return Err(String::from("no service manager capability at all"));
    }
    for m in all.iter_mut() {
        refused("restart logd", m.restart("logd"))?;
        refused("stop logd", m.stop("logd"))?;
        refused("revert logd", m.revert("logd"))?;
        refused("program", m.program(4096).map(|_| ()))?;
    }
    println!("TEST remote_rogue.an_observer_cannot_be_used_to_change_the_system PASS");
    Ok(())
}
