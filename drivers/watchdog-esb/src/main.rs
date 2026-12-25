#![no_std]
#![no_main]

use silica_driver::{Device, DeviceError, grant, granted};
use silica_idl_rt::CapList;
use silica_protocols::watchdog::device::{self, InfoReply, PetReply};
use silica_rt::ipc::{Handle, serve};
use silica_rt::mmio::Mmio;
use silica_rt::{ProcessInfo, println};

silica_rt::main!(main);

const TIMER1: usize = 0x00;
const TIMER2: usize = 0x04;
const RELOAD: usize = 0x0C;
const RELOAD_NOW: u16 = 1 << 8;
const TIMED_OUT: u16 = 1 << 9;
const STAGE_TICKS: u32 = 15_259;
const TIMEOUT_MS: u32 = 30_000;

struct Watchdog {
    registers: Mmio,
    reset_last_boot: bool,
}

impl Watchdog {
    fn unlock(&self) {
        self.registers.write16(RELOAD, 0x80);
        self.registers.write16(RELOAD, 0x86);
    }

    fn reload(&self) {
        self.unlock();
        self.registers.write16(RELOAD, RELOAD_NOW);
    }
}

impl device::Server<Handle> for Watchdog {
    fn info(&mut self) -> InfoReply {
        InfoReply { timeout_ms: TIMEOUT_MS, reset_last_boot: self.reset_last_boot }
    }

    fn pet(&mut self) -> PetReply {
        self.reload();
        PetReply {}
    }
}

fn main(info: &ProcessInfo) -> i64 {
    match run(info) {
        Ok(never) => match never {},
        Err(e) => {
            println!("ERROR: watchdog-esb: {e:?}");
            1
        }
    }
}

fn run(info: &ProcessInfo) -> Result<core::convert::Infallible, DeviceError> {
    let device = Device::take(info)?;
    let registers = device.bar(0).and_then(|b| b.part(0, 16)).ok_or(DeviceError::Missing("the watchdog's registers"))?;
    let dog = Watchdog { registers, reset_last_boot: registers.read16(RELOAD) & TIMED_OUT != 0 };
    dog.unlock();
    dog.registers.write32(TIMER1, STAGE_TICKS);
    dog.unlock();
    dog.registers.write32(TIMER2, STAGE_TICKS);
    dog.unlock();
    dog.registers.write16(RELOAD, TIMED_OUT | RELOAD_NOW);
    if dog.reset_last_boot {
        println!("watchdog-esb: this machine was reset by its watchdog");
    }
    println!("watchdog-esb: a watchdog resets this machine {} s after the service manager last pets it", TIMEOUT_MS / 1000);
    let mut dog = dog;
    serve(granted(grant::SERVICE), |_badge, request, caps: CapList<Handle>, reply, reply_caps| {
        device::dispatch(&mut dog, request, caps, reply, reply_caps)
    })
}
