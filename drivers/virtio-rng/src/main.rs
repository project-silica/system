#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use silica_driver::dma::{Dma, DmaMemory};
use silica_driver::irq::Interrupt;
use silica_driver::virtio::{Buffer, Queue, Transport};
use silica_driver::{Device, DeviceError, grant, granted};
use silica_idl_rt::CapList;
use silica_protocols::entropy::device::{self, Error, ReadReply};
use silica_rt::ipc::{Handle, serve};
use silica_rt::{ProcessInfo, println};

silica_rt::main!(main);

const MOST: u32 = 256;
const WAIT_NS: u64 = 1_000_000_000;

struct Rng {
    queue: Queue,
    buffer: DmaMemory,
    interrupt: Interrupt,
    transport: Transport,
    out: [u8; MOST as usize],
}

impl Rng {
    fn give_up(&self, why: DeviceError) -> ! {
        println!("ERROR: virtio-rng: {why:?}; giving up on the device");
        self.transport.fail();
        silica_rt::exit(2)
    }
}

impl device::Server<Handle> for Rng {
    fn read<'a>(&'a mut self, count: u32) -> Result<ReadReply<'a>, Error> {
        let n = count.min(MOST);
        if n == 0 {
            return Ok(ReadReply { data: &[] });
        }
        let b = Buffer { address: self.buffer.device_address(), len: n, device_writes: true };
        if self.queue.add(&[b], 0).is_err() {
            self.give_up(DeviceError::Protocol("the queue is full with nothing in it"));
        }
        self.queue.notify();
        let deadline = silica_rt::clock().now() + WAIT_NS;
        let mut timed_out = false;
        loop {
            match self.queue.pop() {
                Ok(Some((_, written))) => {
                    let m = self.buffer.shared();
                    for (i, byte) in self.out.iter_mut().enumerate().take(written as usize) {
                        *byte = m.read8(i);
                    }
                    return Ok(ReadReply { data: &self.out[..written as usize] });
                }
                Ok(None) => {
                    if self.transport.needs_reset() {
                        self.give_up(DeviceError::Protocol("the device asks to be reset"));
                    }
                    if timed_out {
                        self.give_up(DeviceError::Timeout("the device filled no buffer"));
                    }
                    if !self.interrupt.wait(Some(deadline)) {
                        timed_out = true;
                    }
                }
                Err(e) => self.give_up(e),
            }
        }
    }
}

fn main(info: &ProcessInfo) -> i64 {
    match run(info) {
        Ok(never) => match never {},
        Err(e) => {
            println!("ERROR: virtio-rng: {e:?}");
            1
        }
    }
}

fn run(info: &ProcessInfo) -> Result<core::convert::Infallible, DeviceError> {
    let device = Device::take(info)?;
    let dma = Dma::new(&device)?;
    let transport = Transport::new(&device)?;
    transport.negotiate(&dma, 0, 0)?;
    let interrupt = Interrupt::bind(&device, 0)?;
    let queue = transport.queue(&dma, 0, 8, 1, Some(0))?;
    transport.config_interrupt(0)?;
    let buffer = dma.memory(12, true)?;
    transport.start();
    println!("virtio-rng: an entropy source, {}", if dma.confined() { "DMA confined by the IOMMU" } else { "DMA not confined" });
    let mut rng = Rng { queue, buffer, interrupt, transport, out: [0; MOST as usize] };
    serve(granted(grant::SERVICE), |_badge, request, caps: CapList<Handle>, reply, reply_caps| {
        device::dispatch(&mut rng, request, caps, reply, reply_caps)
    })
}
