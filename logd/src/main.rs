#![no_std]
#![no_main]

use libsys::root::KLOG_BITS;
use logd::{Log, World};
use silica_idl_rt::CapList;
use silica_protocols::log::reader as proto;
use silica_rt::ipc::{Events, Handle, serve_events};
use silica_rt::log::{BITS, RECORD, RECORDS, directory};
use silica_rt::ring::Consumer;
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::{ProcessInfo, mem, print, println, slots};

silica_rt::main!(main);

const ADDED: u64 = 4;

struct Machine;

impl World for Machine {
    type Mapped = mem::Lent;

    fn print(&self, text: &str) {
        print!("{text}");
    }

    fn mono_ns(&self) -> u64 {
        silica_rt::clock().now()
    }

    fn wall_ns(&self) -> u64 {
        silica_rt::time::now().map_or(0, |w| w.ns)
    }

    fn ring(&self, entry: usize) -> Option<(Consumer<RECORD>, mem::Lent)> {
        ring_in(ring_slot(entry))
    }

    fn has_ring(&self, entry: usize) -> bool {
        matches!(sys::inspect_slot(slots::SPACE, ring_slot(entry).0), Ok(Some(_)))
    }
}

struct Service(Log<Machine>);

impl Events for Service {
    fn call(
        &mut self,
        _badge: u64,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut dyn silica_idl_rt::ReplyBuf,
        reply_caps: &mut CapList<Handle>,
    ) -> usize {
        if let Ok(h) = silica_idl_rt::Header::decode(request)
            && !h.reply
        {
            if h.ordinal == proto::SourcesRequest::ORDINAL {
                return self.0.answer_sources(request, caps, reply.buf(), reply_caps);
            }
            if h.ordinal == proto::ReadRecordsRequest::ORDINAL {
                return self.0.answer_records(request, caps, reply.buf(), reply_caps);
            }
        }
        proto::dispatch(&mut self.0, request, caps, reply, reply_caps)
    }

    fn deadline(&self) -> Option<u64> {
        self.0.more().then_some(0)
    }

    fn timer(&mut self) {
        self.0.drain();
    }

    fn signals(&mut self, bits: u64) {
        if bits & ADDED != 0 {
            self.0.take_rings();
        }
        self.0.drain();
        if bits & silica_rt::END != 0 {
            self.0.finish();
            silica_rt::exit(0);
        }
    }
}

fn ring_in(cap: Cap) -> Option<(Consumer<RECORD>, mem::Lent)> {
    let Ok(Some(slot)) = sys::inspect_slot(slots::SPACE, cap.0) else { return None };
    if slot.ty != ObjectType::Frame || slot.bits != BITS {
        return None;
    }
    let mapped = mem::Lent::map(cap, BITS, Rights(Rights::READ.0 | Rights::WRITE.0)).ok()?;
    let mut ring = Consumer::new(mapped.region(), RECORDS)?;
    let _ = ring.sleep();
    Some((ring, mapped))
}

fn ring_slot(entry: usize) -> Cap {
    Cap(slots::FIRST_GRANT + 3 + entry as u64)
}

fn main(info: &'static ProcessInfo) -> i64 {
    let grant = |n: u64| Cap(slots::FIRST_GRANT + n);
    let directory = match mem::peer(grant(2), directory::BITS, Rights::READ) {
        Ok(d) => d,
        Err(e) => {
            println!("ERROR: logd: no ring directory: {e:?}");
            return 1;
        }
    };
    let klog = if info.args[1] != 0 { mem::peer(grant(info.args[1]), KLOG_BITS, Rights::READ).ok() } else { None };
    let keep = mem::peer(slots::KEEP, slots::KEEP_BITS, Rights(Rights::READ.0 | Rights::WRITE.0)).ok();
    let mut service = Service(Log::new(Machine, directory, info.args[0] as usize, klog, keep));
    serve_events(grant(0), grant(1), &mut service)
}
