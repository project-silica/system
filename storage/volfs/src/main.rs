#![no_std]
#![no_main]

extern crate alloc;

#[cfg(feature = "harness")]
mod harness;
mod medium;

use alloc::boxed::Box;
use medium::Medium;
use silica_block::client::Disk;
use silica_block::partitions;
use silica_fs::{Error as FsError, Volume};
use silica_fs_serve::{Host, MOUNT_LABEL, Server, dir_error};
use silica_idl_rt::CapList;
use silica_interop::Format;
use silica_protocols::fs::directory::Error as DirError;
use silica_protocols::fs::volumes;
use silica_rt::ipc::{Channel, Events, Handle, serve_events};
use silica_rt::mem::Object;
use silica_rt::sys::{self, Cap, MsgInfo, ObjectType};
use silica_rt::{ProcessInfo, println, slots};

silica_rt::main!(main);

const ENDPOINT: Cap = Cap(slots::FIRST_GRANT);
const PARTITION: Cap = Cap(slots::FIRST_GRANT + 1);
const MORE: Cap = Cap(slots::FIRST_GRANT + 2);

struct Foreign {
    volume: Result<Box<dyn Volume>, DirError>,
}

impl Host for Foreign {
    type Volume = dyn Volume;

    fn volume(&mut self) -> Result<&mut (dyn Volume + 'static), DirError> {
        match &mut self.volume {
            Ok(v) => Ok(&mut **v),
            Err(e) => Err(*e),
        }
    }
}

fn mount() -> Result<(Format, Box<dyn Volume>), DirError> {
    let opener = Box::new(partitions::Client::<Channel, Handle>::from(Channel::new(PARTITION)));
    let disk = Disk::open_with(opener, 0).map_err(|e| {
        println!("volfs: its partition cannot be opened: {e:?}");
        DirError::Io
    })?;
    let mut medium = Medium::new(disk).map_err(|e| {
        println!("volfs: its partition's driver cannot be used: {e:?}");
        dir_error(e)
    })?;
    if silica_interop::probe(&mut medium).map_err(dir_error)?.is_none() {
        return Err(DirError::NoVolume);
    }
    let read_only = medium.read_only();
    silica_interop::mount(medium, read_only).map_err(|e| match e {
        FsError::Io | FsError::Corrupt => dir_error(e),
        FsError::NoRoom => DirError::NoRoom,
        _ => DirError::Invalid,
    })
}

const UNLOCKED: u64 = 1;

struct Service {
    server: Server<Foreign>,
    #[cfg(feature = "harness")]
    asked: harness::Asked,
}

impl Events for Service {
    fn call(
        &mut self,
        badge: u64,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut dyn silica_idl_rt::ReplyBuf,
        reply_caps: &mut CapList<Handle>,
    ) -> usize {
        #[cfg(feature = "harness")]
        self.asked.call(request);
        let n = self.server.call(badge, request, caps, reply, reply_caps);
        if self.server.host.volume.as_ref().is_ok_and(|v| v.failed()) {
            println!("ERROR: volfs: the device failed under a write; the volume is closed");
            silica_rt::exit(1);
        }
        n
    }

    fn signals(&mut self, _signals: u64) {
        self.server.unlocked();
    }
}

fn main(info: &'static ProcessInfo) -> i64 {
    if info.grants > 2
        && let Ok(Some(more)) = sys::inspect_slot(slots::SPACE, MORE.0)
    {
        silica_rt::mem::add_source(MORE, more.bits);
    }
    let mounted = mount();
    let said = match &mounted {
        Ok((Format::Fat, _)) => [volumes::Format::Fat.raw(), 0],
        Ok((Format::Exfat, _)) => [volumes::Format::Exfat.raw(), 0],
        Ok((Format::Ext, _)) => [volumes::Format::Ext.raw(), 0],
        Ok((Format::Iso, _)) => [volumes::Format::Iso9660.raw(), 0],
        Err(e) => [0, e.raw()],
    };
    #[cfg_attr(not(feature = "harness"), allow(unused_mut))]
    let mut volume = mounted.map(|(_, v)| v);
    #[cfg(feature = "harness")]
    let asked = volume.as_mut().map(|v| harness::mounted(&mut **v)).unwrap_or_default();
    let _ = sys::send(slots::PARENT, MsgInfo::new(MOUNT_LABEL, 2), [said[0].into(), said[1].into(), 0, 0]);
    let Ok(signals) = Object::new(ObjectType::Notification, 0) else {
        println!("ERROR: volfs: no memory for a notification");
        return 1;
    };
    let mut service = Service {
        server: Server::new(Foreign { volume }, ENDPOINT, signals.cap(), UNLOCKED, silica_rt::mem::available() / 4),
        #[cfg(feature = "harness")]
        asked,
    };
    serve_events(ENDPOINT, signals.cap(), &mut service)
}
