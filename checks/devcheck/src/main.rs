//! Live QEMU hardware-class & kill-under-load checks (`checks=dev`).
//!
//! Automatically detects whichever hardware class is present in the VM and
//! exercises enumeration, protocol I/O, and live `devmgr::restart()` recovery:
//! - `xhci`: `qemu-xhci` + `usb-kbd` + `usb-mouse` (per-device pre-badged
//!   `Class::Input` publication, independent `describe`/`connect`, restart).
//! - `hda`: `ich9-intel-hda` + `hda-duplex` (duplex info, simultaneous
//!   playback + capture streaming with zero underruns, restart while streaming).
//! - `virtio_sound`: `virtio-sound-pci` (info, start/stream/stop/start/stream/stop
//!   reuse cycle with zero underruns, restart while streaming).
//! - `virtio_gpu`: `virtio-gpu-pci,max_outputs=2` (dual outputs, per-output
//!   `attach_output` + async `present_output` `done` notifications, hardware
//!   cursor upload/move/hide, restart).
//! - `input_pointer`: `virtio-mouse-pci` + `virtio-tablet-pci` (independent
//!   `Kind::Pointer` + `Kind::Tablet` enumeration & ring connect, restart).
//!
//! Prints `TEST <suite>.<check> PASS` per check and `DEVCHECK OK` on exit 0.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use silica_audio::{
    DIR_CAPTURE, DIR_PLAYBACK, OFF_CAPACITY, OFF_READ_POS, OFF_WAKE_FLAGS, OFF_WRITE_POS, available_frames, frame_bytes, frame_spans,
    free_frames,
};
use silica_input::{Event, RING_RECORDS};
use silica_protocols::audio::device as audio;
use silica_protocols::device::manager::{self, Class};
use silica_protocols::display::device as display;
use silica_protocols::gpu::buffer as gpu_buf;
use silica_protocols::gpu::context as gpu_ctx;
use silica_protocols::gpu::device as gpu_dev;
use silica_protocols::input::device as input;
use silica_rt::alloc::format;
use silica_rt::alloc::string::String;
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{Channel, Handle};
use silica_rt::mem::{Memory, OwnedObject, SharedMemory};
use silica_rt::mmio::Mmio;
use silica_rt::ring::Consumer;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{ProcessInfo, println, slots};

silica_rt::main!(main);

const SECOND: u64 = 1_000_000_000;
const RW: Rights = Rights(Rights::READ.0 | Rights::WRITE.0);
const RPC_LIMIT: u64 = 15 * SECOND;

type Devices = manager::Client<Channel, Handle>;
type AudioClient = audio::Client<Channel, Handle>;
type DisplayClient = display::Client<Channel, Handle>;
type InputClient = input::Client<Channel, Handle>;

fn main(_info: &'static ProcessInfo) -> i64 {
    match run() {
        Ok(()) => {
            println!("DEVCHECK OK");
            0
        }
        Err(e) => {
            println!("ERROR: devcheck: {e}");
            1
        }
    }
}

fn new_note() -> Result<OwnedObject, String> {
    OwnedObject::new(ObjectType::Notification, 0).map_err(|e| format!("notification alloc: {e:?}"))
}

fn lend(cap: Cap, rights: Rights, badge: u64) -> Result<Handle, String> {
    let slot = silica_rt::ipc::free_slot().ok_or_else(|| String::from("no free cap slot"))?;
    if let Err(e) = sys::cap_derive(slots::SPACE, slot, cap, rights, badge) {
        silica_rt::ipc::release_slot(slot);
        return Err(format!("cap_derive: {e:?}"));
    }
    Ok(Handle::new(Cap(slot)))
}

fn wait_note(note: &OwnedObject, timeout_ns: u64) -> Option<u64> {
    let deadline = silica_rt::clock().now().saturating_add(timeout_ns);
    sys::recv(note.cap(), Wait::Until(deadline)).ok().map(|m| m.badge)
}

fn wait_bits(note: &OwnedObject, want: u64, timeout_ns: u64) -> Result<u64, String> {
    let deadline = silica_rt::clock().now().saturating_add(timeout_ns);
    let mut got = 0u64;
    while got & want != want {
        match sys::recv(note.cap(), Wait::Until(deadline)) {
            Ok(m) => got |= m.badge,
            Err(e) => return Err(format!("timed out waiting for bits {want:#x} (got {got:#x}): {e:?}")),
        }
    }
    Ok(got)
}

fn list_all(devices: &mut Devices, class: Class) -> Result<Vec<(u32, String)>, String> {
    let mut out = Vec::new();
    let mut from = 0u32;
    loop {
        let r = devices.list(class, from).map_err(|e| format!("list({class:?}): {e:?}"))?;
        for d in r.devices.iter() {
            out.push((d.id, String::from(d.driver)));
        }
        if r.next == 0 {
            return Ok(out);
        }
        from = r.next;
    }
}

fn watch_class(devices: &mut Devices, class: Class, note: &OwnedObject, badge: u64) -> Result<(), String> {
    let cap = lend(note.cap(), Rights::WRITE, badge)?;
    devices.watch(class, cap).map_err(|e| format!("watch({class:?}): {e:?}"))?;
    Ok(())
}

fn open_device(devices: &mut Devices, id: u32, gone: Option<(&OwnedObject, u64)>) -> Result<Handle, String> {
    let gone_cap = match gone {
        Some((n, b)) => Some(lend(n.cap(), Rights::WRITE, b)?),
        None => None,
    };
    Ok(devices.open(id, gone_cap).map_err(|e| format!("open({id:#x}): {e:?}"))?.driver)
}

fn run() -> Result<(), String> {
    let mut devices = Devices::from(Channel::new(Cap(slots::FIRST_GRANT)));
    let changed = new_note()?;
    watch_class(&mut devices, Class::Usb, &changed, 1)?;
    watch_class(&mut devices, Class::Audio, &changed, 2)?;
    watch_class(&mut devices, Class::Display, &changed, 4)?;
    watch_class(&mut devices, Class::Input, &changed, 8)?;

    let deadline = silica_rt::clock().now().saturating_add(30 * SECOND);
    loop {
        let usb = list_all(&mut devices, Class::Usb)?;
        if let Some((usb_id, _)) = usb.iter().find(|(_, drv)| drv == "xhci") {
            return check_xhci(&mut devices, *usb_id);
        }

        let aud = list_all(&mut devices, Class::Audio)?;
        if let Some((hda_id, _)) = aud.iter().find(|(_, drv)| drv == "hda") {
            return check_hda(&mut devices, *hda_id);
        }
        if let Some((snd_id, _)) = aud.iter().find(|(_, drv)| drv == "virtio-sound") {
            return check_virtio_sound(&mut devices, *snd_id);
        }

        let disp = list_all(&mut devices, Class::Display)?;
        if let Some((gpu_id, _)) = disp.iter().find(|(_, drv)| drv == "virtio-gpu") {
            return check_virtio_gpu(&mut devices, *gpu_id);
        }

        let inputs = list_all(&mut devices, Class::Input)?;
        let virtio_inputs: Vec<u32> = inputs.iter().filter(|(_, drv)| drv == "virtio-input").map(|(id, _)| *id).collect();
        if virtio_inputs.len() >= 2 && usb.is_empty() {
            return check_input_pointer(&mut devices, virtio_inputs[0], virtio_inputs[1]);
        }

        if sys::recv(changed.cap(), Wait::Until(deadline)).is_err() {
            return Err(format!(
                "no recognized test device appeared in 30 s (usb={usb:?} audio={aud:?} display={disp:?} input={inputs:?})"
            ));
        }
    }
}

// ---------------------------------------------------------------------------
// Input ring helper (shared by xhci & input_pointer)
// ---------------------------------------------------------------------------

struct InputConn {
    _driver: Handle,
    _ring: Memory,
    consumer: Consumer<8>,
    events: Option<OwnedObject>,
}

impl InputConn {
    fn pop_matching<F>(&mut self, label: &str, mut pred: F) -> Result<Option<Event>, String>
    where
        F: FnMut(Event) -> bool,
    {
        loop {
            match self.consumer.pop() {
                Ok(Some(raw)) => {
                    if let Some(ev) = Event::decode(raw)
                        && pred(ev)
                    {
                        return Ok(Some(ev));
                    }
                }
                Ok(None) => return Ok(None),
                Err(e) => return Err(format!("{label}: input ring broken: {e:?}")),
            }
        }
    }

    fn wait_event<F>(&mut self, label: &str, timeout_ns: u64, mut pred: F) -> Result<Event, String>
    where
        F: FnMut(Event) -> bool,
    {
        let ev_cap = self.events.as_ref().ok_or_else(|| format!("{label}: missing owned event notification"))?.cap();
        let deadline = silica_rt::clock().now().saturating_add(timeout_ns);
        loop {
            if let Some(ev) = self.pop_matching(label, &mut pred)? {
                return Ok(ev);
            }
            if !self.consumer.sleep() {
                continue;
            }
            if let Err(e) = sys::recv(ev_cap, Wait::Until(deadline)) {
                return Err(format!("{label}: timed out waiting for input event: {e:?}"));
            }
        }
    }
}

fn is_key_event(ev: Event) -> bool {
    matches!(ev, Event::Key { .. })
}

fn is_pointer_event(ev: Event) -> bool {
    matches!(ev, Event::RelMotion { .. } | Event::AbsMotion { .. } | Event::Button { .. })
}

fn connect_input(
    devices: &mut Devices,
    id: u32,
    expected_kind: Option<input::Kind>,
    gone: (&OwnedObject, u64),
    shared_events: Option<(&OwnedObject, u64)>,
) -> Result<(input::Kind, String, InputConn), String> {
    let driver = open_device(devices, id, Some(gone))?;
    let mut client = InputClient::from(Channel::within(driver.cap(), RPC_LIMIT));
    let (kind, name) = {
        let d = client.describe().map_err(|e| format!("input({id:#x}).describe: {e:?}"))?;
        (d.kind, String::from(d.name))
    };
    if let Some(want) = expected_kind
        && kind != want
    {
        return Err(format!("input({id:#x}) reported kind {kind:?}, expected {want:?}"));
    }
    let ring = Memory::new(12).map_err(|e| format!("input ring alloc: {e:?}"))?;
    let mut consumer = Consumer::<8>::new(ring.shared(), RING_RECORDS).ok_or_else(|| String::from("Consumer::new failed"))?;
    if !consumer.sleep() {
        return Err(String::from("fresh input ring was not empty"));
    }
    let (owned_events, event_cap) = match shared_events {
        Some((note, badge)) => (None, lend(note.cap(), Rights::WRITE, badge)?),
        None => {
            let note = new_note()?;
            let cap = lend(note.cap(), Rights::WRITE, 1)?;
            (Some(note), cap)
        }
    };
    client.connect(lend(ring.frame(), RW, 0)?, event_cap).map_err(|e| format!("input({id:#x}).connect: {e:?}"))?;
    Ok((kind, name, InputConn { _driver: driver, _ring: ring, consumer, events: owned_events }))
}

// ---------------------------------------------------------------------------
// Suite 1: xHCI (qemu-xhci + usb-kbd + usb-mouse)
// ---------------------------------------------------------------------------

fn wait_usb_hids(devices: &mut Devices, watch: &OwnedObject, timeout_ns: u64) -> Result<(u32, u32), String> {
    let deadline = silica_rt::clock().now().saturating_add(timeout_ns);
    loop {
        let list = list_all(devices, Class::Input)?;
        let kbd = list.iter().find(|(_, drv)| drv == "usbkbd").map(|(id, _)| *id);
        let mouse = list.iter().find(|(_, drv)| drv == "usbmouse").map(|(id, _)| *id);
        if let (Some(k), Some(m)) = (kbd, mouse)
            && k != m
        {
            return Ok((k, m));
        }
        if sys::recv(watch.cap(), Wait::Until(deadline)).is_err() {
            return Err(format!("timed out waiting for usbkbd + usbmouse (saw {list:?})"));
        }
    }
}

fn check_xhci(devices: &mut Devices, usb_id: u32) -> Result<(), String> {
    println!("devcheck: running xhci suite on controller {usb_id:#x}");
    let in_watch = new_note()?;
    watch_class(devices, Class::Input, &in_watch, 1)?;

    let (kbd_id, mouse_id) = wait_usb_hids(devices, &in_watch, 15 * SECOND)?;
    println!("devcheck: xhci published usbkbd={kbd_id:#x}, usbmouse={mouse_id:#x}");
    println!("TEST xhci.enumerate PASS");

    let gone = new_note()?;
    let (_, kbd_name, mut kbd_conn) = connect_input(devices, kbd_id, Some(input::Kind::Keyboard), (&gone, 1), None)?;
    let (_, mouse_name, mut mouse_conn) = connect_input(devices, mouse_id, Some(input::Kind::Pointer), (&gone, 2), None)?;
    println!("devcheck: xhci connected '{kbd_name}' (Keyboard) + '{mouse_name}' (Pointer)");
    println!("devcheck: xhci ready for events");
    let key_ev = kbd_conn.wait_event("usbkbd", 10 * SECOND, is_key_event)?;
    let ptr_ev = mouse_conn.wait_event("usbmouse", 10 * SECOND, is_pointer_event)?;
    println!("devcheck: xhci received key={key_ev:?}, pointer={ptr_ev:?}");
    println!("TEST xhci.connect PASS");

    // Watch Input with a fresh notification before restarting xhci so no
    // child publication event can be missed.
    let re_watch = new_note()?;
    watch_class(devices, Class::Input, &re_watch, 1)?;
    let t0 = silica_rt::clock().now();
    devices.restart(usb_id).map_err(|e| format!("restart xhci({usb_id:#x}): {e:?}"))?;

    wait_bits(&gone, 1 | 2, 5 * SECOND).map_err(|e| format!("xhci child gone notifications: {e}"))?;
    drop(kbd_conn);
    drop(mouse_conn);

    let (kbd_id2, mouse_id2) = wait_usb_hids(devices, &re_watch, 15 * SECOND)?;
    let gone2 = new_note()?;
    let (_, _, mut kbd_conn2) = connect_input(devices, kbd_id2, Some(input::Kind::Keyboard), (&gone2, 1), None)?;
    let (_, _, mut mouse_conn2) = connect_input(devices, mouse_id2, Some(input::Kind::Pointer), (&gone2, 2), None)?;
    let elapsed_ms = (silica_rt::clock().now() - t0) / 1_000_000;
    println!("devcheck: xhci ready after restart");
    let key_ev2 = kbd_conn2.wait_event("usbkbd post-restart", 10 * SECOND, is_key_event)?;
    let ptr_ev2 = mouse_conn2.wait_event("usbmouse post-restart", 10 * SECOND, is_pointer_event)?;
    println!(
        "devcheck: xhci restarted & re-connected usbkbd={kbd_id2:#x}, usbmouse={mouse_id2:#x} in {elapsed_ms} ms (key={key_ev2:?}, pointer={ptr_ev2:?})"
    );
    println!("TEST xhci.restart PASS");
    Ok(())
}

// ---------------------------------------------------------------------------
// Audio ring helpers (shared by hda & virtio_sound)
// ---------------------------------------------------------------------------

const AUDIO_RING_BITS: u8 = 16; // 64 KiB (>= 16 periods @ 48 kHz stereo s16/s24)

fn write_pattern(mem: &Mmio, mut off: usize, mut len: usize, seed: u8) {
    let mut pat = [0u8; 256];
    for (i, b) in pat.iter_mut().enumerate() {
        *b = seed.wrapping_add((i as u8).wrapping_mul(3));
    }
    while len > 0 {
        let chunk = len.min(pat.len());
        mem.write_bytes(off, &pat[..chunk]);
        off += chunk;
        len -= chunk;
    }
}

fn top_up_playback(mem: &Mmio, wp: &mut u32, cap_frames: u32, fb: usize, seed: u8) -> u32 {
    let rp = mem.load_acquire32(OFF_READ_POS);
    let free = free_frames(*wp, rp, cap_frames);
    if free == 0 {
        return 0;
    }
    if let Some((o1, l1, o2, l2)) = frame_spans(*wp, free, cap_frames, fb) {
        if l1 > 0 {
            write_pattern(mem, o1, l1, seed);
        }
        if l2 > 0 {
            write_pattern(mem, o2, l2, seed ^ 0x55);
        }
        *wp = wp.wrapping_add(free);
        mem.store_release32(OFF_WRITE_POS, *wp);
    }
    free
}

fn drain_capture(mem: &Mmio, rp: &mut u32, cap_frames: u32) -> u32 {
    let wp = mem.load_acquire32(OFF_WRITE_POS);
    let avail = available_frames(wp, *rp, cap_frames);
    if avail > 0 {
        *rp = rp.wrapping_add(avail);
        mem.store_release32(OFF_READ_POS, *rp);
    }
    avail
}

struct AudioStream {
    ring: SharedMemory,
    cap_frames: u32,
    fb: usize,
    pos: u32,
}

fn open_audio_stream(
    client: &mut AudioClient,
    dir: audio::Direction,
    fb: usize,
    note: &OwnedObject,
    badge: u64,
) -> Result<AudioStream, String> {
    let ring = SharedMemory::new(AUDIO_RING_BITS).map_err(|e| format!("audio ring alloc: {e:?}"))?;
    client
        .open_stream(dir, lend(ring.frame(), RW, 0)?, lend(note.cap(), Rights::WRITE, badge)?)
        .map_err(|e| format!("open_stream({dir:?}): {e:?}"))?;
    let mem = ring.shared();
    let cap_frames = mem.load_acquire32(OFF_CAPACITY);
    if cap_frames == 0 {
        return Err(format!("open_stream({dir:?}) left capacity_frames == 0"));
    }
    mem.store_release32(OFF_WAKE_FLAGS, 1);
    if dir == audio::Direction::Capture {
        mem.store_release32(OFF_READ_POS, 0);
    }
    Ok(AudioStream { ring, cap_frames, fb, pos: 0 })
}

fn stream_playback_periods(
    client: &mut AudioClient,
    pb: &mut AudioStream,
    note: &OwnedObject,
    want_periods: u32,
    timeout_ns: u64,
) -> Result<audio::Stats, String> {
    let mem = pb.ring.shared();
    let deadline = silica_rt::clock().now().saturating_add(timeout_ns);
    let mut got_periods = 0u32;
    while got_periods < want_periods {
        let now = silica_rt::clock().now();
        if now >= deadline {
            return Err(format!("timed out after {got_periods}/{want_periods} playback periods"));
        }
        match sys::recv(note.cap(), Wait::Until(deadline)) {
            Ok(_) => {
                got_periods += 1;
                top_up_playback(&mem, &mut pb.pos, pb.cap_frames, pb.fb, got_periods as u8);
            }
            Err(e) => return Err(format!("playback wait failed after {got_periods}/{want_periods} periods: {e:?}")),
        }
    }
    let st = client.stats(audio::Direction::Playback).map_err(|e| format!("stats(Playback): {e:?}"))?.stats;
    Ok(st)
}

// ---------------------------------------------------------------------------
// Suite 2: Intel HDA (ich9-intel-hda + hda-duplex)
// ---------------------------------------------------------------------------

fn check_hda(devices: &mut Devices, hda_id: u32) -> Result<(), String> {
    println!("devcheck: running hda suite on device {hda_id:#x}");
    let gone = new_note()?;
    let drv = open_device(devices, hda_id, Some((&gone, 1)))?;
    let mut client = AudioClient::from(Channel::within(drv.cap(), RPC_LIMIT));

    let (name, dirs, rate, ch, period_frames, format) = {
        let info = client.info().map_err(|e| format!("hda.info: {e:?}"))?.info;
        (String::from(info.name), info.directions, info.sample_rate_hz, info.channels, info.period_frames, info.format)
    };
    println!("devcheck: hda '{name}' dirs={dirs:#x} {rate} Hz {ch} ch period={period_frames} fmt={format:?}");
    if dirs & (DIR_PLAYBACK | DIR_CAPTURE) != (DIR_PLAYBACK | DIR_CAPTURE) {
        return Err(format!("hda directions {dirs:#x} missing playback|capture"));
    }
    if rate != 48_000 || ch != 2 || period_frames == 0 {
        return Err(format!("hda unexpected geometry: rate={rate} ch={ch} period={period_frames}"));
    }
    let fb = frame_bytes(ch, format).ok_or_else(|| format!("hda invalid format {format:?}"))?;
    println!("TEST hda.info PASS");

    // Open both playback and capture streams, pre-fill playback, start both.
    let ev = new_note()?;
    let mut pb = open_audio_stream(&mut client, audio::Direction::Playback, fb, &ev, 1)?;
    let mut cap = open_audio_stream(&mut client, audio::Direction::Capture, fb, &ev, 2)?;

    let pb_mem = pb.ring.shared();
    let cap_mem = cap.ring.shared();
    top_up_playback(&pb_mem, &mut pb.pos, pb.cap_frames, pb.fb, 0x11);

    client.start(audio::Direction::Playback).map_err(|e| format!("hda.start(Playback): {e:?}"))?;
    client.start(audio::Direction::Capture).map_err(|e| format!("hda.start(Capture): {e:?}"))?;

    let deadline = silica_rt::clock().now().saturating_add(10 * SECOND);
    let (mut pb_periods, mut cap_periods) = (0u32, 0u32);
    while pb_periods < 4 || cap_periods < 2 {
        match sys::recv(ev.cap(), Wait::Until(deadline)) {
            Ok(msg) => {
                if msg.badge & 1 != 0 {
                    pb_periods += 1;
                    top_up_playback(&pb_mem, &mut pb.pos, pb.cap_frames, pb.fb, pb_periods as u8);
                }
                if msg.badge & 2 != 0 {
                    cap_periods += 1;
                    drain_capture(&cap_mem, &mut cap.pos, cap.cap_frames);
                }
            }
            Err(e) => return Err(format!("hda duplex wait failed (pb={pb_periods}/4 cap={cap_periods}/2): {e:?}")),
        }
    }

    let pb_st = client.stats(audio::Direction::Playback).map_err(|e| format!("hda.stats(Playback): {e:?}"))?.stats;
    let cap_st = client.stats(audio::Direction::Capture).map_err(|e| format!("hda.stats(Capture): {e:?}"))?.stats;
    println!(
        "devcheck: hda duplex stats: pb(frames={}, underruns={}, run={}) cap(frames={}, overruns={}, run={})",
        pb_st.frames_transferred, pb_st.underruns, pb_st.running, cap_st.frames_transferred, cap_st.underruns, cap_st.running
    );
    if !pb_st.running || pb_st.frames_transferred == 0 || pb_st.underruns != 0 {
        return Err(format!("hda playback stats bad: {pb_st:?}"));
    }
    if !cap_st.running || cap_st.frames_transferred == 0 || cap_st.underruns != 0 {
        return Err(format!("hda capture stats bad: {cap_st:?}"));
    }
    client.stop(audio::Direction::Playback).map_err(|e| format!("hda.stop(Playback): {e:?}"))?;
    client.stop(audio::Direction::Capture).map_err(|e| format!("hda.stop(Capture): {e:?}"))?;
    println!("TEST hda.stream PASS");

    // Restart while actively streaming playback DMA.
    top_up_playback(&pb_mem, &mut pb.pos, pb.cap_frames, pb.fb, 0x22);
    client.start(audio::Direction::Playback).map_err(|e| format!("hda.start before restart: {e:?}"))?;
    if wait_note(&ev, 5 * SECOND).is_none() {
        return Err(String::from("hda did not deliver a period IRQ before restart"));
    }
    let t0 = silica_rt::clock().now();
    devices.restart(hda_id).map_err(|e| format!("restart hda({hda_id:#x}): {e:?}"))?;
    wait_bits(&gone, 1, 5 * SECOND).map_err(|e| format!("hda gone notification: {e}"))?;
    drop(pb);
    drop(cap);
    drop(client);
    drop(drv);

    // Re-open restarted hda and verify clean playback streaming.
    let gone2 = new_note()?;
    let drv2 = open_device(devices, hda_id, Some((&gone2, 1)))?;
    let mut client2 = AudioClient::from(Channel::within(drv2.cap(), RPC_LIMIT));
    let _ = client2.info().map_err(|e| format!("hda2.info: {e:?}"))?;
    let ev2 = new_note()?;
    let mut pb2 = open_audio_stream(&mut client2, audio::Direction::Playback, fb, &ev2, 1)?;
    let pb2_mem = pb2.ring.shared();
    top_up_playback(&pb2_mem, &mut pb2.pos, pb2.cap_frames, pb2.fb, 0x33);
    client2.start(audio::Direction::Playback).map_err(|e| format!("hda2.start: {e:?}"))?;
    let elapsed_ms = (silica_rt::clock().now() - t0) / 1_000_000;
    let st2 = stream_playback_periods(&mut client2, &mut pb2, &ev2, 2, 10 * SECOND)?;
    if !st2.running || st2.frames_transferred == 0 || st2.underruns != 0 {
        return Err(format!("hda post-restart stats bad: {st2:?}"));
    }
    client2.stop(audio::Direction::Playback).map_err(|e| format!("hda2.stop: {e:?}"))?;
    println!("devcheck: hda restarted & resumed playback in {elapsed_ms} ms");
    println!("TEST hda.restart PASS");
    Ok(())
}

// ---------------------------------------------------------------------------
// Suite 3: Virtio-Sound (virtio-sound-pci)
// ---------------------------------------------------------------------------

fn check_virtio_sound(devices: &mut Devices, snd_id: u32) -> Result<(), String> {
    println!("devcheck: running virtio_sound suite on device {snd_id:#x}");
    let gone = new_note()?;
    let drv = open_device(devices, snd_id, Some((&gone, 1)))?;
    let mut client = AudioClient::from(Channel::within(drv.cap(), RPC_LIMIT));

    let (name, dirs, rate, ch, period_frames, format) = {
        let info = client.info().map_err(|e| format!("virtio-sound.info: {e:?}"))?.info;
        (String::from(info.name), info.directions, info.sample_rate_hz, info.channels, info.period_frames, info.format)
    };
    println!("devcheck: virtio-sound '{name}' dirs={dirs:#x} {rate} Hz {ch} ch period={period_frames} fmt={format:?}");
    if dirs & DIR_PLAYBACK == 0 {
        return Err(format!("virtio-sound directions {dirs:#x} missing playback"));
    }
    if rate != 48_000 || ch != 2 || period_frames == 0 {
        return Err(format!("virtio-sound unexpected geometry: rate={rate} ch={ch} period={period_frames}"));
    }
    let fb = frame_bytes(ch, format).ok_or_else(|| format!("virtio-sound invalid format {format:?}"))?;
    println!("TEST virtio_sound.info PASS");

    // Start -> stream >= 4 periods (underruns == 0) -> stop -> start -> stream >= 2 periods -> stop
    // (explicitly exercises Virtio 1.2 HwPcmState RELEASE -> SET_PARAMS -> PREPARE -> START reuse).
    let ev = new_note()?;
    let mut pb = open_audio_stream(&mut client, audio::Direction::Playback, fb, &ev, 1)?;
    let pb_mem = pb.ring.shared();
    top_up_playback(&pb_mem, &mut pb.pos, pb.cap_frames, pb.fb, 0x41);

    client.start(audio::Direction::Playback).map_err(|e| format!("virtio-sound.start #1: {e:?}"))?;
    let st1 = stream_playback_periods(&mut client, &mut pb, &ev, 4, 10 * SECOND)?;
    println!("devcheck: virtio-sound run #1 stats: {st1:?}");
    if !st1.running || st1.frames_transferred == 0 || st1.underruns != 0 {
        return Err(format!("virtio-sound run #1 stats bad: {st1:?}"));
    }
    client.stop(audio::Direction::Playback).map_err(|e| format!("virtio-sound.stop #1: {e:?}"))?;

    // Drain any buffered notification bit before starting cycle #2.
    let _ = sys::recv(ev.cap(), Wait::Poll);
    top_up_playback(&pb_mem, &mut pb.pos, pb.cap_frames, pb.fb, 0x42);

    client.start(audio::Direction::Playback).map_err(|e| format!("virtio-sound.start #2: {e:?}"))?;
    let st2 = stream_playback_periods(&mut client, &mut pb, &ev, 2, 10 * SECOND)?;
    println!("devcheck: virtio-sound run #2 stats: {st2:?}");
    if !st2.running || st2.frames_transferred <= st1.frames_transferred || st2.underruns != 0 {
        return Err(format!("virtio-sound run #2 stats bad: {st2:?} (prev={})", st1.frames_transferred));
    }
    client.stop(audio::Direction::Playback).map_err(|e| format!("virtio-sound.stop #2: {e:?}"))?;
    println!("TEST virtio_sound.stream PASS");

    // Restart while streaming.
    let _ = sys::recv(ev.cap(), Wait::Poll);
    top_up_playback(&pb_mem, &mut pb.pos, pb.cap_frames, pb.fb, 0x43);
    client.start(audio::Direction::Playback).map_err(|e| format!("virtio-sound.start before restart: {e:?}"))?;
    if wait_note(&ev, 5 * SECOND).is_none() {
        return Err(String::from("virtio-sound did not deliver a period IRQ before restart"));
    }
    let t0 = silica_rt::clock().now();
    devices.restart(snd_id).map_err(|e| format!("restart virtio-sound({snd_id:#x}): {e:?}"))?;
    wait_bits(&gone, 1, 5 * SECOND).map_err(|e| format!("virtio-sound gone notification: {e}"))?;
    drop(pb);
    drop(client);
    drop(drv);

    // Re-open restarted virtio-sound and verify clean streaming.
    let gone2 = new_note()?;
    let drv2 = open_device(devices, snd_id, Some((&gone2, 1)))?;
    let mut client2 = AudioClient::from(Channel::within(drv2.cap(), RPC_LIMIT));
    let _ = client2.info().map_err(|e| format!("virtio-sound2.info: {e:?}"))?;
    let ev2 = new_note()?;
    let mut pb2 = open_audio_stream(&mut client2, audio::Direction::Playback, fb, &ev2, 1)?;
    let pb2_mem = pb2.ring.shared();
    top_up_playback(&pb2_mem, &mut pb2.pos, pb2.cap_frames, pb2.fb, 0x44);
    client2.start(audio::Direction::Playback).map_err(|e| format!("virtio-sound2.start: {e:?}"))?;
    let elapsed_ms = (silica_rt::clock().now() - t0) / 1_000_000;
    let st3 = stream_playback_periods(&mut client2, &mut pb2, &ev2, 2, 10 * SECOND)?;
    if !st3.running || st3.frames_transferred == 0 || st3.underruns != 0 {
        return Err(format!("virtio-sound post-restart stats bad: {st3:?}"));
    }
    client2.stop(audio::Direction::Playback).map_err(|e| format!("virtio-sound2.stop: {e:?}"))?;
    println!("devcheck: virtio_sound restarted & resumed playback in {elapsed_ms} ms");
    println!("TEST virtio_sound.restart PASS");
    Ok(())
}

// ---------------------------------------------------------------------------
// Suite 4: Virtio-GPU (virtio-gpu-pci,max_outputs=2)
// ---------------------------------------------------------------------------

fn scanout_bits(width: u32, height: u32) -> Result<u8, String> {
    let bytes = (width as usize)
        .checked_mul(height as usize)
        .and_then(|p| p.checked_mul(4))
        .ok_or_else(|| format!("scanout size overflow for {width}x{height}"))?;
    let pow2 = bytes.max(4096).next_power_of_two();
    Ok(pow2.trailing_zeros() as u8)
}

fn check_virtio_gpu(devices: &mut Devices, gpu_id: u32) -> Result<(), String> {
    println!("devcheck: running virtio_gpu suite on device {gpu_id:#x}");
    let gone = new_note()?;
    let drv = open_device(devices, gpu_id, Some((&gone, 1)))?;
    let mut client = DisplayClient::from(Channel::within(drv.cap(), RPC_LIMIT));

    let outs: Vec<(u32, u32, u32)> = {
        let r = client.outputs().map_err(|e| format!("virtio-gpu.outputs: {e:?}"))?;
        r.outputs.iter().map(|o| (o.id, o.mode.width, o.mode.height)).collect()
    };
    println!("devcheck: virtio-gpu outputs: {outs:?}");
    if outs.is_empty() {
        return Err(String::from("virtio-gpu reported 0 enabled outputs"));
    }
    for &(id, w, h) in &outs {
        if w == 0 || h == 0 {
            return Err(format!("virtio-gpu output {id} has invalid mode {w}x{h}"));
        }
    }
    println!("TEST virtio_gpu.outputs PASS");

    // Allocate full scanout-sized frames for every enabled output so attach_output
    // enters OutputBacking::ZeroCopy (direct IOMMU fast path).
    let bits0 = scanout_bits(outs[0].1, outs[0].2)?;
    let mut fbs: Vec<SharedMemory> = Vec::with_capacity(outs.len());
    for (idx, &(id, w, h)) in outs.iter().enumerate() {
        let bits = scanout_bits(w, h)?;
        let fb = SharedMemory::new(bits).map_err(|e| format!("gpu fb{idx} alloc(order={bits}): {e:?}"))?;
        let fill_h = h.min(64) as usize;
        write_pattern(&fb.shared(), 0, fill_h * (w as usize) * 4, 0x30u8.wrapping_add((idx as u8) * 0x40));
        client.attach_output(id, lend(fb.frame(), Rights::READ, 0)?).map_err(|e| format!("attach_output({id}): {e:?}"))?;
        fbs.push(fb);
    }

    let r0 = display::Rect { x: 0, y: 0, width: outs[0].1.min(64), height: outs[0].2.min(64) };

    // Present #1: pipeline two simultaneous linear full-scanout presents to exercise
    // OutputBacking::ZeroCopy + multi-slot PresentPool (dual-output when 2+ outputs
    // are enabled, or two pipelined tiles on output 0 under headless `-display none`).
    let done = new_note()?;
    client
        .present_output(outs[0].0, r0.clone(), 0, outs[0].1, Some(lend(done.cap(), Rights::WRITE, 1)?))
        .map_err(|e| format!("present_output(0, zero-copy): {e:?}"))?;
    if outs.len() >= 2 {
        let r1 = display::Rect { x: 0, y: 0, width: outs[1].1.min(64), height: outs[1].2.min(64) };
        client
            .present_output(outs[1].0, r1, 0, outs[1].1, Some(lend(done.cap(), Rights::WRITE, 2)?))
            .map_err(|e| format!("present_output(1, zero-copy): {e:?}"))?;
    } else {
        let x2 = if outs[0].1 >= r0.width * 2 { r0.width } else { 0 };
        let r0b = display::Rect { x: x2, y: 0, width: r0.width, height: r0.height };
        client
            .present_output(outs[0].0, r0b, 0, outs[0].1, Some(lend(done.cap(), Rights::WRITE, 2)?))
            .map_err(|e| format!("present_output(0b, zero-copy): {e:?}"))?;
    }
    wait_bits(&done, 1 | 2, 5 * SECOND).map_err(|e| format!("virtio-gpu zero-copy present done notifications: {e}"))?;

    // Present #2: non-scanout stride (stride != mode_w, height > 1) exercises demote_to_copied.
    let demote_stride = if r0.width != outs[0].1 { r0.width } else { outs[0].1 + 1 };
    let done_demote = new_note()?;
    client
        .present_output(outs[0].0, r0.clone(), 0, demote_stride, Some(lend(done_demote.cap(), Rights::WRITE, 1)?))
        .map_err(|e| format!("present_output(0, demote): {e:?}"))?;
    wait_bits(&done_demote, 1, 5 * SECOND).map_err(|e| format!("virtio-gpu demote present done notification: {e}"))?;

    // Exercise 64x64 RGBA hardware cursor: upload+show, move, hide.
    let cursor = SharedMemory::new(14).map_err(|e| format!("gpu cursor alloc: {e:?}"))?;
    write_pattern(&cursor.shared(), 0, 64 * 64 * 4, 0xFF);
    client
        .set_cursor(outs[0].0, Some(lend(cursor.frame(), Rights::READ, 0)?), 10, 10, 0, 0)
        .map_err(|e| format!("set_cursor(show): {e:?}"))?;
    client.set_cursor(outs[0].0, None, 24, 32, 0, 0).map_err(|e| format!("set_cursor(move): {e:?}"))?;
    client.set_cursor(outs[0].0, None, i32::MIN, i32::MIN, 0, 0).map_err(|e| format!("set_cursor(hide): {e:?}"))?;
    let modes = new_note()?;
    let id = outs[0].0;
    client
        .watch_modes(id, lend(fbs[0].frame(), Rights::READ, 0)?, lend(modes.cap(), Rights::WRITE, 1)?)
        .map_err(|e| format!("watch modes: {e:?}"))?;
    let (w, h) = if outs[0].1 == 800 { (1024, 768) } else { (800, 600) };
    if client.select_mode(id, lend(cursor.frame(), Rights::READ, 0)?, w, h).is_ok() {
        return Err(String::from("unrelated frame changed mode"));
    }
    if client.select_mode(id, lend(fbs[0].frame(), Rights::READ, 0)?, u32::MAX, 0).is_ok() {
        return Err(String::from("invalid mode accepted"));
    }
    client.select_mode(id, lend(fbs[0].frame(), Rights::READ, 0)?, w, h).map_err(|e| format!("select mode: {e:?}"))?;
    wait_bits(&modes, 1, 5 * SECOND)?;
    let mode = client.mode().map_err(|e| format!("mode: {e:?}"))?.mode;
    if (mode.width, mode.height) != (w, h) {
        return Err(String::from("wrong mode after signal"));
    }
    if client.attach_output(id, lend(cursor.frame(), Rights::READ, 0)?).is_ok() {
        return Err("a second frame took over before revocation".into());
    }
    drop(fbs.remove(0));
    let resized = SharedMemory::new(scanout_bits(w, h)?).map_err(|e| format!("new frame: {e:?}"))?;
    client.attach_output(id, lend(resized.frame(), Rights::READ, 0)?).map_err(|e| format!("new attach: {e:?}"))?;
    client.present_output(id, r0.clone(), 0, w, None).map_err(|e| format!("new present: {e:?}"))?;
    println!("devcheck: live mode {w}x{h} attached and presented");
    println!("TEST virtio_gpu.present PASS");

    // If hardware offers 3D/Venus/Blob (`Class::Gpu` published by `virtio-gpu`), exercise
    // real hardware contexts, IOMMU-backed blobs, export/attach, hostile OOM/malformed submit
    // refusal, and live `CapRevoke` teardown without disturbing the root context.
    let gpus = list_all(devices, Class::Gpu)?;
    if let Some((gpu3d_id, _)) = gpus.iter().find(|(_, drv)| drv == "virtio-gpu") {
        check_virtio_gpu_3d(devices, *gpu3d_id)?;
    }

    // Restart virtio-gpu, verify gone fires, re-open, re-attach full scanout frame and present.
    let t0 = silica_rt::clock().now();
    devices.restart(gpu_id).map_err(|e| format!("restart virtio-gpu({gpu_id:#x}): {e:?}"))?;
    wait_bits(&gone, 1, 5 * SECOND).map_err(|e| format!("virtio-gpu gone notification: {e}"))?;
    drop(cursor);
    drop(fbs);
    drop(client);
    drop(drv);

    let gone2 = new_note()?;
    let drv2 = open_device(devices, gpu_id, Some((&gone2, 1)))?;
    let mut client2 = DisplayClient::from(Channel::within(drv2.cap(), RPC_LIMIT));
    let outs2_len = client2.outputs().map_err(|e| format!("virtio-gpu2.outputs: {e:?}"))?.outputs.len();
    if outs2_len != outs.len() {
        return Err(format!("virtio-gpu after restart reported {outs2_len} outputs, expected {}", outs.len()));
    }
    let fb2 = SharedMemory::new(bits0).map_err(|e| format!("gpu fb2 alloc(order={bits0}): {e:?}"))?;
    write_pattern(&fb2.shared(), 0, (r0.height as usize) * (outs[0].1 as usize) * 4, 0x90);
    client2.attach_output(outs[0].0, lend(fb2.frame(), Rights::READ, 0)?).map_err(|e| format!("attach_output2(0): {e:?}"))?;
    let done2 = new_note()?;
    client2
        .present_output(outs[0].0, r0.clone(), 0, outs[0].1, Some(lend(done2.cap(), Rights::WRITE, 1)?))
        .map_err(|e| format!("present_output2(0): {e:?}"))?;
    wait_bits(&done2, 1, 5 * SECOND).map_err(|e| format!("virtio-gpu post-restart done notification: {e}"))?;
    let elapsed_ms = (silica_rt::clock().now() - t0) / 1_000_000;
    println!("devcheck: virtio_gpu restarted & presented in {elapsed_ms} ms");
    println!("TEST virtio_gpu.restart PASS");
    Ok(())
}

fn check_virtio_gpu_3d(devices: &mut Devices, gpu3d_id: u32) -> Result<(), String> {
    println!("devcheck: exercising live 3D/Venus GPU on {gpu3d_id:#x}");
    let drv = open_device(devices, gpu3d_id, None)?;
    let mut root_dev = gpu_dev::Client::<Channel, Handle>::from(Channel::within(drv.cap(), RPC_LIMIT));
    let (supports_3d, supports_blob, supports_venus) = {
        let rep = root_dev.info().map_err(|e| format!("gpu.info: {e:?}"))?;
        println!(
            "devcheck: gpu info name='{}' 3d={} blob={} venus={} shm={} MiB",
            rep.info.name,
            rep.info.supports_3d,
            rep.info.supports_blob,
            rep.info.supports_venus,
            rep.info.host_visible_bytes / (1024 * 1024)
        );
        (rep.info.supports_3d, rep.info.supports_blob, rep.info.supports_venus)
    };
    let capset_ids: Vec<u32> = {
        let rep = root_dev.capsets().map_err(|e| format!("gpu.capsets: {e:?}"))?;
        rep.capsets.iter().map(|c| c.capset_id).collect()
    };
    println!("devcheck: gpu capsets={capset_ids:?}");
    if supports_venus {
        let cs = root_dev.get_capset(4, 0).map_err(|e| format!("gpu.get_capset(VENUS): {e:?}"))?;
        if cs.data.is_empty() {
            return Err(String::from("empty Venus capset descriptor"));
        }
    }
    let chosen_capset = if supports_venus { 4 } else { 0 };
    if supports_3d {
        // Root (compositor-equivalent) context must survive hostile client attacks & CapRevoke.
        let root_ctx_ep =
            root_dev.create_context(chosen_capset, 0, "devcheck-root").map_err(|e| format!("root create_context: {e:?}"))?.context;
        let mut root_ctx = gpu_ctx::Client::<Channel, Handle>::from(Channel::owned_within(root_ctx_ep, RPC_LIMIT));

        // Mint an isolated, CapNotice-watched 8 MiB delegated GPU endpoint for a hostile client.
        let watch_root = new_note()?;
        let watch_child = lend(watch_root.cap(), Rights::READ, 0)?;
        let del_ep = root_dev.delegate(watch_child, 8 * 1024 * 1024).map_err(|e| format!("gpu.delegate: {e:?}"))?.device;
        let mut app_dev = gpu_dev::Client::<Channel, Handle>::from(Channel::owned_within(del_ep, RPC_LIMIT));
        // Attack 1: delegated client cannot re-delegate.
        let dummy_watch = new_note()?;
        if app_dev.delegate(lend(dummy_watch.cap(), Rights::READ, 0)?, 4096).is_ok() {
            return Err(String::from("delegated GPU client was allowed to re-delegate"));
        }
        let app_ctx_ep =
            app_dev.create_context(chosen_capset, 0, "devcheck-app").map_err(|e| format!("app create_context: {e:?}"))?.context;
        let mut app_ctx = gpu_ctx::Client::<Channel, Handle>::from(Channel::owned_within(app_ctx_ep, RPC_LIMIT));

        if supports_blob {
            // Allocate a real IOMMU-backed Guest blob, export it, and attach zero-copy to root_ctx.
            let blob_mem = SharedMemory::new(14).map_err(|e| format!("blob frame alloc: {e:?}"))?; // 16 KiB
            write_pattern(&blob_mem.shared(), 0, 4096, 0xA5);
            let created = app_ctx
                .create_blob(16384, 0, gpu_ctx::BlobMem::Guest, 3, Some(lend(blob_mem.frame(), RW, 0)?))
                .map_err(|e| format!("app create_blob: {e:?}"))?;
            let mut buf_client = gpu_buf::Client::<Channel, Handle>::from(Channel::owned_within(created.buffer, RPC_LIMIT));
            let exported = buf_client.export(64, 64, 256, 1).map_err(|e| format!("buf.export: {e:?}"))?.shared;
            let mut exp_client = gpu_buf::Client::<Channel, Handle>::from(Channel::within(exported.cap(), RPC_LIMIT));
            let info = exp_client.info().map_err(|e| format!("exported buf.info: {e:?}"))?.info;
            if info.res_id != created.res_id || info.width != 64 || info.height != 64 {
                return Err(format!("exported buf.info mismatch: {info:?}"));
            }
            let _mapped = exp_client.map().map_err(|e| format!("exported buf.map: {e:?}"))?;
            let attached = root_ctx.attach_buffer(exported).map_err(|e| format!("root attach_buffer: {e:?}"))?;
            if attached.res_id != created.res_id {
                return Err(format!("attach_buffer res_id mismatch: {} != {}", attached.res_id, created.res_id));
            }
            // Attack 2: hostile OOM (exceeding 8 MiB budget) must fail cleanly before touching hardware.
            let big = SharedMemory::new(12).map_err(|e| format!("oom frame alloc: {e:?}"))?;
            if app_ctx.create_blob(16 * 1024 * 1024, 99, gpu_ctx::BlobMem::Host3d, 0, None).is_ok() {
                return Err(String::from("hostile client exceeded 8 MiB GPU budget"));
            }
            // Attack 3: malformed SUBMIT_3D (zero len / unaligned / OOB) must fail cleanly.
            if app_ctx.submit_3d(lend(big.frame(), Rights::READ, 0)?, 0, 0, 0, false, None).is_ok() {
                return Err(String::from("zero-length submit_3d was accepted"));
            }
            if app_ctx.submit_3d(lend(big.frame(), Rights::READ, 0)?, 0, 3, 0, false, None).is_ok() {
                return Err(String::from("unaligned submit_3d was accepted"));
            }
            if app_ctx.submit_3d(lend(big.frame(), Rights::READ, 0)?, 4092, 8, 0, false, None).is_ok() {
                return Err(String::from("out-of-bounds submit_3d was accepted"));
            }
        }

        // Attack 4: live CapRevoke of watch_root immediately tears down app_dev & app_ctx via CapNotice!
        drop(watch_root);
        // Wait briefly for CapNotice delivery into virtio-gpu.
        let mut revoked_ok = false;
        for _ in 0..20 {
            if app_dev.create_context(chosen_capset, 0, "post-revoke").is_err() {
                revoked_ok = true;
                break;
            }
            let _ = sys::recv(dummy_watch.cap(), Wait::Until(silica_rt::clock().now() + 25_000_000));
        }
        if !revoked_ok {
            return Err(String::from("revoked GPU delegation still allowed create_context"));
        }
        // Root context must still be 100% alive & responsive!
        let _ = root_ctx.completed_fence(0).map_err(|e| format!("root_ctx unhealthy after peer CapRevoke: {e:?}"))?;
        let _ = root_ctx.destroy();
    }
    println!("TEST virtio_gpu.gpu3d PASS");
    Ok(())
}

// ---------------------------------------------------------------------------
// Suite 5: Virtio-Input Pointer + Tablet (virtio-mouse-pci + virtio-tablet-pci)
// ---------------------------------------------------------------------------

fn wait_either_pointer(
    conn0: &mut InputConn,
    conn1: &mut InputConn,
    ev_note: &OwnedObject,
    timeout_ns: u64,
) -> Result<(usize, Event), String> {
    let deadline = silica_rt::clock().now().saturating_add(timeout_ns);
    loop {
        if let Some(ev) = conn0.pop_matching("virtio-input[0]", is_pointer_event)? {
            return Ok((0, ev));
        }
        if let Some(ev) = conn1.pop_matching("virtio-input[1]", is_pointer_event)? {
            return Ok((1, ev));
        }
        if !conn0.consumer.sleep() || !conn1.consumer.sleep() {
            continue;
        }
        if let Err(e) = sys::recv(ev_note.cap(), Wait::Until(deadline)) {
            return Err(format!("timed out waiting for virtio-input pointer/tablet event: {e:?}"));
        }
    }
}

fn check_input_pointer(devices: &mut Devices, id0: u32, id1: u32) -> Result<(), String> {
    println!("devcheck: running input_pointer suite on devices {id0:#x}, {id1:#x}");
    let gone = new_note()?;
    let ev_note = new_note()?;
    let (kind0, name0, mut conn0) = connect_input(devices, id0, None, (&gone, 1), Some((&ev_note, 1)))?;
    let (kind1, name1, mut conn1) = connect_input(devices, id1, None, (&gone, 2), Some((&ev_note, 2)))?;
    println!("devcheck: virtio-input {id0:#x}='{name0}' ({kind0:?}), {id1:#x}='{name1}' ({kind1:?})");
    let has_pair = matches!((kind0, kind1), (input::Kind::Pointer, input::Kind::Tablet) | (input::Kind::Tablet, input::Kind::Pointer));
    if !has_pair {
        return Err(format!("expected one Pointer and one Tablet, got ({kind0:?}, {kind1:?})"));
    }
    println!("devcheck: input_pointer ready for events");
    let (active_idx, ev1) = wait_either_pointer(&mut conn0, &mut conn1, &ev_note, 10 * SECOND)?;
    let (active_id, active_kind, active_badge) = if active_idx == 0 { (id0, kind0, 1u64) } else { (id1, kind1, 2u64) };
    println!("devcheck: input_pointer received {ev1:?} from device {active_id:#x} ({active_kind:?})");
    println!("TEST input_pointer.enumerate PASS");

    // Restart the active virtio-input device, verify gone fires, re-connect, and
    // verify live pointer events still arrive post-restart.
    let t0 = silica_rt::clock().now();
    devices.restart(active_id).map_err(|e| format!("restart virtio-input({active_id:#x}): {e:?}"))?;
    wait_bits(&gone, active_badge, 5 * SECOND).map_err(|e| format!("virtio-input gone notification: {e}"))?;
    if active_idx == 0 {
        drop(conn0);
    } else {
        drop(conn1);
    }

    let gone2 = new_note()?;
    let (_, _, mut conn_new) = connect_input(devices, active_id, Some(active_kind), (&gone2, 1), None)?;
    let elapsed_ms = (silica_rt::clock().now() - t0) / 1_000_000;
    println!("devcheck: input_pointer ready after restart");
    let ev2 = conn_new.wait_event("virtio-input post-restart", 10 * SECOND, is_pointer_event)?;
    println!("devcheck: input_pointer restarted device {active_id:#x} in {elapsed_ms} ms (event={ev2:?})");
    println!("TEST input_pointer.restart PASS");
    Ok(())
}
