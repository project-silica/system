#![no_std]
#![no_main]

use silica_block::client::{Disk, Error};
use silica_block::partitions;
use silica_block::service::TRACED;
use silica_block::{Op, Request, Status, device};
use silica_protocols::device::manager;
use silica_rt::ipc::{Channel, Handle};
use silica_rt::mem::Memory;
use silica_rt::sys::Cap;
use silica_rt::{ProcessInfo, println, slots};

silica_rt::main!(main);

const SECOND: u64 = 1_000_000_000;

fn main(_info: &'static ProcessInfo) -> i64 {
    match run() {
        Ok(()) => 0,
        Err(e) => {
            println!("ERROR: partcheck: {e}");
            1
        }
    }
}

fn wait_for_partitions(devices: Cap, list: &mut partitions::Client<Channel, Handle>) -> Result<(), &'static str> {
    use silica_rt::sys::{self, ObjectType, Rights, Wait};
    let changed = silica_rt::mem::Object::new(ObjectType::Notification, 0).map_err(|_| "no memory for a notification")?;
    let slot = silica_rt::ipc::free_slot().ok_or("no free slot")?;
    sys::cap_derive(slots::SPACE, slot, changed.cap(), Rights::WRITE, 0).map_err(|_| "the notification cannot be lent")?;
    let mut devices = manager::Client::<Channel, Handle>::from(Channel::new(devices));
    devices.watch(manager::Class::Block, Handle::new(Cap(slot))).map_err(|_| "the device manager does not answer a watch")?;
    let want = silica_rt::option("partitions").and_then(|n| n.parse::<u32>().ok());
    let deadline = silica_rt::clock().now() + 30 * SECOND;
    loop {
        let (mut n, mut from) = (0u32, 0);
        loop {
            let part = list.list(from).map_err(|_| "the block server does not answer")?;
            n += part.partitions.iter().count() as u32;
            if part.next == 0 || part.next <= from {
                break;
            }
            from = part.next;
        }
        if n > 0 && want.is_none_or(|w| n >= w) {
            return Ok(());
        }
        if sys::recv(changed.cap(), Wait::Until(deadline)).is_err() {
            println!("partcheck: {n} partitions listed after 30 s of the device manager's news");
            return Err("no disk with the partitions expected arrived");
        }
    }
}

fn run() -> Result<(), &'static str> {
    let pass = |name: &str| println!("TEST partitions.{name} PASS");
    let devices = Cap(slots::FIRST_GRANT);
    let server = Cap(slots::FIRST_GRANT + 1);
    let mut list = partitions::Client::<Channel, Handle>::from(Channel::new(server));
    wait_for_partitions(devices, &mut list)?;
    if silica_rt::option("direct").is_some() {
        let disk_id = list.list(0).ok().and_then(|r| r.partitions.iter().next().map(|p| p.disk)).ok_or("no disk")?;
        let mut whole =
            Disk::open(devices, disk_id).map_err(|_| "the disk cannot be opened and connected beside a delegator at its share")?;
        let memory = Memory::new(12).map_err(|_| "no memory")?;
        whole.add_memory(0, &memory, true).map_err(|_| "memory cannot be registered beside a delegator at its share")?;
        let r = Request { op: Op::Read, memory: 0, block: 0, offset: 0, blocks: 1, tag: 1 };
        whole.run(&r, Some(silica_rt::clock().now() + 5 * SECOND)).map_err(|_| "a read failed beside a delegator at its share")?;
        pass("direct");
        return Ok(());
    }
    let (mut all, mut ids, mut from, mut parts) = (0u32, silica_rt::alloc::vec::Vec::new(), 0, 0);
    loop {
        let part = list.list(from).map_err(|_| "the block server does not answer")?;
        parts += 1;
        for p in part.partitions.iter() {
            all += 1;
            ids.push(p.id);
        }
        if part.next == 0 {
            break;
        }
        if part.next <= from {
            return Err("the block server's next part does not move on");
        }
        from = part.next;
    }
    ids.sort_unstable();
    ids.dedup();
    if ids.len() as u32 != all {
        return Err("the block server listed a partition twice");
    }
    if let Some(n) = silica_rt::option("partitions").and_then(|n| n.parse::<u32>().ok())
        && n != all
    {
        println!("partcheck: {all} partitions listed, {n} expected");
        return Err("the block server did not list every partition");
    }
    println!("partcheck: {all} partitions listed, in {parts} parts");
    pass("listed_whole");
    let listed = list.list(0).map_err(|_| "the block server does not answer")?;
    let Some(p) = listed.partitions.iter().next() else { return Err("the block server lists no partition") };
    let (id, disk_id, first, blocks) = (p.id, p.disk, p.first, p.blocks);
    println!("partcheck: partition {id:#x} of disk {disk_id:#x}: blocks {first} to {}, {} {}", first + blocks - 1, p.kind, p.name);
    let mut part = Disk::open_partition(server, id).map_err(|_| "the partition cannot be opened")?;
    let mut whole = Disk::open(devices, disk_id).map_err(|_| "the disk cannot be opened")?;
    let bs = part.info().block_size as usize;
    if part.info().blocks != blocks {
        println!("partcheck: the partition says {} blocks", part.info().blocks);
        return Err("the partition's size is not its table entry's");
    }
    pass("size");
    let memory = Memory::new(16).map_err(|_| "no memory")?;
    part.add_memory(0, &memory, true).map_err(|_| "cannot register memory for the partition")?;
    whole.add_memory(0, &memory, true).map_err(|_| "cannot register memory for the disk")?;
    let m = memory.shared();
    let deadline = || Some(silica_rt::clock().now() + 5 * SECOND);
    let req = |op, block, offset, n, tag| Request { op, memory: 0, block, offset, blocks: n, tag };
    part.run(&req(Op::Read, 0, 0, 1, 1), deadline()).map_err(|_| "reading the partition's block 0 failed")?;
    whole.run(&req(Op::Read, first, bs as u32, 1, 2), deadline()).map_err(|_| "reading the disk failed")?;
    if (0..bs).step_by(8).any(|i| m.read64(i) != m.read64(bs + i)) {
        return Err("the partition's block 0 is not the disk's block where it starts");
    }
    pass("offset");
    for (r, what) in [
        (req(Op::Read, blocks, 0, 1, 3), "its first block past the end"),
        (req(Op::Read, blocks - 1, 0, 2, 4), "a read running past the end"),
    ] {
        match part.run(&r, deadline()) {
            Err(Error::Request(Status::Invalid)) => {}
            other => {
                println!("partcheck: {what}: {other:?}");
                return Err("the partition reached past its end");
            }
        }
    }
    pass("confined");
    let last = blocks - 1;
    part.run(&req(Op::Read, last, 0, 1, 5), deadline()).map_err(|_| "reading the last block failed")?;
    for i in (0..bs).step_by(8) {
        m.write64(bs + i, 0x9A57_0000_0000_0000 | i as u64);
    }
    part.run(&req(Op::Write, last, bs as u32, 1, 6), deadline()).map_err(|_| "writing the last block failed")?;
    whole.run(&req(Op::Read, first + last, 2 * bs as u32, 1, 7), deadline()).map_err(|_| "reading it through the disk failed")?;
    let landed = (0..bs).step_by(8).all(|i| m.read64(2 * bs + i) == 0x9A57_0000_0000_0000 | i as u64);
    part.run(&req(Op::Write, last, 0, 1, 8), deadline()).map_err(|_| "putting the last block back failed")?;
    if !landed {
        return Err("a write to the partition did not land where it belongs on the disk");
    }
    pass("write");

    let mut listing = partitions::Client::<Channel, Handle>::from(Channel::new(Cap(slots::FIRST_GRANT + 2)));
    match listing.open(id, None) {
        Err(silica_idl_rt::CallError::Error(partitions::Error::Refused)) => {}
        Ok(_) => return Err("a capability given only `list` opened a partition"),
        Err(e) => {
            println!("partcheck: open through the list-only capability: {e:?}");
            return Err("open through the list-only capability failed otherwise than refused");
        }
    }
    if listing.list(0).map_or(true, |r| r.partitions.iter().next().is_none()) {
        return Err("the list-only capability lists nothing");
    }
    pass("scopes");

    let mut seeing = manager::Client::<Channel, Handle>::from(Channel::new(Cap(slots::FIRST_GRANT + 3)));
    let seen = seeing.list(manager::Class::Block, 0).map_err(|_| "the device manager does not answer a list-only capability")?;
    if !seen.devices.iter().any(|d| d.id == disk_id) {
        return Err("a capability given `list` does not see the disk");
    }
    match seeing.open(disk_id, None) {
        Err(silica_idl_rt::CallError::Error(manager::Error::Refused)) => {}
        Ok(_) => return Err("a capability given only `list` opened a disk's driver"),
        Err(e) => {
            println!("partcheck: open through the list-only device capability: {e:?}");
            return Err("open through the list-only device capability failed otherwise than refused");
        }
    }
    pass("device_list");

    for n in 0..300 {
        if let Err(e) = list.open(id, None) {
            println!("partcheck: open {n} of the same partition: {e:?}");
            return Err("opening one partition again and again used up the driver's windows");
        }
    }
    pass("opens_bounded");

    let opened = list.open(id, None).map_err(|_| "the partition cannot be opened")?.device;
    let mut inside = device::Client::<Channel, Handle>::from(Channel::new(opened.cap()));
    let mut kept = silica_rt::alloc::vec::Vec::new();
    for i in 0..300u64 {
        if let Ok(r) = inside.narrow(i % blocks, 1) {
            kept.push(r.device);
        }
    }
    let granted = kept.len();
    println!("partcheck: a partition's client asked for 300 windows under its own and was given {granted}");
    let mut devices_client = manager::Client::<Channel, Handle>::from(Channel::new(devices));
    let driver = devices_client.open(disk_id, None).map_err(|_| "the disk's driver cannot be opened")?.driver;
    let mut disk_control = device::Client::<Channel, Handle>::from(Channel::new(driver.cap()));
    if let Err(e) = disk_control.narrow(first + blocks / 2, 7) {
        println!("partcheck: after a partition's client narrowed 300 times ({granted} granted), a new window of the disk: {e:?}");
        return Err("a partition's client narrowing used up the windows of the disk's other holders");
    }
    if granted > 4 {
        println!("partcheck: a partition's client was granted {granted} windows under its own");
        return Err("a partition's client is not bounded in the windows it makes");
    }
    pass("narrowing_bounded");

    let flush = |tag| Request { op: Op::Flush, memory: 0, block: 0, offset: 0, blocks: 0, tag: TRACED | tag };
    if part.info().write_cache {
        part.run(&flush(20), deadline()).map_err(|_| "a flush failed")?;
        for tag in 21..31 {
            part.run(&flush(tag), deadline()).map_err(|_| "a flush failed")?;
            let (_, started, _) = part.trace(TRACED | tag).map_err(|_| "the driver lost a traced flush")?;
            if started != 0 {
                return Err("a flush with nothing written since the last made the device flush the whole disk");
            }
        }
        part.run(&req(Op::Write, last, 0, 1, 31), deadline()).map_err(|_| "a write failed")?;
        part.run(&flush(32), deadline()).map_err(|_| "a flush after a write failed")?;
        let (_, started, _) = part.trace(TRACED | 32).map_err(|_| "the driver lost a traced flush")?;
        if started == 0 {
            return Err("a flush after a write did not reach the device");
        }
    }
    pass("flush_bounded");

    part.run(&req(Op::Read, 0, 0, 1, TRACED | 40), deadline()).map_err(|_| "a traced read failed")?;
    let second = list.open(id, None).map_err(|_| "the partition cannot be opened a second time")?.device;
    let mut other = device::Client::<Channel, Handle>::from(Channel::new(second.cap()));
    if other.remove_memory(0).is_ok() {
        return Err("a second opener of a partition removed the first opener's memory");
    }
    if other.trace(TRACED | 40).is_ok() {
        return Err("a second opener of a partition read the first opener's trace");
    }
    drop(second);
    part.run(&req(Op::Read, 0, 0, 1, 41), deadline()).map_err(|_| "the first opener's read failed after a second opener came")?;
    let mut again = Disk::open_partition(server, id).map_err(|_| "a second opener of a partition has no connection of its own")?;
    let memory2 = Memory::new(12).map_err(|_| "no memory")?;
    again.add_memory(0, &memory2, true).map_err(|_| "the second opener cannot register its memory")?;
    again.run(&req(Op::Read, 0, 0, 1, 42), deadline()).map_err(|_| "the second opener's read failed")?;
    part.run(&req(Op::Read, 0, 0, 1, 43), deadline()).map_err(|_| "the first opener's read failed beside a second")?;
    drop(again);
    pass("holders_apart");

    let driver = devices_client.open(disk_id, None).map_err(|_| "the disk's driver cannot be opened")?.driver;
    let mut narrower = device::Client::<Channel, Handle>::from(Channel::new(driver.cap()));
    let mut held = silica_rt::alloc::vec::Vec::new();
    for i in 0..200u64 {
        if let Ok(r) = narrower.narrow(first + i % blocks, 1 + i / blocks) {
            held.push(r.device);
        }
    }
    println!("partcheck: a holder of the disk asked for 200 windows and was given {}", held.len());
    part.run(&req(Op::Read, 0, 0, 1, 44), deadline())
        .map_err(|_| "a holder of the disk narrowing 200 windows took the partition's away")?;
    drop(held);
    drop(driver);
    pass("windows_kept");

    let mut opened_disks = silica_rt::alloc::vec::Vec::new();
    for _ in 0..40 {
        match Disk::open(devices, disk_id) {
            Ok(d) => opened_disks.push(d),
            Err(_) => break,
        }
    }
    println!("partcheck: a client opened and connected the disk {} times", opened_disks.len());
    if opened_disks.len() >= 40 {
        return Err("a client's connections to the driver are not bounded");
    }
    drop(opened_disks);
    let mut late = Disk::open_partition(server, id).map_err(|_| "a client's own connections, let go of, did not come back")?;
    late.add_memory(0, &memory2, true).map_err(|_| "the late partition cannot register its memory")?;
    late.run(&req(Op::Read, 0, 0, 1, 45), deadline()).map_err(|_| "the late partition's read failed")?;
    drop(late);
    pass("connections_bounded");

    for n in 0..200 {
        let opened = list.open(id, None).map_err(|_| "opening a partition failed after others were opened, narrowed and let go of")?.device;
        let mut c = device::Client::<Channel, Handle>::from(Channel::new(opened.cap()));
        if let Err(e) = c.narrow(0, 1) {
            println!("partcheck: narrowing open {n}: {e:?}");
            return Err("narrowing a partition failed after others were opened, narrowed and let go of");
        }
    }
    let mut after =
        Disk::open_partition(server, id).map_err(|_| "a partition cannot be opened after others were narrowed and let go of")?;
    after.add_memory(0, &memory2, true).map_err(|_| "cannot register memory after others were narrowed and let go of")?;
    after.run(&req(Op::Read, 0, 0, 1, 46), deadline()).map_err(|_| "a read failed after others were narrowed and let go of")?;
    drop(after);
    pass("reclaimed_with_inner");

    if silica_rt::option("hold").is_some() {
        hold(server, devices, id, disk_id)?;
    }
    Ok(())
}

fn hold(server: Cap, devices: Cap, id: u32, disk_id: u32) -> Result<(), &'static str> {
    use silica_rt::sys::{self, Wait};
    const HEARD: u64 = 1 << 20;
    let mut list = partitions::Client::<Channel, Handle>::from(Channel::new(server));
    let slot = silica_rt::ipc::free_slot().ok_or("no free slot")?;
    sys::cap_derive(slots::SPACE, slot, slots::EVENTS, sys::Rights::WRITE, HEARD).map_err(|_| "the events notification cannot be lent")?;
    let _watched = list.open(id, Some(Handle::new(Cap(slot)))).map_err(|_| "the watched partition cannot be opened")?.device;
    let memory = Memory::new(12).map_err(|_| "no memory")?;
    let mut parts = silica_rt::alloc::vec::Vec::new();
    for _ in 0..64 {
        let Ok(mut p) = Disk::open_partition(server, id) else { break };
        let full = p.add_memory(0, &memory, true).is_err();
        parts.push(p);
        if full {
            break;
        }
    }
    let mut devices_client = manager::Client::<Channel, Handle>::from(Channel::new(devices));
    let driver = devices_client.open(disk_id, None).map_err(|_| "the disk's driver cannot be opened")?.driver;
    let mut whole = device::Client::<Channel, Handle>::from(Channel::new(driver.cap()));
    let mut windows = silica_rt::alloc::vec::Vec::new();
    for i in 0..200u64 {
        let Ok(r) = whole.narrow(i, 1) else { break };
        windows.push(r.device);
    }
    println!("partcheck: holding {} partitions and {} windows", parts.len(), windows.len());
    loop {
        let Ok(m) = sys::recv(slots::EVENTS, Wait::Forever) else { continue };
        if m.badge & HEARD != 0 {
            println!("partcheck: heard its partition's driver end");
        }
        if m.badge & silica_rt::END != 0 {
            return Ok(());
        }
    }
}
