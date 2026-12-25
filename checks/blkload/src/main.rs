#![no_std]
#![no_main]

use silica_block::client::Disk;
use silica_block::{Op, Request};
use silica_protocols::device::manager;
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{Channel, Handle};
use silica_rt::mem::Memory;
use silica_rt::mmio::Mmio;
use silica_rt::sys::Cap;
use silica_rt::{ProcessInfo, println, slots};

silica_rt::main!(main);

const BLOCKS: u64 = 16384;
const ROUNDS: u64 = 4;
const DEPTH: u64 = 32;
const FLUSH_EVERY: u64 = 256;
const KILLS: u32 = 10;
const RECOVERY_NS: u64 = 250_000_000;
const SECOND: u64 = 1_000_000_000;

fn main(_info: &'static ProcessInfo) -> i64 {
    match run() {
        Ok(()) => 0,
        Err(e) => {
            println!("ERROR: blkload: {e}");
            1
        }
    }
}

fn scratch(devices: &mut manager::Client<Channel, Handle>, buffer: &Memory, m: Mmio) -> Result<(u32, Disk), &'static str> {
    let (mut listed, mut from) = (Vec::new(), 0);
    loop {
        let part = devices.list(manager::Class::Block, from).map_err(|_| "the device manager does not answer")?;
        listed.extend(part.devices.iter().map(|d| d.id));
        if part.next <= from {
            break;
        }
        from = part.next;
    }
    for id in listed {
        let mut disk = Disk::open(Cap(slots::FIRST_GRANT), id).map_err(|_| "cannot open a disk")?;
        disk.add_memory(0, buffer, true).map_err(|_| "cannot register memory")?;
        let deadline = Some(silica_rt::clock().now() + 5 * SECOND);
        disk.run(&Request { op: Op::Read, memory: 0, block: 1, offset: 0, blocks: 1, tag: 0 }, deadline)
            .map_err(|_| "cannot read a disk")?;
        if m.read64(0) != u64::from_le_bytes(*b"EFI PART") && disk.info().blocks >= BLOCKS && disk.info().block_size == 512 {
            return Ok((id, disk));
        }
    }
    Err("no scratch disk (a second disk without a GPT header, of 8 MiB or more)")
}

fn run() -> Result<(), &'static str> {
    let mut devices = manager::Client::<Channel, Handle>::from(Channel::new(Cap(slots::FIRST_GRANT)));
    let buffer = Memory::new(20).map_err(|_| "no memory")?;
    let m = buffer.shared();
    let (id, mut disk) = scratch(&mut devices, &buffer, m)?;
    println!("blkload: scratch disk {id:#x}, {} blocks", disk.info().blocks);
    let tag = silica_block::service::TRACED;
    disk.submit(&Request { op: Op::Write, memory: 0, block: 0, offset: 0, blocks: 1, tag })
        .map_err(|_| "cannot submit the traced write")?;
    disk.kick();
    let clock = silica_rt::clock();
    let until = clock.now() + 5 * SECOND;
    loop {
        if disk.trace(tag).is_ok_and(|(_, _, done)| done != 0) {
            break;
        }
        if clock.now() >= until {
            return Err("the driver did not report completing the traced write");
        }
        silica_rt::sys::yield_now();
    }
    devices.restart(id).map_err(|_| "cannot restart after the traced write")?;
    disk.remove_memory(0).map_err(|_| "cannot withdraw the traced write's buffer")?;
    let completed = disk.wait(Some(clock.now() + 5 * SECOND)).map_err(|_| "lost the traced write's completion")?;
    if completed.tag != tag || completed.status.is_err() {
        return Err("the client lost a successful write completion across restart");
    }
    disk.add_memory(0, &buffer, true).map_err(|_| "cannot register the load buffer again")?;
    disk.run(&Request { op: Op::Read, memory: 0, block: 0, offset: 0, blocks: 1, tag: 0 }, Some(clock.now() + 5 * SECOND))
        .map_err(|_| "the replacement driver did not serve the next read")?;
    let flush = Request { op: Op::Flush, memory: 0, block: 0, offset: 0, blocks: 0, tag: 0 };
    match disk.run(&flush, Some(clock.now() + 5 * SECOND)) {
        Ok(()) | Err(silica_block::client::Error::Request(silica_block::Status::Lost)) => {}
        Err(_) => return Err("the flush after the traced write's restart failed"),
    }
    disk.run(&Request { op: Op::Write, memory: 0, block: 2, offset: 0, blocks: 1, tag: 1 }, Some(clock.now() + 5 * SECOND))
        .map_err(|_| "the write before the unflushed restart failed")?;
    devices.restart(id).map_err(|_| "cannot restart after the unflushed write")?;
    match disk.run(&flush, Some(clock.now() + 5 * SECOND)) {
        Err(silica_block::client::Error::Request(silica_block::Status::Lost)) => {}
        Ok(()) => return Err("a flush after a driver ended with an unflushed write said it was durable"),
        Err(_) => return Err("the flush after the unflushed restart failed"),
    }
    disk.run(&flush, Some(clock.now() + 5 * SECOND)).map_err(|_| "the flush after the lost one did not succeed")?;
    println!("blkload: a driver's end after an unflushed write is reported by the next flush");
    disk.take_recovery();
    let fill = |slot: u64, round: u64, block: u64| {
        for i in 0..64u64 {
            m.write64((slot * 512 + i * 8) as usize, round << 40 | block << 16 | i);
        }
    };
    let start = clock.now();
    let (mut sent, mut done, mut since_flush, mut kills) = (0u64, 0u64, 0u64, 0u32);
    let mut rewrites = 0u64;
    let mut recoveries = Vec::new();
    let mut flushing = false;
    let mut durable = 0u64;
    let mut free: Vec<u64> = (0..DEPTH).collect();
    let mut slot_of = silica_rt::alloc::collections::BTreeMap::new();
    let total = BLOCKS * ROUNDS;
    while done < total || flushing {
        while sent < total
            && !flushing
            && sent / BLOCKS <= done / BLOCKS
            && let Some(slot) = free.pop()
        {
            let block = (sent * 7919) % BLOCKS;
            fill(slot, sent / BLOCKS + 1, block);
            let tag = sent + 1;
            slot_of.insert(tag, slot);
            disk.submit(&Request { op: Op::Write, memory: 0, block, offset: (slot * 512) as u32, blocks: 1, tag })
                .map_err(|_| "a write could not be submitted")?;
            sent += 1;
        }
        disk.kick();
        if kills < KILLS && done >= (kills as u64 + 1) * total / (KILLS as u64 + 1) {
            devices.restart(id).map_err(|_| "the device manager would not restart the driver")?;
            kills += 1;
        }
        let c = disk.wait(Some(clock.now() + 5 * SECOND)).map_err(|e| {
            println!("blkload: waiting: {e:?}");
            "a request did not complete"
        })?;
        if let Some(r) = disk.take_recovery() {
            recoveries.push(r);
        }
        if c.tag == 0 && c.status == Err(silica_block::Status::Lost) {
            rewrites += sent - durable;
            (sent, done, since_flush, flushing) = (durable, durable, 0, false);
            continue;
        }
        if c.status.is_err() {
            println!("blkload: request {} failed: {:?}", c.tag, c.status);
            return Err("a request failed");
        }
        if c.tag == 0 {
            flushing = false;
            durable = sent;
            since_flush = 0;
            continue;
        }
        done += 1;
        since_flush += 1;
        free.extend(slot_of.remove(&c.tag));
        if since_flush >= FLUSH_EVERY || done % BLOCKS == 0 {
            while disk.in_progress() != 0 {
                let c = disk.wait(Some(clock.now() + 5 * SECOND)).map_err(|_| "a request did not complete")?;
                if c.status.is_err() {
                    return Err("a request failed");
                }
                if let Some(r) = disk.take_recovery() {
                    recoveries.push(r);
                }
                done += 1;
                free.extend(slot_of.remove(&c.tag));
            }
            disk.submit(&Request { op: Op::Flush, memory: 0, block: 0, offset: 0, blocks: 0, tag: 0 })
                .map_err(|_| "a flush could not be submitted")?;
            flushing = true;
        }
    }
    println!(
        "blkload: {BLOCKS} blocks written {ROUNDS} times and flushed in {} ms, the driver killed {kills} times; recoveries (us): {:?}",
        (clock.now() - start) / 1_000_000,
        recoveries.iter().map(|r| r.total / 1000).collect::<Vec<_>>()
    );
    let slowest = recoveries.iter().max_by_key(|r| r.total);
    let (true, Some(slowest)) = (kills >= KILLS && recoveries.len() >= kills as usize, slowest) else {
        return Err("the driver was not killed while writes were in flight");
    };
    println!(
        "blkload: the slowest recovery: {} us until the next driver took the connection ({} tries), {} us from there to the first completion",
        slowest.reconnecting / 1000,
        slowest.tries,
        (slowest.total - slowest.reconnecting) / 1000
    );
    if slowest.total > RECOVERY_NS {
        return Err("a recovery took longer than 250 ms");
    }
    verify(&mut disk, m)?;
    println!("blkload: {rewrites} writes sent again after lost flushes; every block reads back its last round");
    println!("BENCH blk_recovery_max {} us", slowest.total / 1000);
    println!("BLKLOAD OK");
    Ok(())
}

fn verify(disk: &mut Disk, m: Mmio) -> Result<(), &'static str> {
    let clock = silica_rt::clock();
    let per_read = (disk.info().max_blocks as u64).min(2048);
    for at in (0..BLOCKS).step_by(per_read as usize) {
        let r = Request { op: Op::Read, memory: 0, block: at, offset: 0, blocks: per_read.min(BLOCKS - at) as u32, tag: 0 };
        disk.run(&r, Some(clock.now() + 5 * SECOND)).map_err(|_| "reading the disk back failed")?;
        for b in 0..per_read.min(BLOCKS - at) {
            for i in 0..64u64 {
                if m.read64((b * 512 + i * 8) as usize) != ROUNDS << 40 | (at + b) << 16 | i {
                    println!("blkload: block {} word {i} reads {:#x}", at + b, m.read64((b * 512 + i * 8) as usize));
                    return Err("a block does not hold its last write");
                }
            }
        }
    }
    Ok(())
}
