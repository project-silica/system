//! Live on-device self-hosting parity check (`checks=selfhost`).
//!
//! Mounts the read-only ext4 toolchain disk (`/tc`) via `silica.fs.Volumes`,
//! uses the writable `fsd` volume as `/work`, runs a `silica.proc.Launcher`
//! server (`max_memory_bits = 31`, `max_elf_bytes = 256 MiB`), and executes:
//!   - Step A: `/tc/bin/rust-lld --version`, `/tc/bin/rustc -vV`, `/tc/bin/cargo --version`
//!   - Step B: real `/tc/bin/cargo build --release --offline` on `/tc/src/gui-app/Cargo.toml`
//!     -> hashes `/work/gui-target/x86_64-silica-user/release/repro-gui-app` with SHA-256
//!   - Step C: real `/tc/bin/cargo build --release --offline -p kernel` on `/tc/ws/kernel/Cargo.toml`
//!     -> hashes `/work/kernel-target/x86_64-silica/release/kernel` with SHA-256
//!   - Prints `SELFHOSTCHECK OK` when all steps succeed.
//!
//! Grants:
//!   0: `silica.fs.Directory:read+write+create+delete` (writable `fsd` volume)
//!   1: `silica.fs.Volumes:list+read` (ext4 toolchain volume)
//!   2: `silica.device.Manager:list` (block device discovery)
//!   3: `silica.system.Manager:logs` (child logs)
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use silica_crypto::sha256::Sha256;
use silica_proc::launcher::{Launcher, LauncherConfig, MAX_ELF_BYTES_CEILING};
use silica_proc::{FAULT_BADGE, Grant, Parent, Program, spawn};
use silica_protocols::device::manager;
use silica_protocols::fs::directory as dir;
use silica_protocols::fs::file;
use silica_protocols::fs::volumes;
use silica_protocols::scope;
use silica_protocols::system::manager as sysmgr;
use silica_rt::ipc::{Channel, Handle, Listener, free_slot, release_slot};
use silica_rt::mem::{Memory, Object, SharedMemory};
use silica_rt::ring::{Read, STREAM_HEADER, StreamConsumer};
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{EXIT_LABEL, ProcessInfo, println, slots};

silica_rt::main!(main);

const WORK_ROOT: Cap = Cap(slots::FIRST_GRANT);
const VOLUMES: Cap = Cap(slots::FIRST_GRANT + 1);
const DEVMGR: Cap = Cap(slots::FIRST_GRANT + 2);
const SYSTEM: Cap = Cap(slots::FIRST_GRANT + 3);

const READ: u32 = 1;
const SECOND: u64 = 1_000_000_000;
const STEP_A_LIMIT_NS: u64 = 60 * SECOND;
const BUILD_LIMIT_NS: u64 = 600 * SECOND;
const BULK_BITS: u8 = 18; // 256 KiB read_frame chunk

const LAUNCHER_CLIENT_BIT: u64 = 1 << 32;
const LAUNCHER_BADGE_PRIV: u64 = LAUNCHER_CLIENT_BIT | 1 | (scope::PROC_SPAWN << scope::SHIFT);
const LAUNCHER_CHILD_ID_BASE: u64 = 0x1000;

const SHM_PIPE_BITS: u8 = 14; // 16 KiB stdio capture ring for Step A

type Dir = dir::Client<Channel, Handle>;
type File = file::Client<Channel, Handle>;

fn lend(cap: Cap, rights: Rights) -> Result<Handle, String> {
    let slot = free_slot().ok_or_else(|| String::from("no free slot"))?;
    if let Err(e) = sys::cap_derive(slots::SPACE, slot, cap, rights, 0) {
        release_slot(slot);
        return Err(format!("cap_derive failed: {e:?}"));
    }
    Ok(Handle::new(Cap(slot)))
}

fn file_of(h: Handle) -> File {
    File::from(Channel::owned(h))
}

fn open_or_create_dir(parent: &mut Dir, name: &str) -> Result<Handle, String> {
    match parent.create_dir(name) {
        Ok(r) => Ok(r.dir),
        Err(_) => parent.open_dir(name, 0x1f).map(|r| r.dir).map_err(|e| format!("open_dir {name}: {e:?}")),
    }
}

/// Walk a slash-separated path under `root` and open the final file read-only.
fn open_file_path(root: Cap, path: &str) -> Result<File, String> {
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Err(String::from("empty file path"));
    }
    let mut cur_cap = root;
    let mut held: Option<Handle> = None;
    for &part in &parts[..parts.len() - 1] {
        let mut d = Dir::from(Channel::new(cur_cap));
        let next = d.open_dir(part, READ).map_err(|e| format!("open_dir {part} in {path}: {e:?}"))?.dir;
        cur_cap = next.cap();
        held = Some(next);
    }
    let mut parent = Dir::from(Channel::new(cur_cap));
    let fh = parent.open_file(parts[parts.len() - 1], READ).map_err(|e| format!("open_file {path}: {e:?}"))?.file;
    drop(held);
    Ok(file_of(fh))
}

/// Read an entire file using 256 KiB `read_frame` bulk transfers.
fn read_file_bulk(f: &mut File, label: &str) -> Result<Vec<u8>, String> {
    let size = f.stat().map_err(|e| format!("stat {label}: {e:?}"))?.stat.size as usize;
    let mut out = vec![0u8; size];
    let mem = Memory::new(BULK_BITS).map_err(|_| String::from("no memory for bulk read frame"))?;
    let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
    let mut pos = 0usize;
    while pos < size {
        let n = (size - pos).min(mem.len());
        let frame = lend(mem.frame(), rw)?;
        let got =
            (f.read_frame(pos as u64, frame, 0, n as u32).map_err(|e| format!("read_frame {label}@{pos}: {e:?}"))?.read as usize).min(n);
        if got == 0 {
            return Err(format!("short read on {label}: {pos}/{size}"));
        }
        mem.shared().read_bytes(0, &mut out[pos..pos + got]);
        pos += got;
    }
    Ok(out)
}

/// Stream-hash a file with SHA-256 and return `(hex_digest, byte_len)`.
fn sha256_file(root: Cap, path: &str) -> Result<(String, u64), String> {
    let mut f = open_file_path(root, path)?;
    let size = f.stat().map_err(|e| format!("stat {path}: {e:?}"))?.stat.size;
    let mem = Memory::new(16).map_err(|_| String::from("no memory for hash frame"))?;
    let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
    let mut buf = vec![0u8; mem.len()];
    let mut hasher = Sha256::new();
    let mut pos = 0u64;
    while pos < size {
        let n = ((size - pos) as usize).min(mem.len());
        let frame = lend(mem.frame(), rw)?;
        let got = (f.read_frame(pos, frame, 0, n as u32).map_err(|e| format!("read_frame {path}@{pos}: {e:?}"))?.read as usize).min(n);
        if got == 0 {
            return Err(format!("short read hashing {path}: {pos}/{size}"));
        }
        mem.shared().read_bytes(0, &mut buf[..got]);
        hasher.update(&buf[..got]);
        pos += got as u64;
    }
    let digest = hasher.finish();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use core::fmt::Write;
        let _ = write!(hex, "{b:02x}");
    }
    Ok((hex, size))
}

fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn read_u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3], b[off + 4], b[off + 5], b[off + 6], b[off + 7]])
}

fn elf_sections<'a>(b: &'a [u8]) -> Vec<(String, u32, usize, usize)> {
    if b.len() < 64 || &b[0..4] != b"\x7fELF" {
        return Vec::new();
    }
    let shoff = read_u64_le(b, 40) as usize;
    let shentsize = read_u16_le(b, 58) as usize;
    let shnum = read_u16_le(b, 60) as usize;
    let shstrndx = read_u16_le(b, 62) as usize;
    if shoff + shnum * shentsize > b.len() || shstrndx >= shnum {
        return Vec::new();
    }
    let str_ent = shoff + shstrndx * shentsize;
    let str_off = read_u64_le(b, str_ent + 24) as usize;
    let str_sz = read_u64_le(b, str_ent + 32) as usize;
    let strtab = b.get(str_off..str_off + str_sz).unwrap_or(&[]);
    let mut out = Vec::new();
    for i in 0..shnum {
        let ent = shoff + i * shentsize;
        let name_off = read_u32_le(b, ent) as usize;
        let sh_type = read_u32_le(b, ent + 4);
        let off = read_u64_le(b, ent + 24) as usize;
        let sz = read_u64_le(b, ent + 32) as usize;
        let name = if name_off < strtab.len() {
            let end = strtab[name_off..].iter().position(|&c| c == 0).unwrap_or(strtab.len() - name_off);
            String::from_utf8_lossy(&strtab[name_off..name_off + end]).into_owned()
        } else {
            String::new()
        };
        out.push((name, sh_type, off, sz));
    }
    out
}

/// Compare a built ELF on `/work` byte-for-byte with a host reference ELF on `/tc/ref`.
fn compare_with_ref(tc_cap: Cap, ref_path: &str, work_cap: Cap, built_path: &str, label: &str) -> Result<(), String> {
    let Ok(mut rf) = open_file_path(tc_cap, ref_path) else {
        println!("selfhostcheck: ref {ref_path} not present; skipping byte diff");
        return Ok(());
    };
    let ref_bytes = read_file_bulk(&mut rf, ref_path)?;
    let mut bf = open_file_path(work_cap, built_path)?;
    let built_bytes = read_file_bulk(&mut bf, built_path)?;
    if ref_bytes == built_bytes {
        println!("SELFHOST {label} BYTE-FOR-BYTE MATCH WITH HOST REF ({} bytes)", built_bytes.len());
        return Ok(());
    }
    let min_len = ref_bytes.len().min(built_bytes.len());
    let first_diff = (0..min_len).find(|&i| ref_bytes[i] != built_bytes[i]).unwrap_or(min_len);
    let diff_count = (0..min_len).filter(|&i| ref_bytes[i] != built_bytes[i]).count() + ref_bytes.len().abs_diff(built_bytes.len());
    println!(
        "SELFHOST {label} DIFF: ref={} bytes, built={} bytes, first_diff={first_diff:#x}, diff_bytes={diff_count}",
        ref_bytes.len(),
        built_bytes.len(),
    );
    let rs = elf_sections(&ref_bytes);
    let bs = elf_sections(&built_bytes);
    for (idx, ((rn, rt, ro, rsz), (bn, _bt, bo, bsz))) in rs.iter().zip(bs.iter()).enumerate() {
        if *rt == 8 || *rsz == 0 && *bsz == 0 {
            continue;
        }
        let rsl = ref_bytes.get(*ro..*ro + *rsz).unwrap_or(&[]);
        let bsl = built_bytes.get(*bo..*bo + *bsz).unwrap_or(&[]);
        if rsl == bsl {
            continue;
        }
        let m = rsl.len().min(bsl.len());
        let fd = (0..m).find(|&i| rsl[i] != bsl[i]).unwrap_or(m);
        let dc = (0..m).filter(|&i| rsl[i] != bsl[i]).count() + rsl.len().abs_diff(bsl.len());
        println!("  sec[{idx}] {rn} ({bn}): ref_sz={rsz} built_sz={bsz} first_diff=+{fd:#x} diff={dc}");
        let lo = fd.saturating_sub(24);
        let fmt_ascii = |s: &[u8]| -> String {
            let hi = (lo + 80).min(s.len());
            let mut out = String::new();
            for &c in &s[lo..hi] {
                out.push(if (0x20..=0x7e).contains(&c) { c as char } else { '.' });
            }
            out
        };
        println!("    ref[+{lo:#x}]:   \"{}\"", fmt_ascii(rsl));
        println!("    built[+{lo:#x}]: \"{}\"", fmt_ascii(bsl));
    }
    Err(format!("{label} differed from host ref by {diff_count} bytes"))
}

/// Discover and mount the read-only ext4 toolchain disk (`/tc`).
fn mount_toolchain_disk() -> Result<Handle, String> {
    let note = Object::new(ObjectType::Notification, 0).map_err(|_| String::from("no memory for devmgr watch"))?;
    let mut devmgr = manager::Client::<Channel, Handle>::from(Channel::new(DEVMGR));
    devmgr.watch(manager::Class::Block, lend(note.cap(), Rights::WRITE)?).map_err(|e| format!("devmgr watch: {e:?}"))?;
    let mut vols = volumes::Client::<Channel, Handle>::from(Channel::new(VOLUMES));

    let deadline = silica_rt::clock().now() + 30 * SECOND;
    loop {
        if let Ok(rep) = devmgr.list(manager::Class::Block, 0) {
            // Prefer NVMe first (how qemu.sh --nvme attaches the toolchain image), then any non-boot block device.
            let mut ids: Vec<u32> = rep.devices.iter().filter(|d| d.driver == "nvme").map(|d| d.id).collect();
            for d in rep.devices.iter() {
                if d.driver != "nvme" {
                    ids.push(d.id);
                }
            }
            for id in ids {
                if let Ok(opened) = vols.open(id, true, READ) {
                    let mut d = Dir::from(Channel::new(opened.root.cap()));
                    if d.open_dir("bin", READ).is_ok() && d.open_dir("targets", READ).is_ok() {
                        println!("selfhostcheck: mounted toolchain ext4 volume on block device {id:#x}");
                        return Ok(opened.root);
                    }
                }
            }
        }
        if silica_rt::clock().now() >= deadline {
            return Err(String::from("timed out waiting for ext4 toolchain disk (/tc)"));
        }
        let _ = sys::recv(note.cap(), Wait::Until(silica_rt::clock().now() + SECOND / 2));
    }
}

fn pack_nul_strings(items: &[&str]) -> Result<(Memory, usize), String> {
    let mut bytes = Vec::new();
    for &s in items {
        bytes.extend_from_slice(s.as_bytes());
        bytes.push(0);
    }
    if bytes.is_empty() {
        return Err(String::from("empty packed strings"));
    }
    let size = bytes.len().max(4096).next_power_of_two();
    let bits = size.trailing_zeros() as u8;
    let mem = Memory::new(bits).map_err(|_| String::from("no memory for lent frame"))?;
    mem.shared().write_bytes(0, &bytes);
    Ok((mem, bytes.len()))
}

fn make_log(name: &str) -> Option<(Object, Handle)> {
    let ring = Object::new(ObjectType::Frame, silica_rt::log::BITS).ok()?;
    let lent = lend(ring.cap(), Rights(Rights::READ.0 | Rights::WRITE.0)).ok()?;
    let mut system = sysmgr::Client::<Channel, Handle>::from(Channel::new(SYSTEM));
    let wake = system.add_log(name, lent).ok()?.wake;
    Some((ring, wake))
}

struct CapturePipe {
    mem: SharedMemory,
    readable: Object,
    writable: Object,
    consumer: StreamConsumer,
}

impl CapturePipe {
    fn new() -> Result<Self, String> {
        let mem = SharedMemory::new(SHM_PIPE_BITS).map_err(|_| String::from("no memory for capture pipe"))?;
        let readable = Object::new(ObjectType::Notification, 0).map_err(|_| String::from("no memory for pipe readable"))?;
        let writable = Object::new(ObjectType::Notification, 0).map_err(|_| String::from("no memory for pipe writable"))?;
        let region = mem.shared();
        let header = region.part(0, STREAM_HEADER).ok_or_else(|| String::from("pipe header"))?;
        let data = region.part(STREAM_HEADER, region.len().saturating_sub(STREAM_HEADER)).ok_or_else(|| String::from("pipe data"))?;
        let consumer = StreamConsumer::new(header, data).ok_or_else(|| String::from("pipe consumer"))?;
        Ok(Self { mem, readable, writable, consumer })
    }

    fn drain_available(&mut self, dst: &mut Vec<u8>) {
        let mut tmp = [0u8; 2048];
        loop {
            match self.consumer.read(&mut tmp) {
                Ok(Read::Bytes(n)) if n > 0 => {
                    dst.extend_from_slice(&tmp[..n]);
                    if self.consumer.room_needed() {
                        let _ = sys::signal(self.writable.cap());
                    }
                }
                _ => break,
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_child(
    parent: &Parent,
    tc_cap: Cap,
    work_cap: Cap,
    child_id: u64,
    label: &str,
    bin_rel_path: &str,
    argv: &[&str],
    envp: &[&str],
    mem_bits: u8,
    capture_stdio: bool,
    limit_ns: u64,
) -> Result<(i64, Vec<u8>, Vec<u8>), String> {
    let t0 = silica_rt::clock().now();
    let mut f = open_file_path(tc_cap, bin_rel_path)?;
    let image = read_file_bulk(&mut f, bin_rel_path)?;
    drop(f);
    let t_load = (silica_rt::clock().now().saturating_sub(t0)) / 1_000_000;
    println!("selfhostcheck: loaded {bin_rel_path} ({} bytes in {t_load} ms), starting {label} (2^{mem_bits})...", image.len());

    let (argv_mem, argv_len) = pack_nul_strings(argv)?;
    let (env_mem, env_len) = pack_nul_strings(envp)?;

    let call = Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::GRANT.0);
    let rw = Rights(Rights::READ.0 | Rights::WRITE.0);

    let mut out_pipe = if capture_stdio { Some(CapturePipe::new()?) } else { None };
    let mut err_pipe = if capture_stdio { Some(CapturePipe::new()?) } else { None };

    let mut grants: Vec<Grant> = vec![Grant::none(); 32];
    grants[0] = Grant::lend(tc_cap, call);
    grants[1] = Grant::lend(work_cap, call);
    grants[2] = Grant::lend(argv_mem.frame(), Rights::READ);
    grants[3] = Grant::lend(env_mem.frame(), Rights::READ);
    grants[4] = Grant::badged(parent.exit, call, LAUNCHER_BADGE_PRIV);

    let mut options = format!("dirs=tc:0,work:1 argv=2:{argv_len} envf=3:{env_len} launcher=4");
    if let Some(ref p) = out_pipe {
        grants[26] = Grant::lend(p.mem.frame(), rw);
        grants[27] = Grant::lend(p.readable.cap(), Rights::WRITE);
        grants[28] = Grant::lend(p.writable.cap(), Rights::READ);
        options.push_str(" stdout=26:27:28");
    }
    if let Some(ref p) = err_pipe {
        grants[29] = Grant::lend(p.mem.frame(), rw);
        grants[30] = Grant::lend(p.readable.cap(), Rights::WRITE);
        grants[31] = Grant::lend(p.writable.cap(), Rights::READ);
        options.push_str(" stderr=29:30:31");
    }

    let (aspace_bits, space_bits, stack_bits) = silica_proc::launcher::child_resource_bits(mem_bits);
    let log_name = format!("selfhostcheck/{label}");
    let log_obj = make_log(&log_name);

    let mut launcher = Launcher::new(
        *parent,
        LauncherConfig { max_memory_bits: 31, max_elf_bytes: MAX_ELF_BYTES_CEILING, child_id_base: LAUNCHER_CHILD_ID_BASE + child_id * 64 },
    );
    let mut listener = Box::new(Listener::new(parent.exit));

    let prog = Program {
        mem_bits,
        grants: &grants,
        options: options.as_bytes(),
        aspace_bits,
        space_bits,
        stack_bits,
        log: log_obj.as_ref().map(|(ring, wake)| (ring.cap(), wake.cap())),
        ..Program::new(&image, child_id)
    };
    let child = spawn(parent, &prog).map_err(|e| format!("spawn {label}: {e:?}"))?;
    drop(image);

    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let deadline = silica_rt::clock().now() + limit_ns;

    let status_res = loop {
        if let Some(ref mut p) = out_pipe {
            p.drain_available(&mut stdout_buf);
        }
        if let Some(ref mut p) = err_pipe {
            p.drain_available(&mut stderr_buf);
        }
        let m = match listener.recv(Wait::Until(deadline)) {
            Ok(m) => m,
            Err(sys::Error::Timeout) => break Err(format!("{label} timed out after {} s", limit_ns / SECOND)),
            Err(e) => break Err(format!("recv while running {label}: {e:?}")),
        };
        if m.badge & FAULT_BADGE != 0 {
            println!(
                "selfhostcheck: FAULT badge={:#x} words=[{:#x}, {:#x}, {:#x}, {:#x}]",
                m.badge, m.words[0], m.words[1], m.words[2], m.words[3]
            );
            if launcher.handle_message(&m) {
                continue;
            }
            if m.badge == child_id | FAULT_BADGE {
                break Err(format!("{label} faulted (words={:?})", m.words));
            }
            continue;
        }
        if m.badge & LAUNCHER_CLIENT_BIT != 0 {
            listener.answer(&m, |req, caps, rep, rc| launcher.dispatch(m.badge, req, caps, rep, rc));
            continue;
        }
        if m.info.label() == EXIT_LABEL {
            if launcher.handle_message(&m) {
                continue;
            }
            if m.badge == child_id {
                break Ok(m.words[0] as i64);
            }
        }
    };

    if let Some(ref mut p) = out_pipe {
        p.drain_available(&mut stdout_buf);
    }
    if let Some(ref mut p) = err_pipe {
        p.drain_available(&mut stderr_buf);
    }

    let _ = child.destroy();
    launcher.destroy_all();
    drop(argv_mem);
    drop(env_mem);
    if let Some((ref ring, _)) = log_obj {
        if let Ok(region) = silica_rt::mem::peer(ring.cap(), silica_rt::log::BITS, Rights::READ)
            && let Some(view) = silica_rt::ring::Producer::<{ silica_rt::log::RECORD }>::new(region, silica_rt::log::RECORDS)
        {
            let until = silica_rt::clock().now() + SECOND;
            while view.room() < silica_rt::log::RECORDS && silica_rt::clock().now() < until {
                sys::yield_now();
            }
        }
    }

    let elapsed_ms = (silica_rt::clock().now().saturating_sub(t0)) / 1_000_000;
    let status = status_res?;
    println!("selfhostcheck: {label} exited status={status} in {elapsed_ms} ms");
    Ok((status, stdout_buf, stderr_buf))
}

fn run(info: &'static ProcessInfo) -> Result<(), String> {
    println!("selfhostcheck: starting on-device self-hosting verification ({} MiB available)...", silica_rt::mem::available() >> 20);
    let tc_handle = mount_toolchain_disk()?;
    let tc_cap = tc_handle.cap();

    // Prepare writable /work directory tree on fsd.
    let mut fs_root = Dir::from(Channel::new(WORK_ROOT));
    let work_handle = open_or_create_dir(&mut fs_root, "selfhost")?;
    let work_cap = work_handle.cap();
    {
        let mut wd = Dir::from(Channel::new(work_cap));
        let _ = open_or_create_dir(&mut wd, "cargo-home")?;
        let _ = open_or_create_dir(&mut wd, "tmp")?;
        let _ = open_or_create_dir(&mut wd, "gui-target")?;
        let _ = open_or_create_dir(&mut wd, "kernel-target")?;
    }

    let scratch = silica_rt::mem::reserve(1 << 20, 1 << 21).ok_or_else(|| String::from("no scratch address space"))?;
    let exit_ep = Object::new(ObjectType::Endpoint, 0).map_err(|_| String::from("no memory for exit endpoint"))?;
    let parent = Parent { fault: exit_ep.cap(), ..Parent::of(info, exit_ep.cap(), scratch) };

    // Step A: Smoke-test rust-lld --version, rustc -vV, cargo --version.
    let base_env = ["PATH=/tc/bin", "HOME=/work", "TMPDIR=/work/tmp", "CARGO_HOME=/work/cargo-home", "SILICA_CWD=/work", "LC_ALL=C"];

    let (st, out, err) = run_child(
        &parent,
        tc_cap,
        work_cap,
        1,
        "rust-lld-ver",
        "bin/rust-lld",
        &["/tc/bin/rust-lld", "-flavor", "gnu", "--version"],
        &base_env,
        28,
        true,
        STEP_A_LIMIT_NS,
    )?;
    let out_s = core::str::from_utf8(&out).unwrap_or("<non-utf8>").trim();
    let err_s = core::str::from_utf8(&err).unwrap_or("<non-utf8>").trim();
    println!("SELFHOST rust-lld --version: {out_s}");
    if !err_s.is_empty() {
        println!("SELFHOST rust-lld stderr: {err_s}");
    }
    if st != 0 {
        return Err(format!("rust-lld --version failed with {st}"));
    }

    let (st, out, err) = run_child(
        &parent,
        tc_cap,
        work_cap,
        2,
        "rustc-ver",
        "bin/rustc",
        &["/tc/bin/rustc", "-vV"],
        &["PATH=/tc/bin", "HOME=/work", "TMPDIR=/work/tmp", "SILICA_CWD=/work", "SILICA_EXE=/tc/bin/rustc", "LC_ALL=C"],
        29,
        true,
        STEP_A_LIMIT_NS,
    )?;
    let out_s = core::str::from_utf8(&out).unwrap_or("<non-utf8>").trim();
    let err_s = core::str::from_utf8(&err).unwrap_or("<non-utf8>").trim();
    println!("SELFHOST rustc -vV:\n{out_s}");
    if !err_s.is_empty() {
        println!("SELFHOST rustc stderr: {err_s}");
    }
    if st != 0 {
        return Err(format!("rustc -vV failed with {st}"));
    }

    let (st, out, err) = run_child(
        &parent,
        tc_cap,
        work_cap,
        3,
        "cargo-ver",
        "bin/cargo",
        &["/tc/bin/cargo", "--version"],
        &[
            "PATH=/tc/bin",
            "HOME=/work",
            "TMPDIR=/work/tmp",
            "CARGO_HOME=/work/cargo-home",
            "SILICA_CWD=/work",
            "SILICA_EXE=/tc/bin/cargo",
            "LC_ALL=C",
        ],
        28,
        true,
        STEP_A_LIMIT_NS,
    )?;
    let out_s = core::str::from_utf8(&out).unwrap_or("<non-utf8>").trim();
    let err_s = core::str::from_utf8(&err).unwrap_or("<non-utf8>").trim();
    println!("SELFHOST cargo --version: {out_s}");
    if !err_s.is_empty() {
        println!("SELFHOST cargo stderr: {err_s}");
    }
    if st != 0 {
        return Err(format!("cargo --version failed with {st}"));
    }
    println!("TEST selfhost.tools_version PASS");

    // Step B: Real on-device `cargo build --release --offline` for `repro-gui-app`.
    let gui_rustflags = "RUSTFLAGS=--remap-path-prefix=/tc=/rust --remap-path-prefix=/tc/ws=/silica/ws --remap-path-prefix=/tc/src/gui-app=/silica/app --remap-path-prefix=/work/gui-target=/silica/target --remap-path-prefix=/tc/vendor/gui-app=/silica/vendor";
    let gui_env = [
        "PATH=/tc/bin",
        "HOME=/work",
        "TMPDIR=/work/tmp",
        "CARGO_HOME=/work/cargo-home",
        "CARGO_TARGET_DIR=/work/gui-target",
        "CARGO_INCREMENTAL=0",
        "CARGO_NET_OFFLINE=true",
        "CARGO_TERM_COLOR=never",
        "CARGO_BUILD_JOBS=1",
        "CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1",
        "CARGO_PROFILE_RELEASE_LTO=true",
        "RUSTC=/tc/bin/rustc",
        "RUSTC_WRAPPER=",
        "SOURCE_DATE_EPOCH=0",
        "LC_ALL=C",
        "SILICA_CWD=/work",
        "SILICA_EXE=/tc/bin/cargo",
        "SILICA_CHILD_MEM_BITS=31",
        "CARGO_REPRO_HOST_TRIPLE=x86_64-unknown-linux-gnu",
        gui_rustflags,
    ];
    let (st, _, _) = run_child(
        &parent,
        tc_cap,
        work_cap,
        4,
        "cargo-gui-app",
        "bin/cargo",
        &[
            "/tc/bin/cargo",
            "build",
            "--release",
            "--offline",
            "--locked",
            "-j",
            "1",
            "--manifest-path",
            "/tc/src/gui-app/Cargo.toml",
            "--target",
            "/tc/targets/x86_64-silica-user.json",
            "-Zjson-target-spec",
            "-Zbuild-std=core,alloc,compiler_builtins",
            "-Zbuild-std-features=compiler-builtins-mem",
            "--config",
            "profile.release.trim-paths=\"all\"",
            "--config",
            "source.crates-io.replace-with=\"vendored-sources\"",
            "--config",
            "source.vendored-sources.directory=\"/tc/vendor/gui-app\"",
        ],
        &gui_env,
        28,
        false,
        BUILD_LIMIT_NS,
    )?;
    if st != 0 {
        return Err(format!("cargo build gui-app failed with status {st}"));
    }
    let (gui_sha, gui_bytes) = sha256_file(work_cap, "gui-target/x86_64-silica-user/release/repro-gui-app")?;
    println!("SELFHOST gui-app sha256={gui_sha} bytes={gui_bytes}");
    compare_with_ref(tc_cap, "ref/repro-gui-app.elf", work_cap, "gui-target/x86_64-silica-user/release/repro-gui-app", "gui-app")?;
    println!("TEST selfhost.gui_app PASS");

    // Step C: Real on-device `cargo build --release --offline -p kernel` for `kernel.elf`.
    let kernel_rustflags = "RUSTFLAGS=--remap-path-prefix=/tc=/rust --remap-path-prefix=/tc/ws=/silica/ws --remap-path-prefix=/tc/ws/kernel=/silica/kernel --remap-path-prefix=/work/kernel-target=/silica/target --remap-path-prefix=/tc/vendor/kernel=/silica/vendor";
    let kernel_env = [
        "PATH=/tc/bin",
        "HOME=/work",
        "TMPDIR=/work/tmp",
        "CARGO_HOME=/work/cargo-home",
        "CARGO_TARGET_DIR=/work/kernel-target",
        "CARGO_INCREMENTAL=0",
        "CARGO_NET_OFFLINE=true",
        "CARGO_TERM_COLOR=never",
        "CARGO_BUILD_JOBS=1",
        "RUSTC=/tc/bin/rustc",
        "RUSTC_WRAPPER=",
        "SOURCE_DATE_EPOCH=0",
        "LC_ALL=C",
        "SILICA_CWD=/tc/ws/kernel",
        "SILICA_EXE=/tc/bin/cargo",
        "SILICA_CHILD_MEM_BITS=31",
        "CARGO_REPRO_HOST_TRIPLE=x86_64-unknown-linux-gnu",
        kernel_rustflags,
    ];
    let (st, _, _) = run_child(
        &parent,
        tc_cap,
        work_cap,
        5,
        "cargo-kernel",
        "bin/cargo",
        &[
            "/tc/bin/cargo",
            "build",
            "--release",
            "--offline",
            "--locked",
            "-j",
            "1",
            "-p",
            "kernel",
            "--manifest-path",
            "/tc/ws/kernel/Cargo.toml",
            "--target",
            "/tc/targets/x86_64-silica.json",
            "-Zjson-target-spec",
            "-Zbuild-std=core,compiler_builtins",
            "-Zbuild-std-features=compiler-builtins-mem",
            "--config",
            "source.crates-io.replace-with=\"vendored-sources\"",
            "--config",
            "source.vendored-sources.directory=\"/tc/vendor/kernel\"",
        ],
        &kernel_env,
        28,
        false,
        BUILD_LIMIT_NS,
    )?;
    if st != 0 {
        return Err(format!("cargo build kernel failed with status {st}"));
    }
    let (kern_sha, kern_bytes) = sha256_file(work_cap, "kernel-target/x86_64-silica/release/kernel")?;
    println!("SELFHOST kernel sha256={kern_sha} bytes={kern_bytes}");
    compare_with_ref(tc_cap, "ref/kernel.elf", work_cap, "kernel-target/x86_64-silica/release/kernel", "kernel")?;
    println!("TEST selfhost.kernel PASS");

    println!("SELFHOSTCHECK OK");
    Ok(())
}

fn main(info: &'static ProcessInfo) -> i64 {
    match run(info) {
        Ok(()) => 0,
        Err(e) => {
            println!("ERROR: selfhostcheck: {e}");
            1
        }
    }
}
