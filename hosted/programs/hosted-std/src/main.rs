mod arch;

use std::cell::Cell;
use std::collections::hash_map::RandomState;
use std::ffi::OsStr;
use std::fs;
use std::hash::BuildHasher;
use std::io::{BufRead, BufReader, ErrorKind, IoSlice, IoSliceMut, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::fd::{AsFd, AsRawFd};
use std::os::silica::fs::rename_noreplace;
use std::os::silica::prelude::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

fn check(what: &str, ok: bool) {
    if ok {
        println!("hosted-std: ok: {what}");
    } else {
        println!("hosted-std: FAILED: {what}");
        std::process::exit(1);
    }
}

fn kind<T>(r: std::io::Result<T>) -> Option<ErrorKind> {
    r.err().map(|e| e.kind())
}

fn names(dir: &str) -> Vec<String> {
    let mut v: Vec<String> =
        fs::read_dir(dir).map(|d| d.map(|e| e.unwrap().file_name().into_string().unwrap()).collect()).unwrap_or_default();
    v.sort();
    v
}

thread_local! {
    static MINE: Cell<u64> = const { Cell::new(0) };
}

fn polls_meet_writers(listener: &TcpListener) -> bool {
    const ROUNDS: usize = 5_000;
    let pair = || {
        let (mut hears, mut bell) = std::io::pipe().expect("pipe");
        let (tell, heard) = mpsc::channel();
        thread::scope(move |scope| {
            scope.spawn(move || {
                for round in 0..ROUNDS {
                    for _ in 0..round % 1024 {
                        std::hint::spin_loop();
                    }
                    bell.write_all(&[1]).expect("ring");
                    if heard.recv().is_err() {
                        break;
                    }
                }
            });
            (0..ROUNDS).all(|round| {
                let mut fds = [listener.as_raw_fd(); 64].map(|fd| arch::PollFd { fd, events: arch::POLLIN, revents: 0 });
                fds[0].fd = hears.as_raw_fd();
                let began = Instant::now();
                let woken = arch::posix_poll(&mut fds, 2000) == 1 && began.elapsed() < Duration::from_secs(1);
                if !woken {
                    println!("hosted-std: the byte of round {round} woke nobody");
                }
                hears.read_exact(&mut [0]).expect("hear");
                if woken {
                    tell.send(()).expect("tell");
                }
                woken
            })
        })
    };
    (0..4).all(|_| pair())
}

fn the_network_is_given(listener: &TcpListener) {
    use std::os::silica::process::{CommandExt, DirAccess, Image};
    let image = Image::open("/ro/program").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let child = |memory: u64, asked: [&str; 2]| {
        let mut child = std::process::Command::new("hosted-std");
        child.image(&image, memory).args(asked).env_clear().grant_dir("ro", "/ro", DirAccess::Read);
        child
    };
    let holds = |memory| child(memory, ["holds", "4194304"]).status().unwrap().code();
    check("a child of 6 MiB can hold 4", holds(6 << 20) == Some(HELD));
    check("and one of 4 MiB cannot", holds(4 << 20) == Some(REFUSED));
    let child = |given: bool| {
        let mut child = child(4 << 20, ["reaches", &port]);
        if given {
            child.grant_network();
        }
        child.status().unwrap().code()
    };
    let mut near = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut far, _) = listener.accept().unwrap();
    check("a child that is given no network has none", child(false) == Some(REFUSED));
    check("a child that is given the network has it", child(true) == Some(REACHED));
    let mut said = [0; 5];
    near.write_all(b"still").unwrap();
    far.read_exact(&mut said).unwrap();
    check("and its parent's connections stay the parent's", &said == b"still");
}

const REACHED: i32 = 40;
const REFUSED: i32 = 41;
const HELD: i32 = 42;

fn holds(bytes: &str) -> i32 {
    let bytes = bytes.parse().unwrap();
    let mut held = Vec::new();
    if held.try_reserve_exact(bytes).is_err() {
        return REFUSED;
    }
    held.resize(bytes, 1u8);
    if std::hint::black_box(held).iter().all(|byte| *byte == 1) { HELD } else { 1 }
}

fn reaches(port: &str) -> i32 {
    let names = kind(("localhost.", 80).to_socket_addrs());
    let connects = kind(TcpStream::connect((Ipv4Addr::LOCALHOST, port.parse().unwrap())));
    match (names, connects) {
        (None, None) => REACHED,
        (Some(_), Some(ErrorKind::PermissionDenied)) => REFUSED,
        other => {
            println!("hosted-std: a child's network: {other:?}");
            1
        }
    }
}

fn run_phase3_net_mode() {
    println!("hosted-net: started");
    check("loopback-listen refuses wildcard IPv4 bind", kind(TcpListener::bind("0.0.0.0:9999")) == Some(ErrorKind::PermissionDenied));
    check("loopback-listen refuses wildcard IPv6 bind", kind(TcpListener::bind("[::]:9999")) == Some(ErrorKind::PermissionDenied));

    let t0 = Instant::now();
    check("poll(&[], 30ms) returns 0", arch::posix_poll(&mut [], 30) == 0);
    check("poll(&[], 30ms) slept >= 25ms", t0.elapsed() >= Duration::from_millis(25));

    let l4 = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
    let l6 = TcpListener::bind("[::1]:0").expect("bind [::1]:0");
    let a4 = l4.local_addr().expect("l4 local_addr");
    let a6 = l6.local_addr().expect("l6 local_addr");
    check("per-fd IPv4 & IPv6 listeners get distinct non-zero ports", a4.port() != 0 && a6.port() != 0);
    check("IPv6 listener set_only_v6 round-trips", l6.set_only_v6(true).is_ok() && l6.only_v6().ok() == Some(true));

    let t1 = Instant::now();
    let mut lpfd = [arch::PollFd { fd: l4.as_raw_fd(), events: arch::POLLIN, revents: 0 }];
    check("idle listening poll returns 0", arch::posix_poll(&mut lpfd, 30) == 0);
    check("idle listening poll slept >= 25ms", t1.elapsed() >= Duration::from_millis(25));

    check("poll hears every byte written to a pipe", polls_meet_writers(&l4));

    for (listener, addr, tag) in [(&l4, a4, b"v4-ok" as &[u8]), (&l6, a6, b"v6-ok" as &[u8])] {
        let mut client = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).expect("connect_timeout");
        let mut pfd = [arch::PollFd { fd: listener.as_raw_fd(), events: arch::POLLIN, revents: 0 }];
        let ready = arch::posix_poll(&mut pfd, 2000);
        check("listening poll wakes with POLLIN on incoming connect", ready == 1 && (pfd[0].revents & arch::POLLIN) != 0);
        let (mut server, peer) = listener.accept().expect("accept");
        let cloc = client.local_addr().expect("client local_addr");
        let crem = client.peer_addr().expect("client peer_addr");
        check(
            "getsockname/getpeername report real addresses",
            cloc.port() != 0 && crem.port() == addr.port() && peer.port() == cloc.port(),
        );
        client.set_nodelay(false).unwrap();
        check("TCP_NODELAY false round-trips honestly", !client.nodelay().unwrap());
        client.set_nodelay(true).unwrap();
        check("TCP_NODELAY true round-trips honestly", client.nodelay().unwrap());
        client.set_ttl(42).unwrap();
        check("IP_TTL round-trips honestly", client.ttl().unwrap() == 42);
        check("SO_ERROR clear on healthy stream", client.take_error().unwrap().is_none());
        client.write_all(tag).unwrap();
        let mut buf = [0u8; 16];
        server.read_exact(&mut buf[..tag.len()]).unwrap();
        check("dual-stack loopback TCP payload matches", &buf[..tag.len()] == tag);
    }
    the_network_is_given(&l4);
    drop(l4);
    drop(l6);

    let closed_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1);
    check(
        "connect_timeout to closed loopback port returns ConnectionRefused",
        kind(TcpStream::connect_timeout(&closed_addr, Duration::from_secs(2))) == Some(ErrorKind::ConnectionRefused),
    );

    for bind_str in ["127.0.0.1:0", "[::1]:0"] {
        let u1 = UdpSocket::bind(bind_str).expect("udp bind 1");
        let u2 = UdpSocket::bind(bind_str).expect("udp bind 2");
        let u1_addr = u1.local_addr().expect("u1 local_addr");
        let u2_addr = u2.local_addr().expect("u2 local_addr");
        check("UDP bind assigns ephemeral port", u1_addr.port() != 0 && u2_addr.port() != 0);
        u1.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        u2.send_to(b"hello-udp", u1_addr).expect("udp send_to");
        let mut pbuf = [0u8; 32];
        let (pn, pfrom) = u1.peek_from(&mut pbuf).expect("udp peek_from");
        check("UDP peek_from sees datagram without consuming", &pbuf[..pn] == b"hello-udp" && pfrom.port() == u2_addr.port());
        let (rn, rfrom) = u1.recv_from(&mut pbuf).expect("udp recv_from");
        check("UDP recv_from returns exact datagram & peer", &pbuf[..rn] == b"hello-udp" && rfrom == pfrom);
        u2.connect(u1_addr).expect("udp connect");
        check("UDP peer_addr matches connected peer", u2.peer_addr().ok() == Some(u1_addr));
        u2.send(b"conn-udp").expect("udp send");
        let mut cbuf = [0u8; 32];
        let cn = u1.recv(&mut cbuf).expect("udp recv");
        check("UDP connected send/recv works", &cbuf[..cn] == b"conn-udp");

        u2.send(&[7u8; 100]).expect("udp send");
        let (mut a, mut b) = ([0u8; 6], [0u8; 4]);
        let cut = arch::receive_datagram(u1.as_raw_fd(), &mut a, &mut b);
        check("recvmsg says a datagram was cut", cut == (10, true) && a == [7; 6] && b == [7; 4]);
        u2.send(b"whole").expect("udp send");
        check(
            "recvmsg says a datagram is whole",
            arch::receive_datagram(u1.as_raw_fd(), &mut a, &mut b) == (5, false) && &a[..5] == b"whole",
        );
        check("ioctl makes reads return at once", arch::return_at_once(u1.as_raw_fd(), true));
        check("a read with nothing there returns at once", kind(u1.recv(&mut cbuf)) == Some(ErrorKind::WouldBlock));
    }

    let resolved: Vec<SocketAddr> = "localhost:8080".to_socket_addrs().expect("resolve localhost").collect();
    let has_v4 = resolved.iter().any(|a| a.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST) && a.port() == 8080);
    let has_v6 = resolved.iter().any(|a| a.ip() == IpAddr::V6(Ipv6Addr::LOCALHOST) && a.port() == 8080);
    check("ToSocketAddrs(localhost:8080) returns both IPv4 and IPv6", has_v4 && has_v6);

    fs::write("ready", "").unwrap();
    let err = loop {
        match fs::metadata("given.txt") {
            Ok(_) => thread::sleep(Duration::from_millis(2)),
            Err(e) => break e,
        }
    };
    check("hosted-net work revoke observed", err.kind() == ErrorKind::PermissionDenied);
    println!("hosted-net: all passed");
}

static LEFT: AtomicUsize = AtomicUsize::new(0);

struct Leaves;

impl Drop for Leaves {
    fn drop(&mut self) {
        LEFT.fetch_add(1, Ordering::SeqCst);
    }
}

thread_local! {
    static LEAVES: Leaves = const { Leaves };
}

fn environment_and_seed() {
    arch::set_var("HOSTED_STD", Some("set here"));
    check("a variable it sets is in its environment", std::env::vars().any(|(k, v)| k == "HOSTED_STD" && v == "set here"));
    arch::set_var("HOSTED_STD", None);
    check("a variable it removes is gone", std::env::var("HOSTED_STD").is_err());
    let first = || thread::spawn(|| RandomState::new().hash_one("seed")).join().unwrap();
    check("two threads' hash maps are seeded differently", first() != first());
}

fn files_moved_and_cut() {
    let mut f = fs::OpenOptions::new().read(true).write(true).create_new(true).open("cut.txt").unwrap();
    f.write_all(b"hello silica").unwrap();
    f.sync_all().unwrap();
    f.seek(SeekFrom::Start(6)).unwrap();
    let mut s = String::new();
    f.read_to_string(&mut s).unwrap();
    check("it reads from where it seeks to", s == "silica");
    f.set_len(5).unwrap();
    check("it cuts a file short", f.metadata().unwrap().len() == 5 && fs::read("cut.txt").unwrap() == b"hello");
    drop(f);
    check("a new file does not replace one there", kind(fs::File::create_new("cut.txt")) == Some(ErrorKind::AlreadyExists));
    check("it copies a file", fs::copy("cut.txt", "copy.txt").ok() == Some(5) && fs::read("copy.txt").unwrap() == b"hello");
    fs::create_dir_all("tree/branch").unwrap();
    fs::rename("copy.txt", "tree/branch/moved.txt").unwrap();
    check("it moves a file to another directory", names("tree/branch") == ["moved.txt"] && fs::metadata("copy.txt").is_err());
    check(
        "a path is made whole",
        fs::canonicalize("tree/./branch/moved.txt").ok().as_deref() == Some("/work/tree/branch/moved.txt".as_ref()),
    );
    fs::remove_dir_all("tree").unwrap();
    fs::remove_file("cut.txt").unwrap();
    check("it removes a directory with all in it", kind(fs::metadata("tree")) == Some(ErrorKind::NotFound));
}

fn files_locked() {
    let open = || fs::OpenOptions::new().read(true).write(true).create(true).open("locked.txt").unwrap();
    let (one, two) = (open(), open());
    let would_block = |r: Result<(), fs::TryLockError>| matches!(r, Err(fs::TryLockError::WouldBlock));
    one.lock().unwrap();
    check("a file one has locked, another cannot lock", would_block(two.try_lock()) && would_block(two.try_lock_shared()));
    check("a lock is its file's, whichever descriptor asks", one.try_clone().unwrap().try_lock().is_ok());
    let got = Arc::new(AtomicUsize::new(0));
    let (by, three) = (Arc::clone(&got), open());
    let waits = thread::spawn(move || {
        three.lock().unwrap();
        by.store(1, Ordering::SeqCst);
        three.unlock().unwrap();
    });
    thread::sleep(Duration::from_millis(20));
    check("who wants a locked file waits", got.load(Ordering::SeqCst) == 0);
    drop(one);
    waits.join().unwrap();
    check("and has it when the one before is closed", got.load(Ordering::SeqCst) == 1);
    let one = open();
    one.lock_shared().unwrap();
    check("two share a lock, and a third cannot have it alone", two.try_lock_shared().is_ok() && would_block(open().try_lock()));
    one.unlock().unwrap();
    check("one left sharing it can have it alone", two.try_lock().is_ok() && would_block(one.try_lock_shared()));
    two.unlock().unwrap();
    let ro = fs::File::open("locked.txt").unwrap();
    check("who may only read a file can share-lock it", ro.lock_shared().is_ok());
    check("who may only read a file cannot exclusive-lock it", kind(ro.lock()) == Some(ErrorKind::PermissionDenied));
    ro.unlock().unwrap();
    fs::write("beside.txt", "beside").unwrap();
    check(
        "a file is not moved over another when that is not wanted",
        kind(rename_noreplace("beside.txt", "locked.txt")) == Some(ErrorKind::AlreadyExists),
    );
    let (a, b) = (fs::metadata("beside.txt").unwrap(), fs::metadata("locked.txt").unwrap());
    rename_noreplace("beside.txt", "moved.txt").unwrap();
    let c = fs::metadata("moved.txt").unwrap();
    check(
        "a file is the same one by any name",
        a.volume() != 0 && (a.volume(), a.ino()) == (c.volume(), c.ino()) && a.volume() == b.volume() && a.ino() != b.ino(),
    );
    fs::remove_file("moved.txt").unwrap();
    fs::remove_file("locked.txt").unwrap();
}

fn threads_meet_and_end() {
    static ONCE: OnceLock<usize> = OnceLock::new();
    let made = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(RwLock::new(Vec::new()));
    let threads: Vec<_> = (0..4usize)
        .map(|n| {
            let (made, seen) = (Arc::clone(&made), Arc::clone(&seen));
            thread::spawn(move || {
                LEAVES.with(|_| ());
                ONCE.get_or_init(|| made.fetch_add(1, Ordering::SeqCst) + 7);
                seen.write().unwrap().push(n);
                seen.read().unwrap().contains(&n)
            })
        })
        .collect();
    check("threads read what they wrote under a read-write lock", threads.into_iter().all(|t| t.join().unwrap()));
    check("every writer's value is there", seen.read().unwrap().iter().sum::<usize>() == 6);
    check("what is made once is made once", made.load(Ordering::SeqCst) == 1 && ONCE.get() == Some(&7));
    check("a thread's data is dropped when it ends", LEFT.load(Ordering::SeqCst) == 4);

    let woken = Arc::new(AtomicUsize::new(0));
    let (main, by) = (thread::current(), Arc::clone(&woken));
    let waker = thread::spawn(move || {
        thread::sleep(Duration::from_millis(5));
        by.store(1, Ordering::SeqCst);
        main.unpark();
    });
    while woken.load(Ordering::SeqCst) == 0 {
        thread::park();
    }
    waker.join().unwrap();
    check("a parked thread is woken", true);
    check("it has a processor to run on", thread::available_parallelism().is_ok_and(|n| n.get() >= 1));
    check(
        "there is no starting a program by its path",
        kind(std::process::Command::new("/bin/sh").spawn()) == Some(ErrorKind::Unsupported),
    );
}

fn threads_and_memory() {
    let brief = || thread::spawn(|| ()).join().unwrap();
    (0..50).for_each(|_| brief());
    let before = arch::memory_available();
    let most = (0..1000).map(|_| {
        brief();
        before.saturating_sub(arch::memory_available())
    });
    let most = most.max().unwrap_or(0);
    println!("hosted-std: a joined thread left at most {} KiB", most >> 10);
    check("a thread joined has given its memory back, a thousand times", most < 256 << 10);

    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let mut held = Vec::with_capacity(1024);
    let refused = loop {
        let gate = gate.clone();
        let t = thread::Builder::new().stack_size(64 << 10).spawn(move || {
            let mut open = gate.0.lock().unwrap();
            while !*open {
                open = gate.1.wait(open).unwrap();
            }
        });
        match t {
            Ok(t) if held.len() < 1024 => held.push(t),
            Ok(_) => break None,
            Err(e) => break Some(e.kind()),
        }
    };
    check("a thread there is no memory for is refused", held.len() > 16 && refused == Some(ErrorKind::WouldBlock));
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    check("those it had memory for all run and end", held.into_iter().all(|t| t.join().is_ok()));
    check("and it can start others then", thread::Builder::new().spawn(|| 7).is_ok_and(|t| t.join().is_ok_and(|v| v == 7)));
}

fn grows_by_what_is_lent() {
    const MIB: usize = 1 << 20;
    let filled = |bytes: usize, seed: u64| {
        let mut v = Vec::new();
        v.try_reserve_exact(bytes / 8).ok()?;
        v.extend((0..(bytes / 8) as u64).map(|i| i ^ seed));
        Some(v)
    };
    let whole = |v: &Vec<u64>, seed: u64| v.iter().zip(0..).all(|(v, i): (_, u64)| *v == i ^ seed);
    for round in 0..3 {
        let heap = filled(24 * MIB, round);
        let stacks: Vec<_> = (0..6).map(|_| thread::Builder::new().stack_size(4 * MIB).spawn(|| 1)).collect();
        check("threads have stacks in borrowed memory", stacks.into_iter().all(|t| t.is_ok_and(|t| t.join().is_ok())));
        check("a program of 16 MiB fills 24 more", heap.is_some_and(|v| whole(&v, round)));
        println!("hosted-std: round {round} over");
        thread::sleep(Duration::from_millis(1));
    }
    let held = filled(24 * MIB, 9);
    check("and ends holding them", held.as_ref().is_some_and(|v| whole(v, 9)));
    std::process::exit(0);
}

fn asked_for_stack() {
    fn down(n: usize) -> usize {
        let mut frame = [0u8; 16 << 10];
        frame[n % frame.len()] = n as u8;
        let frame = std::hint::black_box(&mut frame);
        if n == 0 { frame[0] as usize } else { down(n - 1) + frame[n % frame.len()] as usize }
    }
    let t = thread::Builder::new().stack_size(2 << 20).spawn(|| down(96));
    check("a thread that asks for 2 MiB of stack has it", t.is_ok_and(|t| t.join().is_ok()));
}

fn main() {
    if let [_, what, with] = &std::env::args().collect::<Vec<_>>()[..] {
        match what.as_str() {
            "reaches" => std::process::exit(reaches(with)),
            "holds" => std::process::exit(holds(with)),
            _ => {}
        }
    }
    if std::env::var("mode").as_deref() == Ok("net") {
        run_phase3_net_mode();
        return;
    }
    if std::env::var("mode").as_deref() == Ok("growth") {
        grows_by_what_is_lent();
    }
    if let Ok(mode) = std::env::var("fault") {
        arch::unexpected_fault(&mode);
        std::process::exit(2);
    }
    println!("hosted-std: started");
    arch::check_features(check);
    check("its options are its environment", std::env::var("mode").as_deref() == Ok("std"));
    let argv: Vec<String> = std::env::args().collect();
    check("argv[1] carries real process arguments", argv.get(1).map(String::as_str) == Some("phase1-arg"));
    check("std::process::id() returns a real non-zero pid", std::process::id() > 0);
    check("128-bit atomics are enabled on Silica", cfg!(target_has_atomic = "128"));
    let unwind_res = std::panic::catch_unwind(|| -> i32 {
        panic!("silica libunwind test");
    });
    check("std::panic::catch_unwind unwinds cleanly via libunwind", unwind_res.is_err());
    let main_addr = main as *const () as usize;
    environment_and_seed();
    check("PIE+ASLR randomizes load address above default 0x400000", main_addr != 0x400000 && main_addr > 0x1000_0000);
    let os_bytes = OsStr::from_bytes(b"silica-native");
    let _raw_cap: RawCap = 0;
    check("std::os::silica::ffi::OsStrExt round-trips bytes", os_bytes.as_bytes() == b"silica-native");

    check("it reads a file it was given", fs::read_to_string("given.txt").ok().as_deref() == Some("given by the parent\n"));
    fs::write("out.txt", "written by std").unwrap();
    check("it writes a file and reads it back", fs::read("out.txt").unwrap() == b"written by std");
    let mut f = fs::OpenOptions::new().append(true).open("out.txt").unwrap();
    f.write_all(b", appended").unwrap();
    drop(f);
    let mut s = String::new();
    fs::File::open("out.txt").unwrap().read_to_string(&mut s).unwrap();
    check("it appends", s == "written by std, appended");
    let big: Vec<u8> = (0..80_000u32).map(|i| ((i * 7 + (i >> 8)) % 251) as u8).collect();
    fs::write("big.bin", &big).unwrap();
    check("a 80 KiB bulk file goes and comes back whole via lent frames", fs::read("big.bin").unwrap() == big);
    let tail: Vec<u8> = (0..5_000u32).map(|i| ((i * 13 + 3) % 251) as u8).collect();
    let mut bf = fs::OpenOptions::new().append(true).open("big.bin").unwrap();
    bf.write_all(&tail).unwrap();
    drop(bf);
    let mut expected = big.clone();
    expected.extend_from_slice(&tail);
    check("bulk append preserves exact bytes and offset", fs::read("big.bin").unwrap() == expected);
    fs::create_dir("sub").unwrap();
    fs::write("sub/inner.txt", "inner").unwrap();
    check("it lists its directory", names(".") == ["big.bin", "given.txt", "out.txt", "sub"]);
    check("it lists a directory in it", names("sub") == ["inner.txt"]);
    let m = fs::metadata("out.txt").unwrap();
    check("metadata: a file's size", m.is_file() && m.len() == 24);
    check("metadata: writable file reports readonly() == false", !m.permissions().readonly());
    check("metadata: std::os::silica::fs::MetadataExt exposes ino", m.ino() != 0);
    let ro_meta = fs::metadata("/ro/readme.txt").unwrap();
    check("metadata: read-only grant reports readonly() == true", ro_meta.permissions().readonly());
    check("metadata: a directory", fs::metadata("sub").unwrap().is_dir());
    check("unlink on a directory fails with IsADirectory", kind(fs::remove_file("sub")) == Some(ErrorKind::IsADirectory));
    check("rmdir on a file fails with NotADirectory", kind(fs::remove_dir("out.txt")) == Some(ErrorKind::NotADirectory));
    {
        let mut vf = fs::OpenOptions::new().read(true).write(true).create(true).truncate(true).open("vec.bin").unwrap();
        let dup = vf.as_fd().try_clone_to_owned().unwrap();
        check("OwnedFd::try_clone_to_owned allocates fd >= 3", dup.as_raw_fd() >= 3);
        let written = vf.write_vectored(&[IoSlice::new(b"hello "), IoSlice::new(b"silica")]).unwrap();
        check("multi-slice write_vectored writes all slices", written == 12);
        let mut a = [0u8; 6];
        let mut b = [0u8; 6];
        let mut r = fs::File::open("vec.bin").unwrap();
        let read_n = r.read_vectored(&mut [IoSliceMut::new(&mut a), IoSliceMut::new(&mut b)]).unwrap();
        check("multi-slice read_vectored reads all slices", read_n == 12 && &a == b"hello " && &b == b"silica");
        let mut at = [0u8; 6];
        check("std::os::silica::fs::FileExt::read_at reads at offset", r.read_at(&mut at, 6).ok() == Some(6) && &at == b"silica");
        check("std::os::silica::fs::FileExt::write_at writes at offset", vf.write_at(b"WORLD!", 6).ok() == Some(6));
        check("write_at updated file contents", fs::read("vec.bin").unwrap() == b"hello WORLD!");
        drop(dup);
        drop(r);
        drop(vf);
        fs::remove_file("vec.bin").unwrap();
    }
    {
        let (mut pr, mut pw) = std::io::pipe().unwrap();
        pw.write_all(b"pipe-ok").unwrap();
        drop(pw);
        let mut pbuf = String::new();
        pr.read_to_string(&mut pbuf).unwrap();
        check("std::io::pipe round-trips bytes", pbuf == "pipe-ok");
    }
    {
        let named = thread::Builder::new()
            .name(String::from("silica-worker"))
            .spawn(|| thread::current().name().unwrap_or("").to_string())
            .unwrap();
        check("thread::Builder::name sets thread name", named.join().unwrap() == "silica-worker");
    }
    fs::remove_file("sub/inner.txt").unwrap();
    fs::remove_dir("sub").unwrap();
    fs::remove_file("big.bin").unwrap();
    check("it removes what it made", kind(fs::metadata("sub")) == Some(ErrorKind::NotFound));
    files_moved_and_cut();
    files_locked();

    check("no path leads above its directory", kind(fs::read("../given.txt")) == Some(ErrorKind::PermissionDenied));
    check("no path leads above it through a directory in it", kind(fs::read("a/../../given.txt")) == Some(ErrorKind::PermissionDenied));
    check("no absolute path escapes its grant", kind(fs::read("/work/../ro/readme.txt")) == Some(ErrorKind::PermissionDenied));
    check("a name it was not given is not there", kind(fs::read("/etc/passwd")) == Some(ErrorKind::NotFound));
    check("/ lists the names it was given", names("/") == ["ro", "work"]);
    check("it reads the directory it may read", fs::read_to_string("/ro/readme.txt").ok().as_deref() == Some("read only\n"));
    check("it cannot write the directory it may only read", kind(fs::write("/ro/new.txt", "no")) == Some(ErrorKind::PermissionDenied));
    check("an absolute path to its own directory", fs::read_to_string("/work/given.txt").ok().as_deref() == Some("given by the parent\n"));

    let total = Arc::new(Mutex::new(0u64));
    let workers: Vec<_> = (0..4)
        .map(|n| {
            let total = Arc::clone(&total);
            thread::spawn(move || {
                MINE.with(|m| m.set(n + 1));
                for i in 1..=1000 {
                    *total.lock().unwrap() += i;
                    if i % 100 == 0 {
                        thread::yield_now();
                    }
                }
                MINE.with(Cell::get)
            })
        })
        .collect();
    let mine: Vec<u64> = workers.into_iter().map(|w| w.join().unwrap()).collect();
    check("four threads add under a lock", *total.lock().unwrap() == 4 * 500_500);
    check("each thread has its own thread-local data", mine == [1, 2, 3, 4] && MINE.with(Cell::get) == 0);

    let (tx, rx) = mpsc::channel();
    let sender = thread::spawn(move || {
        for i in 0..100u32 {
            tx.send(i).unwrap();
        }
    });
    let sum: u32 = rx.iter().sum();
    sender.join().unwrap();
    check("a channel between threads", sum == 4950);

    let pair = Arc::new((Mutex::new(false), Condvar::new()));
    let other = Arc::clone(&pair);
    let waker = thread::spawn(move || {
        thread::sleep(Duration::from_millis(5));
        *other.0.lock().unwrap() = true;
        other.1.notify_one();
    });
    let mut ready = pair.0.lock().unwrap();
    while !*ready {
        ready = pair.1.wait(ready).unwrap();
    }
    drop(ready);
    waker.join().unwrap();
    check("a condition variable wakes a waiting thread", true);
    let (lock, cv) = &*pair;
    let (guard, timeout) = cv.wait_timeout(lock.lock().unwrap(), Duration::from_millis(10)).unwrap();
    drop(guard);
    check("a wait with a time limit ends at it", timeout.timed_out());

    let t = Instant::now();
    thread::sleep(Duration::from_millis(20));
    check("it sleeps as long as it asked", t.elapsed() >= Duration::from_millis(20));
    let before = std::time::SystemTime::now();
    thread::sleep(Duration::from_millis(1));
    check("the system time goes forward", std::time::SystemTime::now() > before);
    threads_meet_and_end();
    threads_and_memory();
    asked_for_stack();

    {
        let shf = fs::OpenOptions::new().read(true).write(true).open("out.txt").unwrap();
        arch::run_vma_jit_and_native_checks(check, shf.as_raw_fd());
        for i in 0..16u32 {
            let h = thread::spawn(move || i * 3 + 1);
            check("thread stack churn join succeeds", h.join().unwrap() == i * 3 + 1);
        }
    }
    arch::run_fault_checks(check);
    arch::run_child_checks(check);

    if std::env::var("tcp").is_ok() {
        check(
            "a port its capability does not carry is refused",
            kind(TcpListener::bind("0.0.0.0:8080")) == Some(ErrorKind::PermissionDenied),
        );
        check("connecting out without leave is refused", kind(TcpStream::connect("10.0.2.2:80")) == Some(ErrorKind::PermissionDenied));
        let listener = TcpListener::bind("0.0.0.0:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        check("binding port 0 takes the port its capability carries", port == 7);
        listener.set_nonblocking(true).unwrap();
        check("a listener that does not wait says so", kind(listener.accept()) == Some(ErrorKind::WouldBlock));
        println!("hosted-std: listening on port {port}");
        let served = thread::spawn(move || {
            let until = Instant::now() + Duration::from_secs(40);
            loop {
                match listener.accept() {
                    Ok((s, _)) => break Some(s),
                    Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < until => thread::sleep(Duration::from_millis(10)),
                    Err(_) => break None,
                }
            }
            .and_then(|s| {
                s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                let mut line = String::new();
                BufReader::new(s.try_clone().ok()?).read_line(&mut line).ok()?;
                let mut w = s;
                w.write_all(line.to_uppercase().as_bytes()).ok()?;
                w.shutdown(Shutdown::Write).ok()?;
                Some(line)
            })
        });
        let line = served.join().unwrap();
        check("it serves a connection: read a line, wrote it back", line.as_deref() == Some("hello from the host\n"));
    }

    let locked = fs::OpenOptions::new().write(true).open("given.txt").unwrap();
    locked.lock().unwrap();
    std::mem::forget(locked);

    fs::write("ready", "").unwrap();
    println!("hosted-std: waiting for its directory to be taken away");
    let err = loop {
        match fs::metadata("given.txt") {
            Ok(_) => thread::sleep(Duration::from_millis(2)),
            Err(e) => break e,
        }
    };
    check("once its directory is taken away, using it is an error, not a crash", err.kind() == ErrorKind::PermissionDenied);
    check("writing there fails too", kind(fs::write("after.txt", "no")) == Some(ErrorKind::PermissionDenied));
    check("what it still holds still works", fs::read_to_string("/ro/readme.txt").ok().as_deref() == Some("read only\n"));
    println!("hosted-std: all passed");
}
