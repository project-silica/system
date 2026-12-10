//! A Rust program that uses `std` alone, as it would anywhere: files, a
//! directory listing, threads, locks, channels, thread-local data, sleeping,
//! the clock, the environment and TCP. Run by `hostedcheck` with the
//! directory it works in (`work`, the working directory), one it may only
//! read (`ro`), and the network stack to listen on one port (`tcp`); it
//! serves one connection there (the test's host connects, sends a line and
//! reads it back in capitals). Once it has said so (the file `ready`), the
//! parent takes `work` away, and every later use of it is an error the
//! program sees.

use std::cell::Cell;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex, mpsc};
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

fn main() {
    println!("hosted-std: started");
    check("its options are its environment", std::env::var("mode").as_deref() == Ok("std"));

    // Files.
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
    check("metadata: a directory", fs::metadata("sub").unwrap().is_dir());
    fs::remove_file("sub/inner.txt").unwrap();
    fs::remove_dir("sub").unwrap();
    fs::remove_file("big.bin").unwrap();
    check("it removes what it made", kind(fs::metadata("sub")) == Some(ErrorKind::NotFound));

    // Nothing beyond what it was given.
    check("no path leads above its directory", kind(fs::read("../given.txt")) == Some(ErrorKind::PermissionDenied));
    check("no path leads above it through a directory in it", kind(fs::read("a/../../given.txt")) == Some(ErrorKind::PermissionDenied));
    check("no absolute path escapes its grant", kind(fs::read("/work/../ro/readme.txt")) == Some(ErrorKind::PermissionDenied));
    check("a name it was not given is not there", kind(fs::read("/etc/passwd")) == Some(ErrorKind::NotFound));
    check("/ lists the names it was given", names("/") == ["ro", "work"]);
    check("it reads the directory it may read", fs::read_to_string("/ro/readme.txt").ok().as_deref() == Some("read only\n"));
    check("it cannot write the directory it may only read", kind(fs::write("/ro/new.txt", "no")) == Some(ErrorKind::PermissionDenied));
    check("an absolute path to its own directory", fs::read_to_string("/work/given.txt").ok().as_deref() == Some("given by the parent\n"));

    // Threads.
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

    // TCP, as far as its capability goes: one port to listen on, which is
    // its owner's choice, and no connecting out.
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

    // The parent takes its directory away.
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
