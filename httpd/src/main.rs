#![no_std]
#![no_main]

use silica_net::tcp::{Read, Stream, Tcp};
use silica_rt::alloc::format;
use silica_rt::alloc::vec::Vec;
use silica_rt::{ProcessInfo, println, slots};

silica_rt::main!(main);

const MOST: u64 = 16 << 20;
const HEAD: usize = 8192;

struct Conn {
    s: Stream,
    input: Vec<u8>,
    head: Vec<u8>,
    head_sent: usize,
    body: u64,
    body_sent: u64,
    close_after: bool,
    peer_done: bool,
    finished: bool,
    quit: bool,
    last: u64,
}

const IDLE: u64 = 60_000_000_000;

static QUIT_REFUSED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn main(_info: &'static ProcessInfo) -> i64 {
    let mut tcp = match Tcp::on(silica_rt::sys::Cap(slots::FIRST_GRANT), 23, slots::EVENTS, 32, 1) {
        Ok(t) => t,
        Err(e) => {
            println!("ERROR: httpd: no TCP: {e:?}");
            return 1;
        }
    };
    let (listener, port) = match tcp.listen() {
        Ok(l) => l,
        Err(e) => {
            println!("ERROR: httpd: cannot listen on the port it was given: {e:?}");
            return 1;
        }
    };
    println!("httpd: listening on port {port}");
    silica_rt::serving();
    let quit_allowed = silica_rt::option("quit") == Some("allowed");
    let mut conns: Vec<Conn> = Vec::new();
    let mut buf = [0u8; HEAD];
    let pattern: Vec<u8> = (0..251 + 32768).map(|i| (i % 251) as u8).collect();
    let mut served = 0u64;
    loop {
        let mut progress = false;
        while tcp.accept_ready() {
            match tcp.accept(listener) {
                Ok(Some(s)) => {
                    progress = true;
                    conns.push(Conn {
                        s,
                        input: Vec::with_capacity(HEAD),
                        head: Vec::new(),
                        head_sent: 0,
                        body: 0,
                        body_sent: 0,
                        close_after: false,
                        peer_done: false,
                        finished: false,
                        quit: false,
                        last: silica_rt::clock().now(),
                    });
                }
                Ok(None) => break,
                Err(silica_net::tcp::Failure::NoRoom | silica_net::tcp::Failure::Refused(silica_net::tcp::Error::NoRoom)) => break,
                Err(e) => {
                    println!("ERROR: httpd: accept: {e:?}");
                    return 1;
                }
            }
        }
        let now = silica_rt::clock().now();
        for c in conns.iter_mut() {
            if step(c, &mut buf, &pattern, &mut served, quit_allowed) {
                c.last = now;
                progress = true;
            } else if now >= c.last + IDLE && !c.finished {
                progress |= failed(c);
            }
        }
        let mut i = 0;
        while i < conns.len() {
            let c = &conns[i];
            if c.finished && (c.peer_done || !c.quit) {
                let c = conns.swap_remove(i);
                let quit = c.quit;
                let _ = tcp.close(c.s);
                if quit {
                    println!("httpd: {served} answers; asked to end");
                    return 0;
                }
                progress = true;
            } else {
                i += 1;
            }
        }
        if progress {
            continue;
        }
        let mut may_sleep = true;
        for c in conns.iter_mut() {
            if !c.peer_done && !sending(c) && !c.s.sleep_read() {
                may_sleep = false;
            }
            if sending(c) && !c.s.sleep_write() {
                may_sleep = false;
            }
        }
        if may_sleep {
            let next = conns.iter().filter(|c| !c.finished).map(|c| c.last + IDLE).min();
            let _ = tcp.wait(next);
        }
    }
}

fn failed(c: &mut Conn) -> bool {
    c.head.clear();
    c.head_sent = 0;
    c.body = 0;
    c.body_sent = 0;
    c.finished = true;
    c.peer_done = true;
    true
}

fn sending(c: &Conn) -> bool {
    c.head_sent < c.head.len() || c.body_sent < c.body
}

fn step(c: &mut Conn, buf: &mut [u8], pattern: &[u8], served: &mut u64, quit_allowed: bool) -> bool {
    let mut progress = false;
    while sending(c) {
        if c.head_sent < c.head.len() {
            let Ok(n) = c.s.write(&c.head[c.head_sent..]) else { return failed(c) };
            if n == 0 {
                return progress;
            }
            c.head_sent += n;
            progress = true;
            continue;
        }
        let at = c.body_sent;
        let from = (at % 251) as usize;
        let want = (c.body - at).min((pattern.len() - from) as u64) as usize;
        let Ok(n) = c.s.write(&pattern[from..from + want]) else { return failed(c) };
        if n == 0 {
            return progress;
        }
        c.body_sent += n as u64;
        progress = true;
    }
    let more = c.input.windows(4).any(|w| w == b"\r\n\r\n");
    if !c.finished && (c.close_after || (c.peer_done && !more)) {
        c.s.finish();
        c.finished = true;
        progress = true;
    }
    if !c.peer_done && (c.finished || !more) {
        let room = if c.finished { HEAD } else { HEAD - c.input.len() };
        match c.s.read(&mut buf[..room]) {
            Ok(Read::Bytes(n)) => {
                if !c.finished {
                    c.input.extend_from_slice(&buf[..n]);
                }
                progress = true;
            }
            Ok(Read::Empty) => {}
            Ok(Read::Closed(_)) | Err(_) => {
                c.peer_done = true;
                progress = true;
            }
        }
    }
    if sending(c) || c.finished {
        return progress;
    }
    if let Some(end) = c.input.windows(4).position(|w| w == b"\r\n\r\n") {
        let mut input = core::mem::take(&mut c.input);
        answer(c, &input[..end + 4], quit_allowed);
        input.drain(..end + 4);
        c.input = input;
        *served += 1;
        if (*served).is_multiple_of(1000) {
            println!("httpd: {served} answers");
        }
        progress = true;
    } else if c.input.len() == HEAD {
        c.input.clear();
        respond(c, 431, 0, true);
        progress = true;
    } else if c.peer_done {
        c.s.finish();
        c.finished = true;
        progress = true;
    }
    progress
}

fn answer(c: &mut Conn, request: &[u8], quit_allowed: bool) {
    let text = core::str::from_utf8(request).unwrap_or("");
    let mut lines = text.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let (method, path, version) = (first.next().unwrap_or(""), first.next().unwrap_or(""), first.next().unwrap_or(""));
    let mut close = version != "HTTP/1.1";
    for h in lines {
        if let Some((name, value)) = h.split_once(':')
            && name.trim().eq_ignore_ascii_case("connection")
        {
            close = value.trim().eq_ignore_ascii_case("close");
        }
    }
    if method != "GET" {
        return respond(c, 405, 0, true);
    }
    if path == "/quit" && quit_allowed {
        c.quit = true;
        return respond(c, 200, 0, true);
    }
    if path == "/quit" && !QUIT_REFUSED.swap(true, core::sync::atomic::Ordering::Relaxed) {
        println!("httpd: GET /quit refused: httpd.quit is not allowed on this machine");
    }
    match path.strip_prefix('/').and_then(|n| n.parse::<u64>().ok()) {
        Some(n) if n <= MOST => respond(c, 200, n, close),
        _ => respond(c, 404, 0, close),
    }
}

fn respond(c: &mut Conn, status: u16, body: u64, close: bool) {
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Request Header Fields Too Large",
    };
    let connection = if close { "close" } else { "keep-alive" };
    c.head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {body}\r\nContent-Type: application/octet-stream\r\nConnection: {connection}\r\n\r\n"
    )
    .into_bytes();
    c.head_sent = 0;
    c.body = body;
    c.body_sent = 0;
    c.close_after = close;
}
