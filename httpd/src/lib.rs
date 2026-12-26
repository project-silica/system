#![no_std]
#![deny(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::vec::Vec;

const MOST: u64 = 16 << 20;
pub const HEAD: usize = 8192;
pub const IDLE: u64 = 60_000_000_000;

pub struct Gone;

pub enum Got {
    Bytes(usize),
    Nothing,
    End,
}

pub trait Link {
    fn read(&mut self, out: &mut [u8]) -> Got;
    fn write(&mut self, bytes: &[u8]) -> Result<usize, Gone>;
    fn finish(&mut self);
}

pub struct Served {
    pub answers: u64,
    pub quit_allowed: bool,
    pub quit_refused: bool,
}

pub struct Conn<L> {
    pub link: L,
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

pub fn pattern() -> Vec<u8> {
    (0..251 + 32768).map(|i| (i % 251) as u8).collect()
}

impl<L: Link> Conn<L> {
    pub fn new(link: L, now: u64) -> Self {
        Conn {
            link,
            input: Vec::with_capacity(HEAD),
            head: Vec::new(),
            head_sent: 0,
            body: 0,
            body_sent: 0,
            close_after: false,
            peer_done: false,
            finished: false,
            quit: false,
            last: now,
        }
    }

    pub fn turn(&mut self, now: u64, buf: &mut [u8], pattern: &[u8], served: &mut Served) -> bool {
        if step(self, buf, pattern, served) {
            self.last = now;
            true
        } else {
            now >= self.last + IDLE && !self.finished && failed(self)
        }
    }

    pub fn over(&self) -> bool {
        self.finished && (self.peer_done || !self.quit)
    }

    pub fn asked_to_quit(&self) -> bool {
        self.quit
    }

    pub fn reading(&self) -> bool {
        !self.peer_done && !self.sending()
    }

    pub fn sending(&self) -> bool {
        self.head_sent < self.head.len() || self.body_sent < self.body
    }

    pub fn deadline(&self) -> Option<u64> {
        (!self.finished).then_some(self.last + IDLE)
    }
}

fn failed(c: &mut Conn<impl Link>) -> bool {
    c.head.clear();
    c.head_sent = 0;
    c.body = 0;
    c.body_sent = 0;
    c.finished = true;
    c.peer_done = true;
    true
}

fn step(c: &mut Conn<impl Link>, buf: &mut [u8], pattern: &[u8], served: &mut Served) -> bool {
    let mut progress = false;
    while c.sending() {
        if c.head_sent < c.head.len() {
            let Ok(n) = c.link.write(&c.head[c.head_sent..]) else { return failed(c) };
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
        let Ok(n) = c.link.write(&pattern[from..from + want]) else { return failed(c) };
        if n == 0 {
            return progress;
        }
        c.body_sent += n as u64;
        progress = true;
    }
    let more = c.input.windows(4).any(|w| w == b"\r\n\r\n");
    if !c.finished && (c.close_after || (c.peer_done && !more)) {
        c.link.finish();
        c.finished = true;
        progress = true;
    }
    if !c.peer_done && (c.finished || !more) {
        let room = if c.finished { HEAD } else { HEAD - c.input.len() };
        match c.link.read(&mut buf[..room]) {
            Got::Bytes(n) => {
                if !c.finished {
                    c.input.extend_from_slice(&buf[..n]);
                }
                progress = true;
            }
            Got::Nothing => {}
            Got::End => {
                c.peer_done = true;
                progress = true;
            }
        }
    }
    if c.sending() || c.finished {
        return progress;
    }
    if let Some(end) = c.input.windows(4).position(|w| w == b"\r\n\r\n") {
        let mut input = core::mem::take(&mut c.input);
        answer(c, &input[..end + 4], served);
        input.drain(..end + 4);
        c.input = input;
        served.answers += 1;
        progress = true;
    } else if c.input.len() == HEAD {
        c.input.clear();
        respond(c, 431, 0, true);
        progress = true;
    } else if c.peer_done {
        c.link.finish();
        c.finished = true;
        progress = true;
    }
    progress
}

fn answer(c: &mut Conn<impl Link>, request: &[u8], served: &mut Served) {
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
    if path == "/quit" && served.quit_allowed {
        c.quit = true;
        return respond(c, 200, 0, true);
    }
    served.quit_refused |= path == "/quit";
    match path.strip_prefix('/').and_then(|n| n.parse::<u64>().ok()) {
        Some(n) if n <= MOST => respond(c, 200, n, close),
        _ => respond(c, 404, 0, close),
    }
}

fn respond(c: &mut Conn<impl Link>, status: u16, body: u64, close: bool) {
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

#[cfg(test)]
mod tests;
