#![no_std]
#![no_main]

use httpd::{Conn, Gone, Got, HEAD, Link, Served};
use silica_net::tcp::{Read, Stream, Tcp};
use silica_rt::alloc::vec::Vec;
use silica_rt::{ProcessInfo, println, slots};

silica_rt::main!(main);

struct Peer(Stream);

impl Link for Peer {
    #[inline]
    fn read(&mut self, out: &mut [u8]) -> Got {
        match self.0.read(out) {
            Ok(Read::Bytes(n)) => Got::Bytes(n),
            Ok(Read::Empty) => Got::Nothing,
            Ok(Read::Closed(_)) | Err(_) => Got::End,
        }
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) -> Result<usize, Gone> {
        self.0.write(bytes).map_err(|_| Gone)
    }

    fn finish(&mut self) {
        self.0.finish();
    }
}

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
    let mut served = Served { answers: 0, quit_allowed: silica_rt::option("quit") == Some("allowed"), quit_refused: false };
    let mut refusal_told = false;
    let mut conns: Vec<Conn<Peer>> = Vec::new();
    let mut buf = [0u8; HEAD];
    let pattern = httpd::pattern();
    loop {
        let mut progress = false;
        while tcp.accept_ready() {
            match tcp.accept(listener) {
                Ok(Some(s)) => {
                    progress = true;
                    conns.push(Conn::new(Peer(s), silica_rt::clock().now()));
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
            let before = served.answers;
            progress |= c.turn(now, &mut buf, &pattern, &mut served);
            if served.answers != before && served.answers.is_multiple_of(1000) {
                println!("httpd: {} answers", served.answers);
            }
        }
        if served.quit_refused && !refusal_told {
            refusal_told = true;
            println!("httpd: GET /quit refused: httpd.quit is not allowed on this machine");
        }
        let mut i = 0;
        while i < conns.len() {
            if conns[i].over() {
                let c = conns.swap_remove(i);
                let quit = c.asked_to_quit();
                let _ = tcp.close(c.link.0);
                if quit {
                    println!("httpd: {} answers; asked to end", served.answers);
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
            if c.reading() && !c.link.0.sleep_read() {
                may_sleep = false;
            }
            if c.sending() && !c.link.0.sleep_write() {
                may_sleep = false;
            }
        }
        if may_sleep {
            let next = conns.iter().filter_map(Conn::deadline).min();
            let _ = tcp.wait(next);
        }
    }
}
