use super::*;
use alloc::string::String;
use alloc::vec;

#[derive(Default)]
struct Peer {
    sent: Vec<u8>,
    at_once: usize,
    got: Vec<u8>,
    room: usize,
    closed: bool,
    gone: bool,
    finished: usize,
}

impl Link for Peer {
    fn read(&mut self, out: &mut [u8]) -> Got {
        assert!(!out.is_empty(), "a read with no room");
        let n = self.sent.len().min(out.len()).min(self.at_once);
        if n == 0 {
            return if self.closed && self.sent.is_empty() { Got::End } else { Got::Nothing };
        }
        out[..n].copy_from_slice(&self.sent[..n]);
        self.sent.drain(..n);
        Got::Bytes(n)
    }

    fn write(&mut self, bytes: &[u8]) -> Result<usize, Gone> {
        assert!(self.finished == 0 && !bytes.is_empty());
        if self.gone {
            return Err(Gone);
        }
        let n = bytes.len().min(self.room);
        self.got.extend_from_slice(&bytes[..n]);
        Ok(n)
    }

    fn finish(&mut self) {
        self.finished += 1;
    }
}

struct Bench {
    c: Conn<Peer>,
    served: Served,
    pattern: Vec<u8>,
    now: u64,
}

impl Bench {
    fn new(sent: &[u8]) -> Bench {
        let peer = Peer { sent: sent.to_vec(), at_once: usize::MAX, room: usize::MAX, ..Peer::default() };
        let served = Served { answers: 0, quit_allowed: false, quit_refused: false };
        Bench { c: Conn::new(peer, 0), served, pattern: pattern(), now: 0 }
    }

    fn turn(&mut self) -> bool {
        self.c.turn(self.now, &mut [0; HEAD], &self.pattern, &mut self.served)
    }

    fn settle(&mut self) -> Vec<(u16, Vec<u8>, bool)> {
        while self.turn() {
            assert_eq!(self.c.deadline(), (!self.c.finished).then_some(self.now + IDLE));
        }
        assert!(self.c.link.finished <= 1);
        answers(&core::mem::take(&mut self.c.link.got))
    }
}

fn answers(mut got: &[u8]) -> Vec<(u16, Vec<u8>, bool)> {
    let mut all = Vec::new();
    while !got.is_empty() {
        let end = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = core::str::from_utf8(&got[..end]).unwrap();
        let field = |name: &str| head.lines().find_map(|l| l.strip_prefix(name)).unwrap();
        let body: usize = field("Content-Length: ").parse().unwrap();
        let status = field("HTTP/1.1 ").split(' ').next().unwrap().parse().unwrap();
        all.push((status, got[end + 4..][..body].to_vec(), field("Connection: ") == "close"));
        got = &got[end + 4 + body..];
    }
    all
}

fn get(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n")
}

fn body(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

#[test]
fn requests_that_come_together_are_answered_in_order_whatever_the_pieces() {
    let asked = [0, 1, 250, 251, 40_000, 7];
    let sent: String = asked.iter().map(|n| get(&format!("/{n}"))).collect();
    let want: Vec<_> = asked.iter().map(|n| (200, body(*n), false)).collect();
    for (at_once, room) in [(usize::MAX, usize::MAX), (1, usize::MAX), (3, 1000), (usize::MAX, 1), (50, 4096)] {
        let mut bench = Bench::new(sent.as_bytes());
        (bench.c.link.at_once, bench.c.link.room) = (at_once, room);
        assert!(bench.settle() == want, "{at_once} {room}");
        assert!(bench.served.answers == 6 && !bench.c.over() && bench.c.reading());
        bench.c.link.closed = true;
        assert!(bench.settle().is_empty() && bench.c.over() && bench.c.link.finished == 1);
    }
}

#[test]
fn a_peer_that_takes_nothing_is_waited_for_and_then_left() {
    let mut bench = Bench::new(get("/100000").as_bytes());
    bench.c.link.room = 0;
    while bench.turn() {}
    assert!(bench.c.sending() && !bench.c.reading());
    bench.now = 5;
    bench.c.link.room = 1000;
    assert!(bench.turn());
    bench.c.link.room = 0;
    while bench.turn() {}
    bench.now = IDLE + 4;
    assert!(!bench.turn() && !bench.c.over());
    bench.now = IDLE + 5;
    assert!(bench.turn() && bench.c.over() && !bench.c.sending());
    assert_eq!(bench.c.deadline(), None);
}

#[test]
fn a_connection_is_kept_or_closed_as_asked() {
    for (version, header, close) in [
        ("HTTP/1.1", "", false),
        ("HTTP/1.0", "", true),
        ("HTTP/1.0", "connection: Keep-Alive\r\n", false),
        ("HTTP/1.1", "Connection:close\r\n", true),
        ("HTTP/1.1", "X-Connection: close\r\n", false),
        ("", "", true),
    ] {
        let mut bench = Bench::new(format!("GET /5 {version}\r\n{header}\r\n{}", get("/6")).as_bytes());
        let mut want = vec![(200, body(5), close)];
        if !close {
            want.push((200, body(6), false));
        }
        assert_eq!(bench.settle(), want, "{version} {header}");
        assert_eq!((bench.c.over(), bench.c.link.finished), (close, usize::from(close)), "{version} {header}");
    }
}

#[test]
fn what_is_not_there_is_not_found_and_what_is_not_get_is_not_allowed() {
    for (request, status, close) in [
        (get("/"), 404, false),
        (get("/16777216"), 200, false),
        (get("/16777217"), 404, false),
        (get("/99999999999999999999999"), 404, false),
        (get("/-1"), 404, false),
        (get("5"), 404, false),
        (get("/quit"), 404, false),
        (get("/5").replace("GET", "POST"), 405, true),
        (get("/5").replace("GET", "get"), 405, true),
        ("\r\n\r\n".into(), 405, true),
    ] {
        let mut bench = Bench::new(request.as_bytes());
        let got = bench.settle();
        assert_eq!((got.len(), got[0].0, got[0].2), (1, status, close), "{request}");
        assert_eq!(bench.served.quit_refused, request.contains("quit"));
    }
    let mut bench = Bench::new(b"GET /\xFF\xFE HTTP/1.1\r\n\r\n");
    assert_eq!(bench.settle(), [(405, vec![], true)]);
}

#[test]
fn a_request_longer_than_there_is_room_for_is_refused() {
    let longest = format!("GET /5 HTTP/1.1\r\nX: {}\r\n\r\n", "y".repeat(HEAD - 24));
    assert_eq!(longest.len(), HEAD);
    assert_eq!(Bench::new(longest.as_bytes()).settle(), [(200, body(5), false)]);
    let mut bench = Bench::new(longest.replacen('y', "yy", 1).as_bytes());
    assert_eq!(bench.settle(), [(431, vec![], true)]);
    assert!(bench.c.over());
    let mut bench = Bench::new(longest.replacen('y', "yy", 3000).as_bytes());
    bench.c.link.at_once = 5000;
    assert_eq!(bench.settle(), [(431, vec![], true)]);
}

#[test]
fn a_peer_that_goes_away_is_not_answered_again() {
    let mut bench = Bench::new(b"GET /5 HT");
    bench.c.link.closed = true;
    assert!(bench.settle().is_empty() && bench.c.over() && bench.c.link.finished == 1);
    let mut bench = Bench::new((get("/5") + &get("/6")).as_bytes());
    bench.c.link.closed = true;
    assert_eq!(bench.settle(), [(200, body(5), false), (200, body(6), false)]);
    assert!(bench.c.over());
    let mut bench = Bench::new(get("/5").as_bytes());
    bench.c.link.gone = true;
    assert!(bench.settle().is_empty() && bench.c.over() && !bench.c.sending());
}

#[test]
fn the_server_ends_when_that_is_allowed_and_its_answer_was_taken() {
    let mut bench = Bench::new((get("/quit") + &get("/5")).as_bytes());
    bench.served.quit_allowed = true;
    assert_eq!(bench.settle(), [(200, vec![], true)]);
    assert!(bench.c.asked_to_quit() && !bench.c.over() && !bench.served.quit_refused);
    bench.now = 2 * IDLE;
    assert!(!bench.turn());
    bench.c.link.closed = true;
    bench.settle();
    assert!(bench.c.over());
}
