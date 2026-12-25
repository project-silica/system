use crate::dhcp::{Ask, Kind, Reply};
use crate::{Ipv4, Mac};

const SECOND: u64 = 1_000_000_000;
const SELECT_TRIES: u32 = 4;
const MIN_RETRY: u64 = 60 * SECOND;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lease {
    pub address: Ipv4,
    pub prefix: u8,
    pub router: Option<Ipv4>,
    pub dns: [Ipv4; 3],
    pub ntp: [Ipv4; 3],
    pub server: Ipv4,
    pub seconds: u32,
    pub renew_at: u64,
    pub rebind_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum To {
    Broadcast,
    Server(Ipv4),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Send {
    pub ask: Ask,
    pub to: To,
    pub xid: u32,
    pub secs: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Bound(Lease),
    Renewed(Lease),
    Lost,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Step {
    pub send: Option<Send>,
    pub event: Option<Event>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Selecting,
    Requesting { address: Ipv4, server: Ipv4 },
    Bound,
    Renewing,
    Rebinding,
}

#[derive(Clone, Debug)]
pub struct Client {
    mac: Mac,
    state: State,
    xid: u32,
    tries: u32,
    since: u64,
    deadline: u64,
    lease: Option<Lease>,
}

impl Client {
    pub fn new(mac: Mac, now: u64) -> Client {
        Client { mac, state: State::Selecting, xid: 0, tries: 0, since: now, deadline: now, lease: None }
    }

    pub fn resume(mac: Mac, lease: Lease, now: u64) -> Client {
        if now >= lease.expires_at {
            return Client::new(mac, now);
        }
        Client { mac, state: State::Bound, xid: 0, tries: 0, since: now, deadline: lease.renew_at, lease: Some(lease) }
    }

    pub fn deadline(&self) -> u64 {
        self.deadline
    }

    pub fn lease(&self) -> Option<&Lease> {
        self.lease.as_ref()
    }

    pub fn xid(&self) -> u32 {
        self.xid
    }

    pub fn step(&mut self, now: u64, reply: Option<&Reply>, random: u64) -> Step {
        match reply {
            Some(r) => self.answer(now, r, random),
            None if now >= self.deadline => self.timeout(now, random),
            None => Step::default(),
        }
    }

    fn answer(&mut self, now: u64, r: &Reply, random: u64) -> Step {
        if r.chaddr != self.mac || r.xid != self.xid {
            return Step::default();
        }
        match (self.state, r.kind) {
            (State::Selecting, Kind::Offer) => {
                let Some(server) = r.server else { return Step::default() };
                if !unicast(r.address) || !unicast(server) {
                    return Step::default();
                }
                self.state = State::Requesting { address: r.address, server };
                self.tries = 0;
                self.since = now;
                self.request(now, random)
            }
            (State::Requesting { server, .. }, Kind::Ack | Kind::Nak) if r.server != Some(server) => Step::default(),
            (State::Renewing, Kind::Ack | Kind::Nak) if r.server != self.lease.map(|l| l.server) => Step::default(),
            (State::Requesting { address, server }, Kind::Ack) if r.address == address => match lease_of(now, r, server) {
                Some(l) => self.bind(l, Event::Bound(l)),
                None => Step::default(),
            },
            (State::Renewing | State::Rebinding, Kind::Ack) => {
                let Some(held) = self.lease else { return Step::default() };
                if r.address != held.address {
                    return Step::default();
                }
                match lease_of(now, r, r.server.unwrap_or(held.server)) {
                    Some(l) => self.bind(l, Event::Renewed(l)),
                    None => Step::default(),
                }
            }
            (State::Requesting { .. } | State::Renewing | State::Rebinding, Kind::Nak) => {
                let lost = self.lease.take().is_some();
                let mut s = self.restart(now, random);
                if lost {
                    s.event = Some(Event::Lost);
                }
                s
            }
            _ => Step::default(),
        }
    }

    fn timeout(&mut self, now: u64, random: u64) -> Step {
        match self.state {
            State::Selecting => {
                if self.tries == 0 {
                    self.since = now;
                }
                self.xid = (random >> 32) as u32;
                self.tries += 1;
                self.deadline = now + backoff(self.tries, random);
                Step { send: Some(self.message(Ask::Discover, To::Broadcast, now)), event: None }
            }
            State::Requesting { .. } if self.tries >= SELECT_TRIES => self.restart(now, random),
            State::Requesting { .. } => self.request(now, random),
            State::Bound | State::Renewing | State::Rebinding => {
                let Some(l) = self.lease else { return self.restart(now, random) };
                if now >= l.expires_at {
                    self.lease = None;
                    let mut s = self.restart(now, random);
                    s.event = Some(Event::Lost);
                    return s;
                }
                let (to, until) = if now >= l.rebind_at { (To::Broadcast, l.expires_at) } else { (To::Server(l.server), l.rebind_at) };
                let state = if now >= l.rebind_at { State::Rebinding } else { State::Renewing };
                if self.state != state {
                    self.state = state;
                    self.tries = 0;
                    self.since = now;
                    self.xid = (random >> 32) as u32;
                }
                self.tries += 1;
                self.deadline = (now + ((until - now) / 2).max(MIN_RETRY)).min(until);
                Step { send: Some(self.message(Ask::Renew { address: l.address }, to, now)), event: None }
            }
        }
    }

    fn request(&mut self, now: u64, random: u64) -> Step {
        let State::Requesting { address, server } = self.state else { return Step::default() };
        self.tries += 1;
        self.deadline = now + backoff(self.tries, random);
        Step { send: Some(self.message(Ask::Select { address, server }, To::Broadcast, now)), event: None }
    }

    fn bind(&mut self, l: Lease, event: Event) -> Step {
        self.lease = Some(l);
        self.state = State::Bound;
        self.tries = 0;
        self.deadline = l.renew_at;
        Step { send: None, event: Some(event) }
    }

    fn restart(&mut self, now: u64, random: u64) -> Step {
        self.state = State::Selecting;
        self.tries = 0;
        self.deadline = now;
        self.timeout(now, random)
    }

    fn message(&self, ask: Ask, to: To, now: u64) -> Send {
        let secs = ((now - self.since) / SECOND).min(u16::MAX as u64) as u16;
        Send { ask, to, xid: self.xid, secs }
    }
}

fn backoff(tries: u32, random: u64) -> u64 {
    let base = (4 * SECOND) << (tries.saturating_sub(1)).min(4);
    base - SECOND + (random & 0xFFFF_FFFF) % (2 * SECOND)
}

fn unicast(a: Ipv4) -> bool {
    let [x, y, ..] = a.0;
    !(a == Ipv4::UNSPECIFIED || a == Ipv4::BROADCAST || x == 0 || x == 127 || (x, y) == (169, 254) || x >= 224)
}

fn lease_of(now: u64, r: &Reply, server: Ipv4) -> Option<Lease> {
    let seconds = r.lease?;
    if seconds == 0 || !unicast(r.address) || !unicast(server) || r.prefix == Some(0) || r.prefix.is_some_and(|p| p > 32) {
        return None;
    }
    if r.router.is_some_and(|g| !unicast(g) || g == r.address) {
        return None;
    }
    let mut dns = r.dns;
    for d in dns.iter_mut().filter(|d| !unicast(**d)) {
        *d = Ipv4::UNSPECIFIED;
    }
    let mut ntp = r.ntp;
    for t in ntp.iter_mut().filter(|t| !unicast(**t)) {
        *t = Ipv4::UNSPECIFIED;
    }
    let (renew_at, rebind_at, expires_at) = if seconds == u32::MAX {
        (u64::MAX, u64::MAX, u64::MAX)
    } else {
        let l = u64::from(seconds) * SECOND;
        let default_rebind = l - l / 8;
        let mut renew = r.renew.map_or(l / 2, |t| u64::from(t) * SECOND);
        let mut rebind = r.rebind.map_or(default_rebind, |t| u64::from(t) * SECOND);
        if !(0 < renew && renew < rebind && rebind < l) {
            renew = l / 2;
            rebind = default_rebind;
        }
        (now.saturating_add(renew), now.saturating_add(rebind), now.saturating_add(l))
    };
    let prefix = r.prefix.unwrap_or(match r.address.0[0] {
        0..=127 => 8,
        128..=191 => 16,
        _ => 24,
    });
    Some(Lease { address: r.address, prefix, router: r.router, dns, ntp, server, seconds, renew_at, rebind_at, expires_at })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: Mac = Mac([0x52, 0x54, 0, 0x12, 0x34, 0x56]);
    const SERVER: Ipv4 = Ipv4([10, 0, 2, 2]);
    const ADDRESS: Ipv4 = Ipv4([10, 0, 2, 15]);

    fn reply(kind: Kind, xid: u32, lease: Option<u32>) -> Reply {
        Reply {
            kind,
            xid,
            chaddr: MAC,
            address: ADDRESS,
            server: Some(SERVER),
            lease,
            renew: None,
            rebind: None,
            prefix: Some(24),
            router: Some(SERVER),
            dns: [Ipv4([10, 0, 2, 3]), Ipv4::UNSPECIFIED, Ipv4::UNSPECIFIED],
            ntp: [Ipv4::UNSPECIFIED; 3],
        }
    }

    fn bound(seconds: u32) -> Client {
        let mut c = Client::new(MAC, 0);
        let s = c.step(0, None, 7 << 32);
        assert_eq!(s.send.unwrap().ask, Ask::Discover);
        assert_eq!(s.send.unwrap().to, To::Broadcast);
        let s = c.step(1, Some(&reply(Kind::Offer, 7, Some(seconds))), 0);
        assert_eq!(s.send.unwrap().ask, Ask::Select { address: ADDRESS, server: SERVER });
        let s = c.step(2, Some(&reply(Kind::Ack, 7, Some(seconds))), 0);
        assert!(matches!(s.event, Some(Event::Bound(l)) if l.address == ADDRESS && l.prefix == 24 && l.server == SERVER));
        c
    }

    #[test]
    fn a_resumed_lease_is_held_and_renewed_on_time_and_an_expired_one_is_not() {
        let l = *bound(600).lease().unwrap();
        let mut c = Client::resume(MAC, l, 10 * SECOND);
        assert_eq!(c.lease(), Some(&l), "held at once");
        assert_eq!(c.deadline(), l.renew_at, "nothing to do until renewal");
        let s = c.step(l.renew_at, None, 9 << 32);
        assert!(matches!(s.send.unwrap().ask, Ask::Renew { address } if address == ADDRESS), "renewed with its server");
        assert_eq!(s.send.unwrap().to, To::Server(SERVER));
        let mut c = Client::resume(MAC, l, l.expires_at);
        assert_eq!(c.lease(), None, "an expired lease is not held");
        assert_eq!(c.step(l.expires_at, None, 7 << 32).send.unwrap().ask, Ask::Discover, "and the client asks anew");
    }

    #[test]
    fn a_short_lease_renews_before_rebinding_and_ignores_zero_length_extensions() {
        let mut c = bound(1);
        let held = *c.lease().unwrap();
        assert_eq!(held.rebind_at - held.renew_at, 375_000_000);
        assert_eq!(held.expires_at - held.renew_at, 500_000_000);
        let xid = c.step(held.renew_at, None, 12 << 32).send.unwrap().xid;
        assert_eq!(c.step(held.renew_at + 1, Some(&reply(Kind::Ack, xid, Some(0))), 0), Step::default());
        assert_eq!(c.lease(), Some(&held));
        assert_eq!(c.deadline(), held.rebind_at);
        assert_eq!(c.step(held.rebind_at, None, 13 << 32).send.unwrap().to, To::Broadcast);
        assert_eq!(c.step(held.expires_at, None, 14 << 32).event, Some(Event::Lost));
    }

    #[test]
    fn discover_offer_request_ack_binds() {
        let c = bound(86_400);
        let l = c.lease().unwrap();
        assert_eq!((l.renew_at, l.rebind_at, l.expires_at), (2 + 43_200 * SECOND, 2 + 75_600 * SECOND, 2 + 86_400 * SECOND));
        assert_eq!(c.deadline(), l.renew_at, "nothing to do until renewal");
    }

    #[test]
    fn answers_to_others_are_ignored() {
        let mut c = Client::new(MAC, 0);
        c.step(0, None, 7 << 32);
        assert_eq!(c.step(1, Some(&reply(Kind::Offer, 8, Some(60))), 0), Step::default(), "another transaction");
        let mut r = reply(Kind::Offer, 7, Some(60));
        r.chaddr = Mac([2; 6]);
        assert_eq!(c.step(1, Some(&r), 0), Step::default(), "another client");
        let mut r = reply(Kind::Offer, 7, Some(60));
        r.server = None;
        assert_eq!(c.step(1, Some(&r), 0), Step::default(), "an offer from nobody");
        assert_eq!(c.step(1, Some(&reply(Kind::Ack, 7, Some(60))), 0), Step::default(), "an ack before any request");
    }

    #[test]
    fn unanswered_discovers_back_off_to_a_minute() {
        let mut c = Client::new(MAC, 0);
        let mut now = 0;
        let mut waits = [0u64; 7];
        for w in waits.iter_mut() {
            let s = c.step(now, None, ((SECOND / 2) << 32) | SECOND);
            assert_eq!(s.send.unwrap().ask, Ask::Discover);
            assert_eq!(s.send.unwrap().secs as u64, now / SECOND, "secs counts from the first discover");
            *w = c.deadline() - now;
            now = c.deadline();
        }
        assert_eq!(waits.map(|w| w / SECOND), [4, 8, 16, 32, 64, 64, 64]);
    }

    #[test]
    fn an_unanswered_request_starts_over_and_a_nak_does_at_once() {
        let mut c = Client::new(MAC, 0);
        c.step(0, None, 7 << 32);
        c.step(1, Some(&reply(Kind::Offer, 7, Some(60))), 0);
        for _ in 1..SELECT_TRIES {
            let s = c.step(c.deadline(), None, 0);
            assert!(matches!(s.send.unwrap().ask, Ask::Select { .. }));
        }
        let s = c.step(c.deadline(), None, 9 << 32);
        assert_eq!(s.send.unwrap().ask, Ask::Discover, "four requests unanswered: start over");
        assert_eq!(c.xid(), 9);
        c.step(2, Some(&reply(Kind::Offer, 9, Some(60))), 0);
        let s = c.step(3, Some(&reply(Kind::Nak, 9, None)), 11 << 32);
        assert_eq!((s.send.unwrap().ask, s.event), (Ask::Discover, None), "refused before bound: nothing was lost");
    }

    #[test]
    fn an_ack_without_a_lease_time_is_not_taken() {
        let mut c = Client::new(MAC, 0);
        c.step(0, None, 7 << 32);
        c.step(1, Some(&reply(Kind::Offer, 7, Some(60))), 0);
        assert_eq!(c.step(2, Some(&reply(Kind::Ack, 7, None)), 0), Step::default());
        assert!(c.lease().is_none());
    }

    #[test]
    fn renewal_goes_to_the_server_then_rebinding_to_anyone_then_the_lease_ends() {
        let mut c = bound(1000);
        let l = *c.lease().unwrap();
        let s = c.step(l.renew_at, None, 21 << 32);
        let m = s.send.unwrap();
        assert_eq!((m.ask, m.to, m.xid), (Ask::Renew { address: ADDRESS }, To::Server(SERVER), 21));
        assert!(c.deadline() <= l.rebind_at);
        let mut now = c.deadline();
        while now < l.rebind_at {
            assert_eq!(c.step(now, None, 21 << 32).send.unwrap().to, To::Server(SERVER));
            now = c.deadline();
        }
        let s = c.step(now, None, 33 << 32);
        assert_eq!((s.send.unwrap().to, s.send.unwrap().xid), (To::Broadcast, 33));
        let mut now = c.deadline();
        let mut last = Step::default();
        while last.event.is_none() {
            last = c.step(now, None, 44 << 32);
            now = c.deadline();
        }
        assert_eq!(last.event, Some(Event::Lost));
        assert_eq!(last.send.unwrap().ask, Ask::Discover);
        assert!(c.lease().is_none());
    }

    #[test]
    fn a_renewal_answered_extends_the_lease_and_a_nak_loses_it() {
        let mut c = bound(1000);
        let t = c.lease().unwrap().renew_at;
        let xid = c.step(t, None, 21 << 32).send.unwrap().xid;
        let s = c.step(t + 1, Some(&reply(Kind::Ack, xid, Some(1000))), 0);
        let Some(Event::Renewed(l)) = s.event else { panic!("{s:?}") };
        assert_eq!(l.expires_at, t + 1 + 1000 * SECOND);
        assert_eq!(c.deadline(), l.renew_at);
        let t = l.renew_at;
        let xid = c.step(t, None, 22 << 32).send.unwrap().xid;
        let s = c.step(t + 1, Some(&reply(Kind::Nak, xid, None)), 23 << 32);
        assert_eq!(s.event, Some(Event::Lost));
        assert_eq!(s.send.unwrap().ask, Ask::Discover);
    }

    #[test]
    fn a_lease_for_ever_is_never_renewed_and_odd_times_are_corrected() {
        let c = bound(u32::MAX);
        assert_eq!(c.deadline(), u64::MAX);
        let mut r = reply(Kind::Ack, 1, Some(100));
        r.renew = Some(90);
        r.rebind = Some(50);
        let l = lease_of(0, &r, SERVER).unwrap();
        assert_eq!((l.renew_at, l.rebind_at), (50 * SECOND, 87 * SECOND + SECOND / 2), "rebinding before renewal: the RFC's times");
        r.prefix = None;
        assert_eq!(lease_of(0, &r, SERVER).unwrap().prefix, 8, "10/8 when the server gives no netmask");
    }

    #[test]
    fn only_the_chosen_server_acknowledges_or_refuses() {
        const OTHER: Ipv4 = Ipv4([10, 0, 2, 99]);
        let from = |kind, xid, server| Reply { server: Some(server), router: Some(OTHER), ..reply(kind, xid, Some(600)) };
        let mut c = Client::new(MAC, 0);
        c.step(0, None, 7 << 32);
        c.step(1, Some(&reply(Kind::Offer, 7, Some(600))), 0);
        assert_eq!(c.step(2, Some(&from(Kind::Ack, 7, OTHER)), 0).event, None, "another server's ACK");
        assert_eq!(c.step(2, Some(&from(Kind::Nak, 7, OTHER)), 0).event, None, "another server's NAK");
        assert!(c.lease().is_none());
        let s = c.step(3, Some(&reply(Kind::Ack, 7, Some(600))), 0);
        assert!(matches!(s.event, Some(Event::Bound(l)) if l.router == Some(SERVER)));
        let held = *c.lease().unwrap();
        let xid = c.step(held.renew_at, None, 9 << 32).send.unwrap().xid;
        let s = c.step(held.renew_at + 1, Some(&from(Kind::Nak, xid, OTHER)), 0);
        assert_eq!(s.event, None, "a NAK from another server while renewing");
        assert_eq!(c.lease(), Some(&held), "the lease is held");
        let s = c.step(held.renew_at + 2, Some(&from(Kind::Ack, xid, OTHER)), 0);
        assert_eq!(s.event, None, "an ACK from another server while renewing");
        assert!(matches!(c.step(held.renew_at + 3, Some(&reply(Kind::Ack, xid, Some(600))), 0).event, Some(Event::Renewed(_))));
    }

    #[test]
    fn leases_that_cannot_be_used_are_not_taken() {
        let with = |f: &dyn Fn(&mut Reply)| {
            let mut c = Client::new(MAC, 0);
            c.step(0, None, 7 << 32);
            let mut offer = reply(Kind::Offer, 7, Some(600));
            let mut ack = reply(Kind::Ack, 7, Some(600));
            f(&mut offer);
            f(&mut ack);
            c.step(1, Some(&offer), 0);
            c.step(2, Some(&ack), 0).event
        };
        for (what, f) in [
            ("loopback", &(|r: &mut Reply| r.address = Ipv4([127, 0, 0, 5])) as &dyn Fn(&mut Reply)),
            ("link-local", &|r: &mut Reply| r.address = Ipv4([169, 254, 1, 2])),
            ("reserved", &|r: &mut Reply| r.address = Ipv4([250, 1, 2, 3])),
            ("a prefix of 0", &|r: &mut Reply| r.prefix = Some(0)),
            ("a loopback router", &|r: &mut Reply| r.router = Some(Ipv4([127, 0, 0, 1]))),
            ("itself as router", &|r: &mut Reply| r.router = Some(ADDRESS)),
            ("a broadcast router", &|r: &mut Reply| r.router = Some(Ipv4::BROADCAST)),
        ] {
            assert_eq!(with(f), None, "a lease with {what} was taken");
        }
        let e = with(&|r: &mut Reply| {
            r.dns = [Ipv4([127, 0, 0, 53]), Ipv4([10, 0, 2, 3]), Ipv4([224, 0, 0, 1])];
            r.ntp = [Ipv4([127, 0, 0, 1]), Ipv4([10, 0, 2, 4]), Ipv4::UNSPECIFIED];
        });
        let Some(Event::Bound(l)) = e else { panic!("{e:?}") };
        assert_eq!(l.dns, [Ipv4::UNSPECIFIED, Ipv4([10, 0, 2, 3]), Ipv4::UNSPECIFIED]);
        assert_eq!(l.ntp, [Ipv4::UNSPECIFIED, Ipv4([10, 0, 2, 4]), Ipv4::UNSPECIFIED]);
    }

    fn wire(kind: u8, xid: u32, yiaddr: Ipv4, server: Ipv4, router: Ipv4) -> [u8; 300] {
        let mut p = [0u8; 300];
        p[..4].copy_from_slice(&[2, 1, 6, 0]);
        p[4..8].copy_from_slice(&xid.to_be_bytes());
        p[16..20].copy_from_slice(&yiaddr.0);
        p[28..34].copy_from_slice(&MAC.0);
        let [s0, s1, s2, s3] = server.0;
        let [r0, r1, r2, r3] = router.0;
        #[rustfmt::skip]
        let options = [
            99, 130, 83, 99, 53, 1, kind, 54, 4, s0, s1, s2, s3, 51, 4, 0, 0, 2, 88,
            1, 4, 255, 255, 255, 0, 3, 4, r0, r1, r2, r3, 6, 4, r0, r1, r2, r3, 255,
        ];
        p[236..236 + options.len()].copy_from_slice(&options);
        p
    }

    #[test]
    fn a_second_server_on_the_link_neither_takes_over_nor_denies_the_lease() {
        const ROGUE: Ipv4 = Ipv4([10, 0, 2, 66]);
        let pkt = |kind: u8, xid: u32, yiaddr: Ipv4, server: Ipv4| {
            crate::dhcp::parse(&wire(kind, xid, yiaddr, server, server)).expect("a well-formed answer")
        };
        let mut c = Client::new(MAC, 0);
        let xid = c.step(0, None, 7 << 32).send.expect("a discover").xid;
        assert!(c.step(1, Some(&pkt(2, xid, ADDRESS, SERVER)), 0).send.is_some(), "a request for the real offer");
        assert!(c.step(1, Some(&pkt(2, xid, Ipv4([10, 0, 2, 99]), ROGUE)), 0).send.is_none(), "a second offer while requesting");
        assert_eq!(c.step(2, Some(&pkt(5, xid, ADDRESS, ROGUE)), 0).event, None, "the rogue's ACK bound the client");
        assert_eq!(c.step(2, Some(&pkt(6, xid, Ipv4::UNSPECIFIED, ROGUE)), 0).event, None, "the rogue's NAK sent it back");
        assert!(matches!(c.step(3, Some(&pkt(5, xid, ADDRESS, SERVER)), 0).event, Some(Event::Bound(l)) if l.router == Some(SERVER)));
        let held = *c.lease().unwrap();
        let xid = c.step(held.renew_at, None, 9 << 32).send.unwrap().xid;
        for _ in 0..10 {
            assert_eq!(c.step(held.renew_at + 1, Some(&pkt(6, xid, Ipv4::UNSPECIFIED, ROGUE)), 0).event, None, "NAK while renewing");
            assert_eq!(c.step(held.renew_at + 1, Some(&pkt(5, xid, ADDRESS, ROGUE)), 0).event, None, "ACK while renewing");
        }
        assert_eq!(c.lease(), Some(&held));
        assert!(
            matches!(c.step(held.renew_at + 2, Some(&pkt(5, xid, ADDRESS, SERVER)), 0).event, Some(Event::Renewed(l)) if l.router == Some(SERVER))
        );
    }

    #[test]
    fn rebinding_rejects_non_unicast_server() {
        let mut c = bound(1000);
        let held = *c.lease().unwrap();
        let xid = c.step(held.rebind_at, None, 42 << 32).send.unwrap().xid;
        for bad_server in [Ipv4::UNSPECIFIED, Ipv4([127, 0, 0, 1]), Ipv4([169, 254, 1, 1]), Ipv4([224, 0, 0, 1]), Ipv4::BROADCAST] {
            let mut r = reply(Kind::Ack, xid, Some(1000));
            r.server = Some(bad_server);
            assert_eq!(c.step(held.rebind_at + 1, Some(&r), 0), Step::default(), "rebinding accepted non-unicast server {bad_server}");
            assert_eq!(c.lease(), Some(&held));
        }
        const OTHER_SERVER: Ipv4 = Ipv4([10, 0, 2, 9]);
        let mut ok = reply(Kind::Ack, xid, Some(1000));
        ok.server = Some(OTHER_SERVER);
        assert!(matches!(
            c.step(held.rebind_at + 2, Some(&ok), 0).event,
            Some(Event::Renewed(l)) if l.server == OTHER_SERVER
        ));
    }
}
