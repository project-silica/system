#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub use silica_crypto::aead::TAG;
pub use silica_crypto::noise;

pub const PORT: u16 = 22;
pub const PROLOGUE: &[u8] = b"silica.remote 2";
pub const STAMP: usize = 8;

pub fn stamp(unix_ns: u64) -> [u8; STAMP] {
    unix_ns.to_be_bytes()
}

pub fn stamp_of(payload: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(payload.try_into().ok()?))
}

pub const STAMP_WINDOW: u64 = 300_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stamp {
    Fresh,
    Unjudged,
    Replayed,
    Stale(u64),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Floor {
    pub offset: u64,
}

impl Floor {
    pub fn read(&mut self, wall: Option<u64>, now: u64) -> Option<u64> {
        if let Some(w) = wall {
            self.offset = self.offset.max(w.saturating_sub(now));
        }
        (self.offset != 0).then(|| self.offset.saturating_add(now))
    }
}

pub const MAX_UNJUDGED: usize = 2;

pub fn unjudged_to_close<K: Copy>(waiting: impl Iterator<Item = (K, u64)> + Clone) -> Option<K> {
    if waiting.clone().count() <= MAX_UNJUDGED {
        return None;
    }
    waiting.min_by_key(|w| w.1).map(|w| w.0)
}

pub fn judge_stamp(made: u64, newest: u64, wall: Option<u64>) -> Stamp {
    if made <= newest {
        return Stamp::Replayed;
    }
    match wall {
        Some(w) if made.saturating_add(STAMP_WINDOW) < w => Stamp::Stale(w - made),
        Some(_) => Stamp::Fresh,
        None => Stamp::Unjudged,
    }
}

pub const MAX_MESSAGE: usize = 4000;
pub const MAX_PLAIN: usize = 2 + MAX_MESSAGE;
pub const MAX_FRAME: usize = MAX_PLAIN + TAG;
pub const SESSION: u8 = 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    Reply = 0,
    PeerGone = 1,
    Revoked = 2,
    NoChannel = 3,
}

impl Status {
    pub fn from_u8(b: u8) -> Option<Status> {
        Some(match b {
            0 => Status::Reply,
            1 => Status::PeerGone,
            2 => Status::Revoked,
            3 => Status::NoChannel,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadLength(pub usize);

pub struct Frames;

impl Frames {
    pub fn next(input: &[u8]) -> Result<Option<(core::ops::Range<usize>, usize)>, BadLength> {
        let [a, b, ..] = *input else { return Ok(None) };
        let n = usize::from(u16::from_be_bytes([a, b]));
        if n == 0 || n > MAX_FRAME {
            return Err(BadLength(n));
        }
        if input.len() < 2 + n {
            return Ok(None);
        }
        Ok(Some((2..2 + n, 2 + n)))
    }

    pub fn length(n: usize) -> [u8; 2] {
        debug_assert!(n > 0 && n <= MAX_FRAME);
        (n as u16).to_be_bytes()
    }
}

pub fn call(plain: &[u8]) -> Option<(u8, &[u8])> {
    let (&channel, request) = plain.split_first()?;
    (!request.is_empty()).then_some((channel, request))
}

pub fn answer(plain: &[u8]) -> Option<(u8, Status, &[u8])> {
    let [channel, status, reply @ ..] = plain else { return None };
    Some((*channel, Status::from_u8(*status)?, reply))
}

pub fn parse_key(text: &str) -> Option<[u8; 32]> {
    let t = text.trim().as_bytes();
    if t.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in t.chunks(2).enumerate() {
        let d = |c: u8| (c as char).to_digit(16);
        out[i] = (d(pair[0])? << 4 | d(pair[1])?) as u8;
    }
    Some(out)
}

pub fn key_text(key: &[u8; 32]) -> [u8; 64] {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for (i, b) in key.iter().enumerate() {
        out[2 * i] = DIGITS[usize::from(b >> 4)];
        out[2 * i + 1] = DIGITS[usize::from(b & 15)];
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotKept {
    TooLarge,
    NoRoom,
}

#[derive(Debug, Default)]
pub struct Sending {
    blocks: alloc::vec::Vec<alloc::vec::Vec<u8>>,
    len: usize,
}

impl Sending {
    pub const BLOCK: usize = 1 << 16;

    pub fn room(&self) -> usize {
        self.blocks.len() * Self::BLOCK
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn write(&mut self, at: u64, data: &[u8], most: u64) -> Result<(), NotKept> {
        if at == 0 {
            *self = Sending::default();
        }
        let end = at.checked_add(data.len() as u64).filter(|e| *e <= most && at <= self.len as u64).ok_or(NotKept::TooLarge)?;
        let (at, end) = (at as usize, end as usize);
        while self.blocks.len() * Self::BLOCK < end {
            let mut block = alloc::vec::Vec::new();
            block.try_reserve_exact(Self::BLOCK).map_err(|_| NotKept::NoRoom)?;
            block.resize(Self::BLOCK, 0);
            self.blocks.try_reserve(1).map_err(|_| NotKept::NoRoom)?;
            self.blocks.push(block);
        }
        let mut done = 0;
        while done < data.len() {
            let (block, offset) = ((at + done) / Self::BLOCK, (at + done) % Self::BLOCK);
            let n = (Self::BLOCK - offset).min(data.len() - done);
            self.blocks[block][offset..offset + n].copy_from_slice(&data[done..done + n]);
            done += n;
        }
        self.len = self.len.max(end);
        Ok(())
    }

    pub fn parts(&self, length: usize) -> Option<impl Iterator<Item = (usize, &[u8])>> {
        (length <= self.len).then(|| {
            self.blocks.iter().enumerate().map_while(move |(i, b)| {
                let at = i * Self::BLOCK;
                (at < length).then(|| (at, &b[..Self::BLOCK.min(length - at)]))
            })
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadLine(pub usize);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Policy {
    #[default]
    Autonomous,
    ApproveMutations,
    ReadOnly,
}

impl Policy {
    pub fn parse(s: &str) -> Option<Policy> {
        Some(match s {
            "autonomous" => Policy::Autonomous,
            "approve-mutations" => Policy::ApproveMutations,
            "read-only" => Policy::ReadOnly,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerEntry<'a> {
    pub key: [u8; 32],
    pub name: &'a str,
    pub scopes: &'a str,
    pub controls: Option<&'a str>,
    pub idle: Option<u64>,
    pub policy: Policy,
    pub approver: Option<[u8; 32]>,
    pub line: usize,
}

pub type Owner<'a> = ([u8; 32], &'a str, &'a str, Option<&'a str>, Option<u64>, usize);

pub fn parse_owners(text: &str) -> impl Iterator<Item = Result<OwnerEntry<'_>, BadLine>> {
    text.lines().enumerate().filter_map(|(n, line)| {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return None;
        }
        let mut words = line.split_ascii_whitespace();
        let key = words.next().and_then(parse_key);
        let name = words.next();
        let mut rest = words.peekable();
        let scopes = rest.next_if(|w| !w.contains('='));
        let controls = rest.next_if(|w| w.starts_with("controls=")).map(|w| &w[9..]);
        let idle = rest.next_if(|w| w.starts_with("idle=")).map(|w| w[5..].parse::<u64>().ok().filter(|s| *s > 0));
        let policy = rest.next_if(|w| w.starts_with("policy=")).map(|w| Policy::parse(&w[7..]));
        let approver = rest.next_if(|w| w.starts_with("approver=")).map(|w| parse_key(&w[9..]));
        if controls.is_some_and(|c| c.split(',').any(str::is_empty)) {
            return Some(Err(BadLine(n + 1)));
        }
        let idle = match idle {
            None => None,
            Some(Some(i)) => Some(i),
            Some(None) => return Some(Err(BadLine(n + 1))),
        };
        let policy = match policy {
            None => Policy::Autonomous,
            Some(Some(p)) => p,
            Some(None) => return Some(Err(BadLine(n + 1))),
        };
        let approver = match approver {
            None => None,
            Some(Some(k)) => Some(k),
            Some(None) => return Some(Err(BadLine(n + 1))),
        };
        Some(match (key, name, scopes, rest.next()) {
            (Some(key), Some(name), Some(scopes), None) => {
                Ok(OwnerEntry { key, name, scopes, controls, idle, policy, approver, line: n + 1 })
            }
            _ => Err(BadLine(n + 1)),
        })
    })
}

pub fn owners(text: &str) -> impl Iterator<Item = Result<Owner<'_>, BadLine>> {
    parse_owners(text).map(|r| r.map(|o| (o.key, o.name, o.scopes, o.controls, o.idle, o.line)))
}

pub const MAX_OWNERS: usize = 16;

pub const OWNERS_FILE: &str = "remote.owners";

pub fn line_scopes(spec: &str) -> Result<u64, &str> {
    use silica_protocols::scope::{SYSTEM_CONTROL as C, SYSTEM_OBSERVE as O, SYSTEM_UPDATE as U};
    let mut bits = 0;
    for name in spec.split('+') {
        bits |= match name {
            "observer" => O,
            "operator" => O | C,
            "deployer" => O | C | U,
            "system" => LINE_SYSTEM,
            "packages" => LINE_PACKAGES,
            _ => silica_protocols::scope::parse("silica.system.Manager", name)?,
        };
    }
    Ok(bits)
}

pub const LINE_SYSTEM: u64 = 1 << 16;

pub const LINE_PACKAGES: u64 = 1 << 17;

pub fn owner_scopes(protocol: &str, line: u64, policy: Policy, frozen: bool) -> Option<u64> {
    use silica_protocols::scope as s;
    let line = if policy != Policy::ReadOnly && !frozen { line } else { line & s::SYSTEM_OBSERVE };
    let observe = line & s::SYSTEM_OBSERVE != 0;
    let bits = match protocol {
        "silica.system.Manager" => line & (s::SYSTEM_OBSERVE | s::SYSTEM_CONTROL | s::SYSTEM_UPDATE | s::SYSTEM_POWER),
        "silica.log.Reader" => return observe.then_some(0),
        "silica.device.Manager" => {
            (if observe { s::DEVICE_LIST } else { 0 }) | if line & s::SYSTEM_CONTROL != 0 { s::DEVICE_CONTROL } else { 0 }
        }
        "silica.net.Tcp" if observe => s::TCP_OBSERVE,
        "silica.system.Slots" => (if observe { s::SLOTS_READ } else { 0 }) | if line & LINE_SYSTEM != 0 { s::SLOTS_UPDATE } else { 0 },
        "silica.pkg.Store" => {
            (if observe { s::PKG_READ } else { 0 }) | if line & LINE_PACKAGES != 0 { s::PKG_IMPORT | s::PKG_REMOVE } else { 0 }
        }
        _ => 0,
    };
    (bits != 0).then_some(bits)
}

pub fn plan_hash(channel: u8, request: &[u8]) -> [u8; 32] {
    silica_crypto::blake2s::hash(&[b"silica.plan.v1", &[channel], request])
}

pub fn sign_approval(
    approver_secret: &[u8; 32],
    machine_pub: &[u8; 32],
    owner_pub: &[u8; 32],
    plan_hash: &[u8; 32],
    nonce: u64,
) -> Option<[u8; 32]> {
    let mut shared = silica_crypto::x25519::exchange(approver_secret, machine_pub).ok()?;
    let mac = silica_crypto::blake2s::hmac(&shared, &[b"silica.approve.v1", owner_pub, plan_hash, &nonce.to_le_bytes()]);
    silica_crypto::wipe(&mut shared);
    Some(mac)
}

pub fn verify_approval(
    machine_secret: &[u8; 32],
    approver_pub: &[u8; 32],
    owner_pub: &[u8; 32],
    plan_hash: &[u8; 32],
    nonce: u64,
    signature: &[u8],
) -> bool {
    if signature.len() != 32 {
        return false;
    }
    let Ok(mut shared) = silica_crypto::x25519::exchange(machine_secret, approver_pub) else {
        return false;
    };
    let expected = silica_crypto::blake2s::hmac(&shared, &[b"silica.approve.v1", owner_pub, plan_hash, &nonce.to_le_bytes()]);
    silica_crypto::wipe(&mut shared);
    silica_crypto::equal(&expected, signature)
}

pub const KEPT_V1: u64 = u64::from_be_bytes(*b"rmtnewst");
pub const KEPT_V2: u64 = u64::from_be_bytes(*b"rmtkept2");

pub fn kept_words(owners: usize) -> Option<usize> {
    owners.checked_mul(2)?.checked_add(3)
}

pub fn decode_kept(words: usize, owners: usize, read: impl Fn(usize) -> u64) -> (alloc::vec::Vec<u64>, Floor, alloc::vec::Vec<u64>) {
    if words < 2 {
        return (alloc::vec![0; owners], Floor::default(), alloc::vec![0; owners]);
    }
    let magic = read(0);
    let count = read(1);
    if count != owners as u64 {
        return (alloc::vec![0; owners], Floor::default(), alloc::vec![0; owners]);
    }
    let word = |i: usize| if i < words { read(i) } else { 0 };
    if magic == KEPT_V2 && kept_words(owners).is_some_and(|need| need <= words) {
        let newest = (0..owners).map(|i| word(2 + i)).collect();
        let floor = Floor { offset: word(2 + owners) };
        let nonces = (0..owners).map(|i| word(3 + owners + i)).collect();
        return (newest, floor, nonces);
    }
    if magic == KEPT_V1 {
        let newest = (0..owners).map(|i| word(2 + i)).collect();
        let floor = Floor { offset: word(2 + owners) };
        return (newest, floor, alloc::vec![0; owners]);
    }
    (alloc::vec![0; owners], Floor::default(), alloc::vec![0; owners])
}

pub fn encode_kept(words: usize, newest: &[u64], floor: Floor, approve_nonces: &[u64], mut write: impl FnMut(usize, u64)) -> bool {
    let n = newest.len();
    if approve_nonces.len() != n {
        return false;
    }
    let Some(need) = kept_words(n) else { return false };
    if need > words {
        return false;
    }
    write(1, n as u64);
    for (o, &t) in newest.iter().enumerate() {
        write(2 + o, t);
    }
    write(2 + n, floor.offset);
    for (o, &nonce) in approve_nonces.iter().enumerate() {
        write(3 + n + o, nonce);
    }
    write(0, KEPT_V2);
    true
}

pub const SELF: &str = "remote";

pub fn controls(list: &str, name: &str) -> bool {
    list.split(',').any(|c| c == name || (c == "*" && name != SELF))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_owner_is_minted_their_line_and_no_more() {
        use silica_protocols::scope as s;
        let (m, l, d, t) = ("silica.system.Manager", "silica.log.Reader", "silica.device.Manager", "silica.net.Tcp");
        let all = line_scopes("observe+control+update+power").unwrap();
        let watcher = line_scopes("observer").unwrap();
        assert_eq!(watcher, s::SYSTEM_OBSERVE);
        assert_eq!(line_scopes("operator"), Ok(s::SYSTEM_OBSERVE | s::SYSTEM_CONTROL));
        assert_eq!(line_scopes("deployer"), Ok(s::SYSTEM_OBSERVE | s::SYSTEM_CONTROL | s::SYSTEM_UPDATE));
        assert_eq!(line_scopes("deployer+power"), Ok(all));
        assert_eq!(line_scopes("observe+root"), Err("root"));
        assert_eq!(line_scopes("observe+logs").map(|b| b & s::SYSTEM_LOGS), Ok(s::SYSTEM_LOGS), "parsed; refused by the caller");

        let auto = Policy::Autonomous;
        assert_eq!(owner_scopes(m, watcher, auto, false), Some(s::SYSTEM_OBSERVE));
        assert_eq!(owner_scopes(l, watcher, auto, false), Some(0));
        assert_eq!(owner_scopes(d, watcher, auto, false), Some(s::DEVICE_LIST));
        assert_eq!(owner_scopes(t, watcher, auto, false), Some(s::TCP_OBSERVE));
        assert_eq!(owner_scopes(m, all, auto, false), Some(all));
        assert_eq!(owner_scopes(d, all, auto, false), Some(s::DEVICE_LIST | s::DEVICE_CONTROL));
        assert_eq!(owner_scopes(m, all, Policy::ApproveMutations, false), Some(all));
        assert_eq!(owner_scopes(d, all, Policy::ApproveMutations, false), Some(s::DEVICE_LIST | s::DEVICE_CONTROL));
        for (policy, frozen) in [(Policy::ReadOnly, false), (Policy::ApproveMutations, true), (auto, true)] {
            assert_eq!(owner_scopes(m, all, policy, frozen), Some(s::SYSTEM_OBSERVE), "{policy:?} frozen={frozen}");
            assert_eq!(owner_scopes(d, all, policy, frozen), Some(s::DEVICE_LIST), "{policy:?} frozen={frozen}");
        }
        let ops = line_scopes("control").unwrap();
        assert_eq!(owner_scopes(l, ops, auto, false), None);
        assert_eq!(owner_scopes(t, ops, auto, false), None);
        assert_eq!(owner_scopes(d, ops, auto, false), Some(s::DEVICE_CONTROL));
        assert_eq!(owner_scopes(m, ops, Policy::ReadOnly, false), None, "nothing left to mint");
        assert_eq!(owner_scopes("silica.block.Partitions", all, auto, false), None);
        let y = "silica.system.Slots";
        let system = line_scopes("observe+system").unwrap();
        assert_eq!(line_scopes("deployer+power").map(|b| b & LINE_SYSTEM), Ok(0));
        assert_eq!(owner_scopes(y, all, auto, false), Some(s::SLOTS_READ));
        assert_eq!(owner_scopes(y, system, auto, false), Some(s::SLOTS_READ | s::SLOTS_UPDATE));
        assert_eq!(owner_scopes(y, system, Policy::ApproveMutations, false), Some(s::SLOTS_READ | s::SLOTS_UPDATE));
        assert_eq!(owner_scopes(y, system, Policy::ReadOnly, false), Some(s::SLOTS_READ));
        assert_eq!(owner_scopes(y, system, auto, true), Some(s::SLOTS_READ));
        assert_eq!(owner_scopes(y, LINE_SYSTEM, Policy::ReadOnly, false), None);
        assert_eq!(owner_scopes(m, system, auto, false), Some(s::SYSTEM_OBSERVE));
    }

    #[test]
    fn security_only_a_packages_line_takes_software_in() {
        use silica_protocols::scope as s;
        let p = "silica.pkg.Store";
        let auto = Policy::Autonomous;
        let deployer = line_scopes("deployer+power+system").unwrap();
        assert_eq!(owner_scopes(p, deployer, auto, false), Some(s::PKG_READ), "a role takes nothing in");
        let packages = line_scopes("observe+packages").unwrap();
        assert_eq!(packages & LINE_PACKAGES, LINE_PACKAGES);
        assert_eq!(owner_scopes(p, packages, auto, false), Some(s::PKG_READ | s::PKG_IMPORT | s::PKG_REMOVE));
        assert_eq!(owner_scopes(p, packages, Policy::ApproveMutations, false), Some(s::PKG_READ | s::PKG_IMPORT | s::PKG_REMOVE));
        for (policy, frozen) in [(Policy::ReadOnly, false), (auto, true)] {
            assert_eq!(owner_scopes(p, packages, policy, frozen), Some(s::PKG_READ), "{policy:?} frozen={frozen}");
        }
        assert_eq!(owner_scopes(p, LINE_PACKAGES, auto, false), Some(s::PKG_IMPORT | s::PKG_REMOVE));
        assert_eq!(owner_scopes(p, LINE_PACKAGES, Policy::ReadOnly, false), None);
        for other in ["silica.system.Manager", "silica.system.Slots", "silica.device.Manager", "silica.net.Tcp"] {
            assert_eq!(owner_scopes(other, LINE_PACKAGES, auto, false), None, "{other}");
        }
        assert_eq!(line_scopes("deployer+power+system").map(|b| b & LINE_PACKAGES), Ok(0));
    }

    #[test]
    fn a_clock_stepped_back_does_not_widen_the_window() {
        let s = 1_000_000_000u64;
        let wall = 1_800_000_000 * s;
        let mut floor = Floor::default();
        assert_eq!(floor.read(None, 10 * s), None);
        assert_eq!(floor.read(Some(wall), 20 * s), Some(wall));
        let judged = floor.read(Some(wall + 10 * s - 999 * s), 30 * s);
        assert_eq!(judged, Some(wall + 10 * s), "the step back moved the clock first messages are judged by");
        let recording = wall - 1300 * s;
        assert!(matches!(judge_stamp(recording, 0, judged), Stamp::Stale(_)), "a recording 1300 s old judged fresh");
        assert_eq!(floor.read(Some(wall + 500 * s), 40 * s), Some(wall + 500 * s));
        assert_eq!(floor.read(None, 50 * s), Some(wall + 510 * s));
    }

    #[test]
    fn an_owners_unjudged_handshake_outlasts_recordings() {
        let s = 1_000_000_000u64;
        let waiting = [("owner", 1000 * s), ("r1", 10 * s), ("r2", 20 * s), ("r3", 30 * s)];
        let mut open: alloc::vec::Vec<(&str, u64)> = waiting.to_vec();
        while let Some(k) = unjudged_to_close(open.iter().copied()) {
            assert_ne!(k, "owner", "the owner's handshake was closed for room");
            open.retain(|w| w.0 != k);
        }
        assert_eq!(open.len(), MAX_UNJUDGED);
        assert!(open.iter().any(|w| w.0 == "owner"));
        assert_eq!(unjudged_to_close([("a", 1u64)].into_iter()), None);
    }

    #[test]
    fn a_first_message_is_judged_fresh_only_against_a_known_clock() {
        let s = 1_000_000_000u64;
        assert_eq!(judge_stamp(100 * s, 0, None), Stamp::Unjudged, "a recording answered as fresh while the time is unknown");
        assert_eq!(judge_stamp(100 * s, 100 * s, None), Stamp::Replayed);
        assert_eq!(judge_stamp(100 * s, 50 * s, Some(200 * s)), Stamp::Fresh);
        assert_eq!(judge_stamp(100 * s, 50 * s, Some(100 * s + STAMP_WINDOW + s)), Stamp::Stale(STAMP_WINDOW + s));
        assert_eq!(judge_stamp(100 * s, 0, Some(100 * s + STAMP_WINDOW)), Stamp::Fresh);
    }

    #[test]
    fn a_stamp_is_eight_bytes_of_time_and_nothing_else_is_one() {
        assert_eq!(stamp_of(&stamp(0x0102_0304_0506_0708)), Some(0x0102_0304_0506_0708));
        assert_eq!(stamp(1), [0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(stamp_of(&[]), None);
        assert_eq!(stamp_of(&[0; 7]), None);
        assert_eq!(stamp_of(&[0; 9]), None);
    }

    #[test]
    fn frames_are_found_whole() {
        assert_eq!(Frames::next(&[]), Ok(None));
        assert_eq!(Frames::next(&[0]), Ok(None));
        assert_eq!(Frames::next(&[0, 3, 1, 2]), Ok(None));
        assert_eq!(Frames::next(&[0, 3, 1, 2, 3, 9]), Ok(Some((2..5, 5))));
        assert_eq!(Frames::next(&[0, 0]), Err(BadLength(0)));
        let too = Frames::length(MAX_FRAME);
        assert_eq!(Frames::next(&too), Ok(None));
        let past = ((MAX_FRAME + 1) as u16).to_be_bytes();
        assert_eq!(Frames::next(&past), Err(BadLength(MAX_FRAME + 1)));
    }

    #[test]
    fn calls_and_answers() {
        assert_eq!(call(&[]), None);
        assert_eq!(call(&[1]), None);
        assert_eq!(call(&[1, 7, 8]), Some((1, &[7u8, 8][..])));
        assert_eq!(answer(&[2]), None);
        assert_eq!(answer(&[2, 9]), None);
        assert_eq!(answer(&[2, 1]), Some((2, Status::PeerGone, &[][..])));
        assert_eq!(answer(&[2, 0, 5]), Some((2, Status::Reply, &[5u8][..])));
    }

    #[test]
    fn keys_round_trip() {
        let k: [u8; 32] = core::array::from_fn(|i| (i * 37) as u8);
        let t = key_text(&k);
        assert_eq!(parse_key(core::str::from_utf8(&t).unwrap()), Some(k));
        assert_eq!(parse_key("  00112233445566778899aabbccddeeff00112233445566778899AABBCCDDEEFF\n").map(|k| k[31]), Some(0xff));
        assert_eq!(parse_key("0011"), None);
        assert_eq!(parse_key(&"g".repeat(64)), None);
        assert_eq!(parse_key(&"0".repeat(65)), None);
    }

    #[test]
    fn owners_files() {
        let a = "00".repeat(32);
        let b = "11".repeat(32);
        let text = owners_text(&a, &b);
        let got: [_; 2] = {
            let mut it = owners(&text);
            [it.next().unwrap(), it.next().unwrap()]
        };
        assert_eq!(got[0], Ok(([0; 32], "alice@laptop", "observe+control", Some("*"), None, 2)));
        assert_eq!(got[1], Ok(([0x11; 32], "ci", "observe", None, None, 4)));
        let scoped = std::format!("{a} watcher observe\n");
        assert_eq!(owners(&scoped).next(), Some(Ok(([0; 32], "watcher", "observe", None, None, 1))));
        let line = |rest: &str| {
            owners(&std::format!("{a} w {rest}\n")).next().unwrap().map(|(_, _, s, c, i, _)| (String::from(s), c.map(String::from), i))
        };
        assert_eq!(line("observe idle=6"), Ok((String::from("observe"), None, Some(6))));
        assert_eq!(line("observe+control idle=3600"), Ok((String::from("observe+control"), None, Some(3600))));
        assert_eq!(
            line("observe+control controls=httpd,netd idle=5"),
            Ok((String::from("observe+control"), Some(String::from("httpd,netd")), Some(5)))
        );
        for bad in [
            "idle=",
            "idle=0",
            "observe idle=-1",
            "observe idle=six",
            "observe idle=6 idle=7",
            "idle=6 observe",
            "observe idle=6 more",
            "observe idle=6 controls=*",
            "controls=* observe",
            "observe controls=",
            "observe controls=,",
            "observe controls=httpd,",
            "observe controls=,httpd",
            "mode=1",
            "observe idle=99999999999999999999",
        ] {
            assert_eq!(line(bad), Err(BadLine(1)), "{bad}");
        }
        assert_eq!(owners(&std::format!("{a} x observe more\n")).next(), Some(Err(BadLine(1))));
        assert_eq!(owners(&text).count(), 2);
        assert_eq!(owners("# none\n\n").count(), 0);
        assert_eq!(owners("abc name\n").next(), Some(Err(BadLine(1))));
        let mut no_name = a.clone();
        no_name.insert(0, '\n');
        assert_eq!(owners(&no_name).next(), Some(Err(BadLine(2))));
    }

    #[test]
    fn owners_policy_modes() {
        let a = "00".repeat(32);
        let p = |rest: &str| parse_owners(&std::format!("{a} bot {rest}\n")).next().unwrap().map(|o| o.policy);
        assert_eq!(p("observe"), Ok(Policy::Autonomous));
        assert_eq!(p("observe+control controls=* policy=autonomous"), Ok(Policy::Autonomous));
        assert_eq!(p("observe+control controls=* policy=approve-mutations"), Ok(Policy::ApproveMutations));
        assert_eq!(p("observe+control controls=* idle=60 policy=read-only"), Ok(Policy::ReadOnly));
        assert_eq!(p("observe policy=bogus"), Err(BadLine(1)));
        assert_eq!(p("observe policy=read-only idle=60"), Err(BadLine(1)));
        let appr = "11".repeat(32);
        let line = std::format!("{a} bot observe+control controls=* policy=approve-mutations approver={appr}\n");
        let parsed = parse_owners(&line).next().unwrap().unwrap();
        assert_eq!(parsed.policy, Policy::ApproveMutations);
        assert_eq!(parsed.approver, Some([0x11; 32]));
        assert_eq!(p("observe policy=approve-mutations approver=nothex"), Err(BadLine(1)));
    }

    #[test]
    fn approval_tokens_bind_owner_plan_machine_and_nonce() {
        let machine_sec = [0x21u8; 32];
        let machine_pub = silica_crypto::x25519::public(&machine_sec);
        let approver_sec = [0x31u8; 32];
        let approver_pub = silica_crypto::x25519::public(&approver_sec);
        let rogue_sec = [0x41u8; 32];
        let owner_pub = [0x51u8; 32];
        let other_owner = [0x52u8; 32];
        let ph = plan_hash(1, b"restart httpd");
        let other_ph = plan_hash(1, b"stop netd");

        let sig = sign_approval(&approver_sec, &machine_pub, &owner_pub, &ph, 7).unwrap();
        assert!(verify_approval(&machine_sec, &approver_pub, &owner_pub, &ph, 7, &sig));

        let forged = sign_approval(&rogue_sec, &machine_pub, &owner_pub, &ph, 7).unwrap();
        assert!(!verify_approval(&machine_sec, &approver_pub, &owner_pub, &ph, 7, &forged));
        assert!(!verify_approval(&machine_sec, &approver_pub, &other_owner, &ph, 7, &sig));
        assert!(!verify_approval(&machine_sec, &approver_pub, &owner_pub, &other_ph, 7, &sig));
        assert!(!verify_approval(&machine_sec, &approver_pub, &owner_pub, &ph, 8, &sig));
        assert!(!verify_approval(&machine_sec, &approver_pub, &owner_pub, &ph, 7, &sig[..16]));
    }

    #[test]
    fn kept_page_persists_approval_nonces_across_restarts() {
        let mut page = [0u64; 512];
        let newest = [100u64, 250, 999];
        let floor = Floor { offset: 42_000 };
        let nonces = [7u64, 0, 19];
        assert!(encode_kept(page.len(), &newest, floor, &nonces, |i, v| page[i] = v));

        let (got_newest, got_floor, got_nonces) = decode_kept(page.len(), 3, |i| page[i]);
        assert_eq!(got_newest, newest);
        assert_eq!(got_floor, floor);
        assert_eq!(got_nonces, nonces);

        let mut v1 = [0u64; 512];
        v1[0] = KEPT_V1;
        v1[1] = 2;
        v1[2] = 111;
        v1[3] = 222;
        v1[4] = 333;
        let (v1_newest, v1_floor, v1_nonces) = decode_kept(v1.len(), 2, |i| v1[i]);
        assert_eq!(v1_newest, [111, 222]);
        assert_eq!(v1_floor, Floor { offset: 333 });
        assert_eq!(v1_nonces, [0, 0]);

        assert_eq!(decode_kept(page.len(), 2, |i| page[i]), (alloc::vec![0; 2], Floor::default(), alloc::vec![0; 2]));
        assert_eq!(decode_kept(4, 3, |i| page[i]), (alloc::vec![0; 3], Floor::default(), alloc::vec![0; 3]));
        assert!(!encode_kept(4, &newest, floor, &nonces, |i, v| page[i] = v));
    }

    #[test]
    fn an_owner_line_names_its_scopes() {
        let a = "00".repeat(32);
        let first = |rest: &str| owners(&std::format!("{a} alice {rest}\n")).next().unwrap().map(|_| ());
        assert_eq!(first(""), Err(BadLine(1)), "an owner with no scopes");
        assert_eq!(first("idle=6"), Err(BadLine(1)), "an owner with no scopes, a bound on its sessions");
        assert_eq!(first("controls=*"), Err(BadLine(1)), "an owner with no scopes, the services they would reach");
        assert_eq!(first("observe"), Ok(()));
        assert!(controls("httpd,netd", "netd") && !controls("httpd,netd", "logd") && controls("*", "logd"));
        assert!(!controls("*", SELF) && controls("*,remote", SELF) && controls("remote", SELF));
        assert!(!controls("httpd", "http") && !controls("httpd", ""));
    }

    #[test]
    fn a_program_is_kept_in_order_and_within_its_bound() {
        let mut s = Sending::default();
        let most = 3 * Sending::BLOCK as u64;
        assert_eq!(s.write(1, b"x", most), Err(NotKept::TooLarge));
        assert_eq!(s.write(u64::MAX, b"xy", most), Err(NotKept::TooLarge));
        assert_eq!(s.write(1 << 40, b"x", most), Err(NotKept::TooLarge));
        assert!(s.is_empty());
        let bytes: std::vec::Vec<u8> = (0..2 * Sending::BLOCK + 100).map(|i| (i % 251) as u8).collect();
        for (k, piece) in bytes.chunks(3900).enumerate() {
            assert_eq!(s.write((k * 3900) as u64, piece, most), Ok(()));
        }
        assert_eq!(s.write(3900, &bytes[3900..7800], most), Ok(()));
        assert_eq!(s.len(), bytes.len());
        let mut got = std::vec![0u8; bytes.len()];
        for (at, part) in s.parts(bytes.len()).unwrap() {
            got[at..at + part.len()].copy_from_slice(part);
        }
        assert_eq!(got, bytes);
        assert_eq!(s.parts(5).unwrap().map(|(at, p)| (at, p.len())).collect::<std::vec::Vec<_>>(), [(0, 5)]);
        assert!(s.parts(bytes.len() + 1).is_none());
        assert_eq!(s.write(bytes.len() as u64, &[0; 3900], bytes.len() as u64 + 10), Err(NotKept::TooLarge));
        assert_eq!(s.len(), bytes.len());
        assert_eq!(s.write(0, b"new", most), Ok(()));
        assert_eq!(s.len(), 3);
        assert_eq!(s.parts(3).unwrap().next(), Some((0, &b"new"[..])));
        assert!(s.parts(4).is_none());
    }
    extern crate std;
    use std::string::String;

    fn owners_text(a: &str, b: &str) -> String {
        std::format!("# who may manage this machine\n{a} alice@laptop observe+control controls=*\n\n  {b} ci observe \n")
    }
}
