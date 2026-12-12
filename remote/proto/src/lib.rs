//! The remote management session's wire (`silica.remote.Session`'s page
//! says what travels; this crate is how), shared by the machine's service
//! (`remote`) and the owner's client (the host's `silica-remote`).
//!
//! A TCP connection carries messages, each its length (2 bytes,
//! big-endian) and that many bytes ([`Frames`] finds them in what arrived).
//! The first two are the Noise IK handshake ([`silica_crypto::noise`],
//! [`PROLOGUE`]; the owner's first message carries the time it was made,
//! [`stamp`], and the machine's answer nothing); every later one is sealed, and its plaintext
//! is a call ([`call`]: channel, IDL request) or an answer ([`answer`]:
//! channel, status, IDL reply).
//!
//! Keys travel as text: 64 hexadecimal digits. A machine's key file holds
//! its secret; its owners file holds a public key per line, each with a
//! name after it that the machine's log uses for whoever holds it
//! ([`owners`]).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub use silica_crypto::aead::TAG;
pub use silica_crypto::noise;

/// The port a machine listens on.
pub const PORT: u16 = 22;
/// Hashed into every handshake: a client of another protocol, or another
/// version of this one, fails the handshake instead of being misread.
pub const PROLOGUE: &[u8] = b"silica.remote 2";
/// The length of the payload of an owner's first handshake message: when
/// it was made ([`stamp`]).
pub const STAMP: usize = 8;

/// The payload of an owner's first handshake message: the owner's clock
/// in nanoseconds since 1970, big-endian. Sealed with the handshake, so
/// nobody but the owner makes one; a machine takes a first message from
/// an owner only with a time later than every one it took from that owner
/// before, so a first message recorded and sent again (by anyone who saw
/// it pass) is refused at once instead of being answered (version 2 of the
/// wire; version 1 carried none, and its replays were answered). An owner
/// whose clock goes back is refused until it is past its last time again,
/// as WireGuard does.
pub fn stamp(unix_ns: u64) -> [u8; STAMP] {
    unix_ns.to_be_bytes()
}

/// The time a first message's payload carries ([`stamp`]), or `None` for
/// a payload that is not one.
pub fn stamp_of(payload: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(payload.try_into().ok()?))
}

/// How far behind the machine's clock an owner's first message may be made
/// (its clock may lag): older is a recording.
pub const STAMP_WINDOW: u64 = 300_000_000_000;

/// What a first message made at `made` is, to a machine that took one made
/// at `newest` from that owner last and whose wall clock reads `wall`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stamp {
    /// Later than the last, and within [`STAMP_WINDOW`] of the clock.
    Fresh,
    /// Later than the last, but the machine does not know the time, so a
    /// recording made after the newest it kept cannot be told from a new
    /// message.
    Unjudged,
    /// No later than the last taken from the owner: a replay, or the
    /// owner's clock went back.
    Replayed,
    /// This many nanoseconds older than the clock allows.
    Stale(u64),
}

/// The wall clock first messages are judged by: the machine's, but never
/// earlier than this service has read it to be, so a step back (one time
/// server's answer moves the clock up to 1000 s, and anyone on the path to
/// it can answer) does not widen [`STAMP_WINDOW`] for a recording. Kept as
/// the largest wall-minus-monotonic offset read (`offset`, 0: the time was
/// never known), which this service keeps across its restarts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Floor {
    pub offset: u64,
}

impl Floor {
    /// The clock to judge by at monotonic time `now` (ns), given the
    /// machine's wall clock `wall` (`None`: unknown): `None` only while it
    /// was never known.
    pub fn read(&mut self, wall: Option<u64>, now: u64) -> Option<u64> {
        if let Some(w) = wall {
            self.offset = self.offset.max(w.saturating_sub(now));
        }
        (self.offset != 0).then(|| self.offset.saturating_add(now))
    }
}

/// The most handshakes answered while the machine does not know the time
/// ([`Stamp::Unjudged`]) that wait at once to be proven.
pub const MAX_UNJUDGED: usize = 2;

/// Of the unjudged handshakes waiting (each a key and its first message's
/// time), the one to close while more than [`MAX_UNJUDGED`] wait: the
/// oldest made. A recording is answered only while it is newer than every
/// first message taken from its owner, so an owner's new handshake is the
/// newest of its owner's and is never the one closed for a recording.
pub fn unjudged_to_close<K: Copy>(waiting: impl Iterator<Item = (K, u64)> + Clone) -> Option<K> {
    if waiting.clone().count() <= MAX_UNJUDGED {
        return None;
    }
    waiting.min_by_key(|w| w.1).map(|w| w.0)
}

/// Judge a first message's time ([`Stamp`]).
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

/// The largest IDL message a session carries: 4000 bytes, as every owner's
/// tool of this protocol version takes (a machine's own messages may be
/// longer, `silica_idl_rt::MAX_MESSAGE`; a reply that is arrives as
/// `malformed_reply`, and no protocol a session reaches makes one).
pub const MAX_MESSAGE: usize = 4000;
/// The largest plaintext: an answer's channel and status, then a message.
pub const MAX_PLAIN: usize = 2 + MAX_MESSAGE;
/// The largest message on the connection after its length.
pub const MAX_FRAME: usize = MAX_PLAIN + TAG;
/// The channel of `silica.remote.Session` itself.
pub const SESSION: u8 = 0;

/// What an answer says about its call before the reply (`answer`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    /// The IDL reply follows.
    Reply = 0,
    /// The protocol's provider went away during the call.
    PeerGone = 1,
    /// The machine holds no capability to the protocol (any more).
    Revoked = 2,
    /// No protocol has that channel.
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

/// A message's length did not fit the protocol (0, or past [`MAX_FRAME`]):
/// the connection is not this protocol's, or its peer is broken. Nothing
/// more from it can be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadLength(pub usize);

/// Messages in the bytes a connection delivered.
pub struct Frames;

impl Frames {
    /// The first whole message in `input` as the range of its bytes (after
    /// its length) and how many bytes of `input` it took in all; `None`
    /// while it has not all arrived.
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

    /// The two bytes of length to send before a message of `n` bytes.
    pub fn length(n: usize) -> [u8; 2] {
        debug_assert!(n > 0 && n <= MAX_FRAME);
        (n as u16).to_be_bytes()
    }
}

/// A call's plaintext: its channel and the IDL request, or `None` for a
/// plaintext too short to have both.
pub fn call(plain: &[u8]) -> Option<(u8, &[u8])> {
    let (&channel, request) = plain.split_first()?;
    (!request.is_empty()).then_some((channel, request))
}

/// An answer's plaintext: its channel, its status and the IDL reply (empty
/// unless the status is [`Status::Reply`]).
pub fn answer(plain: &[u8]) -> Option<(u8, Status, &[u8])> {
    let [channel, status, reply @ ..] = plain else { return None };
    Some((*channel, Status::from_u8(*status)?, reply))
}

/// A key: 64 hexadecimal digits, with nothing else but space around them.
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

/// A key as the text [`parse_key`] reads.
pub fn key_text(key: &[u8; 32]) -> [u8; 64] {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for (i, b) in key.iter().enumerate() {
        out[2 * i] = DIGITS[usize::from(b >> 4)];
        out[2 * i + 1] = DIGITS[usize::from(b & 15)];
    }
    out
}

/// Why a piece of a program was not kept ([`Sending::write`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotKept {
    /// Past the largest program, or past the end of what was sent so far.
    TooLarge,
    /// No memory for it.
    NoRoom,
}

/// A program an owner is sending, a piece a call, as the machine's service
/// keeps it until the owner's `update`: in blocks of [`Sending::BLOCK`]
/// bytes, so a longer program costs one more block and never a copy of
/// what came before (a growing vector needed twice the program's size).
#[derive(Debug, Default)]
pub struct Sending {
    blocks: alloc::vec::Vec<alloc::vec::Vec<u8>>,
    len: usize,
}

impl Sending {
    /// The bytes of one block.
    pub const BLOCK: usize = 1 << 16;

    /// The bytes it has memory for now: a piece ending past them needs more.
    pub fn room(&self) -> usize {
        self.blocks.len() * Self::BLOCK
    }

    /// The bytes sent so far.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether nothing was sent.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Write `data` at byte `at`, the program at most `most` bytes. In
    /// order: a piece starts where the last one ended, or earlier; one at
    /// byte 0 starts another program, and the last one's memory goes
    /// first. A piece not kept changes nothing but that.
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

    /// The first `length` bytes, in order, as the offset and bytes of each
    /// part; `None` when fewer were sent.
    pub fn parts(&self, length: usize) -> Option<impl Iterator<Item = (usize, &[u8])>> {
        (length <= self.len).then(|| {
            self.blocks.iter().enumerate().map_while(move |(i, b)| {
                let at = i * Self::BLOCK;
                (at < length).then(|| (at, &b[..Self::BLOCK.min(length - at)]))
            })
        })
    }
}

/// A line of an owners file that is not an owner (see [`owners`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadLine(pub usize);

/// Operator autonomy mode configured for an owner in `remote.owners`
/// (`policy=autonomous|approve-mutations|read-only`).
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

/// An owner entry parsed by [`parse_owners`], including its autonomy policy
/// and optional human approver X25519 public key (`approver=<64hex>`).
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

/// An owner an owners file names: its key, its name, what it may do (the
/// scopes), which services its `control` and `update` reach (`None`: the
/// line names none), and how long its sessions may stay without a whole
/// message, in seconds (`None`: the service's own bound), and its line
/// (from 1).
pub type Owner<'a> = ([u8; 32], &'a str, &'a str, Option<&'a str>, Option<u64>, usize);

/// Parse an owners file including optional `policy=autonomous|approve-mutations|read-only`
/// (defaults to [`Policy::Autonomous`]).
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
        // Every item of a list names something: an empty one (`controls=`,
        // `controls=,`, `controls=httpd,`) is a mistyped line.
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

/// The owners an owners file names: each line a public key, space, the
/// owner's name (no spaces in it), what the owner may do
/// (`silica.system.Manager` scopes joined with `+`, as a service
/// declaration gives them: `observe+control`), optionally
/// `controls=<service>,<service>...` (or `*`: every service the remote
/// service may control): the services its `control` and `update` reach,
/// and optionally `idle=<seconds>` (from 1): how long a session of that
/// owner's is kept with no whole message arriving, a bound on a peer set
/// where the peer is named. The scopes are not optional: a line without
/// them is no owner (it was given everything the remote service has, the
/// audit's M2). Blank lines and lines from `#` are skipped. The first line
/// that is none of these is an error naming it (from 1), so that a
/// mistyped key, scope or bound is never silently nobody's or nothing.
pub fn owners(text: &str) -> impl Iterator<Item = Result<Owner<'_>, BadLine>> {
    parse_owners(text).map(|r| r.map(|o| (o.key, o.name, o.scopes, o.controls, o.idle, o.line)))
}

/// The owners a machine takes (`remote.owners`): the service manager mints
/// capabilities for each, in a block of the remote service's grants, so a
/// file with more turns remote management off.
pub const MAX_OWNERS: usize = 16;

/// The boot archive's file that names the owners.
pub const OWNERS_FILE: &str = "remote.owners";

/// What an owner's line says it may do, as `silica.system.Manager` scope
/// bits: the scope names a service declaration uses (`observe+control`), or
/// a role (`observer`: observe; `operator`: observe and control; `deployer`:
/// observe, control and update). `power` is never part of a role: it is
/// named; nor are `system` ([`LINE_SYSTEM`]) and `packages`
/// ([`LINE_PACKAGES`]). The first name that is neither
/// is the error.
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

/// A line's `system`: its owner updates the system as it is installed
/// (`silica.system.Slots`' `update`: a whole new system into the slot that
/// does not run, put on trial; `revert`). No service manager scope: an
/// update of the system replaces every service, so `update` with a
/// `controls=` that names some of them is not it, and no role includes it.
pub const LINE_SYSTEM: u64 = 1 << 16;

/// A line's `packages`: its owner takes signed bundles into the package
/// store (`silica.pkg.Store` `import`) and removes them (`remove`). No
/// role includes it: software put on the machine runs as the machine's
/// users run it, which no service manager scope reaches.
pub const LINE_PACKAGES: u64 = 1 << 17;

/// The scopes of `protocol` an owner whose line gives `line` (as
/// [`line_scopes`] reads it) is minted, under `policy` (`frozen`: the local
/// operator froze remote management, and every owner is as read-only).
/// `None`: no capability to it at all. A protocol without scopes is given
/// as `Some(0)`, the capability being the whole of it.
///
/// - `silica.system.Manager`: the line's scopes when autonomous or
///   `approve-mutations` (where `remote` requires a human-signed approval token
///   before forwarding any mutation); only `observe` when `read-only` or frozen.
/// - `silica.log.Reader`: with `observe`.
/// - `silica.device.Manager`: `list` with `observe`, and `control` (restart
///   a driver) when not `read-only` and not frozen.
/// - `silica.net.Tcp`: `observe` (`inspect`) with `observe`; never a port.
/// - `silica.system.Slots`: `read` with `observe`, `update` with `system`
///   ([`LINE_SYSTEM`]) when not `read-only` and not frozen.
/// - `silica.pkg.Store`: `read` with `observe`, `import` and `remove` with
///   `packages` ([`LINE_PACKAGES`]) when not `read-only` and not frozen.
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

/// Compute the 32-byte `plan_hash` binding a mutating remote call on `channel`
/// and its exact IDL `request` payload.
pub fn plan_hash(channel: u8, request: &[u8]) -> [u8; 32] {
    silica_crypto::blake2s::hash(&[b"silica.plan.v1", &[channel], request])
}

/// Sign a human approval token for `owner_pub`, `plan_hash`, and `nonce` using
/// the human approver's X25519 secret key and the target machine's X25519
/// public key.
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

/// Verify a human approval token on the machine using the machine's X25519
/// secret key and the owner's configured human approver public key.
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

/// Legacy keep-page magic (`newest[0..n]` + `floor`).
pub const KEPT_V1: u64 = u64::from_be_bytes(*b"rmtnewst");
/// Keep-page magic (`newest[0..n]` + `floor` + `approve_nonces[0..n]`).
pub const KEPT_V2: u64 = u64::from_be_bytes(*b"rmtkept2");

/// Words required in the keep page for `owners` owners under [`KEPT_V2`].
pub fn kept_words(owners: usize) -> Option<usize> {
    owners.checked_mul(2)?.checked_add(3)
}

/// Decode the keep page (`words` 64-bit words read via `read(word_index)`)
/// for `owners` owners: `(newest, floor, approve_nonces)`.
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

/// Encode `newest`, `floor`, and `approve_nonces` into the keep page (`words`
/// 64-bit words written via `write(word_index, value)`). Returns `false` if
/// the lengths disagree or do not fit in `words`.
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

/// The service that runs the sessions: reached by its name alone.
pub const SELF: &str = "remote";

/// Whether an owner's `controls=` list reaches service `name`: by its
/// name, or by `*`, which reaches every service but [`SELF`]. Updating the
/// remote service is holding its machine key and every scope it has, so an
/// owner does it only where its line names it.
pub fn controls(list: &str, name: &str) -> bool {
    list.split(',').any(|c| c == name || (c == "*" && name != SELF))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What each owner is minted follows from their line alone: an
    /// observer changes nothing anywhere, a non-autonomous owner and every
    /// owner of a frozen machine are as an observer, and no owner is given a
    /// port or a protocol their line does not reach.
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
        // An owner who may not observe reads no log, lists nothing, inspects nothing.
        let ops = line_scopes("control").unwrap();
        assert_eq!(owner_scopes(l, ops, auto, false), None);
        assert_eq!(owner_scopes(t, ops, auto, false), None);
        assert_eq!(owner_scopes(d, ops, auto, false), Some(s::DEVICE_CONTROL));
        assert_eq!(owner_scopes(m, ops, Policy::ReadOnly, false), None, "nothing left to mint");
        assert_eq!(owner_scopes("silica.block.Partitions", all, auto, false), None);
        // The system as installed: read with observe, updated only by a line
        // that names `system`, which no role and no `update` gives.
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

    /// Software is put on the machine only by an owner whose line names
    /// `packages`, which no role gives: a deployer reads the store and
    /// takes nothing in; a read-only owner, or any owner of a frozen
    /// machine, only reads; and `packages` reaches no other protocol.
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
        // Without observe it lists nothing, but still takes software in.
        assert_eq!(owner_scopes(p, LINE_PACKAGES, auto, false), Some(s::PKG_IMPORT | s::PKG_REMOVE));
        assert_eq!(owner_scopes(p, LINE_PACKAGES, Policy::ReadOnly, false), None);
        for other in ["silica.system.Manager", "silica.system.Slots", "silica.device.Manager", "silica.net.Tcp"] {
            assert_eq!(owner_scopes(other, LINE_PACKAGES, auto, false), None, "{other}");
        }
        assert_eq!(line_scopes("deployer+power+system").map(|b| b & LINE_PACKAGES), Ok(0));
    }

    /// A step back of the machine's clock (up to 1000 s from one time
    /// server's answer) does not let a recording older than the window be
    /// judged fresh: first messages are judged by a clock that never goes
    /// back (the review of audit-net-auth). A step forward is taken.
    #[test]
    fn a_clock_stepped_back_does_not_widen_the_window() {
        let s = 1_000_000_000u64;
        let wall = 1_800_000_000 * s;
        let mut floor = Floor::default();
        assert_eq!(floor.read(None, 10 * s), None);
        assert_eq!(floor.read(Some(wall), 20 * s), Some(wall));
        // Ten seconds on, the clock is stepped back 999 s.
        let judged = floor.read(Some(wall + 10 * s - 999 * s), 30 * s);
        assert_eq!(judged, Some(wall + 10 * s), "the step back moved the clock first messages are judged by");
        let recording = wall - 1300 * s;
        assert!(matches!(judge_stamp(recording, 0, judged), Stamp::Stale(_)), "a recording 1300 s old judged fresh");
        // Forward steps are taken.
        assert_eq!(floor.read(Some(wall + 500 * s), 40 * s), Some(wall + 500 * s));
        assert_eq!(floor.read(None, 50 * s), Some(wall + 510 * s));
    }

    /// Handshakes answered while the time is unknown have a bound of their
    /// own, the oldest made closed first: recordings crowding in do not
    /// close an owner's new handshake, which is the newest (the review of
    /// audit-net-auth: as strangers, any crowd closed the oldest arrival,
    /// the owner's).
    #[test]
    fn an_owners_unjudged_handshake_outlasts_recordings() {
        let s = 1_000_000_000u64;
        // The owner's, made now, arrived first; recordings made before it.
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

    /// A machine that does not know the time cannot tell a recorded first
    /// message made after the newest it kept from a new one: it says so
    /// (`Unjudged`) rather than calling it fresh (the audit of 2026-11-27,
    /// M9: the check of the clock was skipped and the recording answered as
    /// an owner's). Known times judge as before.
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
        // A bound on that owner's idle sessions, after its scopes; one that
        // is no number of seconds, zero, given twice or before the scopes
        // is the line's error.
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

        // Attack 1: rogue signer cannot forge token.
        let forged = sign_approval(&rogue_sec, &machine_pub, &owner_pub, &ph, 7).unwrap();
        assert!(!verify_approval(&machine_sec, &approver_pub, &owner_pub, &ph, 7, &forged));
        // Attack 2: token bound to another owner is rejected.
        assert!(!verify_approval(&machine_sec, &approver_pub, &other_owner, &ph, 7, &sig));
        // Attack 3: token bound to a different plan/command is rejected.
        assert!(!verify_approval(&machine_sec, &approver_pub, &owner_pub, &other_ph, 7, &sig));
        // Attack 4: token with altered nonce is rejected.
        assert!(!verify_approval(&machine_sec, &approver_pub, &owner_pub, &ph, 8, &sig));
        // Attack 5: truncated signature is rejected.
        assert!(!verify_approval(&machine_sec, &approver_pub, &owner_pub, &ph, 7, &sig[..16]));
    }

    #[test]
    fn kept_page_persists_approval_nonces_across_restarts() {
        let mut page = [0u64; 512];
        let newest = [100u64, 250, 999];
        let floor = Floor { offset: 42_000 };
        let nonces = [7u64, 0, 19];
        assert!(encode_kept(page.len(), &newest, floor, &nonces, |i, v| page[i] = v));

        // Simulated restart reads back newest, floor, and every owner's last_approve_nonce.
        let (got_newest, got_floor, got_nonces) = decode_kept(page.len(), 3, |i| page[i]);
        assert_eq!(got_newest, newest);
        assert_eq!(got_floor, floor);
        assert_eq!(got_nonces, nonces);

        // Legacy V1 keep page still loads newest & floor, defaulting nonces to 0.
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

        // Mismatched owner count or truncated page returns zeroes cleanly.
        assert_eq!(decode_kept(page.len(), 2, |i| page[i]), (alloc::vec![0; 2], Floor::default(), alloc::vec![0; 2]));
        assert_eq!(decode_kept(4, 3, |i| page[i]), (alloc::vec![0; 3], Floor::default(), alloc::vec![0; 3]));
        assert!(!encode_kept(4, &newest, floor, &nonces, |i, v| page[i] = v));
    }

    /// An owner is given what its line says and nothing it does not: a line
    /// that names no scopes is no owner (before, it was given every scope
    /// the remote service has, update and power among them: the audit's
    /// M2).
    #[test]
    fn an_owner_line_names_its_scopes() {
        let a = "00".repeat(32);
        let first = |rest: &str| owners(&std::format!("{a} alice {rest}\n")).next().unwrap().map(|_| ());
        assert_eq!(first(""), Err(BadLine(1)), "an owner with no scopes");
        assert_eq!(first("idle=6"), Err(BadLine(1)), "an owner with no scopes, a bound on its sessions");
        assert_eq!(first("controls=*"), Err(BadLine(1)), "an owner with no scopes, the services they would reach");
        assert_eq!(first("observe"), Ok(()));
        // Whom a `controls=` list reaches: the names it gives, or every one.
        assert!(controls("httpd,netd", "netd") && !controls("httpd,netd", "logd") && controls("*", "logd"));
        // The remote service itself, only by its name: updating it is
        // holding its machine key and every scope (the review of
        // audit-control: `*` reached it).
        assert!(!controls("*", SELF) && controls("*,remote", SELF) && controls("remote", SELF));
        assert!(!controls("httpd", "http") && !controls("httpd", ""));
    }

    #[test]
    fn a_program_is_kept_in_order_and_within_its_bound() {
        let mut s = Sending::default();
        let most = 3 * Sending::BLOCK as u64;
        // Past what was sent so far, past the bound, or wrapping: not kept.
        assert_eq!(s.write(1, b"x", most), Err(NotKept::TooLarge));
        assert_eq!(s.write(u64::MAX, b"xy", most), Err(NotKept::TooLarge));
        assert_eq!(s.write(1 << 40, b"x", most), Err(NotKept::TooLarge));
        assert!(s.is_empty());
        // Pieces across a block's end, one rewritten in place.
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
        // A shorter length is the first bytes; a longer one is not there.
        assert_eq!(s.parts(5).unwrap().map(|(at, p)| (at, p.len())).collect::<std::vec::Vec<_>>(), [(0, 5)]);
        assert!(s.parts(bytes.len() + 1).is_none());
        // Past the bound: refused, and what was sent stays.
        assert_eq!(s.write(bytes.len() as u64, &[0; 3900], bytes.len() as u64 + 10), Err(NotKept::TooLarge));
        assert_eq!(s.len(), bytes.len());
        // A piece at byte 0 starts another program.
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
