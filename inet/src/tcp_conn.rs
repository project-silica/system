use crate::tcp::{ACK, CWR, ECE, FIN, Header, Options, PSH, RST, SACK_BLOCKS, SYN, Segment};
use crate::{IpAddr, Ipv4, Ipv6, tcp};

const MS: u64 = 1_000_000;
const SECOND: u64 = 1_000 * MS;
const RTO_INITIAL: u64 = SECOND;
const RTO_MIN: u64 = 200 * MS;
const RTO_MAX: u64 = 60 * SECOND;
pub const MTU_FLOOR: u32 = 576;
const PAWS_IDLE: u64 = 24 * 24 * 3600 * SECOND;
const RETRIES: u32 = 15;
const SYN_RETRIES: u32 = 6;
const TIME_WAIT: u64 = 60 * SECOND;
const TIME_WAIT_MOST: u64 = 4 * TIME_WAIT;
const FIN_WAIT_2_IDLE: u64 = 60 * SECOND;
const DEFAULT_MSS: u16 = 536;
const INVALID_ANSWER_GAP: u64 = 500 * MS;
const HOLES: usize = 32;
const SEGS: usize = 64;
const REO_PERSIST: u8 = 16;
const PTO_MIN: u64 = 2 * MS;

#[derive(Clone, Copy, Default)]
struct Sent {
    end: u32,
    at: u64,
    flags: u8,
}

const SACKED: u8 = 1;
const LOST: u8 = 2;
const RETRANS: u8 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Refused,
    Reset,
    TimedOut,
    Aborted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    pub state: State,
    pub unacked: u32,
    pub next: u32,
    pub highest: u32,
    pub fin: Option<u32>,
    pub peer_window: u32,
    pub cwnd: u32,
    pub ssthresh: u32,
    pub undone: u32,
    pub rto: u64,
    pub srtt: u64,
    pub retries: u32,
    pub queued: u32,
    pub readable: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Endpoints {
    pub local: IpAddr,
    pub local_port: u16,
    pub remote: IpAddr,
    pub remote_port: u16,
}

impl Endpoints {
    pub const fn v4(local: Ipv4, local_port: u16, remote: Ipv4, remote_port: u16) -> Self {
        Self { local: IpAddr::V4(local), local_port, remote: IpAddr::V4(remote), remote_port }
    }

    pub const fn v6(local: Ipv6, local_port: u16, remote: Ipv6, remote_port: u16) -> Self {
        Self { local: IpAddr::V6(local), local_port, remote: IpAddr::V6(remote), remote_port }
    }

    pub const fn is_v6(&self) -> bool {
        self.local.is_v6()
    }
}

pub struct Buffers<S> {
    pub send: S,
    pub receive: S,
}

#[derive(Clone, Copy)]
struct Undo {
    from: u32,
    cwnd: u32,
    ssthresh: u32,
    cubic_w_max: u32,
    cubic_w_last_max: u32,
    cubic_epoch_ns: u64,
    cubic_k_ms: u64,
    resent: u32,
}

struct Ring<S> {
    buf: S,
    start: usize,
    len: usize,
}

impl<S: AsRef<[u8]> + AsMut<[u8]>> Ring<S> {
    fn cap(&self) -> usize {
        self.buf.as_ref().len()
    }

    fn free(&self) -> usize {
        self.cap() - self.len
    }

    fn write_beyond(&mut self, at: usize, data: &[u8]) -> usize {
        let cap = self.cap();
        if at >= self.free() {
            return 0;
        }
        let n = data.len().min(self.free() - at);
        let mut pos = (self.start + self.len + at) % cap;
        let mut done = 0;
        while done < n {
            let run = (n - done).min(cap - pos);
            self.buf.as_mut()[pos..pos + run].copy_from_slice(&data[done..done + run]);
            done += run;
            pos = (pos + run) % cap;
        }
        n
    }

    fn push(&mut self, data: &[u8]) -> usize {
        let n = self.write_beyond(0, data);
        self.len += n;
        n
    }

    fn push_from<E>(&mut self, max: usize, mut fill: impl FnMut(&mut [u8]) -> Result<usize, E>) -> Result<usize, E> {
        let cap = self.cap();
        let want = max.min(self.free());
        if want == 0 {
            return Ok(0);
        }
        let mut total = 0;
        while total < want {
            let pos = (self.start + self.len) % cap;
            let run = (want - total).min(cap - pos);
            let n = fill(&mut self.buf.as_mut()[pos..pos + run])?;
            self.len += n;
            total += n;
            if n < run {
                break;
            }
        }
        Ok(total)
    }

    fn slices(&self, at: usize, len: usize) -> (&[u8], &[u8]) {
        let cap = self.cap();
        let n = len.min(self.len.saturating_sub(at));
        if n == 0 || cap == 0 {
            return (&[], &[]);
        }
        let pos = (self.start + at) % cap;
        let first = n.min(cap - pos);
        let buf = self.buf.as_ref();
        (&buf[pos..pos + first], &buf[..n - first])
    }

    fn peek(&self, at: usize, out: &mut [u8]) -> usize {
        let cap = self.cap();
        let n = out.len().min(self.len.saturating_sub(at));
        let mut pos = (self.start + at) % cap.max(1);
        let mut done = 0;
        while done < n {
            let run = (n - done).min(cap - pos);
            out[done..done + run].copy_from_slice(&self.buf.as_ref()[pos..pos + run]);
            done += run;
            pos = (pos + run) % cap;
        }
        n
    }

    fn consume(&mut self, n: usize) {
        let n = n.min(self.len);
        self.start = (self.start + n) % self.cap().max(1);
        self.len -= n;
    }
}

fn icbrt(x: u64) -> u64 {
    let (mut lo, mut hi) = (0u64, 2_642_245u64);
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if mid.saturating_mul(mid).saturating_mul(mid) <= x {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

fn before_eq(a: u32, b: u32) -> bool {
    !before(b, a)
}

pub struct TimeWait {
    ends: Endpoints,
    sent: u32,
    received: u32,
    until: u64,
    most: Option<u64>,
    challenged: u64,
    timestamps: bool,
    ts_offset: u32,
    ts_recent: u32,
}

pub struct Reopen<'a> {
    syn: &'a Segment<'a>,
    previous: TimeWait,
}

impl Reopen<'_> {
    pub fn accept<S: AsRef<[u8]> + AsMut<[u8]>>(
        self,
        random: u32,
        ts_offset: u32,
        mtu: u16,
        buffers: Buffers<S>,
    ) -> (Connection<S>, TimeWait) {
        let previous = self.previous;
        let iss = previous.sent.wrapping_add(random % 0x7fff_ffff);
        let mut c = Connection::accept(previous.ends, self.syn, iss, ts_offset, mtu, buffers);
        c.answered_invalid_at = Some(previous.challenged);
        (c, previous)
    }
}

impl TimeWait {
    pub fn restore<S: AsRef<[u8]> + AsMut<[u8]> + Default>(self, mtu: u16) -> Connection<S> {
        let buffers = Buffers { send: S::default(), receive: S::default() };
        let mut c = Connection::new(self.ends, State::TimeWait, self.sent, self.ts_offset, mtu, buffers);
        c.syn_unacked = false;
        c.rcv_nxt = self.received;
        c.rcv_adv = self.received;
        c.time_wait_until = Some(self.until);
        c.time_wait_most = self.most;
        c.answered_invalid_at = Some(self.challenged);
        c.timestamps = self.timestamps;
        c.ts_recent = self.ts_recent;
        c
    }
}

pub struct Connection<S> {
    ends: Endpoints,
    state: State,
    error: Option<Error>,

    iss: u32,
    syn_unacked: bool,
    snd_una: u32,
    snd_nxt: u32,
    snd_max: u32,
    snd_wnd: u32,
    snd_wl1: u32,
    snd_wl2: u32,
    snd_scale: u8,
    mss: u32,
    own_mss: u32,
    send: Ring<S>,
    fin_queued: bool,
    fin_sent: Option<u32>,
    segs: [Sent; SEGS],
    segs_head: usize,
    segs_len: usize,
    segs_start: u32,

    rcv_nxt: u32,
    rcv_scale: u8,
    receive: Ring<S>,
    holes: [(u32, u32); HOLES],
    holes_len: usize,
    fin_at: Option<u32>,
    rcv_adv: u32,
    ack_due: bool,

    rto: u64,
    srtt: u64,
    rttvar: u64,
    timing: Option<(u32, u64)>,
    resent_ts: Option<u32>,
    retransmit_at: Option<u64>,
    retries: u32,
    time_wait_until: Option<u64>,
    time_wait_most: Option<u64>,
    released: bool,

    cwnd: u32,
    avoidance_bytes: u32,
    ssthresh: u32,
    cubic_w_max: u32,
    cubic_w_last_max: u32,
    cubic_epoch_ns: u64,
    cubic_k_ms: u64,
    nodelay: bool,
    ecn: bool,
    cwr_pending: bool,
    user_timeout_ns: u64,
    retransmit_since: Option<u64>,
    dupacks: u32,
    recover: Option<u32>,
    first_repair: bool,
    checksum_offload: bool,
    most_payload: u32,
    undo: Option<Undo>,
    undone: u32,

    rack_at: u64,
    rack_end: u32,
    rack_rtt: u64,
    min_rtt: u64,
    reo_mult: u32,
    reo_seen: u64,
    reo_persist: u8,
    reorder_at: Option<u64>,
    probe_at: Option<u64>,
    tlp_due: bool,

    timestamps: bool,
    ts_offset: u32,
    ts_recent: u32,
    ts_recent_at: Option<u64>,
    ts_sent: Option<(u32, u32)>,
    sack: bool,
    scaling: bool,
    reset: Option<(u32, bool)>,
    answered_invalid_at: Option<u64>,
    probe_due: bool,
    dsack: Option<(u32, u32)>,
    keepalive_idle: u64,
    keepalive_interval: u64,
    keepalive_max: u8,
    keepalive_probes: u8,
    keepalive_at: Option<u64>,
    keepalive_due: bool,
}

struct EmitPlan {
    header: Header,
    options: Options,
    data: Option<(usize, usize)>,
}

impl<S: AsRef<[u8]> + AsMut<[u8]>> Connection<S> {
    fn new(ends: Endpoints, state: State, iss: u32, ts_offset: u32, mtu: u16, buffers: Buffers<S>) -> Connection<S> {
        let cap = buffers.receive.as_ref().len().min(1 << 30);
        let mut scale = 0u8;
        while scale < 14 && (cap >> scale) > u16::MAX as usize {
            scale += 1;
        }
        let base_hdr = if ends.is_v6() { 60 } else { 40 };
        let mss = u32::from(mtu.saturating_sub(base_hdr).max(64));
        Connection {
            ends,
            state,
            error: None,
            iss,
            syn_unacked: true,
            snd_una: iss,
            snd_nxt: iss,
            snd_max: iss,
            snd_wnd: 0,
            snd_wl1: 0,
            snd_wl2: 0,
            snd_scale: 0,
            mss,
            own_mss: mss,
            send: Ring { buf: buffers.send, start: 0, len: 0 },
            fin_queued: false,
            fin_sent: None,
            segs: [Sent::default(); SEGS],
            segs_head: 0,
            segs_len: 0,
            segs_start: iss,
            rcv_nxt: 0,
            rcv_scale: scale,
            receive: Ring { buf: buffers.receive, start: 0, len: 0 },
            holes: [(0, 0); HOLES],
            holes_len: 0,
            fin_at: None,
            rcv_adv: 0,
            ack_due: false,
            rto: RTO_INITIAL,
            srtt: 0,
            rttvar: 0,
            timing: None,
            resent_ts: None,
            retransmit_at: None,
            retries: 0,
            time_wait_until: None,
            time_wait_most: None,
            released: false,
            cwnd: 10 * mss,
            avoidance_bytes: 0,
            ssthresh: u32::MAX,
            cubic_w_max: 0,
            cubic_w_last_max: 0,
            cubic_epoch_ns: 0,
            cubic_k_ms: 0,
            nodelay: true,
            ecn: false,
            cwr_pending: false,
            user_timeout_ns: 0,
            retransmit_since: None,
            dupacks: 0,
            recover: None,
            first_repair: false,
            checksum_offload: false,
            most_payload: 0,
            undo: None,
            undone: 0,
            rack_at: 0,
            rack_end: iss,
            rack_rtt: 0,
            min_rtt: u64::MAX,
            reo_mult: 1,
            reo_seen: 0,
            reo_persist: 0,
            reorder_at: None,
            probe_at: None,
            tlp_due: false,
            timestamps: true,
            ts_offset,
            ts_recent: 0,
            ts_recent_at: None,
            ts_sent: None,
            sack: true,
            scaling: false,
            reset: None,
            answered_invalid_at: None,
            probe_due: false,
            dsack: None,
            keepalive_idle: 0,
            keepalive_interval: 0,
            keepalive_max: 0,
            keepalive_probes: 0,
            keepalive_at: None,
            keepalive_due: false,
        }
    }

    pub fn set_keepalive(&mut self, idle_ns: u64, interval_ns: u64, max_probes: u8, now: u64) {
        self.keepalive_idle = idle_ns;
        self.keepalive_interval = interval_ns.max(SECOND);
        self.keepalive_max = max_probes.max(1);
        self.keepalive_probes = 0;
        self.keepalive_due = false;
        self.keepalive_at = if idle_ns != 0 && self.state == State::Established { Some(now.saturating_add(idle_ns)) } else { None };
    }

    pub fn set_nodelay(&mut self, nodelay: bool) {
        self.nodelay = nodelay;
    }

    pub fn nodelay(&self) -> bool {
        self.nodelay
    }

    pub fn set_ecn(&mut self, ecn: bool) {
        self.ecn = ecn;
    }

    pub fn ecn(&self) -> bool {
        self.ecn
    }

    pub fn set_user_timeout(&mut self, ms: u32) {
        self.user_timeout_ns = u64::from(ms).saturating_mul(1_000_000);
    }

    pub fn connect(ends: Endpoints, iss: u32, ts_offset: u32, mtu: u16, buffers: Buffers<S>) -> Connection<S> {
        Connection::new(ends, State::SynSent, iss, ts_offset, mtu, buffers)
    }

    pub fn accept(ends: Endpoints, syn: &Segment<'_>, iss: u32, ts_offset: u32, mtu: u16, buffers: Buffers<S>) -> Connection<S> {
        let mut c = Connection::new(ends, State::SynReceived, iss, ts_offset, mtu, buffers);
        c.take_syn(syn);
        c
    }

    pub fn reopen<'a>(&self, now: u64, syn: &'a Segment<'a>) -> Option<Reopen<'a>> {
        let h = &syn.header;
        if self.state != State::TimeWait
            || h.src_port != self.ends.remote_port
            || h.dst_port != self.ends.local_port
            || h.flags & (SYN | FIN | RST | ACK) != SYN
            || !syn.data.is_empty()
            || !(1..(1 << 31)).contains(&h.seq.wrapping_sub(self.rcv_nxt.wrapping_sub(1)))
            || self.answered_invalid_at.is_some_and(|at| now.saturating_sub(at) < INVALID_ANSWER_GAP)
        {
            return None;
        }
        if self.timestamps
            && let Some((ts, _)) = syn.options.timestamps
            && ts.wrapping_sub(self.ts_recent) >= 1 << 31
        {
            return None;
        }
        let previous = TimeWait {
            ends: self.ends,
            sent: self.snd_max,
            received: self.rcv_nxt,
            until: self.time_wait_until?,
            most: self.time_wait_most,
            challenged: now,
            timestamps: self.timestamps,
            ts_offset: self.ts_offset,
            ts_recent: self.ts_recent,
        };
        Some(Reopen { syn, previous })
    }

    fn take_syn(&mut self, syn: &Segment<'_>) {
        self.rcv_nxt = syn.header.seq.wrapping_add(1);
        self.rcv_adv = self.rcv_nxt;
        let o = &syn.options;
        self.mss = self.mss.min(u32::from(o.mss.unwrap_or(DEFAULT_MSS).max(64)));
        match o.window_scale {
            Some(s) => {
                self.snd_scale = s;
                self.scaling = true;
            }
            None => self.rcv_scale = 0,
        }
        self.sack = o.sack_permitted;
        match o.timestamps {
            Some((val, _)) => self.ts_recent = val,
            None => self.timestamps = false,
        }
        if self.timestamps {
            self.mss -= 12;
        }
        self.cwnd = 10 * self.mss;
        self.snd_wnd = u32::from(syn.header.window);
        self.snd_wl1 = syn.header.seq;
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn shed(&mut self) -> Option<Buffers<S>>
    where
        S: Default + AsRef<[u8]>,
    {
        if !matches!(self.state, State::TimeWait | State::Closed)
            || self.send.buf.as_ref().is_empty() && self.receive.buf.as_ref().is_empty()
        {
            return None;
        }
        let send = core::mem::take(&mut self.send.buf);
        let receive = core::mem::take(&mut self.receive.buf);
        for r in [&mut self.send, &mut self.receive] {
            r.start = 0;
            r.len = 0;
        }
        self.holes_len = 0;
        Some(Buffers { send, receive })
    }

    pub fn endpoints(&self) -> Endpoints {
        self.ends
    }

    pub fn sent_to(&self) -> u32 {
        self.snd_max
    }

    pub fn received_to(&self) -> u32 {
        self.rcv_nxt
    }

    pub fn error(&self) -> Option<Error> {
        self.error
    }

    pub fn is_closed(&self) -> bool {
        self.state == State::Closed && self.reset.is_none()
    }

    pub fn readable(&self) -> usize {
        self.receive.len
    }

    pub fn at_end(&self) -> bool {
        self.receive.len == 0 && self.peer_finished()
    }

    fn peer_finished(&self) -> bool {
        matches!(self.state, State::CloseWait | State::LastAck | State::Closing | State::TimeWait)
            || (self.state == State::Closed && self.error.is_none())
    }

    pub fn writable(&self) -> usize {
        if self.fin_queued || !self.can_send_data() { 0 } else { self.send.free() }
    }

    pub fn buffer_limited(&self) -> bool {
        !self.fin_queued
            && self.can_send_data()
            && self.send.free() == 0
            && self.snd_nxt == self.send_base().wrapping_add(self.send.len as u32)
            && self.segs_len < SEGS
            && before(self.snd_nxt, self.snd_una.wrapping_add(self.snd_wnd))
            && self.pipe() < self.cwnd
    }

    pub fn set_offloads(&mut self, checksum: bool, most_payload: u32) {
        self.checksum_offload = checksum;
        self.most_payload = if checksum { most_payload } else { 0 };
    }

    fn burst(&self) -> u32 {
        let mss = self.mss.max(1);
        if self.most_payload <= mss {
            return mss;
        }
        let records = (SEGS - self.segs_len) as u32;
        (self.most_payload / mss).min(records).max(1) * mss
    }

    pub fn set_min_rcv_scale(&mut self, min_scale: u8) {
        if self.snd_nxt == self.iss && (self.state == State::SynSent || (self.state == State::SynReceived && self.scaling)) {
            self.rcv_scale = self.rcv_scale.max(min_scale.min(14));
        }
    }

    pub fn receive_capacity(&self) -> usize {
        self.receive.cap()
    }

    pub fn receive_buffer_limited(&self) -> bool {
        self.state == State::Established
            && self.scaling
            && self.holes_len == 0
            && self.receive.cap() > 0
            && self.receive.len * 2 >= self.receive.cap()
    }

    pub fn grow_receive_buffer(&mut self, mut buffer: S) -> bool {
        let capacity = buffer.as_ref().len();
        if self.state != State::Established || self.holes_len != 0 || capacity <= self.receive.cap() || capacity > i32::MAX as usize {
            return false;
        }
        let n = self.receive.peek(0, buffer.as_mut());
        debug_assert_eq!(n, self.receive.len);
        self.receive.buf = buffer;
        self.receive.start = 0;
        self.ack_due = true;
        true
    }

    pub fn send_capacity(&self) -> usize {
        self.send.cap()
    }

    pub fn grow_send_buffer(&mut self, mut buffer: S) -> bool {
        let capacity = buffer.as_ref().len();
        if !self.can_send_data() || capacity <= self.send.cap() || capacity > i32::MAX as usize {
            return false;
        }
        self.send.peek(0, buffer.as_mut());
        self.send.buf = buffer;
        self.send.start = 0;
        true
    }

    fn can_send_data(&self) -> bool {
        matches!(self.state, State::SynSent | State::SynReceived | State::Established | State::CloseWait)
    }

    pub fn mss(&self) -> u32 {
        self.mss
    }

    pub fn path_mtu(&mut self, mtu: u16, seq: u32) -> bool {
        if !matches!(self.state, State::Established | State::CloseWait | State::FinWait1 | State::Closing | State::LastAck)
            || before(seq, self.snd_una)
            || !before(seq, self.snd_max)
        {
            return false;
        }
        let mss = self.mss_for(u32::from(mtu).max(MTU_FLOOR));
        if mss >= self.mss {
            return false;
        }
        self.mss = mss;
        self.cwnd = self.cwnd.max(self.mss);
        for k in 0..self.segs_len {
            if self.seg(k).flags & SACKED == 0 {
                self.seg_mut(k).flags |= LOST;
            }
        }
        true
    }

    fn mss_for(&self, mtu: u32) -> u32 {
        let base_hdr = if self.ends.is_v6() { 60 } else { 40 };
        mtu.saturating_sub(base_hdr + if self.timestamps { 12 } else { 0 }).max(64)
    }

    pub fn send(&mut self, data: &[u8]) -> usize {
        if self.fin_queued || !self.can_send_data() {
            return 0;
        }
        self.send.push(data)
    }

    pub fn send_from<E>(&mut self, max: usize, fill: impl FnMut(&mut [u8]) -> Result<usize, E>) -> Result<usize, E> {
        if self.fin_queued || !self.can_send_data() {
            return Ok(0);
        }
        self.send.push_from(max, fill)
    }

    pub fn recv(&mut self, out: &mut [u8]) -> usize {
        let n = self.receive.peek(0, out);
        self.receive.consume(n);
        let room = self.rcv_nxt.wrapping_add(self.receive.free() as u32).wrapping_sub(self.rcv_adv);
        if n > 0 && room as i32 > 0 && room as usize >= (self.receive.cap() / 2).min(self.mss as usize) {
            self.ack_due = true;
        }
        n
    }

    pub fn close(&mut self) {
        if self.can_send_data() {
            self.fin_queued = true;
        }
    }

    pub fn release(&mut self, now: u64) {
        self.released = true;
        if self.state == State::FinWait2 && self.time_wait_until.is_none() {
            self.time_wait_until = Some(now + FIN_WAIT_2_IDLE);
        }
    }

    pub fn abort(&mut self) {
        let synchronized = !matches!(self.state, State::SynSent | State::Closed | State::TimeWait);
        let seq = self.snd_nxt;
        self.end(Some(Error::Aborted));
        if synchronized {
            self.reset = Some((seq, true));
        }
    }

    fn end(&mut self, error: Option<Error>) {
        self.state = State::Closed;
        self.error = self.error.or(error);
        self.retransmit_at = None;
        self.reorder_at = None;
        self.probe_at = None;
        self.time_wait_until = None;
        self.send.consume(self.send.len);
    }

    pub fn deadline(&self) -> Option<u64> {
        [self.retransmit_at, self.time_wait_until, self.reorder_at, self.probe_at, self.keepalive_at].into_iter().flatten().min()
    }

    pub fn on_time(&mut self, now: u64) {
        if self.keepalive_at.is_some_and(|t| now >= t) {
            if self.state != State::Established || self.keepalive_idle == 0 {
                self.keepalive_at = None;
            } else if self.snd_una != self.snd_max {
                self.keepalive_probes = 0;
                self.keepalive_at = Some(now.saturating_add(self.keepalive_idle));
            } else if self.keepalive_probes >= self.keepalive_max {
                self.keepalive_at = None;
                self.end(Some(Error::TimedOut));
                return;
            } else {
                self.keepalive_probes += 1;
                self.keepalive_due = true;
                self.keepalive_at = Some(now.saturating_add(self.keepalive_interval));
            }
        }
        if self.time_wait_until.is_some_and(|t| now >= t) {
            let silent = self.state == State::FinWait2;
            self.end(silent.then_some(Error::TimedOut));
            return;
        }
        if self.reorder_at.is_some_and(|t| now >= t) && self.detect_losses(now) {
            self.losses_found();
        }
        if self.probe_at.is_some_and(|t| now >= t) {
            self.probe_at = None;
            if self.snd_max != self.snd_una && self.recover.is_none() {
                self.tlp_due = true;
                self.retransmit_at = Some(now + self.rto);
            }
        }
        let Some(at) = self.retransmit_at else { return };
        if now < at {
            return;
        }
        let first_at = *self.retransmit_since.get_or_insert(now);
        if self.user_timeout_ns != 0 && now.saturating_sub(first_at) >= self.user_timeout_ns {
            self.end(Some(Error::TimedOut));
            return;
        }
        self.retransmit_at = None;
        let limit = if matches!(self.state, State::SynSent | State::SynReceived) { SYN_RETRIES } else { RETRIES };
        if self.retries >= limit {
            self.end(Some(Error::TimedOut));
            return;
        }
        self.retries += 1;
        let flight = self.snd_max.wrapping_sub(self.snd_una);
        if self.retries >= 2 && flight > self.mss && self.mss > self.mss_for(MTU_FLOOR) {
            self.mss = (self.mss / 2).max(self.mss_for(MTU_FLOOR));
        }
        if flight == 0 {
            self.probe_due = true;
            self.rto = (self.rto * 2).min(RTO_MAX);
            return;
        }
        self.ssthresh = (flight / 2).max(2 * self.mss);
        self.cwnd = self.mss;
        self.first_repair = false;
        self.undo = None;
        self.avoidance_bytes = 0;
        self.cubic_w_max = 0;
        self.cubic_w_last_max = 0;
        self.cubic_epoch_ns = 0;
        self.cubic_k_ms = 0;
        self.dupacks = 0;
        self.timing = None;
        self.tlp_due = false;
        self.probe_at = None;
        self.rto = (self.rto * 2).min(RTO_MAX);
        if matches!(self.state, State::SynSent | State::SynReceived) {
            self.recover = None;
            self.snd_nxt = self.snd_una;
            return;
        }
        self.recover = Some(self.snd_max);
        for k in 0..self.segs_len {
            self.seg_mut(k).flags = (self.seg(k).flags & !SACKED) | LOST;
        }
    }

    fn window(&mut self) -> u16 {
        let free = self.receive.free() as u32;
        let wnd = (free >> self.rcv_scale).min(u16::MAX as u32);
        let edge = self.rcv_nxt.wrapping_add(wnd << self.rcv_scale);
        if before(self.rcv_adv, edge) {
            self.rcv_adv = edge;
        }
        wnd as u16
    }

    fn ts_now(&self, now: u64) -> u32 {
        ((now / MS) as u32).wrapping_add(self.ts_offset)
    }

    fn note_ts_sent(&mut self, val: u32) {
        self.ts_sent = Some(match self.ts_sent {
            Some((first, _)) => (first, val),
            None => (val, val),
        });
    }

    fn options(&mut self, now: u64) -> Options {
        let mut o = Options::default();
        if self.timestamps {
            let val = self.ts_now(now);
            self.note_ts_sent(val);
            o.timestamps = Some((val, self.ts_recent));
        }
        let dsack = self.dsack.take().filter(|_| self.sack);
        if self.sack && (self.holes_len > 0 || dsack.is_some()) {
            let room = if self.timestamps { 3 } else { 4 };
            let blocks = dsack.into_iter().chain(self.holes[..self.holes_len].iter().copied()).take(room);
            for (i, b) in blocks.enumerate() {
                o.sack[i] = b;
                o.sack_len = i as u8 + 1;
            }
        }
        o
    }

    fn syn_options(&self, now: u64, answer: bool) -> Options {
        Options {
            mss: Some(self.own_mss.min(u16::MAX as u32) as u16),
            window_scale: (!answer || self.scaling).then_some(self.rcv_scale),
            sack_permitted: self.sack,
            timestamps: self.timestamps.then(|| (self.ts_now(now), if answer { self.ts_recent } else { 0 })),
            ..Options::default()
        }
    }

    fn send_base(&self) -> u32 {
        self.snd_una.wrapping_add(u32::from(self.syn_unacked))
    }

    fn fin_seq(&self) -> u32 {
        self.fin_sent.unwrap_or_else(|| self.send_base().wrapping_add(self.send.len as u32))
    }

    fn fin_acked(&self) -> bool {
        self.fin_sent.is_some_and(|f| before(f, self.snd_una))
    }

    pub fn poll(&mut self, now: u64, out: &mut [u8]) -> Option<usize> {
        let plan = self.poll_plan(now, out.len())?;
        self.emit(out, plan.header, &plan.options, plan.data)
    }

    pub fn poll_partial<'a>(&'a mut self, now: u64, head: &mut [u8; 60], max_len: usize) -> Option<(usize, &'a [u8], &'a [u8])> {
        debug_assert!(self.checksum_offload);
        let plan = self.poll_plan(now, max_len)?;
        if plan.header.flags & ACK != 0 {
            self.ack_due = false;
        }
        let n = tcp::header(head, &plan.header, &plan.options)?;
        let (offset, len) = plan.data.unwrap_or((0, 0));
        let end = n + len;
        if end > max_len {
            return None;
        }
        tcp::seal_partial_header_ip(&mut head[..n], end, self.ends.local, self.ends.remote);
        let (p1, p2) = self.send.slices(offset, len);
        debug_assert_eq!(p1.len() + p2.len(), len);
        Some((n, p1, p2))
    }

    fn poll_plan(&mut self, now: u64, max_len: usize) -> Option<EmitPlan> {
        if let Some((seq, with_ack)) = self.reset.take() {
            let mut h = self.header(seq, if with_ack { RST | ACK } else { RST });
            if !with_ack {
                h.ack = 0;
            }
            h.window = 0;
            return Some(EmitPlan { header: h, options: Options::default(), data: None });
        }
        match self.state {
            State::Closed => return None,
            State::SynSent | State::SynReceived if self.snd_nxt == self.iss => {
                let answer = self.state == State::SynReceived;
                let flags = if answer { SYN | ACK } else { SYN };
                let mut h = self.header(self.iss, flags);
                if !answer {
                    h.ack = 0;
                }
                h.window = self.receive.free().min(u16::MAX as usize) as u16;
                self.rcv_adv = self.rcv_nxt.wrapping_add(u32::from(h.window));
                let o = self.syn_options(now, answer);
                if let Some((val, _)) = o.timestamps {
                    self.note_ts_sent(val);
                }
                self.sent(now, 1);
                return Some(EmitPlan { header: h, options: o, data: None });
            }
            State::SynSent | State::SynReceived => {
                return self.pure_ack_plan(now);
            }
            _ => {}
        }
        if let Some(plan) = self.poll_data_plan(now, max_len) {
            return Some(plan);
        }
        if self.snd_una != self.snd_max && self.retransmit_at.is_none() {
            self.retransmit_at = Some(now + self.rto);
        }
        if core::mem::take(&mut self.keepalive_due) && self.state == State::Established {
            let h = self.header(self.snd_una.wrapping_sub(1), ACK);
            let o = self.options(now);
            return Some(EmitPlan { header: h, options: o, data: None });
        }
        self.pure_ack_plan(now)
    }

    fn pure_ack_plan(&mut self, now: u64) -> Option<EmitPlan> {
        if !self.ack_due || self.state == State::SynSent {
            return None;
        }
        let h = self.header(self.snd_max, ACK);
        let o = self.options(now);
        Some(EmitPlan { header: h, options: o, data: None })
    }

    fn poll_data_plan(&mut self, now: u64, max_len: usize) -> Option<EmitPlan> {
        let pipe = self.pipe();
        if let Some(k) = (0..self.segs_len).find(|&k| self.seg(k).flags & LOST != 0)
            && (self.first_repair || pipe < self.cwnd)
        {
            self.first_repair = false;
            return self.resend_plan(now, k);
        }
        let start = self.snd_nxt;
        let base = self.send_base();
        let offset = start.wrapping_sub(base) as usize;
        let waiting = self.send.len.saturating_sub(offset);
        let fin_seq = self.fin_seq();
        let fin_waits = self.fin_queued && !self.fin_acked() && before_eq(start, fin_seq);
        let peer_room = self.snd_una.wrapping_add(self.snd_wnd).wrapping_sub(start);
        let peer_room = if (peer_room as i32) < 0 { 0 } else { peer_room };
        let probing = core::mem::take(&mut self.tlp_due);
        if probing {
            let new = (waiting > 0 || fin_waits) && peer_room > 0 && self.segs_len < SEGS;
            if !new && self.segs_len > 0 {
                return self.resend_plan(now, self.segs_len - 1);
            }
        }
        if waiting == 0 && !fin_waits {
            return None;
        }
        if self.segs_len == SEGS {
            return None;
        }
        let room = if probing { peer_room } else { peer_room.min(self.cwnd.saturating_sub(pipe)) };
        if room == 0 && self.snd_wnd == 0 && self.snd_max == self.snd_una {
            if self.retransmit_at.is_none() {
                self.retransmit_at = Some(now + self.rto);
            }
            if !self.probe_due {
                return None;
            }
            self.probe_due = false;
            self.retransmit_at = Some(now + self.rto);
            let h = self.header(self.snd_una.wrapping_sub(1), ACK);
            let o = self.options(now);
            return Some(EmitPlan { header: h, options: o, data: None });
        }
        let fits = max_len.saturating_sub(60) as u32;
        let n = (waiting as u32).min(self.burst()).min(room).min(fits);
        let fin = fin_waits && n as usize == waiting && (n < room || waiting == 0);
        if !self.nodelay && !probing && !fin && waiting > 0 && (waiting as u32) < self.mss && self.snd_max != self.snd_una {
            return None;
        }
        if n == 0 && !fin {
            return None;
        }
        let mut flags = ACK;
        if fin {
            flags |= FIN;
        }
        if n as usize == waiting && n > 0 {
            flags |= PSH;
        }
        if core::mem::take(&mut self.cwr_pending) {
            flags |= CWR;
        }
        let h = self.header(start, flags);
        let o = self.options(now);
        let len = n + fin as u32;
        if fin {
            self.fin_sent = Some(fin_seq);
        }
        let mut at = start;
        let data_end = start.wrapping_add(n);
        loop {
            let piece = data_end.wrapping_sub(at).min(self.mss.max(1));
            let last = at.wrapping_add(piece) == data_end;
            let piece_end = at.wrapping_add(piece + u32::from(last && fin));
            self.record(at, piece_end, now);
            at = piece_end;
            if last {
                break;
            }
        }
        self.sent(now, len);
        Some(EmitPlan { header: h, options: o, data: Some((offset, n as usize)) })
    }

    fn resend_plan(&mut self, now: u64, k: usize) -> Option<EmitPlan> {
        let start = self.seg_start(k);
        if self.seg(k).end.wrapping_sub(start) > self.mss {
            self.split(k, start.wrapping_add(self.mss));
        }
        let seg = *self.seg(k);
        let fin = self.fin_sent.is_some() && seg.end == self.fin_seq().wrapping_add(1);
        let n = (seg.end.wrapping_sub(start) - fin as u32).min(self.mss);
        let fin = fin && n == seg.end.wrapping_sub(start) - 1;
        let offset = start.wrapping_sub(self.send_base()) as usize;
        let mut flags = ACK;
        if fin {
            flags |= FIN;
        }
        if k + 1 == self.segs_len && n > 0 {
            flags |= PSH;
        }
        let h = self.header(start, flags);
        let o = self.options(now);
        let s = self.seg_mut(k);
        s.flags = (s.flags | RETRANS) & !LOST;
        s.at = now;
        if let Some(u) = self.undo.as_mut() {
            u.resent += 1;
        }
        self.resent_ts = Some(self.ts_now(now));
        self.timing = None;
        if self.retransmit_at.is_none() {
            self.retransmit_at = Some(now + self.rto);
        }
        Some(EmitPlan { header: h, options: o, data: Some((offset, n as usize)) })
    }

    fn seg(&self, k: usize) -> &Sent {
        &self.segs[(self.segs_head + k) % SEGS]
    }

    fn seg_mut(&mut self, k: usize) -> &mut Sent {
        &mut self.segs[(self.segs_head + k) % SEGS]
    }

    fn seg_start(&self, k: usize) -> u32 {
        if k == 0 { self.segs_start } else { self.seg(k - 1).end }
    }

    fn split(&mut self, k: usize, at: u32) {
        if self.segs_len == SEGS {
            return;
        }
        for j in (k + 1..=self.segs_len).rev() {
            let s = *self.seg(j - 1);
            *self.seg_mut(j) = s;
        }
        self.segs_len += 1;
        self.seg_mut(k).end = at;
    }

    fn record(&mut self, start: u32, end: u32, now: u64) {
        if self.segs_len == 0 {
            self.segs_start = start;
        }
        let i = (self.segs_head + self.segs_len) % SEGS;
        self.segs[i] = Sent { end, at: now, flags: 0 };
        self.segs_len += 1;
    }

    fn pipe(&self) -> u32 {
        (0..self.segs_len)
            .filter(|&k| self.seg(k).flags & (SACKED | LOST) == 0)
            .map(|k| self.seg(k).end.wrapping_sub(self.seg_start(k)))
            .sum()
    }

    fn acked_to(&mut self, now: u64, ack: u32) -> Option<u64> {
        let mut oldest = None;
        let mut resent = false;
        while self.segs_len > 0 {
            let s = *self.seg(0);
            if before(ack, s.end) {
                if before(self.segs_start, ack) {
                    self.segs_start = ack;
                }
                break;
            }
            resent |= s.flags & RETRANS != 0;
            if s.flags & SACKED == 0 {
                oldest = Some(oldest.unwrap_or(s.at));
                self.delivered(now, s);
            }
            self.segs_start = s.end;
            self.segs_head = (self.segs_head + 1) % SEGS;
            self.segs_len -= 1;
        }
        oldest.filter(|_| !resent).map(|at| now.saturating_sub(at))
    }

    fn sacked(&mut self, now: u64, s: &Segment<'_>) -> bool {
        if !self.sack {
            return false;
        }
        let mut any = false;
        for &(l, r) in &s.options.sack[..usize::from(s.options.sack_len).min(SACK_BLOCKS)] {
            if !before(l, r) || before(self.snd_max, r) {
                continue;
            }
            if before_eq(r, s.header.ack) {
                self.reo_mult = (self.reo_mult + 1).min(255);
                self.reo_persist = REO_PERSIST;
                self.needless(l, r);
                continue;
            }
            let mut start = self.segs_start;
            for k in 0..self.segs_len {
                let seg = *self.seg(k);
                if seg.flags & SACKED == 0 && before_eq(l, start) && before_eq(seg.end, r) {
                    self.seg_mut(k).flags = (seg.flags | SACKED) & !LOST;
                    self.delivered(now, seg);
                    any = true;
                }
                start = seg.end;
            }
        }
        any
    }

    fn needless(&mut self, l: u32, r: u32) {
        let Some(u) = self.undo.as_mut() else { return };
        if before(l, u.from) || u.resent == 0 {
            return;
        }
        u.resent = u.resent.saturating_sub(r.wrapping_sub(l).div_ceil(self.mss.max(1)));
        self.try_undo();
    }

    fn try_undo(&mut self) {
        let Some(u) = self.undo else { return };
        if u.resent > 0 || self.recover.is_some() {
            return;
        }
        self.undo = None;
        self.cwnd = self.cwnd.max(u.cwnd);
        self.ssthresh = self.ssthresh.max(u.ssthresh);
        self.cubic_w_max = u.cubic_w_max;
        self.cubic_w_last_max = u.cubic_w_last_max;
        self.cubic_epoch_ns = u.cubic_epoch_ns;
        self.cubic_k_ms = u.cubic_k_ms;
        self.undone += 1;
    }

    fn delivered(&mut self, now: u64, s: Sent) {
        let rtt = now.saturating_sub(s.at);
        if s.flags & RETRANS != 0 {
            if rtt < self.min_rtt {
                return;
            }
        } else if rtt != 0 {
            self.min_rtt = self.min_rtt.min(rtt);
        }
        let newer = s.at > self.rack_at || (s.at == self.rack_at && before(self.rack_end, s.end));
        if !newer && s.flags & RETRANS == 0 && self.rack_at != 0 {
            let late = now.saturating_sub(s.at.saturating_add(self.rack_rtt));
            if late > 0 {
                self.reo_seen = self.reo_seen.max(late);
                self.reo_persist = REO_PERSIST;
            }
        }
        if newer {
            self.rack_at = s.at;
            self.rack_end = s.end;
            if rtt != 0 {
                self.rack_rtt = rtt;
            }
        }
    }

    fn detect_losses(&mut self, now: u64) -> bool {
        self.reorder_at = None;
        if self.rack_at == 0 {
            return false;
        }
        let reo = if self.min_rtt == u64::MAX {
            0
        } else {
            (self.min_rtt / 4 * u64::from(self.reo_mult)).max(self.reo_seen).min(self.srtt.max(1))
        };
        let mut lost = false;
        for k in 0..self.segs_len {
            let s = *self.seg(k);
            let older = s.at < self.rack_at || (s.at == self.rack_at && before(s.end, self.rack_end));
            if s.flags & (SACKED | LOST) != 0 || !older {
                continue;
            }
            let due = s.at + self.rack_rtt + reo;
            if now >= due {
                self.seg_mut(k).flags |= LOST;
                lost = true;
            } else {
                self.reorder_at = Some(self.reorder_at.map_or(due, |t| t.max(due)));
            }
        }
        lost
    }

    fn losses_found(&mut self) {
        if self.recover.is_none() {
            let flight = self.snd_max.wrapping_sub(self.snd_una);
            self.undo = Some(Undo {
                from: self.snd_una,
                cwnd: self.cwnd,
                ssthresh: self.ssthresh,
                cubic_w_max: self.cubic_w_max,
                cubic_w_last_max: self.cubic_w_last_max,
                cubic_epoch_ns: self.cubic_epoch_ns,
                cubic_k_ms: self.cubic_k_ms,
                resent: 0,
            });
            let reordering = self.reo_persist > 0 || self.reo_mult > 1 || self.reo_seen > 0;
            if self.reo_persist == 0 {
                self.reo_mult = 1;
                self.reo_seen = 0;
            } else {
                self.reo_persist -= 1;
            }
            let mss = self.mss.max(1);
            let w_segs = (flight / mss).max(2);
            self.cubic_w_max = if w_segs < self.cubic_w_last_max { (w_segs * 17) / 20 } else { w_segs };
            self.cubic_w_last_max = w_segs;
            self.cubic_epoch_ns = 0;
            let ssthresh_segs = if reordering || self.ssthresh == u32::MAX { (w_segs / 2).max(2) } else { ((w_segs * 7) / 10).max(2) };
            self.ssthresh = if reordering { (flight / 2).max(2 * mss) } else { ssthresh_segs.saturating_mul(mss) };
            self.cwnd = self.ssthresh;
            let drop_segs = self.cubic_w_max.saturating_sub(ssthresh_segs);
            self.cubic_k_ms = icbrt(u64::from(drop_segs).saturating_mul(2_500_000_000));
            self.avoidance_bytes = 0;
            self.recover = Some(self.snd_max);
            self.first_repair = true;
            self.timing = None;
        }
    }

    fn arm_probe(&mut self, now: u64) {
        self.probe_at = (self.sack && self.snd_max != self.snd_una && self.recover.is_none() && self.srtt != 0)
            .then(|| now + (2 * self.srtt).max(PTO_MIN));
    }

    fn sent(&mut self, now: u64, len: u32) {
        let end = self.snd_nxt.wrapping_add(len);
        if self.timing.is_none() && !before(self.snd_nxt, self.snd_max) && !self.timestamps {
            self.timing = Some((end, now));
        }
        self.snd_nxt = end;
        if before(self.snd_max, end) {
            self.snd_max = end;
        }
        if self.retransmit_at.is_none() {
            self.retransmit_at = Some(now + self.rto);
        }
        if self.probe_at.is_none() {
            self.arm_probe(now);
        }
        if self.state == State::Established && self.fin_queued && end == self.fin_seq().wrapping_add(1) {
            self.state = State::FinWait1;
        } else if self.state == State::CloseWait && self.fin_queued && end == self.fin_seq().wrapping_add(1) {
            self.state = State::LastAck;
        }
    }

    fn header(&mut self, seq: u32, flags: u8) -> Header {
        let window = self.window();
        Header { src_port: self.ends.local_port, dst_port: self.ends.remote_port, seq, ack: self.rcv_nxt, flags, window }
    }

    fn emit(&mut self, out: &mut [u8], h: Header, o: &Options, data: Option<(usize, usize)>) -> Option<usize> {
        if h.flags & ACK != 0 {
            self.ack_due = false;
        }
        let n = tcp::header(out, &h, o)?;
        let (offset, len) = data.unwrap_or((0, 0));
        let end = n + len;
        let copied = self.send.peek(offset, out.get_mut(n..end)?);
        debug_assert_eq!(copied, len);
        if self.checksum_offload {
            tcp::seal_partial_ip(&mut out[..end], self.ends.local, self.ends.remote);
        } else {
            tcp::seal_ip(&mut out[..end], self.ends.local, self.ends.remote);
        }
        Some(end)
    }

    pub fn on_segment(&mut self, now: u64, s: &Segment<'_>) {
        if self.ts_recent_at.is_none() {
            self.ts_recent_at = Some(now);
        }
        match self.state {
            State::Closed => {}
            State::SynSent => self.on_syn_sent(now, s),
            _ => {
                self.on_synchronized(now, s);
                if self.state == State::Established && self.keepalive_idle != 0 {
                    self.keepalive_probes = 0;
                    self.keepalive_at = Some(now.saturating_add(self.keepalive_idle));
                }
            }
        }
    }

    fn on_syn_sent(&mut self, now: u64, s: &Segment<'_>) {
        let h = &s.header;
        let ack_ok = s.has(ACK) && before(self.iss, h.ack) && before_eq(h.ack, self.snd_max);
        if s.has(ACK) && !ack_ok {
            if !s.has(RST) {
                self.reset = Some((h.ack, false));
            }
            return;
        }
        if s.has(RST) {
            if ack_ok {
                self.end(Some(Error::Refused));
            }
            return;
        }
        if !s.has(SYN) {
            return;
        }
        self.take_syn(s);
        self.ack_due = true;
        if ack_ok {
            self.state = State::Established;
            self.acknowledged(now, s);
            self.snd_wnd = u32::from(h.window);
            self.snd_wl1 = h.seq;
            self.snd_wl2 = h.ack;
            self.take_data(now, s);
        } else {
            self.state = State::SynReceived;
            self.snd_nxt = self.iss;
        }
    }

    fn on_synchronized(&mut self, now: u64, s: &Segment<'_>) {
        let h = &s.header;
        if self.state == State::TimeWait && s.has(FIN) && !s.has(RST) {
            let again = s.header.seq.wrapping_add(s.len()) == self.rcv_nxt;
            let answered = self.answered_invalid_at;
            self.answer_invalid(now);
            if again && self.answered_invalid_at != answered {
                let most = self.time_wait_most.get_or_insert(now + TIME_WAIT_MOST);
                self.time_wait_until = Some((now + TIME_WAIT).min(*most));
            }
            return;
        }
        let recent_at = self.ts_recent_at.unwrap_or(now);
        if self.timestamps
            && now.saturating_sub(recent_at) < PAWS_IDLE
            && !s.has(RST)
            && let Some((val, _)) = s.options.timestamps
            && before(val, self.ts_recent)
        {
            self.answer_invalid(now);
            return;
        }
        if self.state == State::SynReceived && s.has(SYN) && !s.has(RST) && h.seq.wrapping_add(1) == self.rcv_nxt {
            self.snd_nxt = self.iss;
            return;
        }
        if !self.acceptable(s) {
            let len = s.data.len() as u32;
            if !s.has(RST) {
                if self.sack && !s.has(SYN) && len > 0 && before_eq(h.seq.wrapping_add(len), self.rcv_nxt) {
                    self.dsack = Some((h.seq, h.seq.wrapping_add(len)));
                }
                self.answer_invalid(now);
            }
            return;
        }
        if s.has(RST) {
            if h.seq == self.rcv_nxt {
                let lost = self.send.len > 0 || !matches!(self.state, State::Closing | State::LastAck | State::TimeWait);
                self.end(lost.then_some(Error::Reset));
            } else {
                self.answer_invalid(now);
            }
            return;
        }
        if s.has(SYN) {
            self.answer_invalid(now);
            return;
        }
        if !s.has(ACK) {
            return;
        }
        if self.state == State::SynReceived {
            if before(self.snd_una, h.ack) && before_eq(h.ack, self.snd_max) {
                self.state = State::Established;
                self.snd_wnd = u32::from(h.window) << self.snd_scale;
                self.snd_wl1 = h.seq;
                self.snd_wl2 = h.ack;
            } else {
                self.reset = Some((h.ack, false));
                return;
            }
        }
        if before(self.snd_max, h.ack) {
            self.answer_invalid(now);
            return;
        }
        if let Some((val, _)) = s.options.timestamps
            && self.timestamps
            && before_eq(h.seq, self.rcv_nxt)
        {
            self.ts_recent = val;
            self.ts_recent_at = Some(now);
        }
        self.acknowledged(now, s);
        if self.state == State::Closed {
            return;
        }
        self.take_data(now, s);
    }

    fn answer_invalid(&mut self, now: u64) {
        if self.answered_invalid_at.is_none_or(|t| now >= t + INVALID_ANSWER_GAP) {
            self.answered_invalid_at = Some(now);
            self.ack_due = true;
        }
    }

    fn acceptable(&self, s: &Segment<'_>) -> bool {
        let seq = s.header.seq;
        let len = s.len();
        let wnd = self.receive.free() as u32;
        let in_window = |x: u32| before_eq(self.rcv_nxt, x) && before(x, self.rcv_nxt.wrapping_add(wnd));
        match (len, wnd) {
            (0, 0) => seq == self.rcv_nxt,
            (0, _) => in_window(seq),
            (_, 0) => false,
            _ => in_window(seq) || in_window(seq.wrapping_add(len - 1)),
        }
    }

    fn acknowledged(&mut self, now: u64, s: &Segment<'_>) {
        let h = &s.header;
        let ack = h.ack;
        if before(ack, self.snd_una) {
            return;
        }
        let window = u32::from(h.window) << self.snd_scale;
        let acked = ack.wrapping_sub(self.snd_una);
        let sacked = self.sacked(now, s);
        if self.ecn && s.has(ECE) && self.recover.is_none() && self.snd_max != self.snd_una {
            self.losses_found();
            self.cwr_pending = true;
        }
        if acked == 0 {
            let flight = self.snd_max.wrapping_sub(self.snd_una);
            let duplicate = s.data.is_empty() && !s.has(SYN) && !s.has(FIN) && flight > 0 && window == self.snd_wnd;
            if duplicate && !self.sack {
                self.duplicate_ack();
            }
        } else {
            self.retransmit_since = None;
            self.new_ack(now, s, acked);
        }
        if self.sack && (sacked || acked > 0) {
            if self.detect_losses(now) {
                self.losses_found();
            }
            self.tlp_due = false;
            self.arm_probe(now);
        }
        if before(self.snd_wl1, h.seq) || (self.snd_wl1 == h.seq && before_eq(self.snd_wl2, ack)) {
            self.snd_wnd = window;
            self.snd_wl1 = h.seq;
            self.snd_wl2 = ack;
            if self.snd_max == self.snd_una && self.retransmit_at.is_some() {
                if window > 0 || !self.released {
                    self.retries = 0;
                }
                if window > 0 {
                    self.retransmit_at = None;
                    self.probe_due = false;
                }
            }
        }
    }

    fn duplicate_ack(&mut self) {
        self.dupacks = self.dupacks.saturating_add(1);
        if self.dupacks == 3 && self.recover.is_none() && self.segs_len > 0 {
            self.seg_mut(0).flags |= LOST;
            self.losses_found();
        }
    }

    fn new_ack(&mut self, now: u64, s: &Segment<'_>, acked: u32) {
        let ack = s.header.ack;
        let syn = u32::from(core::mem::take(&mut self.syn_unacked));
        let fin = (self.fin_sent.is_some() && !self.fin_acked() && before(self.fin_seq(), ack)) as u32;
        self.send.consume((acked - syn - fin) as usize);
        self.snd_una = ack;
        let sent_at = self.acked_to(now, ack);
        if before(self.snd_nxt, ack) {
            self.snd_nxt = ack;
        }
        self.retries = 0;
        let sample = match (self.timestamps, s.options.timestamps) {
            _ if sent_at.is_some() => sent_at,
            (true, Some((_, ecr)))
                if ecr != 0
                    && self.resent_ts.is_none_or(|r| !before(ecr, r))
                    && self.ts_sent.is_some_and(|(first, last)| !before(ecr, first) && !before(last, ecr)) =>
            {
                Some(u64::from(self.ts_now(now).wrapping_sub(ecr)) * MS).filter(|&r| r < RTO_MAX)
            }
            (true, _) => None,
            (false, _) => match self.timing {
                Some((end, at)) if before_eq(end, ack) => {
                    self.timing = None;
                    Some(now - at)
                }
                _ => None,
            },
        };
        if let Some(r) = sample {
            self.measured(r);
        }
        if self.snd_una == self.snd_max {
            self.resent_ts = None;
        }
        self.retransmit_at = (self.snd_una != self.snd_max).then(|| now + self.rto);
        match self.recover {
            Some(r) if before(ack, r) => {
                if !self.sack && self.segs_len > 0 {
                    self.seg_mut(0).flags |= LOST;
                }
            }
            Some(_) => {
                self.cwnd = self.ssthresh;
                self.recover = None;
                self.first_repair = false;
                self.try_undo();
            }
            None if self.cwnd < self.ssthresh => self.cwnd = self.cwnd.saturating_add(acked.min(self.mss)),
            None => {
                let mut thresh = self.cwnd.max(self.mss);
                if self.cubic_w_max > 0 && self.reo_persist == 0 {
                    if self.cubic_epoch_ns == 0 {
                        self.cubic_epoch_ns = now;
                    }
                    let mss = u64::from(self.mss.max(1));
                    let rtt_ms = (self.srtt / 1_000_000).max(1);
                    let t_ms = now.saturating_sub(self.cubic_epoch_ns) / 1_000_000;
                    let t_plus = t_ms.saturating_add(rtt_ms);
                    let diff = t_plus.abs_diff(self.cubic_k_ms).min(1_000_000);
                    let d3 = (diff as u128).saturating_mul(diff as u128).saturating_mul(diff as u128);
                    let delta_segs = ((d3.saturating_mul(4)) / 10_000_000_000u128).min(u32::MAX as u128) as u64;
                    let w_cubic_segs = if t_plus >= self.cubic_k_ms {
                        u64::from(self.cubic_w_max).saturating_add(delta_segs)
                    } else {
                        u64::from(self.cubic_w_max).saturating_sub(delta_segs)
                    };
                    let target_bytes = w_cubic_segs.saturating_mul(mss).min(u32::MAX as u64) as u32;
                    if target_bytes > self.cwnd {
                        let gap = u64::from(target_bytes - self.cwnd);
                        let cubic_thresh = (u64::from(self.cwnd).saturating_mul(mss) / gap).min(u64::from(thresh)) as u32;
                        thresh = cubic_thresh.max(2 * self.mss);
                    }
                }
                self.avoidance_bytes = self.avoidance_bytes.saturating_add(acked);
                if self.avoidance_bytes >= thresh {
                    self.avoidance_bytes -= thresh;
                    self.cwnd = self.cwnd.saturating_add(self.mss);
                }
            }
        }
        self.dupacks = 0;
        if fin == 1 {
            match self.state {
                State::FinWait1 => {
                    self.state = State::FinWait2;
                    if self.released {
                        self.time_wait_until = Some(now + FIN_WAIT_2_IDLE);
                    }
                }
                State::Closing => self.enter_time_wait(now),
                State::LastAck => self.end(None),
                _ => {}
            }
        }
    }

    fn measured(&mut self, r: u64) {
        if self.srtt == 0 {
            self.srtt = r.max(1);
            self.rttvar = r / 2;
        } else {
            let diff = self.srtt.abs_diff(r);
            self.rttvar = (3 * self.rttvar + diff) / 4;
            self.srtt = (7 * self.srtt + r) / 8;
        }
        self.rto = (self.srtt + (4 * self.rttvar).max(MS)).clamp(RTO_MIN, RTO_MAX);
    }

    pub fn srtt(&self) -> Option<u64> {
        (self.srtt != 0).then_some(self.srtt)
    }

    pub fn info(&self) -> Info {
        Info {
            state: self.state,
            unacked: self.snd_una.wrapping_sub(self.iss),
            next: self.snd_nxt.wrapping_sub(self.iss),
            highest: self.snd_max.wrapping_sub(self.iss),
            fin: self.fin_sent.map(|f| f.wrapping_sub(self.iss)),
            peer_window: self.snd_wnd,
            cwnd: self.cwnd,
            ssthresh: self.ssthresh,
            undone: self.undone,
            rto: self.rto,
            srtt: self.srtt,
            retries: self.retries,
            queued: self.send.len as u32,
            readable: self.receive.len as u32,
        }
    }

    fn enter_time_wait(&mut self, now: u64) {
        self.state = State::TimeWait;
        self.retransmit_at = None;
        self.time_wait_until = Some(now + TIME_WAIT);
    }

    fn take_data(&mut self, now: u64, s: &Segment<'_>) {
        if !matches!(self.state, State::Established | State::FinWait1 | State::FinWait2) {
            return;
        }
        let mut seq = s.header.seq.wrapping_add(s.has(SYN) as u32);
        let mut data = s.data;
        if !data.is_empty() {
            self.ack_due = true;
        }
        if !data.is_empty() && before_eq(seq.wrapping_add(data.len() as u32), self.rcv_nxt) {
            self.dsack = Some((seq, seq.wrapping_add(data.len() as u32)));
        }
        if before(seq, self.rcv_nxt) {
            let skip = (self.rcv_nxt.wrapping_sub(seq) as usize).min(data.len());
            data = &data[skip..];
            seq = seq.wrapping_add(skip as u32);
        }
        if self.state == State::FinWait2 && self.released && !data.is_empty() {
            self.time_wait_until = Some(now + FIN_WAIT_2_IDLE);
        }
        if seq == self.rcv_nxt {
            let n = self.receive.push(data);
            self.rcv_nxt = self.rcv_nxt.wrapping_add(n as u32);
            self.fill_holes();
            if n == data.len() && s.has(FIN) {
                self.fin_at = Some(seq.wrapping_add(n as u32));
            }
        } else if !data.is_empty() {
            let at = seq.wrapping_sub(self.rcv_nxt) as usize;
            let n = self.receive.write_beyond(at, data);
            if n > 0 {
                self.hold(seq, seq.wrapping_add(n as u32));
            }
            if n == data.len() && s.has(FIN) {
                self.fin_at = Some(seq.wrapping_add(n as u32));
            }
        } else if s.has(FIN) {
            self.fin_at = Some(seq);
        }
        if self.fin_at == Some(self.rcv_nxt) {
            self.fin_at = None;
            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
            self.ack_due = true;
            match self.state {
                State::Established => self.state = State::CloseWait,
                State::FinWait1 => self.state = State::Closing,
                State::FinWait2 => self.enter_time_wait(now),
                _ => {}
            }
        }
    }

    fn hold(&mut self, mut start: u32, mut end: u32) {
        let mut kept = [(0u32, 0u32); HOLES];
        let mut k = 0;
        for &(s, e) in &self.holes[..self.holes_len] {
            if before_eq(s, end) && before_eq(start, e) {
                if before(s, start) {
                    start = s;
                }
                if before(end, e) {
                    end = e;
                }
            } else {
                kept[k] = (s, e);
                k += 1;
            }
            if k == HOLES {
                let far = (0..k).max_by_key(|&j| kept[j].0.wrapping_sub(self.rcv_nxt)).unwrap_or(0);
                kept.copy_within(far + 1..k, far);
                k -= 1;
            }
        }
        self.holes[0] = (start, end);
        self.holes[1..=k].copy_from_slice(&kept[..k]);
        self.holes_len = k + 1;
    }

    fn fill_holes(&mut self) {
        loop {
            let Some(i) = self.holes[..self.holes_len].iter().position(|&(s, _)| before_eq(s, self.rcv_nxt)) else {
                return;
            };
            let (_, e) = self.holes[i];
            if before(self.rcv_nxt, e) {
                let n = e.wrapping_sub(self.rcv_nxt);
                self.receive.len += n as usize;
                self.rcv_nxt = e;
            }
            self.holes.copy_within(i + 1..self.holes_len, i);
            self.holes_len -= 1;
        }
    }
}

#[cfg(test)]
mod keepalive_tests {
    use super::*;

    #[test]
    fn keepalive_probes_idle_peer_and_times_out_silent_peer() {
        let ends_c = Endpoints::v4(Ipv4([10, 0, 0, 1]), 1000, Ipv4([10, 0, 0, 2]), 80);
        let ends_s = Endpoints::v4(Ipv4([10, 0, 0, 2]), 80, Ipv4([10, 0, 0, 1]), 1000);
        let mut c = Connection::connect(ends_c, 1000, 1, 1500, Buffers { send: [0u8; 2048], receive: [0u8; 2048] });
        let mut buf = [0u8; 2048];
        let n = c.poll(0, &mut buf).unwrap();
        let syn = tcp::parse_ip(&buf[..n], ends_c.local, ends_c.remote).unwrap();
        let mut s = Connection::accept(ends_s, &syn, 2000, 2, 1500, Buffers { send: [0u8; 2048], receive: [0u8; 2048] });
        let n = s.poll(1, &mut buf).unwrap();
        let synack = tcp::parse_ip(&buf[..n], ends_s.local, ends_s.remote).unwrap();
        c.on_segment(2, &synack);
        let n = c.poll(2, &mut buf).unwrap();
        let ack = tcp::parse_ip(&buf[..n], ends_c.local, ends_c.remote).unwrap();
        s.on_segment(3, &ack);
        assert_eq!(c.state(), State::Established);
        assert_eq!(s.state(), State::Established);

        c.set_keepalive(10 * SECOND, 2 * SECOND, 2, 3);
        assert_eq!(c.deadline(), Some(3 + 10 * SECOND));

        let t1 = 3 + 10 * SECOND;
        c.on_time(t1);
        let n = c.poll(t1, &mut buf).expect("keepalive probe 1 emitted");
        let p1 = tcp::parse_ip(&buf[..n], ends_c.local, ends_c.remote).unwrap();
        assert!(p1.has(ACK) && p1.data.is_empty());
        s.on_segment(t1 + 1, &p1);
        let n = s.poll(t1 + 1, &mut buf).expect("peer ACK to keepalive");
        let reply = tcp::parse_ip(&buf[..n], ends_s.local, ends_s.remote).unwrap();
        c.on_segment(t1 + 2, &reply);
        assert_eq!(c.state(), State::Established);
        assert_eq!(c.deadline(), Some(t1 + 2 + 10 * SECOND));

        let mut t = t1 + 2 + 10 * SECOND;
        c.on_time(t);
        assert!(c.poll(t, &mut buf).is_some());
        t += 2 * SECOND;
        c.on_time(t);
        assert!(c.poll(t, &mut buf).is_some());
        t += 2 * SECOND;
        c.on_time(t);
        assert_eq!(c.state(), State::Closed);
        assert_eq!(c.error(), Some(Error::TimedOut));
    }

    #[test]
    fn dst_seeded_loss_reorder_dup_tcp() {
        extern crate alloc;
        use alloc::vec::Vec;

        struct Rng(u64);
        impl Rng {
            fn next(&mut self) -> u64 {
                self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                self.0
            }
            fn below(&mut self, n: u64) -> u64 {
                self.next() % n
            }
        }

        for seed in 0x511C_A100u64..0x511C_A120u64 {
            let mut rng = Rng(seed);
            let ends_c = Endpoints::v4(Ipv4([10, 0, 0, 1]), 4000, Ipv4([10, 0, 0, 2]), 80);
            let ends_s = Endpoints::v4(Ipv4([10, 0, 0, 2]), 80, Ipv4([10, 0, 0, 1]), 4000);
            let mut c = Connection::connect(ends_c, 10_000 + seed as u32, 0, 1500, Buffers { send: [0u8; 8192], receive: [0u8; 8192] });
            let mut s: Option<Connection<[u8; 8192]>> = None;

            let payload_len = 8192usize;
            let c_send: Vec<u8> = (0..payload_len).map(|i| (i as u8).wrapping_mul(13).wrapping_add(seed as u8)).collect();
            let s_send: Vec<u8> = (0..payload_len).map(|i| (i as u8).wrapping_mul(29).wrapping_add(seed as u8)).collect();
            let (mut c_off, mut s_off) = (0usize, 0usize);
            let (mut c_got, mut s_got) = (Vec::with_capacity(payload_len), Vec::with_capacity(payload_len));

            let mut wire: Vec<(u64, bool, Vec<u8>)> = Vec::new();
            let mut buf = [0u8; 2048];
            let mut now = 0u64;

            for _step in 0..8000 {
                while let Some(n) = c.poll(now, &mut buf) {
                    if rng.below(100) >= 15 {
                        let delay = 1_000_000 + rng.below(25_000_000);
                        wire.push((now + delay, true, buf[..n].to_vec()));
                        if rng.below(100) < 10 {
                            wire.push((now + delay + rng.below(10_000_000), true, buf[..n].to_vec()));
                        }
                    }
                }
                if let Some(sv) = s.as_mut() {
                    while let Some(n) = sv.poll(now, &mut buf) {
                        if rng.below(100) >= 15 {
                            let delay = 1_000_000 + rng.below(25_000_000);
                            wire.push((now + delay, false, buf[..n].to_vec()));
                            if rng.below(100) < 10 {
                                wire.push((now + delay + rng.below(10_000_000), false, buf[..n].to_vec()));
                            }
                        }
                    }
                }

                if c.state() == State::Established && c_off < c_send.len() {
                    let chunk = (c_send.len() - c_off).min(512);
                    c_off += c.send(&c_send[c_off..c_off + chunk]);
                }
                if let Some(sv) = s.as_mut()
                    && sv.state() == State::Established
                    && s_off < s_send.len()
                {
                    let chunk = (s_send.len() - s_off).min(512);
                    s_off += sv.send(&s_send[s_off..s_off + chunk]);
                }

                let mut tmp = [0u8; 1024];
                loop {
                    let n = c.recv(&mut tmp);
                    if n == 0 {
                        break;
                    }
                    c_got.extend_from_slice(&tmp[..n]);
                }
                if let Some(sv) = s.as_mut() {
                    loop {
                        let n = sv.recv(&mut tmp);
                        if n == 0 {
                            break;
                        }
                        s_got.extend_from_slice(&tmp[..n]);
                    }
                }
                if c_got.len() == payload_len && s_got.len() == payload_len {
                    break;
                }

                let next_pkt = wire.iter().map(|p| p.0).min();
                let next_c = c.deadline();
                let next_s = s.as_ref().and_then(|sv| sv.deadline());
                let next_t = [next_pkt, next_c, next_s].into_iter().flatten().min().unwrap_or(now + 10_000_000);
                now = next_t.max(now + 1);

                let mut i = 0;
                while i < wire.len() {
                    if wire[i].0 <= now {
                        let (_, to_server, pkt) = wire.swap_remove(i);
                        if to_server {
                            if let Ok(seg) = tcp::parse_ip(&pkt, ends_c.local, ends_c.remote) {
                                if s.is_none() && seg.has(SYN) {
                                    s = Some(Connection::accept(
                                        ends_s,
                                        &seg,
                                        20_000 + seed as u32,
                                        now as u32,
                                        1500,
                                        Buffers { send: [0u8; 8192], receive: [0u8; 8192] },
                                    ));
                                } else if let Some(sv) = s.as_mut() {
                                    sv.on_segment(now, &seg);
                                }
                            }
                        } else if let Ok(seg) = tcp::parse_ip(&pkt, ends_s.local, ends_s.remote) {
                            c.on_segment(now, &seg);
                        }
                    } else {
                        i += 1;
                    }
                }
                c.on_time(now);
                if let Some(sv) = s.as_mut() {
                    sv.on_time(now);
                }
            }
            assert_eq!(s_got, c_send, "seed {seed:#x}: server received wrong bytes");
            assert_eq!(c_got, s_send, "seed {seed:#x}: client received wrong bytes");
        }
    }

    #[test]
    fn slow_start_cwnd_saturates_near_u32_max() {
        let ends_c = Endpoints::v4(Ipv4([10, 0, 0, 1]), 1000, Ipv4([10, 0, 0, 2]), 80);
        let ends_s = Endpoints::v4(Ipv4([10, 0, 0, 2]), 80, Ipv4([10, 0, 0, 1]), 1000);
        let mut c = Connection::connect(ends_c, 1000, 1, 1500, Buffers { send: [0u8; 2048], receive: [0u8; 2048] });
        let mut buf = [0u8; 2048];
        let n = c.poll(0, &mut buf).unwrap();
        let syn = tcp::parse_ip(&buf[..n], ends_c.local, ends_c.remote).unwrap();
        let mut s = Connection::accept(ends_s, &syn, 2000, 2, 1500, Buffers { send: [0u8; 2048], receive: [0u8; 2048] });
        let n = s.poll(1, &mut buf).unwrap();
        let synack = tcp::parse_ip(&buf[..n], ends_s.local, ends_s.remote).unwrap();
        c.on_segment(2, &synack);
        let n = c.poll(2, &mut buf).unwrap();
        let ack = tcp::parse_ip(&buf[..n], ends_c.local, ends_c.remote).unwrap();
        s.on_segment(3, &ack);

        c.cwnd = u32::MAX - 10;
        assert_eq!(c.ssthresh, u32::MAX);
        assert_eq!(c.send(&[0x55; 100]), 100);
        let n = c.poll(10, &mut buf).unwrap();
        let data_seg = tcp::parse_ip(&buf[..n], ends_c.local, ends_c.remote).unwrap();
        s.on_segment(11, &data_seg);
        let n = s.poll(11, &mut buf).unwrap();
        let data_ack = tcp::parse_ip(&buf[..n], ends_s.local, ends_s.remote).unwrap();
        c.on_segment(12, &data_ack);
        assert_eq!(c.info().cwnd, u32::MAX);
    }

    #[test]
    fn empty_fin_ack_does_not_count_as_duplicate_ack() {
        let ends_c = Endpoints::v4(Ipv4([10, 0, 0, 1]), 1000, Ipv4([10, 0, 0, 2]), 80);
        let ends_s = Endpoints::v4(Ipv4([10, 0, 0, 2]), 80, Ipv4([10, 0, 0, 1]), 1000);
        let mut c = Connection::connect(ends_c, 1000, 1, 1500, Buffers { send: [0u8; 2048], receive: [0u8; 2048] });
        let mut buf = [0u8; 2048];
        let n = c.poll(0, &mut buf).unwrap();
        let syn = tcp::parse_ip(&buf[..n], ends_c.local, ends_c.remote).unwrap();
        let mut s = Connection::accept(ends_s, &syn, 2000, 2, 1500, Buffers { send: [0u8; 2048], receive: [0u8; 2048] });
        let n = s.poll(1, &mut buf).unwrap();
        let synack = tcp::parse_ip(&buf[..n], ends_s.local, ends_s.remote).unwrap();
        c.on_segment(2, &synack);
        let n = c.poll(2, &mut buf).unwrap();
        let ack = tcp::parse_ip(&buf[..n], ends_c.local, ends_c.remote).unwrap();
        s.on_segment(3, &ack);

        c.sack = false;
        assert_eq!(c.send(&[0xAA; 64]), 64);
        assert!(c.poll(10, &mut buf).is_some());
        assert!(c.snd_max != c.snd_una);

        s.close();
        let n = s.poll(11, &mut buf).unwrap();
        let fin_ack = tcp::parse_ip(&buf[..n], ends_s.local, ends_s.remote).unwrap();
        assert!(fin_ack.has(FIN) && fin_ack.has(ACK) && fin_ack.data.is_empty());
        c.on_segment(12, &fin_ack);
        assert_eq!(c.dupacks, 0, "empty FIN|ACK must not increment dupacks");
    }

    #[test]
    fn cubic_ecn_and_nagle_behaviour() {
        assert_eq!(icbrt(0), 0);
        assert_eq!(icbrt(27), 3);
        assert_eq!(icbrt(1_000_000_000), 1000);

        let ends_c = Endpoints::v4(Ipv4([10, 0, 0, 1]), 1001, Ipv4([10, 0, 0, 2]), 443);
        let ends_s = Endpoints::v4(Ipv4([10, 0, 0, 2]), 443, Ipv4([10, 0, 0, 1]), 1001);
        let mut c = Connection::connect(ends_c, 1000, 1, 1500, Buffers { send: [0u8; 32768], receive: [0u8; 32768] });
        let mut buf = [0u8; 2048];
        let n = c.poll(0, &mut buf).unwrap();
        let syn = tcp::parse_ip(&buf[..n], ends_c.local, ends_c.remote).unwrap();
        let mut s = Connection::accept(ends_s, &syn, 2000, 2, 1500, Buffers { send: [0u8; 32768], receive: [0u8; 32768] });
        let n = s.poll(1, &mut buf).unwrap();
        let synack = tcp::parse_ip(&buf[..n], ends_s.local, ends_s.remote).unwrap();
        c.on_segment(2, &synack);
        let n = c.poll(2, &mut buf).unwrap();
        let ack = tcp::parse_ip(&buf[..n], ends_c.local, ends_c.remote).unwrap();
        s.on_segment(3, &ack);

        c.set_nodelay(false);
        assert!(!c.nodelay());
        assert_eq!(c.send(b"hi"), 2);
        let n = c.poll(10, &mut buf).unwrap();
        let seg1 = tcp::parse_ip(&buf[..n], ends_c.local, ends_c.remote).unwrap();
        s.on_segment(10, &seg1);
        assert_eq!(c.send(b"!!"), 2);
        assert!(c.poll(11, &mut buf).is_none(), "Nagle must hold sub-MSS write while unacked data is in flight");
        c.set_nodelay(true);
        assert!(c.poll(12, &mut buf).is_some(), "TCP_NODELAY must emit queued sub-MSS write immediately");

        c.set_ecn(true);
        assert!(c.ecn());
        c.ssthresh = 10 * c.mss;
        c.cwnd = 20 * c.mss;
        let _ = c.send(&[0x42; 16384]);
        while c.poll(20, &mut buf).is_some() {}
        let before_cwnd = c.info().cwnd;
        let ece_hdr = Header { src_port: 443, dst_port: 1001, seq: s.sent_to(), ack: c.snd_una, flags: ACK | ECE, window: 32768 };
        let ece_seg = Segment { header: ece_hdr, options: Options { timestamps: Some((c.ts_recent, 0)), ..Options::default() }, data: &[] };
        c.on_segment(30, &ece_seg);
        assert!(c.info().cwnd < before_cwnd, "ECE must reduce cwnd");
        assert!(c.cwr_pending, "ECE must arm CWR flag");
    }
}
