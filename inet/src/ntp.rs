use crate::Malformed;

pub const EF_UNIQUE_ID: u16 = 0x0104;
pub const EF_COOKIE: u16 = 0x0204;
pub const EF_COOKIE_PLACEHOLDER: u16 = 0x0304;
pub const EF_AUTHENTICATOR: u16 = 0x0404;

#[derive(Clone, PartialEq, Eq)]
pub struct NtsSession {
    pub c2s: [u8; 32],
    pub s2c: [u8; 32],
    pub cookie: [u8; 32],
    pub counter: u64,
}

impl core::fmt::Debug for NtsSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NtsSession")
            .field("c2s", &"[redacted]")
            .field("s2c", &"[redacted]")
            .field("cookie", &"[redacted]")
            .field("counter", &self.counter)
            .finish()
    }
}

impl Drop for NtsSession {
    fn drop(&mut self) {
        silica_crypto::wipe(&mut self.c2s);
        silica_crypto::wipe(&mut self.s2c);
        silica_crypto::wipe(&mut self.cookie);
    }
}

fn write_ef(out: &mut [u8], pos: &mut usize, field_type: u16, body: &[u8]) -> Option<()> {
    let total = 4usize.checked_add(body.len())?;
    let padded = (total + 3) & !3;
    let slice = out.get_mut(*pos..(*pos).checked_add(padded)?)?;
    slice[0..2].copy_from_slice(&field_type.to_be_bytes());
    slice[2..4].copy_from_slice(&u16::try_from(padded).ok()?.to_be_bytes());
    slice[4..4 + body.len()].copy_from_slice(body);
    slice[4 + body.len()..padded].fill(0);
    *pos += padded;
    Some(())
}

pub fn nts_request(out: &mut [u8], transmit: u64, unique_id: &[u8; 32], nts: &mut NtsSession) -> Option<usize> {
    if out.len() < LEN + 4 + 32 + 4 + 32 + 4 + 4 + 12 + 16 {
        return None;
    }
    let nonce_val = nts.counter;
    let next = nts.counter.checked_add(1)?;
    let mut hdr = [0u8; LEN];
    request(&mut hdr, transmit);
    out[..LEN].copy_from_slice(&hdr);
    let mut pos = LEN;
    write_ef(out, &mut pos, EF_UNIQUE_ID, unique_id)?;
    write_ef(out, &mut pos, EF_COOKIE, &nts.cookie)?;
    let ad_len = pos;
    nts.counter = next;
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&nonce_val.to_le_bytes());
    let mut tag_buf = [0u8; 16];
    silica_crypto::aead::seal(&nts.c2s, &nonce, &out[..ad_len], &mut tag_buf);
    let mut auth = [0u8; 32];
    auth[0..2].copy_from_slice(&12u16.to_be_bytes());
    auth[2..4].copy_from_slice(&16u16.to_be_bytes());
    auth[4..16].copy_from_slice(&nonce);
    auth[16..32].copy_from_slice(&tag_buf);
    write_ef(out, &mut pos, EF_AUTHENTICATOR, &auth)?;
    Some(pos)
}

pub fn nts_reply(out: &mut [u8], reply_hdr: &[u8; LEN], unique_id: &[u8; 32], s2c: &[u8; 32], nonce_val: u64) -> Option<usize> {
    if out.len() < LEN + 4 + 32 + 4 + 32 {
        return None;
    }
    out[..LEN].copy_from_slice(reply_hdr);
    let mut pos = LEN;
    write_ef(out, &mut pos, EF_UNIQUE_ID, unique_id)?;
    let ad_len = pos;
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&nonce_val.to_le_bytes());
    let mut tag_buf = [0u8; 16];
    silica_crypto::aead::seal(s2c, &nonce, &out[..ad_len], &mut tag_buf);
    let mut auth = [0u8; 32];
    auth[0..2].copy_from_slice(&12u16.to_be_bytes());
    auth[2..4].copy_from_slice(&16u16.to_be_bytes());
    auth[4..16].copy_from_slice(&nonce);
    auth[16..32].copy_from_slice(&tag_buf);
    write_ef(out, &mut pos, EF_AUTHENTICATOR, &auth)?;
    Some(pos)
}

const MAX_NTS_CT: usize = 512;

pub fn nts_verify_reply(pkt: &[u8], expected_unique_id: &[u8; 32], s2c: &[u8; 32]) -> Result<Reply, Malformed> {
    if pkt.len() < LEN {
        return Err(Malformed::Truncated);
    }
    let mut pos = LEN;
    let mut saw_uid = false;
    let mut authed = false;
    while pos < pkt.len() {
        if authed {
            return Err(Malformed::BadHeader);
        }
        if pos + 4 > pkt.len() {
            return Err(Malformed::Truncated);
        }
        let ftype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let flen = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]) as usize;
        if flen < 4 || !flen.is_multiple_of(4) || pos + flen > pkt.len() {
            return Err(Malformed::BadHeader);
        }
        let body = &pkt[pos + 4..pos + flen];
        match ftype {
            EF_UNIQUE_ID => {
                if saw_uid || body.len() != 32 || !silica_crypto::equal(body, expected_unique_id) {
                    return Err(Malformed::BadHeader);
                }
                saw_uid = true;
            }
            EF_AUTHENTICATOR => {
                if !saw_uid || body.len() < 4 {
                    return Err(Malformed::BadHeader);
                }
                let nlen = u16::from_be_bytes([body[0], body[1]]) as usize;
                let clen = u16::from_be_bytes([body[2], body[3]]) as usize;
                if nlen != 12 || !(16..=MAX_NTS_CT).contains(&clen) || 4 + nlen + clen > body.len() {
                    return Err(Malformed::BadHeader);
                }
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&body[4..16]);
                let mut ct = [0u8; MAX_NTS_CT];
                ct[..clen].copy_from_slice(&body[16..16 + clen]);
                let open_res = silica_crypto::aead::open(s2c, &nonce, &pkt[..pos], &mut ct[..clen]);
                silica_crypto::wipe(&mut ct[..clen]);
                if open_res.is_err() {
                    return Err(Malformed::BadHeader);
                }
                authed = true;
            }
            _ => {}
        }
        pos += flen;
    }
    if !saw_uid || !authed {
        return Err(Malformed::BadHeader);
    }
    parse(&pkt[..LEN])
}

pub const PORT: u16 = 123;
pub const LEN: usize = 48;
const UNIX_EPOCH: u64 = 2_208_988_800;
const NS: u64 = 1_000_000_000;

pub fn from_unix_ns(ns: u64) -> u64 {
    let secs = (ns / NS + UNIX_EPOCH) & 0xFFFF_FFFF;
    let frac = ((ns % NS) << 32) / NS;
    secs << 32 | frac
}

pub fn to_unix_ns(t: u64) -> Option<u64> {
    if t == 0 {
        return None;
    }
    let mut secs = t >> 32;
    if secs < 1 << 31 {
        secs += 1 << 32;
    }
    let frac = ((t & 0xFFFF_FFFF) * NS) >> 32;
    Some(secs.checked_sub(UNIX_EPOCH)? * NS + frac)
}

pub fn request(out: &mut [u8; LEN], transmit: u64) {
    out.fill(0);
    out[0] = 4 << 3 | 3;
    out[40..48].copy_from_slice(&transmit.to_be_bytes());
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    pub stratum: u8,
    pub originate: u64,
    pub receive: u64,
    pub transmit: u64,
}

fn be64(p: &[u8], at: usize) -> u64 {
    u64::from_be_bytes([p[at], p[at + 1], p[at + 2], p[at + 3], p[at + 4], p[at + 5], p[at + 6], p[at + 7]])
}

pub fn parse(p: &[u8]) -> Result<Reply, Malformed> {
    if p.len() < LEN {
        return Err(Malformed::Truncated);
    }
    let (leap, version, mode) = (p[0] >> 6, (p[0] >> 3) & 7, p[0] & 7);
    let stratum = p[1];
    if mode != 4 || !(3..=4).contains(&version) || leap == 3 || !(1..=15).contains(&stratum) {
        return Err(Malformed::BadHeader);
    }
    let r = Reply { stratum, originate: be64(p, 24), receive: be64(p, 32), transmit: be64(p, 40) };
    if r.originate == 0 || r.receive == 0 || r.transmit == 0 {
        return Err(Malformed::BadHeader);
    }
    Ok(r)
}

pub fn offset(t1: u64, t2: u64, t3: u64, t4: u64) -> Option<(i64, i64)> {
    if t3 < t2 || t4 < t1 {
        return None;
    }
    let d = |a: u64, b: u64| a as i128 - b as i128;
    let offset = (d(t2, t1) + d(t3, t4)) / 2;
    let delay = d(t4, t1) - d(t3, t2);
    if delay < 0 {
        return None;
    }
    Some((i64::try_from(offset).ok()?, i64::try_from(delay).ok()?))
}

pub const DELAY_MOST: i64 = 1_000_000_000;
pub const STEP_MOST: u64 = 1000 * NS;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    Impossible,
    Slow(i64),
    Step(i64),
    Unconfirmed(i64),
}

pub fn judge(t1: u64, t2: u64, t3: u64, t4: u64) -> Result<(i64, i64), Refused> {
    let (shift, delay) = offset(t1, t2, t3, t4).ok_or(Refused::Impossible)?;
    if delay > DELAY_MOST {
        return Err(Refused::Slow(delay));
    }
    if shift.unsigned_abs() > STEP_MOST {
        return Err(Refused::Step(shift));
    }
    Ok((shift, delay))
}

pub const CONFIRM_APART: u64 = NS;

#[derive(Clone, Copy, Debug, Default)]
pub struct Steps {
    pending: Option<(i64, i64, u64, u64)>,
}

impl Steps {
    pub const fn new() -> Steps {
        Steps { pending: None }
    }

    pub fn waiting_on(&self) -> Option<u64> {
        self.pending.map(|p| p.3)
    }

    pub fn judge(&mut self, [t1, t2, t3, t4]: [u64; 4], now: u64, server: u64, alone: bool) -> Result<(i64, i64), Refused> {
        match judge(t1, t2, t3, t4) {
            Err(Refused::Step(shift)) => {
                let delay = offset(t1, t2, t3, t4).map_or(DELAY_MOST, |(_, d)| d);
                if let Some((before, before_delay, at, from)) = self.pending
                    && now.saturating_sub(at) >= CONFIRM_APART
                    && (alone || from != server)
                    && shift.abs_diff(before) <= (before_delay + delay) as u64 + 10_000_000
                {
                    self.pending = None;
                    return Ok((shift, delay));
                }
                self.pending = Some((shift, delay, now, server));
                Err(Refused::Unconfirmed(shift))
            }
            Ok(j) => {
                self.pending = None;
                Ok(j)
            }
            e => e,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wall_time_starts_at_the_unix_epoch() {
        let epoch = UNIX_EPOCH << 32;
        assert_eq!(to_unix_ns(epoch - 1), None);
        assert_eq!(to_unix_ns(epoch), Some(0));
        assert_eq!(to_unix_ns(epoch + (1 << 31)), Some(NS / 2));
    }

    #[test]
    fn timestamps_round_trip_and_wrap_in_2036() {
        let ns = 1_795_483_425_123_456_789;
        let t = from_unix_ns(ns);
        assert!(to_unix_ns(t).unwrap().abs_diff(ns) < 2, "within the fraction's resolution");
        let after = (2_085_978_496 + 10) * NS;
        assert_eq!(from_unix_ns(after) >> 32, 10);
        assert_eq!(to_unix_ns(from_unix_ns(after)), Some(after));
        assert_eq!(to_unix_ns(0), None);
    }

    fn answer(first: u8, stratum: u8) -> [u8; LEN] {
        let mut p = [0u8; LEN];
        p[0] = first;
        p[1] = stratum;
        p[24..32].copy_from_slice(&7u64.to_be_bytes());
        p[32..40].copy_from_slice(&8u64.to_be_bytes());
        p[40..48].copy_from_slice(&9u64.to_be_bytes());
        p
    }

    #[test]
    fn only_a_synchronized_servers_answer_is_read() {
        assert_eq!(parse(&answer(4 << 3 | 4, 2)), Ok(Reply { stratum: 2, originate: 7, receive: 8, transmit: 9 }));
        assert_eq!(parse(&answer(3 << 3 | 4, 1)).map(|r| r.stratum), Ok(1), "version 3");
        assert_eq!(parse(&answer(4 << 3 | 3, 2)), Err(Malformed::BadHeader), "a client's");
        assert_eq!(parse(&answer(3 << 6 | 4 << 3 | 4, 2)), Err(Malformed::BadHeader), "not synchronized");
        assert_eq!(parse(&answer(4 << 3 | 4, 0)), Err(Malformed::BadHeader), "a kiss of death");
        assert_eq!(parse(&answer(4 << 3 | 4, 16)), Err(Malformed::BadHeader), "stratum 16");
        assert_eq!(parse(&answer(4 << 3 | 4, 2)[..47]), Err(Malformed::Truncated));
        let mut p = answer(4 << 3 | 4, 2);
        p[24..32].fill(0);
        assert_eq!(parse(&p), Err(Malformed::BadHeader), "no originate time");
    }

    #[test]
    fn offset_and_delay_are_rfc_5905s() {
        let s = NS;
        let t1 = 100 * s;
        let t2 = t1 + 10 * s + 3_000_000;
        let t3 = t2 + 2_000_000;
        let t4 = t3 - 10 * s + 1_000_000;
        let (o, delay) = offset(t1, t2, t3, t4).unwrap();
        assert_eq!(delay, 4_000_000);
        assert_eq!(o, 10 * s as i64 + 1_000_000, "the asymmetry is half in the offset, as NTP says");
    }

    #[test]
    fn times_that_cannot_be_give_no_offset() {
        let s = NS;
        assert_eq!(offset(100 * s, 50 * s, 49 * s, 101 * s), None, "sent before received");
        assert_eq!(offset(100 * s, 50 * s, 50 * s, 99 * s), None, "answered before asked");
        assert_eq!(offset(100 * s, 50 * s, 60 * s, 101 * s), None, "the server held it longer than the round trip");
        assert_eq!(offset(0, u64::MAX, u64::MAX, 1), None, "an offset past 64 bits");
        assert!(offset(0, 1 << 62, 1 << 62, 1).is_some());
    }

    #[test]
    fn slow_answers_and_large_steps_are_not_believed() {
        let s = NS;
        let t1 = 1_000_000 * s;
        let far = 10 * 365 * 86_400 * s;
        let (t2, t3, t4) = (t1 + far + 2_000_000, t1 + far + 2_000_000, t1 + 4_000_000);
        assert!(matches!(judge(t1, t2, t3, t4), Err(Refused::Step(x)) if x > 0));
        assert!(matches!(judge(t1, t1 - 2000 * s, t1 - 2000 * s, t1 + 1_000_000), Err(Refused::Step(x)) if x < 0));
        assert!(judge(t1, t1 + 999 * s, t1 + 999 * s, t1 + 1_000_000).is_ok());
        assert_eq!(judge(t1, t1 + s, t1 + s, t1 + 1_500_000_000), Err(Refused::Slow(1_500_000_000)));
        assert_eq!(judge(t1, t1 + s, t1 + s - 1, t1 + 1000), Err(Refused::Impossible));
    }

    #[test]
    fn one_answer_never_steps_a_set_clock_and_agreeing_answers_do() {
        let s = NS;
        let far = 10 * 365 * 86_400 * s;
        let at = |t: u64| (t, t + far + 2_000_000, t + far + 2_000_000, t + 4_000_000);
        let mut steps = Steps::new();
        let (t1, t2, t3, t4) = at(1_000_000 * s);
        assert!(
            matches!(steps.judge([t1, t2, t3, t4], 10 * s, 1, true), Err(Refused::Unconfirmed(x)) if x > 0),
            "a lone answer ten years out"
        );
        assert!(steps.judge([t1, t2, t3, t4], 10 * s + 1, 1, true).is_err(), "too soon after the first");
        let (u1, u2, u3, u4) = (1_000_005 * s, 1_000_005 * s + far + 60 * s, 1_000_005 * s + far + 60 * s, 1_000_005 * s + 4_000_000);
        assert!(steps.judge([u1, u2, u3, u4], 15 * s, 1, true).is_err(), "an answer a minute away from the last");
        let (v1, v2, v3, v4) = at(1_000_020 * s);
        assert!(matches!(steps.judge([v1, v2, v3, v4], 30 * s, 1, true), Err(Refused::Unconfirmed(_))));
        let (w1, w2, w3, w4) = at(1_000_022 * s);
        assert!(matches!(steps.judge([w1, w2, w3, w4], 32 * s, 1, true), Ok((x, _)) if x > 0), "agreeing answers correct a wrong clock");
        assert!(steps.judge([t1, t1 + 999 * s, t1 + 999 * s, t1 + 1_000_000], 40 * s, 1, true).is_ok());
    }

    #[test]
    fn one_answer_never_sets_an_unset_clock() {
        let s = NS;
        let years = 50 * 365 * 86_400 * s;
        let (t1, t4) = (5 * s, 5 * s + 2_000_000);
        let mut steps = Steps::new();
        assert!(
            matches!(steps.judge([t1, years, years, t4], 5 * s, 1, true), Err(Refused::Unconfirmed(_))),
            "one answer set a clock nothing had set"
        );
        let (u1, u4) = (8 * s, 8 * s + 2_000_000);
        assert!(matches!(steps.judge([u1, years + 3 * s, years + 3 * s, u4], 8 * s, 1, true), Ok((x, _)) if x > 0));
    }

    #[test]
    fn a_step_is_confirmed_by_another_server_where_there_is_one() {
        let s = NS;
        let years = 50 * 365 * 86_400 * s;
        let answer = |at: u64| (at, years + at, years + at, at + 2_000_000);
        let mut steps = Steps::new();
        let (t1, t2, t3, t4) = answer(5 * s);
        assert!(matches!(steps.judge([t1, t2, t3, t4], 5 * s, 1, false), Err(Refused::Unconfirmed(_))));
        assert_eq!(steps.waiting_on(), Some(1));
        let (u1, u2, u3, u4) = answer(8 * s);
        assert!(
            matches!(steps.judge([u1, u2, u3, u4], 8 * s, 1, false), Err(Refused::Unconfirmed(_))),
            "the same server confirmed its own step while another was known"
        );
        let (v1, v2, v3, v4) = answer(11 * s);
        assert!(matches!(steps.judge([v1, v2, v3, v4], 11 * s, 2, false), Ok((x, _)) if x > 0), "another server's agreeing answer");
        let mut alone = Steps::new();
        assert!(alone.judge([t1, t2, t3, t4], 5 * s, 1, true).is_err());
        assert!(alone.judge([u1, u2, u3, u4], 8 * s, 1, true).is_ok());
    }

    #[test]
    fn a_request_is_a_version_4_clients() {
        let mut q = [1u8; LEN];
        request(&mut q, 0x0102_0304_0506_0708);
        assert_eq!(q[0], 0x23);
        assert!(q[1..40].iter().all(|b| *b == 0));
        assert_eq!(&q[40..], &[1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn nts_authenticates_replies_and_rejects_tampering() {
        let mut sess = NtsSession { c2s: [0x11; 32], s2c: [0x22; 32], cookie: [0x33; 32], counter: 1 };
        let uid = [0x44; 32];
        let mut req_buf = [0u8; 256];
        let req_len = nts_request(&mut req_buf, 0xDEAD_BEEF, &uid, &mut sess).unwrap();
        assert!(req_len > LEN);

        let mut hdr = [0u8; LEN];
        hdr[0] = 4 << 3 | 4;
        hdr[1] = 2;
        let t = from_unix_ns(1_800_000_000 * NS);
        hdr[24..32].copy_from_slice(&0xDEAD_BEEFu64.to_be_bytes());
        hdr[32..40].copy_from_slice(&t.to_be_bytes());
        hdr[40..48].copy_from_slice(&t.to_be_bytes());

        let mut rep_buf = [0u8; 256];
        let rep_len = nts_reply(&mut rep_buf, &hdr, &uid, &sess.s2c, 7).unwrap();
        let rep = nts_verify_reply(&rep_buf[..rep_len], &uid, &sess.s2c).unwrap();
        assert_eq!(rep.stratum, 2);
        assert_eq!(rep.originate, 0xDEAD_BEEF);

        let mut tampered = rep_buf;
        tampered[45] ^= 0x01;
        assert_eq!(nts_verify_reply(&tampered[..rep_len], &uid, &sess.s2c), Err(Malformed::BadHeader));

        let wrong_uid = [0x55; 32];
        assert_eq!(nts_verify_reply(&rep_buf[..rep_len], &wrong_uid, &sess.s2c), Err(Malformed::BadHeader));

        assert_eq!(nts_verify_reply(&rep_buf[..rep_len], &uid, &[0x99; 32]), Err(Malformed::BadHeader));

        assert_eq!(nts_verify_reply(&hdr, &uid, &sess.s2c), Err(Malformed::BadHeader));
    }

    #[test]
    fn nts_rejects_post_auth_uid_and_tampered_encrypted_cookie() {
        let s2c = [0x22; 32];
        let uid = [0x44; 32];
        let mut hdr = [0u8; LEN];
        hdr[0] = 4 << 3 | 4;
        hdr[1] = 2;
        let t = from_unix_ns(1_800_000_000 * NS);
        hdr[24..32].copy_from_slice(&0xDEAD_BEEFu64.to_be_bytes());
        hdr[32..40].copy_from_slice(&t.to_be_bytes());
        hdr[40..48].copy_from_slice(&t.to_be_bytes());

        let mut replay = [0u8; 256];
        replay[..LEN].copy_from_slice(&hdr);
        let mut pos = LEN;
        let nonce = [0x07u8; 12];
        let mut tag = [0u8; 16];
        silica_crypto::aead::seal(&s2c, &nonce, &replay[..pos], &mut tag);
        let mut auth = [0u8; 32];
        auth[0..2].copy_from_slice(&12u16.to_be_bytes());
        auth[2..4].copy_from_slice(&16u16.to_be_bytes());
        auth[4..16].copy_from_slice(&nonce);
        auth[16..32].copy_from_slice(&tag);
        write_ef(&mut replay, &mut pos, EF_AUTHENTICATOR, &auth).unwrap();
        write_ef(&mut replay, &mut pos, EF_UNIQUE_ID, &uid).unwrap();
        assert_eq!(nts_verify_reply(&replay[..pos], &uid, &s2c), Err(Malformed::BadHeader));

        let mut trailing = [0u8; 256];
        let mut tpos = nts_reply(&mut trailing, &hdr, &uid, &s2c, 9).unwrap();
        write_ef(&mut trailing, &mut tpos, 0x0504, &[0; 4]).unwrap();
        assert_eq!(nts_verify_reply(&trailing[..tpos], &uid, &s2c), Err(Malformed::BadHeader));

        let mut dup_uid = [0u8; 256];
        dup_uid[..LEN].copy_from_slice(&hdr);
        let mut dpos = LEN;
        write_ef(&mut dup_uid, &mut dpos, EF_UNIQUE_ID, &uid).unwrap();
        write_ef(&mut dup_uid, &mut dpos, EF_UNIQUE_ID, &uid).unwrap();
        let mut dtag = [0u8; 16];
        silica_crypto::aead::seal(&s2c, &nonce, &dup_uid[..dpos], &mut dtag);
        auth[16..32].copy_from_slice(&dtag);
        write_ef(&mut dup_uid, &mut dpos, EF_AUTHENTICATOR, &auth).unwrap();
        assert_eq!(nts_verify_reply(&dup_uid[..dpos], &uid, &s2c), Err(Malformed::BadHeader));

        let mut cookie_rep = [0u8; 256];
        cookie_rep[..LEN].copy_from_slice(&hdr);
        let mut cpos = LEN;
        write_ef(&mut cookie_rep, &mut cpos, EF_UNIQUE_ID, &uid).unwrap();
        let ad_len = cpos;
        let plain_len = 36usize;
        let clen = plain_len + 16;
        let mut sealed = [0u8; 52];
        sealed[..plain_len].fill(0xAB);
        silica_crypto::aead::seal(&s2c, &nonce, &cookie_rep[..ad_len], &mut sealed);
        let mut cauth = [0u8; 4 + 12 + 52];
        cauth[0..2].copy_from_slice(&12u16.to_be_bytes());
        cauth[2..4].copy_from_slice(&(clen as u16).to_be_bytes());
        cauth[4..16].copy_from_slice(&nonce);
        cauth[16..16 + clen].copy_from_slice(&sealed);
        let auth_ef_start = cpos;
        write_ef(&mut cookie_rep, &mut cpos, EF_AUTHENTICATOR, &cauth).unwrap();
        assert!(nts_verify_reply(&cookie_rep[..cpos], &uid, &s2c).is_ok());

        let mut tampered_tail = cookie_rep;
        tampered_tail[auth_ef_start + 4 + 36] ^= 0x01;
        assert_eq!(nts_verify_reply(&tampered_tail[..cpos], &uid, &s2c), Err(Malformed::BadHeader));
        let mut tampered_tag = cookie_rep;
        tampered_tag[auth_ef_start + 4 + 16 + clen - 1] ^= 0x01;
        assert_eq!(nts_verify_reply(&tampered_tag[..cpos], &uid, &s2c), Err(Malformed::BadHeader));
    }

    #[test]
    fn nts_session_debug_redacts_secrets_and_counter_never_wraps() {
        extern crate alloc;
        let mut sess = NtsSession { c2s: [0x11; 32], s2c: [0x22; 32], cookie: [0x33; 32], counter: 7 };
        let dbg = alloc::format!("{sess:?}");
        assert_eq!(dbg, "NtsSession { c2s: \"[redacted]\", s2c: \"[redacted]\", cookie: \"[redacted]\", counter: 7 }");

        sess.counter = u64::MAX;
        let mut req_buf = [0u8; 256];
        assert_eq!(nts_request(&mut req_buf, 1, &[0x44; 32], &mut sess), None);
        assert_eq!(sess.counter, u64::MAX, "counter must not wrap to 0");
    }
}
