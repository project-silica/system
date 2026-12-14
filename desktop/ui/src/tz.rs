//! `#![no_std]` IANA timezone resolution and civil calendar formatting.
//!
//! Backed by real RFC 8536 TZif transition tables compiled at build/host time by
//! `os/host-tools/src/tzgen.rs` into the internal `tzdata` table.

use alloc::format;
use alloc::string::String;

pub use crate::tzdata::{TzTransition, TzZone, ZONES};

/// Resolved local wall-clock date and time for a timezone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalDateTime {
    pub year: i32,
    pub month: u8,
    pub day: u8,
    /// `0` = Sunday, `1` = Monday, ..., `6` = Saturday.
    pub weekday: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub offset_secs: i32,
    pub is_dst: bool,
    pub abbr: &'static str,
}

/// Find a compiled IANA [`TzZone`] by ID (falls back to `"UTC"` if unknown).
pub fn find_zone(id: &str) -> &'static TzZone {
    ZONES.iter().find(|z| z.id == id).or_else(|| ZONES.first()).expect("ZONES includes UTC")
}

/// Resolve `(offset_secs, is_dst, abbr)` at `utc_unix_secs` in `tz_id`.
pub fn zone_offset_at(utc_unix_secs: i64, tz_id: &str) -> (i32, bool, &'static str) {
    let z = find_zone(tz_id);
    // Binary search for the last transition with `at_utc <= utc_unix_secs`.
    let idx = z.transitions.partition_point(|tr| tr.at_utc <= utc_unix_secs);
    if idx == 0 {
        (z.initial_offset, z.initial_dst, z.initial_abbr)
    } else {
        let tr = &z.transitions[idx - 1];
        (tr.offset_secs, tr.is_dst, tr.abbr)
    }
}

/// Howard Hinnant's civil-from-days algorithm (exact proleptic Gregorian calendar, `#![no_std]`).
fn civil_from_days(z: i64) -> (i32, u8, u8) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + i64::from(m <= 2)) as i32;
    (year, m as u8, d as u8)
}

/// Resolve `utc_unix_secs` into local civil [`LocalDateTime`] in `tz_id`.
pub fn resolve_local_time(utc_unix_secs: i64, tz_id: &str) -> LocalDateTime {
    let (offset_secs, is_dst, abbr) = zone_offset_at(utc_unix_secs, tz_id);
    let local_secs = utc_unix_secs.saturating_add(i64::from(offset_secs));
    let days = local_secs.div_euclid(86_400);
    let secs_of_day = local_secs.rem_euclid(86_400) as u32;
    let (year, month, day) = civil_from_days(days);
    // 1970-01-01 was Thursday (weekday = 4).
    let weekday = (days + 4).rem_euclid(7) as u8;
    let hour = (secs_of_day / 3600) as u8;
    let minute = ((secs_of_day % 3600) / 60) as u8;
    let second = (secs_of_day % 60) as u8;
    LocalDateTime { year, month, day, weekday, hour, minute, second, offset_secs, is_dst, abbr }
}

const WEEKDAYS: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
const WEEKDAYS_SHORT: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] =
    ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
const MONTHS_SHORT: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

impl LocalDateTime {
    /// Format `"HH:MM"` (24-hour).
    pub fn format_hm(&self) -> String {
        format!("{:02}:{:02}", self.hour, self.minute)
    }

    /// Format `"Mon, Dec 14"`.
    pub fn format_date_short(&self) -> String {
        let wd = WEEKDAYS_SHORT[usize::from(self.weekday % 7)];
        let mo = MONTHS_SHORT[usize::from(self.month.saturating_sub(1).min(11))];
        format!("{wd}, {mo} {}", self.day)
    }

    /// Format `"Monday, December 14"`.
    pub fn format_date_long(&self) -> String {
        let wd = WEEKDAYS[usize::from(self.weekday % 7)];
        let mo = MONTHS[usize::from(self.month.saturating_sub(1).min(11))];
        format!("{wd}, {mo} {}", self.day)
    }

    /// Short month name (`"Dec"`).
    pub fn month_short(&self) -> &'static str {
        MONTHS_SHORT[usize::from(self.month.saturating_sub(1).min(11))]
    }

    /// Number of seconds until the next minute boundary (`1..=60`), used by the
    /// Dock clock to arm a single exact minute-boundary wakeup (0 idle wakeups).
    pub const fn secs_until_next_minute(&self) -> u64 {
        60 - (self.second as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iana_timezones_resolve_standard_and_dst_accurately() {
        // 2026-01-15T12:00:00Z = 1768478400 (Northern winter -> EST -5, GMT 0, JST +9, ART -3)
        let winter = 1_768_478_400i64;
        let utc = resolve_local_time(winter, "UTC");
        assert_eq!((utc.year, utc.month, utc.day, utc.hour, utc.minute), (2026, 1, 15, 12, 0));

        let nyc_w = resolve_local_time(winter, "America/New_York");
        assert_eq!((nyc_w.hour, nyc_w.offset_secs, nyc_w.is_dst, nyc_w.abbr), (7, -18_000, false, "EST"));

        let lon_w = resolve_local_time(winter, "Europe/London");
        assert_eq!((lon_w.hour, lon_w.offset_secs, lon_w.is_dst), (12, 0, false));

        let tok = resolve_local_time(winter, "Asia/Tokyo");
        assert_eq!((tok.hour, tok.offset_secs, tok.is_dst, tok.abbr), (21, 32_400, false, "JST"));

        let ba = resolve_local_time(winter, "America/Argentina/Buenos_Aires");
        assert_eq!((ba.hour, ba.offset_secs), (9, -10_800));

        // 2026-07-15T12:00:00Z = 1784116800 (Northern summer -> EDT -4, BST +1)
        let summer = 1_784_116_800i64;
        let nyc_s = resolve_local_time(summer, "America/New_York");
        assert_eq!((nyc_s.hour, nyc_s.offset_secs, nyc_s.is_dst, nyc_s.abbr), (8, -14_400, true, "EDT"));

        let lon_s = resolve_local_time(summer, "Europe/London");
        assert_eq!((lon_s.hour, lon_s.offset_secs, lon_s.is_dst, lon_s.abbr), (13, 3_600, true, "BST"));
    }
}
