//! Pure `#![no_std]` memory pressure policy and revocable `Untyped` lease
//! ledger for `silica.system.Pressure` (BM-4).
//!
//! Kept free of syscalls so scope gating, cross-caller lease isolation,
//! threshold transitions, and reclamation ordering are verified directly on
//! the host with `cargo test`.

use alloc::vec::Vec;
use silica_protocols::system::pressure::{Error, Level};

/// Maximum active pressure subscribers.
pub const MAX_SUBSCRIBERS: usize = 64;
/// Maximum active revocable memory leases across all callers.
pub const MAX_LEASES: usize = 64;
/// Maximum concurrent leases one caller may hold.
pub const MAX_LEASES_PER_CALLER: usize = 8;
/// Smallest revocable lease (64 KiB).
pub const MIN_LEASE_BITS: u8 = 16;
/// Largest single revocable lease (32 MiB).
pub const MAX_LEASE_BITS: u8 = 25;

/// Pure lease record parameterized over the caller's notification/object handles.
pub struct LeaseEntry<N, U> {
    pub id: u64,
    pub caller: u64,
    pub bits: u8,
    pub reclaim_note: N,
    pub untyped: U,
}

/// Pure memory-pressure state machine.
pub struct PressureLedger<N, U> {
    next_id: u64,
    override_level: Option<Level>,
    last_level: Level,
    subscribers: Vec<N>,
    leases: Vec<LeaseEntry<N, U>>,
}

impl<N, U> Default for PressureLedger<N, U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<N, U> PressureLedger<N, U> {
    pub const fn new() -> Self {
        Self { next_id: 1, override_level: None, last_level: Level::Normal, subscribers: Vec::new(), leases: Vec::new() }
    }

    /// Compute pressure level purely from `(free_bytes, total_bytes)`.
    pub fn compute_level(free_bytes: u64, total_bytes: u64) -> Level {
        let total = total_bytes.max(1);
        let pct_free = free_bytes.saturating_mul(100) / total;
        if free_bytes < (16 << 20) || pct_free < 10 {
            Level::Critical
        } else if free_bytes < (48 << 20) || pct_free < 25 {
            Level::Moderate
        } else {
            Level::Normal
        }
    }

    fn rank(l: Level) -> u8 {
        match l {
            Level::Normal => 0,
            Level::Moderate => 1,
            Level::Critical => 2,
            _ => 0,
        }
    }

    /// Effective pressure level: max of observed headroom and any explicit floor.
    pub fn effective_level(&self, free_bytes: u64, total_bytes: u64) -> Level {
        let computed = Self::compute_level(free_bytes, total_bytes);
        match self.override_level {
            Some(ov) if Self::rank(ov) > Self::rank(computed) => ov,
            _ => computed,
        }
    }

    /// Subscribe `note` to level changes, pruning dead notifications via `alive`.
    pub fn subscribe(&mut self, note: N, mut alive: impl FnMut(&N) -> bool) -> Result<(), Error> {
        if self.subscribers.len() >= MAX_SUBSCRIBERS {
            self.subscribers.retain(|n| alive(n));
        }
        if self.subscribers.len() >= MAX_SUBSCRIBERS {
            return Err(Error::NoRoom);
        }
        self.subscribers.try_reserve(1).map_err(|_| Error::NoMemory)?;
        self.subscribers.push(note);
        Ok(())
    }

    /// Record a newly allocated revocable lease after validating caller bounds.
    pub fn validate_lease_request(&mut self, caller: u64, bits: u8) -> Result<(), Error> {
        if !(MIN_LEASE_BITS..=MAX_LEASE_BITS).contains(&bits) {
            return Err(Error::Invalid);
        }
        if self.leases.len() >= MAX_LEASES {
            return Err(Error::NoRoom);
        }
        let caller_count = self.leases.iter().filter(|l| l.caller == caller).count();
        if caller_count >= MAX_LEASES_PER_CALLER {
            return Err(Error::NoRoom);
        }
        self.leases.try_reserve(1).map_err(|_| Error::NoMemory)
    }

    pub fn insert_lease(&mut self, caller: u64, bits: u8, reclaim_note: N, untyped: U) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.leases.push(LeaseEntry { id, caller, bits, reclaim_note, untyped });
        id
    }

    /// Release a lease owned by `caller`. Fails `Invalid` if unknown or owned
    /// by another caller (prevents cross-app revocation).
    pub fn release_lease(&mut self, caller: u64, lease_id: u64) -> Result<LeaseEntry<N, U>, Error> {
        let pos = self.leases.iter().position(|l| l.id == lease_id && l.caller == caller).ok_or(Error::Invalid)?;
        Ok(self.leases.remove(pos))
    }

    /// Remove all leases owned by `caller` (e.g. on app exit).
    pub fn drop_caller_leases(&mut self, caller: u64) {
        self.leases.retain(|l| l.caller != caller);
    }

    /// Only an acquire can append a record during one dispatch. IPC drops
    /// an undeliverable child before returning to the event loop.
    pub fn finish_reply(&mut self, before: usize, outstanding: impl FnOnce(&U) -> bool) {
        if self.leases.len() > before && self.leases.last().is_some_and(|l| !outstanding(&l.untyped)) {
            self.leases.pop();
        }
    }

    /// Update the explicit floor and notify subscribers/reclaim notes if level
    /// changed or escalated.
    pub fn set_override(&mut self, level: Level, free_bytes: u64, total_bytes: u64, signal: impl FnMut(&N) -> bool) -> Level {
        self.override_level = if level == Level::Normal { None } else { Some(level) };
        self.poll(free_bytes, total_bytes, signal)
    }

    /// Re-evaluate pressure; notify subscribers on any level change and signal
    /// lease `reclaim_note`s whenever entering `Moderate` or `Critical`.
    pub fn poll(&mut self, free_bytes: u64, total_bytes: u64, mut signal: impl FnMut(&N) -> bool) -> Level {
        let cur = self.effective_level(free_bytes, total_bytes);
        if cur != self.last_level {
            self.last_level = cur;
            self.subscribers.retain(|n| signal(n));
            if matches!(cur, Level::Moderate | Level::Critical) {
                for l in &self.leases {
                    let _ = signal(&l.reclaim_note);
                }
            }
        }
        cur
    }

    /// Reclaim the oldest lease under critical pressure so its `Untyped`
    /// capability can be revoked and returned to the pool.
    pub fn pop_oldest_lease(&mut self) -> Option<LeaseEntry<N, U>> {
        if self.leases.is_empty() { None } else { Some(self.leases.remove(0)) }
    }

    /// Recheck headroom at dispatch boundaries only while clients care.
    pub fn active(&self) -> bool {
        !self.leases.is_empty() || !self.subscribers.is_empty()
    }

    pub fn lease_count(&self) -> usize {
        self.leases.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::rc::Rc;
    use core::cell::Cell;
    use silica_idl_rt::{Caller, CapList, Capability, Header, Status};
    use silica_protocols::system::pressure;

    #[derive(Clone, Default)]
    struct MockNote(Rc<Cell<u32>>);
    impl MockNote {
        fn hits(&self) -> u32 {
            self.0.get()
        }
    }

    #[derive(Debug, Clone, Copy)]
    struct FakeCap(&'static str);
    impl Capability for FakeCap {
        fn object_type(&self) -> Option<&str> {
            Some(self.0)
        }
    }

    struct DummyPressure;
    impl pressure::Server<FakeCap> for DummyPressure {
        fn level(&mut self) -> Result<pressure::LevelReply, Error> {
            Ok(pressure::LevelReply { level: Level::Normal, free_bytes: 256 << 20, total_bytes: 512 << 20 })
        }
        fn subscribe(&mut self, _: FakeCap) -> Result<pressure::SubscribeReply, Error> {
            Ok(pressure::SubscribeReply {})
        }
        fn acquire_lease(&mut self, _: u8, _: FakeCap) -> Result<pressure::AcquireLeaseReply<FakeCap>, Error> {
            Ok(pressure::AcquireLeaseReply { lease_id: 1, untyped: FakeCap("Untyped") })
        }
        fn release_lease(&mut self, _: u64) -> Result<pressure::ReleaseLeaseReply, Error> {
            Ok(pressure::ReleaseLeaseReply {})
        }
        fn set_level(&mut self, _: Level) -> Result<pressure::SetLevelReply, Error> {
            Ok(pressure::SetLevelReply {})
        }
    }

    #[test]
    fn scope_gating_rejects_unprivileged_lease_and_control() {
        let mut srv = DummyPressure;
        let mut req = [0u8; 64];
        let mut rep = [0u8; 64];

        // Observe-only caller CANNOT acquire_lease.
        let mut caps = CapList::new();
        let n =
            pressure::AcquireLeaseRequest { bits: 20, reclaim_note: FakeCap("Notification") }.encode_message(&mut req, &mut caps).unwrap();
        let mut rc = CapList::new();
        let rn = pressure::dispatch_scoped(&mut srv, Caller(pressure::scope::OBSERVE), &req[..n], caps, &mut rep, &mut rc);
        assert_eq!(Header::decode(&rep[..rn]).unwrap().status, Status::PermissionDenied);

        // Lease-only caller CANNOT call set_level (control).
        let mut caps = CapList::new();
        let n = pressure::SetLevelRequest { level: Level::Critical }.encode_message(&mut req, &mut caps).unwrap();
        let mut rc = CapList::new();
        let rn = pressure::dispatch_scoped(&mut srv, Caller(pressure::scope::LEASE), &req[..n], caps, &mut rep, &mut rc);
        assert_eq!(Header::decode(&rep[..rn]).unwrap().status, Status::PermissionDenied);
    }

    #[test]
    fn failed_reply_and_exit_recover_capacity_without_touching_other_callers() {
        let mut ledger = PressureLedger::new();
        ledger.validate_lease_request(1, 16).unwrap();
        let other = ledger.insert_lease(1, 16, (), 10);
        for _ in 0..MAX_LEASES_PER_CALLER {
            let before = ledger.lease_count();
            ledger.validate_lease_request(2, 16).unwrap();
            ledger.insert_lease(2, 16, (), 11);
            ledger.finish_reply(before, |root| *root != 11);
            assert_eq!(ledger.lease_count(), before);
            ledger.validate_lease_request(2, 16).unwrap();
            ledger.insert_lease(2, 16, (), 12);
            ledger.finish_reply(before, |root| *root == 12);
        }
        assert_eq!(ledger.validate_lease_request(2, 16), Err(Error::NoRoom));
        ledger.drop_caller_leases(2);
        assert_eq!(ledger.lease_count(), 1);
        assert_eq!(ledger.release_lease(1, other).unwrap().untyped, 10);
        assert!(!ledger.active());
    }

    #[test]
    fn pressure_escalation_notifies_and_isolates_callers() {
        let mut ledger: PressureLedger<MockNote, u64> = PressureLedger::new();
        let sub = MockNote::default();
        let lease_note = MockNote::default();
        ledger.subscribe(sub.clone(), |_| true).unwrap();
        ledger.validate_lease_request(100, 20).unwrap();
        let id = ledger.insert_lease(100, 20, lease_note.clone(), 0x1000);

        // Another caller (200) cannot release caller 100's lease.
        assert_eq!(ledger.release_lease(200, id).err(), Some(Error::Invalid));

        // Pressure escalates from Normal -> Critical (5 MiB free of 512 MiB).
        let lvl = ledger.poll(5 << 20, 512 << 20, |n| {
            n.0.set(n.0.get() + 1);
            true
        });
        assert_eq!(lvl, Level::Critical);
        assert_eq!(sub.hits(), 1);
        assert_eq!(lease_note.hits(), 1);

        // Oldest lease can be popped for reclamation under critical pressure.
        let reclaimed = ledger.pop_oldest_lease().unwrap();
        assert_eq!(reclaimed.id, id);
        assert_eq!(ledger.lease_count(), 0);
    }
}
