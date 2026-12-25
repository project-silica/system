use alloc::vec::Vec;
use silica_protocols::system::pressure::{Error, Level};

pub const MAX_SUBSCRIBERS: usize = 64;
pub const MAX_LEASES: usize = 64;
pub const MAX_LEASES_PER_CALLER: usize = 8;
pub const MIN_LEASE_BITS: u8 = 16;
pub const MAX_LEASE_BITS: u8 = 25;

pub struct LeaseEntry<N, U> {
    pub id: u64,
    pub caller: u64,
    pub bits: u8,
    pub reclaim_note: Option<N>,
    pub untyped: U,
}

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

    pub fn effective_level(&self, free_bytes: u64, total_bytes: u64) -> Level {
        let computed = Self::compute_level(free_bytes, total_bytes);
        match self.override_level {
            Some(ov) if Self::rank(ov) > Self::rank(computed) => ov,
            _ => computed,
        }
    }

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

    pub fn insert_lease(&mut self, caller: u64, bits: u8, reclaim_note: Option<N>, untyped: U) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.leases.push(LeaseEntry { id, caller, bits, reclaim_note, untyped });
        id
    }

    pub fn release_lease(&mut self, caller: u64, lease_id: u64) -> Result<LeaseEntry<N, U>, Error> {
        let pos = self.leases.iter().position(|l| l.id == lease_id && l.caller == caller).ok_or(Error::Invalid)?;
        Ok(self.leases.remove(pos))
    }

    pub fn drop_caller_leases(&mut self, caller: u64) {
        self.leases.retain(|l| l.caller != caller);
    }

    pub fn finish_reply(&mut self, before: usize, outstanding: impl FnOnce(&U) -> bool) {
        if self.leases.len() > before && self.leases.last().is_some_and(|l| !outstanding(&l.untyped)) {
            self.leases.pop();
        }
    }

    pub fn set_override(&mut self, level: Level, free_bytes: u64, total_bytes: u64, signal: impl FnMut(&N) -> bool) -> Level {
        self.override_level = if level == Level::Normal { None } else { Some(level) };
        self.poll(free_bytes, total_bytes, signal)
    }

    pub fn poll(&mut self, free_bytes: u64, total_bytes: u64, mut signal: impl FnMut(&N) -> bool) -> Level {
        let cur = self.effective_level(free_bytes, total_bytes);
        if cur != self.last_level {
            self.last_level = cur;
            self.subscribers.retain(|n| signal(n));
            if matches!(cur, Level::Moderate | Level::Critical) {
                for note in self.leases.iter().filter_map(|l| l.reclaim_note.as_ref()) {
                    let _ = signal(note);
                }
            }
        }
        cur
    }

    pub fn reclaim_oldest(&mut self) -> Option<LeaseEntry<N, U>> {
        let oldest = self.leases.iter().position(|l| l.reclaim_note.is_some())?;
        Some(self.leases.remove(oldest))
    }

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
        fn grow(&mut self, _: u8) -> Result<pressure::GrowReply<FakeCap>, Error> {
            Ok(pressure::GrowReply { lease_id: 1, low: FakeCap("Untyped"), high: FakeCap("Untyped") })
        }
    }

    #[test]
    fn scope_gating_rejects_unprivileged_lease_and_control() {
        let mut srv = DummyPressure;
        let mut req = [0u8; 64];
        let mut rep = [0u8; 64];

        let mut caps = CapList::new();
        let n =
            pressure::AcquireLeaseRequest { bits: 20, reclaim_note: FakeCap("Notification") }.encode_message(&mut req, &mut caps).unwrap();
        let mut rc = CapList::new();
        let rn = pressure::dispatch_scoped(&mut srv, Caller(pressure::scope::OBSERVE), &req[..n], caps, &mut rep, &mut rc);
        assert_eq!(Header::decode(&rep[..rn]).unwrap().status, Status::PermissionDenied);

        let mut caps = CapList::new();
        let n = pressure::SetLevelRequest { level: Level::Critical }.encode_message(&mut req, &mut caps).unwrap();
        let mut rc = CapList::new();
        let rn = pressure::dispatch_scoped(&mut srv, Caller(pressure::scope::LEASE), &req[..n], caps, &mut rep, &mut rc);
        assert_eq!(Header::decode(&rep[..rn]).unwrap().status, Status::PermissionDenied);
    }

    #[test]
    fn failed_reply_and_exit_recover_capacity_without_touching_other_callers() {
        let mut ledger = PressureLedger::<(), i32>::new();
        ledger.validate_lease_request(1, 16).unwrap();
        let other = ledger.insert_lease(1, 16, Some(()), 10);
        for _ in 0..MAX_LEASES_PER_CALLER {
            let before = ledger.lease_count();
            ledger.validate_lease_request(2, 16).unwrap();
            ledger.insert_lease(2, 16, Some(()), 11);
            ledger.finish_reply(before, |root| *root != 11);
            assert_eq!(ledger.lease_count(), before);
            ledger.validate_lease_request(2, 16).unwrap();
            ledger.insert_lease(2, 16, Some(()), 12);
            ledger.finish_reply(before, |root| *root == 12);
        }
        assert_eq!(ledger.validate_lease_request(2, 16), Err(Error::NoRoom));
        ledger.drop_caller_leases(2);
        assert_eq!(ledger.lease_count(), 1);
        assert_eq!(ledger.release_lease(1, other).unwrap().untyped, 10);
        assert!(!ledger.active());
    }

    #[test]
    fn memory_a_program_grew_by_is_never_taken_back_while_it_lives() {
        let mut ledger = PressureLedger::<MockNote, u64>::new();
        let note = MockNote::default();
        let grown = ledger.insert_lease(1, 22, None, 10);
        ledger.insert_lease(1, 16, Some(note.clone()), 11);
        ledger.insert_lease(2, 22, None, 12);
        let hear = |n: &MockNote| {
            n.0.set(n.0.get() + 1);
            true
        };
        assert_eq!(ledger.poll(1, 512 << 20, hear), Level::Critical);
        assert_eq!(note.hits(), 1);
        assert_eq!(ledger.reclaim_oldest().map(|l| l.untyped), Some(11), "a cache gives way");
        assert!(ledger.reclaim_oldest().is_none(), "and nothing else does");
        assert_eq!(ledger.release_lease(2, grown).err(), Some(Error::Invalid), "nor can another program return it");
        assert_eq!(ledger.release_lease(1, grown).unwrap().untyped, 10);
        ledger.drop_caller_leases(2);
        assert_eq!(ledger.lease_count(), 0);
    }

    #[test]
    fn pressure_escalation_notifies_and_isolates_callers() {
        let mut ledger: PressureLedger<MockNote, u64> = PressureLedger::new();
        let sub = MockNote::default();
        let lease_note = MockNote::default();
        ledger.subscribe(sub.clone(), |_| true).unwrap();
        ledger.validate_lease_request(100, 20).unwrap();
        let id = ledger.insert_lease(100, 20, Some(lease_note.clone()), 0x1000);

        assert_eq!(ledger.release_lease(200, id).err(), Some(Error::Invalid));

        let lvl = ledger.poll(5 << 20, 512 << 20, |n| {
            n.0.set(n.0.get() + 1);
            true
        });
        assert_eq!(lvl, Level::Critical);
        assert_eq!(sub.hits(), 1);
        assert_eq!(lease_note.hits(), 1);

        let reclaimed = ledger.reclaim_oldest().unwrap();
        assert_eq!(reclaimed.id, id);
        assert_eq!(ledger.lease_count(), 0);
    }
}
