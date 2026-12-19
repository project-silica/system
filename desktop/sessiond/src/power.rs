//! Pure `#![no_std]` power, battery, thermal, and `CapNotice`-bound wake-lock
//! ledger for `silica.power.Manager` (BR-3).

use alloc::vec::Vec;
use silica_protocols::power::manager::{Error, PowerSource, PowerStatus, WakeKind};

/// Maximum concurrent power status watchers.
pub const MAX_WATCHERS: usize = 32;
/// Maximum concurrent wake-locks across all callers.
pub const MAX_WAKELOCKS: usize = 64;

pub struct WakeLock<H> {
    pub id: u64,
    pub kind: WakeKind,
    pub holder: H,
}

/// Pure power-management and wake-lock ledger.
pub struct PowerLedger<N, H> {
    next_id: u64,
    source: PowerSource,
    battery_pct: u8,
    charging: bool,
    thermal_mc: i32,
    watchers: Vec<N>,
    locks: Vec<WakeLock<H>>,
}

impl<N, H> Default for PowerLedger<N, H> {
    fn default() -> Self {
        Self::new()
    }
}

impl<N, H> PowerLedger<N, H> {
    pub const fn new() -> Self {
        Self {
            next_id: 1,
            source: PowerSource::Ac,
            battery_pct: 100,
            charging: false,
            thermal_mc: 0,
            watchers: Vec::new(),
            locks: Vec::new(),
        }
    }

    /// Reap wake-locks whose `holder` capability has been deleted or revoked.
    pub fn settle(&mut self, mut alive: impl FnMut(&H) -> bool) -> bool {
        let before = self.locks.len();
        self.locks.retain(|l| alive(&l.holder));
        self.locks.len() != before
    }

    pub fn status(&mut self, alive: impl FnMut(&H) -> bool) -> PowerStatus {
        let _ = self.settle(alive);
        let active_wakelocks = self.locks.len() as u32;
        let display_wakelocks = self.locks.iter().filter(|l| l.kind == WakeKind::Display).count() as u32;
        PowerStatus {
            source: self.source,
            battery_pct: self.battery_pct,
            charging: self.charging,
            thermal_mc: self.thermal_mc,
            active_wakelocks,
            display_wakelocks,
        }
    }

    pub fn watch(&mut self, note: N, mut alive: impl FnMut(&N) -> bool) -> Result<(), Error> {
        if self.watchers.len() >= MAX_WATCHERS {
            self.watchers.retain(|n| alive(n));
        }
        if self.watchers.len() >= MAX_WATCHERS {
            return Err(Error::NoRoom);
        }
        self.watchers.push(note);
        Ok(())
    }

    pub fn acquire_wakelock(
        &mut self,
        kind: WakeKind,
        holder: H,
        alive: impl FnMut(&H) -> bool,
        mut signal_watcher: impl FnMut(&N) -> bool,
    ) -> Result<u64, Error> {
        if !matches!(kind, WakeKind::Display | WakeKind::System) {
            return Err(Error::Invalid);
        }
        let _ = self.settle(alive);
        if self.locks.len() >= MAX_WAKELOCKS {
            return Err(Error::NoRoom);
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.locks.push(WakeLock { id, kind, holder });
        self.watchers.retain(|w| signal_watcher(w));
        Ok(id)
    }

    pub fn notify_watchers(&mut self, mut signal: impl FnMut(&N) -> bool) {
        self.watchers.retain(|w| signal(w));
    }

    /// Update live platform power/battery/thermal telemetry (from dynamic ACPI
    /// FADT/EC/thermal probes) and wake all subscribed `silica.power.Manager`
    /// watchers when state changes.
    pub fn update_telemetry(
        &mut self,
        source: PowerSource,
        battery_pct: u8,
        charging: bool,
        thermal_mc: i32,
        mut signal_watcher: impl FnMut(&N) -> bool,
    ) {
        let pct = battery_pct.min(100);
        if self.source != source || self.battery_pct != pct || self.charging != charging || self.thermal_mc != thermal_mc {
            self.source = source;
            self.battery_pct = pct;
            self.charging = charging;
            self.thermal_mc = thermal_mc;
            self.watchers.retain(|w| signal_watcher(w));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::rc::Rc;
    use core::cell::Cell;
    use silica_idl_rt::{Caller, CapList, Capability, Header, Status};
    use silica_protocols::power::manager as power_proto;

    #[derive(Clone, Default)]
    struct MockHolder(Rc<Cell<bool>>);
    impl MockHolder {
        fn new() -> Self {
            Self(Rc::new(Cell::new(true)))
        }
        fn kill(&self) {
            self.0.set(false);
        }
        fn alive(&self) -> bool {
            self.0.get()
        }
    }

    #[derive(Debug, Clone, Copy)]
    struct FakeCap;
    impl Capability for FakeCap {
        fn object_type(&self) -> Option<&str> {
            Some("Notification")
        }
    }

    struct DummyPower;
    impl power_proto::Server<FakeCap> for DummyPower {
        fn status(&mut self) -> Result<power_proto::StatusReply, Error> {
            Ok(power_proto::StatusReply {
                status: PowerStatus {
                    source: PowerSource::Ac,
                    battery_pct: 100,
                    charging: false,
                    thermal_mc: 42_000,
                    active_wakelocks: 0,
                    display_wakelocks: 0,
                },
            })
        }
        fn watch(&mut self, _: FakeCap) -> Result<power_proto::WatchReply, Error> {
            Ok(power_proto::WatchReply {})
        }
        fn acquire_wakelock(&mut self, _: WakeKind, _: FakeCap) -> Result<power_proto::AcquireWakelockReply, Error> {
            Ok(power_proto::AcquireWakelockReply { lock_id: 1 })
        }
    }

    #[test]
    fn observe_only_cannot_acquire_wakelock() {
        let mut srv = DummyPower;
        let mut req = [0u8; 64];
        let mut rep = [0u8; 64];
        let mut caps = CapList::new();
        let n =
            power_proto::AcquireWakelockRequest { kind: WakeKind::Display, holder: FakeCap }.encode_message(&mut req, &mut caps).unwrap();
        let mut rc = CapList::new();
        let rn = power_proto::dispatch_scoped(&mut srv, Caller(power_proto::scope::OBSERVE), &req[..n], caps, &mut rep, &mut rc);
        assert_eq!(Header::decode(&rep[..rn]).unwrap().status, Status::PermissionDenied);
    }

    #[test]
    fn wakelock_auto_releases_when_holder_dies() {
        let mut ledger: PowerLedger<Rc<Cell<u32>>, MockHolder> = PowerLedger::new();
        let watcher = Rc::new(Cell::new(0u32));
        ledger.watch(watcher.clone(), |_| true).unwrap();

        let h1 = MockHolder::new();
        let h2 = MockHolder::new();
        let id1 = ledger
            .acquire_wakelock(WakeKind::Display, h1.clone(), MockHolder::alive, |w| {
                w.set(w.get() + 1);
                true
            })
            .unwrap();
        let id2 = ledger
            .acquire_wakelock(WakeKind::System, h2.clone(), MockHolder::alive, |w| {
                w.set(w.get() + 1);
                true
            })
            .unwrap();
        assert_ne!(id1, id2);
        assert_eq!(watcher.get(), 2);
        let st = ledger.status(MockHolder::alive);
        assert_eq!((st.active_wakelocks, st.display_wakelocks), (2, 1));

        // Simulated process kill drops h1: display wake-lock auto-releases.
        h1.kill();
        let st2 = ledger.status(MockHolder::alive);
        assert_eq!((st2.active_wakelocks, st2.display_wakelocks), (1, 0));
    }
}
