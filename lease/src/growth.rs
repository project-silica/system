use core::sync::atomic::{AtomicU64, Ordering};
use silica_idl_rt::{CapList, Transport, TransportError};
use silica_protocols::system::pressure;
use silica_rt::ipc::{Channel, Handle};
use silica_rt::mem::{Borrowed, Lender};
use silica_rt::sys::{Cap, Error};

const REGISTERS: usize = 32;

struct Registers(Channel);

impl Transport<Handle> for Registers {
    type Message = [u8; REGISTERS];

    fn message() -> Self::Message {
        [0; REGISTERS]
    }

    fn call(
        &mut self,
        message: &mut [u8],
        len: usize,
        caps: CapList<Handle>,
        reply_caps: &mut CapList<Handle>,
    ) -> Result<usize, TransportError> {
        self.0.call(message, len, caps, reply_caps)
    }
}

struct Session(AtomicU64);

impl Session {
    fn client(&self) -> pressure::Client<Registers, Handle> {
        pressure::Client::from(Registers(Channel::new(Cap(self.0.load(Ordering::Relaxed)))))
    }
}

impl Lender for Session {
    fn lend(&self, bits: u8) -> Option<([Cap; 2], u64)> {
        let loan = self.client().grow(bits).ok()?;
        Some(([loan.low.into_cap(), loan.high.into_cap()], loan.lease_id))
    }

    fn take_back(&self, loan: u64) {
        let _ = self.client().release_lease(loan);
    }
}

static GROWTH: Borrowed<Session> = Borrowed::new(Session(AtomicU64::new(0)));

pub fn grow_heap_from(session: Cap) -> Result<(), Error> {
    GROWTH.lender().0.store(session.0, Ordering::Relaxed);
    GROWTH.install()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, Copy)]
    struct Untyped;

    impl silica_idl_rt::Capability for Untyped {
        fn object_type(&self) -> Option<&str> {
            Some("Untyped")
        }
    }

    #[test]
    fn growing_never_touches_the_message_a_program_is_reading_or_writing() {
        let mut buf = [0; REGISTERS];
        let mut caps = CapList::<Untyped>::new();
        assert!(pressure::GrowRequest { bits: u8::MAX }.encode_message(&mut buf, &mut caps).is_ok());
        assert!(pressure::ReleaseLeaseRequest { lease_id: u64::MAX }.encode_message(&mut buf, &mut caps).is_ok());
        let reply = pressure::GrowReply { lease_id: u64::MAX, low: Untyped, high: Untyped };
        assert!(reply.encode_message(&mut buf, &mut caps).is_ok());
    }
}
