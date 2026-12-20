//! Discardable cache storage backed by a revocable memory lease.
//! Keep authoritative state in ordinary memory. A cache operation may fail
//! even after a successful write. Never retain references into a loan.
use silica_idl_rt::CallError;
use silica_protocols::system::pressure;
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_rt::mem::{Lent, OwnedObject};
use silica_rt::slots;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};

/// Obtain from [`crate::Grants::pressure_client`].
pub type Broker = pressure::Client<Channel, Handle>;

/// Failure to obtain or access discardable storage.
#[derive(Debug)]
pub enum Error {
    /// The broker rejected the request or IPC failed.
    Broker(CallError<pressure::Error>),
    /// The runtime could not allocate, retype or map a resource.
    Kernel(sys::Error),
    /// The requested range exceeds the cache.
    Bounds,
    /// The cache was discarded. Rebuild from authoritative state.
    Reclaimed,
}

struct Loan<'a> {
    broker: &'a mut Broker,
    grant: pressure::AcquireLeaseReply<Handle>,
    note: OwnedObject,
}

impl Drop for Loan<'_> {
    fn drop(&mut self) {
        // Also rolls back a partially built cache. If the broker has already
        // reclaimed the grant there is no live lease left to release.
        let _ = self.broker.release_lease(self.grant.lease_id);
    }
}

/// A single leased frame. Field order unmaps before releasing the frame
/// slot and finally returning the loan, including on a pressure event.
pub struct Cache<'a> {
    storage: Option<(Lent, Handle, Loan<'a>)>,
}

impl<'a> Cache<'a> {
    /// Borrow 2^bits bytes. Failure never adds a source to the process heap.
    pub fn acquire(broker: &'a mut Broker, bits: u8) -> Result<Self, Error> {
        let note = OwnedObject::new(ObjectType::Notification, 0).map_err(Error::Kernel)?;
        Self::acquire_with_note(broker, bits, note)
    }

    /// Supply a dedicated notification so another owner of a signal-only
    /// capability can request local eviction as well. Only the cache should
    /// receive on this notification.
    pub fn acquire_with_note(broker: &'a mut Broker, bits: u8, note: OwnedObject) -> Result<Self, Error> {
        let grant = broker.acquire_lease(bits, Handle::mint(note.cap(), Rights::WRITE, 1)).map_err(Error::Broker)?;
        let loan = Loan { broker, grant, note };
        let slot = free_slot().ok_or(Error::Kernel(sys::Error::NoMemory))?;
        sys::retype(loan.grant.untyped.cap(), ObjectType::Frame, bits, slots::SPACE, slot, 1)
            .inspect_err(|_| release_slot(slot))
            .map_err(Error::Kernel)?;
        let frame = Handle::new(Cap(slot));
        let mapping = Lent::map(frame.cap(), bits, Rights(Rights::READ.0 | Rights::WRITE.0)).map_err(Error::Kernel)?;
        Ok(Self { storage: Some((mapping, frame, loan)) })
    }

    /// Consume any pending reclaim signal. Also check the frame itself
    /// because direct revocation can race a notification.
    pub fn retained(&mut self) -> bool {
        let Some((_, frame, loan)) = &self.storage else { return false };
        if matches!(sys::recv(loan.note.cap(), Wait::Poll), Err(sys::Error::WouldBlock))
            && matches!(sys::inspect_slot(slots::SPACE, frame.cap().0), Ok(Some(s)) if s.ty == ObjectType::Frame)
        {
            return true;
        }
        self.storage = None;
        false
    }

    /// Copy from the peer mapping. Reject a copy that crossed revocation,
    /// including bytes served by the supervisor's peer-fault fallback.
    pub fn read(&mut self, offset: usize, out: &mut [u8]) -> Result<(), Error> {
        let (mapping, _, _) = self.storage.as_ref().ok_or(Error::Reclaimed)?;
        mapping.region().part(offset, out.len()).ok_or(Error::Bounds)?.read_bytes(0, out);
        if !self.retained() {
            out.fill(0);
            return Err(Error::Reclaimed);
        }
        Ok(())
    }

    /// Write disposable data and validate that the frame survived the copy.
    pub fn write(&mut self, offset: usize, bytes: &[u8]) -> Result<(), Error> {
        let (mapping, _, _) = self.storage.as_ref().ok_or(Error::Reclaimed)?;
        mapping.region().part(offset, bytes.len()).ok_or(Error::Bounds)?.write_bytes(0, bytes);
        self.retained().then_some(()).ok_or(Error::Reclaimed)
    }
}
