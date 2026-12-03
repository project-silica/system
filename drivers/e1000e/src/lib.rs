//! What the e1000e driver reads from its device, as a library: a ring of
//! legacy descriptors (the device writes back each one's length and status)
//! and what a received descriptor says. The driver (`main.rs`) puts the
//! rings in DMA memory; the fuzz target (`fuzz/`) plays a hostile device
//! against them in host memory. Nothing here allocates device memory or
//! makes a system call.
//!
//! The device is not trusted: a descriptor is taken back only in the order
//! given and only once, and a received one is judged by [`receive`] before
//! anything is done with what it says.
#![no_std]
#![deny(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use silica_driver::dma;
use silica_rt::mmio::Mmio;

/// Bytes of a legacy descriptor.
pub const DESC: usize = 16;
/// Descriptors in each ring (a multiple of 8; one page).
pub const RING: usize = 256;
/// What the device may write into each receive buffer (RCTL.BSIZE 2048).
pub const RECEIVE_BYTES: u32 = 2048;
/// The shortest frame: an Ethernet header.
pub const HEADER: u32 = 14;

/// Transmit command: end of packet, insert the frame check sequence, report
/// status (write the descriptor back when sent).
pub const TX_EOP: u8 = 1 << 0;
pub const TX_IFCS: u8 = 1 << 1;
pub const TX_RS: u8 = 1 << 3;
/// Extended descriptor command bits (82574L datasheet §7.2.2.2-7.2.2.3).
pub const TX_DEXT: u8 = 1 << 5;
pub const TX_TSE: u8 = 1 << 2;
pub const CTX_TCP: u8 = 1 << 0;
pub const CTX_IP: u8 = 1 << 1;
/// Extended data descriptor packet options (POPTS).
pub const POPTS_IXSM: u8 = 1 << 0;
pub const POPTS_TXSM: u8 = 1 << 1;
/// Status: the descriptor is done; (receive) it ends a frame.
pub const DD: u8 = 1 << 0;
pub const RX_EOP: u8 = 1 << 1;
/// Receive errors that make a frame no frame: CRC, symbol, sequence,
/// carrier extension, data.
pub const RX_ERRORS: u8 = 0x01 | 0x02 | 0x04 | 0x10 | 0x80;

/// One ring of descriptors in `words` and the requests in them (with when
/// each was given), the oldest at `next`.
pub struct Ring<T> {
    words: Mmio,
    slots: Vec<Option<(T, u64)>>,
    /// The next descriptor to fill (the tail the device is told).
    pub tail: usize,
    /// The oldest descriptor the device has.
    pub next: usize,
    /// Descriptors filled since the device was last told.
    pub added: bool,
}

/// A descriptor the device wrote back: its request, the length and the
/// status and error bytes it wrote.
#[derive(Clone, Copy, Debug)]
pub struct Done<T> {
    pub ticket: T,
    pub length: u16,
    pub status: u8,
    pub errors: u8,
}

/// Why a device cannot be relied on, from what it wrote back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Broken {
    /// A frame that claims to continue past its buffer (long frames are off).
    Continues,
    /// A frame longer than its buffer.
    TooLong,
}

impl Broken {
    pub fn why(self) -> &'static str {
        match self {
            Broken::Continues => "a frame that continues past its buffer (long frames are off)",
            Broken::TooLong => "a frame longer than its buffer",
        }
    }
}

/// What a received descriptor says: the frame's length (`Ok(Ok)`), a frame
/// to be reported as an I/O error (`Ok(Err)`: receive errors, or shorter
/// than a header), or a device that broke its specification (`Err`).
pub fn receive<T>(d: &Done<T>) -> Result<Result<u32, ()>, Broken> {
    let length = u32::from(d.length);
    if d.status & RX_EOP == 0 {
        return Err(Broken::Continues);
    }
    if length > RECEIVE_BYTES {
        return Err(Broken::TooLong);
    }
    Ok(if d.errors & RX_ERRORS != 0 || length < HEADER { Err(()) } else { Ok(length) })
}

impl<T: Copy> Ring<T> {
    /// A ring in `words` (at least [`RING`] descriptors), empty.
    pub fn over(words: Mmio) -> Option<Ring<T>> {
        (words.len() >= RING * DESC).then(|| Ring { words, slots: (0..RING).map(|_| None).collect(), tail: 0, next: 0, added: false })
    }

    /// Descriptors the device has: given, not yet taken back.
    pub fn holding(&self) -> usize {
        (self.tail + RING - self.next) % RING
    }

    /// When the oldest request the device holds was given: the one at
    /// `next` (or `next + 1` if `next` is a context descriptor), without a walk.
    pub fn oldest(&self) -> Option<u64> {
        if self.holding() == 0 {
            return None;
        }
        self.slots[self.next].or_else(|| self.slots[(self.next + 1) % RING]).map(|(_, at)| at)
    }

    /// When each request the device holds was given.
    pub fn given(&self) -> impl Iterator<Item = u64> + '_ {
        self.slots.iter().flatten().map(|(_, at)| *at)
    }

    /// Put a buffer in the next descriptor (given at `at`): `false` when
    /// every one but the last is in use (a full ring and an empty one look
    /// the same to the device: tail equal to head).
    pub fn add(&mut self, address: u64, length: u16, command: u8, ticket: T, at: u64) -> bool {
        if self.holding() == RING - 1 {
            return false;
        }
        let o = self.tail * DESC;
        self.words.write64(o, address);
        self.words.write16(o + 8, length);
        self.words.write8(o + 10, 0);
        self.words.write8(o + 11, command);
        // The status cleared: a done bit the device left in a descriptor it
        // did not have is never read.
        self.words.write32(o + 12, 0);
        self.slots[self.tail] = Some((ticket, at));
        self.tail = (self.tail + 1) % RING;
        self.added = true;
        true
    }

    /// Put a TCP/IP checksum or TSO offload transmit as a pair of descriptors:
    /// an 82574L context descriptor (`DTYP=0, DEXT=1`) followed by an extended
    /// data descriptor (`DTYP=1, DEXT=1`). Returns `false` if fewer than 2
    /// free descriptors remain.
    #[allow(clippy::too_many_arguments)]
    pub fn add_offload(
        &mut self,
        address: u64,
        length: u32,
        checksum_start: u16,
        checksum_offset: u16,
        segmentation: bool,
        header_bytes: u16,
        mss: u16,
        ticket: T,
        at: u64,
    ) -> bool {
        if self.holding() + 2 > RING - 1 || length > 0xFFFFF {
            return false;
        }
        // Context descriptor (DTYP = 0x0, DEXT = 1).
        // Always populate IPCSS/IPCSO/IPCSE for IPv4 so QEMU/82574L locates L3
        // cleanly; POPTS_IXSM controls whether the IPv4 checksum is rewritten.
        let co = self.tail * DESC;
        let (ipcss, ipcso, ipcse) = (14u8, 24u8, checksum_start.saturating_sub(1));
        let tucss = checksum_start as u8;
        let tucso = checksum_start.saturating_add(checksum_offset) as u8;
        let paylen = if segmentation { length.saturating_sub(u32::from(header_bytes)) } else { 0 };
        let is_tcp = segmentation || checksum_offset == 16;
        let tucmd = TX_DEXT | CTX_IP | if is_tcp { CTX_TCP } else { 0 } | if segmentation { TX_TSE } else { 0 };
        self.words.write8(co, ipcss);
        self.words.write8(co + 1, ipcso);
        self.words.write16(co + 2, ipcse);
        self.words.write8(co + 4, tucss);
        self.words.write8(co + 5, tucso);
        self.words.write16(co + 6, 0); // TUCSE = 0 (end of packet)
        self.words.write32(co + 8, (paylen & 0xF_FFFF) | (u32::from(tucmd) << 24));
        self.words.write8(co + 12, 0);
        self.words.write8(co + 13, if segmentation { header_bytes as u8 } else { 0 });
        self.words.write16(co + 14, if segmentation { mss } else { 0 });
        self.slots[self.tail] = None;
        self.tail = (self.tail + 1) % RING;

        // Extended data descriptor (DTYP = 0x1, DEXT = 1).
        let doff = self.tail * DESC;
        let dcmd = TX_EOP | TX_IFCS | TX_RS | TX_DEXT | if segmentation { TX_TSE } else { 0 };
        let popts = POPTS_TXSM | if segmentation { POPTS_IXSM } else { 0 };
        self.words.write64(doff, address);
        self.words.write32(doff + 8, (length & 0xF_FFFF) | (1u32 << 20) | (u32::from(dcmd) << 24));
        self.words.write8(doff + 12, 0);
        self.words.write8(doff + 13, popts);
        self.words.write16(doff + 14, 0);
        self.slots[self.tail] = Some((ticket, at));
        self.tail = (self.tail + 1) % RING;
        self.added = true;
        true
    }

    /// The oldest descriptor, if the device has written it back.
    pub fn pop(&mut self) -> Option<Done<T>> {
        if self.next == self.tail {
            return None;
        }
        // If `next` is a context descriptor (no ticket, no RS), wait for its
        // paired data descriptor at `next + 1` to finish, then pop both.
        let data_idx = if self.slots[self.next].is_none() {
            let n2 = (self.next + 1) % RING;
            if n2 == self.tail {
                return None;
            }
            n2
        } else {
            self.next
        };
        let o = data_idx * DESC;
        let status = self.words.read8(o + 12);
        if status & DD == 0 {
            return None;
        }
        // The rest of the descriptor is read after its done bit.
        dma::read_barrier();
        let length = self.words.read16(o + 8);
        let errors = self.words.read8(o + 13);
        let (ticket, _) = self.slots[data_idx].take()?;
        self.next = (data_idx + 1) % RING;
        Some(Done { ticket, length, status, errors })
    }

    /// Take back every request the device holds, oldest first, whether or
    /// not it wrote them back, and start the ring again from its first
    /// descriptor: for a ring whose queue the driver has stopped, after
    /// which the device's head and tail are set to 0 as well.
    pub fn drain(&mut self, mut each: impl FnMut(T)) {
        while self.next != self.tail {
            if let Some((ticket, _)) = self.slots[self.next].take() {
                each(ticket);
            }
            self.words.write32(self.next * DESC + 12, 0);
            self.next = (self.next + 1) % RING;
        }
        self.next = 0;
        self.tail = 0;
        self.added = false;
    }
}
