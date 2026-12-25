#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use silica_driver::dma;
use silica_rt::mmio::Mmio;

pub const DESC: usize = 16;
pub const RING: usize = 256;
pub const RECEIVE_BYTES: u32 = 2048;
pub const HEADER: u32 = 14;

pub const ITR: usize = 0x00C4;
pub const EITR: usize = 0x00E8;
pub const EITR_COUNT: usize = 5;
pub const EITR_DATA_US: u32 = 32;
pub const RXCSUM: usize = 0x5000;
pub const RXCSUM_IPOFLD: u32 = 1 << 8;
pub const RXCSUM_TUOFLD: u32 = 1 << 9;

pub const OFFLOAD_MAX_LEN: u32 = 0xF_FFFF;

pub const fn offload_bounds_ok(length: u32, checksum_start: u16, checksum_offset: u16, header_bytes: u16) -> bool {
    length <= OFFLOAD_MAX_LEN
        && checksum_start <= u8::MAX as u16
        && match checksum_start.checked_add(checksum_offset) {
            Some(end) => end <= u8::MAX as u16,
            None => false,
        }
        && header_bytes <= u8::MAX as u16
}

pub const fn eitr_interval(us: u32) -> u32 {
    let ticks = if us > 0x3FFF { 0x3FFF } else { us };
    ticks << 2
}

pub const TX_EOP: u8 = 1 << 0;
pub const TX_IFCS: u8 = 1 << 1;
pub const TX_RS: u8 = 1 << 3;
pub const TX_DEXT: u8 = 1 << 5;
pub const TX_TSE: u8 = 1 << 2;
pub const CTX_TCP: u8 = 1 << 0;
pub const CTX_IP: u8 = 1 << 1;
pub const POPTS_IXSM: u8 = 1 << 0;
pub const POPTS_TXSM: u8 = 1 << 1;
pub const DD: u8 = 1 << 0;
pub const RX_EOP: u8 = 1 << 1;
pub const RX_IXSM: u8 = 1 << 2;
pub const RX_UDPCS: u8 = 1 << 4;
pub const RX_TCPCS: u8 = 1 << 5;
pub const RX_IPCS: u8 = 1 << 6;
pub const RX_ERRORS: u8 = 0x01 | 0x02 | 0x04 | 0x10 | 0x80;
pub const RX_ERR_TCPE: u8 = 1 << 5;
pub const RX_ERR_IPE: u8 = 1 << 6;

pub struct Ring<T> {
    words: Mmio,
    slots: Vec<Option<(T, u64)>>,
    pub tail: usize,
    pub next: usize,
    pub added: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct Done<T> {
    pub ticket: T,
    pub length: u16,
    pub status: u8,
    pub errors: u8,
}

impl<T> Done<T> {
    pub const fn ip_csum_ok(&self) -> bool {
        self.status & RX_IXSM == 0 && self.status & RX_IPCS != 0 && self.errors & RX_ERR_IPE == 0
    }

    pub const fn l4_csum_ok(&self) -> bool {
        self.status & RX_IXSM == 0 && self.status & (RX_TCPCS | RX_UDPCS) != 0 && self.errors & RX_ERR_TCPE == 0
    }

    pub const fn csum_error(&self) -> bool {
        if self.status & RX_IXSM != 0 {
            return false;
        }
        let ip_bad = self.status & RX_IPCS != 0 && self.errors & RX_ERR_IPE != 0;
        let l4_bad = self.status & (RX_TCPCS | RX_UDPCS) != 0 && self.errors & RX_ERR_TCPE != 0;
        ip_bad || l4_bad
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Broken {
    Continues,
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

pub fn receive<T>(d: &Done<T>) -> Result<Result<u32, ()>, Broken> {
    let length = u32::from(d.length);
    if d.status & RX_EOP == 0 {
        return Err(Broken::Continues);
    }
    if length > RECEIVE_BYTES {
        return Err(Broken::TooLong);
    }
    Ok(if d.errors & RX_ERRORS != 0 || d.csum_error() || length < HEADER { Err(()) } else { Ok(length) })
}

impl<T: Copy> Ring<T> {
    pub fn over(words: Mmio) -> Option<Ring<T>> {
        (words.len() >= RING * DESC).then(|| Ring { words, slots: (0..RING).map(|_| None).collect(), tail: 0, next: 0, added: false })
    }

    pub fn holding(&self) -> usize {
        (self.tail + RING - self.next) % RING
    }

    pub fn oldest(&self) -> Option<u64> {
        if self.holding() == 0 {
            return None;
        }
        self.slots[self.next].or_else(|| self.slots[(self.next + 1) % RING]).map(|(_, at)| at)
    }

    pub fn given(&self) -> impl Iterator<Item = u64> + '_ {
        self.slots.iter().flatten().map(|(_, at)| *at)
    }

    pub fn add(&mut self, address: u64, length: u16, command: u8, ticket: T, at: u64) -> bool {
        if self.holding() == RING - 1 {
            return false;
        }
        let o = self.tail * DESC;
        self.words.write64(o, address);
        self.words.write16(o + 8, length);
        self.words.write8(o + 10, 0);
        self.words.write8(o + 11, command);
        self.words.write32(o + 12, 0);
        self.slots[self.tail] = Some((ticket, at));
        self.tail = (self.tail + 1) % RING;
        self.added = true;
        true
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_offload(
        &mut self,
        address: u64,
        length: u32,
        checksum_start: u16,
        checksum_offset: u16,
        segmentation: bool,
        ipv6: bool,
        header_bytes: u16,
        mss: u16,
        ticket: T,
        at: u64,
    ) -> bool {
        if self.holding() + 2 > RING - 1 || !offload_bounds_ok(length, checksum_start, checksum_offset, header_bytes) {
            return false;
        }
        let co = self.tail * DESC;
        let is_v6 = ipv6 || (!segmentation && checksum_start == 54);
        let (ipcss, ipcso, ipcse) = if is_v6 { (14u8, 0u8, 0u16) } else { (14u8, 24u8, checksum_start.saturating_sub(1)) };
        let tucss = checksum_start as u8;
        let tucso = (checksum_start + checksum_offset) as u8;
        let paylen = if segmentation { length.saturating_sub(u32::from(header_bytes)) } else { 0 };
        let is_tcp = segmentation || checksum_offset == 16;
        let tucmd = TX_DEXT | if is_v6 { 0 } else { CTX_IP } | if is_tcp { CTX_TCP } else { 0 } | if segmentation { TX_TSE } else { 0 };
        self.words.write8(co, ipcss);
        self.words.write8(co + 1, ipcso);
        self.words.write16(co + 2, ipcse);
        self.words.write8(co + 4, tucss);
        self.words.write8(co + 5, tucso);
        self.words.write16(co + 6, 0);
        self.words.write32(co + 8, (paylen & 0xF_FFFF) | (u32::from(tucmd) << 24));
        self.words.write8(co + 12, 0);
        self.words.write8(co + 13, if segmentation { header_bytes as u8 } else { 0 });
        self.words.write16(co + 14, if segmentation { mss } else { 0 });
        self.slots[self.tail] = None;
        self.tail = (self.tail + 1) % RING;

        let doff = self.tail * DESC;
        let dcmd = TX_EOP | TX_IFCS | TX_RS | TX_DEXT | if segmentation { TX_TSE } else { 0 };
        let popts = POPTS_TXSM | if segmentation && !is_v6 { POPTS_IXSM } else { 0 };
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

    pub fn pop(&mut self) -> Option<Done<T>> {
        if self.next == self.tail {
            return None;
        }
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
        dma::read_barrier();
        let length = self.words.read16(o + 8);
        let errors = self.words.read8(o + 13);
        let (ticket, _) = self.slots[data_idx].take()?;
        self.next = (data_idx + 1) % RING;
        Some(Done { ticket, length, status, errors })
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eitr_interval_encoding() {
        assert_eq!(eitr_interval(0), 0);
        assert_eq!(eitr_interval(EITR_DATA_US), 128);
        assert_eq!(eitr_interval(EITR_DATA_US) & 0xFFFF_0003, 0);
        assert_eq!(eitr_interval(u32::MAX), 0xFFFC);
    }

    #[test]
    fn receive_rxcsum_validation_and_errors() {
        let mk = |length: u16, status: u8, errors: u8| Done { ticket: 1u32, length, status, errors };

        let tcp_ok = mk(64, DD | RX_EOP | RX_IPCS | RX_TCPCS, 0);
        assert!(tcp_ok.ip_csum_ok());
        assert!(tcp_ok.l4_csum_ok());
        assert!(!tcp_ok.csum_error());
        assert_eq!(receive(&tcp_ok), Ok(Ok(64)));

        let udp_ok = mk(64, DD | RX_EOP | RX_IPCS | RX_UDPCS, 0);
        assert!(udp_ok.ip_csum_ok());
        assert!(udp_ok.l4_csum_ok());
        assert!(!udp_ok.csum_error());
        assert_eq!(receive(&udp_ok), Ok(Ok(64)));

        let ip_bad = mk(64, DD | RX_EOP | RX_IPCS | RX_TCPCS, RX_ERR_IPE);
        assert!(!ip_bad.ip_csum_ok());
        assert!(ip_bad.l4_csum_ok());
        assert!(ip_bad.csum_error());
        assert_eq!(receive(&ip_bad), Ok(Err(())));

        let tcp_bad = mk(64, DD | RX_EOP | RX_IPCS | RX_TCPCS, RX_ERR_TCPE);
        assert!(tcp_bad.ip_csum_ok());
        assert!(!tcp_bad.l4_csum_ok());
        assert!(tcp_bad.csum_error());
        assert_eq!(receive(&tcp_bad), Ok(Err(())));

        let udp_bad = mk(64, DD | RX_EOP | RX_IPCS | RX_UDPCS, RX_ERR_TCPE);
        assert!(udp_bad.csum_error());
        assert_eq!(receive(&udp_bad), Ok(Err(())));

        let ixsm = mk(64, DD | RX_EOP | RX_IXSM | RX_IPCS | RX_TCPCS, RX_ERR_IPE | RX_ERR_TCPE);
        assert!(!ixsm.ip_csum_ok());
        assert!(!ixsm.l4_csum_ok());
        assert!(!ixsm.csum_error());
        assert_eq!(receive(&ixsm), Ok(Ok(64)));

        let unchecked = mk(64, DD | RX_EOP, RX_ERR_IPE | RX_ERR_TCPE);
        assert!(!unchecked.ip_csum_ok());
        assert!(!unchecked.l4_csum_ok());
        assert!(!unchecked.csum_error());
        assert_eq!(receive(&unchecked), Ok(Ok(64)));

        let arp = mk(42, DD | RX_EOP, 0);
        assert!(!arp.ip_csum_ok());
        assert!(!arp.l4_csum_ok());
        assert!(!arp.csum_error());
        assert_eq!(receive(&arp), Ok(Ok(42)));

        assert_eq!(receive(&mk(64, DD | RX_EOP, 0x01)), Ok(Err(())));
        assert_eq!(receive(&mk(13, DD | RX_EOP, 0)), Ok(Err(())));
        assert_eq!(receive(&mk(64, DD, 0)), Err(Broken::Continues));
        assert_eq!(receive(&mk(2049, DD | RX_EOP, 0)), Err(Broken::TooLong));
    }

    #[test]
    fn offload_bounds_validation() {
        assert!(offload_bounds_ok(1514, 34, 16, 54));
        assert!(offload_bounds_ok(OFFLOAD_MAX_LEN, 255, 0, 255));
        assert!(offload_bounds_ok(OFFLOAD_MAX_LEN, 239, 16, 255));

        assert!(!offload_bounds_ok(OFFLOAD_MAX_LEN + 1, 34, 16, 54));
        assert!(!offload_bounds_ok(u32::MAX, 34, 16, 54));

        assert!(!offload_bounds_ok(1514, 256, 0, 54));
        assert!(!offload_bounds_ok(1514, u16::MAX, 0, 54));

        assert!(!offload_bounds_ok(1514, 240, 16, 54));
        assert!(!offload_bounds_ok(1514, 255, 1, 54));
        assert!(!offload_bounds_ok(1514, 200, u16::MAX, 54));

        assert!(!offload_bounds_ok(1514, 34, 16, 256));
        assert!(!offload_bounds_ok(1514, 34, 16, u16::MAX));
    }
}
