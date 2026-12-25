use silica_rt::mmio::Mmio;

pub const NO_DEVICE: u16 = 0xFFFF;
pub const CAP_MSI: u8 = 0x05;
pub const CAP_MSIX: u8 = 0x11;
pub const MSI_SIGNAL: u64 = 1 << 1;
pub const CAP_VENDOR: u8 = 0x09;
pub const CAP_EXPRESS: u8 = 0x10;
pub const COMMAND_MEMORY: u16 = 1 << 1;
pub const COMMAND_MASTER: u16 = 1 << 2;
pub const COMMAND_NO_INTX: u16 = 1 << 10;

#[derive(Clone, Copy, Debug)]
pub struct Config(Mmio);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bar {
    pub base: u64,
    pub bits: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Msi {
    pub cap: usize,
    pub is_64bit: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Msix {
    pub cap: usize,
    pub vectors: u16,
    pub bar: u8,
    pub offset: u32,
}

impl Config {
    pub fn new(space: Mmio) -> Config {
        Config(space)
    }

    pub fn registers(&self) -> Mmio {
        self.0
    }

    pub fn vendor(&self) -> u16 {
        self.0.read16(0)
    }

    pub fn device(&self) -> u16 {
        self.0.read16(2)
    }

    pub fn class(&self) -> (u8, u8, u8) {
        let v = self.0.read32(8);
        ((v >> 24) as u8, (v >> 16) as u8, (v >> 8) as u8)
    }

    pub fn header(&self) -> u8 {
        self.0.read8(0x0E) & 0x7F
    }

    pub fn multifunction(&self) -> bool {
        self.0.read8(0x0E) & 0x80 != 0
    }

    pub fn secondary_bus(&self) -> u8 {
        self.0.read8(0x19)
    }

    pub fn capabilities(&self) -> impl Iterator<Item = (u8, usize)> + '_ {
        let mut at = if self.0.read16(6) & 1 << 4 != 0 { self.0.read8(0x34) as usize & !3 } else { 0 };
        let mut left = 48;
        core::iter::from_fn(move || {
            if !(0x40..=0xFC).contains(&at) || left == 0 {
                return None;
            }
            left -= 1;
            let here = at;
            let id = self.0.read8(here);
            at = self.0.read8(here + 1) as usize & !3;
            Some((id, here))
        })
    }

    pub fn msi(&self) -> Option<Msi> {
        let (_, cap) = self.capabilities().find(|(id, at)| *id == CAP_MSI && at + 12 <= self.0.len())?;
        let ctrl = self.0.read16(cap + 2);
        let is_64bit = ctrl & (1 << 7) != 0;
        let need = if is_64bit { 16 } else { 12 };
        (cap + need <= self.0.len()).then_some(Msi { cap, is_64bit })
    }

    pub fn msix(&self) -> Option<Msix> {
        let (_, cap) = self.capabilities().find(|(id, at)| *id == CAP_MSIX && at + 8 <= self.0.len())?;
        let table = self.0.read32(cap + 4);
        Some(Msix { cap, vectors: (self.0.read16(cap + 2) & 0x7FF) + 1, bar: (table & 7) as u8, offset: table & !7 })
    }

    pub fn bar_address(&self, index: usize) -> Option<(u64, bool)> {
        let count = match self.header() {
            0 => 6,
            1 => 2,
            _ => 0,
        };
        if index >= count {
            return None;
        }
        let lo = self.0.read32(0x10 + index * 4);
        if lo & 1 != 0 {
            return None;
        }
        let wide = lo >> 1 & 3 == 2;
        if wide && index + 1 >= count {
            return None;
        }
        let hi = if wide { self.0.read32(0x14 + index * 4) } else { 0 };
        Some(((hi as u64) << 32 | (lo & !0xF) as u64, wide))
    }

    pub fn probe_bar(&self, index: usize) -> Option<Bar> {
        let (base, _) = self.bar_address(index)?;
        let (bits, _) = self.bar_size(index)?;
        if base == 0 || base & ((1 << bits) - 1) != 0 {
            return None;
        }
        Some(Bar { base, bits })
    }

    pub fn bar_size(&self, index: usize) -> Option<(u8, bool)> {
        let (_, wide) = self.bar_address(index)?;
        let (lo_at, hi_at) = (0x10 + index * 4, 0x14 + index * 4);
        let command = self.0.read16(4);
        self.0.write16(4, command & !(COMMAND_MEMORY | 1));
        let lo = self.0.read32(lo_at);
        self.0.write32(lo_at, !0);
        let low = self.0.read32(lo_at) & !0xF;
        let mut mask = low as u64 | 0xFFFF_FFFF_0000_0000;
        self.0.write32(lo_at, lo);
        let mut high = 0;
        if wide {
            let hi = self.0.read32(hi_at);
            self.0.write32(hi_at, !0);
            high = self.0.read32(hi_at);
            mask = (mask & 0xFFFF_FFFF) | (high as u64) << 32;
            self.0.write32(hi_at, hi);
        }
        self.0.write16(4, command);
        if low == 0 && high == 0 {
            return None;
        }
        let bits = mask.trailing_zeros() as u8;
        if bits >= 48 || mask != !0u64 << bits {
            return None;
        }
        Some((bits, lo & 1 << 3 != 0))
    }

    pub fn set_bar(&self, index: usize, base: u64) {
        let Some((_, wide)) = self.bar_address(index) else { return };
        let command = self.0.read16(4);
        self.0.write16(4, command & !(COMMAND_MEMORY | 1));
        let lo_at = 0x10 + index * 4;
        self.0.write32(lo_at, base as u32 | (self.0.read32(lo_at) & 0xF));
        if wide {
            self.0.write32(lo_at + 4, (base >> 32) as u32);
        }
        self.0.write16(4, command);
    }
}
