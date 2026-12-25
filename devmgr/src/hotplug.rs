use silica_driver::pci::{CAP_EXPRESS, COMMAND_MASTER, COMMAND_MEMORY, Config};

pub const HOTPLUG: u64 = 1 << 33;

const CAPS: usize = 0x02;
const LINK_CAPS: usize = 0x0C;
const LINK_REPORTING: u32 = 1 << 20;
const LINK_STATUS: usize = 0x12;
const SLOT_CAPS: usize = 0x14;
const SLOT_CONTROL: usize = 0x18;
const SLOT_STATUS: usize = 0x1A;
const SLOT_IMPLEMENTED: u16 = 1 << 8;
const HOT_PLUG_CAPABLE: u32 = 1 << 6;
const POWER_CONTROLLER: u32 = 1 << 1;
const POWER_INDICATOR: u16 = 3 << 8;
const INDICATOR_ON: u16 = 1 << 8;
const POWER_OFF: u16 = 1 << 10;
const BUTTON_ENABLE: u16 = 1;
const PRESENCE_ENABLE: u16 = 1 << 3;
const INTERRUPT_ENABLE: u16 = 1 << 5;
const LINK_ENABLE: u16 = 1 << 12;
const BUTTON_PRESSED: u16 = 1;
const PRESENCE_CHANGED: u16 = 1 << 3;
const COMMAND_COMPLETED: u16 = 1 << 4;
const PRESENT: u16 = 1 << 6;
const LINK_CHANGED: u16 = 1 << 8;
const LINK_ACTIVE: u16 = 1 << 13;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Arrived,
    Leaving,
    Left,
    Replaced,
}

pub fn classify(was: bool, status: u16) -> (Option<Change>, bool) {
    let now = status & PRESENT != 0;
    let change = match (was, now) {
        (false, true) => Some(Change::Arrived),
        (true, false) => Some(Change::Left),
        (true, true) if status & BUTTON_PRESSED != 0 => Some(Change::Leaving),
        (true, true) if status & PRESENCE_CHANGED != 0 => Some(Change::Replaced),
        _ => None,
    };
    (change, now)
}

pub fn to_clear(status: u16) -> u16 {
    status & (BUTTON_PRESSED | PRESENCE_CHANGED | COMMAND_COMPLETED | LINK_CHANGED)
}

pub fn buses_valid(bus: u8, secondary: u8, subordinate: u8, last: u8, others: &[(u8, u8)]) -> bool {
    let behind = |a: (u8, u8), b: (u8, u8)| b.0 < a.0 && a.1 <= b.1;
    secondary > bus
        && secondary <= subordinate
        && subordinate <= last
        && others.iter().all(|&o| {
            let disjoint = o.1 < secondary || subordinate < o.0;
            let own = (secondary, subordinate);
            disjoint || behind(own, o) || behind(o, own)
        })
}

pub type Misfit = (usize, u8, Option<(u64, u64)>, Option<(u64, u64)>);

#[derive(Clone, Copy, Debug)]
struct Window {
    next: u64,
    end: u64,
}

impl Window {
    fn take(&mut self, bits: u8, wide: bool) -> Option<u64> {
        let size = 1u64 << bits;
        let at = self.next.checked_add(size - 1)? & !(size - 1);
        let end = at.checked_add(size)?;
        let limit = if wide { self.end } else { self.end.min(1 << 32) };
        (end <= limit).then(|| {
            self.next = end;
            at
        })
    }
}

pub struct Port {
    pub id: u32,
    pub config: Config,
    express: usize,
    pub secondary: u8,
    pub subordinate: u8,
    memory: Option<Window>,
    prefetchable: Option<Window>,
    windows: (Option<Window>, Option<Window>),
    pub occupied: bool,
    powered: bool,
    pub link_interrupt: bool,
}

impl Port {
    pub fn of(id: u32, config: Config) -> Option<Port> {
        let (_, express) = config.capabilities().find(|(c, _)| *c == CAP_EXPRESS)?;
        let r = config.registers();
        if r.read16(express + CAPS) & SLOT_IMPLEMENTED == 0 || r.read32(express + SLOT_CAPS) & HOT_PLUG_CAPABLE == 0 {
            return None;
        }
        let window = |base: u64, limit: u64| (base <= limit).then_some(Window { next: base, end: limit.saturating_add(1) });
        let memory = window(((r.read16(0x20) & 0xFFF0) as u64) << 16, ((r.read16(0x22) & 0xFFF0) as u64) << 16 | 0xF_FFFF);
        let (pb, pl) = (r.read16(0x24), r.read16(0x26));
        let wide = pb & 0xF == 1;
        let upper = |at: usize| if wide { (r.read32(at) as u64) << 32 } else { 0 };
        let prefetchable = window(((pb & 0xFFF0) as u64) << 16 | upper(0x28), ((pl & 0xFFF0) as u64) << 16 | 0xF_FFFF | upper(0x2C));
        let occupied = r.read16(express + SLOT_STATUS) & PRESENT != 0;
        let windows = (memory, prefetchable);
        let powered = r.read32(express + SLOT_CAPS) & POWER_CONTROLLER != 0;
        Some(Port {
            id,
            config,
            express,
            secondary: r.read8(0x19),
            subordinate: r.read8(0x1A),
            memory,
            prefetchable,
            windows,
            occupied,
            powered,
            link_interrupt: false,
        })
    }

    pub fn arm(&mut self) {
        let r = self.config.registers();
        self.link_interrupt = r.read32(self.express + LINK_CAPS) & LINK_REPORTING != 0;
        r.write16(4, r.read16(4) | COMMAND_MEMORY | COMMAND_MASTER);
        if let Some(m) = self.config.msix() {
            r.write16(m.cap + 2, (r.read16(m.cap + 2) | 1 << 15) & !(1 << 14));
        }
        r.write16(
            self.express + SLOT_CONTROL,
            r.read16(self.express + SLOT_CONTROL) | BUTTON_ENABLE | PRESENCE_ENABLE | LINK_ENABLE | INTERRUPT_ENABLE,
        );
    }

    pub fn power(&self, on: bool) {
        let r = self.config.registers();
        if self.powered {
            let control = r.read16(self.express + SLOT_CONTROL) & !(POWER_OFF | POWER_INDICATOR);
            r.write16(self.express + SLOT_CONTROL, control | if on { INDICATOR_ON } else { POWER_OFF | POWER_INDICATOR });
        }
    }

    pub fn link_up(&self) -> bool {
        self.config.registers().read16(self.express + LINK_STATUS) & LINK_ACTIVE != 0
    }

    pub fn changed(&mut self) -> Option<Change> {
        let r = self.config.registers();
        let status = r.read16(self.express + SLOT_STATUS);
        let news = to_clear(status);
        if news != 0 {
            r.write16(self.express + SLOT_STATUS, news);
        }
        let (change, now) = classify(self.occupied, status);
        self.occupied = now;
        if !now || change == Some(Change::Replaced) {
            self.empty();
        }
        change
    }

    pub fn empty(&mut self) {
        (self.memory, self.prefetchable) = self.windows;
    }

    pub fn place(&mut self, f: &Config) -> Result<(), Misfit> {
        let mut i = 0;
        while i < 6 {
            let Some((_, wide)) = f.bar_address(i) else {
                i += 1;
                continue;
            };
            if let Some((bits, prefetch)) = f.bar_size(i) {
                let bits = bits.max(12);
                let mut at = None;
                if prefetch {
                    at = self.prefetchable.as_mut().and_then(|w| w.take(bits, wide));
                }
                if at.is_none() {
                    at = self.memory.as_mut().and_then(|w| w.take(bits, wide));
                }
                let Some(at) = at else {
                    let w = |w: Option<Window>| w.map(|w| (w.next, w.end));
                    return Err((i, bits, w(self.memory), w(self.prefetchable)));
                };
                f.set_bar(i, at);
            }
            i += if wide { 2 } else { 1 };
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_swap_between_two_reads_is_a_replacement() {
        assert_eq!(classify(true, PRESENT | PRESENCE_CHANGED), (Some(Change::Replaced), true));
        assert_eq!(classify(true, PRESENT | PRESENCE_CHANGED | LINK_CHANGED), (Some(Change::Replaced), true));
        assert_eq!(classify(true, PRESENT | LINK_CHANGED), (None, true));
        assert_eq!(classify(false, PRESENT | PRESENCE_CHANGED), (Some(Change::Arrived), true));
        assert_eq!(classify(true, PRESENCE_CHANGED), (Some(Change::Left), false));
        assert_eq!(classify(true, PRESENT | BUTTON_PRESSED | PRESENCE_CHANGED), (Some(Change::Leaving), true));
        assert_eq!(classify(false, 0), (None, false));
    }

    #[test]
    fn only_the_bits_read_are_cleared() {
        assert_eq!(to_clear(PRESENT | PRESENCE_CHANGED), PRESENCE_CHANGED);
        assert_eq!(to_clear(PRESENT | LINK_ACTIVE_IN_STATUS_NEVER), 0);
        assert_eq!(to_clear(0xFFFF), BUTTON_PRESSED | PRESENCE_CHANGED | COMMAND_COMPLETED | LINK_CHANGED);
    }
    const LINK_ACTIVE_IN_STATUS_NEVER: u16 = 1 << 13;

    #[test]
    fn bus_numbers_a_bridge_cannot_own_are_refused() {
        let others = [(1, 1), (2, 4), (3, 3)];
        assert!(buses_valid(0, 5, 5, 255, &others));
        assert!(buses_valid(2, 3, 3, 255, &[(1, 1), (2, 4)]), "nested in its parent's range");
        assert!(!buses_valid(0, 0, 0, 255, &others), "its own bus (bus 0 is the machine's)");
        assert!(!buses_valid(4, 2, 2, 255, &[]), "below its own bus");
        assert!(!buses_valid(0, 6, 5, 255, &others), "out of order");
        assert!(!buses_valid(0, 5, 9, 8, &others), "past the segment's last bus");
        assert!(!buses_valid(0, 1, 1, 255, &others), "another bridge's bus");
        assert!(!buses_valid(0, 3, 6, 255, &others), "overlapping another bridge's range");
        assert!(!buses_valid(0, 1, 5, 255, &[(1, 1)]), "another bridge starting at its own first bus");
    }
}
