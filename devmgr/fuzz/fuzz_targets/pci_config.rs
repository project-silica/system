#![no_main]

use devmgr::hotplug::Port;
use libfuzzer_sys::fuzz_target;
use silica_driver::Device;
use silica_driver::pci::Config;
use silica_driver::virtio::Transport;
use silica_rt::mmio::Mmio;

struct Area(Vec<u64>);

impl Area {
    fn new(bytes: usize) -> Area {
        Area(vec![0; bytes.div_ceil(8)])
    }
    fn filled(bytes: usize, from: &[u8]) -> Area {
        let a = Area::new(bytes);
        let n = from.len().min(bytes);
        unsafe { core::ptr::copy_nonoverlapping(from.as_ptr(), a.0.as_ptr() as *mut u8, n) };
        a
    }
    fn mmio(&self) -> Mmio {
        unsafe { Mmio::new(self.0.as_ptr() as usize, self.0.len() * 8) }
    }
    fn range(&self) -> core::ops::Range<usize> {
        let at = self.0.as_ptr() as usize;
        at..at + self.0.len() * 8
    }
}

fn inside(m: Mmio, r: &core::ops::Range<usize>) -> bool {
    m.addr() >= r.start && m.addr() + m.len() <= r.end
}

fuzz_target!(|data: &[u8]| {
    let (port_bytes, device_bytes) = data.split_at(data.len().min(256));
    let port_space = Area::filled(4096, port_bytes);
    let device_space = Area::filled(4096, device_bytes);
    let bars: Vec<Area> = (0..6).map(|_| Area::new(16 * 1024)).collect();

    for space in [&port_space, &device_space] {
        let c = Config::new(space.mmio());
        let _ = (c.vendor(), c.device(), c.class(), c.header(), c.multifunction(), c.secondary_bus());
        let caps: Vec<(u8, usize)> = c.capabilities().collect();
        assert!(caps.len() <= 48, "a capability list that does not end");
        assert!(caps.iter().all(|&(_, at)| (0x40..=0xFC).contains(&at) && at % 4 == 0), "a capability outside the list's range");
        if let Some(m) = c.msix() {
            assert!(m.vectors >= 1 && m.vectors <= 2048 && m.bar < 8);
        }
        for i in 0..8 {
            let _ = c.bar_address(i);
        }

        let device = Device::over(space.mmio(), core::array::from_fn(|i| Some(bars[i].mmio())), 8);
        if let Some(m) = device.config().msix() {
            for index in 0..m.vectors.min(9) {
                if let Ok((_, entry)) = device.msix_entry(index) {
                    assert!(entry.len() == 16 && bars.iter().any(|b| inside(entry, &b.range())), "an MSI-X entry outside its BAR");
                }
            }
        }
        if let Ok(t) = Transport::new(&device) {
            if let Some(d) = t.device_config() {
                assert!(bars.iter().any(|b| inside(d, &b.range())), "virtio registers outside the device's BARs");
            }
            let _ = (t.status(), t.queues(), t.config_generation());
        }
    }

    let Some(mut port) = Port::of(1, Config::new(port_space.mmio())) else { return };
    if devmgr::hotplug::buses_valid(0, port.secondary, port.subordinate, 255, &[(1, 1)]) {
        assert!(port.secondary > 0 && port.secondary <= port.subordinate && port.secondary != 1, "bus numbers no port can own were taken");
    }
    port.arm();
    let _ = port.changed();
    let arrived = Config::new(device_space.mmio());
    let r = port_space.mmio();
    let memory = ((r.read16(0x20) as u64 & 0xFFF0) << 16, ((r.read16(0x22) as u64 & 0xFFF0) << 16) | 0xF_FFFF);
    let (pb, pl) = (r.read16(0x24) as u64, r.read16(0x26) as u64);
    let upper = |at: usize| if pb & 0xF == 1 { (r.read32(at) as u64) << 32 } else { 0 };
    let prefetchable = ((pb & 0xFFF0) << 16 | upper(0x28), ((pl & 0xFFF0) << 16) | 0xF_FFFF | upper(0x2C));
    let within =
        |(base, limit): (u64, u64), at: u64, size: u64| base <= limit && at >= base && at.checked_add(size - 1).is_some_and(|e| e <= limit);
    if port.place(&arrived).is_ok() {
        let mut i = 0;
        while i < 6 {
            let Some((at, wide)) = arrived.bar_address(i) else {
                i += 1;
                continue;
            };
            if let Some((bits, _)) = arrived.bar_size(i) {
                let size = 1u64 << bits.max(12);
                assert!(at & (size - 1) == 0, "a BAR placed at an address not a multiple of its size");
                assert!(
                    within(memory, at, size) || within(prefetchable, at, size),
                    "BAR {i} placed outside the port's windows: {at:#x} ({size:#x} bytes, windows {memory:x?} {prefetchable:x?})"
                );
            }
            i += if wide { 2 } else { 1 };
        }
    }
    let _ = port.changed();
});
