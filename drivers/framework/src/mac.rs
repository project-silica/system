pub fn usable(address: u64) -> bool {
    address & 0xFFFF_FFFF_FFFF != 0 && address & 1 == 0
}

pub fn local(id: u32) -> u64 {
    0x02 | 0x5E << 8 | (id as u64) << 16
}

pub struct Shown(pub u64);

impl core::fmt::Display for Shown {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for i in 0..6 {
            if i > 0 {
                f.write_str(":")?;
            }
            write!(f, "{:02x}", (self.0 >> (8 * i)) as u8)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multicast_and_zero_are_not_an_interfaces_own() {
        assert!(usable(0x5634_1200_5452));
        assert!(usable(local(0x10)));
        assert!(!usable(0x0100_005e_0001));
        assert!(!usable(0xFFFF_FFFF_FFFF));
        assert!(!usable(0));
        assert!(!usable(0xFFFF_0000_0000_0000));
        assert_eq!(local(0x10) & 0xFF, 0x02);
        assert_ne!(local(0x10), local(0x18));
    }
}
