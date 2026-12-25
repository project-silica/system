use crate::{IpAddr, Ipv4, Ipv6};

#[derive(Clone, Copy, Debug, Default)]
pub struct Sum(u64);

impl Sum {
    pub fn new() -> Sum {
        Sum(0)
    }

    pub fn bytes(mut self, bytes: &[u8]) -> Sum {
        let (words, rest) = bytes.as_chunks::<2>();
        for w in words {
            self.0 += u16::from_be_bytes(*w) as u64;
        }
        if let [last] = rest {
            self.0 += (*last as u64) << 8;
        }
        self
    }

    pub fn add16(mut self, w: u16) -> Sum {
        self.0 += w as u64;
        self
    }

    pub fn pseudo(self, src: Ipv4, dst: Ipv4, protocol: u8, len: u16) -> Sum {
        self.bytes(&src.0).bytes(&dst.0).add16(protocol as u16).add16(len)
    }

    pub fn pseudo_v6(self, src: Ipv6, dst: Ipv6, next_header: u8, len: u32) -> Sum {
        self.bytes(&src.0).bytes(&dst.0).add16((len >> 16) as u16).add16((len & 0xFFFF) as u16).add16(next_header as u16)
    }

    pub fn pseudo_ip(self, src: IpAddr, dst: IpAddr, proto: u8, len: u32) -> Sum {
        match (src, dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => self.pseudo(s, d, proto, len as u16),
            (IpAddr::V6(s), IpAddr::V6(d)) => self.pseudo_v6(s, d, proto, len),
            _ => self,
        }
    }

    pub fn finish(self) -> u16 {
        let mut s = self.0;
        while s > 0xFFFF {
            s = (s & 0xFFFF) + (s >> 16);
        }
        !(s as u16)
    }
}

pub fn of(bytes: &[u8]) -> u16 {
    Sum::new().bytes(bytes).finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1071_example_and_self_check() {
        let b = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(of(&b), !0xddf2);
        let mut h = [0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0, 0, 0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7];
        let c = of(&h);
        assert_eq!(c, 0xb861, "the classic example header (Wikipedia, IPv4 header checksum)");
        h[10..12].copy_from_slice(&c.to_be_bytes());
        assert_eq!(of(&h), 0);
        assert_eq!(of(&[0xAB]), !0xAB00);
        assert_eq!(Sum::new().bytes(&b[..4]).bytes(&b[4..]).finish(), of(&b));
    }
}
