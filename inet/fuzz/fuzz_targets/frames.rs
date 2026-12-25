#![no_main]

use libfuzzer_sys::fuzz_target;
use silica_inet::neighbours::Neighbours;
use silica_inet::{Ipv4, Mac};
use silica_inet::{arp, dhcp, ether, icmp, ipv4, ntp, tcp, udp};

const ME: (Ipv4, Mac) = (Ipv4([10, 0, 2, 15]), Mac([2, 0, 0, 0, 0, 1]));
const ROUTER: Ipv4 = Ipv4([10, 0, 2, 2]);
const ROUTER_MAC: Mac = Mac([0x52, 0x55, 10, 0, 2, 2]);

fn inside(outer: &[u8], inner: &[u8]) {
    let (o, i) = (outer.as_ptr() as usize, inner.as_ptr() as usize);
    assert!(i >= o && i + inner.len() <= o + outer.len(), "a view outside its input");
}

fuzz_target!(|frame: &[u8]| {
    let Ok(f) = ether::parse(frame) else { return };
    inside(frame, f.payload);
    if let Ok(a) = arp::parse(f.payload) {
        let mut t = Neighbours::<4>::new();
        t.asked(ROUTER);
        let _ = t.heard(
            &arp::Arp { op: arp::REPLY, sender_mac: ROUTER_MAC, sender_ip: ROUTER, target_mac: ME.1, target_ip: ME.0 },
            ME,
            Some(ROUTER),
            0,
        );
        let h = t.heard(&a, ME, Some(ROUTER), 1);
        assert_eq!(t.lookup(ROUTER, 2), Some(ROUTER_MAC), "an unsolicited packet moved the router");
        assert!(t.lookup(ME.0, 2).is_none() && h.learned.is_none_or(|(ip, _)| ip != ME.0 && ip != ROUTER));
    }
    let Ok(p) = ipv4::parse(f.payload) else { return };
    inside(f.payload, p.payload);
    if let Ok(m) = icmp::parse(p.payload) {
        inside(p.payload, m.data);
        if let Some((_, q)) = icmp::too_big(&m) {
            assert!(m.data.len() >= 28 && q.src.0 == m.data[12..16]);
        }
    }
    if let Ok(s) = tcp::parse(p.payload, p.src, p.dst) {
        inside(p.payload, s.data);
        let _ = tcp::reset_reply(&s);
    }
    if let Ok(d) = udp::parse(p.payload, p.src, p.dst) {
        inside(p.payload, d.data);
        let _ = dhcp::parse(d.data);
        if let Ok(reply) = ntp::parse(d.data) {
            for stamp in [reply.receive, reply.transmit] {
                if let Some(ns) = ntp::to_unix_ns(stamp) {
                    assert!(stamp.wrapping_sub(ntp::from_unix_ns(ns)) <= 5);
                }
            }
            if let (Some(t2), Some(t3), Some(t1)) =
                (ntp::to_unix_ns(reply.receive), ntp::to_unix_ns(reply.transmit), ntp::to_unix_ns(reply.originate))
            {
                let t4 = t1.wrapping_add(u64::from(d.src_port) << 20);
                if let Ok((shift, delay)) = ntp::judge(t1, t2, t3, t4) {
                    assert!((0..=ntp::DELAY_MOST).contains(&delay) && shift.unsigned_abs() <= ntp::STEP_MOST);
                }
            }
        }
    }
    let _ = dhcp::parse(p.payload);
});
