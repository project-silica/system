#![no_main]

use libfuzzer_sys::fuzz_target;
use silica_inet::{IpAddr, Ipv6, Mac, dhcpv6, dns, icmpv6, ipv6, ndp, tcp, udp};

fuzz_target!(|data: &[u8]| {
    let mac = Mac([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
    let mut state = ndp::Ipv6State::new(mac, 1_000_000_000);
    let mut cache = ndp::NeighborCache::new();

    if let Ok(pkt) = ipv6::parse(data) {
        let mut out = [0u8; 256];
        let _ = ipv6::build(&mut out, pkt.dst, pkt.src, pkt.next_header, 64, &pkt.payload[..pkt.payload.len().min(128)]);
        match pkt.next_header {
            ipv6::ICMPV6 => {
                if let Ok(msg) = icmpv6::parse(pkt.payload, pkt.src, pkt.dst) {
                    match msg {
                        icmpv6::Message::RouterAdvertisement(ra) => {
                            state.on_ra(pkt.src, &ra, &mut cache, 2_000_000_000);
                        }
                        icmpv6::Message::NeighborSolicitation { target, src_mac } => {
                            if let Some(m) = src_mac {
                                cache.learn(pkt.src, m, 2_000_000_000);
                            }
                            let _ = icmpv6::build_neighbor_advertisement(
                                &mut out,
                                target,
                                pkt.src,
                                target,
                                icmpv6::NA_SOLICITED | icmpv6::NA_OVERRIDE,
                                Some(mac),
                            );
                        }
                        icmpv6::Message::NeighborAdvertisement { target, target_mac, .. } => {
                            if let Some(m) = target_mac {
                                cache.learn(target, m, 2_000_000_000);
                            }
                        }
                        icmpv6::Message::EchoRequest { id, seq, data: body } => {
                            let _ = icmpv6::build_echo(&mut out, pkt.dst, pkt.src, true, id, seq, &body[..body.len().min(128)]);
                        }
                        _ => {}
                    }
                }
            }
            ipv6::UDP => {
                if let Ok(d) = udp::parse_v6(pkt.payload, pkt.src, pkt.dst) {
                    let _ = udp::build_v6(&mut out, pkt.dst, d.dst_port, pkt.src, d.src_port, &d.data[..d.data.len().min(128)]);
                    let _ = dhcpv6::parse_reply(d.data, [0x12, 0x34, 0x56], mac);
                    let _ = dns::parse_response_ip(d.data, 0x1234, true, true);
                }
            }
            ipv6::TCP => {
                let _ = tcp::parse_v6(pkt.payload, pkt.src, pkt.dst);
            }
            _ => {}
        }
    }

    // Also fuzz direct sub-parsers without waiting for IPv6 checksum mutation.
    let src = Ipv6::link_local_from_mac(Mac([0x52, 0x55, 0, 0, 0, 1]));
    let dst = state.link_local;
    let _ = icmpv6::parse(data, src, dst);
    let _ = dhcpv6::parse_reply(data, [0x12, 0x34, 0x56], mac);
    let _ = dns::parse_response_ip(data, 0x1234, true, true);
    let _ = udp::parse_v6(data, src, dst);
    let _ = tcp::parse_ip(data, IpAddr::V6(src), IpAddr::V6(dst));
});
