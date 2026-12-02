//! The network stack's settings, as the owner provisions them for a machine
//! (the boot archive's `net.config`) or a test image's command line gives
//! them (`netd.<key>=<value>`): words `<key>=<value>`, separated by spaces
//! or line ends, `#` to the end of a line a comment.
//!
//! - `address=<address>/<prefix>`: the interface's address, held for ever
//!   (no DHCP), with `router=<address>` and `dns=<address>,...` (at most
//!   three) if the network has them;
//! - `ntp=<address>[:<port>]`: the time server to ask, in place of those a
//!   lease names.
//!
//! A word that is none of these, a key given twice, or a value that does not
//! parse is an error naming it: the stack stops rather than guess (a
//! mistyped address is never silently DHCP).

use crate::Ipv4;
use crate::dhcp_client::Lease;

/// What the settings say.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// The address to hold, as a lease that never ends; `None`: DHCP.
    pub lease: Option<Lease>,
    /// The time server; `None`: those the lease names.
    pub ntp: Option<(Ipv4, u16)>,
}

/// Read `text` (see the module).
pub fn parse(text: &str) -> Result<Settings, &'static str> {
    let (mut address, mut router, mut dns, mut ntp) = (None, None, None, None);
    for word in text.lines().flat_map(|l| l.split('#').next().unwrap_or("").split_ascii_whitespace()) {
        let (key, value) = word.split_once('=').ok_or("a setting is not <key>=<value>")?;
        let slot = match key {
            "address" => &mut address,
            "router" => &mut router,
            "dns" => &mut dns,
            "ntp" => &mut ntp,
            _ => return Err("a setting names a key the network stack does not have"),
        };
        if slot.replace(value).is_some() {
            return Err("a setting is given twice");
        }
    }
    let ntp = match ntp {
        None => None,
        Some(v) => {
            let (a, port) = v.split_once(':').unwrap_or((v, "123"));
            let a = a.parse::<Ipv4>().map_err(|_| "the ntp setting is not <address>[:<port>]")?;
            let port = port.parse::<u16>().ok().filter(|p| *p != 0).ok_or("the ntp setting is not <address>[:<port>]")?;
            Some((a, port))
        }
    };
    let Some(a) = address else {
        if router.is_some() || dns.is_some() {
            return Err("the router and dns settings need an address setting");
        }
        return Ok(Settings { lease: None, ntp });
    };
    let (address, prefix) = a.split_once('/').ok_or("the address setting is not <address>/<prefix>")?;
    let address = address.parse::<Ipv4>().map_err(|_| "the address setting is not <address>/<prefix>")?;
    let prefix = prefix.parse::<u8>().ok().filter(|p| (1..=32).contains(p)).ok_or("the address setting's prefix is not 1 to 32")?;
    let router = match router {
        Some(r) => Some(r.parse::<Ipv4>().map_err(|_| "the router setting is not an address")?),
        None => None,
    };
    let mut servers = [Ipv4::from_u32(0); 3];
    for (k, d) in dns.unwrap_or("").split(',').filter(|d| !d.is_empty()).enumerate() {
        *servers.get_mut(k).ok_or("the dns setting names more than three servers")? =
            d.parse::<Ipv4>().map_err(|_| "the dns setting is not addresses")?;
    }
    Ok(Settings {
        lease: Some(Lease {
            address,
            prefix,
            router,
            dns: servers,
            ntp: [Ipv4::UNSPECIFIED; 3],
            server: Ipv4::from_u32(0),
            seconds: u32::MAX,
            renew_at: u64::MAX,
            rebind_at: u64::MAX,
            expires_at: u64::MAX,
        }),
        ntp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4 {
        s.parse().unwrap()
    }

    /// A server's file: an address held for ever, its router, two name
    /// servers and a time server, laid out as a person writes it.
    #[test]
    fn a_provisioned_file_gives_a_lease_that_never_ends() {
        let s = parse(
            "# the rack's network\naddress=192.0.2.10/24\nrouter=192.0.2.1   dns=192.0.2.53,198.51.100.53\nntp=192.0.2.123:4123 # local\n",
        )
        .unwrap();
        let l = s.lease.unwrap();
        assert_eq!((l.address, l.prefix, l.router), (ip("192.0.2.10"), 24, Some(ip("192.0.2.1"))));
        assert_eq!(l.dns, [ip("192.0.2.53"), ip("198.51.100.53"), Ipv4::from_u32(0)]);
        assert_eq!((l.seconds, l.expires_at), (u32::MAX, u64::MAX));
        assert_eq!(s.ntp, Some((ip("192.0.2.123"), 4123)));
        assert_eq!(parse("ntp=192.0.2.123").unwrap().ntp, Some((ip("192.0.2.123"), 123)));
    }

    /// Nothing, or comments alone: DHCP and the lease's time servers.
    #[test]
    fn an_empty_file_is_dhcp() {
        for t in ["", "\n\n", "# nothing here\n   # nor here"] {
            assert_eq!(parse(t), Ok(Settings::default()), "{t:?}");
        }
    }

    /// A mistake is said, never taken for DHCP or for another server.
    #[test]
    fn a_mistake_is_an_error_not_a_guess() {
        for (t, why) in [
            ("address=192.0.2.10", "the address setting is not <address>/<prefix>"),
            ("address=192.0.2.10/33", "the address setting's prefix is not 1 to 32"),
            ("address=192.0.2.300/24", "the address setting is not <address>/<prefix>"),
            ("router=192.0.2.1", "the router and dns settings need an address setting"),
            ("address=192.0.2.10/24 dns=1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4", "the dns setting names more than three servers"),
            ("address=192.0.2.10/24 address=192.0.2.11/24", "a setting is given twice"),
            ("adress=192.0.2.10/24", "a setting names a key the network stack does not have"),
            ("address", "a setting is not <key>=<value>"),
            ("ntp=192.0.2.123:0", "the ntp setting is not <address>[:<port>]"),
            ("ntp=time.example", "the ntp setting is not <address>[:<port>]"),
        ] {
            assert_eq!(parse(t), Err(why), "{t:?}");
        }
    }
}
