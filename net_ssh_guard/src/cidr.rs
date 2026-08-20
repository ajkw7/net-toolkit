use anyhow::{Context, Result};
use ipnetwork::{IpNetwork, Ipv4Network, Ipv6Network};
use std::net::IpAddr;

/// Masks `ip` down to its network base before building the `IpNetwork`.
/// `Ipv4Network`/`Ipv6Network::new` store the address as given, unmasked,
/// and `Hash`/`Eq`/`Display` derive from that raw value — so without this,
/// two host IPs in the same subnet produce unequal `IpNetwork`s.
pub fn subnet(ip: IpAddr, mask: u8) -> Result<IpNetwork> {
    match ip {
        IpAddr::V4(addr) => {
            if mask > 32 {
                anyhow::bail!("invalid IPv4 subnet mask {mask}");
            }

            let net = Ipv4Network::new(addr, mask)
                .with_context(|| format!("invalid IPv4 subnet mask {mask}"))?;
            Ok(IpNetwork::V4(
                Ipv4Network::new(net.network(), mask).expect("prefix already validated"),
            ))
        }

        IpAddr::V6(addr) => {
            if mask > 128 {
                anyhow::bail!("invalid IPv6 subnet mask {mask}");
            }

            let net = Ipv6Network::new(addr, mask)
                .with_context(|| format!("invalid IPv6 subnet mask {mask}"))?;
            Ok(IpNetwork::V6(
                Ipv6Network::new(net.network(), mask).expect("prefix already validated"),
            ))
        }
    }
}

/// Whether `a` and `b` share any address, checked in both directions.
pub fn overlaps(a: &IpNetwork, b: &IpNetwork) -> bool {
    match (a, b) {
        (IpNetwork::V4(a), IpNetwork::V4(b)) => a.contains(b.network()) || b.contains(a.network()),
        (IpNetwork::V6(a), IpNetwork::V6(b)) => a.contains(b.network()) || b.contains(a.network()),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subnet_canonicalizes_different_hosts_in_the_same_range_to_one_key() {
        let a = subnet("203.0.113.5".parse().unwrap(), 24).unwrap();
        let b = subnet("203.0.113.9".parse().unwrap(), 24).unwrap();

        assert_eq!(a, b);

        let mut set = std::collections::HashSet::new();
        set.insert(a);
        set.insert(b);
        assert_eq!(set.len(), 1);
    }

    #[test]
    fn subnet_display_shows_the_network_base_not_the_host() {
        let net = subnet("203.0.113.77".parse().unwrap(), 24).unwrap();
        assert_eq!(net.to_string(), "203.0.113.0/24");
    }

    #[test]
    fn subnet_v6_canonicalizes_too() {
        let a = subnet("2001:db8::1".parse().unwrap(), 48).unwrap();
        let b = subnet("2001:db8::dead:beef".parse().unwrap(), 48).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.to_string(), "2001:db8::/48");
    }

    #[test]
    fn overlaps_detects_host_inside_wider_subnet_either_direction() {
        let host: IpNetwork = "203.0.113.7/32".parse().unwrap();
        let wide: IpNetwork = "203.0.113.0/24".parse().unwrap();
        assert!(overlaps(&host, &wide));
        assert!(overlaps(&wide, &host));
    }

    #[test]
    fn overlaps_is_false_for_disjoint_networks() {
        let a: IpNetwork = "203.0.113.0/24".parse().unwrap();
        let b: IpNetwork = "198.51.100.0/24".parse().unwrap();
        assert!(!overlaps(&a, &b));
    }

    #[test]
    fn overlaps_is_false_across_address_families() {
        let a: IpNetwork = "203.0.113.0/24".parse().unwrap();
        let b: IpNetwork = "2001:db8::/48".parse().unwrap();
        assert!(!overlaps(&a, &b));
    }
}
