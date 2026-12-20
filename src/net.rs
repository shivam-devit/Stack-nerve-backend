//! Client source address resolution and IP allowlist matching.
//!
//! The TCP peer address is authoritative. `X-Forwarded-For` is honoured only when the peer
//! is an explicitly configured trusted proxy; then the right-most address that is not itself a
//! trusted proxy is used. Arbitrary forwarded headers from clients are ignored.

use std::net::IpAddr;

use axum::http::HeaderMap;
use ipnet::IpNet;

/// Maximum allowlist entries per user.
pub const MAX_ALLOWLIST_ENTRIES: usize = 32;
/// Maximum forwarded hops inspected (bounded parsing).
const MAX_FORWARDED_HOPS: usize = 16;

#[derive(Debug, Clone, Default)]
pub struct TrustedProxies {
    networks: Vec<IpNet>,
}

impl TrustedProxies {
    pub fn new(networks: Vec<IpNet>) -> Self {
        Self { networks }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let ip: IpAddr = canonical(ip);
        self.networks.iter().any(|net| net.contains(&ip))
    }
}

/// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are treated as IPv4.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

pub fn resolve_client_ip(peer: IpAddr, headers: &HeaderMap, trusted: &TrustedProxies) -> IpAddr {
    let peer: IpAddr = canonical(peer);
    if !trusted.contains(peer) {
        return peer;
    }
    let Some(forwarded) = headers
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
    else {
        return peer;
    };
    let hops: Vec<&str> = forwarded.rsplit(',').take(MAX_FORWARDED_HOPS).collect();
    for hop in hops {
        match hop.trim().parse::<IpAddr>() {
            Ok(ip) if trusted.contains(ip) => continue,
            Ok(ip) => return canonical(ip),
            // Malformed entry: stop and use the last trusted hop rather than guessing.
            Err(_) => return peer,
        }
    }
    peer
}

/// Empty allowlist = no IP restriction.
pub fn allowlist_permits(allowlist: &[IpNet], ip: IpAddr) -> bool {
    if allowlist.is_empty() {
        return true;
    }
    let ip: IpAddr = canonical(ip);
    allowlist.iter().any(|net| net.contains(&ip))
}

/// Parse an address or CIDR; a bare address becomes a host network (/32 or /128).
/// Host bits are cleared (`10.1.2.3/8` -> `10.0.0.0/8`).
pub fn parse_network(input: &str) -> Option<IpNet> {
    let input: &str = input.trim();
    if let Ok(net) = input.parse::<IpNet>() {
        return Some(net.trunc());
    }
    input
        .parse::<IpAddr>()
        .ok()
        .map(|ip| IpNet::from(canonical(ip)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn untrusted_peer_ignores_forwarded_header() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        let resolved = resolve_client_ip(ip("203.0.113.9"), &headers, &TrustedProxies::default());
        assert_eq!(resolved, ip("203.0.113.9"));
    }

    #[test]
    fn trusted_proxy_uses_rightmost_untrusted_hop() {
        let trusted = TrustedProxies::new(vec!["10.0.0.0/8".parse().unwrap()]);
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("6.6.6.6, 198.51.100.7, 10.0.0.2"),
        );
        assert_eq!(
            resolve_client_ip(ip("10.0.0.1"), &headers, &trusted),
            ip("198.51.100.7")
        );

        headers.insert("x-forwarded-for", HeaderValue::from_static("garbage"));
        assert_eq!(
            resolve_client_ip(ip("10.0.0.1"), &headers, &trusted),
            ip("10.0.0.1")
        );
    }

    #[test]
    fn allowlist_matching_and_normalization() {
        let list = vec![
            parse_network("192.168.1.0/24").unwrap(),
            parse_network("::1").unwrap(),
        ];
        assert!(allowlist_permits(&list, ip("192.168.1.77")));
        assert!(allowlist_permits(&list, ip("::ffff:192.168.1.5")));
        assert!(allowlist_permits(&list, ip("::1")));
        assert!(!allowlist_permits(&list, ip("192.168.2.1")));
        assert!(!allowlist_permits(&list, ip("127.0.0.1")));
        assert!(allowlist_permits(&[], ip("8.8.8.8")));
        assert_eq!(
            parse_network("10.1.2.3/8").unwrap().to_string(),
            "10.0.0.0/8"
        );
        assert_eq!(
            parse_network("127.0.0.1").unwrap().to_string(),
            "127.0.0.1/32"
        );
        assert!(parse_network("not-an-ip").is_none());
    }
}
