//! DNS-pinned egress guard: allowlist the host, resolve once, reject any non-public
//! address, then build an HTTP client that can only connect to the vetted addresses.

use casemate_core::{CasemateError, CanonicalHost, HostPattern, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

const BLOCKED_V4: &[([u8; 4], u32)] = &[
    ([0, 0, 0, 0], 8),
    ([10, 0, 0, 0], 8),
    ([100, 64, 0, 0], 10),
    ([127, 0, 0, 0], 8),
    ([169, 254, 0, 0], 16),
    ([172, 16, 0, 0], 12),
    ([192, 0, 0, 0], 24),
    ([192, 0, 2, 0], 24),
    ([192, 168, 0, 0], 16),
    ([198, 18, 0, 0], 15),
    ([198, 51, 100, 0], 24),
    ([203, 0, 113, 0], 24),
    ([224, 0, 0, 0], 4),
    ([240, 0, 0, 0], 4),
];

/// IPv6 ranges blocked outright.
const BLOCKED_V6: &[(u128, u32)] = &[
    (0, 128),                             // ::/128 unspecified
    (1, 128),                             // ::1/128 loopback
    (0, 96),                              // ::/96 deprecated IPv4-compatible
    (0xffff_u128 << 32, 96),              // ::ffff:0:0/96 IPv4-mapped
    (0xffff_u128 << 48, 96),              // ::ffff:0:0:0/96 IPv4-translated
    (0x0064_ff9b_0001_u128 << 80, 48),    // 64:ff9b:1::/48 RFC 8215 local-use translation
    (0x0100_u128 << 112, 64),             // 100::/64 RFC 6666 discard-only
    (0x2001_0000_u128 << 96, 32),         // 2001::/32 RFC 4380 Teredo
    (0x2001_0002_u128 << 96, 48),         // 2001:2::/48 RFC 5180 benchmarking
    (0x2001_0010_u128 << 96, 28),         // 2001:10::/28 RFC 4843 ORCHID
    (0x2001_0020_u128 << 96, 28),         // 2001:20::/28 RFC 7343 ORCHIDv2
    (0x2001_0db8_u128 << 96, 32),         // 2001:db8::/32 documentation
    (0x3fff_u128 << 112, 20),             // 3fff::/20 RFC 9637 documentation
    (0x5f00_u128 << 112, 16),             // 5f00::/16 RFC 9602 SRv6
    (0xfc00_u128 << 112, 7),              // fc00::/7 unique local
    (0xfe80_u128 << 112, 10),             // fe80::/10 link local
    (0xfec0_u128 << 112, 10),             // fec0::/10 deprecated site local
    (0xff00_u128 << 112, 8),              // ff00::/8 multicast
];

/// 64:ff9b::/96 NAT64 well-known prefix; embedded IPv4 in the low 32 bits.
const NAT64_PREFIX: u128 = 0x0064_ff9b_u128 << 96;
/// 2002::/16 6to4; embedded IPv4 in bits 80..112.
const SIX_TO_FOUR_PREFIX: u128 = 0x2002_u128 << 112;

fn v4_in(ip: u32, net: [u8; 4], prefix: u32) -> bool {
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    (ip & mask) == (u32::from_be_bytes(net) & mask)
}

fn v6_in(ip: u128, net: u128, prefix: u32) -> bool {
    let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
    (ip & mask) == (net & mask)
}

fn is_v4_blocked(ip: Ipv4Addr) -> bool {
    let bits = u32::from(ip);
    BLOCKED_V4.iter().any(|&(net, prefix)| v4_in(bits, net, prefix))
}

fn is_v6_blocked(ip: Ipv6Addr) -> bool {
    let bits = u128::from(ip);
    if BLOCKED_V6.iter().any(|&(net, prefix)| v6_in(bits, net, prefix)) {
        return true;
    }
    if v6_in(bits, NAT64_PREFIX, 96) {
        return is_v4_blocked(Ipv4Addr::from((bits & 0xffff_ffff) as u32));
    }
    if v6_in(bits, SIX_TO_FOUR_PREFIX, 16) {
        return is_v4_blocked(Ipv4Addr::from(((bits >> 80) & 0xffff_ffff) as u32));
    }
    false
}

/// True if `ip` is not a routable public unicast address.
pub fn is_ip_blocked(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_v4_blocked(v4),
        IpAddr::V6(v6) => is_v6_blocked(v6),
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressPolicy {
    /// Empty denies all egress.
    pub allowed_hosts: Vec<HostPattern>,
    /// Permits loopback addresses only (never other blocked ranges). Tests only.
    pub allow_loopback_for_tests: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedEndpoint {
    pub host: CanonicalHost,
    pub port: u16,
    pub pinned_addrs: Vec<SocketAddr>,
}

fn check_allowlist(host: &CanonicalHost, policy: &EgressPolicy) -> Result<()> {
    if policy.allowed_hosts.is_empty() {
        return Err(CasemateError::EgressBlocked(
            "egress allowlist is empty; all egress denied".into(),
        ));
    }
    if !policy.allowed_hosts.iter().any(|p| p.matches(host)) {
        return Err(CasemateError::EgressBlocked(format!(
            "host '{host}' is not in the egress allowlist"
        )));
    }
    Ok(())
}

fn validate_resolved_addrs(
    host: &CanonicalHost,
    addrs: Vec<SocketAddr>,
    policy: &EgressPolicy,
) -> Result<Vec<SocketAddr>> {
    let mut pinned: Vec<SocketAddr> = Vec::with_capacity(addrs.len());
    for addr in addrs {
        let ip = addr.ip();
        let loopback_exempt = policy.allow_loopback_for_tests && ip.is_loopback();
        if is_ip_blocked(ip) && !loopback_exempt {
            return Err(CasemateError::EgressBlocked(format!(
                "host '{host}' resolved to blocked address {ip}"
            )));
        }
        if !pinned.contains(&addr) {
            pinned.push(addr);
        }
    }
    if pinned.is_empty() {
        return Err(CasemateError::EgressBlocked(format!(
            "host '{host}' resolved to no addresses"
        )));
    }
    Ok(pinned)
}

/// Allowlist check, single DNS resolution, and address vetting. Fails closed on lookup
/// error, lookup timeout, empty result, or if ANY resolved address is blocked.
pub async fn resolve_and_validate(
    host: &CanonicalHost,
    port: u16,
    policy: &EgressPolicy,
) -> Result<ValidatedEndpoint> {
    check_allowlist(host, policy)?;
    if port == 0 {
        return Err(CasemateError::EgressBlocked("port 0 is not a valid egress port".into()));
    }
    let lookup = tokio::net::lookup_host((host.as_str(), port));
    let resolved = tokio::time::timeout(DNS_LOOKUP_TIMEOUT, lookup)
        .await
        .map_err(|_| CasemateError::EgressBlocked(format!("dns lookup timed out for '{host}'")))?
        .map_err(|e| CasemateError::EgressBlocked(format!("dns lookup failed for '{host}': {e}")))?;
    let pinned_addrs = validate_resolved_addrs(host, resolved.collect(), policy)?;
    Ok(ValidatedEndpoint {
        host: host.clone(),
        port,
        pinned_addrs,
    })
}

/// HTTPS-only pinned client.
pub fn build_pinned_http_client(
    endpoint: &ValidatedEndpoint,
    timeout: Duration,
) -> Result<reqwest::Client> {
    build_pinned_http_client_with_scheme(endpoint, timeout, true)
}

/// Client whose DNS for `endpoint.host` is fixed to the vetted addresses. Redirects and
/// proxies are disabled so the connection cannot be steered elsewhere. Callers must only
/// send requests to `endpoint.host`.
pub fn build_pinned_http_client_with_scheme(
    endpoint: &ValidatedEndpoint,
    timeout: Duration,
    https_only: bool,
) -> Result<reqwest::Client> {
    if endpoint.pinned_addrs.is_empty() {
        return Err(CasemateError::EgressBlocked(format!(
            "no pinned addresses for '{}'",
            endpoint.host
        )));
    }
    reqwest::Client::builder()
        .resolve_to_addrs(endpoint.host.as_str(), &endpoint.pinned_addrs)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .https_only(https_only)
        .connect_timeout(timeout)
        .timeout(timeout)
        .build()
        .map_err(|e| CasemateError::Internal(format!("failed to build pinned http client: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap_or_else(|_| panic!("bad test ip {s}"))
    }

    fn host(s: &str) -> CanonicalHost {
        CanonicalHost::parse(s).unwrap()
    }

    fn policy_for(pattern: &str, allow_loopback: bool) -> EgressPolicy {
        EgressPolicy {
            allowed_hosts: vec![HostPattern::parse(pattern).unwrap()],
            allow_loopback_for_tests: allow_loopback,
        }
    }

    #[test]
    fn blocks_every_ipv4_range_at_edges() {
        for s in [
            "0.0.0.0",
            "0.255.255.255",
            "10.0.0.0",
            "10.255.255.255",
            "100.64.0.0",
            "100.100.100.200",
            "100.127.255.255",
            "127.0.0.1",
            "127.255.255.255",
            "169.254.0.0",
            "169.254.169.254",
            "169.254.255.255",
            "172.16.0.0",
            "172.31.255.255",
            "192.0.0.0",
            "192.0.0.255",
            "192.0.2.0",
            "192.0.2.255",
            "192.168.0.0",
            "192.168.255.255",
            "198.18.0.0",
            "198.19.255.255",
            "198.51.100.0",
            "198.51.100.255",
            "203.0.113.0",
            "203.0.113.255",
            "224.0.0.0",
            "239.255.255.255",
            "240.0.0.0",
            "255.255.255.255",
        ] {
            assert!(is_ip_blocked(ip(s)), "{s} should be blocked");
        }
    }

    #[test]
    fn allows_public_ipv4_just_outside_ranges() {
        for s in [
            "1.1.1.1",
            "8.8.8.8",
            "9.255.255.255",
            "11.0.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "126.255.255.255",
            "128.0.0.0",
            "169.253.255.255",
            "169.255.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.1.0",
            "192.0.3.0",
            "192.167.255.255",
            "192.169.0.0",
            "198.17.255.255",
            "198.20.0.0",
            "198.51.99.255",
            "198.51.101.0",
            "203.0.112.255",
            "203.0.114.0",
            "223.255.255.255",
        ] {
            assert!(!is_ip_blocked(ip(s)), "{s} should be allowed");
        }
    }

    #[test]
    fn blocks_every_ipv6_range() {
        for s in [
            "::",
            "::1",
            "::7f00:1",          // IPv4-compatible 127.0.0.1
            "::808:808",         // IPv4-compatible, blocked regardless
            "::ffff:7f00:1",     // mapped 127.0.0.1
            "::ffff:808:808",    // mapped public, blocked regardless
            "::ffff:0:a00:1",    // translated 10.0.0.1
            "::ffff:0:808:808",  // translated public, blocked regardless
            "64:ff9b::7f00:1",   // NAT64 127.0.0.1
            "64:ff9b::a9fe:a9fe", // NAT64 169.254.169.254
            "64:ff9b::6464:64c8", // NAT64 100.100.100.200
            "fc00::1",
            "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fe80::1",
            "febf:ffff::1",
            "fec0::1",
            "ff00::",
            "ff02::1",
            "2001:db8::",
            "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
            "2002:7f00:1::1", // 6to4 127.0.0.1
            "2002:c0a8:101::1", // 6to4 192.168.1.1
            "64:ff9b:1::1", // RFC 8215 local-use NAT64
            "100::1",       // RFC 6666 discard-only
            "2001::1",      // RFC 4380 Teredo
            "2001:2::1",    // RFC 5180 benchmarking
            "2001:10::1",   // RFC 4843 ORCHID
            "2001:20::1",   // RFC 7343 ORCHIDv2
            "3fff::1",      // RFC 9637 documentation
            "5f00::1",      // RFC 9602 SRv6
        ] {
            assert!(is_ip_blocked(ip(s)), "{s} should be blocked");
        }
    }

    #[test]
    fn allows_public_ipv6() {
        for s in [
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "2001:db9::1",
            "2001:db7:ffff::1",
            "fbff::1",
            "64:ff9b::808:808",  // NAT64 8.8.8.8
            "2002:808:808::1",   // 6to4 8.8.8.8
        ] {
            assert!(!is_ip_blocked(ip(s)), "{s} should be allowed");
        }
    }

    #[tokio::test]
    async fn empty_allowlist_denies_all() {
        let err = resolve_and_validate(&host("api.example.com"), 443, &EgressPolicy::default())
            .await
            .unwrap_err();
        assert!(matches!(err, CasemateError::EgressBlocked(_)), "{err}");
    }

    #[tokio::test]
    async fn unlisted_host_denied_before_dns() {
        let policy = policy_for("*.pages.dev", false);
        for h in ["pages.dev", "evil-pages.dev", "pages.dev.attacker.com"] {
            let err = resolve_and_validate(&host(h), 443, &policy).await.unwrap_err();
            assert!(matches!(err, CasemateError::EgressBlocked(_)), "{h}: {err}");
        }
    }

    #[tokio::test]
    async fn port_zero_denied() {
        let policy = policy_for("api.example.com", false);
        let err = resolve_and_validate(&host("api.example.com"), 0, &policy)
            .await
            .unwrap_err();
        assert!(matches!(err, CasemateError::EgressBlocked(_)));
    }

    #[test]
    fn resolved_addresses_fail_closed() {
        let h = host("api.example.com");
        let strict = policy_for("api.example.com", false);
        let loose = policy_for("api.example.com", true);
        let public = SocketAddr::new(ip("1.1.1.1"), 443);
        let loop4 = SocketAddr::new(ip("127.0.0.1"), 443);
        let loop6 = SocketAddr::new(ip("::1"), 443);
        let private = SocketAddr::new(ip("10.0.0.5"), 443);
        let metadata = SocketAddr::new(ip("169.254.169.254"), 80);

        assert_eq!(validate_resolved_addrs(&h, vec![public, public], &strict).unwrap(), vec![public]);
        assert!(validate_resolved_addrs(&h, vec![], &strict).is_err());
        assert!(validate_resolved_addrs(&h, vec![public, private], &strict).is_err());
        assert!(validate_resolved_addrs(&h, vec![loop4], &strict).is_err());
        assert!(validate_resolved_addrs(&h, vec![metadata], &loose).is_err());
        assert!(validate_resolved_addrs(&h, vec![loop4, private], &loose).is_err());
        assert_eq!(
            validate_resolved_addrs(&h, vec![loop4, loop6], &loose).unwrap(),
            vec![loop4, loop6]
        );
    }

    #[test]
    fn pinned_client_builds_and_rejects_empty_pins() {
        let mut endpoint = ValidatedEndpoint {
            host: host("api.example.com"),
            port: 443,
            pinned_addrs: vec![SocketAddr::new(ip("1.1.1.1"), 443)],
        };
        assert!(build_pinned_http_client(&endpoint, Duration::from_secs(5)).is_ok());
        assert!(
            build_pinned_http_client_with_scheme(&endpoint, Duration::from_secs(5), false).is_ok()
        );
        endpoint.pinned_addrs.clear();
        let err = build_pinned_http_client(&endpoint, Duration::from_secs(5)).unwrap_err();
        assert!(matches!(err, CasemateError::EgressBlocked(_)));
    }
}
