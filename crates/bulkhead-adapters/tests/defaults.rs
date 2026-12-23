use bulkhead_adapters::{AdapterEndpointConfig, HttpCapabilityConfig};
use bulkhead_core::CanonicalHost;
use std::time::Duration;

#[test]
fn restrictive_defaults() {
    let production = AdapterEndpointConfig::production();
    assert_eq!(production.timeout, Duration::from_secs(30));
    assert!(!production.egress_policy.allow_loopback_for_tests);
    assert_eq!(production.egress_policy.allowed_hosts.len(), 3);
    for name in ["api.cloudflare.com", "api.fly.io", "api.machines.dev"] {
        let host = CanonicalHost::parse(name).unwrap();
        assert!(production
            .egress_policy
            .allowed_hosts
            .iter()
            .any(|p| p.matches(&host)));
    }
    let http = HttpCapabilityConfig::default();
    assert!(http.https_only);
    assert!(http.allowed_path_prefixes.is_empty());
    assert!(http.egress_policy.allowed_hosts.is_empty());
    assert_eq!(http.max_response_bytes, 2 * 1024 * 1024);
}
