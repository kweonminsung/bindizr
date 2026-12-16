use bindizr_core::dns::address::DEFAULT_DNS_PORT;

use super::*;

/// Convert address text into the targets the service stores.
fn to_addresses(values: &[&str]) -> Vec<AddressTarget> {
    values
        .iter()
        .map(|value| AddressTarget::parse(value, DEFAULT_DNS_PORT))
        .collect()
}

/// Verify that either IP family matches regardless of port, without resolving earlier hostnames.
#[tokio::test]
async fn acl_matches_literal_addresses_without_resolving_hostnames() {
    let addresses = to_addresses(&[
        "no-such-host.invalid:53",
        "192.0.2.10:5353",
        "[2001:db8::10]:853",
    ]);
    let cache = AddressCache::new();

    for ip in ["192.0.2.10", "2001:db8::10"] {
        assert!(
            matches_client_address(&cache, addresses.iter(), ip.parse::<IpAddr>().unwrap()).await,
            "ip={ip}"
        );
    }

    assert!(!cache.entries.contains_key("no-such-host.invalid:53"));
}

/// Verify that unmatched clients are denied, including when the registry is empty.
#[tokio::test]
async fn acl_rejects_unconfigured_addresses() {
    let cache = AddressCache::new();
    let client_ip = "192.0.2.11".parse::<IpAddr>().unwrap();
    assert!(!matches_client_address(&cache, to_addresses(&[]).iter(), client_ip).await);
    assert!(!matches_client_address(&cache, to_addresses(&["192.0.2.10"]).iter(), client_ip).await);
}

/// Verify that successful and failed resolutions are reused under the canonical hostname key.
#[tokio::test]
async fn hostname_entries_reuse_cached_resolutions() {
    let addresses = to_addresses(&["Missing.Example.", "Bind9.Example."]);
    let cache = AddressCache::new();
    let client_ip = "192.0.2.10".parse::<IpAddr>().unwrap();
    cache
        .entries
        .insert("missing.example:53".to_string(), Vec::new())
        .await;
    cache
        .entries
        .insert("bind9.example:53".to_string(), vec![client_ip])
        .await;

    assert!(matches_client_address(&cache, addresses.iter(), client_ip).await);
    assert!(
        !matches_client_address(
            &cache,
            addresses.iter(),
            "192.0.2.11".parse::<IpAddr>().unwrap()
        )
        .await
    );
    assert_eq!(
        cache.entries.get("missing.example:53").await,
        Some(Vec::new())
    );
    assert_eq!(
        cache.entries.get("bind9.example:53").await,
        Some(vec![client_ip])
    );
}

/// Verify that refreshing an entry gives its new resolution the corresponding lifetime.
#[test]
fn acl_cache_applies_resolution_lifetime_on_create_and_refresh() {
    let now = Instant::now();
    let key = "bind9.example:53".to_string();
    let ip = "192.0.2.10".parse::<IpAddr>().unwrap();

    for (ips, ttl) in [(vec![ip], RESOLVED_TTL), (Vec::new(), RESOLVE_FAILURE_TTL)] {
        assert_eq!(
            AddressExpiry.expire_after_create(&key, &ips, now),
            Some(ttl)
        );
        assert_eq!(
            AddressExpiry.expire_after_update(&key, &ips, now, Some(Duration::ZERO)),
            Some(ttl)
        );
    }
}
