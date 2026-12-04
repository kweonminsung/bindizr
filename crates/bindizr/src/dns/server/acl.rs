//! Access control for zone transfers: matches client addresses against the
//! enabled secondaries.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use bindizr_core::dns::address::AddressTarget;
use bindizr_service::error::ServiceError;
use bindizr_service::{dns_client, secondary};
use moka::Expiry;
use moka::future::Cache;

use crate::dns::server::DnsContext;

/// How long a resolved hostname is reused; an address changes rarely.
const RESOLVED_TTL: Duration = Duration::from_secs(60);

/// Failures are remembered too, so a dead resolver costs one lookup per window.
const RESOLVE_FAILURE_TTL: Duration = Duration::from_secs(5);

/// A resolver that never answers must not hold a DNS request open.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(2);

/// Capacity for remembered hostname resolutions, including failures.
const MAX_CACHED_HOSTS: u64 = 1024;

/// Expire both successful and failed resolutions from the time they were stored.
#[derive(Debug)]
struct AddressExpiry;

impl Expiry<String, Vec<IpAddr>> for AddressExpiry {
    /// Select the cache lifetime for a new resolution.
    fn expire_after_create(
        &self,
        _key: &String,
        addrs: &Vec<IpAddr>,
        _created_at: Instant,
    ) -> Option<Duration> {
        // A successful lookup always has at least one address.
        Some(if addrs.is_empty() {
            RESOLVE_FAILURE_TTL
        } else {
            RESOLVED_TTL
        })
    }

    /// Restart the cache lifetime using the replacement resolution.
    fn expire_after_update(
        &self,
        key: &String,
        addrs: &Vec<IpAddr>,
        updated_at: Instant,
        _duration_until_expiry: Option<Duration>,
    ) -> Option<Duration> {
        self.expire_after_create(key, addrs, updated_at)
    }
}

/// Hostname resolutions reused by secondary ACL checks until they expire.
#[derive(Debug)]
pub(crate) struct AddressCache {
    entries: Cache<String, Vec<IpAddr>>,
}

impl AddressCache {
    /// Build an empty resolution cache.
    pub(crate) fn new() -> Self {
        Self {
            entries: Cache::builder()
                .max_capacity(MAX_CACHED_HOSTS)
                .expire_after(AddressExpiry)
                .build(),
        }
    }
}

/// Check enabled secondary addresses afresh so changes affect the next transfer.
/// A direct IP match avoids hostname resolution.
pub(crate) async fn evaluate_client_access(
    dns_cx: &DnsContext,
    client_ip: IpAddr,
) -> Result<bool, ServiceError> {
    let secondaries = secondary::list_enabled(dns_cx.daemon()).await?;

    Ok(matches_client_address(
        &dns_cx.address_cache,
        secondaries.iter().map(|secondary| &secondary.address),
        client_ip,
    )
    .await)
}

/// Return whether the client IP matches one of the addresses. Literal IPs are
/// matched first, then hostnames are resolved through the ACL cache.
async fn matches_client_address<'a>(
    cache: &AddressCache,
    addresses: impl Iterator<Item = &'a AddressTarget> + Clone,
    client_ip: IpAddr,
) -> bool {
    if addresses
        .clone()
        .any(|address| matches!(address, AddressTarget::Socket(addr) if addr.ip() == client_ip))
    {
        return true;
    }

    for address in addresses {
        let AddressTarget::HostPort(host_port) = address else {
            continue;
        };

        let addrs = cache
            .entries
            .get_with_by_ref(host_port.as_str(), async {
                match dns_client::resolve_address_entry(address, RESOLVE_TIMEOUT).await {
                    Ok(addrs) => addrs.into_iter().map(|addr| addr.ip()).collect(),
                    Err(error) => {
                        log::warn!("Transfer ACL host '{address}' did not resolve: {error}");
                        Vec::new()
                    }
                }
            })
            .await;

        if addrs.contains(&client_ip) {
            return true;
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use bindizr_core::dns::address::DEFAULT_DNS_PORT;

    use super::*;

    /// Parse address targets as the service stores them.
    fn targets(values: &[&str]) -> Vec<AddressTarget> {
        values
            .iter()
            .map(|value| AddressTarget::parse(value, DEFAULT_DNS_PORT))
            .collect()
    }

    /// Verify that either IP family matches regardless of port, without resolving earlier hostnames.
    #[tokio::test]
    async fn acl_matches_literal_addresses_without_resolving_hostnames() {
        let addresses = targets(&[
            "no-such-host.invalid:53",
            "192.0.2.10:5353",
            "[2001:db8::10]:853",
        ]);
        let cache = AddressCache::new();

        for ip in ["192.0.2.10", "2001:db8::10"] {
            assert!(
                matches_client_address(&cache, addresses.iter(), ip.parse::<IpAddr>().unwrap())
                    .await
            );
        }

        assert!(!cache.entries.contains_key("no-such-host.invalid:53"));
    }

    /// Verify that unmatched clients are denied, including when the registry is empty.
    #[tokio::test]
    async fn acl_rejects_unconfigured_addresses() {
        let cache = AddressCache::new();
        let client_ip = "192.0.2.11".parse::<IpAddr>().unwrap();
        assert!(!matches_client_address(&cache, targets(&[]).iter(), client_ip).await);
        assert!(!matches_client_address(&cache, targets(&["192.0.2.10"]).iter(), client_ip).await);
    }

    /// Verify that successful and failed resolutions are reused under the canonical hostname key.
    #[tokio::test]
    async fn hostname_entries_reuse_cached_resolutions() {
        let addresses = targets(&["Missing.Example.", "Bind9.Example."]);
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
        let addr = "192.0.2.10".parse().unwrap();

        for (addrs, ttl) in [
            (vec![addr], RESOLVED_TTL),
            (Vec::new(), RESOLVE_FAILURE_TTL),
        ] {
            assert_eq!(
                AddressExpiry.expire_after_create(&key, &addrs, now),
                Some(ttl)
            );
            assert_eq!(
                AddressExpiry.expire_after_update(&key, &addrs, now, Some(Duration::ZERO)),
                Some(ttl)
            );
        }
    }
}
