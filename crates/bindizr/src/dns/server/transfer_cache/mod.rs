//! Cache zone transfers by immutable version id to distinguish reused serials.
//! The record budget includes cached content for deleted zones.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bindizr_core::dns::name::ZoneName;
use bindizr_core::model::dnssec_record::DnssecRecord;
use bindizr_core::model::record::Record;
use bindizr_core::model::zone::{Zone, ZoneId};
use bindizr_core::model::zone_version::ZoneVersionId;
use bindizr_service::authorization::Caller;
use bindizr_service::error::ServiceError;
use bindizr_service::zone::{TransferAccess, TransferContent};
use bindizr_service::{Context, zone};

use crate::dns::server::DnsContext;

/// Everything a full transfer serves for one zone: the user records and the
/// derived DNSSEC plane (empty for an unsigned zone).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CachedTransferContent {
    pub(crate) version_id: ZoneVersionId,
    pub(crate) records: Arc<Vec<Record>>,
    pub(crate) dnssec_records: Arc<Vec<DnssecRecord>>,
}

impl CachedTransferContent {
    /// Count user and derived records together, since a transfer serves both.
    fn record_count(&self) -> usize {
        self.records.len() + self.dnssec_records.len()
    }
}

/// One zone's transfer as cached: its content, which names the version it
/// was built at, and what the budget and the LRU order read.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CachedTransfer {
    content: CachedTransferContent,
    records: usize,
    /// Logical clock value at last hit; drives LRU eviction.
    last_used: u64,
}

/// Transfer-cache entries, record budget, and recency clock; the enclosing
/// cache owns the lock so eviction can be tested independently.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Entries {
    zones: HashMap<ZoneId, CachedTransfer>,
    records: usize,
    /// The logical clock recency is measured on; advanced under the lock.
    clock: u64,
}

impl Entries {
    /// Advance the logical clock used to track cache recency.
    fn tick(&mut self) -> u64 {
        self.clock += 1;
        self.clock
    }

    /// Apply a configured budget, removing every entry when disabled.
    fn reconcile_budget(&mut self, max_records: usize) -> usize {
        if max_records == 0 {
            let evicted = self.zones.len();
            self.zones.clear();
            self.records = 0;
            return evicted;
        }

        self.trim_to(max_records)
    }

    /// Drop least-recently-used zones until the retained records fit.
    fn trim_to(&mut self, max_records: usize) -> usize {
        if self.records <= max_records {
            return 0;
        }

        // One recency-ordered pass, not a full scan per eviction under the lock.
        let mut by_recency: Vec<(u64, ZoneId)> = self
            .zones
            .iter()
            .map(|(&zone_id, entry)| (entry.last_used, zone_id))
            .collect();
        by_recency.sort_unstable();
        let mut evicted = 0;

        for (_, lru_zone_id) in by_recency {
            if self.records <= max_records {
                break;
            }
            self.remove(lru_zone_id);
            evicted += 1;
        }

        evicted
    }

    /// Find cached zone content matching the requested version.
    fn find(
        &mut self,
        zone_id: ZoneId,
        version_id: ZoneVersionId,
    ) -> Option<CachedTransferContent> {
        let now = self.tick();
        let entry = self
            .zones
            .get_mut(&zone_id)
            .filter(|entry| entry.content.version_id == version_id)?;
        entry.last_used = now;

        Some(entry.content.clone())
    }

    /// Store a zone within the record budget and return the number of evictions.
    fn store(
        &mut self,
        zone_id: ZoneId,
        content: CachedTransferContent,
        max_records: usize,
    ) -> usize {
        if max_records == 0 {
            return self.reconcile_budget(0);
        }

        // Evict the old version even if its replacement exceeds the cache budget.
        self.remove(zone_id);

        let records = content.record_count();

        if records > max_records {
            return self.trim_to(max_records);
        }

        let evicted = self.trim_to(max_records - records);

        self.records += records;
        let last_used = self.tick();
        self.zones.insert(
            zone_id,
            CachedTransfer {
                content,
                records,
                last_used,
            },
        );

        evicted
    }

    /// Remove a cached zone and subtract its records from the retained count.
    fn remove(&mut self, zone_id: ZoneId) {
        if let Some(removed) = self.zones.remove(&zone_id) {
            self.records -= removed.records;
        }
    }
}

/// The DNS front end's transfer cache: one cached transfer per zone, behind
/// one lock, within the record budget `dns.transfer.cache_max_records` sets.
#[derive(Debug, Default)]
pub(crate) struct TransferCache {
    entries: Mutex<Entries>,
}

impl TransferCache {
    /// Build an empty cache.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Apply the live budget and update the retained-record gauge.
    pub(crate) fn reconcile_budget(&self, cx: &Context) {
        let mut entries = self.locked();
        let evicted = entries.reconcile_budget(cache_budget(cx));
        cx.metrics()
            .track_transfer_cache_store(entries.records, evicted);
    }

    /// Lock the cache, recovering a poisoned lock because panics cannot leave
    /// a cache invariant broken.
    fn locked(&self) -> MutexGuard<'_, Entries> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Find content at `version_id`, enforcing budget reductions even on cache hits.
    fn find_cached_content(
        &self,
        cx: &Context,
        zone_id: ZoneId,
        version_id: ZoneVersionId,
    ) -> Option<CachedTransferContent> {
        let mut entries = self.locked();
        // A request may have waited for authorization across a reload.
        let max_records = cache_budget(cx);
        let evicted = entries.reconcile_budget(max_records);

        if evicted > 0 {
            cx.metrics()
                .track_transfer_cache_store(entries.records, evicted);
        }

        if max_records == 0 {
            return None;
        }

        let content = entries.find(zone_id, version_id);
        drop(entries);
        cx.metrics().track_transfer_cache_lookup(content.is_some());

        content
    }

    /// Store zone content in the cache within its configured budget.
    fn store_content(&self, cx: &Context, zone_id: ZoneId, content: CachedTransferContent) {
        let mut entries = self.locked();
        // An in-flight load must observe the budget at publication.
        let evicted = entries.store(zone_id, content, cache_budget(cx));
        cx.metrics()
            .track_transfer_cache_store(entries.records, evicted);
    }
}

/// Read the live record budget, bounded by this target's addressable size.
fn cache_budget(cx: &Context) -> usize {
    usize::try_from(cx.config().dns.transfer.cache_max_records).unwrap_or(usize::MAX)
}

/// Load authorized transfer content, reusing cached data for the locked zone's version.
/// Decide the zone and key grant together under that lock.
pub(crate) async fn authorize_transfer_content_by_name(
    dns_cx: &DnsContext,
    caller: &Caller,
    zone_name: &ZoneName,
) -> Result<TransferAccess<(Zone, CachedTransferContent)>, ServiceError> {
    let cx = dns_cx.daemon();
    if cache_budget(cx) == 0 {
        return fetch_transfer_content(cx, caller, zone_name).await;
    }

    let (zone, version_id) = match zone::authorize_transfer_by_name(cx, caller, zone_name).await? {
        TransferAccess::Granted(content) => content,
        TransferAccess::NotAuth => return Ok(TransferAccess::NotAuth),
        TransferAccess::Refused(reason) => return Ok(TransferAccess::Refused(reason)),
    };

    // RFC 1982 serials can repeat; version ids identify the locked snapshot.
    if let Some(content) = dns_cx
        .transfer_cache
        .find_cached_content(cx, zone.id, version_id)
    {
        return Ok(TransferAccess::Granted((zone, content)));
    }

    // A miss reads under its own lock, deciding the zone and the grant there
    // again; concurrent misses may load twice, each one complete serial.
    let loaded = fetch_transfer_content(cx, caller, zone_name).await?;

    if let TransferAccess::Granted((zone, content)) = &loaded {
        dns_cx
            .transfer_cache
            .store_content(cx, zone.id, content.clone());
    }

    Ok(loaded)
}

/// Pull both record planes of the zone by name, as far as `caller` may read
/// them, straight from the service.
async fn fetch_transfer_content(
    cx: &Context,
    caller: &Caller,
    zone_name: &ZoneName,
) -> Result<TransferAccess<(Zone, CachedTransferContent)>, ServiceError> {
    Ok(
        zone::authorize_transfer_content_by_name(cx, caller, zone_name)
            .await?
            .map(|content| {
                let TransferContent {
                    zone,
                    version_id,
                    records,
                    dnssec_records,
                } = content;
                (
                    zone,
                    CachedTransferContent {
                        version_id,
                        records: Arc::new(records),
                        dnssec_records: Arc::new(dnssec_records),
                    },
                )
            }),
    )
}

#[cfg(test)]
mod tests;
