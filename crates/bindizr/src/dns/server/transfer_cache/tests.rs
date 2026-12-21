//! Entries eviction and the record accounting it evicts on.

use bindizr_core::dns::Ttl;
use bindizr_core::dns::name::OwnerName;
use bindizr_core::model::record::{RecordId, RecordType};
use chrono::Utc;

use super::*;

/// Record budget the cache is given in these tests.
const MAX_RECORDS: usize = 500_000;

/// Build cached zone content with the requested record count.
fn build_zone_content(record_count: usize) -> CachedTransferContent {
    let records = (0..record_count)
        .map(|i| Record {
            id: RecordId::from(i32::try_from(i).unwrap()),
            name: OwnerName::from_row("www").unwrap(),
            record_type: RecordType::A,
            value: "192.0.2.1".to_string(),
            ttl: Ttl::from_secs(3600),
            priority: None,
            created_at: Utc::now(),
            zone_id: ZoneId::from(1),
        })
        .collect();
    CachedTransferContent {
        version_id: ZoneVersionId::from(1),
        records: Arc::new(records),
        dnssec_records: Arc::new(Vec::new()),
    }
}

/// Verify that disabling the cache drops every snapshot, including an empty zone.
#[test]
fn disabling_transfer_cache_clears_entries_and_prevents_stores() {
    let mut entries = Entries::default();
    entries.store(ZoneId::from(1), build_zone_content(0), 2);
    entries.store(ZoneId::from(2), build_zone_content(1), 2);

    assert_eq!(entries.reconcile_budget(0), 2);
    assert!(entries.zones.is_empty());
    assert_eq!(entries.records, 0);

    entries.store(ZoneId::from(1), build_zone_content(0), 0);
    entries.store(ZoneId::from(2), build_zone_content(1), 0);
    assert!(entries.zones.is_empty());
    assert_eq!(entries.records, 0);
}

/// Verify that a zone larger than the budget is served uncached.
#[test]
fn transfer_cache_serves_oversized_zone_without_caching() {
    let mut entries = Entries::default();
    entries.store(
        ZoneId::from(1),
        build_zone_content(MAX_RECORDS + 1),
        MAX_RECORDS,
    );

    assert!(
        entries
            .find(ZoneId::from(1), ZoneVersionId::from(1))
            .is_none()
    );
    assert_eq!(entries.records, 0);
}

/// Verify that a zone that grows past the budget releases its old entry.
#[test]
fn transfer_cache_releases_entry_when_zone_exceeds_budget() {
    let mut entries = Entries::default();
    entries.store(
        ZoneId::from(1),
        build_zone_content(MAX_RECORDS / 2),
        MAX_RECORDS,
    );
    entries.store(
        ZoneId::from(1),
        CachedTransferContent {
            version_id: ZoneVersionId::from(2),
            ..build_zone_content(MAX_RECORDS + 1)
        },
        MAX_RECORDS,
    );

    assert!(
        entries
            .find(ZoneId::from(1), ZoneVersionId::from(1))
            .is_none()
    );
    assert!(
        entries
            .find(ZoneId::from(1), ZoneVersionId::from(2))
            .is_none()
    );
    assert_eq!(entries.records, 0);
}

/// Verify that a second large zone evicts the first to fit.
#[test]
fn transfer_cache_evicts_previous_zone_to_fit_new_zone() {
    let mut entries = Entries::default();

    // A cap on zones would have held both, at 120% of the budget.
    entries.store(
        ZoneId::from(1),
        build_zone_content(MAX_RECORDS * 3 / 5),
        MAX_RECORDS,
    );
    entries.store(
        ZoneId::from(2),
        build_zone_content(MAX_RECORDS * 3 / 5),
        MAX_RECORDS,
    );

    assert!(
        entries
            .find(ZoneId::from(1), ZoneVersionId::from(1))
            .is_none()
    );
    assert!(
        entries
            .find(ZoneId::from(2), ZoneVersionId::from(1))
            .is_some()
    );
    assert!(entries.records <= MAX_RECORDS);
}

/// Verify that eviction drops the least recently used zone.
#[test]
fn transfer_cache_evicts_least_recently_used_zone() {
    let mut entries = Entries::default();
    entries.store(
        ZoneId::from(1),
        build_zone_content(MAX_RECORDS * 2 / 5),
        MAX_RECORDS,
    );
    entries.store(
        ZoneId::from(2),
        build_zone_content(MAX_RECORDS * 2 / 5),
        MAX_RECORDS,
    );

    assert!(
        entries
            .find(ZoneId::from(1), ZoneVersionId::from(1))
            .is_some()
    );

    // Fits only after one of the two is evicted, and zone 1 was just read.
    entries.store(
        ZoneId::from(3),
        build_zone_content(MAX_RECORDS / 2),
        MAX_RECORDS,
    );

    assert!(
        entries
            .find(ZoneId::from(2), ZoneVersionId::from(1))
            .is_none()
    );
    assert!(
        entries
            .find(ZoneId::from(1), ZoneVersionId::from(1))
            .is_some()
    );
    assert!(
        entries
            .find(ZoneId::from(3), ZoneVersionId::from(1))
            .is_some()
    );
}

/// Verify that restoring a zone replaces its records rather than adding them.
#[test]
fn transfer_cache_replaces_records_when_zone_is_restored() {
    let mut entries = Entries::default();
    let content = build_zone_content(4);
    let records = content.record_count();

    entries.store(ZoneId::from(1), content.clone(), MAX_RECORDS);
    entries.store(
        ZoneId::from(1),
        CachedTransferContent {
            version_id: ZoneVersionId::from(2),
            ..content
        },
        MAX_RECORDS,
    );

    assert_eq!(entries.records, records);
    assert!(
        entries
            .find(ZoneId::from(1), ZoneVersionId::from(1))
            .is_none()
    );
    assert!(
        entries
            .find(ZoneId::from(1), ZoneVersionId::from(2))
            .is_some()
    );
}

/// Verify that a lowered budget reaches zones already cached.
#[test]
fn transfer_cache_evicts_existing_zones_when_budget_is_lowered() {
    let mut entries = Entries::default();
    entries.store(ZoneId::from(1), build_zone_content(3), 10);
    entries.store(ZoneId::from(2), build_zone_content(3), 10);

    assert_eq!(entries.records, 6);

    assert_eq!(entries.trim_to(3), 1);
    assert_eq!(entries.records, 3);
    assert!(
        entries
            .find(ZoneId::from(1), ZoneVersionId::from(1))
            .is_none(),
        "the older zone went first"
    );
    assert!(
        entries
            .find(ZoneId::from(2), ZoneVersionId::from(1))
            .is_some()
    );
}
