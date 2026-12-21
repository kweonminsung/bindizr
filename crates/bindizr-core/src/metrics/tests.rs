use std::collections::BTreeSet;

use super::*;

/// Collect one label's distinct values from the actual Prometheus exposition.
pub(crate) fn metric_labels(metric_name: &str, label_name: &str) -> Vec<String> {
    let output = Metrics::new().unwrap().encode().unwrap();
    let prefix = format!("{metric_name}{{");
    let label_prefix = format!("{label_name}=\"");
    let mut labels = BTreeSet::new();

    for line in output.lines().filter(|line| line.starts_with(&prefix)) {
        let (_, fields) = line.split_once('{').unwrap();
        let (fields, _) = fields.split_once('}').unwrap();
        for field in fields.split(',') {
            if let Some(value) = field.strip_prefix(&label_prefix) {
                labels.insert(value.strip_suffix('"').unwrap().to_string());
            }
        }
    }

    labels.into_iter().collect()
}

/// Verify that cache stores set the retained gauge and accumulate eviction counts.
#[test]
fn transfer_cache_store_updates_gauge_and_accumulates_evictions() {
    let metrics = Metrics::new().unwrap();

    metrics.track_transfer_cache_store(17, 3);

    assert_eq!(metrics.transfer_cache_records.get(), 17);
    assert_eq!(metrics.transfer_cache_evictions_total.get(), 3);

    metrics.track_transfer_cache_store(4, 2);

    assert_eq!(metrics.transfer_cache_records.get(), 4);
    assert_eq!(metrics.transfer_cache_evictions_total.get(), 5);
}

/// Verify that a count past the signed gauge range saturates and a later store resets it.
#[cfg(target_pointer_width = "64")]
#[test]
fn transfer_cache_store_saturates_oversized_record_counts() {
    let metrics = Metrics::new().unwrap();

    metrics.track_transfer_cache_store(usize::MAX, 1);

    assert_eq!(metrics.transfer_cache_records.get(), i64::MAX);
    assert_eq!(metrics.transfer_cache_evictions_total.get(), 1);

    metrics.track_transfer_cache_store(0, 0);

    assert_eq!(metrics.transfer_cache_records.get(), 0);
    assert_eq!(metrics.transfer_cache_evictions_total.get(), 1);
}
