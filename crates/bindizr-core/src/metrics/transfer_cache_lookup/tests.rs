use super::*;
use crate::metrics;

/// Verify that canonical spellings remain stable in the Prometheus exposition.
#[test]
fn transfer_cache_lookup_spells_itself_once() {
    let spellings = TransferCacheLookup::ALL.map(TransferCacheLookup::as_str);
    assert_eq!(spellings, ["hit", "miss"]);

    let mut expected = spellings.map(str::to_string).to_vec();
    expected.sort();
    assert_eq!(
        metrics::tests::metric_labels("bindizr_transfer_cache_lookups_total", "result"),
        expected
    );
}
