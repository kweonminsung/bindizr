use super::*;
use crate::metrics;

/// Verify that canonical spellings remain stable in the Prometheus exposition.
#[test]
fn pruned_table_spells_itself_once() {
    let spellings = PrunedTable::ALL.map(PrunedTable::as_str);
    assert_eq!(
        spellings,
        [
            "zone_record_changes",
            "zone_versions",
            "activity_log",
            "access_log",
            "transfer_log",
            "sync_log",
        ]
    );

    let mut expected = spellings.map(str::to_string).to_vec();
    expected.sort();
    assert_eq!(
        metrics::tests::metric_labels("bindizr_pruned_rows_total", "table"),
        expected
    );
}
