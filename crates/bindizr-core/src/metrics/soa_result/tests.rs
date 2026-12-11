use super::*;
use crate::metrics;

/// Verify that canonical spellings remain stable in the Prometheus exposition.
#[test]
fn soa_result_spells_itself_once() {
    let spellings = SoaResult::ALL.map(SoaResult::as_str);
    assert_eq!(
        spellings,
        ["ok", "refused", "notauth", "truncated", "failed"]
    );

    let mut expected = spellings.map(str::to_string).to_vec();
    expected.sort();
    assert_eq!(
        metrics::tests::metric_labels("bindizr_soa_queries_total", "result"),
        expected
    );
}
