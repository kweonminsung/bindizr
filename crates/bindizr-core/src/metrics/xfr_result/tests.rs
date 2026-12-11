use super::*;
use crate::metrics;

/// Verify that canonical spellings remain stable in the Prometheus exposition.
#[test]
fn xfr_result_spells_itself_once() {
    let spellings = XfrResult::ALL.map(XfrResult::as_str);
    assert_eq!(
        spellings,
        ["ok", "refused", "notauth", "truncated", "failed"]
    );

    let mut expected = spellings.map(str::to_string).to_vec();
    expected.sort();
    assert_eq!(
        metrics::tests::metric_labels("bindizr_xfr_total", "result"),
        expected
    );
}
