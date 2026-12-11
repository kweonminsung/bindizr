use super::*;
use crate::metrics;

/// Verify that canonical spellings remain stable in the Prometheus exposition.
#[test]
fn notify_result_spells_itself_once() {
    let spellings = NotifyResult::ALL.map(NotifyResult::as_str);
    assert_eq!(spellings, ["ok", "failed", "resolve_failed"]);

    let mut expected = spellings.map(str::to_string).to_vec();
    expected.sort();
    assert_eq!(
        metrics::tests::metric_labels("bindizr_notify_sent_total", "result"),
        expected
    );
}
