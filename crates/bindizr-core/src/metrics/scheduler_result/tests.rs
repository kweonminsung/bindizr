use super::*;

/// Verify that canonical spellings remain stable in the Prometheus exposition.
#[test]
fn scheduler_result_spells_itself_once() {
    let spellings = SchedulerResult::ALL.map(SchedulerResult::as_str);
    assert_eq!(spellings, ["ok", "failed", "panic"]);

    let mut expected = spellings.map(str::to_string).to_vec();
    expected.sort();
    for name in [
        "bindizr_dnssec_scheduler_runs_total",
        "bindizr_zone_history_scheduler_runs_total",
        "bindizr_log_scheduler_runs_total",
    ] {
        assert_eq!(
            crate::metrics::tests::metric_labels(name, "result"),
            expected,
            "{name}"
        );
    }
}
