use serde_json::json;

use super::*;

/// Verify that `Run` has one spelling across `as_str` and serde.
#[test]
fn run_spells_itself_once() {
    for value in [Run::Apply, Run::DryRun] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<Run>(json!(value.as_str())).unwrap(),
            value
        );
    }
}

/// Verify that `HealthStatus` has one spelling across `as_str` and serde.
#[test]
fn health_status_spells_itself_once() {
    for value in [HealthStatus::Healthy, HealthStatus::Unhealthy] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<HealthStatus>(json!(value.as_str())).unwrap(),
            value
        );
    }
}
