use serde_json::json;

use super::*;

/// Verify that `RecordChange` has one spelling across `as_str` and serde.
#[test]
fn record_change_spells_itself_once() {
    for value in [
        RecordChange::Added,
        RecordChange::Removed,
        RecordChange::Changed,
    ] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<RecordChange>(json!(value.as_str())).unwrap(),
            value
        );
    }
}
