use serde_json::json;

use super::*;

/// Verify that `ImportResult` has one spelling across `as_str` and serde.
#[test]
fn import_result_spells_itself_once() {
    for value in [
        ImportResult::Ok,
        ImportResult::Rejected,
        ImportResult::Failed,
    ] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<ImportResult>(json!(value.as_str())).unwrap(),
            value
        );
    }
}

/// Verify that `ImportMode` has one spelling across `as_str`, serde, and `FromStr`.
#[test]
fn import_mode_spells_itself_once() {
    for value in [ImportMode::Append, ImportMode::Upsert, ImportMode::Replace] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<ImportMode>(json!(value.as_str())).unwrap(),
            value
        );
        assert_eq!(value.as_str().parse::<ImportMode>().unwrap(), value);
    }
}
