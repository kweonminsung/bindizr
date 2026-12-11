use serde_json::json;

use super::*;

/// Verify that every operation uses the same name in JSON and text.
#[test]
fn activity_operation_spells_itself_once() {
    for &operation in ActivityOperation::ALL {
        let text = operation.as_str();
        assert_eq!(serde_json::to_value(operation).unwrap(), json!(text));
        assert_eq!(
            serde_json::from_value::<ActivityOperation>(json!(text)).unwrap(),
            operation
        );
        assert_eq!(text.parse::<ActivityOperation>().unwrap(), operation);
    }
}

/// Verify that every result uses the same name in JSON and text.
#[test]
fn activity_result_spells_itself_once() {
    for result in ActivityResult::ALL {
        let text = result.as_str();
        assert_eq!(serde_json::to_value(result).unwrap(), json!(text));
        assert_eq!(
            serde_json::from_value::<ActivityResult>(json!(text)).unwrap(),
            result
        );
        assert_eq!(text.parse::<ActivityResult>().unwrap(), result);
    }
}
