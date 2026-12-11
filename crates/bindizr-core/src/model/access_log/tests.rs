use serde_json::json;

use super::*;

/// Verify that `AccessSource` has one spelling across `as_str`, serde, and `FromStr`.
#[test]
fn access_source_spells_itself_once() {
    for value in [AccessSource::Api, AccessSource::Nsupdate] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<AccessSource>(json!(value.as_str())).unwrap(),
            value
        );
        assert_eq!(value.as_str().parse::<AccessSource>().unwrap(), value);
    }

    assert!("socket".parse::<AccessSource>().is_err());
}

/// Verify that `AccessResult` has one spelling across `as_str`, serde, and `FromStr`.
#[test]
fn access_result_spells_itself_once() {
    for value in [AccessResult::Ok, AccessResult::Denied, AccessResult::Failed] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<AccessResult>(json!(value.as_str())).unwrap(),
            value
        );
        assert_eq!(value.as_str().parse::<AccessResult>().unwrap(), value);
    }

    assert!("refused".parse::<AccessResult>().is_err());
}
