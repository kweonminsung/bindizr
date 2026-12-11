use serde_json::json;

use super::*;

/// Verify that `DsCheck` has one spelling across `as_str` and serde.
#[test]
fn ds_check_spells_itself_once() {
    for value in [DsCheck::Probe, DsCheck::Skip] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<DsCheck>(json!(value.as_str())).unwrap(),
            value
        );
    }
}

/// Verify that `Holddown` has one spelling across `as_str` and serde.
#[test]
fn holddown_spells_itself_once() {
    for value in [Holddown::Wait, Holddown::Skip] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<Holddown>(json!(value.as_str())).unwrap(),
            value
        );
    }
}

/// Verify that `DsState` has one spelling across `as_str` and serde.
#[test]
fn ds_state_spells_itself_once() {
    for value in [DsState::Published, DsState::Hidden] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<DsState>(json!(value.as_str())).unwrap(),
            value
        );
    }
}
