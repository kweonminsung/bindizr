use serde_json::json;

use super::*;

/// Verify that `VersionFilter` has one spelling across `as_str` and serde.
#[test]
fn version_filter_spells_itself_once() {
    for value in [VersionFilter::ExcludePastSignerOnly, VersionFilter::All] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<VersionFilter>(json!(value.as_str())).unwrap(),
            value
        );
    }
}
