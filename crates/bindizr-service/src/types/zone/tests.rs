use serde_json::json;

use super::*;

/// Verify that `ZoneView` has one spelling across `as_str` and serde.
#[test]
fn zone_view_spells_itself_once() {
    for value in [ZoneView::Plain, ZoneView::Signed] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<ZoneView>(json!(value.as_str())).unwrap(),
            value
        );
    }
}

/// Verify that `NotifySerial` has one spelling across `as_str` and serde.
#[test]
fn notify_serial_spells_itself_once() {
    for value in [NotifySerial::Keep, NotifySerial::Bump] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<NotifySerial>(json!(value.as_str())).unwrap(),
            value
        );
    }
}

/// Verify that `SecondaryStatus` has one spelling across `as_str` and serde.
#[test]
fn secondary_status_spells_itself_once() {
    for value in [
        SecondaryStatus::InSync,
        SecondaryStatus::Lagging,
        SecondaryStatus::Ahead,
        SecondaryStatus::Reachable,
        SecondaryStatus::Unreachable,
    ] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<SecondaryStatus>(json!(value.as_str())).unwrap(),
            value
        );
    }
}
