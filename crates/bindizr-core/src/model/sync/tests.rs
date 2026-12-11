use super::*;

/// Verify that the row and JSON representations of each secondary status agree.
#[test]
fn secondary_status_spells_itself_once() {
    for value in SecondaryStatus::ALL {
        let name = value.as_str();
        assert_eq!(name.parse::<SecondaryStatus>().unwrap(), value);
        assert_eq!(serde_json::to_value(value).unwrap(), name);
        assert_eq!(
            serde_json::from_value::<SecondaryStatus>(serde_json::json!(name)).unwrap(),
            value
        );
    }
}

/// Verify that the row and JSON representations of each sync log state agree.
#[test]
fn sync_log_state_spells_itself_once() {
    for value in SyncLogState::ALL {
        let name = value.as_str();
        assert_eq!(name.parse::<SyncLogState>().unwrap(), value);
        assert_eq!(serde_json::to_value(value).unwrap(), name);
        assert_eq!(
            serde_json::from_value::<SyncLogState>(serde_json::json!(name)).unwrap(),
            value
        );
    }
}

/// Verify that the row and JSON representations of each sync closure reason agree.
#[test]
fn sync_close_reason_spells_itself_once() {
    for value in SyncCloseReason::ALL {
        let name = value.as_str();
        assert_eq!(name.parse::<SyncCloseReason>().unwrap(), value);
        assert_eq!(serde_json::to_value(value).unwrap(), name);
        assert_eq!(
            serde_json::from_value::<SyncCloseReason>(serde_json::json!(name)).unwrap(),
            value
        );
    }
}

/// Verify that the row and JSON representations of each sync NOTIFY result agree.
#[test]
fn sync_notify_result_spells_itself_once() {
    for value in SyncNotifyResult::ALL {
        let name = value.as_str();
        assert_eq!(name.parse::<SyncNotifyResult>().unwrap(), value);
        assert_eq!(serde_json::to_value(value).unwrap(), name);
        assert_eq!(
            serde_json::from_value::<SyncNotifyResult>(serde_json::json!(name)).unwrap(),
            value
        );
    }
}
