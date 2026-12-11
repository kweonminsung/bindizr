use serde_json::json;

use super::*;

/// Verify that socket command strings stay stable when Rust variants are renamed.
#[test]
fn command_names_preserve_the_wire_contract() {
    for (command, expected) in [
        (
            DaemonCommand::CreateBulkRecords(CreateBulkRecordsRequest {
                zone_name: "example.com".to_string(),
                records: Vec::new(),
                dry_run: true,
            }),
            "create_records_bulk",
        ),
        (
            DaemonCommand::DeleteMatchingRecords(DeleteRecordsRequest {
                zone_name: "example.com".to_string(),
                name: "www".to_string(),
                record_type: None,
                value: None,
                priority: None,
                dry_run: true,
            }),
            "delete_records_matching",
        ),
        (
            DaemonCommand::AdvanceDnssecRollover {
                zone_name: "example.com".to_string(),
                ds_check: DsCheck::Probe,
                holddown: Holddown::Wait,
            },
            "advance_dnssec_rollover",
        ),
        (
            DaemonCommand::SendNotify {
                zone_name: Some("example.com".to_string()),
                secondary_name: Some("ns2".to_string()),
                serial: NotifySerial::Keep,
            },
            "send_notify",
        ),
    ] {
        let value = serde_json::to_value(&command).unwrap();
        assert_eq!(value["command"], expected);
        assert_eq!(
            serde_json::from_value::<DaemonCommand>(value).unwrap(),
            command
        );
    }
}

/// Verify that `DoctorCheckStatus` has one spelling across `as_str` and serde.
#[test]
fn doctor_check_status_spells_itself_once() {
    for value in [
        DoctorCheckStatus::Ok,
        DoctorCheckStatus::Failed,
        DoctorCheckStatus::Skipped,
    ] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<DoctorCheckStatus>(json!(value.as_str())).unwrap(),
            value
        );
    }
}
