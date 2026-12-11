use serde_json::json;

use super::*;

/// Verify that only transfer question types map to a transfer kind.
#[test]
fn transfer_kind_checks_the_wire_type() {
    assert_eq!(TransferKind::try_from(Rtype::AXFR), Ok(TransferKind::Axfr));
    assert_eq!(TransferKind::try_from(Rtype::IXFR), Ok(TransferKind::Ixfr));
    assert_eq!(
        TransferKind::try_from(Rtype::SOA),
        Err(ParseTransferError::QueryType { value: Rtype::SOA })
    );
}

/// Verify that `TransferKind` has one spelling across `as_str`, serde, and `FromStr`.
#[test]
fn transfer_kind_spells_itself_once() {
    for value in [TransferKind::Axfr, TransferKind::Ixfr] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<TransferKind>(json!(value.as_str())).unwrap(),
            value
        );
        assert_eq!(value.as_str().parse::<TransferKind>().unwrap(), value);
    }
}

/// Verify that `TransferResult` has one spelling across `as_str`, serde, and `FromStr`.
#[test]
fn transfer_result_spells_itself_once() {
    for value in [
        TransferResult::Ok,
        TransferResult::Refused,
        TransferResult::Failed,
    ] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<TransferResult>(json!(value.as_str())).unwrap(),
            value
        );
        assert_eq!(value.as_str().parse::<TransferResult>().unwrap(), value);
    }
}
