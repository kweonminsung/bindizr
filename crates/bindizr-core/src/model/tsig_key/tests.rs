use serde_json::json;

use super::*;

/// Verify that the stored TSIG secret is absent from Debug output.
#[test]
fn tsig_key_debug_masks_secret() {
    let tsig_key = TsigKey {
        id: TsigKeyId::from(1),
        name: "test".to_string(),
        algorithm: TsigAlgorithm::HmacSha256,
        secret: "fixture-tsig-key".to_string(),
        role_id: RoleId::from(1),
        created_at: Utc::now(),
    };

    for debug in [format!("{tsig_key:?}"), format!("{:#?}", [&tsig_key])] {
        assert!(debug.contains("<redacted>"), "{debug}");
        assert!(!debug.contains("fixture-tsig-key"), "{debug}");
    }
}

/// Verify that algorithm parses storage and wire forms case insensitively.
#[test]
fn algorithm_parses_storage_and_wire_forms_case_insensitively() {
    assert_eq!(
        "HMAC-SHA512".parse::<TsigAlgorithm>().unwrap(),
        TsigAlgorithm::HmacSha512
    );
    assert_eq!(
        "hmac-sha384.".parse::<TsigAlgorithm>().unwrap(),
        TsigAlgorithm::HmacSha384
    );
}

/// Verify that algorithm rejects unsupported names.
#[test]
fn algorithm_rejects_unsupported_names() {
    assert!("hmac-md5".parse::<TsigAlgorithm>().is_err());
}

/// Verify that `TsigAlgorithm` has one spelling across `as_str`, serde, and `FromStr`.
#[test]
fn tsig_algorithm_spells_itself_once() {
    for value in [
        TsigAlgorithm::HmacSha1,
        TsigAlgorithm::HmacSha256,
        TsigAlgorithm::HmacSha384,
        TsigAlgorithm::HmacSha512,
    ] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<TsigAlgorithm>(json!(value.as_str())).unwrap(),
            value
        );
        assert_eq!(value.as_str().parse::<TsigAlgorithm>().unwrap(), value);
    }
}
