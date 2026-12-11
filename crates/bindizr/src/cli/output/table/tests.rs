use bindizr_service::types::{CreateApiTokenResponse, SingleTsigKeyResponse};
use serde_json::json;
use tabled::Tabled;

use super::*;

/// Verify that the deliberate table rendering reveals what Debug redacts.
#[test]
fn credential_table_cells_reveal_secrets_without_debugging_them() {
    let tsig_key: SingleTsigKeyResponse = serde_json::from_value(json!({
        "tsig_key": {"id": 1, "name": "test", "algorithm": "hmac-sha256",
            "role_name": "admin", "created_at": "2026-01-01T00:00:00Z"},
        "secret": "private-fixture"
    }))
    .unwrap();
    let token: CreateApiTokenResponse = serde_json::from_value(json!({
        "token": {"id": 1, "name": "test", "description": null, "role_name": "admin",
            "created_at": "2026-01-01T00:00:00Z", "expires_at": null, "last_used_at": null},
        "secret": "private-fixture"
    }))
    .unwrap();
    let tsig_row = TsigKeyRow::from(&tsig_key);
    let token_row = ApiTokenRow::from(&token);

    for debug in [format!("{tsig_row:#?}"), format!("{token_row:?}")] {
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("private-fixture"));
    }
    assert!(
        tsig_row
            .fields()
            .iter()
            .any(|field| field == "private-fixture")
    );
    assert!(
        token_row
            .fields()
            .iter()
            .any(|field| field == "private-fixture")
    );
}
