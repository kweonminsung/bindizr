use super::*;

/// Verify that the stored token verifier is absent from Debug output.
#[test]
fn api_token_debug_masks_verifier() {
    let token = ApiToken {
        id: ApiTokenId::from(1),
        name: "test".to_string(),
        token_hash: "fixture-token-verifier".to_string(),
        description: None,
        role_id: RoleId::from(1),
        created_at: Utc::now(),
        expires_at: None,
        last_used_at: None,
    };

    for debug in [format!("{token:?}"), format!("{:#?}", Some(&token))] {
        assert!(debug.contains("<redacted>"), "{debug}");
        assert!(!debug.contains("fixture-token-verifier"), "{debug}");
    }
}
