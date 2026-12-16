use serde_json::json;

use super::*;

/// Verify that database credentials stay out of direct and nested Debug output.
#[test]
fn database_urls_mask_credentials_in_debug() {
    let config: DatabaseConfig = serde_json::from_value(json!({
        "mysql": {"url": "mysql://example:fixture-password@db.example/zone"},
        "postgresql": {"url": "postgresql://example:fixture-password@db.example/zone"}
    }))
    .unwrap();
    for debug in [
        format!("{:?}", config.mysql),
        format!("{:#?}", config.postgresql),
        format!("{config:#?}"),
    ] {
        assert!(debug.contains("<redacted>"), "{debug}");
        assert!(!debug.contains("fixture-password"), "{debug}");
    }
    assert_eq!(
        serde_json::to_value(&config).unwrap()["mysql"]["url"],
        config.mysql.url
    );
}
