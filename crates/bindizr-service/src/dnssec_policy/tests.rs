use super::*;

/// Verify that `normalize_name` lowercases and trims.
#[test]
fn normalize_name_lowercases_and_trims() {
    assert_eq!(normalize_name("  Strict-1 ").unwrap(), "strict-1");
}

/// Verify that `normalize_name` rejects empty and odd characters.
#[test]
fn normalize_name_rejects_empty_and_odd_characters() {
    assert!(normalize_name("   ").is_err());
    assert!(normalize_name("a b").is_err());
    assert!(normalize_name("a/b").is_err());
    assert!(normalize_name(&"x".repeat(65)).is_err());
}

/// Verify that `validate_timings` requires refresh below validity.
#[test]
fn validate_timings_requires_refresh_below_validity() {
    let key_layout = DnssecKeyLayout::Split;
    assert!(validate_timings(key_layout, 14, 5, 0).is_ok());
    assert!(validate_timings(key_layout, 5, 5, 0).is_err());
    assert!(validate_timings(key_layout, 0, 1, 0).is_err());
    assert!(validate_timings(key_layout, 14, 0, 0).is_err());

    // RFC 4034, Section 3.1.5: serial arithmetic wraps at 2^31 seconds.
    assert!(validate_timings(key_layout, 24856, 5, 0).is_err());
    assert!(validate_timings(key_layout, 24855, 5, 0).is_ok());
    assert!(validate_timings(key_layout, 14, 5, 3651).is_err());
}
