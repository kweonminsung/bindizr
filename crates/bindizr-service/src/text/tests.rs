use super::*;
use crate::error::ErrorCode;

/// Verify that an identifier is trimmed and lowercased.
#[test]
fn normalize_identifier_trims_and_lowercases() {
    assert_eq!(
        normalize_identifier("  NS2.Example ", "name", 64).unwrap(),
        "ns2.example"
    );
}

/// Verify that an empty, over-long, or oddly spelled identifier, or a dot
/// segment, is refused.
#[test]
fn normalize_identifier_rejects_empty_long_and_invalid_names() {
    for value in ["", "  ", "a b", "a/b", ".", "..", &"n".repeat(65)] {
        let error = normalize_identifier(value, "name", 64).unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidInput, "{value:?}");
    }
}

/// Verify that a description is trimmed, cleared when empty, counted in
/// characters, and refused with NUL.
#[test]
fn normalize_description_trims_counts_characters_and_rejects_nul() {
    let normalize = |value| normalize_description(value, ServiceError::invalid_input);
    let widest = "é".repeat(255);
    let over = "é".repeat(256);

    assert_eq!(normalize(None).unwrap(), None);
    assert_eq!(normalize(Some("  ")).unwrap(), None);
    assert_eq!(normalize(Some(" note ")).unwrap().as_deref(), Some("note"));
    assert!(normalize(Some(widest.as_str())).is_ok());

    let too_long = normalize(Some(over.as_str())).unwrap_err();
    let nul = normalize(Some("a\0b")).unwrap_err();

    assert_eq!(too_long.code(), ErrorCode::InvalidInput);
    assert_eq!(nul.code(), ErrorCode::InvalidInput);
}
