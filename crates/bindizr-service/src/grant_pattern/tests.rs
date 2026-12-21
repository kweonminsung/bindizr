use bindizr_core::model::grant_pattern;

use super::*;
use crate::error::ErrorCode;

/// Verify that `normalize_pattern` defaults to match any.
#[test]
fn normalize_pattern_defaults_to_match_any() {
    assert_eq!(normalize_pattern(None).unwrap(), "*");
    assert_eq!(normalize_pattern(Some("  ")).unwrap(), "*");
    assert_eq!(normalize_pattern(Some("@")).unwrap(), "@");
    assert_eq!(normalize_pattern(Some("*.Sub")).unwrap(), "*.sub");
    assert_eq!(normalize_pattern(Some("WWW")).unwrap(), "www");
}

/// Verify that `normalize_pattern` rejects invalid patterns.
#[test]
fn normalize_pattern_rejects_invalid_patterns() {
    // Core parsing rejects malformed names and unsupported wildcard shapes.
    let long_label = "x".repeat(64);

    for invalid in ["*.", "a*b", "*.a*", "bad name", "a..b", "*.**", &long_label] {
        let error = normalize_pattern(Some(invalid)).unwrap_err();

        assert_eq!(error.code(), ErrorCode::InvalidInput, "input: {invalid:?}");
    }
}

/// Verify that normalize types parses and dedupes.
#[test]
fn normalize_types_parses_and_dedupes() {
    assert_eq!(normalize_types(None).unwrap(), "*");
    assert_eq!(normalize_types(Some("*")).unwrap(), "*");
    assert_eq!(normalize_types(Some(" a , txt ,A ")).unwrap(), "A,TXT");

    let error = normalize_types(Some("A,BOGUS")).unwrap_err();

    assert_eq!(error.code(), ErrorCode::InvalidInput);
}

/// Verify that `normalize_pattern` canonicalizes escapes and rejects malformed ones.
#[test]
fn normalize_pattern_canonicalizes_escapes_and_rejects_malformed_ones() {
    // A pattern is stored canonically so one name has one spelling, and
    // matching decodes it back to labels.
    assert_eq!(normalize_pattern(Some(r"a\.sub")).unwrap(), r"a\046sub");
    assert_eq!(normalize_pattern(Some(r"*.a\.b")).unwrap(), r"*.a\046b");

    for invalid in [r"a\", "www.", "*.sub."] {
        let error = normalize_pattern(Some(invalid)).unwrap_err();

        assert_eq!(error.code(), ErrorCode::InvalidInput, "input: {invalid:?}");
    }
}

/// Verify that escaped wildcards cannot widen a literal-owner grant
/// into a match-all or subtree grant.
#[test]
fn normalize_pattern_rejects_escaped_wildcard_labels() {
    for pattern in [r"\042", r"\042.sub", r"\042x", r"a\042b", "a*b", "*x"] {
        let error = normalize_pattern(Some(pattern)).unwrap_err();
        assert_eq!(
            error.code(),
            ErrorCode::InvalidInput,
            "pattern={pattern:?}, error={error:?}"
        );
    }

    // The two spellings the language does define keep working.
    assert_eq!(normalize_pattern(Some("*")).unwrap(), "*");
    assert_eq!(normalize_pattern(Some("*.sub")).unwrap(), "*.sub");
}

/// Verify that an escaped `@` remains a literal owner by retaining its escape through
/// normalization.
#[test]
fn normalize_pattern_preserves_escaped_at_as_literal_owner() {
    let pattern = normalize_pattern(Some(r"\064")).unwrap();
    assert_eq!(pattern, r"\@");
    assert!(!grant_pattern::matches_name(&pattern, &OwnerName::apex()));
}

/// Verify that an escaped trailing dot stays in its relative label
/// instead of being mistaken for the root.
#[test]
fn normalize_pattern_preserves_escaped_dot_as_label_data() {
    assert_eq!(normalize_pattern(Some(r"a\.")).unwrap(), r"a\046");

    // A real trailing dot still is: a pattern is relative to its zone.
    assert_eq!(
        normalize_pattern(Some("sub.")).unwrap_err().code(),
        ErrorCode::InvalidInput
    );
}

/// Verify that a pattern becomes the name a domain filter can spell.
#[test]
fn domain_filter_renders_normalized_grant_pattern() {
    let zone_name = ZoneName::parse("example.com").unwrap();

    assert_eq!(
        pattern_domain("*", &zone_name).unwrap().as_deref(),
        Some("example.com")
    );
    assert_eq!(
        pattern_domain("*.k8s", &zone_name).unwrap().as_deref(),
        Some("k8s.example.com")
    );
    assert_eq!(
        pattern_domain("a.b", &zone_name).unwrap().as_deref(),
        Some("a.b.example.com")
    );

    // Both widen: a filter entry always carries everything under it, so the
    // apex reads as the zone and an exact name as its subtree.
    assert_eq!(
        pattern_domain("@", &zone_name).unwrap().as_deref(),
        Some("example.com")
    );
    assert_eq!(
        pattern_domain("www", &zone_name).unwrap().as_deref(),
        Some("www.example.com")
    );
    assert_eq!(
        pattern_domain(r"*.a\.", &zone_name).unwrap().as_deref(),
        Some(r"a\046.example.com")
    );
    assert_eq!(
        pattern_domain(r"\@", &zone_name).unwrap().as_deref(),
        Some(r"\@.example.com")
    );
}

/// Verify that a malformed stored pattern fails without widening the domain filter.
#[test]
fn pattern_domain_preserves_invalid_stored_name_error() {
    let zone_name = ZoneName::parse("example.com").unwrap();
    let long_label = "a".repeat(64);
    for (pattern, expected) in [
        (
            long_label.as_str(),
            ParsePatternOwnerError::Name(ParseNameError::LabelTooLong),
        ),
        (
            "*.sub.",
            ParsePatternOwnerError::Name(ParseNameError::Absolute),
        ),
        (r"*.\042", ParsePatternOwnerError::Wildcard),
    ] {
        let error = pattern_domain(pattern, &zone_name).unwrap_err();
        let source = std::error::Error::source(&error).unwrap();

        assert_eq!(
            error.code(),
            ErrorCode::Internal,
            "pattern={pattern:?}, expected={expected:?}, error={error:?}"
        );
        assert_eq!(
            source.downcast_ref::<ParsePatternOwnerError>(),
            Some(&expected),
            "pattern={pattern:?}, expected={expected:?}, error={error:?}"
        );
    }
}
