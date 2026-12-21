use super::*;

/// Verify that `parse` drops RFC 1035 parentheses around the fingerprint.
#[test]
fn parse_drops_rfc1035_parens_around_the_fingerprint() {
    // The form `domain`'s Display emits, fed back by nsupdate and import.
    let parsed = SshfpRecordValue::parse(&format!("4 2 ( {} )", "ab".repeat(32))).unwrap();
    assert_eq!(parsed.to_text(), format!("4 2 {}", "AB".repeat(32)));
}

/// Verify that `parse` joins spaced hex and canonicalizes.
#[test]
fn parse_joins_spaced_hex_and_canonicalizes() {
    let parsed =
        SshfpRecordValue::parse("4 1 4b9b 6b07 3edd 97fe 1a7b 1987 1ee9 3be2 50e4 9b2d").unwrap();

    assert_eq!(
        parsed.to_text(),
        "4 1 4B9B6B073EDD97FE1A7B19871EE93BE250E49B2D"
    );
}

/// Verify that `validate` pins the fingerprint length per type.
#[test]
fn validate_pins_the_fingerprint_length_per_type() {
    let short = SshfpRecordValue::parse("4 2 4B9B").unwrap();

    assert_eq!(
        short.validate(),
        Err(ParseRecordValueError::SshfpFingerprintLength {
            fingerprint_type: 2,
            expected: 32,
            len: 2,
        })
    );
    assert!(
        SshfpRecordValue::parse("4 9 4B9B")
            .unwrap()
            .validate()
            .is_ok()
    );
}
