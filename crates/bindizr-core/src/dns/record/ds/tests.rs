use super::*;

/// Verify that `parse` joins spaced digest and canonicalizes hex case.
#[test]
fn parse_joins_spaced_digest_and_canonicalizes_hex_case() {
    let parsed = DsRecordValue::parse("34217 13 2 4b9b 6b07 3edd").unwrap();
    assert_eq!(parsed.to_text(), "34217 13 2 4B9B6B073EDD");
}

/// Verify that `parse` reads an algorithm mnemonic as its number (RFC
/// 4034, Section 5.3) and renders the number.
#[test]
fn parse_accepts_algorithm_mnemonics() {
    for (mnemonic, number) in [
        ("ECDSAP256SHA256", 13),
        ("rsasha256", 8),
        ("Ed25519", 15),
        ("MLDSA44", 18),
    ] {
        let parsed = DsRecordValue::parse(&format!("34217 {mnemonic} 2 4B9B")).unwrap();
        assert_eq!(parsed.to_text(), format!("34217 {number} 2 4B9B"));
    }
    assert!(DsRecordValue::parse("34217 SHA256 2 4B9B").is_err());
}

/// Verify that `validate` pins the digest length per type.
#[test]
fn validate_pins_the_digest_length_per_type() {
    let short = DsRecordValue::parse("1 13 2 4B9B").unwrap();

    assert_eq!(
        short.validate(),
        Err(ParseRecordValueError::DsDigestLength {
            digest_type: 2,
            expected: 32,
            len: 2,
        })
    );

    // Unknown digest types carry no known length to enforce.
    assert!(
        DsRecordValue::parse("1 13 9 4B9B")
            .unwrap()
            .validate()
            .is_ok()
    );
}

/// Verify that `parse` rejects non hex and odd digests.
#[test]
fn parse_rejects_non_hex_and_odd_digests() {
    assert!(DsRecordValue::parse("1 13 2 XYZ1").is_err());
    assert!(DsRecordValue::parse("1 13 2 4B9").is_err());
    assert!(DsRecordValue::parse("1 13 2").is_err());
    // An even byte length with a multi-byte character once panicked by
    // slicing the digest mid-character; it must fail as non-hex.
    assert!(DsRecordValue::parse("1 13 2 4é4").is_err());
}
