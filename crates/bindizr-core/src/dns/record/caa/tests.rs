use super::*;

/// Verify that empty CAA properties are preserved, including the no-issuer form in RFC 8659,
/// Section 4.2.
#[test]
fn caa_encoding_preserves_empty_properties() {
    for tag in ["issue", "issuewild", "unknown"] {
        let text = format!("0 {tag} \"\"");
        let parsed = CaaRecordValue::parse(&text).unwrap();
        parsed.validate().unwrap();

        assert_eq!(parsed.to_text(), text);
        let mut expected = vec![0, u8::try_from(tag.len()).unwrap()];
        expected.extend_from_slice(tag.as_bytes());

        assert_eq!(parsed.to_rdata().unwrap().as_bytes(), expected);
    }
}

/// Verify that `parse` accepts quoted and bare values.
#[test]
fn parse_accepts_quoted_and_bare_values() {
    let quoted = CaaRecordValue::parse("0 issue \"letsencrypt.org\"").unwrap();
    assert_eq!(quoted.to_text(), "0 issue \"letsencrypt.org\"");
    let bare = CaaRecordValue::parse("0 ISSUE letsencrypt.org").unwrap();
    assert_eq!(bare.to_text(), "0 ISSUE \"letsencrypt.org\"");
}

/// Verify that `parse` accepts repeated whitespace between fields.
#[test]
fn parse_accepts_repeated_whitespace_between_fields() {
    let spaced = CaaRecordValue::parse("  0  issue \t \"letsencrypt.org\"  ").unwrap();
    assert_eq!(spaced.to_text(), "0 issue \"letsencrypt.org\"");
}

/// Verify that a quoted value resolves its escapes and renders them back.
#[test]
fn caa_parse_round_trips_quoted_value_escapes() {
    // An export and a zone file both spell a quote or backslash with the
    // RFC 1035, Section 5.1 escaping.
    let parsed = CaaRecordValue::parse(r#"0 issue "a\"b\\c""#).unwrap();
    parsed.validate().unwrap();

    assert_eq!(parsed.to_text(), r#"0 issue "a\"b\\c""#);
    assert_eq!(
        parsed.to_rdata().unwrap().as_bytes(),
        b"\x00\x05issuea\"b\\c"
    );
}

/// Verify that malformed tags are rejected and a missing value is distinguished from an empty one.
#[test]
fn validate_rejects_a_bad_tag_or_a_missing_value() {
    for tag in ["a".repeat(256), "bad-tag".to_string(), "é".to_string()] {
        let text = format!("0 {tag} \"\"");
        assert!(
            CaaRecordValue::parse(&text).unwrap().validate().is_err(),
            "tag={tag:?}"
        );
    }

    for text in ["0 issue", "0 issue   ", "0  \"\""] {
        assert!(CaaRecordValue::parse(text).is_err(), "{text:?}");
    }
}

/// Verify that unclosed or concatenated quoted CAA values are rejected.
#[test]
fn caa_parse_rejects_unclosed_or_concatenated_quoted_values() {
    for value in [r#"0 issue "unterminated"#, r#"0 issue "a" trailing"#] {
        assert!(
            CaaRecordValue::parse(value).is_err(),
            "{value} was accepted"
        );
    }
}

/// Verify that whitespace within a CAA value requires quotes or escapes.
#[test]
fn caa_parse_splits_fields_at_unquoted_whitespace() {
    for text in ["0 issue a\tb", "0 issue a b", "0 issue a\"b"] {
        assert!(CaaRecordValue::parse(text).is_err(), "{text:?}");
    }

    for text in [r"0 issue a\032b", r"0 issue a\ b", r#"0 issue "a b""#] {
        let parsed = CaaRecordValue::parse(text).unwrap();
        parsed.validate().unwrap();
        assert_eq!(parsed.to_text(), r#"0 issue "a b""#, "{text:?}");
    }

    let trailing_space = CaaRecordValue::parse("0 issue a\\ ").unwrap();

    assert_eq!(trailing_space.to_text(), r#"0 issue "a ""#);
}

/// Verify that every property octet survives presentation and wire encoding.
#[test]
fn property_values_preserve_all_octets() {
    let escaped: String = (0..=255u8).map(|byte| format!("\\{byte:03}")).collect();

    for text in [
        format!("128 custom {escaped}"),
        format!("128 custom \"{escaped}\""),
    ] {
        let parsed = CaaRecordValue::parse(&text).unwrap();
        parsed.validate().unwrap();
        let mut expected = b"\x80\x06custom".to_vec();
        expected.extend(0..=255u8);

        assert_eq!(parsed.to_rdata().unwrap().as_bytes(), expected, "{text:?}");
        let canonical = parsed.to_text();
        let reparsed = CaaRecordValue::parse(&canonical).unwrap();

        assert_eq!(
            reparsed.to_rdata().unwrap().as_bytes(),
            expected,
            "{text:?}"
        );
    }

    for text in [
        r"0 issue \1",
        r"0 issue \12",
        r"0 issue \256",
        "0 issue x\\",
    ] {
        assert!(CaaRecordValue::parse(text).is_err(), "{text}");
    }
}

/// Verify that the decoded RDATA is bounded, including a full-length tag and a value over 255
/// bytes.
#[test]
fn caa_validation_enforces_wire_field_lengths() {
    for tag_len in [1, 15, 16, 255] {
        let tag = "a".repeat(tag_len);
        let max = MAX_RECORD_RDATA - 2 - tag_len;
        let text = format!("0 {tag} \"{}\"", r"\255".repeat(max));
        let parsed = CaaRecordValue::parse(&text).unwrap();
        parsed.validate().unwrap();
        let rdata = parsed.to_rdata().unwrap();

        assert_eq!(
            rdata.as_bytes().len(),
            MAX_RECORD_RDATA,
            "tag_len={tag_len}"
        );
        assert_eq!(usize::from(rdata.as_bytes()[1]), tag_len);

        let oversized = format!("0 {tag} \"{}\"", r"\255".repeat(max + 1));

        assert!(
            matches!(
                CaaRecordValue::parse(&oversized).unwrap().validate(),
                Err(ParseRecordValueError::CaaValueTooLong { .. })
            ),
            "tag_len={tag_len}"
        );
    }
}
