use super::*;
use crate::dns::Ttl;
use crate::dns::name::ZoneName;
use crate::dns::zonefile::{ParseZoneFileError, ParsedZoneFile};
use crate::model::record::RecordType;

/// Verify that the WKS parse cause is preserved until the zone-file result renders its
/// diagnostic.
#[test]
fn rewrite_native_records_preserves_value_error_and_source_line() {
    let content = "@ IN NS ns.example.com.\nhost IN WKS 192.0.2.1 256 80\n";
    let error = rewrite_native_records(content).unwrap_err();
    let source = std::error::Error::source(&error).unwrap();

    assert!(source.downcast_ref::<ParseRecordValueError>().is_some());
    assert_eq!(error.to_string(), format!("2: WKS: {source}"));
    let parsed = ParsedZoneFile::parse(
        content,
        &ZoneName::parse("example.com").unwrap(),
        Ttl::from_secs(300),
    );

    assert!(
        matches!(parsed.errors.as_slice(), [ParseZoneFileError::Rewrite(parsed_error)] if *parsed_error == error),
        "{:?}",
        parsed.errors
    );
}

/// Verify that other records, inherited owners, and line numbers around multiline WKS are
/// preserved.
#[test]
fn rewrite_native_records_preserves_other_records_and_multiline_wks() {
    let content = "$ORIGIN example.com.\n@ IN NS ns.example.com.\nhost IN WKS 192.0.2.1 TCP ( 0 ; services\n 7 8 )\n 300 WKS 192.0.2.2 UDP 53\ntext IN TXT \"WKS\" \"192.0.2.1 6 80\"\nWKS IN A 192.0.2.8\n";
    let normalized = rewrite_native_records(content).unwrap();

    assert_eq!(normalized.lines().count(), content.lines().count());
    assert!(normalized.contains(r"host IN WKS \# 7 C0000201068180"));
    assert!(normalized.contains("text IN TXT \"WKS\" \"192.0.2.1 6 80\"\nWKS IN A 192.0.2.8\n"));
    let parsed = ParsedZoneFile::parse(
        content,
        &ZoneName::parse("example.com").unwrap(),
        Ttl::from_secs(300),
    );

    assert!(parsed.errors.is_empty(), "{:?}", parsed.errors);
    assert_eq!(parsed.records.len(), 5);
    assert_eq!(parsed.records[1].record_type, RecordType::Wks);
    assert_eq!(parsed.records[2].owner_fqdn, "host.example.com.");
}

/// Verify that generic WKS data and escaped or quoted type-like text remain untouched.
#[test]
fn rewrite_native_records_preserves_generic_wks_and_escaped_tokens() {
    for content in [
        r"host IN WKS \# 6 C00002010680",
        r#"host IN TXT "a\" WKS 192.0.2.1 TCP 80""#,
        r"WKS\.host IN A 192.0.2.1",
    ] {
        assert_eq!(rewrite_native_records(content).unwrap(), content);
    }

    for content in [
        "host IN WKS 192.0.2.1 256 80",
        "host IN WKS ( 192.0.2.1 TCP 80",
        "host IN WKS 192.0.2.1 TCP 80 )",
    ] {
        assert!(rewrite_native_records(content).is_err(), "{content}");
    }
}
