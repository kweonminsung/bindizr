use super::*;
use crate::error::ErrorCode;

/// Verify that zone names normalize and deduplicate in request order.
#[test]
fn normalize_zone_names_canonicalizes_and_drops_repeats() {
    let input_zone_names =
        ["Example.COM.", "example.net", " example.com", "example.net"].map(str::to_string);

    let zone_names = normalize_zone_names(&input_zone_names).unwrap();

    assert_eq!(
        zone_names,
        [
            ZoneName::parse("example.com").unwrap(),
            ZoneName::parse("example.net").unwrap(),
        ]
    );
}

/// Verify that zone-name lists reject empty input and invalid names.
#[test]
fn normalize_zone_names_rejects_empty_list_and_bad_name() {
    let empty = normalize_zone_names(&[]).unwrap_err();
    assert_eq!(empty.code(), ErrorCode::InvalidInput);

    let root = normalize_zone_names(&["example.com".to_string(), ".".to_string()]).unwrap_err();
    assert_eq!(root.code(), ErrorCode::InvalidZoneField);
}
