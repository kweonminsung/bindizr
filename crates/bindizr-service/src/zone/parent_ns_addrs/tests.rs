use super::*;
use crate::error::ErrorCode;

/// Turn string literals into the owned entries the normalizer takes.
fn entries(values: &[&str]) -> Vec<String> {
    values.iter().map(ToString::to_string).collect()
}

/// Verify that `normalize` trims entries and drops empty ones.
#[test]
fn normalize_trims_entries() {
    assert_eq!(
        normalize(&entries(&[
            " ns1.parent.example ",
            "",
            " ns2.parent.example:5353 "
        ]))
        .unwrap(),
        "ns1.parent.example,ns2.parent.example:5353"
    );
}

/// Verify that `normalize` rejects an empty list.
#[test]
fn normalize_rejects_an_empty_list() {
    let error = normalize(&entries(&[" ", ""])).unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidInput);
}

/// Verify that `normalize` rejects an entry that is not an address target.
#[test]
fn normalize_rejects_an_entry_that_is_not_an_address_target() {
    let error = normalize(&entries(&["ns.parent.example:not-a-port"])).unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidInput);
}

/// Verify that `normalize` rejects a list wider than the column.
#[test]
fn normalize_rejects_a_list_wider_than_the_column() {
    let entry = format!("{}.parent.example", "n".repeat(60));
    let error = normalize(&vec![entry; 20]).unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidInput);
}

/// Verify that the stored form splits back into the entries it was built from.
#[test]
fn split_returns_the_stored_entries() {
    assert_eq!(
        split("ns1.parent.example,ns2.parent.example:5353"),
        entries(&["ns1.parent.example", "ns2.parent.example:5353"])
    );
}
