use super::*;

/// Verify that record-value names accept non-LDH owner labels under
/// RFC 2181, Section 11.
#[test]
fn record_value_accepts_non_ldh_owner_labels() {
    for value in [
        r"evil\.example.com", // one label `evil.example`, not a subdomain
        r"a\\b.example.com",
        r"host\065.example.com",
        "1.0/25.2.0.192.in-addr.arpa.", // RFC 2317, Section 4 delegation
        "_dmarc.example.com.",
        "host-name.example.com",
        ".",
    ] {
        validate_domain_record_value("CNAME record value", value)
            .unwrap_or_else(|error| panic!("{value} was rejected: {error}"));
    }
}

/// Verify that record names that cannot round-trip through presentation text are rejected.
#[test]
fn record_value_rejects_names_without_reversible_presentation() {
    for value in [
        "",
        " . ",
        "bad target.example.com",
        " leading.example.com",
        "trailing.example.com ",
        "bad..example.com",
        r"dangling\",
        r"short\09.example.com",
    ] {
        assert!(
            validate_domain_record_value("CNAME record value", value).is_err(),
            "{value} was accepted"
        );
    }
}
