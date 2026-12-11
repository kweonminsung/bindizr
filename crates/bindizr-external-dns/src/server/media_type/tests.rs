use axum::http::HeaderValue;

use super::*;

/// Verify that Accept matching handles equivalent ranges, multiple fields, and
/// quality precedence.
#[test]
fn accept_matches_media_ranges_and_quality_precedence() {
    let mut headers = HeaderMap::new();

    assert!(is_acceptable(&headers));

    for (accept, supported) in [
        ("APPLICATION/EXTERNAL.DNS.WEBHOOK+JSON;VERSION=1", true),
        ("application/external.dns.webhook+json; version=\"1\"", true),
        (
            r#"application/external.dns.webhook+json;version="\1""#,
            true,
        ),
        ("application/*;q=0.5", true),
        ("*/*", true),
        ("text/plain, application/external.dns.webhook+json", true),
        ("application/external.dns.webhook+json;version=10", false),
        (
            "application/external.dns.webhook+json;version=1;q=0, */*;q=1",
            false,
        ),
        ("application/*;q=0, */*;q=1", false),
        (
            "application/external.dns.webhook+json;version=1;q=0.2, application/external.dns.webhook+json;q=0",
            true,
        ),
        (r#"text/plain;note="a,b;c", application/*"#, true),
        (
            "application/external.dns.webhook+json;version=1;q=1.001",
            false,
        ),
        (
            "application/external.dns.webhook+json;version=1;q=0.0001",
            false,
        ),
        (
            "application/external.dns.webhook+json;version=1;q=\"1\"",
            false,
        ),
        (
            "application/external.dns.webhook+json;version=1;version=1",
            false,
        ),
        (
            "application/external.dns.webhook+json;version=1;unknown=x",
            false,
        ),
        ("application/external.dns.webhook+json;version=\"1", false),
        ("", false),
    ] {
        headers.insert(ACCEPT, HeaderValue::from_str(accept).unwrap());
        assert_eq!(is_acceptable(&headers), supported, "{accept}");
    }

    headers.insert(ACCEPT, HeaderValue::from_static("*/*;q=1"));
    headers.append(ACCEPT, HeaderValue::from_static("application/*;q=0"));

    assert!(!is_acceptable(&headers));
    headers.append(
        ACCEPT,
        HeaderValue::from_static("application/external.dns.webhook+json;version=1;q=0.1"),
    );

    assert!(is_acceptable(&headers));
}
