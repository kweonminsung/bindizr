use super::*;

/// Verify that the probe checks framing and a valid status before reporting reachability.
#[test]
fn probe_requires_a_complete_http_status_line() {
    for malformed in [
        &b"HTTP/1.1"[..],
        b"HTTP/1.1 200 OK\n",
        b"HTTP/1.1 200\r\n",
        b"HTTP/1.1 20 OK\r\n",
        b"HTTP/1.1 100 Continue\r\n",
        b"HTTP/1.1 999 Invalid\r\n",
        b"HTTP/1.0 200 O\x00K\r\n",
        b"HTTP/2.0 200 OK\r\n",
    ] {
        assert!(parse_http_status_line(malformed).is_err(), "{malformed:?}");
    }

    assert_eq!(
        parse_http_status_line(b"HTTP/1.0 401 \r\n").unwrap(),
        "HTTP/1.0 401 Unauthorized"
    );
    assert!(matches!(
        parse_http_status_line(b"HTTP/1.1 503 Service Unavailable\r\n"),
        Err(ProbeApiError::ServerFault { line }) if line == "HTTP/1.1 503 Service Unavailable"
    ));
}
