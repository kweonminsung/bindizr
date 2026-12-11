use chrono::TimeZone;

use super::*;

/// Verify that `parse_time` reads a span ago, a UTC date, and an RFC 3339 time.
#[test]
fn parse_time_reads_span_date_and_rfc3339() {
    for (value, span) in [
        ("7d", Duration::days(7)),
        ("12h", Duration::hours(12)),
        ("30m", Duration::minutes(30)),
    ] {
        let before = Utc::now();
        let parsed = parse_time(value).unwrap();
        let after = Utc::now();

        assert!(
            parsed >= before - span && parsed <= after - span,
            "{value}: {parsed}"
        );
    }

    let midnight = Utc.with_ymd_and_hms(2026, 10, 1, 0, 0, 0).unwrap();

    assert_eq!(parse_time("2026-10-01").unwrap(), midnight);
    assert_eq!(parse_time(" 2026-10-01 ").unwrap(), midnight);
    assert_eq!(parse_time("2026-10-01T09:00:00+09:00").unwrap(), midnight);
    assert_eq!(parse_time("2026-10-01T00:00:00Z").unwrap(), midnight);
}

/// Verify that `parse_time` refuses what is none of the three forms.
#[test]
fn parse_time_rejects_other_forms() {
    for value in [
        "",
        "d",
        "7x",
        "7",
        "-7d",
        "7.5d",
        "2026-13-01",
        "yesterday",
        "2026-10-01T25:00:00Z",
    ] {
        assert!(parse_time(value).is_err(), "{value:?}");
    }
}
