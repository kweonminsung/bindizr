use super::*;

/// Verify that advancing wraps past the maximum to one, never zero (RFC 2136, Section 7.11).
#[test]
fn next_skips_zero_when_wrapping() {
    for (serial, next) in [(0, 1), (1, 2), (u32::MAX - 1, u32::MAX), (u32::MAX, 1)] {
        assert_eq!(
            Serial::from(serial).next(),
            Serial::from(next),
            "serial={serial}"
        );
    }
}

/// Verify that ordinary, wrapped, equal, and undefined serial comparisons follow RFC 1982.
#[test]
fn is_newer_than_follows_rfc1982_arithmetic() {
    for (candidate, current, newer) in [
        (11, 10, true),
        (10, 10, false),
        (9, 10, false),
        (0, u32::MAX, true),
        (u32::MAX, 0, false),
        (0x8000_0000, 0, false),
        (0, 0x8000_0000, false),
        (0x7fff_ffff, 0, true),
    ] {
        assert_eq!(
            Serial::from(candidate).is_newer_than(Serial::from(current)),
            newer,
            "candidate={candidate}, current={current}"
        );
    }
}

/// Verify that the forward distance counts across the wrap from the
/// maximum serial (RFC 1982, Section 3.1).
#[test]
fn distance_from_counts_forward_across_the_wrap() {
    for (serial, other, distance) in [(12, 10, 2), (1, u32::MAX, 2), (10, 12, u32::MAX - 1)] {
        assert_eq!(
            Serial::from(serial).distance_from(Serial::from(other)),
            distance,
            "serial={serial}, other={other}"
        );
    }
}
