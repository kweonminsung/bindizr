use std::num::TryFromIntError;

use super::*;

/// Verify that signed COUNT values preserve the complete nonnegative range.
#[test]
fn count_decoding_preserves_nonnegative_values() {
    for (value, expected) in [(0, 0), (1, 1), (i64::MAX, 9_223_372_036_854_775_807u64)] {
        assert_eq!(decode_count(value).unwrap(), expected, "value={value}");
    }
}

/// Verify that a negative COUNT returns a typed decoding error instead of panicking.
#[test]
fn count_decoding_rejects_negative_values_with_the_conversion_source() {
    for value in [-1, i64::MIN] {
        let error = decode_count(value).unwrap_err();

        assert!(
            matches!(&error, DatabaseError::QueryFailed(sqlx::Error::Decode(_))),
            "value={value}: {error}"
        );
        let sqlx_error = std::error::Error::source(&error).unwrap();
        let source = sqlx_error.source().unwrap();

        assert!(source.is::<TryFromIntError>(), "value={value}: {error}");
    }
}
