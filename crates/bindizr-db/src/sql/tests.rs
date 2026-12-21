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

/// Verify that inserted IDs preserve every value within the signed row-ID range.
#[test]
fn insert_id_decoding_preserves_values_in_the_signed_row_id_range() {
    for (value, expected) in [(0, 0), (1, 1), (2_147_483_647, i32::MAX)] {
        assert_eq!(decode_insert_id(value).unwrap(), expected, "value={value}");
    }
}

/// Verify that an oversized inserted ID returns its typed conversion failure.
#[test]
fn insert_id_decoding_rejects_oversized_values_with_the_conversion_source() {
    for value in [2_147_483_648, u64::MAX] {
        let error = decode_insert_id(value).unwrap_err();

        assert!(
            matches!(&error, DatabaseError::QueryFailed(sqlx::Error::Decode(_))),
            "value={value}: {error}"
        );
        let sqlx_error = std::error::Error::source(&error).unwrap();
        let source = sqlx_error.source().unwrap();

        assert!(source.is::<TryFromIntError>(), "value={value}: {error}");
    }
}
