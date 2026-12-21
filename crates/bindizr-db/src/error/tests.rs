use super::*;

/// Verify that the classified timeout retains SQLx's original error.
#[test]
fn pool_timeout_preserves_its_source() {
    let error = DatabaseError::from(sqlx::Error::PoolTimedOut);

    assert_eq!(error.to_string(), "pool timed out");
    assert!(matches!(
        std::error::Error::source(&error).and_then(|source| source.downcast_ref()),
        Some(sqlx::Error::PoolTimedOut)
    ));
}
