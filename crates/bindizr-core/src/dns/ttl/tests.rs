use super::*;

/// Verify that TTL conversion preserves every boundary of the unsigned wire range.
#[test]
fn ttl_preserves_unsigned_boundaries() {
    for value in [0, 2_147_483_647, 2_147_483_648, u32::MAX] {
        let ttl = Ttl::try_from(i64::from(value)).unwrap();
        assert_eq!(ttl.as_secs(), value);
        assert_eq!(i64::from(ttl), i64::from(value));
        let json = serde_json::to_string(&ttl).unwrap();
        assert_eq!(serde_json::from_str::<Ttl>(&json).unwrap(), ttl);
    }

    for value in [-1i64, i64::from(u32::MAX) + 1] {
        assert!(Ttl::try_from(value).is_err(), "value={value}");
    }
}
