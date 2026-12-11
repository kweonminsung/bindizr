use serde_json::json;

use super::*;

/// Verify that a DNSSEC key layout has one spelling in JSON, SQL, and the CLI.
#[test]
fn dnssec_key_layout_spells_itself_once() {
    for layout in [DnssecKeyLayout::Csk, DnssecKeyLayout::Split] {
        let name = layout.as_str();
        assert_eq!(serde_json::to_value(layout).unwrap(), json!(name));
        assert_eq!(
            serde_json::from_value::<DnssecKeyLayout>(json!(name)).unwrap(),
            layout
        );
        assert_eq!(name.parse::<DnssecKeyLayout>().unwrap(), layout);
    }
}

/// Verify that `DnssecDenial` has one spelling across `as_str`, serde, and `FromStr`.
#[test]
fn dnssec_denial_spells_itself_once() {
    for value in [DnssecDenial::Nsec, DnssecDenial::Nsec3] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<DnssecDenial>(json!(value.as_str())).unwrap(),
            value
        );
        assert_eq!(value.as_str().parse::<DnssecDenial>().unwrap(), value);
    }
}

/// Build a policy fixture with the requested signature timing.
fn policy(signature_validity_days: u32, signature_refresh_days: u32) -> DnssecPolicy {
    DnssecPolicy {
        id: PolicyId::from(1),
        name: "default".to_string(),
        algorithm: DnssecAlgorithm::EcdsaP256Sha256,
        denial: DnssecDenial::Nsec,
        key_layout: DnssecKeyLayout::Csk,
        signature_validity_days: Days::try_from(signature_validity_days).unwrap(),
        signature_refresh_days: Days::try_from(signature_refresh_days).unwrap(),
        zsk_lifetime_days: Days::try_from(0).unwrap(),
        created_at: Utc::now(),
    }
}

/// Verify that jitter spreads over half the room the policy leaves.
#[test]
fn jitter_spreads_over_half_the_room_the_policy_leaves() {
    // The built-in default: 14 days of validity re-signed with 5 left.
    assert_eq!(
        policy(14, 5).expiration_jitter_secs(),
        (9 * 86400) / 2,
        "a fixed window would come due for the whole zone at once"
    );
}

/// Verify that the earliest signature stays clear of its refresh window.
#[test]
fn jitter_keeps_signatures_outside_refresh_window() {
    for (validity, refresh) in [(14, 5), (30, 7), (7, 6), (2, 1)] {
        let policy = policy(validity, refresh);
        let earliest = i64::from(validity) * 86400 - policy.expiration_jitter_secs();

        assert!(
            earliest > i64::from(refresh) * 86400,
            "validity {validity}, refresh {refresh}: signing would land inside the window"
        );
    }
}

/// Verify that a policy leaving no room takes no jitter.
#[test]
fn jitter_returns_zero_when_policy_leaves_no_room() {
    assert_eq!(policy(5, 5).expiration_jitter_secs(), 0);
    assert_eq!(policy(5, 7).expiration_jitter_secs(), 0);
}
