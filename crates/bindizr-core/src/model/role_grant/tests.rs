use serde_json::json;

use super::*;
use crate::model::record::RecordType;

/// The record types an ExternalDNS sync writes, as the service lists them.
const EXTERNAL_DNS_RECORD_TYPES: &[RecordType] = &[
    RecordType::A,
    RecordType::Aaaa,
    RecordType::Cname,
    RecordType::Txt,
];

/// Verify that `Action` has one spelling across `as_str`, serde, and `FromStr`.
#[test]
fn action_spells_itself_once() {
    for value in Action::ALL {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<Action>(json!(value.as_str())).unwrap(),
            value
        );
        assert_eq!(value.as_str().parse::<Action>().unwrap(), value);
    }
}

/// Verify that an action set keeps one row spelling whatever order it was given in.
#[test]
fn action_set_serializes_canonical_row_form() {
    let set: ActionSet = [Action::RecordDelete, Action::ZoneRead, Action::RecordDelete]
        .into_iter()
        .collect();

    assert_eq!(set.to_string(), "zone:read,record:delete");
    assert_eq!(ActionSet::try_from(set.to_string()).unwrap(), set);
    assert!(ActionSet::try_from("zone:read,zone:own".to_string()).is_err());
}

/// Verify that an all-zones scope reaches all zones and a zone scope only its own.
#[test]
fn zone_scope_reaches_its_zones() {
    let zone_id = ZoneId::from(1);

    assert!(RoleZoneScope::from(None).covers(zone_id));
    assert!(RoleZoneScope::from(Some(zone_id)).covers(zone_id));
    assert!(!RoleZoneScope::Zone(ZoneId::from(2)).covers(zone_id));
}

/// Build a grant of `actions` in `scope`, narrowed by `pattern` and `types`.
fn grant(scope: RoleZoneScope, actions: &[Action], pattern: &str, types: &str) -> RoleGrant {
    RoleGrant {
        id: RoleGrantId::from(1),
        role_id: RoleId::from(1),
        zone_scope: scope,
        actions: actions.iter().copied().collect(),
        record_name_pattern: pattern.to_string(),
        record_types: types.to_string(),
        created_at: Utc::now(),
    }
}

/// Verify that a role's rights are the union of its grants, each kept to its
/// own zone, name, and type.
#[test]
fn role_grants_answer_over_their_union() {
    let zone_id = ZoneId::from(1);
    let other_zone_id = ZoneId::from(2);
    let grants = RoleGrants::from(vec![
        grant(RoleZoneScope::All, &[Action::RecordRead], "*", "*"),
        grant(
            RoleZoneScope::Zone(zone_id),
            &[Action::RecordCreate],
            "*.dyn",
            "A",
        ),
    ]);
    let host_owner = OwnerName::from_row("host.dyn").unwrap();

    assert!(grants.permits(Action::RecordRead, other_zone_id));
    assert!(grants.permits(Action::RecordCreate, zone_id));
    assert!(!grants.permits(Action::RecordCreate, other_zone_id));
    assert!(grants.covers_record(
        Action::RecordCreate,
        zone_id,
        &host_owner,
        Some(RecordType::A)
    ));
    assert!(!grants.covers_record(
        Action::RecordCreate,
        zone_id,
        &host_owner,
        Some(RecordType::Txt)
    ));
    assert!(grants.covers_whole_zone(Action::RecordRead, zone_id));
    assert!(!grants.covers_whole_zone(Action::RecordCreate, zone_id));
    assert!(grants.reaches_zone(other_zone_id));

    // Only an all-zones grant carries an action in all zones.
    assert!(grants.permits_all_zones(Action::RecordRead));
    assert!(!grants.permits_all_zones(Action::RecordCreate));
}

/// Verify that a pattern holds actions split across its own grants and those
/// naming any name, and not ones only another pattern holds.
#[test]
fn patterns_holding_unions_grants_per_pattern() {
    let zone_id = ZoneId::from(1);
    let sync = [
        Action::RecordRead,
        Action::RecordCreate,
        Action::RecordDelete,
    ];
    let grants = RoleGrants::from(vec![
        grant(RoleZoneScope::All, &[Action::RecordRead], "*", "*"),
        grant(
            RoleZoneScope::Zone(zone_id),
            &[Action::RecordCreate, Action::RecordDelete],
            "*.k8s",
            "*",
        ),
        grant(
            RoleZoneScope::Zone(zone_id),
            &[Action::RecordCreate],
            "*.web",
            "*",
        ),
    ]);

    assert_eq!(
        grants
            .patterns_holding(zone_id, &sync, EXTERNAL_DNS_RECORD_TYPES)
            .into_iter()
            .collect::<Vec<_>>(),
        vec!["*.k8s"]
    );
    assert!(
        grants
            .patterns_holding(ZoneId::from(2), &sync, EXTERNAL_DNS_RECORD_TYPES)
            .is_empty()
    );

    // Split across grants, the actions must still share a record type.
    let disjoint = RoleGrants::from(vec![
        grant(
            RoleZoneScope::Zone(zone_id),
            &[Action::RecordRead, Action::RecordCreate],
            "*.a",
            "A",
        ),
        grant(
            RoleZoneScope::Zone(zone_id),
            &[Action::RecordDelete],
            "*.a",
            "TXT",
        ),
        grant(
            RoleZoneScope::Zone(zone_id),
            &[Action::RecordRead],
            "*.b",
            "A,TXT",
        ),
        grant(
            RoleZoneScope::Zone(zone_id),
            &[Action::RecordCreate, Action::RecordDelete],
            "*.b",
            "TXT",
        ),
    ]);

    assert_eq!(
        disjoint
            .patterns_holding(zone_id, &sync, EXTERNAL_DNS_RECORD_TYPES)
            .into_iter()
            .collect::<Vec<_>>(),
        vec!["*.b"]
    );

    // An enclosing subtree lends its actions to the narrower pattern inside it.
    let nested = RoleGrants::from(vec![
        grant(
            RoleZoneScope::Zone(zone_id),
            &[Action::RecordRead],
            "*.apps",
            "*",
        ),
        grant(
            RoleZoneScope::Zone(zone_id),
            &[Action::RecordCreate, Action::RecordDelete],
            "api.apps",
            "*",
        ),
    ]);

    assert_eq!(
        nested
            .patterns_holding(zone_id, &sync, EXTERNAL_DNS_RECORD_TYPES)
            .into_iter()
            .collect::<Vec<_>>(),
        vec!["api.apps"]
    );

    // A type the actions share counts only among the types asked about.
    let mail = RoleGrants::from(vec![grant(
        RoleZoneScope::Zone(zone_id),
        &sync,
        "*.mail",
        "MX",
    )]);

    assert!(
        mail.patterns_holding(zone_id, &sync, EXTERNAL_DNS_RECORD_TYPES)
            .is_empty()
    );
    assert_eq!(
        mail.patterns_holding(zone_id, &sync, &[RecordType::Mx])
            .into_iter()
            .collect::<Vec<_>>(),
        vec!["*.mail"]
    );
}
