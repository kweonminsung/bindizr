use std::slice;

use bindizr_core::dns::record::TxtRecordValue;
use bindizr_core::model::zone::ZoneId;
use chrono::Utc;

use super::*;
use crate::error::ErrorCode;

/// TTL of every [`test_record`], so adds under test share their record set's TTL
/// instead of tripping the record set TTL rule.
const RECORD_SET_TTL: i64 = 3600;

/// Verify that rejected additions leave later candidates validating against the last accepted state.
#[test]
fn constraint_index_keeps_rejected_candidates_out_of_state() {
    let existing = [test_record(1, "pool", RecordType::A, "192.0.2.1", None)];
    let mut index = RecordConstraintIndex::new(&existing);
    let candidate = test_record(2, "pool", RecordType::A, "192.0.2.2", None);
    assert!(
        index
            .validate(
                &candidate.name,
                candidate.record_type,
                &candidate.value,
                Ttl::from_secs(60),
                candidate.priority
            )
            .is_err()
    );
    assert!(
        index
            .validate(
                &candidate.name,
                candidate.record_type,
                &candidate.value,
                candidate.ttl,
                candidate.priority
            )
            .is_ok()
    );
    index.insert(&candidate);
    assert!(
        index
            .validate(
                &candidate.name,
                candidate.record_type,
                &candidate.value,
                candidate.ttl,
                candidate.priority
            )
            .unwrap_err()
            .to_string()
            .contains("already exists")
    );
    let other = test_record(3, "other", RecordType::Cname, "target.example.", None);
    assert!(
        index
            .validate(
                &other.name,
                other.record_type,
                &other.value,
                other.ttl,
                other.priority
            )
            .is_ok()
    );
}

/// Verify that an existing mixed-TTL set keeps the first conflicting TTL in its error.
#[test]
fn constraint_index_preserves_mixed_ttl_conflict_precedence() {
    let mut existing = [
        test_record(1, "pool", RecordType::A, "192.0.2.1", None),
        test_record(2, "pool", RecordType::A, "192.0.2.2", None),
    ];
    existing[1].ttl = Ttl::from_secs(60);
    let index = RecordConstraintIndex::new(&existing);
    for (ttl, conflict) in [(3600, 60), (120, 3600)] {
        let error = index
            .validate(
                &existing[0].name,
                RecordType::A,
                "192.0.2.3",
                Ttl::from_secs(ttl),
                None,
            )
            .unwrap_err();
        assert!(
            error.to_string().contains(&format!("(TTL {conflict})")),
            "{error}"
        );
    }
}

/// Verify that WKS values may coexist only when their IPv4 address or protocol differs.
#[test]
fn add_rejects_duplicate_wks_address_and_protocol() {
    let existing = [test_record(
        1,
        "host",
        RecordType::Wks,
        "192.0.2.1 TCP 22",
        None,
    )];

    assert_eq!(
        validate_add(
            &existing,
            "host",
            RecordType::Wks,
            "192.0.2.1 6 80",
            RECORD_SET_TTL,
            None
        )
        .unwrap_err()
        .code(),
        ErrorCode::RecordConflict
    );

    for value in ["192.0.2.2 TCP 22", "192.0.2.1 UDP 22"] {
        assert!(
            validate_add(
                &existing,
                "host",
                RecordType::Wks,
                value,
                RECORD_SET_TTL,
                None
            )
            .is_ok(),
            "value={value:?}: distinct WKS address or protocol must remain valid"
        );
    }
}

/// Verify that `normalize_record_owner_name` maps parse failures to record name errors.
#[test]
fn normalize_record_owner_name_maps_parse_failures_to_record_name_errors() {
    // Core owns the parsing; this layer owns the code and the message.
    let zone_name = ZoneName::parse("test.example.com").unwrap();

    let outside = normalize_record_owner_name("a1.other.com.", &zone_name).unwrap_err();

    assert_eq!(outside.code(), ErrorCode::InvalidRecordName);
    assert!(outside.to_string().contains("a1.other.com."));
    assert!(outside.to_string().contains(zone_name.as_str()));

    let empty = normalize_record_owner_name("  ", &zone_name).unwrap_err();

    assert_eq!(empty.code(), ErrorCode::InvalidRecordName);
    assert!(empty.to_string().starts_with("record name "));
}

/// Validate an add whose owner name is already in stored form.
fn validate_add(
    records: &[Record],
    stored_name: &str,
    record_type: RecordType,
    value: &str,
    ttl: i64,
    priority: Option<i32>,
) -> Result<(), ServiceError> {
    validate_record_constraints(
        records,
        &OwnerName::from_row(stored_name).unwrap(),
        record_type,
        value,
        Ttl::try_from(ttl).unwrap(),
        priority,
        None,
    )
}

/// Verify that `add` rejects DS at apex but defers the NS coupling.
#[test]
fn add_rejects_ds_at_apex_but_defers_the_ns_coupling() {
    const DS_VALUE: &str =
        "12345 13 2 4B9B6B073EDD97FE1A7B19871EE93BE250E49B2D9466E661A22C74C426ACE383";

    let at_apex = validate_add(&[], "", RecordType::Ds, DS_VALUE, RECORD_SET_TTL, None);

    assert_eq!(at_apex.unwrap_err().code(), ErrorCode::InvalidRecordName);

    // The NS coupling is a final-state rule, enforced when the zone is
    // versioned — a lone DS passes the per-add shape checks.
    let without_ns = validate_add(&[], "sub", RecordType::Ds, DS_VALUE, RECORD_SET_TTL, None);

    assert!(without_ns.is_ok());
}

/// Verify that `add` rejects CNAME at apex and allows delegation NS.
#[test]
fn add_rejects_cname_at_apex_and_allows_delegation_ns() {
    let cname_at_apex = validate_add(
        &[],
        "",
        RecordType::Cname,
        "target.example.com",
        RECORD_SET_TTL,
        None,
    );

    assert_eq!(
        cname_at_apex.unwrap_err().code(),
        ErrorCode::InvalidRecordName
    );

    let delegation_ns = validate_add(
        &[],
        "child",
        RecordType::Ns,
        "ns.example.com",
        RECORD_SET_TTL,
        None,
    );

    assert!(delegation_ns.is_ok());

    let existing_a = test_record(1, "www", RecordType::A, "192.0.2.10", None);
    let cname_conflict = validate_add(
        &[existing_a],
        "www",
        RecordType::Cname,
        "target.example.com",
        RECORD_SET_TTL,
        None,
    );

    assert_eq!(
        cname_conflict.unwrap_err().code(),
        ErrorCode::RecordConflict
    );
}

/// Verify that `add` rejects wire equivalent MX and SRV duplicates.
#[test]
fn add_rejects_wire_equivalent_mx_and_srv_duplicates() {
    // Case and trailing-dot differences canonicalize equal, so the add is a duplicate.
    let existing_mx = test_record(1, "", RecordType::Mx, "mail.example.com", Some(10));
    let duplicate_mx = validate_add(
        &[existing_mx],
        "",
        RecordType::Mx,
        "Mail.Example.Com.",
        RECORD_SET_TTL,
        Some(10),
    );

    assert_eq!(duplicate_mx.unwrap_err().code(), ErrorCode::RecordConflict);

    let existing_srv = test_record(
        2,
        "_sip._tcp",
        RecordType::Srv,
        "5 5060 sip.example.com",
        Some(10),
    );
    let duplicate_srv = validate_add(
        &[existing_srv],
        "_sip._tcp",
        RecordType::Srv,
        "5 5060 Sip.Example.Com.",
        RECORD_SET_TTL,
        Some(10),
    );

    assert_eq!(duplicate_srv.unwrap_err().code(), ErrorCode::RecordConflict);
}

/// Verify that `add` treats an omitted MX priority as the default.
#[test]
fn add_treats_an_omitted_mx_priority_as_the_default() {
    // A stored MX with no priority and an add carrying the default 10 are the
    // same rdata, so nsupdate can no-op the add instead of refusing it.
    let existing_mx = test_record(1, "", RecordType::Mx, "mail.example.com.", None);
    let duplicate_mx = validate_add(
        &[existing_mx],
        "",
        RecordType::Mx,
        "mail.example.com.",
        RECORD_SET_TTL,
        Some(10),
    );

    assert_eq!(duplicate_mx.unwrap_err().code(), ErrorCode::RecordConflict);
}

/// Verify that `add` rejects null MX alongside other MX records.
#[test]
fn add_rejects_null_mx_alongside_other_mx_records() {
    let existing_mx = test_record(1, "", RecordType::Mx, "mail.example.com", Some(10));
    let null_mx_with_existing_mx = validate_add(
        &[existing_mx],
        "",
        RecordType::Mx,
        ".",
        RECORD_SET_TTL,
        Some(0),
    );

    assert_eq!(
        null_mx_with_existing_mx.unwrap_err().code(),
        ErrorCode::RecordConflict
    );

    let existing_null_mx = test_record(2, "", RecordType::Mx, ".", Some(0));
    let mx_with_existing_null_mx = validate_add(
        &[existing_null_mx],
        "",
        RecordType::Mx,
        "mail.example.com",
        RECORD_SET_TTL,
        Some(10),
    );

    assert_eq!(
        mx_with_existing_null_mx.unwrap_err().code(),
        ErrorCode::RecordConflict
    );
}

/// Verify that `add` enforces one TTL per record set.
#[test]
fn add_enforces_one_ttl_per_record_set() {
    let existing_a = test_record(1, "www", RecordType::A, "192.0.2.10", None);

    let differing_ttl = validate_add(
        slice::from_ref(&existing_a),
        "www",
        RecordType::A,
        "192.0.2.11",
        600,
        None,
    );

    assert_eq!(differing_ttl.unwrap_err().code(), ErrorCode::RecordConflict);

    let matching_ttl = validate_add(
        slice::from_ref(&existing_a),
        "www",
        RecordType::A,
        "192.0.2.11",
        RECORD_SET_TTL,
        None,
    );

    assert!(matching_ttl.is_ok());

    // A different type at the same owner name is a different record set.
    let encoded_txt = TxtRecordValue::from_string("hello").to_presentation();
    let other_record_set = validate_add(
        slice::from_ref(&existing_a),
        "www",
        RecordType::Txt,
        &encoded_txt,
        600,
        None,
    );

    assert!(other_record_set.is_ok());
}

/// Build a record fixture with the requested fields.
fn test_record(
    record_id: i32,
    name: &str,
    record_type: RecordType,
    value: &str,
    priority: Option<i32>,
) -> Record {
    Record {
        id: RecordId::from(record_id),
        name: OwnerName::from_row(name).unwrap(),
        record_type,
        value: value.to_string(),
        ttl: Ttl::try_from(RECORD_SET_TTL).unwrap(),
        priority,
        zone_id: ZoneId::from(1),
        created_at: Utc::now(),
    }
}

/// Verify that `add` keeps one DNAME per name and none beside a delegation
/// (RFC 6672, Section 2.4), while the apex and other data stay allowed.
#[test]
fn add_rejects_duplicate_dname_and_delegation_conflicts() {
    let dname_at_sub = [test_record(
        1,
        "sub",
        RecordType::Dname,
        "one.example.net.",
        None,
    )];
    let second = validate_add(
        &dname_at_sub,
        "sub",
        RecordType::Dname,
        "two.example.net.",
        RECORD_SET_TTL,
        None,
    )
    .unwrap_err();

    assert_eq!(second.code(), ErrorCode::RecordConflict);
    let ns_beside = validate_add(
        &dname_at_sub,
        "sub",
        RecordType::Ns,
        "ns.example.net.",
        RECORD_SET_TTL,
        None,
    )
    .unwrap_err();

    assert_eq!(ns_beside.code(), ErrorCode::RecordConflict);

    // Other data at the DNAME's own name is allowed; only names below it are not.
    assert!(
        validate_add(
            &dname_at_sub,
            "sub",
            RecordType::A,
            "192.0.2.1",
            RECORD_SET_TTL,
            None,
        )
        .is_ok()
    );

    let ns_at_del = [test_record(
        2,
        "del",
        RecordType::Ns,
        "ns.example.net.",
        None,
    )];
    let dname_beside = validate_add(
        &ns_at_del,
        "del",
        RecordType::Dname,
        "one.example.net.",
        RECORD_SET_TTL,
        None,
    )
    .unwrap_err();

    assert_eq!(dname_beside.code(), ErrorCode::RecordConflict);

    // The apex NS set is the zone's own, not a delegation.
    let ns_at_apex = [test_record(3, "", RecordType::Ns, "ns.example.net.", None)];
    assert!(
        validate_add(
            &ns_at_apex,
            "",
            RecordType::Dname,
            "one.example.net.",
            RECORD_SET_TTL,
            None,
        )
        .is_ok()
    );
}
