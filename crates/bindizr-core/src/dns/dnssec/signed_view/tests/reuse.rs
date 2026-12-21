use super::*;
use crate::dns::SoaInterval;
use crate::model::record::RecordId;
use crate::model::zone::ZoneId;

/// Build a zone fixture for the test.
fn test_zone() -> Zone {
    Zone {
        id: ZoneId::from(1),
        name: ZoneName::parse("example.com").unwrap(),
        mname: "ns1.example.com".to_string(),
        rname: "admin@example.com".to_string(),
        default_ttl: Ttl::from_secs(3600),
        serial: Serial::from(5),
        refresh: SoaInterval::from_secs(300),
        retry: SoaInterval::from_secs(60),
        expire: SoaInterval::from_secs(3_600_000),
        minimum_ttl: Ttl::from_secs(900),
        dnssec_policy_id: None,
        parent_ns_addrs: None,
        enabled: true,
        description: None,
        created_at: Utc::now(),
    }
}

/// Build a record fixture with the requested fields.
fn test_record(name: &str, record_type: RecordType, value: &str, ttl: i64) -> Record {
    let zone_name = ZoneName::parse("example.com").unwrap();
    Record {
        id: RecordId::from(0),
        name: if name == "@" {
            OwnerName::apex()
        } else {
            OwnerName::parse_in_zone(name, &zone_name).unwrap()
        },
        record_type,
        value: value.to_string(),
        ttl: Ttl::try_from(ttl).unwrap(),
        priority: None,
        created_at: Utc::now(),
        zone_id: ZoneId::from(1),
    }
}

/// Verify that expirations spread across the jitter window.
#[test]
fn expirations_spread_across_the_jitter_window() {
    let zone = test_zone();
    let keys = [test_key(
        &zone,
        1,
        DnssecKeyRole::Csk,
        DnssecKeyState::Active,
    )];
    let records: Vec<Record> = (0..12)
        .map(|index| {
            test_record(
                &format!("host{index}"),
                RecordType::A,
                &format!("192.0.2.{index}"),
                300,
            )
        })
        .collect();
    let window = 21600;

    let diff = compute(ComputeArgs {
        zone: &zone,
        records: &records,
        keys: &keys,
        prev: &[],
        denial: DnssecDenial::Nsec,
        new_serial: 2,
        expiration: default_expiration(),
        expiration_jitter_secs: window,
        pass: SigningPass::Refresh,
    });

    let expirations: BTreeSet<DateTime<Utc>> =
        records_of_type(&diff.added, DnssecRecordType::Rrsig)
            .iter()
            .filter_map(|record| record.expires_at)
            .collect();

    assert!(
        expirations.len() > 1,
        "one pass would come due for every signature at once: {expirations:?}"
    );
    let earliest = *expirations.iter().next().unwrap();
    let latest = *expirations.iter().next_back().unwrap();

    assert!(latest <= default_expiration());
    assert!(earliest > default_expiration() - Duration::seconds(window));
}

/// Verify that recompute against stored plane is empty.
#[test]
fn recompute_returns_empty_delta_when_signed_plane_is_unchanged() {
    let zone = test_zone();
    let keys = [test_key(
        &zone,
        1,
        DnssecKeyRole::Csk,
        DnssecKeyState::Active,
    )];
    let records = [
        test_record("@", RecordType::Ns, "ns1.example.com", 3600),
        test_record("www", RecordType::A, "192.0.2.10", 300),
    ];

    let initial = compute(ComputeArgs {
        zone: &zone,
        records: &records,
        keys: &keys,
        prev: &[],
        denial: DnssecDenial::Nsec,
        new_serial: 6,
        expiration: default_expiration(),
        expiration_jitter_secs: 0,
        pass: SigningPass::Refresh,
    });
    let stored = to_stored(&initial.added);

    // Same serial: the signed content, SOA included, is unchanged.
    let diff = compute(ComputeArgs {
        zone: &zone,
        records: &records,
        keys: &keys,
        prev: &stored,
        denial: DnssecDenial::Nsec,
        new_serial: 6,
        expiration: default_expiration(),
        expiration_jitter_secs: 0,
        pass: SigningPass::Refresh,
    });

    assert!(diff.added.is_empty(), "added: {:?}", diff.added);
    assert!(diff.removed.is_empty(), "removed: {:?}", diff.removed);
}

/// Verify that record change reuses unaffected signatures.
#[test]
fn record_change_reuses_unaffected_signatures() {
    let zone = test_zone();
    let keys = [test_key(
        &zone,
        1,
        DnssecKeyRole::Csk,
        DnssecKeyState::Active,
    )];
    let records = [
        test_record("@", RecordType::Ns, "ns1.example.com", 3600),
        test_record("www", RecordType::A, "192.0.2.10", 300),
    ];

    let initial = compute(ComputeArgs {
        zone: &zone,
        records: &records,
        keys: &keys,
        prev: &[],
        denial: DnssecDenial::Nsec,
        new_serial: 6,
        expiration: default_expiration(),
        expiration_jitter_secs: 0,
        pass: SigningPass::Refresh,
    });
    let stored = to_stored(&initial.added);

    let mut updated_records: Vec<Record> = records.to_vec();
    updated_records.push(test_record("zzz", RecordType::A, "192.0.2.11", 300));

    let diff = compute(ComputeArgs {
        zone: &zone,
        records: &updated_records,
        keys: &keys,
        prev: &stored,
        denial: DnssecDenial::Nsec,
        new_serial: 7,
        expiration: default_expiration(),
        expiration_jitter_secs: 0,
        pass: SigningPass::Refresh,
    });

    let apex_owner = OwnerName::apex();
    let www_owner = OwnerName::parse_in_zone("www", &zone.name).unwrap();
    let zzz_owner = OwnerName::parse_in_zone("zzz", &zone.name).unwrap();

    // Untouched record sets keep their signatures: neither the DNSKEY nor the
    // www A RRSIG appears on either side of the diff.
    assert!(
        rrsigs_covering(
            &diff.added,
            &apex_owner,
            i32::from(DnssecRecordType::Dnskey.wire_type())
        )
        .is_empty()
    );
    assert!(
        rrsigs_covering(
            &diff.removed,
            &apex_owner,
            i32::from(DnssecRecordType::Dnskey.wire_type())
        )
        .is_empty()
    );
    assert!(rrsigs_covering(&diff.added, &www_owner, i32::from(Rtype::A.to_int())).is_empty());
    assert!(rrsigs_covering(&diff.removed, &www_owner, i32::from(Rtype::A.to_int())).is_empty());

    // The SOA rdata carries the new serial, so its signature is replaced.
    assert_eq!(
        rrsigs_covering(&diff.added, &apex_owner, i32::from(Rtype::SOA.to_int())).len(),
        1
    );
    assert_eq!(
        rrsigs_covering(&diff.removed, &apex_owner, i32::from(Rtype::SOA.to_int())).len(),
        1
    );

    // The new name gets its records; the chain splices it in after www.
    assert_eq!(
        rrsigs_covering(&diff.added, &zzz_owner, i32::from(Rtype::A.to_int())).len(),
        1
    );
    assert!(
        diff.added
            .iter()
            .any(|record| record.record_type == DnssecRecordType::Nsec && record.name == zzz_owner)
    );
    assert!(
        diff.removed
            .iter()
            .any(|record| record.record_type == DnssecRecordType::Nsec && record.name == www_owner)
    );
}

/// Verify that signature inside refresh window is resigned.
#[test]
fn signing_refreshes_signatures_inside_refresh_window() {
    let zone = test_zone();
    let keys = [test_key(
        &zone,
        1,
        DnssecKeyRole::Csk,
        DnssecKeyState::Active,
    )];
    let records = [test_record("@", RecordType::Ns, "ns1.example.com", 3600)];

    // Sign with an expiration already inside the 5-day refresh window.
    let initial = compute(ComputeArgs {
        zone: &zone,
        records: &records,
        keys: &keys,
        prev: &[],
        denial: DnssecDenial::Nsec,
        new_serial: 6,
        expiration: fixed_now() + Duration::days(2),
        expiration_jitter_secs: 0,
        pass: SigningPass::Refresh,
    });
    let stored = to_stored(&initial.added);
    let stored_rrsigs = records_of_type(&stored, DnssecRecordType::Rrsig).len();

    let diff = compute(ComputeArgs {
        zone: &zone,
        records: &records,
        keys: &keys,
        prev: &stored,
        denial: DnssecDenial::Nsec,
        new_serial: 6,
        expiration: default_expiration(),
        expiration_jitter_secs: 0,
        pass: SigningPass::Refresh,
    });

    // Content is unchanged, so only signatures move — every one of them.
    assert_eq!(
        records_of_type(&diff.removed, DnssecRecordType::Rrsig).len(),
        stored_rrsigs
    );
    assert_eq!(
        records_of_type(&diff.added, DnssecRecordType::Rrsig).len(),
        stored_rrsigs
    );
    assert!(records_of_type(&diff.added, DnssecRecordType::Nsec).is_empty());
    assert!(records_of_type(&diff.removed, DnssecRecordType::Dnskey).is_empty());
}

/// Verify that force resigns every record set.
#[test]
fn force_resigns_every_record_set() {
    let zone = test_zone();
    let keys = [test_key(
        &zone,
        1,
        DnssecKeyRole::Csk,
        DnssecKeyState::Active,
    )];
    let records = [test_record("@", RecordType::Ns, "ns1.example.com", 3600)];

    let initial = compute(ComputeArgs {
        zone: &zone,
        records: &records,
        keys: &keys,
        prev: &[],
        denial: DnssecDenial::Nsec,
        new_serial: 6,
        expiration: default_expiration(),
        expiration_jitter_secs: 0,
        pass: SigningPass::Refresh,
    });
    let stored = to_stored(&initial.added);
    let stored_rrsigs = records_of_type(&stored, DnssecRecordType::Rrsig).len();

    let diff = compute(ComputeArgs {
        zone: &zone,
        records: &records,
        keys: &keys,
        prev: &stored,
        denial: DnssecDenial::Nsec,
        new_serial: 6,
        expiration: default_expiration() + Duration::days(1),
        expiration_jitter_secs: 0,
        pass: SigningPass::Full,
    });

    assert_eq!(
        records_of_type(&diff.added, DnssecRecordType::Rrsig).len(),
        stored_rrsigs
    );
    assert_eq!(
        records_of_type(&diff.removed, DnssecRecordType::Rrsig).len(),
        stored_rrsigs
    );
}

/// Verify that disabled and one-second jitter windows preserve the latest expiration.
#[test]
fn jitter_preserves_expiration_when_no_whole_second_offset_is_possible() {
    let zone = test_zone();
    let keys = [test_key(
        &zone,
        1,
        DnssecKeyRole::Csk,
        DnssecKeyState::Active,
    )];
    let records = [test_record("@", RecordType::Ns, "ns1.example.com", 3600)];
    let expiration = default_expiration();

    for expiration_jitter_secs in [i64::MIN, -1, 0, 1] {
        let diff = compute(ComputeArgs {
            zone: &zone,
            records: &records,
            keys: &keys,
            prev: &[],
            denial: DnssecDenial::Nsec,
            new_serial: 6,
            expiration,
            expiration_jitter_secs,
            pass: SigningPass::Refresh,
        });
        let signatures = records_of_type(&diff.added, DnssecRecordType::Rrsig);

        assert!(
            !signatures.is_empty(),
            "jitter_secs={expiration_jitter_secs}"
        );

        for signature in signatures {
            assert_eq!(
                signature.expires_at,
                Some(expiration),
                "jitter_secs={expiration_jitter_secs}, owner={}",
                signature.name
            );
        }
    }
}
