use domain::crypto::common::PublicKey;
use domain::dep::octseq::Parser;
use domain::rdata::Rrsig;

use super::*;
use crate::dns::SoaInterval;
use crate::dns::record::Rdata;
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

/// Verify that initial signing emits key record sets NSEC chain and RRSIGs.
#[test]
fn initial_signing_emits_key_record_sets_nsec_chain_and_rrsigs() {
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

    let diff = compute(ComputeArgs {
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

    assert!(diff.removed.is_empty());
    assert_eq!(
        records_of_type(&diff.added, DnssecRecordType::Dnskey).len(),
        1
    );

    // The CSK wants a parent DS, so it is advertised via CDS/CDNSKEY (RFC 7344).
    assert_eq!(records_of_type(&diff.added, DnssecRecordType::Cds).len(), 1);
    assert_eq!(
        records_of_type(&diff.added, DnssecRecordType::Cdnskey).len(),
        1
    );

    // One NSEC per authoritative name, chained apex → www → apex.
    let nsecs = records_of_type(&diff.added, DnssecRecordType::Nsec);

    assert_eq!(nsecs.len(), 2);
    let apex_nsec = nsecs.iter().find(|record| record.name.is_apex()).unwrap();
    let www_wire = b"\x03www\x07example\x03com\x00";
    let apex_rdata = apex_nsec.rdata.as_bytes();

    assert!(
        apex_rdata.starts_with(www_wire),
        "apex NSEC must point at www"
    );
    let www_nsec = nsecs.iter().find(|record| !record.name.is_apex()).unwrap();
    let apex_wire = b"\x07example\x03com\x00";

    assert!(
        www_nsec.rdata.as_bytes().starts_with(apex_wire),
        "last NSEC must wrap around to the apex"
    );

    // NSEC TTL is min(SOA TTL, SOA MINIMUM) per RFC 9077.
    assert!(nsecs.iter().all(|record| record.ttl == Ttl::from_secs(900)));

    // RRSIGs: SOA, DNSKEY, CDS, CDNSKEY, apex NS, apex NSEC, www A, www NSEC.
    let rrsigs = records_of_type(&diff.added, DnssecRecordType::Rrsig);

    assert_eq!(rrsigs.len(), 8);
    let apex_owner = OwnerName::apex();
    let www_owner = OwnerName::parse_in_zone("www", &zone.name).unwrap();

    assert_eq!(
        rrsigs_covering(&diff.added, &apex_owner, i32::from(Rtype::SOA.to_int())).len(),
        1
    );
    assert_eq!(
        rrsigs_covering(
            &diff.added,
            &apex_owner,
            i32::from(DnssecRecordType::Dnskey.wire_type())
        )
        .len(),
        1
    );
    assert_eq!(
        rrsigs_covering(
            &diff.added,
            &apex_owner,
            i32::from(DnssecRecordType::Cds.wire_type())
        )
        .len(),
        1
    );
    assert_eq!(
        rrsigs_covering(&diff.added, &apex_owner, i32::from(Rtype::NS.to_int())).len(),
        1
    );
    assert_eq!(
        rrsigs_covering(&diff.added, &www_owner, i32::from(Rtype::A.to_int())).len(),
        1
    );
    assert!(rrsigs.iter().all(|record| record.expires_at.is_some()));
    assert!(
        rrsigs
            .iter()
            .all(|record| record.record_set_digest.is_some())
    );
}

/// Verify that signatures validate while name-bearing RDATA is served in its original case.
#[test]
fn signatures_validate_case_preserving_rdata() {
    let zone = test_zone();
    let keys = [test_key(
        &zone,
        1,
        DnssecKeyRole::Csk,
        DnssecKeyState::Active,
    )];
    let apex = zone.name.to_wire_name().unwrap();
    let signer = Signer::new(&apex, &keys[0]).unwrap();
    let public_key = PublicKey::from_dnskey(&signer.dnskey).unwrap();

    for (record_type, value, canonical_value, priority) in [
        (
            RecordType::Dname,
            "MiXeD.Example.NET.",
            "mixed.example.net.",
            None,
        ),
        (
            RecordType::Srv,
            "5 443 MiXeD.Example.NET.",
            "5 443 mixed.example.net.",
            Some(10),
        ),
        (
            RecordType::Naptr,
            r#"1 2 "S" "SIP+D2U" "" MiXeD.Example.NET."#,
            r#"1 2 "S" "SIP+D2U" "" mixed.example.net."#,
            None,
        ),
        (
            RecordType::Wks,
            "192.0.2.1 6 0 7 8",
            "192.0.2.1 6 0 7 8",
            None,
        ),
    ] {
        let mut record = test_record("target", record_type, value, i64::from(u32::MAX));
        record.priority = priority;
        let records = [record];
        let diff = compute(ComputeArgs {
            zone: &zone,
            records: &records,
            keys: &keys,
            prev: &[],
            denial: DnssecDenial::Nsec,
            new_serial: 6,
            expiration: default_expiration(),
            expiration_jitter_secs: 0,
            pass: SigningPass::Full,
        });
        let signature_records = rrsigs_covering(
            &diff.added,
            &records[0].name,
            i32::from(Rtype::from(record_type).to_int()),
        );

        assert_eq!(signature_records.len(), 1, "{record_type}");
        let wire = signature_records[0].rdata.as_bytes();
        let signature = Rrsig::parse(&mut Parser::from_ref(wire)).unwrap();

        assert_eq!(
            signature.original_ttl().as_secs(),
            u32::MAX,
            "{record_type}"
        );
        assert_eq!(
            signature_records[0].ttl.as_secs(),
            u32::MAX,
            "{record_type}"
        );
        let rdata = Rdata::from_columns(record_type, canonical_value, priority).unwrap();

        // RFC 4034: RRSIG fields without the signature, then the canonical record.
        let mut signed_data = wire[..wire.len() - signature.signature().len()].to_vec();
        signed_data.extend_from_slice(records[0].name.to_wire_name(&zone.name).unwrap().as_slice());
        signed_data.extend_from_slice(&Rtype::from(record_type).to_int().to_be_bytes());
        signed_data.extend_from_slice(&1u16.to_be_bytes());
        signed_data.extend_from_slice(&signature.original_ttl().as_secs().to_be_bytes());
        signed_data
            .extend_from_slice(&u16::try_from(rdata.as_bytes().len()).unwrap().to_be_bytes());
        signed_data.extend_from_slice(rdata.as_bytes());

        assert!(
            public_key
                .verify(&signed_data, signature.signature())
                .is_ok(),
            "invalid {record_type} signature"
        );
        assert_eq!(records[0].value, value);
    }
}

/// Verify that NSEC3 mode builds hashed chain with nsec3param.
#[test]
fn nsec3_mode_builds_hashed_chain_with_nsec3param() {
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

    let diff = compute(ComputeArgs {
        zone: &zone,
        records: &records,
        keys: &keys,
        prev: &[],
        denial: DnssecDenial::Nsec3,
        new_serial: 6,
        expiration: default_expiration(),
        expiration_jitter_secs: 0,
        pass: SigningPass::Refresh,
    });

    assert!(records_of_type(&diff.added, DnssecRecordType::Nsec).is_empty());
    let params = records_of_type(&diff.added, DnssecRecordType::Nsec3param);

    assert_eq!(params.len(), 1);
    assert!(params[0].name.is_apex());

    // RFC 9276 parameters: SHA-1 (1), flags 0, iterations 0, empty salt.
    assert_eq!(params[0].rdata.as_bytes(), [1, 0, 0, 0, 0]);

    // One NSEC3 per authoritative name, at a hashed (base32) owner label.
    let nsec3s = records_of_type(&diff.added, DnssecRecordType::Nsec3);

    assert_eq!(nsec3s.len(), 2);
    assert!(nsec3s.iter().all(|record| !record.name.is_apex()));

    // Every NSEC3 and the NSEC3PARAM record set is signed.
    for record in nsec3s {
        assert_eq!(
            rrsigs_covering(
                &diff.added,
                &record.name,
                i32::from(DnssecRecordType::Nsec3.wire_type())
            )
            .len(),
            1,
            "owner={}",
            record.name
        );
    }

    assert_eq!(
        rrsigs_covering(
            &diff.added,
            &OwnerName::apex(),
            i32::from(DnssecRecordType::Nsec3param.wire_type())
        )
        .len(),
        1
    );
}

/// Verify that delegation NS and glue are unsigned.
#[test]
fn signing_leaves_delegation_ns_and_glue_unsigned() {
    let zone = test_zone();
    let keys = [test_key(
        &zone,
        1,
        DnssecKeyRole::Csk,
        DnssecKeyState::Active,
    )];
    let records = [
        test_record("@", RecordType::Ns, "ns1.example.com", 3600),
        test_record("sub", RecordType::Ns, "ns.sub.example.com", 3600),
        test_record(
            "sub",
            RecordType::Ds,
            "12345 13 2 4B9B6B073EDD97FE1A7B19871EE93BE250E49B2D9466E661A22C74C426ACE383",
            3600,
        ),
        test_record("sub", RecordType::A, "192.0.2.53", 3600),
        test_record("ns.sub", RecordType::A, "192.0.2.53", 3600),
        test_record("www", RecordType::A, "192.0.2.10", 300),
    ];

    let diff = compute(ComputeArgs {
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

    let delegation_owner = OwnerName::parse_in_zone("sub", &zone.name).unwrap();
    let glue_owner = OwnerName::parse_in_zone("ns.sub", &zone.name).unwrap();

    // RFC 4035, Section 2.2: delegation NS and glue, including A at the cut,
    // are unsigned. NSEC covers the delegation point, not glue.
    assert!(
        rrsigs_covering(
            &diff.added,
            &delegation_owner,
            i32::from(Rtype::NS.to_int())
        )
        .is_empty()
    );
    assert!(
        rrsigs_covering(&diff.added, &delegation_owner, i32::from(Rtype::A.to_int())).is_empty()
    );
    assert!(rrsigs_covering(&diff.added, &glue_owner, i32::from(Rtype::A.to_int())).is_empty());

    // The DS record set at the cut is the parent's authoritative data (RFC 4035,
    // Section 2.4), unlike the NS beside it.
    assert_eq!(
        rrsigs_covering(
            &diff.added,
            &delegation_owner,
            i32::from(Rtype::DS.to_int())
        )
        .len(),
        1
    );
    assert!(
        !diff
            .added
            .iter()
            .any(|record| record.record_type == DnssecRecordType::Nsec && record.name == glue_owner)
    );
    assert!(
        diff.added
            .iter()
            .any(|record| record.record_type == DnssecRecordType::Nsec
                && record.name == delegation_owner)
    );
}

/// Verify that a stored NS/DS pair below a zone cut, which belongs to the delegated child,
/// acquires no signatures from this zone (RFC 4035, Section 2.2).
#[test]
fn signing_excludes_ds_below_an_existing_delegation() {
    let zone = test_zone();
    let keys = [test_key(
        &zone,
        1,
        DnssecKeyRole::Csk,
        DnssecKeyState::Active,
    )];
    let digest = format!("12345 13 2 {}", "AB".repeat(32));
    let records = [
        test_record("@", RecordType::Ns, "ns1.example.com", 3600),
        test_record("sub", RecordType::Ns, "ns.sub.example.com", 3600),
        test_record("sub", RecordType::Ds, &digest, 3600),
        test_record("deep.sub", RecordType::Ns, "ns.deep.sub.example.com", 3600),
        test_record("deep.sub", RecordType::Ds, &digest, 3600),
    ];
    let delegation_owner = OwnerName::parse_in_zone("sub", &zone.name).unwrap();
    let descendant_owner = OwnerName::parse_in_zone("deep.sub", &zone.name).unwrap();

    for denial in [DnssecDenial::Nsec, DnssecDenial::Nsec3] {
        let diff = compute(ComputeArgs {
            zone: &zone,
            records: &records,
            keys: &keys,
            prev: &[],
            denial,
            new_serial: 6,
            expiration: default_expiration(),
            expiration_jitter_secs: 0,
            pass: SigningPass::Refresh,
        });

        assert_eq!(
            rrsigs_covering(
                &diff.added,
                &delegation_owner,
                i32::from(Rtype::DS.to_int())
            )
            .len(),
            1,
            "{denial:?}"
        );
        assert!(
            rrsigs_covering(
                &diff.added,
                &descendant_owner,
                i32::from(Rtype::DS.to_int())
            )
            .is_empty(),
            "{denial:?}"
        );
        assert!(
            !diff
                .added
                .iter()
                .any(|record| record.name == descendant_owner),
            "{denial:?}"
        );
    }
}

/// Verify that a mixed-TTL record set signs at the minimum.
#[test]
fn mixed_ttl_record_set_signs_at_the_minimum() {
    let zone = test_zone();
    let keys = [test_key(
        &zone,
        1,
        DnssecKeyRole::Csk,
        DnssecKeyState::Active,
    )];
    let records = [
        test_record("@", RecordType::Ns, "ns1.example.com", 3600),
        test_record("www", RecordType::A, "192.0.2.10", 600),
        test_record("www", RecordType::A, "192.0.2.11", 300),
    ];

    let diff = compute(ComputeArgs {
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

    let www_owner = OwnerName::parse_in_zone("www", &zone.name).unwrap();
    let rrsig = rrsigs_covering(&diff.added, &www_owner, i32::from(Rtype::A.to_int()));

    assert_eq!(rrsig.len(), 1);
    assert_eq!(rrsig[0].ttl, Ttl::from_secs(300));
}

/// Verify that withdrawal publishes the delete CDS pair.
#[test]
fn withdrawal_publishes_the_delete_cds_pair() {
    let zone = test_zone();
    let keys = [test_key(
        &zone,
        1,
        DnssecKeyRole::Csk,
        DnssecKeyState::Active,
    )];
    let records = [test_record("@", RecordType::Ns, "ns1.example.com", 3600)];

    let now = fixed_now();
    let diff = SignedViewDiff::compute(SignedViewParams {
        zone: &zone,
        new_serial: Serial::from(2),
        records: &records,
        keys: &keys,
        prev: &[],
        denial: DnssecDenial::Nsec,
        now,
        inception: now - Duration::hours(1),
        expiration: default_expiration(),
        expiration_jitter_secs: 0,
        refresh_secs: 5 * 86400,
        pass: SigningPass::Refresh,
        withdraw_parent_ds: true,
    })
    .unwrap();

    // RFC 8078, Section 4: a single 0-algorithm CDS/CDNSKEY pair replaces the
    // per-key set and asks the parent to delete the DS record set.
    let cds = records_of_type(&diff.added, DnssecRecordType::Cds);

    assert_eq!(cds.len(), 1);
    assert_eq!(cds[0].rdata.as_bytes(), &[0, 0, 0, 0, 0]);
    let cdnskey = records_of_type(&diff.added, DnssecRecordType::Cdnskey);

    assert_eq!(cdnskey.len(), 1);
    assert_eq!(cdnskey[0].rdata.as_bytes(), &[0, 0, 3, 0, 0]);
}
