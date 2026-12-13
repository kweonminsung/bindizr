use super::*;
use crate::dns::SoaInterval;
use crate::dns::dnssec::{DS_DIGEST_TYPE, DsDigestType};
use crate::model::dnssec_key::DnssecKeyId;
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

/// Verify that every key advertises a SHA-256 DS digest.
#[test]
fn dnssec_keys_advertise_sha256_ds_digest() {
    let zone = test_zone();
    let key = DnssecKey::generate(
        &zone,
        DnssecAlgorithm::EcdsaP384Sha384,
        DnssecKeyRole::Csk,
        DnssecKeyState::Active,
        fixed_now(),
        fixed_now(),
    )
    .unwrap();

    let apex = zone.name.to_wire_name().unwrap();
    let rdata = key.ds_rdata(&apex, DS_DIGEST_TYPE).unwrap();

    // Generated DS records use the recommended SHA-256 digest independently
    // of the key's signing algorithm (RFC 9904 / IANA DS registry).
    assert_eq!(rdata.as_bytes()[3], 2);
    assert_eq!(rdata.as_bytes().len(), 4 + 32);
}

/// Verify that `DnssecKey::ds_rdata` pairs the key with each supported digest.
#[test]
fn ds_rdata_pairs_the_key_with_each_supported_digest() {
    let zone = test_zone();
    let key = DnssecKey::generate(
        &zone,
        DnssecAlgorithm::EcdsaP384Sha384,
        DnssecKeyRole::Csk,
        DnssecKeyState::Active,
        fixed_now(),
        fixed_now(),
    )
    .unwrap();
    let apex = zone.name.to_wire_name().unwrap();

    let sha384 = key.ds_rdata(&apex, DsDigestType::Sha384).unwrap();

    // A parent registering the SHA-256 form of the same key is as valid.
    let sha256 = key.ds_rdata(&apex, DsDigestType::Sha256).unwrap();

    assert_eq!(&sha256.as_bytes()[..3], &sha384.as_bytes()[..3]);
    assert_eq!(sha256.as_bytes()[3], 2);
    assert_eq!(sha256.as_bytes().len(), 4 + 32);

    // A SHA-1 DS a parent still serves must match too (RFC 8624, Section 3.3).
    let sha1 = key.ds_rdata(&apex, DsDigestType::Sha1).unwrap();

    assert_eq!(&sha1.as_bytes()[..3], &sha384.as_bytes()[..3]);
    assert_eq!(sha1.as_bytes()[3], 1);
    assert_eq!(sha1.as_bytes().len(), 4 + 20);
    assert!(DsDigestType::try_from(3).is_err());
}

/// Verify that ed448 keys generate and sign.
#[test]
fn ed448_keys_generate_verifiable_signatures() {
    let zone = test_zone();
    let mut key = DnssecKey::generate(
        &zone,
        DnssecAlgorithm::Ed448,
        DnssecKeyRole::Csk,
        DnssecKeyState::Active,
        fixed_now(),
        fixed_now(),
    )
    .unwrap();
    key.id = DnssecKeyId::from(1);
    let keys = [key];
    let records = [test_record("@", RecordType::Ns, "ns1.example.com", 3600)];

    let diff = compute(ComputeArgs {
        zone: &zone,
        records: &records,
        keys: &keys,
        prev: &[],
        denial: DnssecDenial::Nsec,
        new_serial: 2,
        expiration: default_expiration(),
        expiration_jitter_secs: 0,
        pass: SigningPass::Refresh,
    });

    // Algorithm 16 only signs through the OpenSSL backend; this guards the
    // ring-to-OpenSSL fallback staying wired up.
    let apex_owner = OwnerName::apex();
    let rrsigs = rrsigs_covering(&diff.added, &apex_owner, i32::from(Rtype::NS.to_int()));

    assert_eq!(rrsigs.len(), 1);
    assert_eq!(rrsigs[0].rdata.as_bytes()[2], 16);
}

/// Verify that rsa keys generate and sign.
#[test]
fn rsa_keys_generate_verifiable_signatures() {
    let zone = test_zone();
    let mut key = DnssecKey::generate(
        &zone,
        DnssecAlgorithm::RsaSha256,
        DnssecKeyRole::Csk,
        DnssecKeyState::Active,
        fixed_now(),
        fixed_now(),
    )
    .unwrap();
    key.id = DnssecKeyId::from(1);
    let keys = [key];
    let records = [test_record("@", RecordType::Ns, "ns1.example.com", 3600)];

    let diff = compute(ComputeArgs {
        zone: &zone,
        records: &records,
        keys: &keys,
        prev: &[],
        denial: DnssecDenial::Nsec,
        new_serial: 2,
        expiration: default_expiration(),
        expiration_jitter_secs: 0,
        pass: SigningPass::Refresh,
    });

    // RSA key generation also runs on the OpenSSL backend (ring only signs).
    let apex_owner = OwnerName::apex();
    let rrsigs = rrsigs_covering(&diff.added, &apex_owner, i32::from(Rtype::NS.to_int()));

    assert_eq!(rrsigs.len(), 1);
    assert_eq!(rrsigs[0].rdata.as_bytes()[2], 8);
}
