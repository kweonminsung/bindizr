//! Unit tests of the DNS harness itself: the response parser the e2e assertions rely on.

use domain::base::iana::Class;
use domain::base::{Record, Ttl, UnknownRecordData};
use domain::rdata::{A, Cname, Mx, Srv, Txt};
use domain::tsig::Algorithm;

use super::*;
use crate::common::dns::tsig::SigningKey;

/// Verify that `extract_dns_records` renders values in harness comparison format.
#[test]
fn extract_dns_records_renders_values_in_harness_comparison_format() {
    let mut builder = MessageBuilder::new_vec();
    builder.header_mut().set_id(7);
    builder.header_mut().set_qr(true);

    let owner = Name::<Vec<u8>>::from_str("www.example.com").unwrap();
    let target = Name::<Vec<u8>>::from_str("mail.example.com").unwrap();
    let ttl = Ttl::from_secs(300);

    let mut answer = builder.answer();
    answer
        .push(Record::new(
            &owner,
            Class::IN,
            ttl,
            A::from_octets(192, 0, 2, 1),
        ))
        .unwrap();
    answer
        .push(Record::new(&owner, Class::IN, ttl, Mx::new(5, &target)))
        .unwrap();
    answer
        .push(Record::new(
            &owner,
            Class::IN,
            ttl,
            Srv::new(1, 2, 8080, &target),
        ))
        .unwrap();
    answer
        .push(Record::new(
            &owner,
            Class::IN,
            ttl,
            Txt::<Vec<u8>>::build_from_slice(b"hello").unwrap(),
        ))
        .unwrap();
    answer
        .push(Record::new(
            &owner,
            Class::IN,
            ttl,
            Txt::from_octets(vec![2, b'a', b'b', 1, b'c']).unwrap(),
        ))
        .unwrap();

    for rdata in [
        b"\x00\x05issue".as_slice(),
        b"\x80\x06custom\x00\xff\x0a\"\\",
    ] {
        answer
            .push(Record::new(
                &owner,
                Class::IN,
                ttl,
                UnknownRecordData::from_octets(Rtype::CAA, rdata).unwrap(),
            ))
            .unwrap();
    }

    let escaped = Name::<Vec<u8>>::from_str(r"a\046b.\255.caf\195\169.\;meta.example").unwrap();
    answer
        .push(Record::new(&owner, Class::IN, ttl, Cname::new(&escaped)))
        .unwrap();
    answer
        .push(Record::new(
            &owner,
            Class::IN,
            ttl,
            Txt::from_octets(vec![2, 0, 255, 1, 195, 1, 169, 0]).unwrap(),
        ))
        .unwrap();

    for rdata in [
        b"".as_slice(),
        &[0, 255, 192, 12],
        &[192, 0, 2, 1, 6, 0x81, 0x80],
    ] {
        answer
            .push(Record::new(
                &owner,
                Class::IN,
                ttl,
                UnknownRecordData::from_octets(Rtype::from_int(65280), rdata).unwrap(),
            ))
            .unwrap();
    }

    let records = extract_dns_records(&Message::from_octets(answer.finish()).unwrap()).unwrap();
    let values: Vec<(u16, Option<Value>)> = records
        .into_iter()
        .map(|record| (record.record_type, record.value))
        .collect();

    assert_eq!(
        values,
        [
            (Rtype::A.to_int(), Some(json!("192.0.2.1"))),
            (Rtype::MX.to_int(), Some(json!("5 mail.example.com."))),
            (
                Rtype::SRV.to_int(),
                Some(json!("1 2 8080 mail.example.com."))
            ),
            (Rtype::TXT.to_int(), Some(json!("hello"))),
            (Rtype::TXT.to_int(), Some(json!(["ab", "c"]))),
            (Rtype::CAA.to_int(), Some(json!(r#"0 issue """#))),
            (
                Rtype::CAA.to_int(),
                Some(json!(r#"128 custom "\000\255\010\"\\""#))
            ),
            (
                Rtype::CNAME.to_int(),
                Some(json!(r"a\046b.\255.caf\195\169.\;meta.example."))
            ),
            (
                Rtype::TXT.to_int(),
                Some(json!({ "presentation": r#""\000\255" "\195" "\169" """# }))
            ),
            (65280, Some(json!(r"\# 0"))),
            (65280, Some(json!(r"\# 4 00FFC00C"))),
            (65280, Some(json!(r"\# 7 C0000201068180"))),
        ]
    );
}

/// Build a response containing the supplied WKS wire data without the production encoder.
fn build_wks_response(rdata: Vec<u8>) -> Vec<u8> {
    let mut builder = MessageBuilder::new_vec();
    builder.header_mut().set_id(7);
    builder.header_mut().set_qr(true);

    let owner = Name::<Vec<u8>>::from_str("services.example.com").unwrap();
    let mut answer = builder.answer();
    answer
        .push(Record::new(
            &owner,
            Class::IN,
            Ttl::from_secs(300),
            UnknownRecordData::from_octets(Rtype::WKS, rdata).unwrap(),
        ))
        .unwrap();

    answer.finish()
}

/// Verify that WKS values match the API's numeric fields, including bitmap boundaries and empty services.
#[test]
fn extract_dns_records_decodes_wks_service_bitmaps() {
    // The captured BIND response advertises ports 22, 80, and 443.
    let mut observed = vec![0; 61];
    observed[..5].copy_from_slice(&[192, 0, 2, 1, 6]);
    observed[7] = 0x02;
    observed[15] = 0x80;
    observed[60] = 0x10;

    let mut highest_port = vec![0; 8197];
    highest_port[..5].copy_from_slice(&[192, 0, 2, 1, 255]);
    highest_port[8196] = 0x01;

    for (rdata, expected) in [
        (observed, "192.0.2.1 6 22 80 443"),
        (vec![192, 0, 2, 1, 0], "192.0.2.1 0"),
        (vec![192, 0, 2, 1, 6, 0x81, 0x80], "192.0.2.1 6 0 7 8"),
        (highest_port, "192.0.2.1 255 65535"),
    ] {
        let records =
            extract_dns_records(&Message::from_octets(build_wks_response(rdata)).unwrap()).unwrap();

        assert_eq!(records.len(), 1, "expected={expected}: {records:?}");
        assert_eq!(
            records[0].record_type,
            Rtype::WKS.to_int(),
            "expected={expected}: {records:?}"
        );
        assert_eq!(
            records[0].value,
            Some(json!(expected)),
            "expected={expected}: {records:?}"
        );
    }
}

/// Verify that incomplete fixed fields and service bits beyond port 65535 fail response decoding.
#[test]
fn extract_dns_records_rejects_invalid_wks_rdata() {
    for length in [0, 1, 2, 3, 4, 8198] {
        let response = build_wks_response(vec![0; length]);

        assert!(
            extract_dns_records(&Message::from_octets(response).unwrap()).is_err(),
            "accepted WKS rdata of length {length}"
        );
    }
}

/// Verify that `extract_dns_records` treats nxdomain as no records.
#[test]
fn extract_dns_records_treats_nxdomain_as_no_records() {
    let mut builder = MessageBuilder::new_vec();
    builder.header_mut().set_id(9);
    builder.header_mut().set_qr(true);
    builder.header_mut().set_rcode(Rcode::NXDOMAIN);

    let records = extract_dns_records(&Message::from_octets(builder.finish()).unwrap()).unwrap();

    assert!(records.is_empty());
}

/// Verify that direct, alternate and nested signing-key Debug output redacts the secret.
#[test]
fn signing_key_redacts_secret_in_direct_and_nested_debug() {
    let key = SigningKey {
        name: "debug-key".to_string(),
        secret: "dummy-tsig-secret-for-debug".to_string(),
        algorithm: Algorithm::Sha256,
    };

    for (label, output) in [
        ("direct", format!("{key:?}")),
        ("alternate", format!("{key:#?}")),
        ("nested", format!("{:?}", Some(&key))),
        ("nested alternate", format!("{:#?}", Some(&key))),
    ] {
        assert!(output.contains("debug-key"), "{label}: {output}");
        assert!(output.contains("[REDACTED]"), "{label}: {output}");
        assert!(
            !output.contains("dummy-tsig-secret-for-debug"),
            "{label}: {output}"
        );
    }
}
