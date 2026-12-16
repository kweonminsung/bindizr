use serde_json::json;

use super::*;

/// Verify that `ServedRecordType` has one spelling across `as_str`, `Display`, and serde.
#[test]
fn served_record_type_spells_itself_once() {
    for (value, expected) in [
        (ServedRecordType::from(RecordType::A), "A"),
        (ServedRecordType::from(RecordType::Aaaa), "AAAA"),
        (ServedRecordType::from(RecordType::Caa), "CAA"),
        (ServedRecordType::from(RecordType::Cname), "CNAME"),
        (ServedRecordType::from(RecordType::Dname), "DNAME"),
        (ServedRecordType::from(RecordType::Ds), "DS"),
        (ServedRecordType::from(RecordType::Mx), "MX"),
        (ServedRecordType::from(RecordType::Naptr), "NAPTR"),
        (ServedRecordType::from(RecordType::Txt), "TXT"),
        (ServedRecordType::from(RecordType::Ns), "NS"),
        (ServedRecordType::from(RecordType::Srv), "SRV"),
        (ServedRecordType::from(RecordType::Ptr), "PTR"),
        (ServedRecordType::from(RecordType::Sshfp), "SSHFP"),
        (ServedRecordType::from(RecordType::Tlsa), "TLSA"),
        (ServedRecordType::from(RecordType::Wks), "WKS"),
        (ServedRecordType::from(DnssecRecordType::Rrsig), "RRSIG"),
        (ServedRecordType::from(DnssecRecordType::Nsec), "NSEC"),
        (ServedRecordType::from(DnssecRecordType::Dnskey), "DNSKEY"),
        (ServedRecordType::from(DnssecRecordType::Nsec3), "NSEC3"),
        (
            ServedRecordType::from(DnssecRecordType::Nsec3param),
            "NSEC3PARAM",
        ),
        (ServedRecordType::from(DnssecRecordType::Cds), "CDS"),
        (ServedRecordType::from(DnssecRecordType::Cdnskey), "CDNSKEY"),
    ] {
        assert_eq!(value.as_str(), expected);
        assert_eq!(value.to_string(), expected);
        assert_eq!(serde_json::to_value(value).unwrap(), json!(expected));
        assert_eq!(
            serde_json::from_value::<ServedRecordType>(json!(expected)).unwrap(),
            value
        );
    }

    for invalid in ["SOA", "ANY", "AAAAA"] {
        assert!(
            serde_json::from_value::<ServedRecordType>(json!(invalid)).is_err(),
            "invalid={invalid:?}"
        );
    }
}

/// Verify that a malformed TXT presentation is refused with its own cause,
/// not a generic RDATA error.
#[test]
fn to_encoded_value_keeps_the_cause_of_a_malformed_txt_presentation() {
    let value = RecordValue::Presentation {
        presentation: r#""unterminated"#.to_string(),
    };

    let error = value.to_encoded_value(RecordType::Txt, None).unwrap_err();

    assert!(
        matches!(
            error,
            EncodeRecordValueError::Value(ParseRecordValueError::UnterminatedQuote {
                field: "TXT value"
            })
        ),
        "{error:?}"
    );
}
