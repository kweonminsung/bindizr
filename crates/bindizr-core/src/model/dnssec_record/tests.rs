use serde_json::json;

use super::*;

/// Verify that `DnssecRecordType` has one spelling across `as_str`, serde, and `FromStr`.
#[test]
fn dnssec_record_type_spells_itself_once() {
    for record_type in [
        DnssecRecordType::Rrsig,
        DnssecRecordType::Nsec,
        DnssecRecordType::Dnskey,
        DnssecRecordType::Nsec3,
        DnssecRecordType::Nsec3param,
        DnssecRecordType::Cds,
        DnssecRecordType::Cdnskey,
    ] {
        assert_eq!(
            serde_json::to_value(record_type).unwrap(),
            json!(record_type.as_str())
        );
        assert_eq!(
            serde_json::from_value::<DnssecRecordType>(json!(record_type.as_str())).unwrap(),
            record_type
        );
        assert_eq!(
            record_type.as_str().parse::<DnssecRecordType>().unwrap(),
            record_type
        );
        assert_eq!(
            DnssecRecordType::try_from(Rtype::from(record_type)),
            Ok(record_type)
        );
        assert_eq!(
            DnssecRecordType::try_from(i32::from(record_type.wire_type())),
            Ok(record_type)
        );
    }
}
