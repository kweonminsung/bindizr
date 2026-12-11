use serde_json::json;

use super::*;

/// Verify that `DnssecRecordType` has one spelling across `as_str`, serde, and `FromStr`.
#[test]
fn dnssec_record_type_spells_itself_once() {
    for value in [
        DnssecRecordType::Rrsig,
        DnssecRecordType::Nsec,
        DnssecRecordType::Dnskey,
        DnssecRecordType::Nsec3,
        DnssecRecordType::Nsec3param,
        DnssecRecordType::Cds,
        DnssecRecordType::Cdnskey,
    ] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<DnssecRecordType>(json!(value.as_str())).unwrap(),
            value
        );
        assert_eq!(value.as_str().parse::<DnssecRecordType>().unwrap(), value);
        assert_eq!(DnssecRecordType::try_from(Rtype::from(value)), Ok(value));
        assert_eq!(
            DnssecRecordType::try_from(i32::from(value.wire_type())),
            Ok(value)
        );
    }
}
