use super::*;

/// Verify that bitmap boundaries, duplicate ports, and port 65535 encode correctly.
#[test]
fn parse_encodes_port_bitmap_boundaries() {
    let parsed = WksRecordValue::parse("192.0.2.1 TCP ( 65535 8 7 0 8 )").unwrap();
    let bytes = parsed.to_rdata().unwrap();

    assert_eq!(&bytes.as_bytes()[..7], &[192, 0, 2, 1, 6, 0x81, 0x80]);
    assert_eq!(
        bytes.as_bytes().len(),
        WKS_PREFIX_LEN + MAX_SERVICE_BITMAP_LEN
    );
    assert_eq!(bytes.as_bytes().last(), Some(&1));
    assert_eq!(parsed.to_text(), "192.0.2.1 6 0 7 8 65535");
    assert_eq!(WksRecordValue::parse(&parsed.to_text()).unwrap(), parsed);
}

/// Verify that empty bitmaps and protocol numbers survive wire/text round trips.
#[test]
fn wire_round_trip_preserves_empty_and_nonempty_bitmaps() {
    for bytes in [
        vec![192, 0, 2, 1, 255],
        vec![192, 0, 2, 1, 17, 1],
        vec![192, 0, 2, 1, 6, 0x80, 1],
    ] {
        let parsed = WksRecordValue::from_rdata(&bytes).unwrap();

        assert_eq!(
            WksRecordValue::parse(&parsed.to_text())
                .unwrap()
                .to_rdata()
                .unwrap()
                .as_bytes(),
            bytes
        );
    }

    assert_eq!(
        WksRecordValue::parse("192.0.2.1 UDP 53")
            .unwrap()
            .address_and_protocol(),
        (Ipv4Addr::new(192, 0, 2, 1), 17)
    );
}

/// Verify that malformed addresses, integer overflow, and invalid WKS wire shapes are rejected.
#[test]
fn parse_rejects_invalid_addresses_protocols_ports_and_lengths() {
    for value in [
        "",
        "192.0.2.1",
        "::1 TCP 80",
        "192.0.2.1 256 80",
        "192.0.2.1 TCP 65536",
        "192.0.2.1 TCP -1",
        "192.0.2.1 TCP http",
        r"\# 4 C0000201",
        r"\# 5 C000020106FF",
        r"\# 6 C000020106GG",
    ] {
        assert!(WksRecordValue::parse(value).is_err(), "{value}");
    }

    assert!(WksRecordValue::from_rdata(&[0; 4]).is_err());
    assert_eq!(
        WksRecordValue::from_rdata(&[192, 0, 2, 1, 6, 0x80, 0]),
        Err(ParseRecordValueError::WksBitmapPadding)
    );
    assert!(
        WksRecordValue::from_rdata(&vec![0; WKS_PREFIX_LEN + MAX_SERVICE_BITMAP_LEN + 1]).is_err()
    );
}
