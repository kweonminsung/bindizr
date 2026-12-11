use super::*;
use crate::error::ErrorCode;

/// Verify that `normalize_name` lowercases and trims.
#[test]
fn normalize_name_lowercases_and_trims() {
    assert_eq!(normalize_name("  NS2.Example ").unwrap(), "ns2.example");
}

/// Verify that `normalize_name` rejects a name that is not a plain identifier.
#[test]
fn normalize_name_rejects_a_name_that_is_not_a_plain_identifier() {
    for name in ["", "ns 2", "ns2/eu", &"n".repeat(256)] {
        let error = normalize_name(name).unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidInput, "{name:?}");
    }
}

/// Verify that `normalize_address` spells the port out and lowercases a hostname.
#[test]
fn normalize_address_spells_the_port_out_and_lowercases_a_hostname() {
    assert_eq!(
        normalize_address(" NS2.Example.net ").unwrap().to_string(),
        "ns2.example.net:53"
    );
    assert_eq!(
        normalize_address("ns2.example.net.").unwrap().to_string(),
        "ns2.example.net:53"
    );
    assert_eq!(
        normalize_address("192.0.2.7").unwrap().to_string(),
        "192.0.2.7:53"
    );
    assert_eq!(
        normalize_address("2001:db8::7").unwrap().to_string(),
        "[2001:db8::7]:53"
    );
    assert_eq!(
        normalize_address("[2001:db8::7]:5300").unwrap().to_string(),
        "[2001:db8::7]:5300"
    );
}

/// Verify that `normalize_address` rejects an entry that is not an address target.
#[test]
fn normalize_address_rejects_an_entry_that_is_not_an_address_target() {
    for address in ["", "not a host", "ns2.example.net:port", "192.0.2.7:0"] {
        let error = normalize_address(address).unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidInput, "{address:?}");
    }
}
