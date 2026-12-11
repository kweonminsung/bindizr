use serde_json::json;

use super::*;

/// Verify that `DnsTransport` has one spelling across `as_str`, serde, and `FromStr`.
#[test]
fn dns_transport_spells_itself_once() {
    for value in [DnsTransport::Udp, DnsTransport::Tcp, DnsTransport::Tls] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<DnsTransport>(json!(value.as_str())).unwrap(),
            value
        );
        assert_eq!(value.as_str().parse::<DnsTransport>().unwrap(), value);
    }
}
