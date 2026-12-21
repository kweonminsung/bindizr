use std::str::FromStr;

use bindizr_core::dns::Ttl;
use bindizr_core::dns::message::{Keepalive, Opcode};
use bindizr_core::dns::name::WireName;
use bindizr_core::dns::record::SoaRecordValue;

use super::*;

/// Verify that only an SOA that fits its UDP response budget delivers a serial.
#[test]
fn soa_metric_uses_the_encoded_answer() {
    let serial = Serial::from(42);
    let name = WireName::from_str("example.com.").unwrap();
    let (_, question) = query::build_question(Opcode::QUERY, false, false, &name, Rtype::SOA, None);
    let query = ParsedQuery::parse(&question.finish(), Keepalive::None).unwrap();
    let label = "a".repeat(60);
    let long_name = format!("{label}.{label}.{label}.{label}.");

    for (target, expected) in [
        ("ns.example.com.", SoaResult::Ok),
        (long_name.as_str(), SoaResult::Truncated),
    ] {
        let soa = SoaRecordValue {
            mname: target,
            rname: target,
            serial,
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: Ttl::from_secs(60),
        };
        let mut builder = DnsMessageBuilder::new(&query);
        builder
            .add_raw_rdata(
                name.clone(),
                Rtype::SOA,
                Ttl::from_secs(60),
                soa.to_rdata().unwrap(),
            )
            .unwrap();
        let (response, outcome) = build_soa_answer(builder, serial).unwrap();

        assert_eq!(outcome.to_soa_result(), expected);
        assert_eq!(
            query::extract_soa_serial(query.query_id, &name, &response).ok(),
            (expected == SoaResult::Ok).then_some(serial)
        );
    }
}

/// Verify that a complete SOA for an equal or newer UDP IXFR client ends the transfer.
#[test]
fn udp_ixfr_metric_counts_only_incomplete_answers_as_truncated() {
    let current = Serial::from(42);
    let outcome = SoaOutcome::Answered(current);
    for (client_serial, expected) in [
        (Some(current), XfrResult::Ok),
        (Some(Serial::from(43)), XfrResult::Ok),
        (Some(Serial::from(41)), XfrResult::Truncated),
        (Some(Serial::from(42 + 0x8000_0000)), XfrResult::Truncated),
        (None, XfrResult::Truncated),
    ] {
        assert_eq!(
            outcome.to_ixfr_result(client_serial),
            expected,
            "client_serial={client_serial:?}"
        );
    }
    assert_eq!(
        SoaOutcome::Truncated.to_ixfr_result(Some(current)),
        XfrResult::Truncated
    );
}
