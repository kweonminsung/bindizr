use super::*;

/// Verify that `from_email` escapes local part.
#[test]
fn from_email_escapes_local_part() {
    assert_eq!(
        SoaMailbox::from_email(r"host.master\ops@example.com")
            .unwrap()
            .as_str(),
        r"host\046master\\ops.example.com."
    );
    assert!(SoaMailbox::from_email("hostmaster.example.com").is_err());
    assert!(SoaMailbox::from_email("host@@example.com").is_err());
}

/// Verify that `to_email` round-trips.
#[test]
fn to_email_round_trips() {
    for email in [
        "admin@example.com",
        "first.last@example.com",
        "a.b.c@sub.example.com",
        "back\\slash@example.com",
    ] {
        let mailbox = SoaMailbox::from_email(email).unwrap();
        assert_eq!(
            mailbox.to_email().unwrap(),
            email,
            "round trip failed for mailbox '{mailbox}'"
        );
    }
}

/// Verify that to email handles plain stored mailbox.
#[test]
fn to_email_handles_plain_stored_mailbox() {
    assert_eq!(
        SoaMailbox::from_encoded("hostmaster.example.com.")
            .to_email()
            .unwrap(),
        "hostmaster@example.com"
    );
    assert_eq!(
        SoaMailbox::from_encoded("hostmaster.example.com")
            .to_email()
            .unwrap(),
        "hostmaster@example.com"
    );
    assert_eq!(
        SoaMailbox::from_encoded(r"Host\046Master.example.com.")
            .to_email()
            .unwrap(),
        "Host.Master@example.com"
    );
}

/// Verify that `to_email` rejects invalid input.
#[test]
fn to_email_rejects_invalid_input() {
    assert!(SoaMailbox::from_encoded("no-separator").to_email().is_err());
    assert!(SoaMailbox::from_encoded(".example.com").to_email().is_err());
    assert!(SoaMailbox::from_encoded("dangling\\").to_email().is_err());

    for mailbox in [
        r"bad\99.example.com.",
        r"bad\999.example.com.",
        r"bad\255.example.com.",
    ] {
        assert!(
            SoaMailbox::from_encoded(mailbox).to_email().is_err(),
            "mailbox={mailbox:?}"
        );
    }
}

/// Verify that SOA RDATA encodes two names followed by five counters (RFC 1035, Section
/// 3.3.13).
#[test]
fn encode_soa_rdata_returns_names_and_five_counters() {
    let rdata = SoaRecordValue {
        mname: "ns1.example.com",
        rname: "admin.example.com",
        serial: Serial::from(42),
        refresh: 2,
        retry: 3,
        expire: 4,
        minimum: Ttl::from_secs(5),
    }
    .to_rdata()
    .unwrap();
    let mut expected = name::encode_name("ns1.example.com").unwrap();
    expected.extend(name::encode_name("admin.example.com").unwrap());

    for field in [42u32, 2, 3, 4, 5] {
        expected.extend(field.to_be_bytes());
    }

    assert_eq!(rdata.as_bytes(), expected);
}

/// Verify that arbitrary domain octets are preserved while only the mailbox local part decodes as
/// text.
#[test]
fn to_email_preserves_domain_octets() {
    for domain in [
        r"\255.example.com",
        r"\000.example.com",
        r"dot\046label.example",
        r"back\\slash.example",
        r"last\046",
        r"last\\",
    ] {
        let email = format!("first.last@{domain}");
        let mailbox = SoaMailbox::from_email(&email).unwrap();

        assert_eq!(mailbox.to_email().unwrap(), email);
        assert_eq!(
            SoaMailbox::from_email(&mailbox.to_email().unwrap()).unwrap(),
            mailbox
        );
    }
}
