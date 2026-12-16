use std::collections::HashSet;

use super::*;

/// Build the zone name used by the fixtures.
fn test_zone_name() -> ZoneName {
    ZoneName::parse("test.example.com").unwrap()
}

/// Verify that `decode` keeps an escaped dot inside one label.
#[test]
fn decode_keeps_an_escaped_dot_inside_one_label() {
    assert_eq!(
        decode_name_labels(r"host\.name.example.com").unwrap().0,
        [b"host.name".to_vec(), b"example".to_vec(), b"com".to_vec()]
    );
    assert_eq!(
        decode_name_labels(r"back\\slash.example.com").unwrap().0,
        [
            br"back\slash".to_vec(),
            b"example".to_vec(),
            b"com".to_vec()
        ]
    );
}

/// Verify that `decode` resolves decimal escapes.
#[test]
fn decode_resolves_decimal_escapes() {
    // BIND writes `\DDD` for octets with no plain spelling, so one name can
    // arrive either way (RFC 1035, Section 5.1).
    assert_eq!(
        decode_name_labels(r"a\046b.example.com").unwrap().0[0],
        b"a.b"
    );
    assert_eq!(
        decode_name_labels(r"a\098c.example.com").unwrap().0[0],
        b"abc"
    );
}

/// Verify that an escaped trailing dot is label data not the root.
#[test]
fn decode_preserves_escaped_trailing_dot_as_label_data() {
    // Trimming the dot off the text first would leave a dangling escape.
    assert_eq!(decode_name_labels(r"a\.").unwrap().0, vec![b"a.".to_vec()]);
    assert_eq!(decode_name_labels("www.example.com.").unwrap().0.len(), 3);

    let zone_name = ZoneName::parse("example.com").unwrap();

    assert_eq!(
        OwnerName::parse_in_zone(r"a\.", &zone_name)
            .unwrap()
            .labels(),
        [b"a.".to_vec()]
    );
}

/// Verify that `decode` rejects malformed escapes.
#[test]
fn decode_rejects_malformed_escapes() {
    for (name, expected) in [
        (r"bad.example.com\", ParseNameError::DanglingEscape),
        (r"a\04.example.com", ParseNameError::InvalidEscape),
        (r"a\300.example.com", ParseNameError::InvalidEscape),
        ("bad..example.com", ParseNameError::EmptyLabel),
    ] {
        assert_eq!(decode_name_labels(name), Err(expected), "{name:?}");
    }
}

/// Verify that lookup name canonicalizes spelling and case.
#[test]
fn lookup_name_canonicalizes_spelling_and_case() {
    // Two spellings of one name must reach the database as one string: the
    // record filter compares them as text.
    assert_eq!(
        parse_lookup_name(r"A\046B.Example.COM.").unwrap(),
        r"a\046b.example.com"
    );
    assert_eq!(
        parse_lookup_name(r"a\.b.example.com").unwrap(),
        r"a\046b.example.com"
    );
    assert_eq!(
        parse_lookup_name("  app.example.com  ").unwrap(),
        "app.example.com"
    );

    assert_eq!(parse_lookup_name(""), Err(ParseNameError::Empty));
    assert_eq!(parse_lookup_name("."), Err(ParseNameError::Empty));
    assert_eq!(
        parse_lookup_name("bad name.example.com"),
        Err(ParseNameError::Whitespace)
    );
}

/// Verify that containment compares whole labels.
#[test]
fn containment_compares_whole_labels() {
    let labels = |name: &str| decode_name_labels(name).unwrap().0;

    assert!(is_label_suffix(
        &labels("www.example.com"),
        &labels("example.com")
    ));
    assert!(is_label_suffix(
        &labels("example.com"),
        &labels("example.com")
    ));
    assert!(!is_label_suffix(
        &labels("aexample.com"),
        &labels("example.com")
    ));
    assert!(!is_label_suffix(
        &labels("example.com"),
        &labels("www.example.com")
    ));

    // [evil.example, com] is one label short of being inside example.com; a
    // text suffix test would say it is.
    assert!(!is_label_suffix(
        &labels(r"evil\.example.com"),
        &labels("example.com")
    ));
}

/// Verify that owner name parse reduces input to the stored form.
#[test]
fn owner_name_parse_reduces_input_to_the_stored_form() {
    let zone_name = test_zone_name();

    // Rows hold the apex out of band, so no label can spell it.
    assert_eq!(
        OwnerName::parse_in_zone("@", &zone_name)
            .unwrap()
            .to_stored(),
        ""
    );
    assert_eq!(
        OwnerName::parse_in_zone("a1", &zone_name)
            .unwrap()
            .to_stored(),
        "a1"
    );
    assert_eq!(
        OwnerName::parse_in_zone("A1.Test.Example.Com", &zone_name)
            .unwrap()
            .to_stored(),
        "a1"
    );
    assert_eq!(
        OwnerName::parse_in_zone("A1.Test.Example.Com.", &zone_name)
            .unwrap()
            .to_stored(),
        "a1"
    );

    // Owner names must admit the `_`-prefixed labels ACME and SRV rely on.
    assert_eq!(
        OwnerName::parse_in_zone("_acme-challenge", &zone_name)
            .unwrap()
            .to_stored(),
        "_acme-challenge"
    );
}

/// Verify that owner name parse strips the zone suffix once.
#[test]
fn owner_name_parse_strips_the_zone_suffix_once() {
    let zone_name = ZoneName::parse("example.com").unwrap();

    // Stripping the suffix more than once would leave this owner empty.
    assert_eq!(
        OwnerName::parse_in_zone("example.com.example.com.", &zone_name)
            .unwrap()
            .to_stored(),
        "example.com"
    );
}

/// Verify that owner name keeps an escaped dot as label data.
#[test]
fn owner_name_keeps_an_escaped_dot_as_label_data() {
    let zone_name = ZoneName::parse("example.com").unwrap();

    let owner = OwnerName::parse_in_zone(r"host\.name.example.com.", &zone_name).unwrap();

    assert_eq!(owner.labels(), [b"host.name".to_vec()]);
    assert_eq!(owner.to_stored(), r"host\046name");
    assert_eq!(owner.to_fqdn(&zone_name), r"host\046name.example.com.");

    // The same name spelled with a decimal escape is the same owner.
    assert_eq!(
        OwnerName::parse_in_zone(r"host\046name.example.com.", &zone_name).unwrap(),
        owner
    );

    // One label that merely spells the zone is not inside it.
    assert_eq!(
        OwnerName::parse_in_zone(r"evil\.example.com.", &zone_name),
        Err(ParseNameError::OutsideZone)
    );
}

/// Verify that a rendered dot is always a label boundary.
#[test]
fn name_rendering_escapes_dots_inside_labels() {
    // SQL matches a grant's subtree as `LIKE '%.sub'`, so the single label
    // `a.sub` must not render to text ending in `.sub`; `[a\, sub]` may.
    assert_eq!(
        OwnerName::from_row(r"a\.sub").unwrap().to_stored(),
        r"a\046sub"
    );
    assert_eq!(
        OwnerName::from_row(r"a\\.sub").unwrap().to_stored(),
        r"a\\.sub"
    );
}

/// Verify that DNS labels preserve arbitrary octets, independently of IDNA host conventions.
#[test]
fn name_encoding_round_trips_arbitrary_label_octets() {
    let zone_name = ZoneName::parse("example.com").unwrap();

    for (input, expected) in [
        ("café", r"caf\195\169"),
        (r"\255\000\032", r"\255\000\032"),
        ("a\\ ", r"a\032"),
    ] {
        let owner = OwnerName::parse_in_zone(input, &zone_name).unwrap();
        assert_eq!(owner.to_stored(), expected);
        assert_eq!(
            OwnerName::parse_absolute_in_zone(&owner.to_fqdn(&zone_name), &zone_name).unwrap(),
            owner
        );
    }

    for zone_name in [
        "_acme-challenge.example",
        "0/25.2.0.192.in-addr.arpa",
        r"\255\000.example",
    ] {
        let zone_name = ZoneName::parse(zone_name).unwrap();
        assert_eq!(ZoneName::parse(&zone_name.to_fqdn()).unwrap(), zone_name);
        assert!(zone_name.to_wire().is_ok(), "{zone_name}");
    }
}

/// Verify that owner name parse enforces the length limit on both paths.
#[test]
fn owner_name_parse_enforces_the_length_limit_on_both_paths() {
    let zone_name = ZoneName::parse("example.com").unwrap();
    let long = vec!["a".repeat(60); 5].join(".");

    // The qualified name is what has to fit, so relative and absolute input
    // must reach the same verdict.
    assert_eq!(
        OwnerName::parse_in_zone(&long, &zone_name),
        Err(ParseNameError::TooLong)
    );
    assert_eq!(
        OwnerName::parse_in_zone(&format!("{long}.example.com."), &zone_name),
        Err(ParseNameError::TooLong)
    );
}

/// Verify that owner name parse rejects names outside the zone.
#[test]
fn owner_name_parse_rejects_names_outside_the_zone() {
    let zone_name = test_zone_name();

    for name in [
        "a1.",
        "example.com.",
        "a1.example.com.",
        "other.com.",
        "badtest.example.com.",
    ] {
        assert_eq!(
            OwnerName::parse_in_zone(name, &zone_name),
            Err(ParseNameError::OutsideZone),
            "{name:?}"
        );
    }
}

/// Verify that owner name parse absolute never qualifies a foreign name.
#[test]
fn owner_name_parse_absolute_never_qualifies_a_foreign_name() {
    let zone_name = ZoneName::parse("example.com").unwrap();

    // Lookup-form input carries no trailing dot, so only this entry point can
    // tell `app.other.org` apart from a relative name.
    assert_eq!(
        OwnerName::parse_absolute_in_zone("app.other.org", &zone_name),
        Err(ParseNameError::OutsideZone)
    );
    assert_eq!(
        OwnerName::parse_absolute_in_zone("app.example.com", &zone_name)
            .unwrap()
            .to_stored(),
        "app"
    );
    assert!(
        OwnerName::parse_absolute_in_zone("example.com", &zone_name)
            .unwrap()
            .is_apex()
    );
    // `@` is client shorthand `parse_in_zone` reads; absolute input has no such word.
    assert_eq!(
        OwnerName::parse_absolute_in_zone("@", &zone_name),
        Err(ParseNameError::OutsideZone)
    );
    // No zone is the root, so the root is outside every zone.
    assert_eq!(
        OwnerName::parse_absolute_in_zone(".", &zone_name),
        Err(ParseNameError::OutsideZone)
    );
}

/// Verify that owner name equality and hashing fold case.
#[test]
fn owner_name_equality_and_hashing_fold_case() {
    assert_eq!(
        OwnerName::from_row("WWW").unwrap(),
        OwnerName::from_row("www").unwrap()
    );
    assert!(OwnerName::from_row("").unwrap().is_apex());

    let mut seen_owners = HashSet::new();
    seen_owners.insert(OwnerName::from_row("WWW").unwrap());

    assert!(seen_owners.contains(&OwnerName::from_row("www").unwrap()));
}

/// Verify that a stored name that fails DNS decoding returns its parse error.
#[test]
fn owner_name_from_row_rejects_invalid_dns_labels() {
    let long_label = "a".repeat(64);
    let full_label = "a".repeat(63);
    let long_name = format!("{full_label}.{full_label}.{full_label}.{full_label}");
    for (invalid, expected) in [
        (long_label.as_str(), ParseNameError::LabelTooLong),
        (long_name.as_str(), ParseNameError::TooLong),
        ("owner\\", ParseNameError::DanglingEscape),
    ] {
        assert_eq!(OwnerName::from_row(invalid), Err(expected));
    }
}

/// Verify that owner name to fqdn resolves within its zone.
#[test]
fn owner_name_to_fqdn_resolves_within_its_zone() {
    let zone_name = test_zone_name();

    assert_eq!(OwnerName::apex().to_fqdn(&zone_name), "test.example.com.");
    assert_eq!(
        OwnerName::from_row("a1").unwrap().to_fqdn(&zone_name),
        "a1.test.example.com."
    );
    assert_eq!(
        OwnerName::from_row("A1.Sub").unwrap().to_fqdn(&zone_name),
        "a1.sub.test.example.com."
    );
}

/// Verify that owner name is same or under compares labels.
#[test]
fn owner_name_is_same_or_under_compares_labels() {
    let sub_owner = OwnerName::from_row("sub").unwrap();

    assert!(
        OwnerName::from_row("a.sub")
            .unwrap()
            .is_same_or_under(&sub_owner)
    );
    assert!(sub_owner.is_same_or_under(&sub_owner));
    assert!(
        !OwnerName::from_row("xsub")
            .unwrap()
            .is_same_or_under(&sub_owner)
    );

    // `a\.sub` is the single label `a.sub`, so it is not under `sub`.
    assert!(
        !OwnerName::from_row(r"a\.sub")
            .unwrap()
            .is_same_or_under(&sub_owner)
    );
}

/// Verify that zone name parse normalizes case and the trailing dot.
#[test]
fn zone_name_parse_normalizes_case_and_the_trailing_dot() {
    assert_eq!(
        ZoneName::parse("Example.COM.").unwrap().as_str(),
        "example.com"
    );
    assert_eq!(
        ZoneName::parse("  example.com  ").unwrap().as_str(),
        "example.com"
    );
    assert_eq!(
        ZoneName::parse("example.com").unwrap().to_fqdn(),
        "example.com."
    );
}

/// Verify that zone name parse rejects malformed names.
#[test]
fn zone_name_parse_rejects_malformed_names() {
    for (value, expected) in [
        ("", ParseNameError::Empty),
        (".", ParseNameError::Empty),
        ("a b.com", ParseNameError::Whitespace),
    ] {
        assert_eq!(ZoneName::parse(value), Err(expected), "{value:?}");
    }

    assert_eq!(
        ZoneName::parse("bad..example.com"),
        Err(ParseNameError::EmptyLabel)
    );

    for zone_name in [
        "_svc.example.com",
        r"evil\.example.com",
        "-bad.example.com",
        r"\255.example",
        "0/25.example",
    ] {
        assert!(ZoneName::parse(zone_name).is_ok(), "{zone_name}");
    }
}

/// Verify that apex, escaped, and relative owners survive storage and presentation round trips.
#[test]
fn owner_name_round_trips_storage_and_presentation() {
    let zone_name = test_zone_name();

    for input in [
        "@",
        "a1",
        "_acme-challenge",
        "*",
        "*.sub",
        "sub.deep",
        r"host\.name",
        r"a\\b",
        r"\064",
        r"\@",
        "A1.Test.Example.Com.",
    ] {
        let owner = OwnerName::parse_in_zone(input, &zone_name).unwrap();

        assert_eq!(
            OwnerName::from_row(&owner.to_stored()).unwrap(),
            owner,
            "storage round trip for {input:?}"
        );
        assert_eq!(
            OwnerName::parse_absolute_in_zone(&owner.to_fqdn(&zone_name), &zone_name).as_ref(),
            Ok(&owner),
            "presentation round trip for {input:?}"
        );
    }
}

/// Verify that both owner constructors accept the same labels, differing only in their
/// treatment of names outside the zone.
#[test]
fn owner_name_constructors_admit_the_same_labels() {
    let zone_name = test_zone_name();

    for label in ["host name", "host\u{7}bell"] {
        let relative = OwnerName::parse_in_zone(label, &zone_name);
        let absolute =
            OwnerName::parse_absolute_in_zone(&format!("{label}.test.example.com."), &zone_name);
        assert_eq!(relative, Err(ParseNameError::Whitespace), "{label:?}");
        assert_eq!(absolute, Err(ParseNameError::Whitespace), "{label:?}");
    }
}

/// Verify that the 255-octet wire limit (RFC 1035, Section 2.3.4) admits a maximal name,
/// independent of the 253-character presentation limit.
#[test]
fn owner_name_admits_a_maximum_length_name() {
    let zone_name = ZoneName::parse("example.com").unwrap();
    let longest = format!(
        "{}.{}.{}.{}.example.com.",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(49)
    );

    assert_eq!(longest.trim_end_matches('.').len(), 253);

    assert!(OwnerName::parse_absolute_in_zone(&longest, &zone_name).is_ok());
    let over = longest.replace(&"d".repeat(49), &"d".repeat(50));

    assert_eq!(
        OwnerName::parse_absolute_in_zone(&over, &zone_name),
        Err(ParseNameError::TooLong)
    );
}

/// Verify that master-file metacharacters are escaped so they cannot terminate
/// the owner field or comment out the record.
#[test]
fn owner_name_escapes_master_file_metacharacters() {
    let zone_name = ZoneName::parse("example.com").unwrap();

    for (input, rendered) in [
        ("foo;bar", r"foo\;bar"),
        ("foo(bar", r"foo\(bar"),
        ("foo)bar", r"foo\)bar"),
        ("foo\"bar", "foo\\\"bar"),
        ("$origin", r"\$origin"),
    ] {
        let owner = OwnerName::parse_in_zone(input, &zone_name).unwrap();
        assert_eq!(owner.to_string(), rendered, "{input:?}");
    }
}

/// Verify that the schema holds the longest escaped owner name; the wire limit
/// bounds decoded labels rather than their longer presentation form.
#[test]
fn owner_name_storage_fits_schema_at_maximum_length() {
    const SCHEMA_COLUMN_WIDTH: usize = 1024;
    let zone_name = ZoneName::parse("e.co").unwrap();

    // Every dot renders as four characters; four labels is the split that
    // maximizes the rendering under the 63-byte label cap and the wire budget.
    let labels = [
        r"\.".repeat(63),
        r"\.".repeat(63),
        r"\.".repeat(63),
        r"\.".repeat(56),
    ];
    let decoded: usize = labels.iter().map(|label| label.len() / 2).sum();

    let owner = OwnerName::parse_in_zone(&labels.join("."), &zone_name).unwrap();
    let stored = owner.to_stored();

    assert_eq!(stored.len(), decoded * 4 + labels.len() - 1);
    assert!(
        stored.len() <= SCHEMA_COLUMN_WIDTH,
        "stored form is {} bytes, column holds {SCHEMA_COLUMN_WIDTH}",
        stored.len()
    );

    // One more byte of name is refused, so nothing longer can reach a row.
    let mut longer = labels.to_vec();
    longer[3].push('$');

    assert_eq!(
        OwnerName::parse_in_zone(&longer.join("."), &zone_name),
        Err(ParseNameError::TooLong)
    );
}

/// Verify that `encode_name` produces length prefixed labels.
#[test]
fn encode_name_produces_length_prefixed_labels() {
    assert_eq!(
        encode_name("example.com.").unwrap(),
        [&[7u8][..], b"example", &[3], b"com", &[0]].concat()
    );
}

/// Verify that escaped dots stay inside a label (RFC 1035, Section 5.1),
/// as required by SOA mailboxes with dotted local parts.
#[test]
fn encode_name_keeps_escaped_dots_in_one_label() {
    assert_eq!(
        encode_name(r"admin\.dns.example.com.").unwrap(),
        [
            &[9u8][..],
            b"admin.dns",
            &[7],
            b"example",
            &[3],
            b"com",
            &[0]
        ]
        .concat()
    );
}

/// Verify that `encode_name` maps empty and root to the root name.
#[test]
fn encode_name_maps_empty_and_root_to_the_root_name() {
    assert_eq!(encode_name("").unwrap(), vec![0]);
    assert_eq!(encode_name(".").unwrap(), vec![0]);
}

/// Verify that owner to wire matches the encoded fqdn.
#[test]
fn owner_name_to_wire_matches_the_encoded_fqdn() {
    let zone_name = test_zone_name();
    let owner = OwnerName::parse_in_zone(r"api\.v2.www", &zone_name).unwrap();
    assert_eq!(
        owner.to_wire(&zone_name).unwrap(),
        encode_name(&owner.to_fqdn(&zone_name)).unwrap()
    );
}

/// Verify that zone to wire matches the encoded fqdn.
#[test]
fn zone_name_to_wire_matches_the_encoded_fqdn() {
    let zone_name = test_zone_name();
    assert_eq!(
        zone_name.to_wire().unwrap(),
        encode_name(&zone_name.to_fqdn()).unwrap()
    );
}

/// Verify that the escape-free shortcut in `to_fqdn_lowercase` renders what
/// decoding the name into labels does.
#[test]
fn to_fqdn_lowercase_matches_the_decoded_rendering() {
    // The shortcut's own cases: only these spellings may skip the decode.
    assert_eq!(to_fqdn_lowercase("Host1.Example.COM"), "host1.example.com.");
    assert_eq!(
        to_fqdn_lowercase("  _sip.example.com.  "),
        "_sip.example.com."
    );
    assert_eq!(to_fqdn_lowercase("host"), "host.");

    // A value carrying an escape or a metacharacter still decodes, so the dot
    // inside a label comes back as `\046` rather than reading as a boundary.
    assert_eq!(
        to_fqdn_lowercase(r"Host\.Name.example.com"),
        r"host\046name.example.com."
    );

    // Spellings the decode rejects keep their own text either way.
    assert_eq!(to_fqdn_lowercase("a..b.example.com"), "a..b.example.com.");
    assert_eq!(to_fqdn_lowercase("."), ".");
    assert_eq!(to_fqdn_lowercase(""), ".");
}

/// Verify that a zone name is parsed on the way in through serde and
/// serialized as its text.
#[test]
fn zone_name_serde_parses_on_the_way_in() {
    let zone_name: ZoneName = serde_json::from_str("\"Example.COM.\"").unwrap();
    assert_eq!(zone_name.as_str(), "example.com");
    assert_eq!(
        serde_json::to_string(&zone_name).unwrap(),
        "\"example.com\""
    );

    let error = serde_json::from_str::<ZoneName>("\"a b.com\"").unwrap_err();
    assert!(error.to_string().contains("whitespace"), "{error}");
}
