use super::*;

/// Verify that a root MNAME is valid without loosening zone-name or label parsing.
#[test]
fn primary_name_preserves_root_and_literal_dot() {
    assert_eq!(normalize_mname(" . ").unwrap(), ".");
    assert_eq!(normalize_mname(r"\.").unwrap(), r"\046");
    assert_eq!(normalize_mname(" NS.Example. ").unwrap(), "ns.example");

    for invalid in ["", "..", "host..example"] {
        assert!(normalize_mname(invalid).is_err(), "{invalid:?}");
    }

    assert!(normalize_name(".").is_err());
}

/// Verify that escaped trailing whitespace is preserved while ordinary surrounding padding is
/// tolerated.
#[test]
fn zone_name_preserves_escaped_whitespace() {
    for byte in [9u8, 10, 11, 12, 13, 32] {
        let input = format!(" tail\\{} \t", char::from(byte));
        let expected_zone_name = ZoneName::parse(&format!("tail\\{byte:03}")).unwrap();
        assert_eq!(normalize_name(&input).unwrap(), expected_zone_name);
    }

    assert_eq!(
        normalize_name(" example.com \t").unwrap().as_str(),
        "example.com"
    );
    assert!(
        normalize_name(" . ")
            .unwrap_err()
            .to_string()
            .contains("root zone")
    );
}

/// Verify that the wildcard-zone policy applies to decoded labels for every equivalent
/// spelling.
#[test]
fn zone_name_rejects_equivalent_wildcards() {
    for label in ["*", r"\*", r"\042"] {
        for suffix in ["", ".", ".example.com"] {
            let input = format!("{label}{suffix}");

            assert!(
                normalize_name(&input)
                    .unwrap_err()
                    .to_string()
                    .contains("wildcard"),
                "{input:?}"
            );
        }
    }

    for input in ["a*.example", "a.*.example", r"\042\046example"] {
        assert!(normalize_name(input).is_ok(), "{input:?}");
    }
}
