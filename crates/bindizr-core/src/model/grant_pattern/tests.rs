use super::*;

/// Verify that invalid stored patterns cannot match or contribute name coverage.
#[test]
fn invalid_stored_grant_does_not_cover_names() {
    for (pattern, name) in [
        ("*.", "www.sub"),
        (r"www\", "www"),
        ("sub.", "sub"),
        ("*.sub.", "www.sub"),
        (r"a\042b", "a*b"),
        (r"*.\042", "www.*"),
    ] {
        let owner = OwnerName::from_row(name).unwrap();
        assert!(!matches_name(pattern, &owner), "{pattern:?}");
        assert!(!has_pattern_coverage(pattern, name), "{pattern:?}");
        assert!(!has_pattern_coverage(MATCH_ANY, pattern), "{pattern:?}");
    }
}

/// Verify that pattern matching covers all forms.
#[test]
fn pattern_matching_covers_all_forms() {
    assert!(matches_name("*", &OwnerName::apex()));
    assert!(matches_name(
        "*",
        &OwnerName::from_row("anything.at.all").unwrap()
    ));

    assert!(matches_name("@", &OwnerName::apex()));
    assert!(!matches_name("@", &OwnerName::from_row("www").unwrap()));

    assert!(matches_name("www", &OwnerName::from_row("www").unwrap()));
    assert!(matches_name("www", &OwnerName::from_row("WWW").unwrap()));
    assert!(!matches_name(
        "www",
        &OwnerName::from_row("sub.www").unwrap()
    ));

    assert!(matches_name("*.sub", &OwnerName::from_row("sub").unwrap()));
    assert!(matches_name(
        "*.sub",
        &OwnerName::from_row("a.sub").unwrap()
    ));
    assert!(matches_name(
        "*.sub",
        &OwnerName::from_row("a.b.sub").unwrap()
    ));
    assert!(!matches_name(
        "*.sub",
        &OwnerName::from_row("sub.other").unwrap()
    ));
    assert!(!matches_name(
        "*.sub",
        &OwnerName::from_row("xsub").unwrap()
    ));
}

/// Verify that a subtree grant does not reach a label that merely spells it.
#[test]
fn subtree_grant_rejects_escaped_label_boundary() {
    // `a\.sub` is the single label `a.sub`, not a name under `sub`.
    assert!(!matches_name(
        "*.sub",
        &OwnerName::from_row(r"a\.sub").unwrap()
    ));
    assert!(matches_name(
        "*.sub",
        &OwnerName::from_row(r"a\.b.sub").unwrap()
    ));
}

/// Verify that a pattern covers another only when every name of the
/// inner one matches the outer, compared by label.
#[test]
fn has_pattern_coverage_compares_by_label() {
    assert!(has_pattern_coverage("*", "*.apps"));
    assert!(has_pattern_coverage("*.apps", "api.apps"));
    assert!(has_pattern_coverage("*.apps", "*.k8s.apps"));
    assert!(has_pattern_coverage("*.apps", "apps"));
    assert!(has_pattern_coverage("api.apps", "api.apps"));
    assert!(!has_pattern_coverage("api.apps", "*.api.apps"));
    assert!(!has_pattern_coverage("*.apps", "xapps"));
    assert!(!has_pattern_coverage("*.apps", "*"));
    assert!(!has_pattern_coverage("@", "www"));
    assert!(has_pattern_coverage("@", "@"));
}
