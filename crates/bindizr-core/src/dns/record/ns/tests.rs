use super::*;

/// Verify that the root and a literal dot label retain different wire names.
#[test]
fn ns_accepts_root_target_and_preserves_literal_dot() {
    for (input, expected) in [(".", vec![0]), (r"\.", vec![1, b'.', 0])] {
        let value = NsRecordValue::parse(input).unwrap();
        assert_eq!(name::encode_name(&value.to_text()).unwrap(), expected);
    }

    for invalid in ["", ".."] {
        assert!(NsRecordValue::parse(invalid).is_err(), "{invalid:?}");
    }
}
