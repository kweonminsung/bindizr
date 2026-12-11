use super::*;

/// Verify that root targets stay distinct from literal dot labels.
#[test]
fn ptr_accepts_root_target_and_preserves_literal_dot() {
    for (input, expected) in [(".", vec![0]), (r"\.", vec![1, b'.', 0])] {
        let value = PtrRecordValue::parse(input).unwrap();
        assert_eq!(name::encode_name(&value.to_text()).unwrap(), expected);
    }

    for invalid in ["", ".."] {
        assert!(PtrRecordValue::parse(invalid).is_err(), "{invalid:?}");
    }
}
