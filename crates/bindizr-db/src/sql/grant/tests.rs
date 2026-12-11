use super::*;

/// Verify that a grant pattern narrows by name and type.
#[test]
fn grant_sql_filters_by_name_and_type() {
    let sql = grant_record_match_sql("r", Some("record_type"), concat_pipes);

    assert!(sql.starts_with("',' || p.actions || ',' LIKE '%,record:read,%' AND "));
    assert!(sql.contains("p.record_name_pattern = '*'"));
    assert!(sql.contains("r.name = ''"));

    // The backslash a stored name carries is data, not a LIKE escape.
    assert!(sql.contains("ESCAPE '#'"));
    assert!(sql.contains("REPLACE(REPLACE(REPLACE(SUBSTR(p.record_name_pattern, 3)"));
    assert!(sql.contains("',' || p.record_types || ',' LIKE '%,' || r.record_type || ',%'"));
}

/// Verify that the derived plane reaches only a grant that limits no type.
#[test]
fn grant_sql_limits_derived_records_to_unrestricted_types() {
    let sql = grant_record_match_sql("d", None, concat_pipes);

    assert!(sql.ends_with("AND p.record_types = '*'"));
}

/// Verify that the MySQL fragment concatenates with a function.
#[test]
fn grant_sql_concatenates_with_a_function_when_mysql() {
    // `||` is logical OR there, so the fragment must not use it.
    let sql = grant_record_match_sql("r", Some("record_type"), concat_fn);

    assert!(sql.contains("CONCAT('%.', REPLACE("));
    assert!(!sql.contains("||"));
}
