//! The narrowing a role grant puts on the records a listing may return,
//! rendered once for every backend's filter queries.

use bindizr_core::model::role_grant::Action;

use crate::sql;

/// Use `#` for LIKE escaping so stored backslashes remain data (RFC 1035, Section 5.1).
/// It needs no SQL-literal escaping on any backend.
const LIKE_ESCAPE: char = '#';

/// Concatenate strings for the backends that spell it `||`.
pub(crate) fn concat_pipes(parts: &[&str]) -> String {
    parts.join(" || ")
}

/// Concatenate strings for MySQL, where `||` is logical OR.
pub(crate) fn concat_fn(parts: &[&str]) -> String {
    format!("CONCAT({})", parts.join(", "))
}

/// Escape a stored name for use as a `LIKE` pattern: the escape character
/// first, so the ones it adds are not escaped again.
fn like_escaped_sql(expression: &str) -> String {
    let mut escaped = expression.to_string();
    for character in [LIKE_ESCAPE, '%', '_'] {
        escaped = format!("REPLACE({escaped}, '{character}', '{LIKE_ESCAPE}{character}')");
    }
    escaped
}

/// Build `record:read` constraints for grant `p` and record `alias`; `None` selects derived DNSSEC.
/// Subtree matching is safe because stored in-label dots render as `\046`.
pub(crate) fn grant_record_match_sql(
    alias: &str,
    record_type_column: Option<&str>,
    concat: impl Fn(&[&str]) -> String,
) -> String {
    let actions = concat(&["','", "p.actions", "','"]);
    let read = format!("{actions} LIKE '%,{},%'", Action::RecordRead.as_str());
    let apex = sql::apex_owner_sql();
    let suffix = "SUBSTR(p.record_name_pattern, 3)";
    let under = concat(&["'%.'", &like_escaped_sql(suffix)]);
    let name = format!(
        "(p.record_name_pattern = '*' \
          OR (p.record_name_pattern = '@' AND {alias}.name = {apex}) \
          OR (p.record_name_pattern LIKE '*.%' \
              AND ({alias}.name = {suffix} \
                   OR {alias}.name LIKE {under} ESCAPE '{LIKE_ESCAPE}')) \
          OR {alias}.name = p.record_name_pattern)"
    );
    let types = match record_type_column {
        Some(column) => {
            let haystack = concat(&["','", "p.record_types", "','"]);
            let needle = concat(&["'%,'", &format!("{alias}.{column}"), "',%'"]);
            format!("(p.record_types = '*' OR {haystack} LIKE {needle})")
        }
        None => "p.record_types = '*'".to_string(),
    };

    format!("{read} AND {name} AND {types}")
}

#[cfg(test)]
mod tests;
