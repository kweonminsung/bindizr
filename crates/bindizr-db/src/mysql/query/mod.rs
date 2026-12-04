use chrono::{DateTime, Utc};
use sqlx::mysql::MySqlArguments;
use sqlx::{Arguments, MySql, QueryBuilder};

use crate::error::DatabaseError;

/// Start a filtered SELECT with optional inclusive lower and exclusive upper bounds.
/// The SELECT must already have a WHERE clause and no bound parameters.
pub(crate) fn with_time_window(
    select: &str,
    column: &'static str,
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
) -> Result<QueryBuilder<MySql>, DatabaseError> {
    let mut sql = select.to_owned();
    let mut arguments = MySqlArguments::default();
    // MySQL date encoding can fail. QueryBuilder::push_bind would panic on that error.
    for (bound, comparison) in [(since, " >= ?"), (until, " < ?")] {
        if let Some(bound) = bound {
            arguments.add(bound).map_err(sqlx::Error::Encode)?;
            sql.push_str(" AND ");
            sql.push_str(column);
            sql.push_str(comparison);
        }
    }
    Ok(QueryBuilder::with_arguments(sql, arguments))
}
