use bindizr_core::model::zone::ZoneId;
use sqlx::{Sqlite, Transaction};

use crate::error::DatabaseError;

/// Mark a zone for DNSSEC withdrawal in the current transaction.
pub(crate) async fn create_tx(
    tx: &mut Transaction<'_, Sqlite>,
    zone_id: ZoneId,
) -> Result<(), DatabaseError> {
    sqlx::query("INSERT INTO dnssec_withdrawals (zone_id) VALUES (?)")
        .bind(zone_id)
        .execute(&mut **tx)
        .await?;

    Ok(())
}

/// Get a zone's DNSSEC withdrawal marker in the current transaction.
pub(crate) async fn get_tx(
    tx: &mut Transaction<'_, Sqlite>,
    zone_id: ZoneId,
) -> Result<Option<ZoneId>, DatabaseError> {
    let withdrawal_zone_id =
        sqlx::query_scalar::<_, ZoneId>("SELECT zone_id FROM dnssec_withdrawals WHERE zone_id = ?")
            .bind(zone_id)
            .fetch_optional(&mut **tx)
            .await?;

    Ok(withdrawal_zone_id)
}

/// Clear a zone's DNSSEC withdrawal marker in the current transaction.
pub(crate) async fn delete_tx(
    tx: &mut Transaction<'_, Sqlite>,
    zone_id: ZoneId,
) -> Result<(), DatabaseError> {
    sqlx::query("DELETE FROM dnssec_withdrawals WHERE zone_id = ?")
        .bind(zone_id)
        .execute(&mut **tx)
        .await?;

    Ok(())
}
