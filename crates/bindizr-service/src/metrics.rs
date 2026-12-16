//! Refresh instrumentation from the managed rows and the service's connection pool.

use bindizr_core::model::dnssec_key::DnssecKeyState;
use chrono::Utc;

use crate::error::ServiceError;
use crate::{Context, dnssec, record, scheduler, zone};

/// Set database count and pool gauges using direct counts to avoid sorting a listing.
pub async fn refresh_db_gauges(cx: &Context) -> Result<(), ServiceError> {
    let metrics = cx.metrics();

    // Run counts concurrently so the timeout budgets one round trip, not one per query.
    let (
        zone_count,
        record_count,
        signed_zone_count,
        published_key_count,
        active_key_count,
        retired_key_count,
        expiring_signature_count,
        expired_signature_count,
        last_sync_completed_seconds,
        open_incident_count,
    ) = tokio::try_join!(
        zone::count_all(cx),
        record::count_all(cx),
        dnssec::count_signed_zones(cx),
        dnssec::count_keys_by_state(cx, DnssecKeyState::Published),
        dnssec::count_keys_by_state(cx, DnssecKeyState::Active),
        dnssec::count_keys_by_state(cx, DnssecKeyState::Retired),
        // Use the scheduler's per-policy refresh window so a persistent nonzero
        // count indicates that re-signing is not keeping up.
        dnssec::count_rrsigs_expiring_within_refresh(cx, Utc::now()),
        dnssec::count_rrsigs_expired(cx, Utc::now()),
        scheduler::sync_last_completed(cx),
        async { Ok(bindizr_db::sync_log::count_open(cx.db()).await?) },
    )?;

    metrics
        .sync_last_completed_seconds
        .set(last_sync_completed_seconds);
    metrics.sync_open_incidents.set(open_incident_count);
    metrics
        .sync_interval_seconds
        .set(i64::from(cx.config().sync_log.interval_secs));
    metrics.zones_total.set(zone_count as i64);
    metrics.records_total.set(record_count as i64);
    metrics.dnssec_zones_total.set(signed_zone_count as i64);

    for (state, key_count) in [
        (DnssecKeyState::Published, published_key_count),
        (DnssecKeyState::Active, active_key_count),
        (DnssecKeyState::Retired, retired_key_count),
    ] {
        metrics
            .dnssec_keys_total
            .with_label_values(&[state.as_str()])
            .set(key_count as i64);
    }

    metrics
        .dnssec_rrsigs_expiring_total
        .set(expiring_signature_count as i64);
    metrics
        .dnssec_rrsigs_expired_total
        .set(expired_signature_count as i64);

    let pool = cx.db().stats();
    metrics.set_db_pool_gauges(pool.connections, pool.idle, pool.max);

    Ok(())
}
