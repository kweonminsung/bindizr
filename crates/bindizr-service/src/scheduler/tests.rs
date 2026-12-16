use std::time::Duration;

use bindizr_core::config::Config;
use bindizr_core::metrics::Metrics;
use bindizr_core::model::zone_version::VersionFilter;
use bindizr_db::Db;
use chrono::Utc;
use serde_json::json;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::task;

use super::*;
use crate::authorization::Caller;
use crate::types::{CreateSecondaryRequest, UpdateZoneRequest};
use crate::{secondary, zone};

/// Verify that only the current owner may prune zone history.
#[tokio::test]
async fn stale_run_cannot_prune_zone_history() {
    let (cx, _) = context(0).await;
    let caller = Caller::socket();
    let zone_name = zone::normalize_name("prune.example").unwrap();
    let request = serde_json::from_value(json!({
        "name": zone_name.as_str(),
        "mname": "ns.prune.example",
        "rname": "ops@prune.example",
        "default_ttl": 300,
    }))
    .unwrap();
    let zone_id = zone::create(&cx, &caller, &request)
        .await
        .unwrap()
        .zone
        .id
        .unwrap();
    zone::update(
        &cx,
        &caller,
        &zone_name,
        &UpdateZoneRequest {
            default_ttl: Some(600),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let job = Job::ZoneHistory.as_str();
    let previous = Lease::claim(cx.db(), job, 1, LEASE_DURATION)
        .await
        .unwrap()
        .unwrap();
    let previous_run = Run::new(previous, CancellationToken::new());
    lease::run_leased(cx.db(), &previous_run, async { Ok(None::<()>) })
        .await
        .unwrap();
    let successor = Lease::claim(cx.db(), job, 1, LEASE_DURATION)
        .await
        .unwrap()
        .unwrap();
    let cutoff = Utc::now() + TimeDelta::days(1);

    for (lease, committed) in [(previous, false), (successor, true)] {
        let run = Run::new(lease, CancellationToken::new());
        let result = match run
            .begin_tx(cx.db(), "failed to prune zone history")
            .await
            .unwrap()
        {
            Some(mut tx) => {
                let pruned = zone::history::prune_by_zone_id_tx(tx.transaction(), zone_id, cutoff)
                    .await
                    .unwrap();
                assert_eq!(pruned.version_rows, 1);
                tx.finish(Ok(pruned)).await.unwrap()
            }
            None => None,
        };
        assert_eq!(result.is_some(), committed);
        let versions =
            bindizr_db::zone_version::count_by_filter(cx.db(), zone_id, VersionFilter::All)
                .await
                .unwrap();
        assert_eq!(
            versions,
            if committed {
                1
            } else {
                2
            }
        );
    }
}

/// Build real service state and its reload channel over a disposable SQLite database.
async fn context(period: u64) -> (Arc<Context>, Receiver<u64>) {
    let mut config: Config = serde_json::from_str("{}").unwrap();
    config.database.sqlite.file_path = "sqlite::memory:".to_string();
    config.dns.scheduler_interval_secs = period;
    config.sync_log.interval_secs = 0;

    let db = Db::connect(&config.database).await.unwrap();

    let (period_tx, period_rx) = watch::channel(period);
    let cx = Arc::new(Context::new(
        config,
        String::new(),
        db,
        Metrics::new().unwrap(),
        mpsc::unbounded_channel().0,
        mpsc::channel(1).0,
        period_tx,
    ));

    (cx, period_rx)
}

/// Verify that a disabled scheduler stops even while the context keeps its reload sender alive.
#[tokio::test]
async fn stop_joins_disabled_worker_without_starting_a_pass() {
    let (cx, period_rx) = context(0).await;
    let worker = spawn(cx.clone(), period_rx);

    time::timeout(Duration::from_secs(2), worker.stop())
        .await
        .expect("the disabled scheduler should stop without starting a maintenance pass")
        .unwrap();

    assert!(
        cx.metrics()
            .encode()
            .unwrap()
            .contains("bindizr_dnssec_scheduler_runs_total{result=\"ok\"} 0")
    );
}

/// Verify that shutdown cancels an unanswered SOA probe and leaves the round incomplete.
#[tokio::test]
async fn stop_cancels_an_unanswered_monitoring_probe() {
    let (cx, period_rx) = context(0).await;
    let caller = Caller::socket();
    let request = serde_json::from_value(json!({
        "name": "monitoring.example",
        "mname": "ns.monitoring.example",
        "rname": "ops@monitoring.example",
    }))
    .unwrap();
    zone::create(&cx, &caller, &request).await.unwrap();

    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    secondary::create(
        &cx,
        &caller,
        &CreateSecondaryRequest {
            name: "unanswered".to_string(),
            address: peer.local_addr().unwrap().to_string(),
            notify_tsig_key_name: None,
        },
    )
    .await
    .unwrap();

    let mut config = (*cx.config()).clone();
    config.sync_log.interval_secs = 1;
    config.dns.notify.timeout_secs = 30;
    cx.set_config(config);
    let worker = spawn(cx.clone(), period_rx);
    time::timeout(Duration::from_secs(5), peer.recv_from(&mut [0; 512]))
        .await
        .expect("monitoring should send its SOA probe")
        .unwrap();

    time::timeout(Duration::from_secs(2), worker.stop())
        .await
        .expect("shutdown should not wait for the remote probe timeout")
        .unwrap();
    let state = bindizr_db::system::get_by_name(cx.db(), SYNC_JOB_NAME)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(state.expires_at, 0);
    assert_eq!(state.last_completed_at, 0);
}

/// Verify that each pruning job finishes when its cutoff cannot be represented.
#[tokio::test]
async fn pruning_jobs_finish_with_unrepresentable_cutoffs() {
    let (cx, _) = context(0).await;
    let mut config = (*cx.config()).clone();
    config.history.max_days = u32::MAX;
    config.activity_log.max_days = u32::MAX;
    config.access_log.max_days = u32::MAX;
    config.transfer_log.max_days = u32::MAX;
    config.sync_log.max_days = u32::MAX;
    cx.set_config(config);

    let history_lease = Lease::claim(cx.db(), Job::ZoneHistory.as_str(), 1, LEASE_DURATION)
        .await
        .unwrap()
        .unwrap();
    let log_lease = Lease::claim(cx.db(), Job::Log.as_str(), 1, LEASE_DURATION)
        .await
        .unwrap()
        .unwrap();
    let history_run = Run::new(history_lease, CancellationToken::new());
    lease::run_leased(cx.db(), &history_run, async {
        assert_eq!(
            zone_history::prune(&cx, &history_run).await,
            SchedulerResult::Ok
        );
        Ok(Some(()))
    })
    .await
    .unwrap();
    let log_run = Run::new(log_lease, CancellationToken::new());
    lease::run_leased(cx.db(), &log_run, async {
        assert_eq!(logs::prune(&cx, &log_run).await, SchedulerResult::Ok);
        Ok(Some(()))
    })
    .await
    .unwrap();

    for job in [Job::ZoneHistory, Job::Log] {
        assert!(
            bindizr_db::system::get_by_name(cx.db(), job.as_str())
                .await
                .unwrap()
                .unwrap()
                .last_completed_at
                > 0,
            "job={}",
            job.as_str()
        );
    }
}

/// Verify that each pruning job updates its own scheduler counter.
#[test]
fn pruning_jobs_track_independent_results() {
    let metrics = Metrics::new().unwrap();
    Job::ZoneHistory.track_result(&metrics, SchedulerResult::Ok);
    Job::Log.track_result(&metrics, SchedulerResult::Failed);
    let text = metrics.encode().unwrap();

    for sample in [
        r#"bindizr_zone_history_scheduler_runs_total{result="ok"} 1"#,
        r#"bindizr_zone_history_scheduler_runs_total{result="failed"} 0"#,
        r#"bindizr_log_scheduler_runs_total{result="ok"} 0"#,
        r#"bindizr_log_scheduler_runs_total{result="failed"} 1"#,
    ] {
        assert!(text.lines().any(|line| line == sample), "{sample}");
    }
}

/// Verify that shutdown waits for the current database pass and skips ticks
/// accumulated during that pass.
#[tokio::test]
async fn stop_finishes_the_in_flight_pass_and_prevents_another() {
    let (cx, period_rx) = context(1).await;

    // Occupy every connection so the pass cannot finish its first query until released.
    let mut held_txs = Vec::new();

    for _ in 0..cx.db().stats().max {
        held_txs.push(cx.db().begin_read().await.unwrap());
    }

    let worker = spawn(cx.clone(), period_rx);

    time::timeout(Duration::from_secs(2), async {
        // The scheduler's additional Arc belongs to the spawned in-flight pass.
        while Arc::strong_count(&cx) < 3 {
            task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let task = worker.stop();

    time::sleep(Duration::from_millis(1100)).await;

    assert!(!task.is_finished(), "shutdown must await the blocked pass");
    assert!(
        cx.metrics()
            .encode()
            .unwrap()
            .contains("bindizr_dnssec_scheduler_runs_total{result=\"ok\"} 0")
    );

    for tx in held_txs {
        tx.rollback().await.unwrap();
    }

    time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap();

    assert!(
        cx.metrics()
            .encode()
            .unwrap()
            .contains("bindizr_dnssec_scheduler_runs_total{result=\"ok\"} 1")
    );
    assert!(
        cx.metrics()
            .encode()
            .unwrap()
            .contains("bindizr_dnssec_scheduler_runs_total{result=\"failed\"} 0")
    );
}
