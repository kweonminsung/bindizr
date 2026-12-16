use bindizr_core::config::Config;
use bindizr_core::dns::message::{Keepalive, OptRcode, ParsedQuery};
use bindizr_core::metrics::Metrics;
use bindizr_db::Db;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::task;

use super::*;
use crate::authorization::Caller;
use crate::types::{CreateSecondaryRequest, CreateZoneRequest};
use crate::{secondary, zone};

/// Build real service state before pausing time; catalog deadlines need no DB reads.
async fn create_context(batch_ms: u64) -> Arc<Context> {
    let mut config: Config = serde_json::from_str("{}").unwrap();
    config.database.sqlite.file_path = "sqlite::memory:".to_string();
    config.dns.notify.batch_ms = batch_ms;
    config.dns.notify.timeout_secs = 3;
    config.dns.notify.retries = 0;

    let db = Db::connect(&config.database).await.unwrap();

    Arc::new(Context::new(
        config,
        String::new(),
        db,
        Metrics::new().unwrap(),
        mpsc::unbounded_channel().0,
        mpsc::channel(1).0,
        watch::channel(0).0,
    ))
}

/// Verify that a worker collects later writes while the first NOTIFY waits for an ACK.
#[tokio::test]
async fn worker_sends_later_zone_before_silent_secondary_times_out() {
    let cx = create_context(10).await;
    // Only a served zone is announced; created first, so no secondary hears its creation.
    zone::create(
        &cx,
        &Caller::socket(),
        &CreateZoneRequest {
            name: "second.example".to_string(),
            mname: "ns.example.com".to_string(),
            rname: "hostmaster@example.com".to_string(),
            default_ttl: None,
            serial: None,
            refresh: None,
            retry: None,
            expire: None,
            minimum_ttl: None,
            description: None,
            parent_ns_addrs: None,
            apex_ns: true,
            dry_run: false,
        },
    )
    .await
    .unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    secondary::create(
        &cx,
        &Caller::socket(),
        &CreateSecondaryRequest {
            name: "silent".to_string(),
            address: socket.local_addr().unwrap().to_string(),
            notify_tsig_key_name: None,
        },
    )
    .await
    .unwrap();

    let (jobs_tx, jobs) = mpsc::unbounded_channel();
    let worker = spawn(cx.clone(), jobs);
    let catalog_zone_name = cx.config().dns.catalog_zone_name.clone();
    jobs_tx.send(NotifyJob::new(&catalog_zone_name)).unwrap();
    let mut buffer = [0; 4096];

    let (len, first_peer) = time::timeout(Duration::from_secs(1), socket.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let first_query_data = buffer[..len].to_vec();
    let zone_name = ZoneName::parse("second.example").unwrap();
    jobs_tx.send(NotifyJob::new(&zone_name)).unwrap();

    // Waiting for the first ACK must not block the next batch.
    let (len, second_peer) = time::timeout(Duration::from_secs(1), socket.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let second_query_data = buffer[..len].to_vec();

    for (query_data, peer) in [
        (first_query_data, first_peer),
        (second_query_data, second_peer),
    ] {
        let query = ParsedQuery::parse(&query_data, Keepalive::None).unwrap();

        socket
            .send_to(
                &query
                    .build_signed_error_response(OptRcode::NOERROR, None, None)
                    .unwrap(),
                peer,
            )
            .await
            .unwrap();
    }

    worker.stop().await.unwrap();
}

/// Verify that later writes coalesce without extending the first write's batching window.
#[tokio::test]
async fn batching_keeps_the_first_deadline_and_coalesces_writes() {
    let cx = create_context(1000).await;

    time::pause();
    let catalog_zone_name = cx.config().dns.catalog_zone_name.clone();
    let first = NotifyJob::new(&catalog_zone_name);
    let (jobs_tx, mut jobs) = mpsc::unbounded_channel();
    let stop = CancellationToken::new();

    let task = tokio::spawn(async move { collect_batch(&cx, &mut jobs, &stop, first).await });
    task::yield_now().await;
    time::advance(Duration::from_millis(600)).await;

    jobs_tx.send(NotifyJob::new(&catalog_zone_name)).unwrap();

    task::yield_now().await;
    time::advance(Duration::from_millis(399)).await;

    assert!(
        !task.is_finished(),
        "the first job's 1s batching window must remain open at 999ms"
    );

    time::advance(Duration::from_millis(1)).await;
    let zone_names = task.await.unwrap();

    assert_eq!(zone_names, HashSet::from([catalog_zone_name]));
}

/// Verify that backlogged jobs retain their original age and that the catalog uses its
/// served REFRESH.
#[tokio::test]
async fn batching_bounds_catalog_delay_and_does_not_restart_expired_windows() {
    let cx = create_context(7_200_000).await;

    time::pause();
    let catalog_zone_name = cx.config().dns.catalog_zone_name.clone();
    let first = NotifyJob::new(&catalog_zone_name);

    let deadline = lookup_batch_deadline(&cx, &first).await;

    assert_eq!(
        deadline - first.enqueued_at,
        Duration::from_secs(u64::from(zone::CATALOG_SOA_REFRESH.as_secs())),
        "the catalog's served SOA REFRESH must cap the configured 2h batching window"
    );

    time::advance(Duration::from_secs(3601)).await;

    let started = Instant::now();
    let (_jobs_tx, mut jobs) = mpsc::unbounded_channel();
    let stop = CancellationToken::new();

    let zone_names = collect_batch(&cx, &mut jobs, &stop, first).await;

    assert_eq!(
        Instant::now(),
        started,
        "an expired batching window must flush without starting a new wait"
    );
    assert_eq!(zone_names.len(), 1);
}

/// Verify that a shorter delay advances a pending deadline and that shutdown flushes
/// without waiting.
#[tokio::test]
async fn batching_shortens_deadlines_and_flushes_on_shutdown() {
    let cx = create_context(10000).await;

    time::pause();
    let catalog_zone_name = cx.config().dns.catalog_zone_name.clone();
    let first = NotifyJob::new(&catalog_zone_name);
    let (jobs_tx, mut jobs) = mpsc::unbounded_channel();
    let stop = CancellationToken::new();
    let worker_cx = cx.clone();

    let task =
        tokio::spawn(async move { collect_batch(&worker_cx, &mut jobs, &stop, first).await });
    task::yield_now().await;
    time::advance(Duration::from_millis(500)).await;

    let mut config = (*cx.config()).clone();
    config.dns.notify.batch_ms = 100;
    cx.set_config(config);
    jobs_tx.send(NotifyJob::new(&catalog_zone_name)).unwrap();

    task::yield_now().await;
    time::advance(Duration::from_millis(100)).await;

    assert_eq!(task.await.unwrap().len(), 1);

    let started = Instant::now();
    let first = NotifyJob::new(&catalog_zone_name);
    let (jobs_tx, mut jobs) = mpsc::unbounded_channel();
    let other_zone_name = ZoneName::parse("other.example").unwrap();
    jobs_tx.send(NotifyJob::new(&other_zone_name)).unwrap();
    let stop = CancellationToken::new();
    stop.cancel();

    let zone_names = collect_batch(&cx, &mut jobs, &stop, first).await;

    assert_eq!(zone_names.len(), 2);
    assert_eq!(
        Instant::now(),
        started,
        "shutdown must flush queued jobs without waiting for their batching deadline"
    );
}
