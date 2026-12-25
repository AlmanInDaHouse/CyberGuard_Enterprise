//! SPEC-037 response_ac_004 (the loop): while an act takes 10 s, the
//! heartbeats and the batches leave on time, a stop ends within its
//! deadline, and an order received again while it waits is done once
//! (NFR-037-002: no act delays a heartbeat or a batch).

mod common;
mod response;

use std::sync::Arc;
use std::time::{Duration, Instant};

use cg_agent::etw::EventRing;
use cg_agent::response::{Acts, Setup};
use cg_agent::{Capture, SecureOptions, StopOutcome};
use response::{command_results, Call, Host, AGENT_ID};
use serde_json::Value;

/// How long the act of these tests takes.
const ACT: Duration = Duration::from_secs(10);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_004_no_act_delays_a_heartbeat_a_batch_or_a_stop() {
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    // Every answer carries both orders, as the server's does until it knows
    // their outcomes.
    let orders = vec![response::kill(1, 100), response::kill(2, 101)];
    let body = response::answer(&orders);
    mock.set_answer_body(Arc::new(move |_, _| Some(body.clone())));
    let host = Host::new();
    host.on_kill(|_| std::thread::sleep(ACT));

    let common::SecureFixture {
        mut config,
        identity,
        trust_anchor: _anchor,
    } = common::secure_fixture(&mock.base_url, &pki);
    config.heartbeat.interval_seconds = 1;
    let ring = Arc::new(EventRing::new(65536));
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let run = tokio::spawn(cg_agent::run_secure_with(
        config,
        identity,
        Capture::Ring(Arc::clone(&ring)),
        async move {
            let _ = stopped.await;
            Some(Duration::from_secs(5)).into()
        },
        SecureOptions {
            sets: None,
            response: Setup::service(response::pinned(None), host.clone() as Arc<dyn Acts>),
            power: Arc::default(),
        },
    ));

    // The first act begins with the first answer.
    assert!(common::wait_until(Duration::from_secs(5), || host.calls().len() == 1).await);
    let began = Instant::now();
    // Eight seconds into it: a full batch, due at once.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let enqueued = Instant::now();
    common::enqueue_launches(&ring, 1..=1024);
    let batch_at = || {
        mock.attempts()
            .iter()
            .find(|a| !common::envelope_events(&a.envelope).is_empty())
            .map(|a| a.at)
    };
    assert!(common::wait_until(Duration::from_secs(5), || batch_at().is_some()).await);
    let batch = batch_at().unwrap().duration_since(enqueued);
    assert!(
        batch < Duration::from_millis(1500),
        "the batch left {batch:?} after it was due"
    );
    tokio::time::sleep(ACT - Duration::from_secs(1) - began.elapsed().min(ACT)).await;
    let during: Vec<Instant> = mock
        .attempts()
        .iter()
        .map(|a| a.at)
        .filter(|at| *at >= began)
        .collect();
    let longest = during
        .windows(2)
        .map(|pair| pair[1].duration_since(pair[0]))
        .max()
        .expect("POSTs during the act");
    assert!(
        longest < Duration::from_millis(2500),
        "a POST a second, {longest:?} at most between two: {}",
        during.len()
    );
    assert_eq!(host.calls().len(), 1, "one act at a time");
    assert!(mock
        .attempts()
        .iter()
        .all(|a| command_results(&a.envelope).is_empty()));

    // The second act begins when the first ends; a stop in the middle of it.
    assert!(common::wait_until(Duration::from_secs(8), || host.calls().len() == 2).await);
    let stopping = Instant::now();
    stop.send(()).expect("stop");
    let outcome = run.await.expect("join").expect("a stop outcome");
    let took = stopping.elapsed();
    assert_eq!(outcome, StopOutcome::Completed { undelivered: 0 });
    assert!(
        took < Duration::from_secs(4),
        "the stop waits for no act: {took:?}"
    );

    let killed: Vec<u32> = host
        .calls()
        .iter()
        .map(|call| match call {
            Call::Kill(target) => target.pid,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(killed, [100, 101], "each done once, in order");
    let last = mock.received().last().cloned().expect("a final request");
    assert_eq!(common::envelope_status(&last), "going_offline");
    let reported: Vec<Value> = mock
        .received()
        .iter()
        .flat_map(command_results)
        .map(|result| result["command_id"].clone())
        .collect();
    assert!(reported.contains(&orders[0]["command_id"]));
    assert!(!reported.contains(&orders[1]["command_id"]));
}

/// The queue holds an order once however many answers carry it, and an act's
/// own order while it is obeyed.
#[test]
fn response_ac_004_an_order_received_again_while_it_waits_is_done_once() {
    let host = Host::new();
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let wait = std::sync::Mutex::new(wait);
    host.on_kill(move |_| {
        let _ = wait.lock().unwrap().recv_timeout(Duration::from_secs(10));
    });
    let (channel, _guard) = response::start(response::setup(None, &host));
    let body = response::answer(&[response::kill(1, 100), response::kill(2, 101)]);
    for _ in 0..5 {
        channel.offer(body.as_bytes());
    }
    assert!(host.wait_calls(1, Duration::from_secs(5)));
    channel.offer(body.as_bytes());
    for _ in 0..4 {
        let _ = release.send(());
    }
    response::wait_results(&channel, 2);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(host.calls().len(), 2, "{:#?}", host.calls());
}
