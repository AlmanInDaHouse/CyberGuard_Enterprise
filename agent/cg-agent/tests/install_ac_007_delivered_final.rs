//! SPEC-024 install_ac_007, the stop's final request delivered: the stop
//! completes with nothing lost. The stop is sent once the agent has logged
//! that the first heartbeat's answer was accepted, so that heartbeat is no
//! longer in flight; a time margin alone could not ensure it (debt #148).
//! The log takes a global subscriber, so this binary holds this one test;
//! the other cases are `install_ac_007_stop.rs`.

mod agent_log;
mod common;

use std::sync::Arc;
use std::time::Duration;

use cg_agent::etw::EventRing;
use cg_agent::service::STOP_DEADLINE;
use cg_agent::{Capture, StopOutcome};

const AGENT_ID: &str = "01934abc-def0-7000-89ab-0000000000b7";

/// A delivered final request completes the stop with nothing lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn install_ac_007_a_delivered_final_request_completes_with_nothing_lost() {
    let log = agent_log::capture_agent_log();
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    let mut fixture = common::secure_fixture(&mock.base_url, &pki);
    // One heartbeat and no other: a stop with a batch in flight sends that
    // batch and leaves the ring's events undelivered, which is another case.
    fixture.config.heartbeat.interval_seconds = 3600;
    let common::SecureFixture {
        config,
        identity,
        trust_anchor: _anchor,
    } = fixture;
    let ring = Arc::new(EventRing::new(65536));
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let run = tokio::spawn(cg_agent::run_secure_within(
        config,
        identity,
        Capture::Ring(Arc::clone(&ring)),
        async move {
            let _ = stopped.await;
        },
        Some(STOP_DEADLINE),
        None,
    ));
    assert!(
        common::wait_until(Duration::from_secs(10), || agent_log::heartbeat_answered(
            &log, 1
        ))
        .await,
        "the first heartbeat's answer accepted"
    );
    common::enqueue_launches(&ring, 1..=4);
    stop.send(()).expect("stop");
    let outcome = tokio::time::timeout(Duration::from_secs(20), run)
        .await
        .expect("the stop ends")
        .expect("join")
        .expect("a stop outcome");
    assert_eq!(outcome, StopOutcome::Completed { undelivered: 0 });
    let last = mock.received();
    let last = last.last().expect("a final POST");
    assert_eq!(common::envelope_status(last), "going_offline");
    assert_eq!(common::envelope_pids(last), vec![1, 2, 3, 4]);
}
