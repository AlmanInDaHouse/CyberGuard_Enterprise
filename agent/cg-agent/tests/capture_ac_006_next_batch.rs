//! SPEC-017 capture_ac_006 — shutdown, the next batch.
//!
//! With no batch in flight, the final POST has status `going_offline` and
//! carries the next batch. The stop is sent once the agent has logged that
//! the first heartbeat's answer was accepted, so that heartbeat is no longer
//! in flight; a time margin alone could not ensure it (debt #148). The log
//! takes a global subscriber, so this binary holds this one test; the other
//! cases are `capture_ac_006_shutdown.rs`.

mod agent_log;
mod common;

use cg_agent::etw::EventRing;
use cg_agent::Capture;
use std::sync::Arc;
use std::time::Duration;

const AGENT_ID: &str = "01934abc-def0-7000-89ab-0000000000aa";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capture_ac_006_final_post_carries_the_next_batch() {
    let log = agent_log::capture_agent_log();
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    let ring = Arc::new(EventRing::new(65536));
    let agent =
        common::start_secure_agent(&pki, &mock.base_url, 30, Capture::Ring(Arc::clone(&ring)));
    assert!(
        common::wait_until(Duration::from_secs(10), || agent_log::heartbeat_answered(
            &log, 1
        ))
        .await,
        "the first heartbeat's answer accepted"
    );

    // Buffered, not yet due (5000 ms latency, 30 s tick) when shutdown comes.
    common::enqueue_launches(&ring, 1..=10);
    agent.stop().await.expect("clean stop");

    let received = mock.received();
    let last = received.last().expect("a final POST");
    assert_eq!(common::envelope_status(last), "going_offline");
    assert_eq!(common::envelope_pids(last), (1..=10).collect::<Vec<u64>>());
    assert_eq!(common::envelope_sequence(last), 2);
    assert!(ring.is_empty());
}
