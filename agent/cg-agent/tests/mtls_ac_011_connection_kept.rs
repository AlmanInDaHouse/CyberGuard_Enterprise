//! SPEC-003 Amendment 2026-12-06, AC-011 — against a mock whose answers
//! carry a `content-length` and `keep-alive: timeout=72`, three POSTs a
//! second apart go over one connection; each carries its own `nonce` and a
//! signature that verifies (the mock answers 200 only to an envelope whose
//! signature verifies under the agent's key and whose nonce is new).

mod common;

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

const AGENT_ID: &str = "01934abc-def0-7000-89ab-0000000000b1";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtls_ac_011_three_posts_go_over_one_connection() {
    let pki = common::generate_test_pki(AGENT_ID);
    let plan: common::AnswerPlan = Arc::new(|_, _| common::AnswerStyle::KeepAlive(Some(72)));
    let mock = common::TlsMockServer::start_with_plan(&pki, plan).await;
    // Heartbeats one second apart, no capture.
    let agent = common::start_secure_agent(&pki, &mock.base_url, 1, cg_agent::Capture::Off);

    for _ in 0..200 {
        if mock.received_count() >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let received = mock.received();
    let connections = mock.connections();
    agent.stop().await.expect("the agent stops cleanly");

    assert!(
        received.len() >= 3,
        "three POSTs accepted, got {}",
        received.len()
    );
    assert_eq!(
        connections, 1,
        "the three POSTs share one connection, the mock accepted {connections}"
    );
    let nonces: HashSet<&str> = received
        .iter()
        .map(|e| e["nonce"].as_str().expect("nonce"))
        .collect();
    assert_eq!(nonces.len(), received.len(), "each POST has its own nonce");
}
