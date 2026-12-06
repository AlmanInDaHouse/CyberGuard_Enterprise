//! SPEC-003 Amendment 2026-12-06, AC-012 — a POST goes over a new
//! connection when the previous answer carried `connection: close`, when it
//! carried no `content-length`, and when the connection has been idle past
//! its keep limit (a mock that answers `keep-alive: timeout=3`, so a limit
//! of 1 s, and a POST 1.5 s after the answer). Each case first sends a
//! request the connection is kept for, so that it shows both halves.

mod common;

use std::sync::Arc;
use std::time::Duration;

use cg_agent::tls::{SecureSender, SendResult};

const AGENT_ID: &str = "01934abc-def0-7000-89ab-0000000000b2";
const PATH: &str = "/v1/agents/heartbeat";

/// A sender to `mock`, as the agent's pair builds it.
fn sender(pki: &common::TlsTestPki, mock: &common::TlsMockServer) -> SecureSender {
    let identity = cg_agent::identity::Identity {
        agent_id: pki.agent_id.clone(),
        keypair: cg_agent::crypto::AgentKeypair::from_secret_bytes(&pki.agent_seed),
        client_certificate_pem: pki.client_cert_pem.clone(),
    };
    let config = cg_agent::tls::build_client_config(pki.trust_anchor_pem.as_bytes(), &identity)
        .expect("client config");
    SecureSender::new(config, &mock.base_url, Duration::from_secs(5)).expect("sender")
}

/// One request; the mock answers it (its body is not an envelope, so `400`).
async fn post(sender: &SecureSender) {
    let result = sender.send(PATH, b"{}").await;
    assert!(
        matches!(result, SendResult::Status(400, ..)),
        "the mock answers the request"
    );
}

/// Three requests a tenth of a second apart, the second answered in `style`.
async fn second_answered(style: common::AnswerStyle) -> usize {
    let pki = common::generate_test_pki(AGENT_ID);
    let plan: common::AnswerPlan = Arc::new(move |nth, _| {
        if nth == 2 {
            style
        } else {
            common::AnswerStyle::KeepAlive(Some(72))
        }
    });
    let mock = common::TlsMockServer::start_with_plan(&pki, plan).await;
    let sender = sender(&pki, &mock);
    for _ in 0..3 {
        post(&sender).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    mock.connections()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtls_ac_012_an_answer_that_closes_is_not_kept() {
    // The first two requests share a connection; the third opens one.
    assert_eq!(second_answered(common::AnswerStyle::Close).await, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtls_ac_012_an_answer_without_content_length_is_not_kept() {
    assert_eq!(
        second_answered(common::AnswerStyle::NoContentLength).await,
        2
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtls_ac_012_a_connection_idle_past_its_keep_limit_is_not_kept() {
    let pki = common::generate_test_pki(AGENT_ID);
    let plan: common::AnswerPlan = Arc::new(|_, _| common::AnswerStyle::KeepAlive(Some(3)));
    let mock = common::TlsMockServer::start_with_plan(&pki, plan).await;
    let sender = sender(&pki, &mock);

    post(&sender).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    post(&sender).await;
    assert_eq!(
        mock.connections(),
        1,
        "a POST 0.2 s after the answer goes over the kept connection"
    );
    tokio::time::sleep(Duration::from_millis(1500)).await;
    post(&sender).await;
    assert_eq!(
        mock.connections(),
        2,
        "a POST 1.5 s after the answer, past the 1 s limit, opens a connection"
    );
}

/// Item 1's last condition, through `send`: a connection whose presented
/// certificate is past its `notAfter` by the agent's clock is not used again
/// (AC-014 decides it; here the sender applies it).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtls_ac_012_a_certificate_past_its_not_after_is_not_kept() {
    let pki = common::generate_test_pki(AGENT_ID);
    let plan: common::AnswerPlan = Arc::new(|_, _| common::AnswerStyle::KeepAlive(Some(72)));
    let mock = common::TlsMockServer::start_with_plan(&pki, plan).await;
    let passed = chrono::Utc::now() - chrono::Duration::seconds(1);
    let sender = sender(&pki, &mock).presenting_until(Some(passed));

    post(&sender).await;
    post(&sender).await;
    assert_eq!(
        mock.connections(),
        2,
        "each request opens a connection once the certificate's notAfter has passed"
    );
}
