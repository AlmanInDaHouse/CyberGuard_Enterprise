//! SPEC-003 Amendment 2026-12-06, AC-013 — a mock that, once, closes a kept
//! connection when the agent's request arrives, without answering it: the
//! agent makes the request again over a new connection, with the same
//! `sequence_number` and events and another `nonce`, sooner than
//! `backoff_initial_ms` after the close, and without spending one of
//! `max_retries`; the mock answers it and the agent does not exit. Against a
//! mock that ends every new connection without an answer, the agent still
//! exits `7` (SPEC-003 FR-012).

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use cg_agent::errors::{AgentError, TlsError};

const AGENT_ID: &str = "01934abc-def0-7000-89ab-0000000000b3";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtls_ac_013_a_kept_connection_closed_is_resent_at_once() {
    let pki = common::generate_test_pki(AGENT_ID);
    let closed_once = Arc::new(AtomicBool::new(false));
    let plan: common::AnswerPlan = {
        let closed_once = closed_once.clone();
        Arc::new(move |_, on_connection| {
            if on_connection >= 2 && !closed_once.swap(true, Ordering::SeqCst) {
                common::AnswerStyle::Drop
            } else {
                common::AnswerStyle::KeepAlive(Some(72))
            }
        })
    };
    let mock = common::TlsMockServer::start_with_plan(&pki, plan).await;
    let common::SecureFixture {
        mut config,
        identity,
        trust_anchor: _trust_anchor,
    } = common::secure_fixture(&mock.base_url, &pki);
    // A retry through the backoff would come 10 s after the failure; and with
    // one attempt allowed for a POST without events, a closed kept
    // connection counted as that attempt would leave none to send again.
    config.heartbeat.backoff_initial_ms = 10_000;
    config.heartbeat.backoff_max_ms = 10_000;
    config.heartbeat.max_retries = 1;
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        cg_agent::run_secure(config, identity, cg_agent::Capture::Off, async move {
            let _ = rx.await;
        })
        .await
    });

    // Two heartbeats a second apart, the second dropped once and sent again.
    let mut resend = None;
    for _ in 0..160 {
        if let Some(dropped) = mock.dropped().first().cloned() {
            let sequence = dropped.envelope["sequence_number"].clone();
            resend = mock
                .attempts()
                .into_iter()
                .find(|a| a.envelope["sequence_number"] == sequence && a.at > dropped.at)
                .map(|a| (dropped, a));
            if resend.is_some() {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let connections = mock.connections();
    let _ = tx.send(());
    let outcome = handle.await.expect("run_secure must not panic");

    let (dropped, again) = resend.expect("the dropped request is sent again");
    assert_eq!(again.status, 200, "the mock answers the request sent again");
    assert_eq!(
        again.envelope["body"]["events"], dropped.envelope["body"]["events"],
        "the same events"
    );
    assert_ne!(
        again.envelope["nonce"], dropped.envelope["nonce"],
        "another nonce"
    );
    let after = again.at.duration_since(dropped.at);
    assert!(
        after < Duration::from_millis(2_000),
        "sent again at once, not after the 10 s backoff: {after:?}"
    );
    assert_eq!(connections, 2, "the request sent again opened a connection");
    assert!(
        outcome.is_ok(),
        "the agent does not exit: {:?}",
        outcome.err()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtls_ac_013_a_new_connection_closed_without_an_answer_still_exits_7() {
    let pki = common::generate_test_pki(AGENT_ID);
    let plan: common::AnswerPlan = Arc::new(|_, _| common::AnswerStyle::Drop);
    let mock = common::TlsMockServer::start_with_plan(&pki, plan).await;
    let common::SecureFixture {
        config,
        identity,
        trust_anchor: _trust_anchor,
    } = common::secure_fixture(&mock.base_url, &pki);

    let outcome = tokio::time::timeout(
        Duration::from_secs(20),
        cg_agent::run_secure(
            config,
            identity,
            cg_agent::Capture::Off,
            std::future::pending::<()>(),
        ),
    )
    .await
    .expect("the agent ends on its own");
    match outcome {
        Err(AgentError::Tls(ref t)) => {
            assert_eq!(t.exit_code(), 7, "exit code 7");
            assert!(
                matches!(t, TlsError::ClientCertRejected(_)),
                "expected ClientCertRejected, got {t:?}"
            );
        }
        other => panic!("expected the client-certificate refusal (exit 7), got {other:?}"),
    }
    assert_eq!(mock.dropped().len(), 1, "one request, on a new connection");
}
