//! SPEC-036 silent_ac_016 (its Amendment 2026-12-25, §1): `host_state` is in
//! every body of the secure path, a console's included, read afresh at each
//! attempt, and in none of the plain path's nor of a system that is neither
//! Windows nor Linux (SPEC-043 §Operational §6).

mod common;

use std::time::Duration;

use serde_json::Value;

/// The plain path of SPEC-001 says nothing of the computer, on any system.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_ac_016_the_plain_path_has_no_member() {
    let mock = common::MockServer::start().await;
    let config = common::config_with_url(&mock.base_url, 1);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let run = tokio::spawn(cg_agent::run(config, async move {
        let _ = stopped.await;
    }));
    assert!(common::wait_until(Duration::from_secs(10), || mock.received_count() >= 1).await);
    stop.send(()).expect("stop");
    run.await.expect("join").expect("a clean stop");
    let bodies = mock.received();
    assert_eq!(bodies.last().expect("a body")["status"], "going_offline");
    for body in bodies {
        assert_eq!(body.get("host_state"), None, "{body}");
    }
}

/// Elsewhere no body of the secure path has it either.
#[cfg(not(any(windows, target_os = "linux")))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_ac_016_no_other_system_has_the_member() {
    let bodies = bodies_of_a_console_run().await;
    assert_eq!(bodies.last().expect("a body")["status"], "going_offline");
    for body in bodies {
        assert_eq!(body.get("host_state"), None, "{body}");
    }
}

/// A console run's bodies: a heartbeat with events, some without, and the
/// final one that Ctrl+C asks for.
async fn bodies_of_a_console_run() -> Vec<Value> {
    let pki = common::generate_test_pki("01934abc-def0-7000-89ab-0000000000d1");
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    let ring = std::sync::Arc::new(cg_agent::etw::EventRing::new(16));
    common::enqueue_launches(&ring, 1..=2);
    let agent = common::start_secure_agent(&pki, &mock.base_url, 1, cg_agent::Capture::Ring(ring));
    assert!(common::wait_until(Duration::from_secs(15), || mock.received_count() >= 3).await);
    agent.stop().await.expect("a clean stop");
    let received = mock.received();
    assert_eq!(common::envelope_pids(&received[0]), [1, 2], "with events");
    received.iter().map(|one| one["body"].clone()).collect()
}

/// Every body has it, with these members and no other, and only the last one
/// says that the agent leaves: a console's Ctrl+C is a `stop`. On Linux the
/// computer is a server.
#[cfg(any(windows, target_os = "linux"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_ac_016_every_body_has_the_member() {
    let bodies = bodies_of_a_console_run().await;
    let (last, online) = bodies.split_last().expect("bodies");
    for body in online {
        assert_eq!(body["status"], "online");
        assert_eq!(members(body), ["agent_seconds", "kind", "windows_seconds"]);
    }
    assert_eq!(last["status"], "going_offline");
    assert_eq!(
        members(last),
        ["agent_seconds", "kind", "leaving", "windows_seconds"]
    );
    assert_eq!(last["host_state"]["leaving"], "stop");
    for body in &bodies {
        let state = &body["host_state"];
        assert!(
            state["kind"] == "server" || (cfg!(windows) && state["kind"] == "workstation"),
            "{state}"
        );
        let windows = state["windows_seconds"].as_u64().expect("whole seconds");
        let agent = state["agent_seconds"].as_u64().expect("whole seconds");
        assert!(agent <= windows, "on the same count: {state}");
        assert!(agent < 600, "the process's own time, not Windows': {state}");
    }
}

/// The names of the member's members, sorted.
#[cfg(any(windows, target_os = "linux"))]
fn members(body: &Value) -> Vec<&str> {
    let state = body["host_state"].as_object();
    let state = state.unwrap_or_else(|| panic!("no host_state in {body}"));
    let mut names: Vec<&str> = state.keys().map(String::as_str).collect();
    names.sort_unstable();
    names
}

/// A request retried is read again: the same request, two seconds later on
/// both counts.
#[cfg(any(windows, target_os = "linux"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_ac_016_a_retried_request_has_its_own_counts() {
    let pki = common::generate_test_pki("01934abc-def0-7000-89ab-0000000000d2");
    let first = std::sync::atomic::AtomicBool::new(true);
    let responder: common::Responder = std::sync::Arc::new(move |_| {
        first
            .swap(false, std::sync::atomic::Ordering::SeqCst)
            .then_some(503)
    });
    let mock = common::TlsMockServer::start_with_responder(&pki, responder).await;
    let mut fixture = common::secure_fixture(&mock.base_url, &pki);
    fixture.config.heartbeat.interval_seconds = 3600;
    fixture.config.heartbeat.backoff_initial_ms = 2100;
    fixture.config.heartbeat.backoff_max_ms = 2100;
    let ring = std::sync::Arc::new(cg_agent::etw::EventRing::new(16));
    common::enqueue_launches(&ring, 1..=2);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let run = tokio::spawn(cg_agent::run_secure(
        fixture.config,
        fixture.identity,
        cg_agent::Capture::Ring(ring),
        async move {
            let _ = stopped.await;
        },
    ));
    assert!(common::wait_until(Duration::from_secs(15), || mock.attempts().len() >= 2).await);
    stop.send(()).expect("stop");
    run.await.expect("join").expect("a clean stop");

    let attempts = mock.attempts();
    let [failed, retried] = [&attempts[0], &attempts[1]];
    assert_eq!((failed.status, retried.status), (503, 200));
    assert_eq!(
        common::envelope_sequence(&failed.envelope),
        common::envelope_sequence(&retried.envelope),
        "the same request"
    );
    let count = |attempt: &common::MockAttempt, name: &str| {
        attempt.envelope["body"]["host_state"][name]
            .as_u64()
            .unwrap_or_else(|| panic!("no {name} in {}", attempt.envelope["body"]))
    };
    for name in ["windows_seconds", "agent_seconds"] {
        let gone = count(retried, name) - count(failed, name);
        assert!((2..=6).contains(&gone), "{name}: {gone} s later");
    }
}
