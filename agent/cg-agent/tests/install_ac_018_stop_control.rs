//! SPEC-024 install_ac_018 (its Amendments 2026-12-24 and 2026-12-25): the
//! service's log names the control that stopped it, on the code between the
//! control handler and the work it ends. The real `STOP` is in
//! `install_ac_007_service.rs`. The log takes a global subscriber, so this
//! binary holds this one test, which reads each stop's lines apart.

mod agent_log;
mod common;

use std::sync::Arc;
use std::time::Duration;

use cg_agent::etw::EventRing;
use cg_agent::service::{self, StopCause, STOP_DEADLINE};
use cg_agent::{Capture, StopOutcome};
use serde_json::Value;
use tokio::sync::watch;

const AGENT_ID: &str = "01934abc-def0-7000-89ab-0000000000c2";
const REQUESTED: &str = "service stop requested";
const RECEIVED: &str = "shutdown signal received";

/// The captured lines, and the capture emptied for the next stop.
fn taken(log: &agent_log::LogBuffer) -> Vec<Value> {
    let bytes = std::mem::take(&mut *log.0.lock().unwrap());
    String::from_utf8_lossy(&bytes)
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

/// Where the lines with `message` are.
fn places(lines: &[Value], message: &str) -> Vec<usize> {
    lines
        .iter()
        .enumerate()
        .filter(|(_, line)| {
            line.pointer("/fields/message").and_then(Value::as_str) == Some(message)
        })
        .map(|(place, _)| place)
        .collect()
}

/// Stop a secure run for each of `causes`, in order; what it logged.
async fn a_stopped_run(
    log: &agent_log::LogBuffer,
    pki: &common::TlsTestPki,
    causes: &[StopCause],
) -> Vec<Value> {
    let mock = common::TlsMockServer::start(pki, common::TlsMockMode::Normal).await;
    let mut fixture = common::secure_fixture(&mock.base_url, pki);
    fixture.config.heartbeat.interval_seconds = 3600;
    taken(log);
    let (stop, stopped) = watch::channel(None);
    let run = tokio::spawn(cg_agent::run_secure_within(
        fixture.config,
        fixture.identity,
        Capture::Ring(Arc::new(EventRing::new(16))),
        service::stop_requested(stopped),
        Some(STOP_DEADLINE),
        None,
    ));
    assert!(
        common::wait_until(Duration::from_secs(10), || {
            agent_log::heartbeat_answered(log, 1)
        })
        .await,
        "the first heartbeat's answer accepted"
    );
    for cause in causes {
        service::request_stop(&stop, *cause);
    }
    let outcome = tokio::time::timeout(Duration::from_secs(20), run)
        .await
        .expect("the stop ends")
        .expect("join")
        .expect("a stop outcome");
    assert_eq!(outcome, StopOutcome::Completed { undelivered: 0 });
    taken(log)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn install_ac_018_the_log_names_the_control_that_stopped_the_service() {
    let log = agent_log::capture_agent_log();
    let pki = common::generate_test_pki(AGENT_ID);

    // The control, once, before the stop's own lines; the first of two.
    for (causes, control) in [
        (&[StopCause::Stop][..], "stop"),
        (&[StopCause::Shutdown][..], "shutdown"),
        (&[StopCause::Preshutdown][..], "preshutdown"),
        (&[StopCause::Stop, StopCause::Shutdown][..], "stop"),
        (&[StopCause::Shutdown, StopCause::Stop][..], "shutdown"),
        (
            &[StopCause::Preshutdown, StopCause::Shutdown][..],
            "preshutdown",
        ),
        (&[StopCause::Stop, StopCause::LogFailure][..], "stop"),
    ] {
        let lines = a_stopped_run(&log, &pki, causes).await;
        let requested = places(&lines, REQUESTED);
        let [requested] = requested[..] else {
            panic!("{causes:?}: one line {REQUESTED:?}: {lines:#?}");
        };
        assert_eq!(lines[requested]["level"], "INFO", "{causes:?}");
        assert_eq!(
            lines[requested]["fields"]["control"], control,
            "{causes:?}: {lines:#?}"
        );
        assert!(
            matches!(places(&lines, RECEIVED)[..], [received] if requested < received),
            "{causes:?}: before {RECEIVED:?}: {lines:#?}"
        );
    }

    // A stop the file log's failure began, a control after it or not.
    for causes in [
        &[StopCause::LogFailure][..],
        &[StopCause::LogFailure, StopCause::Stop][..],
    ] {
        let lines = a_stopped_run(&log, &pki, causes).await;
        assert!(
            places(&lines, REQUESTED).is_empty(),
            "{causes:?}: {lines:#?}"
        );
        assert_eq!(places(&lines, RECEIVED).len(), 1, "{causes:?}");
    }

    // A stop during the enrollment, which has no line of the run's.
    let mock = common::TlsEnrollMock::start(&pki, common::TlsMockMode::Normal).await;
    mock.set_enroll_default(503);
    let mut fixture = common::enrollment_fixture(&mock.base_url, "tok-install-ac-018", &pki);
    let enrollment = fixture.config.enrollment.as_mut().expect("[enrollment]");
    enrollment.max_retries = 1;
    taken(&log);
    let (stop, stopped) = watch::channel(None);
    let stopper = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(1)).await;
        service::request_stop(&stop, StopCause::Shutdown);
        // Until the rounds have ended.
        stop.closed().await;
    });
    let outcome = {
        let stopped = std::pin::pin!(service::stop_requested(stopped));
        service::ensure_identity_until_stopped(
            &fixture.config,
            &fixture.config_path,
            Duration::from_secs(60),
            stopped,
        )
        .await
    };
    assert!(outcome.is_none(), "stopped");
    stopper.await.expect("the stopper");
    let lines = taken(&log);
    let requested = places(&lines, REQUESTED);
    assert_eq!(requested.len(), 1, "one line {REQUESTED:?}: {lines:#?}");
    assert_eq!(lines[requested[0]]["fields"]["control"], "shutdown");
    assert!(places(&lines, RECEIVED).is_empty(), "{lines:#?}");
}
