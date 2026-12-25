//! SPEC-036 silent_ac_016 (its Amendment 2026-12-25, §1): a suspend makes one
//! request at once, with the batch that waits, a request in flight or not and
//! a retry's wait or not; it holds Windows back at most 1.5 seconds; no event
//! is lost or sent under two sequence numbers; and the member goes with the
//! resume. The events come through the seam of `silence`; the member is
//! Windows', and so is this file.
#![cfg(windows)]

mod common;
mod silence;

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use cg_agent::power::PowerEvent::{Resume, Suspend};
use cg_agent::service::StopCause::Stop;
use cg_agent::StopOutcome;
use serde_json::Value;
use silence::{
    attempts, host_state, leaving, settled, tell, telling, Run, SlowToRead, HELD_AT_MOST,
};

const AGENT_ID: &str = "01934abc-def0-7000-89ab-0000000000d4";

/// A server that answers holds Windows back for its answer alone: less than
/// this, on any machine that runs these tests.
const AN_ANSWER: Duration = Duration::from_millis(1200);

fn says_suspend(envelope: &Value) -> bool {
    leaving(envelope).as_deref() == Some("suspend")
}

/// Every event the server accepted came once, under one sequence number.
fn assert_each_event_once(mock: &common::TlsMockServer, pids: &[u64]) {
    let received = mock.received();
    let sent: Vec<u64> = received.iter().flat_map(common::envelope_pids).collect();
    assert_eq!(sent, pids, "each event once, in order");
    let sequences: Vec<u64> = received.iter().map(common::envelope_sequence).collect();
    let distinct: HashSet<&u64> = sequences.iter().collect();
    assert_eq!(distinct.len(), sequences.len(), "{sequences:?}");
}

/// Events that no trigger made due yet go with the suspend's request, at
/// once; every body until the resume says it, and none after.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_ac_016_a_suspend_sends_the_batch_that_waits() {
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    let run = Run::start(&pki, &mock.base_url, [], |_| {});
    settled(&mock).await;
    common::enqueue_launches(&run.ring, 1..=3);

    let held = tell(&run.power, Suspend).await;
    let answered = mock.received();
    assert!(held < AN_ANSWER, "until its answer: {held:?}");
    let [_, suspend] = &answered[..] else {
        panic!("one request, answered before Windows goes on: {answered:#?}");
    };
    assert_eq!(common::envelope_pids(suspend), [1, 2, 3]);
    assert_eq!(common::envelope_status(suspend), "online");
    assert_eq!(leaving(suspend).as_deref(), Some("suspend"));

    // Windows has not slept yet, and a batch comes due.
    common::enqueue_launches(&run.ring, 4..=5);
    let late = attempts(&mock, 3).await.remove(2);
    assert_eq!(leaving(&late.envelope).as_deref(), Some("suspend"));

    let resumed = tell(&run.power, Resume).await;
    assert!(resumed < Duration::from_millis(200), "{resumed:?}");
    common::enqueue_launches(&run.ring, 6..=6);
    let awake = attempts(&mock, 4).await.remove(3);
    assert_eq!(common::envelope_pids(&awake.envelope), [6]);
    assert!(host_state(&awake.envelope).is_object());
    assert_eq!(leaving(&awake.envelope), None);

    let outcome = run.stopped_by(Stop).await;
    assert_eq!(outcome, StopOutcome::Completed { undelivered: 0 });
    assert_each_event_once(&mock, &[1, 2, 3, 4, 5, 6]);
}

/// With nothing to send, the request goes without events.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_ac_016_a_suspend_with_nothing_to_send_sends_one_request() {
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    let run = Run::start(&pki, &mock.base_url, [], |_| {});
    settled(&mock).await;
    let held = tell(&run.power, Suspend).await;
    assert!(held < AN_ANSWER, "{held:?}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let seen = attempts(&mock, 2).await;
    assert_eq!(seen.len(), 2, "one request, and no more");
    assert!(common::envelope_events(&seen[1].envelope).is_empty());
    assert!(says_suspend(&seen[1].envelope));
    run.stopped_by(Stop).await;
}

/// Before each request the agent reads its host's filters, and that takes a
/// while. The suspend lets go what was under way when it came, and never the
/// request it asked for: one reading, one request, and none again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_ac_016_a_suspend_lets_its_own_request_be() {
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    let host = SlowToRead::new();
    let acts = Arc::clone(&host);
    let run = Run::start_with(&pki, &mock.base_url, [], |_| {}, Some(acts));
    settled(&mock).await;
    let before = host.count();
    let held = tell(&run.power, Suspend).await;
    assert_eq!(run.power.let_go(), 0, "nothing else was under way");
    assert_eq!(host.count() - before, 1, "one reading for one request");
    assert!(held < AN_ANSWER, "{held:?}");
    assert_eq!(mock.attempts().len(), 2);
    assert!(says_suspend(&mock.attempts()[1].envelope));
    run.stopped_by(Stop).await;
}

/// A request in flight, which the server has and does not answer, is let go,
/// and the same one goes at once with the suspend: its number, its events, a
/// nonce of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_ac_016_a_suspend_does_not_wait_for_a_request_in_flight() {
    let pki = common::generate_test_pki(AGENT_ID);
    let responder: common::Responder = Arc::new(|e| {
        (!common::envelope_events(e).is_empty() && !says_suspend(e)).then_some(common::STALL)
    });
    let mock = common::TlsMockServer::start_with_responder(&pki, responder).await;
    // The first request carries the events, and nothing answers it.
    let run = Run::start(&pki, &mock.base_url, 1..=3, |heartbeat| {
        heartbeat.request_timeout_seconds = 30;
    });
    attempts(&mock, 1).await;
    common::enqueue_launches(&run.ring, 4..=5);

    let held = tell(&run.power, Suspend).await;
    assert!(held < AN_ANSWER, "{held:?}");
    let seen = attempts(&mock, 2).await;
    let [in_flight, again] = [&seen[0].envelope, &seen[1].envelope];
    assert_eq!((seen[0].status, seen[1].status), (common::STALL, 200));
    assert_eq!(leaving(in_flight), None);
    assert!(says_suspend(again));
    assert_eq!(common::envelope_status(again), "online");
    assert_eq!(
        common::envelope_sequence(again),
        common::envelope_sequence(in_flight)
    );
    assert_eq!(
        common::envelope_events(again),
        common::envelope_events(in_flight)
    );
    assert_ne!(again["nonce"], in_flight["nonce"]);

    // The rest follows under the next number.
    let next = attempts(&mock, 3).await.remove(2);
    assert_eq!(common::envelope_pids(&next.envelope), [4, 5]);
    run.stopped_by(Stop).await;
    assert_each_event_once(&mock, &[1, 2, 3, 4, 5]);
}

/// A request that failed waits a minute for its retry; the suspend does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_ac_016_a_suspend_does_not_wait_for_a_retry() {
    let pki = common::generate_test_pki(AGENT_ID);
    let responder: common::Responder = Arc::new(|e| (!says_suspend(e)).then_some(503));
    let mock = common::TlsMockServer::start_with_responder(&pki, responder).await;
    let run = Run::start(&pki, &mock.base_url, 1..=3, |heartbeat| {
        heartbeat.backoff_initial_ms = 60_000;
        heartbeat.backoff_max_ms = 60_000;
    });
    attempts(&mock, 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    let held = tell(&run.power, Suspend).await;
    assert!(held < AN_ANSWER, "{held:?}");
    let seen = attempts(&mock, 2).await;
    assert_eq!((seen[0].status, seen[1].status), (503, 200));
    assert_eq!(
        common::envelope_sequence(&seen[1].envelope),
        common::envelope_sequence(&seen[0].envelope)
    );
    assert_eq!(common::envelope_pids(&seen[1].envelope), [1, 2, 3]);
    assert!(says_suspend(&seen[1].envelope));
    // The final request is answered 503, which loses nothing: no event is
    // left.
    let outcome = run.stopped_by(Stop).await;
    assert_eq!(outcome, StopOutcome::Completed { undelivered: 0 });
    assert_each_event_once(&mock, &[1, 2, 3]);
}

/// A server that answers nothing holds Windows back 1.5 seconds at most, and
/// once is not enough to say so: each suspend has its own request and its
/// own time. The batch is delivered when the computer is back, under the
/// number it had.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_ac_016_a_server_that_stalls_holds_windows_back_no_longer() {
    let pki = common::generate_test_pki(AGENT_ID);
    let answers = Arc::new(AtomicBool::new(true));
    let gate = Arc::clone(&answers);
    let responder: common::Responder =
        Arc::new(move |_| (!gate.load(Ordering::SeqCst)).then_some(common::STALL));
    let mock = common::TlsMockServer::start_with_responder(&pki, responder).await;
    let run = Run::start(&pki, &mock.base_url, [], |heartbeat| {
        heartbeat.request_timeout_seconds = 4;
    });
    settled(&mock).await;
    answers.store(false, Ordering::SeqCst);
    common::enqueue_launches(&run.ring, 1..=3);

    for round in 0..2 {
        let since = Instant::now();
        let held = tell(&run.power, Suspend).await;
        assert!(
            held >= Duration::from_millis(1300) && held < HELD_AT_MOST,
            "round {round}: {held:?}"
        );
        let asked = attempts(&mock, 2 + round).await.remove(1 + round);
        assert!(asked.at - since < Duration::from_secs(1), "at once");
        assert!(says_suspend(&asked.envelope));
        assert_eq!(common::envelope_pids(&asked.envelope), [1, 2, 3]);
        assert_eq!(common::envelope_sequence(&asked.envelope), 2);
    }

    tell(&run.power, Resume).await;
    answers.store(true, Ordering::SeqCst);
    let delivered = attempts(&mock, 4).await.remove(3);
    assert_eq!(delivered.status, 200);
    assert_eq!(common::envelope_sequence(&delivered.envelope), 2);
    assert_eq!(leaving(&delivered.envelope), None, "read afresh");
    run.stopped_by(Stop).await;
    assert_each_event_once(&mock, &[1, 2, 3]);
}

/// A request that fails ends the wait, whatever its retry waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_ac_016_a_request_that_fails_ends_the_wait() {
    let pki = common::generate_test_pki(AGENT_ID);
    let responder: common::Responder = Arc::new(|e| says_suspend(e).then_some(503));
    let mock = common::TlsMockServer::start_with_responder(&pki, responder).await;
    let run = Run::start(&pki, &mock.base_url, [], |heartbeat| {
        heartbeat.backoff_initial_ms = 60_000;
        heartbeat.backoff_max_ms = 60_000;
    });
    settled(&mock).await;
    let held = tell(&run.power, Suspend).await;
    assert_eq!(attempts(&mock, 2).await[1].status, 503);
    assert!(held < AN_ANSWER, "{held:?}");
    run.stopped_by(Stop).await;
}

/// A resume ends the wait of a suspend whose request no one answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_ac_016_a_resume_ends_the_wait() {
    let pki = common::generate_test_pki(AGENT_ID);
    let responder: common::Responder = Arc::new(|e| says_suspend(e).then_some(common::STALL));
    let mock = common::TlsMockServer::start_with_responder(&pki, responder).await;
    // The request outlives the handler's own time, so the resume ends it.
    let run = Run::start(&pki, &mock.base_url, [], |heartbeat| {
        heartbeat.request_timeout_seconds = 3;
    });
    settled(&mock).await;
    let handler = telling(&run.power, Suspend);
    attempts(&mock, 2).await;
    assert!(!handler.is_finished(), "it waits for the answer");
    tell(&run.power, Resume).await;
    let held = tokio::task::spawn_blocking(move || handler.join().expect("the handler"))
        .await
        .expect("join");
    assert!(held < AN_ANSWER, "{held:?}");
    // The attempt that said it times out, and its retry no longer does.
    let retried = attempts(&mock, 3).await.remove(2);
    assert_eq!(retried.status, 200);
    assert_eq!(leaving(&retried.envelope), None);
    run.stopped_by(Stop).await;
}
