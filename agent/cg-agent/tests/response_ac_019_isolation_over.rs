//! SPEC-037 response_ac_019 (its Amendment 2026-12-29): while a request waits
//! for its retry, the end of the host's isolation makes it due at once,
//! whichever end it is, once for each, and the backoff starts again. Nothing
//! else cuts the wait short, and a stop in it is the stop it was.
//!
//! The loop runs in real time against the TLS mock, its retries a minute
//! apart, so a request that comes sooner did not wait. What the channel says,
//! and when, is read under a paused clock.

mod common;
mod response;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cg_agent::config::HeartbeatConfig;
use cg_agent::errors::AgentError;
use cg_agent::etw::EventRing;
use cg_agent::response::{Acts, Channel, Filters, Guard, IsolationState, Outcome, Setup};
use cg_agent::{Capture, SecureOptions, StopOutcome};
use response::{command_results, command_state, Call, Host, Touch, AGENT_ID};
use serde_json::Value;

/// Far more than anything here takes, and far less than [`A_MINUTE`].
const BOUND: Duration = Duration::from_secs(20);
const A_MINUTE: Duration = Duration::from_secs(60);
/// How often the filters are read again while a retry waits.
const READ_AGAIN: Duration = Duration::from_secs(5);

/// The events of the request that waits: with them it is tried until it is
/// delivered.
const PIDS: [u64; 3] = [1, 2, 3];

/// What the server answers the request of a number, from 1: a status, `None`
/// for its own `200`, and the orders in it.
type Plan = Arc<dyn Fn(usize) -> (Option<u16>, Vec<Value>) + Send + Sync>;

struct Run {
    mock: Arc<common::TlsMockServer>,
    host: Arc<Host>,
    ring: Arc<EventRing>,
    stop: tokio::sync::oneshot::Sender<()>,
    run: tokio::task::JoinHandle<Result<StopOutcome, AgentError>>,
    _anchor: tempfile::NamedTempFile,
}

impl Run {
    /// An agent whose first request is answered as `plan` says, with
    /// [`PIDS`]' events there for the next one, and whose isolation waits
    /// `first_answer` for its answer.
    async fn start(
        first_answer: Duration,
        plan: Plan,
        tune: impl FnOnce(&mut HeartbeatConfig),
    ) -> Self {
        let pki = common::generate_test_pki(AGENT_ID);
        let ring = Arc::new(EventRing::new(1024));
        let orders = Arc::new(Mutex::new(Vec::new()));
        let responder: common::Responder = {
            let (asked, ring) = (AtomicUsize::new(0), Arc::clone(&ring));
            let orders = Arc::clone(&orders);
            Arc::new(move |_| {
                let nth = asked.fetch_add(1, Ordering::SeqCst) + 1;
                if nth == 1 {
                    common::enqueue_launches(&ring, PIDS.map(|pid| pid as u32));
                }
                let (status, given) = plan(nth);
                *orders.lock().unwrap() = given;
                status
            })
        };
        let mock = common::TlsMockServer::start_with_responder(&pki, responder).await;
        mock.set_answer_body(Arc::new(move |_, _| {
            let orders = std::mem::take(&mut *orders.lock().unwrap());
            (!orders.is_empty()).then(|| response::answer(&orders))
        }));
        let common::SecureFixture {
            mut config,
            identity,
            trust_anchor,
        } = common::secure_fixture(&mock.base_url, &pki);
        // After the first tick a request is one that something made due.
        config.heartbeat.interval_seconds = 3600;
        config.heartbeat.request_timeout_seconds = 1;
        config.heartbeat.backoff_initial_ms = A_MINUTE.as_millis() as u64;
        config.heartbeat.backoff_max_ms = A_MINUTE.as_millis() as u64;
        tune(&mut config.heartbeat);
        let host = Host::new();
        let acts = Arc::clone(&host) as Arc<dyn Acts>;
        let setup = Setup::service(response::pinned(None), acts).with_first_answer(first_answer);
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let run = tokio::spawn(cg_agent::run_secure_with(
            config,
            identity,
            Capture::Ring(Arc::clone(&ring)),
            async move {
                let _ = stopped.await;
                Some(Duration::from_secs(10)).into()
            },
            SecureOptions {
                sets: None,
                response: setup,
                power: Arc::default(),
            },
        ));
        Run {
            mock: Arc::new(mock),
            host,
            ring,
            stop,
            run,
            _anchor: trust_anchor,
        }
    }

    /// The requests seen, once they are `count`.
    async fn attempts(&self, count: usize) -> Vec<common::MockAttempt> {
        let there = common::wait_until(BOUND, || self.mock.attempts().len() >= count).await;
        let attempts = self.mock.attempts();
        assert!(there, "{count} requests, not {}", attempts.len());
        attempts
    }

    /// No request comes in `time`: they stay `count`.
    async fn no_more(&self, count: usize, time: Duration) {
        tokio::time::sleep(time).await;
        assert_eq!(self.mock.attempts().len(), count, "one, and no more");
    }

    async fn stopped(self) -> StopOutcome {
        self.stop.send(()).expect("the agent runs");
        tokio::time::timeout(BOUND, self.run)
            .await
            .expect("the stop ends")
            .expect("join")
            .expect("a stop outcome")
    }
}

/// The first request is answered with an isolation, and each one after it
/// with `status`, the second with `orders` too.
fn isolated_then(status: u16, orders: Vec<Value>) -> Plan {
    let isolate = response::order(1, "isolate");
    Arc::new(move |nth| match nth {
        1 => (None, vec![isolate.clone()]),
        2 => (Some(status), orders.clone()),
        _ => (Some(status), Vec::new()),
    })
}

fn isolation(attempt: &common::MockAttempt) -> String {
    let state = command_state(&attempt.envelope);
    state["isolation"].as_str().expect("a state").to_string()
}

/// The outcomes a request reports, with their details.
fn outcomes(attempt: &common::MockAttempt) -> Vec<(String, Value)> {
    command_results(&attempt.envelope)
        .iter()
        .map(|r| {
            (
                r["outcome"].as_str().unwrap().to_string(),
                r["detail"].clone(),
            )
        })
        .collect()
}

/// `again` is the retry of `first`: its number and its events, in a new
/// envelope.
fn assert_the_same_request(first: &common::MockAttempt, again: &common::MockAttempt) {
    let [first, again] = [&first.envelope, &again.envelope];
    assert_eq!(common::envelope_pids(first), PIDS);
    assert_eq!(common::envelope_pids(again), PIDS);
    assert_eq!(
        common::envelope_sequence(first),
        common::envelope_sequence(again)
    );
    assert_ne!(first["nonce"], again["nonce"]);
}

/// Nothing answers under the isolation, and the agent undoes it while the
/// request that found no answer waits a minute for its retry. That one fails
/// too, and no other follows it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_019_an_undo_sends_the_request_that_waits() {
    let plan = isolated_then(common::STALL, Vec::new());
    let run = Run::start(Duration::from_secs(4), plan, |_| {}).await;
    let waits = run.attempts(2).await.remove(1);
    assert_eq!(isolation(&waits), "isolated");
    let told = run.attempts(3).await.remove(2);
    let after = told.at.duration_since(waits.at);
    assert!(
        after >= Duration::from_secs(3) && after < Duration::from_secs(7),
        "at once, when the 4 seconds of the first answer are over: {after:?}"
    );
    assert_eq!(isolation(&told), "undone");
    let unreachable = ("failed".to_string(), "server_unreachable".into());
    assert_eq!(outcomes(&told), [unreachable]);
    assert_the_same_request(&waits, &told);
    run.no_more(3, Duration::from_secs(4)).await;
    run.stopped().await;
}

/// The same with the request still on its way when the isolation is undone: it
/// has its time to be answered, and when it fails no wait follows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_019_an_end_during_a_request_cuts_the_wait_after_it() {
    let plan = isolated_then(common::STALL, Vec::new());
    let run = Run::start(Duration::from_secs(2), plan, |heartbeat| {
        heartbeat.request_timeout_seconds = 4;
    })
    .await;
    let waits = run.attempts(2).await.remove(1);
    let told = run.attempts(3).await.remove(2);
    let after = told.at.duration_since(waits.at);
    assert!(
        after >= Duration::from_secs(3) && after < Duration::from_secs(7),
        "when its own 4 seconds are over: {after:?}"
    );
    assert_eq!(isolation(&told), "undone");
    assert_the_same_request(&waits, &told);
    run.no_more(3, Duration::from_secs(6)).await;
    run.stopped().await;
}

/// A `503` carries the release, which ends while its request waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_019_a_release_sends_the_request_that_waits() {
    let plan = isolated_then(503, vec![response::order(2, "release")]);
    let run = Run::start(BOUND, plan, |_| {}).await;
    run.host.release_in(Duration::from_secs(1));
    let waits = run.attempts(2).await.remove(1);
    let told = run.attempts(3).await.remove(2);
    let after = told.at.duration_since(waits.at);
    assert!(
        after >= Duration::from_secs(1) && after < Duration::from_secs(4),
        "at once, when the filters are gone: {after:?}"
    );
    assert_eq!(isolation(&told), "none");
    let done = || ("done".to_string(), Value::Null);
    assert_eq!(outcomes(&told), [done(), done()], "both orders'");
    assert_the_same_request(&waits, &told);
    run.no_more(3, Duration::from_secs(4)).await;
    run.stopped().await;
}

/// The filters of a release are gone at 3 seconds, and WSL's part, slowed by
/// `slow`, ends after the request's wait has looked again, at 5: the request
/// goes when the order has its report, `outcome`, and not before.
async fn a_release_goes_with_its_report(
    slow: impl FnOnce(&Host),
    from: Duration,
    outcome: (&str, Value),
) {
    let plan = isolated_then(503, vec![response::order(2, "release")]);
    let run = Run::start(BOUND, plan, |_| {}).await;
    run.host.release_in(Duration::from_secs(3));
    let waits = run.attempts(2).await.remove(1);
    slow(&run.host);
    let told = run.attempts(3).await.remove(2);
    let after = told.at.duration_since(waits.at);
    assert_eq!(isolation(&told), "none");
    let isolated = ("done".to_string(), Value::Null);
    let released = (outcome.0.to_string(), outcome.1);
    assert_eq!(outcomes(&told), [isolated, released], "after {after:?}");
    assert!(
        after >= from && after < from + Duration::from_secs(3),
        "{after:?}"
    );
    assert_the_same_request(&waits, &told);
    run.no_more(3, Duration::from_secs(2)).await;
    run.host.wsl.hang(&[]);
    run.stopped().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_019_a_release_waits_for_wsl_and_its_report() {
    let slow = |host: &Host| {
        host.wsl.on_touch(|touch| {
            if touch == Touch::Forget {
                std::thread::sleep(Duration::from_secs(3));
            }
        });
    };
    a_release_goes_with_its_report(slow, Duration::from_secs(6), ("done", Value::Null)).await;
}

/// WSL's part has its 5 seconds, and then the order failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_019_a_release_whose_wsl_hangs_goes_with_its_failure() {
    let slow = |host: &Host| host.wsl.hang(&[Touch::Forget]);
    let failed = ("failed", "windows_error".into());
    a_release_goes_with_its_report(slow, Duration::from_secs(8), failed).await;
}

/// A local release tells the agent nothing: the agent reads the filters while
/// the request waits, and sends it once it sees them gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_019_a_local_release_sends_the_request_that_waits() {
    let run = Run::start(BOUND, isolated_then(503, Vec::new()), |_| {}).await;
    let waits = run.attempts(2).await.remove(1);
    tokio::time::sleep(Duration::from_millis(500)).await;
    run.host.set_filters(Filters::None);
    let released = Instant::now();
    let told = run.attempts(3).await.remove(2);
    let late = told.at.duration_since(released);
    assert!(late < READ_AGAIN + Duration::from_secs(2), "{late:?}");
    assert_eq!(isolation(&told), "released_locally");
    let isolated = ("done".to_string(), Value::Null);
    assert_eq!(outcomes(&told), [isolated], "of the order that isolated it");
    assert_the_same_request(&waits, &told);
    run.no_more(3, READ_AGAIN + Duration::from_secs(2)).await;
    assert_eq!(run.host.calls().len(), 1, "it puts nothing back");
    run.stopped().await;
}

/// The request sent for the end fails, and waits what the first retry does,
/// not what the last one did; and the next one waits its minute again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_019_the_backoff_starts_again() {
    let run = Run::start(BOUND, isolated_then(503, Vec::new()), |heartbeat| {
        heartbeat.backoff_initial_ms = 1500;
        heartbeat.backoff_factor = 40.0;
    })
    .await;
    run.attempts(3).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    run.host.set_filters(Filters::None);
    let seen = run.attempts(5).await;
    assert_eq!(isolation(&seen[3]), "released_locally");
    for (earlier, later) in [(1, 2), (3, 4)] {
        let waited = seen[later].at.duration_since(seen[earlier].at);
        assert!(
            waited >= Duration::from_millis(1400) && waited < Duration::from_secs(4),
            "from request {earlier} to {later}: {waited:?}"
        );
    }
    run.no_more(5, Duration::from_secs(3)).await;
    run.stopped().await;
}

/// The reading before an attempt finds the end, and the attempt tells of it:
/// when it fails, the backoff's first wait follows, neither none nor the
/// minute that was next.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_019_an_end_the_attempt_itself_found_cuts_no_wait() {
    let run = Run::start(BOUND, isolated_then(503, Vec::new()), |heartbeat| {
        heartbeat.backoff_initial_ms = 1500;
        heartbeat.backoff_factor = 40.0;
    })
    .await;
    run.attempts(2).await;
    // Before the retry, and long before the wait looks again.
    run.host.set_filters(Filters::None);
    let seen = run.attempts(4).await;
    assert_eq!(isolation(&seen[1]), "isolated");
    assert_eq!(isolation(&seen[2]), "released_locally");
    for (earlier, later) in [(1, 2), (2, 3)] {
        let waited = seen[later].at.duration_since(seen[earlier].at);
        assert!(
            waited >= Duration::from_millis(1400) && waited < Duration::from_secs(4),
            "from request {earlier} to {later}: {waited:?}"
        );
    }
    run.no_more(4, Duration::from_secs(3)).await;
    run.stopped().await;
}

/// The request sent for the end is an attempt like any other: refused, it is
/// one of those after which the batch is dropped, and the next one follows
/// under the next number.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_019_the_attempt_counts_toward_the_drop() {
    let plan = isolated_then(400, vec![response::order(2, "release")]);
    let run = Run::start(BOUND, plan, |heartbeat| heartbeat.max_retries = 2).await;
    // Its request waits by the time it ends.
    run.host.release_in(Duration::from_millis(500));
    let seen = run.attempts(3).await;
    assert_the_same_request(&seen[1], &seen[2]);
    assert!(common::wait_until(BOUND, || run.ring.events_dropped_total() == 3).await);
    run.no_more(3, Duration::from_secs(1)).await;
    common::enqueue_launches(&run.ring, 4..=4);
    let next = run.attempts(4).await.remove(3);
    assert_eq!(common::envelope_pids(&next.envelope), [4]);
    assert_eq!(
        common::envelope_sequence(&next.envelope),
        common::envelope_sequence(&seen[2].envelope) + 1
    );
    run.stopped().await;
}

/// A report that comes due, and a filter that goes missing, are no end: the
/// request waits as it did.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_019_nothing_else_cuts_the_wait_short() {
    let plan = isolated_then(503, vec![response::kill(2, 100)]);
    let run = Run::start(BOUND, plan, |_| {}).await;
    run.attempts(2).await;
    assert!(common::wait_until(BOUND, || run.host.calls().len() == 2).await);
    assert!(matches!(run.host.calls()[1], Call::Kill(_)));
    run.host.set_filters(Filters::Partial);
    run.no_more(2, READ_AGAIN + Duration::from_secs(2)).await;
    run.stopped().await;
}

/// A stop while an isolated host's request waits: the final request goes at
/// once, with that request's number and events.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_019_a_stop_in_the_wait_sends_the_final_request() {
    let isolate = response::order(1, "isolate");
    let plan: Plan = Arc::new(move |nth| match nth {
        1 => (None, vec![isolate.clone()]),
        2 => (Some(503), Vec::new()),
        _ => (None, Vec::new()),
    });
    let run = Run::start(BOUND, plan, |_| {}).await;
    let waits = run.attempts(2).await.remove(1);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (mock, host) = (Arc::clone(&run.mock), Arc::clone(&run.host));
    let since = Instant::now();
    assert_eq!(
        run.stopped().await,
        StopOutcome::Completed { undelivered: 0 }
    );
    assert!(since.elapsed() < Duration::from_secs(5), "at once");
    assert_eq!(mock.attempts().len(), 3);
    let last = mock.attempts().remove(2);
    assert_eq!(common::envelope_status(&last.envelope), "going_offline");
    assert_the_same_request(&waits, &last);
    assert_eq!(host.filters(), Filters::Whole, "and it stays isolated");
}

// The channel, under a paused clock: it moves only when nothing is left to
// do, so what came with no time gone did not wait for any.

/// What ends an isolation.
type End<'a> = &'a dyn Fn(&Arc<Channel>);

/// An isolated host's channel. The worker's thread has a clock of its own.
fn isolated(host: &Arc<Host>, first_answer: Duration) -> (Arc<Channel>, Guard) {
    let setup = response::setup(None, host).with_first_answer(first_answer);
    let (channel, guard) = response::start(setup);
    let done = response::obeyed(&channel, response::order(1, "isolate"));
    assert_eq!(done.outcome, Outcome::Done);
    assert_eq!(channel.isolations_over(), 0);
    (channel, guard)
}

/// How long the channel took to say that an isolation ended after `seen` had,
/// and the count then; `None` when it said nothing in a minute.
async fn said(channel: &Arc<Channel>, seen: u64) -> Option<(Duration, u64)> {
    let since = tokio::time::Instant::now();
    tokio::select! {
        biased;
        over = channel.isolation_over(seen) => Some((since.elapsed(), over)),
        () = tokio::time::sleep(A_MINUTE) => None,
    }
}

/// [`said`] by a wait that had begun when `end` happens.
async fn said_of(channel: &Arc<Channel>, end: impl FnOnce()) -> Option<(Duration, u64)> {
    let waits = tokio::spawn({
        let channel = Arc::clone(channel);
        async move { said(&channel, 0).await }
    });
    tokio::task::yield_now().await;
    assert!(!waits.is_finished(), "nothing ended yet");
    // Blocks this thread, and with it the paused clock; the worker tells of
    // what it did just after it can be seen.
    end();
    std::thread::sleep(Duration::from_millis(50));
    waits.await.expect("join")
}

#[tokio::test(start_paused = true)]
async fn response_ac_019_an_undo_and_a_release_end_the_wait_at_once() {
    let undone = |channel: &Arc<Channel>| {
        assert!(response::eventually(BOUND, || {
            channel.body().0.isolation == IsolationState::Undone
        }));
    };
    let released = |channel: &Arc<Channel>| {
        let done = response::obeyed(channel, response::order(2, "release"));
        assert_eq!(done.outcome, Outcome::Done);
    };
    let ends: [(Duration, End); 2] = [(Duration::from_secs(1), &undone), (BOUND, &released)];
    for (first_answer, end) in ends {
        let host = Host::new();
        let (channel, _guard) = isolated(&host, first_answer);
        let heard = said_of(&channel, || end(&channel)).await;
        assert_eq!(heard, Some((Duration::ZERO, 1)));
        // One end is said once.
        assert_eq!(said(&channel, 1).await, None);
    }
}

#[tokio::test(start_paused = true)]
async fn response_ac_019_a_local_release_ends_the_wait_once_it_is_seen() {
    let host = Host::new();
    let (channel, _guard) = isolated(&host, BOUND);
    let heard = said_of(&channel, || host.set_filters(Filters::None)).await;
    let (after, over) = heard.expect("it is seen");
    assert!(after <= READ_AGAIN + Duration::from_millis(10), "{after:?}");
    assert_eq!(over, 1);
    assert!(channel.report_due(), "a request is due for it");
    assert_eq!(channel.body().0.isolation, IsolationState::ReleasedLocally);
    assert_eq!(said(&channel, 1).await, None);
}

/// A release is over when its report can be sent, and counts once: the
/// readings after it find no filters, as it left them.
#[test]
fn response_ac_019_a_release_is_over_with_its_report() {
    let host = Host::new();
    let (channel, _guard) = isolated(&host, BOUND);
    host.wsl.hang(&[Touch::Forget]);
    channel.offer(response::answer(&[response::order(2, "release")]).as_bytes());
    let state = || channel.body().0.isolation;
    assert!(response::eventually(BOUND, || state() == IsolationState::None));
    assert_eq!(response::results(&channel), [], "WSL's part is not over");
    assert_eq!(channel.isolations_over(), 0, "so neither is the release");
    host.wsl.hang(&[]);
    let done = response::wait_results(&channel, 1);
    assert_eq!(done[0].outcome, Outcome::Done);
    assert_eq!(channel.isolations_over(), 1);
    response::before_a_post(&channel);
    assert_eq!(state(), IsolationState::None);
    assert_eq!(channel.isolations_over(), 1, "and only once");
}

/// Several ends that came with no request between them are one answer.
#[tokio::test(start_paused = true)]
async fn response_ac_019_an_isolation_that_flaps_is_said_once() {
    let host = Host::new();
    let (channel, _guard) = isolated(&host, BOUND);
    for sequence in [2, 4, 6] {
        response::obeyed(&channel, response::order(sequence, "release"));
        response::obeyed(&channel, response::order(sequence + 1, "isolate"));
    }
    assert_eq!(said(&channel, 0).await, Some((Duration::ZERO, 3)));
    assert_eq!(said(&channel, 3).await, None);
}

/// What is no end: filters that go missing or cannot be read, an order's
/// report, a release of a host that is not isolated. Nor is the host of an
/// agent that isolated nothing read again while a request waits.
#[tokio::test(start_paused = true)]
async fn response_ac_019_what_is_no_end_says_nothing() {
    let host = Host::new();
    let (channel, _guard) = isolated(&host, BOUND);
    for filters in [Filters::Partial, Filters::Unknown, Filters::Whole] {
        host.set_filters(filters);
        assert_eq!(said(&channel, 0).await, None, "{filters:?}");
    }
    response::obeyed(&channel, response::kill(2, 100));
    assert_eq!(said(&channel, 0).await, None, "a report");

    let host = Host::new();
    let (channel, _guard) = response::start(response::setup(None, &host));
    let already = response::obeyed(&channel, response::order(1, "release"));
    assert_eq!(already.outcome, Outcome::Already);
    let read = host.wsl.touches();
    assert_eq!(said(&channel, 0).await, None, "nothing was isolated");
    assert_eq!(host.wsl.touches(), read, "and its host is left alone");
}
