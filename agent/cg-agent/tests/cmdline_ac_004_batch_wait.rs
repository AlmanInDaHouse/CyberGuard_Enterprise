//! SPEC-021 cmdline_ac_004 — a Launch's wait for its kernel record, and the
//! order of the events (§Operational §3 and §4).
//!
//! The agent's delivery loop against the TLS mock, over a ring whose clock the
//! test moves; the heartbeat ticks and the stop are in real time. No ETW.

mod common;
mod kernel_join;
mod logon_records;
mod response;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use cg_agent::delivery::{MAX_BATCH_EVENTS, MAX_BATCH_LATENCY};
use cg_agent::etw::{Direction, NetworkEvent, JOIN_BOUND};
use cg_agent::power::{Power, PowerEvent};
use cg_agent::response::{Acts, Setup};
use cg_agent::{Capture, SecureOptions, StopOutcome};
use kernel_join::Fed;
use serde_json::{json, Value};

const SID: &str = "S-1-5-21-1-2-3-1001";

/// An interval no test reaches: a request after the first is one the test
/// made due.
const NO_TICK: u64 = 3600;

/// Long enough for the loop, which looks every 100 ms, to send what is due.
const A_WHILE: Duration = Duration::from_millis(400);

/// The PID of the Launch that waits.
const WAITING: u32 = 70_000;

struct Agent {
    fed: Fed,
    mock: common::TlsMockServer,
    power: Arc<Power>,
    stop: tokio::sync::oneshot::Sender<()>,
    run: tokio::task::JoinHandle<Result<StopOutcome, cg_agent::errors::AgentError>>,
    _anchor: tempfile::NamedTempFile,
}

impl Agent {
    /// An agent whose first heartbeat, without events, was answered.
    async fn started(interval_seconds: u64) -> Self {
        let agent =
            Self::starting(interval_seconds, Fed::new(65536), Arc::new(|_| None), None).await;
        agent.attempts(1).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        agent
    }

    async fn starting(
        interval_seconds: u64,
        fed: Fed,
        responder: common::Responder,
        orders: Option<(Vec<Value>, Arc<dyn Acts>)>,
    ) -> Self {
        let pki = common::generate_test_pki(response::AGENT_ID);
        let mock = common::TlsMockServer::start_with_responder(&pki, responder).await;
        let common::SecureFixture {
            mut config,
            identity,
            trust_anchor,
        } = common::secure_fixture(&mock.base_url, &pki);
        config.heartbeat.interval_seconds = interval_seconds;
        let channel = match orders {
            Some((orders, acts)) => {
                let body = response::answer(&orders);
                mock.set_answer_body(Arc::new(move |_, _| Some(body.clone())));
                Setup::service(response::pinned(None), acts)
            }
            None => Setup::console(&config),
        };
        let power = Arc::new(Power::default());
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let run = tokio::spawn(cg_agent::run_secure_with(
            config,
            identity,
            Capture::Ring(Arc::clone(&fed.ring)),
            async move {
                let _ = stopped.await;
                Some(Duration::from_secs(8)).into()
            },
            SecureOptions {
                sets: None,
                response: channel,
                power: Arc::clone(&power),
            },
        ));
        Agent {
            fed,
            mock,
            power,
            stop,
            run,
            _anchor: trust_anchor,
        }
    }

    /// Wait for the `count`th request, and give them all.
    async fn attempts(&self, count: usize) -> Vec<Value> {
        let seen = || self.mock.attempts().len() >= count;
        assert!(
            common::wait_until(Duration::from_secs(10), seen).await,
            "{count} requests; the server has seen {}",
            self.mock.attempts().len()
        );
        self.mock
            .attempts()
            .into_iter()
            .map(|attempt| attempt.envelope)
            .collect()
    }

    /// Nothing leaves for a while: the server has still seen `count`.
    async fn nothing_leaves(&self, count: usize, why: &str) {
        tokio::time::sleep(A_WHILE).await;
        assert_eq!(self.mock.attempts().len(), count, "{why}");
    }

    async fn stopped(self) -> (StopOutcome, Vec<Value>) {
        self.stop.send(()).expect("stop");
        let outcome = tokio::time::timeout(Duration::from_secs(20), self.run)
            .await
            .expect("the stop ends")
            .expect("join")
            .expect("a stop outcome");
        let seen = self.mock.attempts();
        (outcome, seen.into_iter().map(|a| a.envelope).collect())
    }

    /// Events of the other classes and Launches with nothing to wait for,
    /// around the one that waits: `before` it and `after` it.
    fn around(&self, before: usize, after: usize) {
        for n in 0..before {
            self.fed.ring.enqueue_or_drop(connection(n));
        }
        self.fed.launch(WAITING);
        self.behind(before, after);
    }

    /// `after` more events, behind the `before` ones and the Launch.
    fn behind(&self, before: usize, after: usize) {
        for n in 0..after {
            match n % 3 {
                0 => self.fed.ring.enqueue_or_drop(connection(before + n)),
                1 => {
                    let logon = logon_records::reported(&logon_records::success());
                    self.fed.ring.enqueue_or_drop(logon)
                }
                _ => {
                    let other = common::synthetic_launch(n as u32);
                    self.fed.ring.enqueue_or_drop(other)
                }
            };
        }
    }

    /// The identifiers of the events in the ring, the oldest first.
    fn buffered(&self) -> Vec<Value> {
        self.fed
            .ring
            .snapshot_events()
            .iter()
            .map(|event| match (event.as_process(), event.as_network()) {
                (Some(event), _) => json!(event.event_id),
                (_, Some(event)) => json!(event.event_id),
                _ => json!(event.as_logon().expect("a logon").event_id),
            })
            .collect()
    }
}

fn connection(n: usize) -> NetworkEvent {
    let address = |port: usize| SocketAddr::from(([192, 0, 2, 7], port as u16));
    NetworkEvent {
        event_id: uuid::Uuid::now_v7().to_string(),
        pid: 4_000,
        direction: Direction::Outbound,
        src: address(10_000 + n),
        dst: address(443),
        etw_timestamp_nanos: 1_798_156_800_000_000_000,
        created_time_nanos: None,
    }
}

/// The element of the Launch that waited, if `envelope` carries it.
fn waiting_in(envelope: &Value) -> Option<Value> {
    common::envelope_events(envelope)
        .into_iter()
        .find(|event| event.pointer("/process/pid") == Some(&json!(WAITING)))
}

fn assert_joined(event: &Value, command_line: &str) {
    let process = &event["process"];
    assert_eq!(process["command_line"], json!(command_line));
    assert_eq!(process["user"], json!({ "uid": SID }));
    assert_eq!(process["cg_kernel_record_unavailable"], json!(false));
}

fn assert_unknown(event: &Value) {
    let process = &event["process"];
    assert_eq!(process["command_line"], json!(""));
    assert_eq!(process.get("user"), None);
    assert_eq!(process["cg_kernel_record_unavailable"], json!(true));
}

/// 1024 events are buffered, so a POST is due; the Launch at the head holds it
/// until its record comes, and then goes joined with the rest. Meanwhile the
/// loop looks at its poll's pace and does not spin.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cmdline_ac_004_a_launch_at_the_head_holds_the_post_until_its_record() {
    let agent = Agent::started(NO_TICK).await;
    agent.around(0, MAX_BATCH_EVENTS - 1);
    let reads = agent.fed.clock.reads();
    agent.nothing_leaves(1, "the Launch waits").await;
    let looked = agent.fed.clock.reads() - reads;
    assert!(looked < 100, "the loop read the clock {looked} times");

    agent.fed.record(WAITING, "probe.exe --plain", SID);
    let sent = agent.attempts(2).await.remove(1);
    let events = common::envelope_events(&sent);
    assert_eq!(events.len(), MAX_BATCH_EVENTS);
    assert_eq!(waiting_in(&sent).as_ref(), Some(&events[0]));
    assert_joined(&events[0], "probe.exe --plain");
    agent.stopped().await;
}

/// Without a record it goes as unknown, not before 2000 ms after its
/// dispatch. A record that comes later is lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cmdline_ac_004_without_a_record_it_goes_unknown_after_2000_ms() {
    let agent = Agent::started(NO_TICK).await;
    agent.around(0, MAX_BATCH_EVENTS - 1);
    assert_eq!(JOIN_BOUND, Duration::from_millis(2000));
    agent
        .fed
        .clock
        .advance(JOIN_BOUND - Duration::from_millis(1));
    agent.nothing_leaves(1, "1999 ms: it still waits").await;

    agent.fed.clock.advance(Duration::from_millis(1));
    let sent = agent.attempts(2).await.remove(1);
    assert_eq!(common::envelope_events(&sent).len(), MAX_BATCH_EVENTS);
    assert_unknown(&waiting_in(&sent).expect("the Launch"));
    assert_eq!(agent.fed.ring.launches_unjoined(), 1 + 341);

    agent.fed.record(WAITING, "too late", SID);
    assert_eq!(agent.fed.join.records_dropped(), 1);
    agent.stopped().await;
}

/// The end of its wait makes no POST due. With the loop idle it goes with the
/// first one that is: here the one the oldest event's 5000 ms bring.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cmdline_ac_004_with_the_loop_idle_it_goes_with_the_next_post_due() {
    let agent = Agent::started(NO_TICK).await;
    agent.around(0, 2);
    agent.fed.clock.advance(JOIN_BOUND);
    agent.nothing_leaves(1, "its wait ended: nothing due").await;
    let left = MAX_BATCH_LATENCY - JOIN_BOUND;
    agent.fed.clock.advance(left - Duration::from_millis(1));
    agent.nothing_leaves(1, "4999 ms: nothing due").await;
    agent.fed.clock.advance(Duration::from_millis(1));
    let sent = agent.attempts(2).await.remove(1);
    let events = common::envelope_events(&sent);
    assert_eq!(events.len(), 3);
    assert_unknown(&events[0]);
    agent.stopped().await;
}

/// The events before the Launch leave without it; none behind it does, of any
/// class, until it goes, first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cmdline_ac_004_no_later_event_leaves_before_it() {
    let agent = Agent::started(NO_TICK).await;
    // Six events make no POST due, so none has been taken when they are read.
    // Once more than 1024 wait the loop takes the first five one by one, at
    // its own pace: what is read then counts from the Launch on, which holds
    // all that is behind it.
    agent.around(5, 0);
    let mut buffered = agent.buffered();
    assert_eq!(buffered.len(), 6);
    let launch = buffered.pop().expect("the Launch");
    agent.behind(5, MAX_BATCH_EVENTS + 100);
    let held = agent.buffered().into_iter().skip_while(|id| *id != launch);
    buffered.extend(held);
    assert_eq!(buffered.len(), 6 + MAX_BATCH_EVENTS + 100);
    let ids = |envelope: &Value| -> Vec<Value> {
        common::envelope_events(envelope)
            .iter()
            .map(|event| event["event_id"].clone())
            .collect()
    };
    let first = agent.attempts(2).await.remove(1);
    assert_eq!(ids(&first), buffered[..5], "the run before it");
    agent
        .nothing_leaves(2, "more than 1024 wait behind it")
        .await;

    agent.fed.record(WAITING, "probe.exe", SID);
    let second = agent.attempts(3).await.remove(2);
    assert_eq!(ids(&second), buffered[5..5 + MAX_BATCH_EVENTS]);
    assert_joined(&common::envelope_events(&second)[0], "probe.exe");
    let (outcome, seen) = agent.stopped().await;
    assert_eq!(outcome, StopOutcome::Completed { undelivered: 0 });
    let sent: Vec<Value> = seen.iter().flat_map(ids).collect();
    assert_eq!(sent, buffered);
}

/// A tick goes at once with the run before the Launch, and the next with no
/// events; the Launch goes in a later one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cmdline_ac_004_a_tick_does_not_wait_for_it() {
    let agent = Agent::started(1).await;
    agent.around(3, 2);
    let seen = agent.attempts(3).await;
    let sizes: Vec<usize> = seen
        .iter()
        .map(|e| common::envelope_events(e).len())
        .collect();
    assert_eq!(sizes, [0, 3, 0], "a tick each, none held");
    agent.fed.record(WAITING, "probe.exe", SID);
    let later = agent.attempts(4).await.remove(3);
    let events = common::envelope_events(&later);
    assert_eq!(events.len(), 3);
    assert_joined(&events[0], "probe.exe");
    agent.stopped().await;
}

/// An order's report goes at once, with the run before the Launch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cmdline_ac_004_an_orders_report_does_not_wait_for_it() {
    let order = response::kill(1, 100);
    let host = response::Host::new();
    let (go, gone) = std::sync::mpsc::channel::<()>();
    let gone = std::sync::Mutex::new(gone);
    host.on_kill(move |_| {
        let _ = gone.lock().unwrap().recv_timeout(Duration::from_secs(10));
    });
    let acts = Arc::clone(&host) as Arc<dyn Acts>;
    let orders = Some((vec![order.clone()], acts));
    let agent = Agent::starting(NO_TICK, Fed::new(65536), Arc::new(|_| None), orders).await;
    agent.attempts(1).await;
    assert!(common::wait_until(Duration::from_secs(5), || host.calls().len() == 1).await);
    agent.around(2, 2);
    agent.nothing_leaves(1, "nothing is due yet").await;

    let since = Instant::now();
    go.send(()).expect("the act ends");
    let report = agent.attempts(2).await.remove(1);
    assert!(since.elapsed() < Duration::from_secs(1), "at once");
    let results = response::command_results(&report);
    assert_eq!(results[0]["command_id"], order["command_id"]);
    assert_eq!(common::envelope_events(&report).len(), 2);
    assert!(waiting_in(&report).is_none());

    agent.fed.record(WAITING, "probe.exe", SID);
    agent.fed.clock.advance(MAX_BATCH_LATENCY);
    let later = agent.attempts(3).await.remove(2);
    assert_joined(&waiting_in(&later).expect("the Launch"), "probe.exe");
    agent.stopped().await;
}

/// The request before a suspend goes at once, with the run before the Launch,
/// and with no events when it is at the head.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cmdline_ac_004_a_suspend_does_not_wait_for_it() {
    for before in [2, 0] {
        let agent = Agent::started(NO_TICK).await;
        agent.around(before, 2);
        let power = Arc::clone(&agent.power);
        let since = Instant::now();
        tokio::task::spawn_blocking(move || power.told(PowerEvent::Suspend))
            .await
            .expect("the handler");
        assert!(since.elapsed() < Duration::from_millis(1200), "at once");
        let request = agent.attempts(2).await.remove(1);
        assert_eq!(common::envelope_events(&request).len(), before);
        assert!(waiting_in(&request).is_none());

        agent.fed.record(WAITING, "probe.exe", SID);
        agent.fed.clock.advance(MAX_BATCH_LATENCY);
        let later = agent.attempts(3).await.remove(2);
        assert_joined(&waiting_in(&later).expect("the Launch"), "probe.exe");
        agent.stopped().await;
    }
}

/// A stop with no batch in flight ends every wait: the final request takes
/// the Launch as unknown, at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cmdline_ac_004_a_stop_sends_it_unknown_in_the_final_request() {
    let agent = Agent::started(NO_TICK).await;
    agent.around(1, 2);
    let since = Instant::now();
    let (outcome, seen) = agent.stopped().await;
    assert!(since.elapsed() < Duration::from_millis(1500), "at once");
    assert_eq!(outcome, StopOutcome::Completed { undelivered: 0 });
    let last = seen.last().expect("a final request");
    assert_eq!(common::envelope_status(last), "going_offline");
    assert_eq!(common::envelope_events(last).len(), 4);
    assert_unknown(&waiting_in(last).expect("the Launch"));
}

/// A stop with a batch in flight sends that batch as it was. The Launch, and
/// what came behind it, are lost and counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cmdline_ac_004_a_stop_with_a_batch_in_flight_sends_that_batch() {
    let refusing: common::Responder = Arc::new(|envelope| {
        (common::envelope_status(envelope) == "online"
            && !common::envelope_events(envelope).is_empty())
        .then_some(503)
    });
    let agent = Agent::starting(1, Fed::new(65536), refusing, None).await;
    agent.attempts(1).await;
    agent.around(3, 2);
    let refused = agent.attempts(3).await.remove(1);
    let events = |envelope: &Value| envelope["body"]["events"].to_string();
    assert_eq!(common::envelope_events(&refused).len(), 3);
    let ring = Arc::clone(&agent.fed.ring);

    let (outcome, seen) = agent.stopped().await;
    let last = seen.last().expect("a final request");
    assert_eq!(common::envelope_status(last), "going_offline");
    assert_eq!(
        common::envelope_sequence(last),
        common::envelope_sequence(&refused)
    );
    assert_eq!(events(last), events(&refused), "byte for byte");
    assert!(seen.iter().all(|envelope| waiting_in(envelope).is_none()));
    assert_eq!(outcome, StopOutcome::Completed { undelivered: 3 });
    assert_eq!(ring.len(), 3, "the Launch and the two behind it");
}
