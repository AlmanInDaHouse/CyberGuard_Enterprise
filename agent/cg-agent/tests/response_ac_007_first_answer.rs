//! SPEC-037 response_ac_007 (the first answer), the [L] part, on a host of
//! the test's: with no answer in the bound the filters are removed, and
//! `undone` and `server_unreachable` reported; with one answer of any status
//! a later silence lifts nothing; an answer over the connection opened before
//! does not count; a stop, or a failure, between the plan and the filters
//! leaves the state `none`, never `released_locally`, and a stop between the
//! filters and the mark leaves it `partial`, since WSL was not turned off yet
//! (Amendment 2026-12-26). The filters themselves are the disposable runner's
//! ([R]).

mod common;
mod response;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cg_agent::etw::EventRing;
use cg_agent::response::first_answer::FirstAnswer;
use cg_agent::response::{
    Acts, Channel, Detail, Ending, Fault, Filters, IsolationState, KillTarget, Moment, Outcome,
    Plan, Setup,
};
use cg_agent::{Capture, SecureOptions};
use response::{Call, Host, AGENT_ID};
use serde_json::Value;

const LONG: Duration = Duration::from_secs(10);
/// The bound where a test waits for it to pass: long enough to see the
/// isolation before it is undone.
const SHORT: Duration = Duration::from_millis(1500);

fn state(channel: &Channel) -> IsolationState {
    channel.body().0.isolation
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Runtime::new().expect("a runtime")
}

/// Read the filters as the delivery loop does before a POST.
fn before_a_post(channel: &Arc<Channel>) {
    runtime().block_on(channel.observe(Duration::from_secs(5)));
}

fn phase(path: &Path) -> Value {
    response::file(path)["isolation"]["phase"].clone()
}

// The wait as a state machine, with the clock and the bound given to it.

#[test]
fn response_ac_007_the_wait_ends_by_an_answer_or_by_the_bound() {
    let bound = Duration::from_secs(300);
    let start = Instant::now();
    let at = |seconds: u64| start + Duration::from_secs(seconds);

    let mut wait = FirstAnswer::new(bound);
    assert!(!wait.waiting());
    assert!(!wait.expired(at(10_000)), "nothing to wait for");
    assert!(!wait.answered(5), "and nothing to confirm");

    // Connections are numbered by when they were opened: 4 is the first under
    // the isolation.
    wait.begin(start, 4);
    assert_eq!(wait.deadline(), Some(at(300)));
    assert!(!wait.answered(3), "one opened before does not count");
    assert!(wait.waiting());
    assert!(!wait.expired(at(299)));
    assert!(wait.expired(at(300)));

    wait.begin(start, 4);
    assert!(wait.answered(4), "one opened under it does");
    assert!(!wait.waiting());
    assert!(!wait.expired(at(10_000)), "a later silence lifts nothing");
    assert!(!wait.answered(5), "confirmed once");

    // A lift that failed is tried again.
    wait.begin(start, 4);
    wait.postpone(at(330));
    assert!(!wait.expired(at(329)));
    assert!(wait.expired(at(330)));
    wait.end();
    assert!(!wait.waiting());
}

#[test]
fn response_ac_007_the_bound_is_five_minutes() {
    assert_eq!(
        cg_agent::response::first_answer::BOUND,
        Duration::from_secs(300)
    );
}

// The channel, with no delivery loop.

#[test]
fn response_ac_007_no_answer_in_the_bound_lifts_the_isolation_and_says_so() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("response.json");
    let host = Host::new();
    let setup = response::setup(Some(&path), &host).with_first_answer(SHORT);
    let (channel, guard) = response::start(setup);
    let order = response::order(1, "isolate");
    channel.offer(response::answer(std::slice::from_ref(&order)).as_bytes());
    let done = response::wait_results(&channel, 1);
    assert_eq!(done[0].outcome, Outcome::Done);
    assert_eq!(state(&channel), IsolationState::Isolated);

    assert!(
        response::eventually(LONG, || state(&channel) == IsolationState::Undone),
        "undone"
    );
    assert_eq!(host.calls().last(), Some(&Call::Release));
    let results = response::results(&channel);
    assert_eq!(results.len(), 1, "in place of the `done`: {results:#?}");
    assert_eq!(results[0].command_id, response::id(&order));
    assert_eq!(results[0].outcome, Outcome::Failed);
    assert_eq!(results[0].detail, Some(Detail::ServerUnreachable));
    assert!(channel.body().0.isolation_since.is_some());
    // The state outlives the agent, and the filters say nothing against it.
    before_a_post(&channel);
    assert_eq!(state(&channel), IsolationState::Undone);
    assert!(response::eventually(LONG, || response::file(&path)
        ["isolation"]
        .is_null()));
    drop(guard);
    let (channel, _guard) = response::start(response::setup(Some(&path), &host));
    before_a_post(&channel);
    assert_eq!(state(&channel), IsolationState::Undone);
}

/// If the server had recorded the `done` and only its answer to a later
/// request was lost, the order keeps it (§Operational §6).
#[test]
fn response_ac_007_an_acknowledged_done_stays_the_orders_outcome() {
    let host = Host::new();
    let setup = response::setup(None, &host).with_first_answer(SHORT);
    let (channel, _guard) = response::start(setup);
    channel.offer(response::answer(&[response::order(1, "isolate")]).as_bytes());
    let done = response::wait_results(&channel, 1);
    channel.acknowledged(&done);
    assert!(response::eventually(LONG, || state(&channel) == IsolationState::Undone));
    assert_eq!(response::results(&channel), []);
}

/// A lift that Windows refuses leaves the host as it is, and is tried again.
#[test]
fn response_ac_007_a_lift_that_fails_is_not_reported_as_done() {
    let host = Host::new();
    let setup = response::setup(None, &host).with_first_answer(SHORT);
    let (channel, _guard) = response::start(setup);
    channel.offer(response::answer(&[response::order(1, "isolate")]).as_bytes());
    response::wait_results(&channel, 1);
    host.fail_with(Some(Detail::FilteringPlatform));
    assert!(host.wait_calls(2, LONG), "the lift is tried");
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(state(&channel), IsolationState::Isolated);
    assert_eq!(response::results(&channel)[0].outcome, Outcome::Done);
}

#[test]
fn response_ac_007_a_failure_between_the_plan_and_the_filters_leaves_none() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("response.json");
    let host = Host::new();
    host.fail_with(Some(Detail::FilteringPlatform));
    let (channel, _guard) = response::start(response::setup(Some(&path), &host));
    channel.offer(response::answer(&[response::order(1, "isolate")]).as_bytes());
    let results = response::wait_results(&channel, 1);
    assert_eq!(results[0].outcome, Outcome::Failed);
    assert_eq!(results[0].detail, Some(Detail::FilteringPlatform));
    before_a_post(&channel);
    assert_eq!(state(&channel), IsolationState::None);
    assert_eq!(channel.body().0.isolation_since, None);
    assert!(response::file(&path)["isolation"].is_null());
}

/// Nor does it say again what an earlier isolation came to.
#[test]
fn response_ac_007_a_failure_after_a_local_release_leaves_none() {
    let host = Host::new();
    let (channel, _guard) = isolated(&host);
    host.set_filters(Filters::None);
    before_a_post(&channel);
    assert_eq!(state(&channel), IsolationState::ReleasedLocally);
    host.fail_with(Some(Detail::FilteringPlatform));
    channel.offer(response::answer(&[response::order(2, "isolate")]).as_bytes());
    let results = response::wait_results(&channel, 1);
    assert_eq!(results[0].outcome, Outcome::Failed);
    before_a_post(&channel);
    assert_eq!(state(&channel), IsolationState::None);
}

/// Start again on `path` and read the filters, as the next start does.
fn next_start(path: &Path, host: &Arc<Host>) -> IsolationState {
    let (channel, _guard) = response::start(response::setup(Some(path), host));
    before_a_post(&channel);
    let results = response::results(&channel);
    assert_eq!(results.len(), 1, "{results:#?}");
    assert_eq!(results[0].outcome, Outcome::Interrupted);
    state(&channel)
}

#[test]
fn response_ac_007_a_stop_between_the_plan_and_the_filters_leaves_none() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("response.json");
    let host = Host::new();
    let setup = response::setup(Some(&path), &host)
        .with_fault(|moment| (moment == Moment::Filters).then_some(Fault::Crash));
    let (channel, guard) = response::start(setup);
    channel.offer(response::answer(&[response::order(1, "isolate")]).as_bytes());
    assert!(response::eventually(LONG, || phase(&path) == "planned"));
    drop(guard);
    let isolation = &response::file(&path)["isolation"];
    assert!(!isolation["server"].as_array().unwrap().is_empty());
    assert!(!isolation["resolvers"].as_array().unwrap().is_empty());
    assert_eq!(host.calls(), []);
    assert_eq!(next_start(&path, &host), IsolationState::None);
    assert!(response::file(&path)["isolation"].is_null(), "taken out");
}

#[test]
fn response_ac_007_a_stop_between_the_filters_and_the_mark_leaves_partial() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("response.json");
    let host = Host::new();
    let setup = response::setup(Some(&path), &host)
        .with_fault(|moment| (moment == Moment::WriteApplied).then_some(Fault::Crash));
    let (channel, guard) = response::start(setup);
    channel.offer(response::answer(&[response::order(1, "isolate")]).as_bytes());
    assert!(host.wait_calls(1, LONG));
    std::thread::sleep(Duration::from_millis(100));
    drop(guard);
    assert_eq!(phase(&path), "planned");
    assert_eq!(next_start(&path, &host), IsolationState::Partial);
    assert_eq!(phase(&path), "applied");
}

/// A stop between the lift's filters and its mark is still a lift: no
/// `released_locally` for what an order, or the agent, lifted.
#[test]
fn response_ac_007_a_stop_in_a_release_is_no_local_release() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("response.json");
    let host = Host::new();
    let setup = response::setup(Some(&path), &host)
        .with_fault(|moment| (moment == Moment::WriteLifted).then_some(Fault::Crash));
    let (channel, guard) = response::start(setup);
    channel.offer(response::answer(&[response::order(1, "isolate")]).as_bytes());
    let done = response::wait_results(&channel, 1);
    channel.acknowledged(&done);
    channel.offer(response::answer(&[response::order(2, "release")]).as_bytes());
    assert!(host.wait_calls(2, LONG));
    std::thread::sleep(Duration::from_millis(100));
    drop(guard);
    assert_eq!(host.filters(), Filters::None);
    assert_eq!(next_start(&path, &host), IsolationState::None);
}

/// A restart starts the bound again (§Operational §6), and ends by the same
/// rule: an order whose `done` no `2xx` answered fails.
#[test]
fn response_ac_007_a_restart_starts_the_bound_again() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("response.json");
    let host = Host::new();
    {
        let (channel, _guard) = response::start(response::setup(Some(&path), &host));
        channel.offer(response::answer(&[response::order(1, "isolate")]).as_bytes());
        response::wait_results(&channel, 1);
        assert!(response::eventually(LONG, || phase(&path) == "applied"
            && !response::file(&path)["orders"][0]["report"].is_null()));
    }
    let setup = response::setup(Some(&path), &host).with_first_answer(SHORT);
    let (channel, _guard) = response::start(setup);
    before_a_post(&channel);
    assert_eq!(state(&channel), IsolationState::Isolated);
    assert!(response::eventually(LONG, || state(&channel) == IsolationState::Undone));
    let results = response::results(&channel);
    assert_eq!(results[0].detail, Some(Detail::ServerUnreachable));
}

// The filters decide, not the file (§Operational §7).

fn isolated(host: &Arc<Host>) -> (Arc<Channel>, cg_agent::response::Guard) {
    let (channel, guard) = response::start(response::setup(None, host));
    channel.offer(response::answer(&[response::order(1, "isolate")]).as_bytes());
    let done = response::wait_results(&channel, 1);
    assert_eq!(done[0].outcome, Outcome::Done);
    channel.acknowledged(&done);
    (channel, guard)
}

#[test]
fn response_ac_007_filters_removed_by_someone_are_released_locally() {
    let host = Host::new();
    let (channel, _guard) = isolated(&host);
    host.set_filters(Filters::Partial);
    before_a_post(&channel);
    assert_eq!(state(&channel), IsolationState::Partial);
    host.set_filters(Filters::Unknown);
    before_a_post(&channel);
    assert_eq!(state(&channel), IsolationState::Unknown);
    assert_eq!(channel.body().0.isolation_since, None);
    host.set_filters(Filters::None);
    before_a_post(&channel);
    assert_eq!(state(&channel), IsolationState::ReleasedLocally);
    assert!(channel.body().0.isolation_since.is_some());
    assert_eq!(host.calls().len(), 1, "and the agent puts nothing back");
}

/// SPEC-037's second Amendment 2026-12-25: a release ordered of a host whose
/// isolation someone had lifted is `already`, and the state is `none` again,
/// after a restart too.
#[test]
fn response_ac_007_a_release_clears_what_the_state_told() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("response.json");
    let host = Host::new();
    let (channel, guard) = response::start(response::setup(Some(&path), &host));
    channel.offer(response::answer(&[response::order(1, "isolate")]).as_bytes());
    response::wait_results(&channel, 1);
    host.set_filters(Filters::None);
    before_a_post(&channel);
    assert_eq!(state(&channel), IsolationState::ReleasedLocally);

    channel.offer(response::answer(&[response::order(2, "release")]).as_bytes());
    let results = response::wait_results(&channel, 2);
    assert_eq!(results[1].outcome, Outcome::Already);
    assert_eq!(state(&channel), IsolationState::None);
    assert_eq!(channel.body().0.isolation_since, None);
    assert_eq!(host.calls().len(), 1, "with nothing done on the host");
    // The report is in the next body before it is in the file.
    let written = || std::fs::read_to_string(&path).expect("read the state file");
    assert!(
        response::eventually(LONG, || written().contains("\"already\"")),
        "{}",
        written()
    );
    drop((channel, guard));
    let (channel, _guard) = response::start(response::setup(Some(&path), &host));
    before_a_post(&channel);
    assert_eq!(state(&channel), IsolationState::None);
}

#[test]
fn response_ac_007_an_isolation_the_file_does_not_know_is_reported_and_released() {
    let host = Host::new();
    host.set_filters(Filters::Whole);
    host.wsl.set(response::off());
    let setup = response::setup(None, &host).with_first_answer(SHORT);
    let (channel, _guard) = response::start(setup);
    before_a_post(&channel);
    assert_eq!(state(&channel), IsolationState::Isolated);
    // It is not this agent's to undo: it stays until an order.
    std::thread::sleep(2 * SHORT);
    assert_eq!(host.calls(), []);
    channel.offer(response::answer(&[response::order(1, "release")]).as_bytes());
    let results = response::wait_results(&channel, 1);
    assert_eq!(results[0].outcome, Outcome::Done);
    assert_eq!(state(&channel), IsolationState::None);
}

#[test]
fn response_ac_007_what_is_already_so_changes_nothing() {
    let host = Host::new();
    let (channel, _guard) = response::start(response::setup(None, &host));
    channel.offer(response::answer(&[response::order(1, "release")]).as_bytes());
    let results = response::wait_results(&channel, 1);
    assert_eq!(results[0].outcome, Outcome::Already);
    channel.acknowledged(&results);
    channel.offer(
        response::answer(&[response::order(2, "isolate"), response::order(3, "isolate")])
            .as_bytes(),
    );
    let results = response::wait_results(&channel, 2);
    assert_eq!(results[0].outcome, Outcome::Done);
    assert_eq!(results[1].outcome, Outcome::Already);
    let since = channel.body().0.isolation_since;
    assert_eq!(host.calls().len(), 1);
    // On a partial one the whole set is put again.
    host.set_filters(Filters::Partial);
    channel.offer(response::answer(&[response::order(4, "isolate")]).as_bytes());
    let results = response::wait_results(&channel, 3);
    assert_eq!(results[2].outcome, Outcome::Done);
    assert_eq!(host.calls().len(), 2);
    assert_eq!(state(&channel), IsolationState::Isolated);
    assert!(since.is_some());
}

#[test]
fn response_ac_007_no_address_changes_nothing() {
    let host = Host::new();
    let setup = Setup::service(response::pinned(None), host.clone() as Arc<dyn Acts>)
        .with_resolver(|_, _| Err(std::io::Error::other("no such host")));
    // Nor did the server ever answer it.
    let (channel, _guard) = Channel::start(setup, AGENT_ID, response::SERVER);
    channel.offer(response::answer(&[response::order(1, "isolate")]).as_bytes());
    let results = response::wait_results(&channel, 1);
    assert_eq!(results[0].outcome, Outcome::Failed);
    assert_eq!(results[0].detail, Some(Detail::NoAddress));
    assert_eq!(host.calls(), []);
}

// The delivery loop: which answers count.

struct Run {
    stop: tokio::sync::oneshot::Sender<()>,
    run: tokio::task::JoinHandle<Result<cg_agent::StopOutcome, cg_agent::errors::AgentError>>,
    _anchor: tempfile::NamedTempFile,
}

fn agent(pki: &common::TlsTestPki, url: &str, setup: Setup) -> Run {
    let common::SecureFixture {
        mut config,
        identity,
        trust_anchor,
    } = common::secure_fixture(url, pki);
    config.heartbeat.interval_seconds = 1;
    config.heartbeat.request_timeout_seconds = 1;
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let run = tokio::spawn(cg_agent::run_secure_with(
        config,
        identity,
        Capture::Ring(Arc::new(EventRing::new(16))),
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
        stop,
        run,
        _anchor: trust_anchor,
    }
}

/// A server that answers the first request with an isolation and the ones
/// after it with `later`, over connections it keeps open.
async fn server(pki: &common::TlsTestPki, later: u16) -> common::TlsMockServer {
    let asked = Arc::new(Mutex::new(0usize));
    let responder: common::Responder = {
        let asked = Arc::clone(&asked);
        Arc::new(move |_| {
            let mut asked = asked.lock().unwrap();
            *asked += 1;
            (*asked > 1).then_some(later)
        })
    };
    let mock = common::TlsMockServer::start_keeping(pki, responder).await;
    let isolate = response::answer(&[response::order(1, "isolate")]);
    mock.set_answer_body(Arc::new(move |_, _| {
        (*asked.lock().unwrap() == 1).then(|| isolate.clone())
    }));
    mock
}

fn service(host: &Arc<Host>, bound: Duration) -> Setup {
    Setup::service(response::pinned(None), host.clone() as Arc<dyn Acts>).with_first_answer(bound)
}

/// One answer of any status confirms it, and a silence after it lifts
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_007_one_answer_of_any_status_confirms_it() {
    let pki = common::generate_test_pki(AGENT_ID);
    let asked = Arc::new(Mutex::new(0usize));
    let responder: common::Responder = {
        let asked = Arc::clone(&asked);
        Arc::new(move |_| {
            let mut asked = asked.lock().unwrap();
            *asked += 1;
            match *asked {
                1 => None,
                2 => Some(503),
                _ => Some(common::STALL),
            }
        })
    };
    let mock = common::TlsMockServer::start_keeping(&pki, responder).await;
    let isolate = response::answer(&[response::order(1, "isolate")]);
    mock.set_answer_body(Arc::new(move |_, _| {
        (*asked.lock().unwrap() == 1).then(|| isolate.clone())
    }));
    let host = Host::new();
    let run = agent(&pki, &mock.base_url, service(&host, Duration::from_secs(3)));
    assert!(common::wait_until(LONG, || mock.attempts().len() >= 3).await);
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(
        host.calls().len(),
        1,
        "nothing lifts it: {:#?}",
        host.calls()
    );
    assert_eq!(host.filters(), Filters::Whole);
    // The isolation closed the kept connection: the answer that counted came
    // over a second one.
    assert!(mock.connections() >= 2, "{}", mock.connections());
    run.stop.send(()).expect("stop");
    run.run.await.expect("join").expect("a stop outcome");
}

/// With no answer at all under the isolation, it is undone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_007_a_server_that_goes_silent_undoes_it() {
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = server(&pki, common::STALL).await;
    let host = Host::new();
    let run = agent(&pki, &mock.base_url, service(&host, Duration::from_secs(3)));
    assert!(common::wait_until(LONG, || host.calls().len() == 2).await);
    assert_eq!(host.calls()[1], Call::Release);
    assert_eq!(host.filters(), Filters::None);
    run.stop.send(()).expect("stop");
    run.run.await.expect("join").expect("a stop outcome");
}

/// A host whose isolation takes until the server has the next request: that
/// one is in flight while the filters go in.
struct HeldIsolation {
    host: Arc<Host>,
    received: Arc<Mutex<usize>>,
}

impl Acts for HeldIsolation {
    fn filters(&self) -> Filters {
        self.host.filters()
    }

    fn resolvers(&self) -> Vec<std::net::IpAddr> {
        self.host.resolvers()
    }

    fn isolate(&self, plan: &Plan) -> Result<(), Detail> {
        let since = Instant::now();
        while *self.received.lock().unwrap() < 2 && since.elapsed() < LONG {
            std::thread::sleep(Duration::from_millis(10));
        }
        self.host.isolate(plan)
    }

    fn replace_server(&self, server: &[SocketAddr]) -> Result<(), Detail> {
        self.host.replace_server(server)
    }

    fn release(&self) -> Result<(), Detail> {
        self.host.release()
    }

    fn wsl(&self) -> Option<Arc<dyn cg_agent::response::wsl::Policy>> {
        self.host.wsl()
    }

    fn is_behind(&self, address: SocketAddr) -> Option<bool> {
        self.host.is_behind(address)
    }

    fn kill(&self, target: &KillTarget) -> Ending {
        self.host.kill(target)
    }
}

/// The same through the delivery loop and its TLS client, which number each
/// connection as it begins to open: the answer that comes once the host is
/// isolated, to the request that was on its way before, confirms nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn response_ac_007_an_answer_to_a_request_in_flight_does_not_count() {
    let pki = common::generate_test_pki(AGENT_ID);
    let host = Host::new();
    let received = Arc::new(Mutex::new(0usize));
    let responder: common::Responder = {
        let (received, host) = (Arc::clone(&received), Arc::clone(&host));
        Arc::new(move |_| {
            let nth = {
                let mut received = received.lock().unwrap();
                *received += 1;
                *received
            };
            match nth {
                1 => None,
                2 => {
                    let since = Instant::now();
                    while host.filters() != Filters::Whole && since.elapsed() < LONG {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    // The wait for the first answer has begun by now.
                    std::thread::sleep(Duration::from_millis(200));
                    None
                }
                _ => Some(common::STALL),
            }
        })
    };
    let mock = common::TlsMockServer::start_keeping(&pki, responder).await;
    let isolate = response::answer(&[response::order(1, "isolate")]);
    let asked = Arc::clone(&received);
    mock.set_answer_body(Arc::new(move |_, _| {
        (*asked.lock().unwrap() == 1).then(|| isolate.clone())
    }));
    let acts = Arc::new(HeldIsolation {
        host: Arc::clone(&host),
        received,
    });
    let setup = Setup::service(response::pinned(None), acts as Arc<dyn Acts>)
        .with_first_answer(Duration::from_secs(3));
    let run = agent(&pki, &mock.base_url, setup);
    assert!(
        common::wait_until(LONG, || host.calls().len() == 2).await,
        "undone: {:#?}",
        host.calls()
    );
    assert_eq!(host.calls()[1], Call::Release);
    let statuses: Vec<u16> = mock.attempts().iter().map(|a| a.status).collect();
    assert_eq!(statuses[..2], [200, 200], "it was answered: {statuses:?}");
    run.stop.send(()).expect("stop");
    run.run.await.expect("join").expect("a stop outcome");
}

/// An answer over the connection opened before the isolation does not count:
/// a request in flight while the filters go in is answered after them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_007_an_answer_over_the_earlier_connection_does_not_count() {
    let host = Host::new();
    let (channel, _guard) =
        response::start(response::setup(None, &host).with_first_answer(Duration::from_secs(3)));
    let peer: std::net::SocketAddr = "192.0.2.10:8443".parse().unwrap();
    let before = channel.connections().mark();
    channel.offer(response::answer(&[response::order(1, "isolate")]).as_bytes());
    assert!(common::wait_until(LONG, || state(&channel) == IsolationState::Isolated).await);
    channel.answered(peer, before);
    assert!(
        common::wait_until(LONG, || state(&channel) == IsolationState::Undone).await,
        "an answer over the earlier connection confirms nothing"
    );

    let (channel, _guard) =
        response::start(response::setup(None, &host).with_first_answer(Duration::from_secs(1)));
    channel.offer(response::answer(&[response::order(1, "isolate")]).as_bytes());
    assert!(common::wait_until(LONG, || state(&channel) == IsolationState::Isolated).await);
    channel.answered(peer, channel.connections().mark());
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        state(&channel),
        IsolationState::Isolated,
        "a later one does"
    );
}
