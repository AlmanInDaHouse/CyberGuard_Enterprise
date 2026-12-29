//! SPEC-037 response_ac_007 (the first answer), the [R] part, on the filters
//! of the host it runs on, under response_ac_006's terms: with no answer in
//! the bound, which the test shortens, the filters are removed and `undone`
//! and `server_unreachable` reported; with an answer, a later silence lifts
//! nothing; a stop between the plan and the filters leaves the state `none`,
//! and one between the filters and the mark leaves it `partial`, WSL not
//! turned off yet (Amendment 2026-12-26).
#![cfg(windows)]

mod common;
mod response;
mod response_runner;
mod scm;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use cg_agent::response::acts::InstalledActs;
use cg_agent::response::{
    Acts, Channel, Detail, Fault, Filters, Guard, IsolationState, Moment, Outcome, Setup,
};
use response_runner::{assert_nothing_is_left, connects, note, Isolation};

const LONG: Duration = Duration::from_secs(20);
/// Long enough to see the host cut before it is undone.
const SHORT: Duration = Duration::from_secs(10);
/// An address of a network that is no one's: nothing answers there.
const NOWHERE: ([u8; 4], u16) = ([192, 0, 2, 10], 8443);

#[test]
#[ignore = "a helper process of these tests, not a test"]
fn helper_process() {
    response_runner::helper_process();
}

/// The service's channel on this host's filters, its server at [`NOWHERE`].
fn setup(path: &Path) -> Setup {
    Setup::service(
        response::pinned(Some(path)),
        Arc::new(InstalledActs::new()) as Arc<dyn Acts>,
    )
    .with_resolver(|_, _| Ok(vec![SocketAddr::from(NOWHERE)]))
}

fn state(channel: &Channel) -> IsolationState {
    channel.body().0.isolation
}

fn filters() -> Filters {
    InstalledActs::new().filters()
}

/// Read the filters as the delivery loop does before a POST.
fn before_a_post(channel: &Arc<Channel>) {
    tokio::runtime::Runtime::new()
        .expect("a runtime")
        .block_on(channel.observe(Duration::from_secs(5)));
}

/// The host is isolated once WSL's machine, if one ran, has ended.
fn assert_isolated(channel: &Arc<Channel>) {
    assert!(
        response::eventually(LONG, || {
            before_a_post(channel);
            state(channel) == IsolationState::Isolated
        }),
        "{:?}",
        state(channel)
    );
}

fn isolate(channel: &Channel) -> serde_json::Value {
    let order = response::order(1, "isolate");
    channel.offer(response::answer(std::slice::from_ref(&order)).as_bytes());
    order
}

/// Another outside host, which an isolation cuts.
fn outside() -> SocketAddr {
    use std::net::ToSocketAddrs as _;
    ("www.microsoft.com", 443)
        .to_socket_addrs()
        .expect("resolve an outside host")
        .find(SocketAddr::is_ipv4)
        .expect("an IPv4 address")
}

#[test]
fn response_ac_007_an_isolation_nothing_answers_under_is_lifted() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("response.json");
    let outside = outside();
    let isolation = Isolation::allowed();
    let (channel, _guard) = response::start(setup(&path).with_first_answer(SHORT));
    let order = isolate(&channel);
    let done = response::wait_results(&channel, 1);
    assert_eq!(done[0].outcome, Outcome::Done, "{done:#?}");
    assert_isolated(&channel);
    assert_eq!(filters(), Filters::Whole);
    assert!(!connects(outside), "the host is cut");

    assert!(
        response::eventually(LONG, || state(&channel) == IsolationState::Undone),
        "undone"
    );
    note("undone after", isolation.elapsed());
    assert_nothing_is_left("after the isolation was undone");
    assert!(connects(outside), "the host is back");
    let results = response::results(&channel);
    assert_eq!(results.len(), 1, "in place of the `done`: {results:#?}");
    assert_eq!(results[0].command_id, response::id(&order));
    assert_eq!(results[0].outcome, Outcome::Failed);
    assert_eq!(results[0].detail, Some(Detail::ServerUnreachable));
    before_a_post(&channel);
    assert_eq!(state(&channel), IsolationState::Undone);
}

#[test]
fn response_ac_007_an_isolation_that_was_answered_stays() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("response.json");
    let _isolation = Isolation::allowed();
    let (channel, _guard) = response::start(setup(&path).with_first_answer(SHORT));
    isolate(&channel);
    response::wait_results(&channel, 1);
    channel.answered(SocketAddr::from(NOWHERE), channel.connections().mark());
    std::thread::sleep(SHORT + Duration::from_secs(2));
    assert_isolated(&channel);
    assert_eq!(filters(), Filters::Whole);
    note("the probe stays isolated", ());
    std::thread::sleep(Duration::from_secs(1200));

    // An order lifts it.
    channel.offer(response::answer(&[response::order(2, "release")]).as_bytes());
    let results = response::wait_results(&channel, 2);
    assert_eq!(results[1].outcome, Outcome::Done, "{results:#?}");
    assert_eq!(state(&channel), IsolationState::None);
    assert_nothing_is_left("after the order's release");
}

/// The agent stopped at `moment` of an isolation, and started again on the
/// same state and the same host.
fn stopped_at(moment: Moment, path: &Path) -> (Arc<Channel>, Guard) {
    let fault = move |now| (now == moment).then_some(Fault::Crash);
    let (channel, guard) = response::start(setup(path).with_fault(fault));
    isolate(&channel);
    // The worker ends at the fault: nothing more is reported or written.
    std::thread::sleep(Duration::from_secs(3));
    drop((channel, guard));
    let (channel, guard) = response::start(setup(path));
    before_a_post(&channel);
    (channel, guard)
}

#[test]
fn response_ac_007_a_stop_before_the_filters_leaves_no_isolation() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("response.json");
    let _isolation = Isolation::allowed();
    let (channel, _guard) = stopped_at(Moment::Filters, &path);
    assert_eq!(state(&channel), IsolationState::None);
    assert_nothing_is_left("after a stop before the filters");
    assert_eq!(
        response::results(&channel)[0].outcome,
        Outcome::Interrupted,
        "and it is not repeated"
    );
}

#[test]
fn response_ac_007_a_stop_before_the_mark_leaves_the_host_partial() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("response.json");
    let _isolation = Isolation::allowed();
    let (channel, _guard) = stopped_at(Moment::WriteApplied, &path);
    assert_eq!(state(&channel), IsolationState::Partial);
    assert_eq!(filters(), Filters::Whole);
    channel.offer(response::answer(&[response::order(2, "release")]).as_bytes());
    assert!(response::eventually(LONG, || state(&channel) == IsolationState::None));
    assert_nothing_is_left("after the order's release");
}
