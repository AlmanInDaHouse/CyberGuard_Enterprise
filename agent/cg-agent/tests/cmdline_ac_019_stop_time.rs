//! SPEC-021 cmdline_ac_019 — the time a stop of the two sessions takes
//! (§Operational §1).
//!
//! Stand-ins for the sessions, whose pump threads never end: the waits for
//! both share 5 seconds, and the run still has time for its final request
//! inside the 8 of a stop that a `PRESHUTDOWN` began. The other threads' waits
//! are not here (§Operational §1). No ETW.
#![cfg(windows)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cg_agent::etw::{EtwSession, EventRing, Pump, StopOutcome as Stopped, PUMP_JOIN_TIMEOUT};
use cg_agent::response::Setup;
use cg_agent::service::{self, StopCause};
use cg_agent::{Capture, SecureOptions, StopOutcome};
use tokio::sync::watch;

const AGENT_ID: &str = "01934abc-def0-7000-89ab-0000000000d9";
const STAND_INS: [&str; 2] = ["CGAgent-StandIn-1", "CGAgent-StandIn-2"];

/// What a test's clock is read late by, on a machine under load.
const MARGIN: Duration = Duration::from_millis(500);

/// The sessions that were stopped, in order, and when.
type Ends = Arc<Mutex<Vec<(&'static str, Instant)>>>;

/// A capture over `ring` whose two pump threads outlive the stop of their
/// sessions.
fn never_ending(ring: Arc<EventRing>) -> (EtwSession, Ends) {
    let ends = Ends::default();
    let pumps = STAND_INS.map(|name| {
        let ends = Arc::clone(&ends);
        let thread = std::thread::spawn(|| loop {
            std::thread::park();
        });
        Pump::new(name, thread, move || {
            ends.lock().unwrap().push((name, Instant::now()));
            Ok(Stopped::Stopped)
        })
    });
    (EtwSession::stand_in(ring, pumps.into()), ends)
}

/// The second session is stopped though the wait for the first one's thread
/// used all the time there was, and both waits end within it.
#[test]
fn cmdline_ac_019_the_two_waits_share_five_seconds() {
    assert_eq!(PUMP_JOIN_TIMEOUT, Duration::from_secs(5));
    let (mut session, ends) = never_ending(Arc::new(EventRing::new(1)));
    let since = Instant::now();
    session.stop();
    let took = since.elapsed();
    assert!(
        took >= PUMP_JOIN_TIMEOUT && took < PUMP_JOIN_TIMEOUT + MARGIN,
        "{took:?}"
    );
    let ends = ends.lock().unwrap();
    let names: Vec<&str> = ends.iter().map(|(name, _)| *name).collect();
    assert_eq!(names, STAND_INS, "each stopped once, in their order");
    assert!(ends[1].1 - ends[0].1 >= PUMP_JOIN_TIMEOUT);

    let again = Instant::now();
    session.stop();
    drop(session);
    assert!(again.elapsed() < MARGIN, "stopped once is stopped");
}

/// A `PRESHUTDOWN` with both threads hung: the run makes its final request,
/// with the events that waited, and ends inside its 8 seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cmdline_ac_019_a_preshutdown_still_makes_its_final_request() {
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    let common::SecureFixture {
        mut config,
        identity,
        trust_anchor: _anchor,
    } = common::secure_fixture(&mock.base_url, &pki);
    config.heartbeat.interval_seconds = 3600;
    let ring = Arc::new(EventRing::new(16));
    let (session, _ends) = never_ending(Arc::clone(&ring));
    let options = SecureOptions {
        sets: None,
        response: Setup::console(&config),
        power: Arc::default(),
    };
    let (stop, stopped) = watch::channel(None);
    let run = tokio::spawn(cg_agent::run_secure_with(
        config,
        identity,
        Capture::Open(session),
        service::stop_requested_within(stopped),
        options,
    ));
    let answered = || mock.received_count() == 1;
    assert!(common::wait_until(Duration::from_secs(10), answered).await);
    common::enqueue_launches(&ring, 1..=3);

    let since = Instant::now();
    service::request_stop(&stop, StopCause::Preshutdown);
    let outcome = tokio::time::timeout(Duration::from_secs(20), run)
        .await
        .expect("the stop ends")
        .expect("join")
        .expect("a stop outcome");
    let took = since.elapsed();
    assert_eq!(outcome, StopOutcome::Completed { undelivered: 0 });
    assert!(took < Duration::from_secs(8), "{took:?}");
    let received = mock.received();
    let last = received.last().expect("a final request");
    assert_eq!(common::envelope_status(last), "going_offline");
    assert_eq!(common::envelope_pids(last), [1, 2, 3]);
}
