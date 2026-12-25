//! SPEC-024 install_ac_020 (its Amendment 2026-12-25): a stop that Windows
//! asks for with `PRESHUTDOWN`, before it shuts the other services down, has 9
//! seconds in all and 8 of them for the run, and a `STOP` keeps its 60 and 58.
//!
//! Only Windows can send that control, so these tests drive the code behind
//! the service's control handler: the cause it records, the run it ends, the
//! watchdog beside it and the outcome the service reports. That `RUNNING`
//! accepts the three controls is read from the SCM in
//! `install_ac_007_service.rs` and `install_ac_004_custody_service.rs`; the
//! control's word in the log is `install_ac_018_stop_control.rs`'s; and a
//! shutdown of Windows is E6's, on a real machine.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use cg_agent::config::HeartbeatConfig;
use cg_agent::etw::EventRing;
use cg_agent::response::Setup;
use cg_agent::service::{self, ServiceExit, StopCause, EVENT_DEADLINE};
use cg_agent::{Capture, SecureOptions, PENDING_FINAL_REQUEST};
use tokio::sync::watch;

const AGENT_ID: &str = "01934abc-def0-7000-89ab-0000000000c3";

/// What Windows waits for a service that got the control, unless the service
/// sets another time (Microsoft, `SERVICE_PRESHUTDOWN_INFO`).
const WINDOWS_WAITS: Duration = Duration::from_secs(10);

/// The whole of point 2 on a run whose server never answers, not even its
/// first heartbeat, under the default request timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn install_ac_020_a_stop_by_preshutdown_ends_within_nine_seconds() {
    let pki = common::generate_test_pki(AGENT_ID);
    let silent: common::Responder = Arc::new(|_| Some(common::STALL));
    let mock = common::TlsMockServer::start_with_responder(&pki, silent).await;
    let common::SecureFixture {
        mut config,
        identity,
        trust_anchor: _anchor,
    } = common::secure_fixture(&mock.base_url, &pki);
    config.heartbeat = HeartbeatConfig::default();
    assert_eq!(
        config.heartbeat.request_timeout_seconds, 10,
        "a request outlives the stop"
    );
    let ring = Arc::new(EventRing::new(16));
    common::enqueue_launches(&ring, 1..=3);

    let (stop, stopped) = watch::channel(None);
    let options = SecureOptions {
        sets: None,
        response: Setup::console(&config),
        power: Arc::default(),
    };
    let run = tokio::spawn(cg_agent::run_secure_with(
        config,
        identity,
        Capture::Ring(ring),
        service::stop_requested_within(stopped.clone()),
        options,
    ));
    assert!(
        common::wait_until(Duration::from_secs(10), || !mock.attempts().is_empty()).await,
        "the first heartbeat, which nothing answers"
    );

    let control = Instant::now();
    service::request_stop(&stop, StopCause::Preshutdown);
    let outcome = tokio::time::timeout(Duration::from_secs(20), run)
        .await
        .expect("the stop ends")
        .expect("join");
    let took = control.elapsed();
    assert!(
        took >= Duration::from_millis(7_900) && took < Duration::from_secs(9),
        "the run takes its 8 s and leaves the service time to say so: {took:?}"
    );
    let last = mock.attempts().pop().expect("an attempt");
    assert_eq!(common::envelope_status(&last.envelope), "going_offline");

    let exit = ServiceExit::of_run(outcome, &stopped);
    assert_eq!(exit.specific_code(), Some(12));
    let entry = exit.entry();
    assert_eq!((entry.id, entry.error), (EVENT_DEADLINE, true));
    for said in [
        "within its 9 s deadline",
        PENDING_FINAL_REQUEST,
        "not delivered: 3",
    ] {
        assert!(entry.text.contains(said), "{said}: {}", entry.text);
    }
}

/// The times of each cause, and the deadline the watchdog ends the service at
/// whatever the run is doing: the first cause's, a second one changing
/// nothing.
#[tokio::test(start_paused = true)]
async fn install_ac_020_each_cause_has_its_own_time() {
    use StopCause::{LogFailure, Preshutdown, Shutdown, Stop};
    let seconds = Duration::from_secs;
    for (causes, deadline, budget) in [
        (&[Preshutdown][..], 9, 8),
        (&[Preshutdown, Shutdown][..], 9, 8),
        (&[Stop][..], 60, 58),
        (&[Stop, Preshutdown][..], 60, 58),
        (&[Shutdown][..], 60, 58),
        (&[LogFailure][..], 60, 58),
    ] {
        let (stop, stopped) = watch::channel(None);
        let watchdog = tokio::spawn(service::stop_overdue(stopped.clone()));
        let run = tokio::spawn(service::stop_requested_within(stopped));
        // No stop, no deadline.
        tokio::time::sleep(seconds(3600)).await;
        assert!(!watchdog.is_finished() && !run.is_finished(), "{causes:?}");

        let control = tokio::time::Instant::now();
        for cause in causes {
            service::request_stop(&stop, *cause);
        }
        assert_eq!(
            run.await.expect("join").budget,
            Some(seconds(budget)),
            "{causes:?}"
        );
        assert_eq!(control.elapsed(), Duration::ZERO, "{causes:?}: at once");
        assert_eq!(
            watchdog.await.expect("join"),
            seconds(deadline),
            "{causes:?}"
        );
        let took = control.elapsed();
        assert!(
            took >= seconds(deadline) && took < seconds(deadline) + Duration::from_millis(10),
            "{causes:?}: {took:?}"
        );
        // Windows' own time ends no earlier than what the service says.
        if causes[0] == Preshutdown {
            assert!(seconds(deadline) < WINDOWS_WAITS);
        }
    }
}

/// Entry 1003 names the deadline that expired.
#[test]
fn install_ac_020_the_entry_names_the_deadline_that_expired() {
    for (cause, said) in [
        (StopCause::Preshutdown, "within its 9 s deadline"),
        (StopCause::Stop, "within its 60 s deadline"),
    ] {
        let exit = ServiceExit::DeadlineExpired {
            deadline: cause.deadline(),
            pending: service::PENDING_UNKNOWN,
            undelivered: None,
        };
        assert_eq!(exit.specific_code(), Some(12));
        let entry = exit.entry();
        assert_eq!((entry.id, entry.error), (EVENT_DEADLINE, true));
        assert!(entry.text.contains(said), "{}", entry.text);
        assert!(entry.text.contains(service::PENDING_UNKNOWN));
    }
}
