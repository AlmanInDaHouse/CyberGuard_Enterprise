//! SPEC-036 silent_ac_016 (its Amendment 2026-12-25, §1): the final request
//! says why the service leaves. Only Windows sends a shutdown's controls and
//! no test shuts it down, so each cause is given to the code behind the
//! service's control handler (`install_ac_018` holds the controls to their
//! causes). The member is Windows', and so is this file.
#![cfg(windows)]

mod common;
mod silence;

use std::sync::Arc;
use std::time::Duration;

use cg_agent::power::PowerEvent;
use cg_agent::service::{StopCause, PRESHUTDOWN_DEADLINE};
use cg_agent::StopOutcome;
use silence::{attempts, leaving, settled, telling, Run, HELD_AT_MOST};
use StopCause::{LogFailure, Preshutdown, Shutdown, Stop};

const AGENT_ID: &str = "01934abc-def0-7000-89ab-0000000000d3";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_ac_016_the_final_request_says_what_stopped_the_service() {
    let pki = common::generate_test_pki(AGENT_ID);
    for (causes, word) in [
        (&[Stop][..], "stop"),
        (&[LogFailure][..], "stop"),
        (&[Shutdown][..], "shutdown"),
        (&[Preshutdown][..], "shutdown"),
        // The first control stands, as it does for the stop's time.
        (&[Preshutdown, Shutdown][..], "shutdown"),
        (&[Stop, Shutdown][..], "stop"),
    ] {
        let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
        let run = Run::start(&pki, &mock.base_url, [], |_| {});
        settled(&mock).await;
        for cause in causes {
            run.request_stop(*cause);
        }
        assert_eq!(
            run.ended().await,
            StopOutcome::Completed { undelivered: 0 },
            "{causes:?}"
        );
        let [first, last] = &mock.received()[..] else {
            panic!("{causes:?}: a heartbeat and the final request");
        };
        assert_eq!(leaving(first), None, "{causes:?}: it goes on");
        assert_eq!(common::envelope_status(last), "going_offline");
        assert_eq!(leaving(last).as_deref(), Some(word), "{causes:?}");
    }
}

/// A stop that begins during a suspend wins: the suspend's request, which
/// nothing answers, is let go with the handler that waits for it, and the
/// final one carries its events and says `shutdown`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_ac_016_a_stop_during_a_suspend_wins() {
    let pki = common::generate_test_pki(AGENT_ID);
    let stalled: common::Responder =
        Arc::new(|e| (leaving(e).as_deref() == Some("suspend")).then_some(common::STALL));
    let mock = common::TlsMockServer::start_with_responder(&pki, stalled).await;
    let run = Run::start(&pki, &mock.base_url, [], |_| {});
    settled(&mock).await;
    common::enqueue_launches(&run.ring, 1..=3);

    let handler = telling(&run.power, PowerEvent::Suspend);
    let suspend = attempts(&mock, 2).await.remove(1);
    assert_eq!(common::envelope_status(&suspend.envelope), "online");
    run.request_stop(Preshutdown);
    let outcome = tokio::time::timeout(PRESHUTDOWN_DEADLINE, run.ended())
        .await
        .expect("within the stop's own time");
    assert_eq!(outcome, StopOutcome::Completed { undelivered: 0 });
    let held = handler.join().expect("the handler's thread");
    assert!(held < HELD_AT_MOST, "{held:?}");

    let last = mock.attempts().pop().expect("an attempt");
    assert_eq!(common::envelope_status(&last.envelope), "going_offline");
    assert_eq!(leaving(&last.envelope).as_deref(), Some("shutdown"));
    assert_eq!(common::envelope_pids(&last.envelope), [1, 2, 3]);
    assert_eq!(
        common::envelope_sequence(&last.envelope),
        common::envelope_sequence(&suspend.envelope),
        "the same batch, under its own number"
    );
}

/// The other way round: a suspend told to a service that has stopped finds no
/// one to make its request, and does not wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_ac_016_a_suspend_after_the_stop_does_not_wait() {
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    let run = Run::start(&pki, &mock.base_url, [], |_| {});
    settled(&mock).await;
    let power = Arc::clone(&run.power);
    run.stopped_by(Stop).await;
    let held = silence::tell(&power, PowerEvent::Suspend).await;
    assert!(held < Duration::from_millis(500), "{held:?}");
    let last = mock.received().pop().expect("the final request");
    assert_eq!(leaving(&last).as_deref(), Some("stop"));
}
