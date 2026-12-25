//! SPEC-036 silent_ac_016 (its Amendment 2026-12-25, §1), on a computer with
//! Modern Standby, which announces no suspend: its display off makes one
//! request at once without holding Windows back, every request while it is off
//! says `suspend`, and the display on or dimmed ends it. The service registers
//! for the display's state on such a computer alone; here the events come
//! through the seam of `silence`. The member is Windows', and so is this file.
#![cfg(windows)]

mod common;
mod silence;

use std::sync::Arc;
use std::time::Duration;

use cg_agent::power::PowerEvent::{DisplayOff, DisplayOn, Resume, Suspend};
use cg_agent::service::StopCause::Shutdown;
use silence::{attempts, leaving, settled, tell, Run, SlowToRead};

const AGENT_ID: &str = "01934abc-def0-7000-89ab-0000000000d5";

/// What the handler takes when it only signals.
const AT_ONCE: Duration = Duration::from_millis(200);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_ac_016_the_display_off_and_on() {
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    let run = Run::start(&pki, &mock.base_url, [], |_| {});
    settled(&mock).await;

    // Windows' answer to the registration: the display is on. Nothing is due.
    tell(&run.power, DisplayOn).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(mock.attempts().len(), 1);

    // Off: one request at once, with the events that wait.
    common::enqueue_launches(&run.ring, 1..=2);
    let held = tell(&run.power, DisplayOff).await;
    assert!(held < AT_ONCE, "{held:?}");
    assert!(
        common::wait_until(Duration::from_secs(2), || mock.attempts().len() == 2).await,
        "at once, and not when the batch comes due"
    );
    let off = attempts(&mock, 2).await.remove(1);
    assert_eq!(common::envelope_status(&off.envelope), "online");
    assert_eq!(common::envelope_pids(&off.envelope), [1, 2]);
    assert_eq!(leaving(&off.envelope).as_deref(), Some("suspend"));

    // Every request while it is off, also when Windows resumed on its own
    // with the display off: any of them can be the last.
    common::enqueue_launches(&run.ring, 3..=3);
    let still = attempts(&mock, 3).await.remove(2);
    assert_eq!(leaving(&still.envelope).as_deref(), Some("suspend"));
    tell(&run.power, Suspend).await;
    tell(&run.power, Resume).await;
    common::enqueue_launches(&run.ring, 4..=4);
    let dark = attempts(&mock, 5).await.remove(4);
    assert_eq!(common::envelope_pids(&dark.envelope), [4]);
    assert_eq!(leaving(&dark.envelope).as_deref(), Some("suspend"));

    // On, or dimmed, which the service tells apart from off alone.
    let held = tell(&run.power, DisplayOn).await;
    assert!(held < AT_ONCE, "{held:?}");
    common::enqueue_launches(&run.ring, 5..=5);
    let on = attempts(&mock, 6).await.remove(5);
    assert_eq!(leaving(&on.envelope), None);

    // The display turned on ends a suspend as well.
    tell(&run.power, Suspend).await;
    tell(&run.power, DisplayOn).await;
    common::enqueue_launches(&run.ring, 6..=6);
    let awake = attempts(&mock, 8).await;
    assert_eq!(
        leaving(&awake[6].envelope).as_deref(),
        Some("suspend"),
        "the suspend's own"
    );
    assert_eq!(leaving(&awake[7].envelope), None);

    // A shutdown while the display is off is a shutdown.
    tell(&run.power, DisplayOff).await;
    attempts(&mock, 9).await;
    run.stopped_by(Shutdown).await;
    let last = mock.received().pop().expect("the final request");
    assert_eq!(leaving(&last).as_deref(), Some("shutdown"));
}

/// A display already off when Windows answers the registration sets the state
/// and asks for no request; the next one that is due says it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_ac_016_the_first_notification_only_sets_the_state() {
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    let run = Run::start(&pki, &mock.base_url, [], |_| {});
    settled(&mock).await;
    tell(&run.power, DisplayOff).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(mock.attempts().len(), 1, "no request of its own");
    common::enqueue_launches(&run.ring, 1..=1);
    let due = attempts(&mock, 2).await.remove(1);
    assert_eq!(leaving(&due.envelope).as_deref(), Some("suspend"));
    run.stopped_by(Shutdown).await;
}

/// The display holds nobody back, so it lets no request go: what is under way
/// ends, and the one it asked for comes after, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_ac_016_the_display_lets_no_request_go() {
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    let host = SlowToRead::new();
    let acts = Arc::clone(&host);
    let run = Run::start_with(&pki, &mock.base_url, [], |_| {}, Some(acts));
    settled(&mock).await;
    tell(&run.power, DisplayOn).await;
    let before = host.count();
    tell(&run.power, DisplayOff).await;
    let asked = attempts(&mock, 2).await.remove(1);
    assert_eq!(leaving(&asked.envelope).as_deref(), Some("suspend"));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(run.power.let_go(), 0, "a display lets none go");
    assert_eq!(host.count() - before, 1, "one reading for one request");
    assert_eq!(mock.attempts().len(), 2);
    run.stopped_by(Shutdown).await;
}

/// The display's request is not waited for, whatever the server does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_ac_016_the_display_never_holds_the_handler() {
    let pki = common::generate_test_pki(AGENT_ID);
    let stalled: common::Responder =
        Arc::new(|e| (leaving(e).as_deref() == Some("suspend")).then_some(common::STALL));
    let mock = common::TlsMockServer::start_with_responder(&pki, stalled).await;
    let run = Run::start(&pki, &mock.base_url, [], |_| {});
    settled(&mock).await;
    for event in [DisplayOn, DisplayOff] {
        let held = tell(&run.power, event).await;
        assert!(held < AT_ONCE, "{event:?}: {held:?}");
    }
    let asked = attempts(&mock, 2).await.remove(1);
    assert_eq!(asked.status, common::STALL);
    run.stopped_by(Shutdown).await;
}
