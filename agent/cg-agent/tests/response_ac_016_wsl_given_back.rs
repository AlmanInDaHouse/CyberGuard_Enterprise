//! SPEC-037 response_ac_016 (its end): WSL is given back at every end of an
//! isolation, once the filters are gone and not before; a value Windows
//! refuses to give back is told, never as a host still isolated, and tried
//! again at each reading.

mod response;

use std::time::Duration;

use cg_agent::response::wsl::{Record, Value};
use cg_agent::response::{Acts as _, Channel, Detail, Filters, IsolationState, Outcome};
use response::{before_a_post, no_policy, obeyed, off, order, policy, results, Host, Touch};

const LONG: Duration = Duration::from_secs(10);
const SHORT: Duration = Duration::from_millis(1500);
/// What each step of the giving back is on Windows.
const STEPS: [Touch; 3] = [Touch::Write, Touch::RemoveKey, Touch::Forget];

fn state(channel: &Channel) -> IsolationState {
    channel.body().0.isolation
}

#[test]
fn response_ac_016_filters_windows_does_not_remove_leave_wsl_off() {
    let host = Host::new();
    let (channel, _guard) = response::start(response::setup(None, &host));
    obeyed(&channel, order(1, "isolate"));
    let changes = host.wsl.changes();
    host.fail_with(Some(Detail::FilteringPlatform));
    let report = obeyed(&channel, order(2, "release"));
    assert_eq!(report.outcome, Outcome::Failed);
    assert_eq!(report.detail, Some(Detail::FilteringPlatform));
    before_a_post(&channel);
    assert_eq!(state(&channel), IsolationState::Isolated);
    assert_eq!(host.wsl.changes(), changes);
    assert_eq!(host.wsl.setting(), off());

    host.fail_with(None);
    assert_eq!(obeyed(&channel, order(3, "release")).outcome, Outcome::Done);
    assert_eq!(host.wsl.setting(), no_policy());
}

/// The same for an undo.
#[test]
fn response_ac_016_an_undo_windows_refuses_leaves_wsl_off() {
    let host = Host::new();
    let (channel, _guard) = response::start(response::setup(None, &host).with_first_answer(SHORT));
    obeyed(&channel, order(1, "isolate"));
    host.fail_with(Some(Detail::FilteringPlatform));
    assert!(host.wait_calls(2, LONG), "the lift is tried");
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(host.wsl.setting(), off());
    assert_eq!(state(&channel), IsolationState::Isolated);
}

/// The host has its network: `failed`, `windows_error` and `none`, and not
/// the word the runbook reads as a host still isolated. The next reading
/// tries again.
#[test]
fn response_ac_016_a_release_that_leaves_wsl_off_is_failed_and_tried_again() {
    for fails in STEPS.into_iter().chain([Touch::Record, Touch::Read]) {
        let host = Host::new();
        let (channel, _guard) = response::start(response::setup(None, &host));
        obeyed(&channel, order(1, "isolate"));
        host.wsl.fail(&[fails]);
        let report = obeyed(&channel, order(2, "release"));
        assert_eq!(report.outcome, Outcome::Failed, "{fails:?}");
        assert_eq!(report.detail, Some(Detail::WindowsError), "{fails:?}");
        assert_eq!(state(&channel), IsolationState::None);
        assert_eq!(host.filters(), Filters::None);
        assert_ne!(host.wsl.kept(), Record::None, "{fails:?}");

        before_a_post(&channel);
        assert_ne!(host.wsl.kept(), Record::None, "{fails:?}");
        assert_eq!(state(&channel), IsolationState::None);

        host.wsl.fail(&[]);
        before_a_post(&channel);
        assert_eq!(host.wsl.setting(), no_policy(), "{fails:?}");
        assert_eq!(host.wsl.kept(), Record::None, "{fails:?}");
        assert_eq!(host.calls().len(), 2, "no filter was touched again");
    }
}

#[test]
fn response_ac_016_a_second_release_is_not_already_while_a_record_is_there() {
    let host = Host::new();
    host.wsl.set(policy(Value::number(1)));
    let (channel, _guard) = response::start(response::setup(None, &host));
    obeyed(&channel, order(1, "isolate"));
    host.wsl.fail(&[Touch::Write]);
    obeyed(&channel, order(2, "release"));
    let again = obeyed(&channel, order(3, "release"));
    assert_eq!(again.outcome, Outcome::Failed);
    assert_eq!(again.detail, Some(Detail::WindowsError));

    host.wsl.fail(&[]);
    assert_eq!(obeyed(&channel, order(4, "release")).outcome, Outcome::Done);
    assert_eq!(host.wsl.setting(), policy(Value::number(1)));
    assert_eq!(
        obeyed(&channel, order(5, "release")).outcome,
        Outcome::Already
    );
}

#[test]
fn response_ac_016_an_undo_that_leaves_wsl_off_is_undone_and_tried_again() {
    let host = Host::new();
    let (channel, _guard) = response::start(response::setup(None, &host).with_first_answer(SHORT));
    channel.offer(response::answer(&[order(1, "isolate")]).as_bytes());
    assert!(response::eventually(LONG, || host.wsl.setting() == off()));
    host.wsl.fail(&[Touch::Write]);
    assert!(response::eventually(LONG, || state(&channel) == IsolationState::Undone));
    before_a_post(&channel);
    assert_eq!(results(&channel)[0].detail, Some(Detail::ServerUnreachable));
    assert_eq!(host.wsl.setting(), off());

    host.wsl.fail(&[]);
    before_a_post(&channel);
    assert_eq!(host.wsl.setting(), no_policy());
    assert_eq!(state(&channel), IsolationState::Undone);
}

/// An undo that Windows lets do all of it needs no reading after it.
#[test]
fn response_ac_016_an_undo_gives_wsl_back() {
    let host = Host::new();
    let (channel, _guard) = response::start(response::setup(None, &host).with_first_answer(SHORT));
    channel.offer(response::answer(&[order(1, "isolate")]).as_bytes());
    assert!(response::eventually(LONG, || host.wsl.setting() == off()));
    assert!(response::eventually(LONG, || host.wsl.kept() == Record::None));
    assert_eq!(host.wsl.setting(), no_policy());
    assert_eq!(state(&channel), IsolationState::Undone);
}
