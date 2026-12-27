//! SPEC-037 response_ac_015 (what is read): what the filters, WSL's policy and
//! its machine say together of an isolation. The agent puts back no value that
//! someone changed until an `isolate`; a stop between the filters and the 0,
//! and an isolation an older agent made, are `partial`; `response.json` has
//! the form it had.

mod response;

use std::sync::Arc;
use std::time::Duration;

use cg_agent::response::wsl::{Record, Value};
use cg_agent::response::{Channel, Fault, Filters, Guard, IsolationState, Moment};
use response::{before_a_post, no_policy, obeyed, off, order, policy, Host, Touch};

const LONG: Duration = Duration::from_secs(10);

fn state(channel: &Channel) -> IsolationState {
    channel.body().0.isolation
}

/// An isolated host that reads whole.
fn isolated(host: &Arc<Host>) -> (Arc<Channel>, Guard) {
    let (channel, guard) = response::start(response::setup(None, host));
    obeyed(&channel, order(1, "isolate"));
    before_a_post(&channel);
    assert_eq!(state(&channel), IsolationState::Isolated);
    (channel, guard)
}

/// Point 3's table, on a host that was isolated.
#[test]
fn response_ac_015_the_state_by_the_filters_and_wsl() {
    use IsolationState as State;
    type Prepare = fn(&Host);
    let whole: [(&str, Prepare, State); 7] = [
        ("0 and no machine", |_| {}, State::Isolated),
        (
            "0 and a machine",
            |h| h.wsl.set_machine(true),
            State::Partial,
        ),
        ("no value", |h| h.wsl.set(no_policy()), State::Partial),
        ("1", |h| h.wsl.set(policy(Value::number(1))), State::Partial),
        (
            "a value not read",
            |h| h.wsl.fail(&[Touch::Read]),
            State::Partial,
        ),
        (
            "processes not read",
            |h| h.wsl.fail(&[Touch::Machine]),
            State::Partial,
        ),
        // The record says nothing of the state.
        (
            "no record",
            |h| h.wsl.set_record(Record::None),
            State::Isolated,
        ),
    ];
    for (what, prepare, expected) in whole {
        for (filters, expected) in [
            (Filters::Whole, expected),
            (Filters::Partial, State::Partial),
            (Filters::Unknown, State::Unknown),
        ] {
            let host = Host::new();
            let (channel, _guard) = isolated(&host);
            let changes = host.wsl.changes();
            prepare(&host);
            host.set_filters(filters);
            before_a_post(&channel);
            assert_eq!(state(&channel), expected, "{what}, {filters:?}");
            assert_eq!(host.wsl.changes(), changes, "{what}, {filters:?}");
        }
    }
}

/// None and a record: the isolation is over, and WSL is given back.
#[test]
fn response_ac_015_filters_someone_removed_end_wsls_part_too() {
    let host = Host::new();
    host.wsl.set(policy(Value::number(1)));
    let (channel, _guard) = isolated(&host);
    assert_eq!(host.wsl.setting(), off());
    host.set_filters(Filters::None);
    before_a_post(&channel);
    assert_eq!(state(&channel), IsolationState::ReleasedLocally);
    assert_eq!(host.wsl.setting(), policy(Value::number(1)));
    assert_eq!(host.wsl.kept(), Record::None);

    // With no record the readings that follow change nothing.
    let changes = host.wsl.changes();
    host.wsl.set(off());
    before_a_post(&channel);
    assert_eq!(host.wsl.changes(), changes);
    assert_eq!(host.wsl.setting(), off());
}

/// The processes are listed only where they decide: not before every POST of
/// a host that is not isolated.
#[test]
fn response_ac_015_a_host_that_is_not_isolated_lists_no_process() {
    let host = Host::new();
    let (channel, _guard) = response::start(response::setup(None, &host));
    before_a_post(&channel);
    assert!(!host.wsl.touches().contains(&Touch::Machine));
    assert_eq!(host.wsl.changes(), []);
    assert_eq!(state(&channel), IsolationState::None);
}

/// The order does not wait for the machine: the state says when it ended.
#[test]
fn response_ac_015_a_machine_that_ends_later_makes_it_isolated_later() {
    let host = Host::new();
    host.wsl.set_machine(true);
    let (channel, _guard) = response::start(response::setup(None, &host));
    obeyed(&channel, order(1, "isolate"));
    for _ in 0..3 {
        assert_eq!(state(&channel), IsolationState::Partial);
        before_a_post(&channel);
    }
    host.wsl.set_machine(false);
    before_a_post(&channel);
    assert_eq!(state(&channel), IsolationState::Isolated);
}

#[test]
fn response_ac_015_a_value_removed_by_hand_waits_for_an_order() {
    let host = Host::new();
    let (channel, _guard) = isolated(&host);
    host.wsl.set(no_policy());
    for _ in 0..3 {
        before_a_post(&channel);
        assert_eq!(state(&channel), IsolationState::Partial);
        assert_eq!(host.wsl.setting(), no_policy());
    }
    obeyed(&channel, order(2, "isolate"));
    assert_eq!(host.wsl.setting(), off());
    assert_eq!(state(&channel), IsolationState::Isolated);
}

/// A stop once the filters are there and before the 0 is; the next start puts
/// nothing back by itself, and an `isolate` completes it.
#[test]
fn response_ac_015_a_stop_before_the_0_is_partial() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("response.json");
    let host = Host::new();
    let setup = response::setup(Some(&path), &host)
        .with_fault(|moment| (moment == Moment::WriteApplied).then_some(Fault::Crash));
    let (channel, guard) = response::start(setup);
    channel.offer(response::answer(&[order(1, "isolate")]).as_bytes());
    assert!(host.wait_calls(1, LONG));
    std::thread::sleep(Duration::from_millis(100));
    drop((channel, guard));

    let (channel, _guard) = response::start(response::setup(Some(&path), &host));
    channel.acknowledged(&response::results(&channel));
    before_a_post(&channel);
    assert_eq!(state(&channel), IsolationState::Partial);
    assert_eq!(host.wsl.changes(), []);
    obeyed(&channel, order(2, "isolate"));
    assert_eq!(state(&channel), IsolationState::Isolated);
    assert_eq!(host.calls().len(), 1, "WSL's part alone");
}

/// `response.json` as an agent before the Amendment wrote it, of an isolation
/// the server had confirmed: it is read, and written again in the same form.
#[test]
fn response_ac_015_an_isolation_of_an_older_agent_is_partial() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("response.json");
    let of_an_older_agent = serde_json::json!({
        "format_version": 1,
        "pin": response::Signer::known().text(),
        "marks_key_id": response::Signer::known().pin().id(),
        "last_sequence": 1,
        "orders": [],
        "isolation": {
            "command_id": "01934abc-def0-7000-89ab-0000000000c2",
            "phase": "confirmed",
            "since": "2026-12-25T10:00:00.000Z",
            "server": ["192.0.2.10:8443"],
            "last_address": "192.0.2.10:8443",
            "resolvers": ["192.0.2.53"],
            "lifting": null,
        },
        "standing": { "state": "isolated", "since": "2026-12-25T10:00:00.000Z" },
    });
    std::fs::write(&path, of_an_older_agent.to_string()).expect("write the file");
    let host = Host::new();
    host.set_filters(Filters::Whole);
    let (channel, _guard) = response::start(response::setup(Some(&path), &host));
    before_a_post(&channel);
    assert_eq!(state(&channel), IsolationState::Partial);
    assert_eq!(host.wsl.changes(), []);

    let mut written = response::file(&path);
    assert_eq!(written["standing"]["state"], "partial");
    written["standing"] = of_an_older_agent["standing"].clone();
    assert_eq!(written, of_an_older_agent, "the form of before");

    obeyed(&channel, order(2, "isolate"));
    assert_eq!(state(&channel), IsolationState::Isolated);
    assert_eq!(host.calls(), [], "WSL's part alone");
}
