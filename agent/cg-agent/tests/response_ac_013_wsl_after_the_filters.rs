//! SPEC-037 response_ac_013 (WSL after the filters), on a host of the test's:
//! the filters, the mark, the record and the 0 come in that order; whatever
//! fails or hangs of WSL's part, the isolation is the one without it, its
//! order `done` and the state `partial`, and no heartbeat, undo or release
//! waits more than 5 seconds for it; an `isolate` on whole filters does WSL's
//! part alone; a console does none of it.

mod common;
mod response;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cg_agent::etw::EventRing;
use cg_agent::response::wsl::Record;
use cg_agent::response::{Acts, Channel, Detail, Filters, IsolationState, Outcome, Setup};
use cg_agent::{Capture, SecureOptions};
use response::{
    before_a_post, command_state, no_policy, obeyed, off, order, results, Call, Host, Touch,
    ADDRESS, AGENT_ID,
};
use serde_json::Value;

const LONG: Duration = Duration::from_secs(20);
/// What the agent waits for a registry that does not answer.
const BOUND: Duration = Duration::from_secs(5);
/// What a machine under load adds to a wait.
const SLACK: Duration = Duration::from_secs(2);

fn state(channel: &Channel) -> IsolationState {
    channel.body().0.isolation
}

/// The isolation in the file, without what is another in each run.
fn isolation(path: &Path) -> Value {
    let mut isolation = response::file(path)["isolation"].clone();
    for own in ["command_id", "since"] {
        isolation[own] = Value::Null;
    }
    isolation
}

#[test]
fn response_ac_013_the_filters_the_mark_the_record_and_the_0_in_that_order() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("response.json");
    let host = Host::new();
    let seen = Arc::new(Mutex::new(Vec::new()));
    {
        let (host, path, seen) = (Arc::downgrade(&host), path.clone(), Arc::clone(&seen));
        host.upgrade().expect("the host").wsl.on_touch({
            let host = host.clone();
            move |touch| {
                if matches!(touch, Touch::Keep | Touch::Write) {
                    let host = host.upgrade().expect("the host");
                    let phase = response::file(&path)["isolation"]["phase"].clone();
                    let kept = host.wsl.kept() != Record::None;
                    seen.lock()
                        .unwrap()
                        .push((touch, host.filters(), phase, kept));
                }
            }
        });
    }
    let (channel, _guard) = response::start(response::setup(Some(&path), &host));
    assert_eq!(obeyed(&channel, order(1, "isolate")).outcome, Outcome::Done);
    assert_eq!(
        *seen.lock().unwrap(),
        [
            (Touch::Keep, Filters::Whole, "applied".into(), false),
            (Touch::Write, Filters::Whole, "applied".into(), true),
        ]
    );
    assert_eq!(host.wsl.setting(), off());
    assert_eq!(host.wsl.kept(), Record::Of(no_policy()));
    assert_eq!(state(&channel), IsolationState::Isolated);
}

/// What there is of an isolation whose WSL part is `prepared`, right after its
/// order: its report, its calls on the filters and its file.
fn after(prepare: impl FnOnce(&Host)) -> (Arc<Host>, Vec<Call>, Value, IsolationState) {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("response.json");
    let host = Host::new();
    prepare(&host);
    let (channel, _guard) = response::start(response::setup(Some(&path), &host));
    let report = obeyed(&channel, order(1, "isolate"));
    assert_eq!((report.outcome, report.detail), (Outcome::Done, None));
    let state = state(&channel);
    (Arc::clone(&host), host.calls(), isolation(&path), state)
}

#[test]
fn response_ac_013_a_part_that_fails_leaves_the_isolation_without_it() {
    let (_, calls, file, isolated) = after(|_| {});
    assert_eq!(isolated, IsolationState::Isolated);
    for fails in [Touch::Record, Touch::Read, Touch::Keep, Touch::Write] {
        let (host, own_calls, own_file, state) = after(|host| host.wsl.fail(&[fails]));
        assert_eq!(own_calls, calls, "{fails:?}");
        assert_eq!(own_file, file, "{fails:?}");
        assert_eq!(state, IsolationState::Partial, "{fails:?}");
        assert_eq!(host.wsl.setting(), no_policy(), "{fails:?}");
        // Without a record, no 0 is tried.
        let kept = fails == Touch::Write;
        assert_eq!(host.wsl.kept() != Record::None, kept, "{fails:?}");
    }
}

/// The first answer's clock is the filters': an isolation whose WSL part
/// failed, or hangs, is undone when the other is.
#[test]
fn response_ac_013_the_first_answers_clock_is_the_filters() {
    let run = |bound: Duration, prepare: fn(&Host)| {
        let host = Host::new();
        prepare(&host);
        let since = Instant::now();
        let (channel, _guard) =
            response::start(response::setup(None, &host).with_first_answer(bound));
        channel.offer(response::answer(&[order(1, "isolate")]).as_bytes());
        assert!(response::eventually(LONG, || state(&channel) == IsolationState::Undone));
        let took = since.elapsed();
        assert!(took >= bound && took < bound + SLACK, "{took:?}");
        assert_eq!(host.filters(), Filters::None);
        assert!(host.wsl.touches().contains(&Touch::Read), "it was tried");
        host.wsl.hang(&[]);
    };
    std::thread::scope(|scope| {
        scope.spawn(|| {
            run(Duration::from_millis(1500), |host| {
                host.wsl.fail(&[Touch::Keep])
            })
        });
        // Longer than the worker is with the order.
        let bound = BOUND + Duration::from_millis(1500);
        scope.spawn(move || run(bound, |host| host.wsl.hang(&[Touch::Write])));
    });
}

/// A registry that does not answer: the host is cut at once, and marked, as
/// without this part; the order waits for 5 seconds and no more, and so does
/// the release that follows, which lifts the filters first. What lands after
/// it finds its record.
#[test]
fn response_ac_013_a_registry_that_hangs_holds_an_order_5_seconds() {
    let (_, calls, file, _) = after(|_| {});
    let run = |hangs: Touch| {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("response.json");
        let host = Host::new();
        host.wsl.hang(&[hangs]);
        let (channel, _guard) = response::start(response::setup(Some(&path), &host));
        let since = Instant::now();
        channel.offer(response::answer(&[order(1, "isolate")]).as_bytes());
        assert!(host.wait_calls(1, SLACK), "the host is cut");
        assert!(since.elapsed() < SLACK, "{hangs:?}");

        // A reading before a POST meanwhile waits for nothing.
        let reading = Instant::now();
        before_a_post(&channel);
        assert!(reading.elapsed() < SLACK);
        assert!(response::eventually(SLACK, || state(&channel) == IsolationState::Partial));
        assert!(response::eventually(SLACK, || isolation(&path) == file));
        assert_eq!(host.calls(), calls, "{hangs:?}");
        assert!(
            since.elapsed() < BOUND,
            "all of it while the registry hangs"
        );

        let done = response::wait_results(&channel, 1);
        let took = since.elapsed();
        assert!(took >= BOUND && took < BOUND + SLACK, "{hangs:?}: {took:?}");
        assert_eq!(done[0].outcome, Outcome::Done, "{hangs:?}");
        assert_eq!(state(&channel), IsolationState::Partial);
        assert_eq!(host.calls(), calls, "{hangs:?}");
        assert_eq!(isolation(&path), file, "{hangs:?}");
        channel.acknowledged(&done);

        let since = Instant::now();
        channel.offer(response::answer(&[order(2, "release")]).as_bytes());
        assert!(host.wait_calls(2, SLACK), "the filters go at once");
        let released = response::wait_results(&channel, 1);
        let took = since.elapsed();
        assert!(took >= BOUND && took < BOUND + SLACK, "{hangs:?}: {took:?}");
        assert_eq!(host.calls()[1], Call::Release);
        assert_eq!(released[0].outcome, Outcome::Failed);
        assert_eq!(released[0].detail, Some(Detail::WindowsError));
        assert_eq!(state(&channel), IsolationState::None);

        host.wsl.hang(&[]);
        assert!(
            response::eventually(LONG, || host.wsl.setting() == off()),
            "the 0 lands"
        );
        assert_eq!(host.wsl.kept(), Record::Of(no_policy()));
        assert!(response::eventually(LONG, || {
            before_a_post(&channel);
            host.wsl.kept() == Record::None
        }));
        assert_eq!(host.wsl.setting(), no_policy(), "{hangs:?}");
        assert_eq!(state(&channel), IsolationState::None);
    };
    std::thread::scope(|scope| {
        for hangs in [Touch::Record, Touch::Keep, Touch::Write] {
            scope.spawn(move || run(hangs));
        }
    });
}

/// The 5 seconds are the registry's: filters that Windows takes longer to
/// remove leave them whole.
#[test]
fn response_ac_013_filters_slow_to_go_take_nothing_from_the_registrys_time() {
    let host = Host::new();
    let (channel, _guard) = response::start(response::setup(None, &host));
    obeyed(&channel, order(1, "isolate"));
    host.release_in(BOUND + Duration::from_millis(500));
    let released = obeyed(&channel, order(2, "release"));
    assert_eq!((released.outcome, released.detail), (Outcome::Done, None));
    assert_eq!(host.wsl.setting(), no_policy());
    assert_eq!(host.wsl.kept(), Record::None);
}

/// The same for the undo of the first 5 minutes.
#[test]
fn response_ac_013_a_registry_that_hangs_holds_no_undo() {
    let host = Host::new();
    let (channel, _guard) =
        response::start(response::setup(None, &host).with_first_answer(Duration::from_millis(500)));
    host.wsl.hang(&[Touch::Write]);
    let since = Instant::now();
    channel.offer(response::answer(&[order(1, "isolate")]).as_bytes());
    // The worker is with the order for its 5 seconds, and then undoes it.
    assert!(response::eventually(SLACK, || state(&channel) == IsolationState::Partial));
    assert!(response::eventually(LONG, || state(&channel) == IsolationState::Undone));
    let took = since.elapsed();
    assert!(took < BOUND + SLACK, "{took:?}");
    assert_eq!(host.filters(), Filters::None);
    let undone = &results(&channel)[0];
    assert_eq!(undone.outcome, Outcome::Failed);
    assert_eq!(undone.detail, Some(Detail::ServerUnreachable));

    // The 0 is on its way, and its record there.
    assert_eq!(host.wsl.kept(), Record::Of(no_policy()));
    host.wsl.hang(&[]);
    assert!(response::eventually(LONG, || {
        before_a_post(&channel);
        host.wsl.kept() == Record::None
    }));
    assert_eq!(host.wsl.setting(), no_policy());
    assert_eq!(state(&channel), IsolationState::Undone);
}

/// An undo whose own giving back hangs is undone at once, and has the worker
/// for 5 seconds and no more: the next order is obeyed then.
#[test]
fn response_ac_013_an_undo_waits_5_seconds_for_what_it_gives_back() {
    let run = |hangs: Touch| {
        let host = Host::new();
        let setup = response::setup(None, &host).with_first_answer(Duration::from_millis(1500));
        let (channel, _guard) = response::start(setup);
        obeyed(&channel, order(1, "isolate"));
        assert_eq!(host.wsl.setting(), off());
        host.wsl.hang(&[hangs]);
        assert!(response::eventually(LONG, || state(&channel) == IsolationState::Undone));
        let since = Instant::now();
        let next = response::kill(2, 4242);
        channel.offer(response::answer(std::slice::from_ref(&next)).as_bytes());
        let id = response::id(&next);
        assert!(response::eventually(LONG, || {
            results(&channel).iter().any(|done| done.command_id == id)
        }));
        let took = since.elapsed();
        assert!(took >= BOUND - SLACK, "it did wait: {hangs:?}: {took:?}");
        assert!(took < BOUND + SLACK, "{hangs:?}: {took:?}");
        assert_eq!(state(&channel), IsolationState::Undone);

        host.wsl.hang(&[]);
        assert!(response::eventually(LONG, || {
            before_a_post(&channel);
            host.wsl.kept() == Record::None
        }));
        assert_eq!(host.wsl.setting(), no_policy(), "{hangs:?}");
    };
    std::thread::scope(|scope| {
        for hangs in [Touch::Record, Touch::Write, Touch::Forget] {
            scope.spawn(move || run(hangs));
        }
    });
}

/// A reading that a registry holds: the state is the filters', and the POST
/// waits less than the filters' own bound.
#[test]
fn response_ac_013_a_registry_that_hangs_holds_no_reading() {
    for filters in [Filters::None, Filters::Whole] {
        let host = Host::new();
        host.set_filters(filters);
        host.wsl.hang(&[Touch::Record, Touch::Read]);
        let (channel, _guard) = response::start(response::setup(None, &host));
        for _ in 0..2 {
            let since = Instant::now();
            before_a_post(&channel);
            assert!(since.elapsed() < Duration::from_millis(1500), "{filters:?}");
            let expected = match filters {
                Filters::Whole => IsolationState::Partial,
                _ => IsolationState::None,
            };
            assert_eq!(state(&channel), expected, "never `unknown`");
        }
        host.wsl.hang(&[]);
    }
}

/// The delivery loop, a heartbeat a second, while the registry holds an
/// order, wherever it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn response_ac_013_heartbeats_leave_on_time() {
    tokio::join!(
        heartbeats_leave_while(Touch::Record),
        heartbeats_leave_while(Touch::Read),
        heartbeats_leave_while(Touch::Keep),
        heartbeats_leave_while(Touch::Write),
    );
}

async fn heartbeats_leave_while(hangs: Touch) {
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    let body = response::answer(&[order(1, "isolate")]);
    mock.set_answer_body(Arc::new(move |_, _| Some(body.clone())));
    let host = Host::new();
    host.wsl.hang(&[hangs]);
    let common::SecureFixture {
        mut config,
        identity,
        trust_anchor: _anchor,
    } = common::secure_fixture(&mock.base_url, &pki);
    config.heartbeat.interval_seconds = 1;
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let run = tokio::spawn(cg_agent::run_secure_with(
        config,
        identity,
        Capture::Ring(Arc::new(EventRing::new(16))),
        async move {
            let _ = stopped.await;
            Some(Duration::from_secs(5)).into()
        },
        SecureOptions {
            sets: None,
            response: Setup::service(response::pinned(None), host.clone() as Arc<dyn Acts>),
            power: Arc::default(),
        },
    ));
    assert!(common::wait_until(LONG, || !host.calls().is_empty()).await);
    let began = Instant::now();
    tokio::time::sleep(BOUND + Duration::from_secs(3)).await;
    let at: Vec<Instant> = mock
        .attempts()
        .iter()
        .map(|attempt| attempt.at)
        .filter(|at| *at >= began)
        .collect();
    let longest = at
        .windows(2)
        .map(|pair| pair[1].duration_since(pair[0]))
        .max()
        .expect("POSTs");
    assert!(
        longest < Duration::from_millis(2500),
        "{hangs:?}: {longest:?}"
    );
    let last = mock.received().last().cloned().expect("a POST");
    assert_eq!(command_state(&last)["isolation"], "partial", "{hangs:?}");
    host.wsl.hang(&[]);
    stop.send(()).expect("stop");
    run.await.expect("join").expect("a stop outcome");
}

/// Point 4: under filters that are whole, an `isolate` changes nothing of
/// theirs, nor of the confirmation or the connections.
#[test]
fn response_ac_013_on_whole_filters_wsls_part_is_done_alone() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("response.json");
    let host = Host::new();
    let setup = response::setup(Some(&path), &host).with_first_answer(Duration::from_millis(1500));
    let (channel, _guard) = response::start(setup);
    obeyed(&channel, order(1, "isolate"));
    let mark = channel.connections().mark();
    channel.answered(SocketAddr::from(ADDRESS), mark);
    let confirmed = || response::file(&path)["isolation"]["phase"] == "confirmed";
    assert!(response::eventually(LONG, confirmed));
    let file = isolation(&path);

    // Someone allows WSL again: the state says it, and nobody undoes it.
    host.wsl.set(no_policy());
    before_a_post(&channel);
    assert_eq!(state(&channel), IsolationState::Partial);

    let done = obeyed(&channel, order(2, "isolate"));
    assert_eq!((done.outcome, done.detail), (Outcome::Done, None));
    assert_eq!(host.wsl.setting(), off());
    assert_eq!(state(&channel), IsolationState::Isolated);
    assert_eq!(host.calls().len(), 1, "{:#?}", host.calls());
    assert_eq!(channel.connections().mark(), mark, "no connection closes");
    assert_eq!(isolation(&path), file);
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(state(&channel), IsolationState::Isolated, "no clock began");

    let again = obeyed(&channel, order(3, "isolate"));
    assert_eq!(again.outcome, Outcome::Already);
}

/// One filter missing: today's rule for them, and WSL's part after it.
#[test]
fn response_ac_013_on_some_filters_the_set_is_put_and_then_wsls_part() {
    let host = Host::new();
    host.set_filters(Filters::Partial);
    let (channel, _guard) = response::start(response::setup(None, &host));
    assert_eq!(obeyed(&channel, order(1, "isolate")).outcome, Outcome::Done);
    assert!(matches!(host.calls().as_slice(), [Call::Isolate(_)]));
    assert_eq!(host.wsl.changes(), [Touch::Keep, Touch::Write]);
    assert_eq!(state(&channel), IsolationState::Isolated);
}

/// §Operational §7: a console isolates nothing, and does not so much as read
/// WSL's policy.
#[test]
fn response_ac_013_a_console_does_none_of_it() {
    let host = Host::new();
    let key = response::Signer::known().text();
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("response.json");
    let config = cg_agent::config::load_from_str(&format!(
        "[server]\nurl = \"https://localhost:8443\"\ntrust_anchor_path = 'ca.pem'\n\
         [agent]\nid = \"{AGENT_ID}\"\nhostname = \"TEST-PC\"\n\
         [response]\ncommand_key = \"{key}\"\nstate_path = '{}'\n",
        path.display()
    ))
    .expect("a configuration");
    let setup = Setup::console(&config).with_acts(host.clone() as Arc<dyn Acts>);
    let (channel, _guard) = response::start(setup);
    for (sequence, action) in [(1, "isolate"), (2, "release")] {
        let report = obeyed(&channel, order(sequence, action));
        assert_eq!(report.detail, Some(Detail::NotInstalled));
        before_a_post(&channel);
    }
    assert_eq!(host.wsl.touches(), []);
    assert_eq!(host.calls(), []);
}
