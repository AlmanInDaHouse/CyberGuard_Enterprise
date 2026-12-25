//! SPEC-037 response_ac_002 (at most once): the file holds the order before
//! the act begins; with a write that fails there is no act; an order cut
//! short between the write and the act is `interrupted` at the next start and
//! not repeated; one received again after it was accepted is neither acted on
//! nor reported again.

mod response;

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cg_agent::response::{Detail, Fault, Moment, Outcome};
use chrono::{DateTime, Utc};
use response::{Call, Host};
use serde_json::Value;

const BOUND: Duration = Duration::from_secs(10);

fn state_file() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("response.json");
    (dir, path)
}

/// The accepted orders of the file: their ids and whether each has a report.
fn orders(path: &Path) -> Vec<(String, bool)> {
    response::file(path)["orders"]
        .as_array()
        .expect("orders")
        .iter()
        .map(|order| (response::id(order), !order["report"].is_null()))
        .collect()
}

#[test]
fn response_ac_002_the_file_holds_the_order_before_the_act_begins() {
    let (_dir, path) = state_file();
    let host = Host::new();
    let seen: Arc<Mutex<Option<Value>>> = Arc::default();
    {
        let (seen, path) = (Arc::clone(&seen), path.clone());
        host.on_kill(move |_| *seen.lock().unwrap() = Some(response::file(&path)));
    }
    let (channel, _guard) = response::start(response::setup(Some(&path), &host));
    let order = response::kill(4, 100);
    channel.offer(response::answer(std::slice::from_ref(&order)).as_bytes());
    response::wait_results(&channel, 1);

    let during = seen.lock().unwrap().clone().expect("the act ran");
    assert_eq!(during["last_sequence"], 4, "the sequence: {during:#}");
    let written = &during["orders"][0];
    assert_eq!(written["command_id"], order["command_id"], "the id");
    assert_eq!(written["sequence"], 4);
    assert_eq!(written["expires_at"], order["expires_at"], "the expiry");
    assert!(written["report"].is_null(), "no outcome yet: {during:#}");
    // §Operational §11: the file keeps no path of a process.
    assert!(!during.to_string().contains("tool.exe"), "{during:#}");
    assert!(
        response::eventually(BOUND, || orders(&path) == [(response::id(&order), true)]),
        "the report is kept: {:#}",
        response::file(&path)
    );
}

#[test]
fn response_ac_002_a_write_that_fails_does_nothing_and_says_so() {
    let host = Host::new();
    let setup = response::setup(None, &host)
        .with_fault(|moment| (moment == Moment::WriteAccepted).then_some(Fault::Fail));
    let (channel, _guard) = response::start(setup);
    let kill = response::kill(1, 100);
    let isolate = response::order(2, "isolate");
    channel.offer(response::answer(&[kill.clone(), isolate.clone()]).as_bytes());
    let results = response::wait_results(&channel, 2);
    for (result, order) in results.iter().zip([&kill, &isolate]) {
        assert_eq!(result.command_id, response::id(order));
        assert_eq!(result.outcome, Outcome::Failed);
        assert_eq!(result.detail, Some(Detail::StateNotWritten));
        assert_eq!(result.step, None);
    }
    assert_eq!(host.calls(), [], "nothing is asked of the host");
    // The order has its outcome: received again, it is still not obeyed.
    channel.offer(response::answer(&[kill]).as_bytes());
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(host.calls(), []);
    assert_eq!(response::results(&channel).len(), 2);
}

/// The same on a real file: a directory in the state file's place refuses
/// the write.
#[test]
fn response_ac_002_a_file_that_cannot_be_written_refuses_the_act() {
    let (_dir, path) = state_file();
    let host = Host::new();
    let (channel, _guard) = response::start(response::setup(Some(&path), &host));
    std::fs::remove_file(&path).expect("the pin was written");
    std::fs::create_dir(&path).expect("a directory in its place");
    std::fs::write(path.join("inside"), b"x").expect("not empty");
    channel.offer(response::answer(&[response::kill(1, 100)]).as_bytes());
    let results = response::wait_results(&channel, 1);
    assert_eq!(results[0].detail, Some(Detail::StateNotWritten));
    assert_eq!(host.calls(), []);
}

fn interrupted_at_the_next_start(path: &Path, order: &Value) {
    let host = Host::new();
    let (channel, _guard) = response::start(response::setup(Some(path), &host));
    let results = response::results(&channel);
    assert_eq!(results.len(), 1, "{results:#?}");
    assert_eq!(results[0].command_id, response::id(order));
    assert_eq!(results[0].outcome, Outcome::Interrupted);
    assert_eq!((results[0].detail, results[0].step), (None, None));
    assert_eq!(channel.body().0.last_sequence, 9, "the mark survives");
    // The server sends it until it knows the outcome: it is not repeated.
    channel.offer(response::answer(std::slice::from_ref(order)).as_bytes());
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(host.calls(), [], "an interrupted order is never obeyed");
    assert_eq!(response::results(&channel).len(), 1);
}

#[test]
fn response_ac_002_a_crash_between_the_write_and_the_act_is_interrupted() {
    let (_dir, path) = state_file();
    let host = Host::new();
    let setup = response::setup(Some(&path), &host)
        .with_fault(|moment| (moment == Moment::Act).then_some(Fault::Crash));
    let (channel, guard) = response::start(setup);
    let order = response::kill(9, 100);
    channel.offer(response::answer(std::slice::from_ref(&order)).as_bytes());
    assert!(
        response::eventually(BOUND, || orders(&path) == [(response::id(&order), false)]),
        "the order is written"
    );
    drop(guard);
    assert_eq!(host.calls(), [], "the act never began");
    interrupted_at_the_next_start(&path, &order);
}

/// The same with an ordinary stop: one that begins between the write and the
/// act leaves the act undone.
#[test]
fn response_ac_002_a_stop_between_the_write_and_the_act_is_interrupted() {
    let (_dir, path) = state_file();
    let host = Host::new();
    let stopping: Arc<Mutex<Option<Arc<cg_agent::response::Channel>>>> = Arc::default();
    let setup = {
        let stopping = Arc::clone(&stopping);
        response::setup(Some(&path), &host).with_fault(move |moment| {
            if moment == Moment::Act {
                let channel = stopping.lock().unwrap().take().expect("the channel");
                channel.stop();
            }
            None
        })
    };
    let (channel, _guard) = response::start(setup);
    *stopping.lock().unwrap() = Some(Arc::clone(&channel));
    let order = response::kill(9, 100);
    channel.offer(response::answer(std::slice::from_ref(&order)).as_bytes());
    assert!(
        response::eventually(BOUND, || stopping.lock().unwrap().is_none()),
        "the stop came"
    );
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(host.calls(), []);
    interrupted_at_the_next_start(&path, &order);
}

/// A stop leaves what waits: nothing is taken after it begins.
#[test]
fn response_ac_002_a_stopped_channel_takes_no_order() {
    let host = Host::new();
    let (channel, _guard) = response::start(response::setup(None, &host));
    channel.stop();
    channel.offer(response::answer(&[response::kill(1, 100)]).as_bytes());
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(host.calls(), []);
    assert_eq!(response::results(&channel), []);
}

#[test]
fn response_ac_002_an_order_received_again_is_neither_obeyed_nor_reported_again() {
    let (_dir, path) = state_file();
    let host = Host::new();
    let order = response::kill(1, 100);
    let body = response::answer(std::slice::from_ref(&order));
    {
        let (channel, _guard) = response::start(response::setup(Some(&path), &host));
        channel.offer(body.as_bytes());
        let reported = response::wait_results(&channel, 1);
        // Before its report is acknowledged, and after.
        channel.offer(body.as_bytes());
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(response::results(&channel), reported);
        channel.acknowledged(&reported);
        assert_eq!(response::results(&channel), []);
        channel.offer(body.as_bytes());
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(response::results(&channel), []);
        assert!(response::eventually(BOUND, || {
            response::file(&path)["orders"][0]["acknowledged"] == true
        }));
    }
    // And after a restart, within its life.
    let (channel, _guard) = response::start(response::setup(Some(&path), &host));
    channel.offer(body.as_bytes());
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(response::results(&channel), []);
    assert_eq!(host.calls().len(), 1, "obeyed once: {:#?}", host.calls());
}

/// §Operational §4: an accepted id is kept until 5 minutes after its expiry,
/// and its report until a `2xx` acknowledges it, however late.
#[test]
fn response_ac_002_an_id_is_kept_until_five_minutes_after_its_expiry() {
    let (_dir, path) = state_file();
    let host = Host::new();
    let clock: Arc<Mutex<DateTime<Utc>>> = Arc::new(Mutex::new(Utc::now()));
    let setup = {
        let clock = Arc::clone(&clock);
        response::setup(Some(&path), &host).with_clock(move || *clock.lock().unwrap())
    };
    let (channel, _guard) = response::start(setup);
    let first = response::kill(1, 100);
    let unacknowledged = response::kill(2, 101);
    channel.offer(response::answer(&[first.clone(), unacknowledged.clone()]).as_bytes());
    let reported = response::wait_results(&channel, 2);
    channel.acknowledged(&reported[..1]);

    let ids = |path: &Path| -> Vec<String> { orders(path).into_iter().map(|(id, _)| id).collect() };
    let later = |minutes: i64, seconds: i64| {
        let expiry = first["expires_at"].as_str().unwrap();
        *clock.lock().unwrap() = DateTime::parse_from_rfc3339(expiry).unwrap().to_utc()
            + chrono::Duration::minutes(minutes)
            + chrono::Duration::seconds(seconds);
    };
    // Any order writes the file: one within the 5 minutes keeps the id.
    let sign = |sequence: u64| {
        response::Signer::known().sign(response::unsigned_at(
            *clock.lock().unwrap(),
            sequence,
            "kill",
            response::kill_params(200 + sequence as u32),
        ))
    };
    later(4, 59);
    let third = sign(3);
    channel.offer(response::answer(std::slice::from_ref(&third)).as_bytes());
    response::wait_results(&channel, 2);
    assert!(response::eventually(BOUND, || ids(&path)
        == [&first, &unacknowledged, &third].map(response::id)));
    later(5, 1);
    let fourth = sign(4);
    channel.offer(response::answer(std::slice::from_ref(&fourth)).as_bytes());
    response::wait_results(&channel, 3);
    assert!(
        response::eventually(BOUND, || ids(&path)
            == [&unacknowledged, &third, &fourth].map(response::id)),
        "the acknowledged one alone goes: {:?}",
        ids(&path)
    );
    // By then `time` refuses it.
    channel.offer(response::answer(&[first]).as_bytes());
    let results = response::wait_results(&channel, 4);
    let refusal = results
        .iter()
        .find(|result| result.outcome == Outcome::Refused)
        .expect("a refusal");
    assert_eq!(refusal.step, Some(cg_agent::response::Step::Time));
    assert_eq!(
        host.calls()
            .iter()
            .filter(|call| matches!(call, Call::Kill(_)))
            .count(),
        4,
        "each obeyed once"
    );
}
