//! SPEC-037 §Operational §7 and SPEC-024's second Amendment 2026-12-25,
//! points 3 and 4: what `response.json` holds, what a missing, damaged or
//! insecure one becomes, and what a key given to the agent keeps of it. The
//! marks it keeps are what holds an order to one act (response_ac_002).
//!
//! The custody names the current user where the service's names SYSTEM
//! (`custody_fixtures`): an unelevated process creates no object of SYSTEM's.

#[cfg(windows)]
mod custody_fixtures;
mod response;

use std::path::{Path, PathBuf};
use std::time::Duration;

use cg_agent::response::state::{Opening, PinChange, State, StateFile};
use cg_agent::response::{IsolationState, Outcome};
use response::{Host, Signer};
use serde_json::{json, Value};

fn dir() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("response.json");
    (dir, path)
}

fn open(path: &Path) -> State {
    State::open(StateFile::console(path))
}

/// A file the agent wrote with orders 1 and 2 obeyed, pinned to the known
/// key.
fn used(path: &Path) -> Vec<Value> {
    let host = Host::new();
    let (channel, _guard) = response::start(response::setup(Some(path), &host));
    let orders = vec![response::kill(1, 100), response::kill(2, 101)];
    channel.offer(response::answer(&orders).as_bytes());
    response::wait_results(&channel, 2);
    assert!(response::eventually(Duration::from_secs(10), || {
        response::file(path)["orders"]
            .as_array()
            .is_some_and(|orders| orders.iter().all(|order| !order["report"].is_null()))
    }));
    orders
}

#[test]
fn response_ac_002_a_missing_file_is_replaced_by_one_with_no_pin() {
    let (_dir, path) = dir();
    let state = open(&path);
    assert_eq!(state.opening(), &Opening::Missing);
    assert!(state.document().pin().is_none());
    assert_eq!(state.document().last_sequence, 0);
    let written = response::file(&path);
    assert_eq!(written["format_version"], 1);
    assert_eq!(written["pin"], Value::Null);
    // Read again, it is what it was.
    assert_eq!(open(&path).opening(), &Opening::Read);
}

#[test]
fn response_ac_002_a_damaged_file_keeps_the_pin_when_it_can_be_read() {
    let (_dir, path) = dir();
    used(&path);
    let mut damaged = response::file(&path);
    damaged["last_sequence"] = json!("two");
    std::fs::write(&path, damaged.to_string()).unwrap();
    let state = open(&path);
    assert_eq!(state.opening(), &Opening::Replaced { pin_kept: true });
    assert_eq!(
        state.document().pin().expect("the pin").id(),
        Signer::known().pin().id()
    );
    assert_eq!(state.document().last_sequence, 0, "the sequence is lost");
    assert_eq!(open(&path).opening(), &Opening::Read, "and it was replaced");

    std::fs::write(&path, b"{ \"pin\": \"no key\"").unwrap();
    let state = open(&path);
    assert_eq!(state.opening(), &Opening::Replaced { pin_kept: false });
    assert!(state.document().pin().is_none());
}

/// A format this agent does not know is one it cannot parse.
#[test]
fn response_ac_002_a_later_format_is_not_read() {
    let (_dir, path) = dir();
    used(&path);
    let mut later = response::file(&path);
    later["format_version"] = json!(2);
    std::fs::write(&path, later.to_string()).unwrap();
    assert_eq!(open(&path).opening(), &Opening::Replaced { pin_kept: true });
}

#[test]
fn response_ac_002_the_same_key_writes_nothing() {
    let (_dir, path) = dir();
    used(&path);
    let before = std::fs::read(&path).unwrap();
    // A file with the same content and another spelling: a write would undo it.
    let spelled = [b"  ".as_slice(), &before].concat();
    std::fs::write(&path, &spelled).unwrap();
    let change = open(&path).set_pin(Some(&Signer::known().pin()));
    assert_eq!(change, Ok(PinChange::Unchanged));
    assert_eq!(std::fs::read(&path).unwrap(), spelled);
}

#[test]
fn response_ac_002_another_key_takes_the_marks_and_the_orders_with_it() {
    let (_dir, path) = dir();
    let orders = used(&path);
    let other = Signer::other();
    let mut state = open(&path);
    assert_eq!(
        state.set_pin(Some(&other.pin())),
        Ok(PinChange::Changed {
            from: Some(Signer::known().pin().id().to_string()),
            to: Some(other.pin().id().to_string()),
        })
    );
    assert_eq!(state.document().last_sequence, 0);
    let written = response::file(&path);
    assert_eq!(written["orders"], json!([]), "{written:#}");
    assert!(!written.to_string().contains(&response::id(&orders[0])));
}

/// `none` keeps the marks with the id of the key they belong to: the first
/// key given again takes no order twice.
#[test]
fn response_ac_002_no_key_keeps_the_marks_for_the_key_they_belong_to() {
    let (_dir, path) = dir();
    let orders = used(&path);
    let known = Signer::known().pin();
    let mut state = open(&path);
    assert_eq!(
        state.set_pin(None),
        Ok(PinChange::Changed {
            from: Some(known.id().to_string()),
            to: None,
        })
    );
    assert_eq!(state.set_pin(None), Ok(PinChange::Unchanged));
    {
        // The agent reports no key, the sequence it holds, and obeys nothing.
        let host = Host::new();
        let setup = cg_agent::response::Setup::service(state, host.clone());
        let (channel, _guard) = response::start(setup);
        let (command_state, _) = channel.body();
        assert_eq!(command_state.key_id, None);
        assert_eq!(command_state.last_sequence, 2);
        channel.offer(response::answer(&[response::kill(3, 102)]).as_bytes());
        assert!(response::eventually(Duration::from_secs(5), || {
            response::results(&channel)
                .iter()
                .any(|result| result.outcome == Outcome::Refused)
        }));
        assert_eq!(host.calls(), []);
    }
    let host = Host::new();
    let (channel, _guard) = response::start(response::setup(Some(&path), &host));
    assert_eq!(
        channel.body().0.last_sequence,
        2,
        "the first key's sequence"
    );
    channel.offer(response::answer(&orders).as_bytes());
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(host.calls(), [], "neither order is taken twice");
}

/// Another key after `none`: the marks were not its own.
#[test]
fn response_ac_002_another_key_after_none_starts_its_own_marks() {
    let (_dir, path) = dir();
    used(&path);
    open(&path).set_pin(None).expect("written");
    let mut state = open(&path);
    state
        .set_pin(Some(&Signer::other().pin()))
        .expect("written");
    assert_eq!(state.document().last_sequence, 0);
    let mut state = open(&path);
    state
        .set_pin(Some(&Signer::known().pin()))
        .expect("written");
    assert_eq!(state.document().last_sequence, 0, "they went with it");
}

/// An isolation in force stays, whatever the key.
#[test]
fn response_ac_002_a_change_of_key_leaves_the_isolation() {
    let (_dir, path) = dir();
    let host = Host::new();
    {
        let (channel, _guard) = response::start(response::setup(Some(&path), &host));
        channel.offer(response::answer(&[response::order(1, "isolate")]).as_bytes());
        response::wait_results(&channel, 1);
        assert!(response::eventually(Duration::from_secs(5), || {
            !response::file(&path)["orders"][0]["report"].is_null()
        }));
        assert_eq!(response::file(&path)["isolation"]["phase"], "applied");
    }
    let mut state = open(&path);
    state
        .set_pin(Some(&Signer::other().pin()))
        .expect("written");
    let isolation = state.document().isolation.as_ref().expect("the isolation");
    assert!(!isolation.server.is_empty());
    let setup = cg_agent::response::Setup::service(state, host);
    let (channel, _guard) = response::start(setup);
    assert_eq!(channel.body().0.isolation, IsolationState::Isolated);
}

/// A key given to an agent whose file cannot be written is an error, and the
/// pin is what it was.
#[test]
fn response_ac_002_a_key_that_cannot_be_written_is_an_error() {
    let (_dir, path) = dir();
    let mut state = open(&path);
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join("inside"), b"x").unwrap();
    let reason = state
        .set_pin(Some(&Signer::known().pin()))
        .expect_err("not written");
    assert!(!reason.is_empty());
    assert!(state.document().pin().is_none());
}

#[cfg(windows)]
mod in_custody {
    use super::*;
    use cg_agent::custody;
    use custody_fixtures::{default_owner_sid, normalized, owner_and_dacl, sddl, user_only};

    fn file(path: &Path) -> StateFile {
        StateFile::in_custody(
            path,
            &path.with_file_name("response.json.rewrite-tmp"),
            user_only(),
            &sddl(false, ""),
        )
    }

    fn pinned(path: &Path) -> State {
        let mut state = State::open(file(path));
        state
            .set_pin(Some(&Signer::known().pin()))
            .expect("written");
        state
    }

    /// The service's: owner SYSTEM, a protected DACL for SYSTEM alone, at the
    /// names SPEC-024's second Amendment 2026-12-25, point 4, gives.
    #[test]
    fn response_ac_002_the_services_file_is_systems_alone() {
        let paths = cg_agent::service::InstalledPaths::under(Path::new("C:\\ProgramData"));
        let root = Path::new("C:\\ProgramData\\CyberGuard\\agent");
        assert_eq!(paths.response(), root.join("response.json"));
        assert_eq!(
            paths.response_temporary(),
            root.join("response.json.rewrite-tmp")
        );
        assert_eq!(cg_agent::response::state::FILE_SDDL, "O:SYD:P(A;;FA;;;SY)");
    }

    /// Each write is a new file with its final security, over the old one.
    #[test]
    fn response_ac_002_each_write_has_the_final_security() {
        let (_dir, path) = dir();
        let owner = default_owner_sid();
        let user = custody_fixtures::user_sid();
        let expected = normalized(&format!("O:{owner}D:P(A;;FA;;;{user})"));
        State::open(file(&path));
        assert_eq!(owner_and_dacl(&path), expected, "created");
        // A temporary a crash left does not stop the next write.
        std::fs::write(path.with_file_name("response.json.rewrite-tmp"), b"left").unwrap();
        pinned(&path);
        assert_eq!(owner_and_dacl(&path), expected, "replaced");
        assert!(!path.with_file_name("response.json.rewrite-tmp").exists());
        assert_eq!(State::open(file(&path)).opening(), &Opening::Read);
    }

    /// §Operational §7: a file whose owner, access list or link count is not
    /// that is not read: the agent has no pin, and leaves the file as it is.
    #[test]
    fn response_ac_002_an_insecure_file_is_not_read() {
        for link in [false, true] {
            let (dir, path) = dir();
            pinned(&path);
            if link {
                std::fs::hard_link(&path, dir.path().join("second")).expect("a second link");
            } else {
                let contents = std::fs::read(&path).unwrap();
                std::fs::remove_file(&path).unwrap();
                custody::create_new_file(&path, &sddl(false, "(A;;FR;;;WD)"), &contents)
                    .expect("readable by everyone");
            }
            let before = std::fs::read(&path).unwrap();
            let state = State::open(file(&path));
            assert_eq!(state.opening(), &Opening::Refused, "link {link}");
            assert!(state.document().pin().is_none(), "no pin");
            assert_eq!(std::fs::read(&path).unwrap(), before, "left as it is");

            // An administrator's key, by the setup, replaces it.
            let mut state = state;
            state
                .set_pin(Some(&Signer::other().pin()))
                .expect("written");
            let state = State::open(file(&path));
            assert_eq!(state.opening(), &Opening::Read);
            assert_eq!(
                state.document().pin().expect("a pin").id(),
                Signer::other().pin().id()
            );
        }
    }

    /// An agent on an insecure file obeys nothing.
    #[test]
    fn response_ac_002_an_agent_on_an_insecure_file_obeys_nothing() {
        let (_dir, path) = dir();
        std::fs::write(&path, b"{}").expect("the directory's access");
        let host = Host::new();
        let setup = cg_agent::response::Setup::service(State::open(file(&path)), host.clone());
        let (channel, _guard) = response::start(setup);
        assert_eq!(channel.body().0.key_id, None);
        channel.offer(response::answer(&[response::kill(1, 100)]).as_bytes());
        let results = response::wait_results(&channel, 1);
        assert_eq!(results[0].outcome, Outcome::Refused);
        assert_eq!(host.calls(), []);
        assert_eq!(std::fs::read(&path).unwrap(), b"{}");
    }
}
