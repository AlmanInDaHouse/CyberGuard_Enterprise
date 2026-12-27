//! SPEC-037 response_ac_018 (WSL on a real Windows) [R], on the policy of the
//! host it runs on and the WSL 2 distribution the job made, under
//! response_ac_006's terms: after an isolation its machine ends, the state
//! goes from `partial` to `isolated`, and starting it is refused; after a
//! release it starts again, with no restart, and the policy's key is as
//! before. A user's program with the name of the machine does not count.
#![cfg(windows)]

mod common;
mod response;
mod response_runner;
mod scm;

use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use cg_agent::response::acts::InstalledActs;
use cg_agent::response::wsl::Record;
use cg_agent::response::wsl_policy::RECORD_SDDL;
use cg_agent::response::{Acts, IsolationState, Outcome, Setup};
use response::{off, order};
use response_runner::*;

const LONG: Duration = Duration::from_secs(30);

#[test]
#[ignore = "a helper process of these tests, not a test"]
fn helper_process() {
    response_runner::helper_process();
}

/// A process that ends with its test.
struct Running(Child);

impl Running {
    fn start(command: &mut Command) -> Self {
        // An input nobody closes keeps it waiting.
        let started = command.stdin(Stdio::piped()).stdout(Stdio::null()).spawn();
        Running(started.expect("start a program"))
    }

    fn runs(&mut self) -> bool {
        self.0.try_wait().expect("read a program").is_none()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn response_ac_018_an_isolation_ends_wsl_and_a_release_gives_it_back() {
    let before = wsl_policy();
    assert_ne!(before, off(), "a runner allows WSL");
    assert!(wsl_starts("before"));
    let mut guest = Running::start(&mut in_the_guest(&["sleep", "600"]));
    assert!(response::eventually(LONG, wsl_machine_runs), "it runs");
    // A user's program, a copy of Windows' own, with the machine's name.
    let directory = tempfile::tempdir().expect("tempdir");
    let named = directory.path().join("vmmemWSL");
    let system = std::env::var("SystemRoot").expect("SystemRoot");
    std::fs::copy(format!(r"{system}\System32\cmd.exe"), &named).expect("copy a program");
    let mut named = Running::start(&mut Command::new(&named));

    let isolation = Isolation::allowed();
    let acts = Arc::new(InstalledActs::new()) as Arc<dyn Acts>;
    let setup = Setup::service(response::pinned(None), acts)
        .with_resolver(|_, _| Ok(vec![SocketAddr::from(response::ADDRESS)]));
    let (channel, _guard) = response::start(setup);
    let since = Instant::now();
    let report = response::obeyed(&channel, order(1, "isolate"));
    assert_eq!(report.outcome, Outcome::Done, "{report:?}");
    note("the order took", since.elapsed());
    let state = || channel.body().0.isolation;
    assert_eq!(state(), IsolationState::Partial, "the machine still runs");
    let isolated = response::eventually(LONG, || {
        response::before_a_post(&channel);
        state() == IsolationState::Isolated
    });
    note("isolated after", since.elapsed());
    assert!(isolated, "{:?}", state());
    assert!(!wsl_machine_runs());
    assert!(
        named.runs(),
        "the user's program goes on, and does not count"
    );
    assert!(response::eventually(LONG, || !guest.runs()), "its programs");
    assert_eq!(wsl_policy(), off());
    assert_eq!(wsl_record(), Record::Of(before.clone()));
    assert_eq!(record_access_list(), RECORD_SDDL);
    assert!(!wsl_starts("isolated"));

    let report = response::obeyed(&channel, order(2, "release"));
    assert_eq!(report.outcome, Outcome::Done, "{report:?}");
    assert!(isolation.elapsed() < LIMIT, "it was the order's doing");
    assert_eq!(state(), IsolationState::None);
    assert_nothing_is_left("after the release");
    assert_eq!(wsl_policy(), before);
    let since = Instant::now();
    assert!(wsl_starts("released"));
    note("WSL started again in", since.elapsed());
}
