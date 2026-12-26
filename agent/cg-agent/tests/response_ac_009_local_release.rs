//! SPEC-037 response_ac_009 (the local release) [R], and SPEC-024
//! install_ac_022's removal and code 16, on the filters of the host it runs
//! on, under response_ac_006's terms: `cg-agent.exe --release-isolation`
//! removes everything and exits 0, again with nothing to remove, with no
//! service running, and with one filter deleted by hand before; it exits 16
//! when Windows refuses. The agent then reports `released_locally` and puts
//! nothing back. And WSL (Amendment 2026-12-26): after the verb it starts
//! again and no record is left, with no agent running and with no filter left
//! too; the verb exits 16, and says that WSL alone is off, when its policy
//! cannot be given back.
#![cfg(windows)]

mod common;
mod response;
mod response_runner;
mod scm;

use std::net::SocketAddr;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use cg_agent::etw::EventRing;
use cg_agent::response::acts::InstalledActs;
use cg_agent::response::wsl::{Record, Setting};
use cg_agent::response::{filters, wfp, Acts, Filters, Outcome, Plan, Setup};
use cg_agent::{Capture, SecureOptions};
use response::{command_state, off, AGENT_ID};
use response_runner::*;
use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegSetKeySecurity, HKEY, HKEY_LOCAL_MACHINE,
};

#[test]
#[ignore = "a helper process of these tests, not a test"]
fn helper_process() {
    response_runner::helper_process();
}

/// `cg-agent.exe --release-isolation`: its code and its lines.
fn release() -> (Option<i32>, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_cg-agent"))
        .arg("--release-isolation")
        .output()
        .expect("launch the agent binary");
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim().to_string();
    let released = (
        output.status.code(),
        text(&output.stdout),
        text(&output.stderr),
    );
    note("--release-isolation", &released);
    released
}

fn released() -> (Option<i32>, String, String) {
    (
        Some(0),
        "cg-agent: no filter of an isolation is left on this host".to_string(),
        String::new(),
    )
}

fn plan() -> Plan {
    Plan {
        server: vec![SocketAddr::from(([192, 0, 2, 10], 8443))],
        resolvers: InstalledActs::new().resolvers(),
    }
}

#[test]
fn response_ac_009_the_verb_removes_everything_and_needs_no_service() {
    let _isolation = Isolation::allowed();
    let acts = InstalledActs::new();
    acts.isolate(&plan()).expect("isolate");
    assert_eq!(acts.filters(), Filters::Whole);
    assert_eq!(release(), released());
    assert_nothing_is_left("after the verb");
    assert_eq!(release(), released(), "with nothing to remove");
}

#[test]
fn response_ac_009_the_verb_removes_what_a_hand_left() {
    let _isolation = Isolation::allowed();
    let acts = InstalledActs::new();
    acts.isolate(&plan()).expect("isolate");
    let set = filters::set(&plan(), &[], &[], filters::OwnAddresses::Outside);
    ByHand::open().delete(set[0].key);
    assert_eq!(acts.filters(), Filters::Partial);
    assert_eq!(release(), released());
    assert_nothing_is_left("after the verb");

    // Every filter deleted by hand: the sublayer and the provider are left.
    acts.isolate(&plan()).expect("isolate");
    let hand = ByHand::open();
    for filter in wfp::read().expect("read the filters") {
        hand.delete(filter.key);
    }
    assert_eq!(acts.filters(), Filters::None);
    assert!(wfp::has_remains().expect("read the provider"));
    assert_eq!(release(), released());
    assert_nothing_is_left("after the verb");
}

/// Windows refuses a change while another program's transaction lasts.
#[test]
fn response_ac_009_a_refusal_of_windows_is_16_with_its_code() {
    let _isolation = Isolation::allowed();
    let acts = InstalledActs::new();
    acts.isolate(&plan()).expect("isolate");
    let hand = ByHand::open();
    hand.hold_a_transaction();
    let (code, stdout, stderr) = release();
    drop(hand);
    assert_eq!(code, Some(16));
    assert_eq!(stdout, "");
    // FWP_E_TIMEOUT.
    assert_eq!(
        stderr,
        "cg-agent: the isolation could not be lifted: begin a transaction: \
         Win32 error 0x80320012"
    );
    assert_eq!(acts.filters(), Filters::Whole, "nothing changed");
    assert_eq!(release(), released());
}

/// Isolate this host as an order does, WSL turned off, and end the agent.
/// Give what WSL's policy was.
fn isolated_by_an_agent_that_is_gone() -> Setting {
    let before = wsl_policy();
    assert_ne!(before, off(), "a runner allows WSL");
    assert!(wsl_starts("before"));
    let acts = Arc::new(InstalledActs::new()) as Arc<dyn Acts>;
    let setup = Setup::service(response::pinned(None), acts)
        .with_resolver(|_, _| Ok(vec![SocketAddr::from(response::ADDRESS)]));
    let (channel, _guard) = response::start(setup);
    let report = response::obeyed(&channel, response::order(1, "isolate"));
    assert_eq!(report.outcome, Outcome::Done, "{report:?}");
    assert_eq!(wsl_policy(), off());
    assert_eq!(wsl_record(), Record::Of(before.clone()));
    assert!(!wsl_starts("isolated"));
    before
}

#[test]
fn response_ac_009_the_verb_gives_wsl_back() {
    for filters_gone in [false, true] {
        let _isolation = Isolation::allowed();
        let before = isolated_by_an_agent_that_is_gone();
        if filters_gone {
            wfp::remove().expect("remove the filters");
        }
        assert_eq!(release(), released(), "no filter left: {filters_gone}");
        assert_nothing_is_left("after the verb");
        assert_eq!(wsl_policy(), before);
        assert!(wsl_starts("after the verb"));
        assert_eq!(release(), released(), "with nothing to give back");
    }
}

/// The key of WSL's policy, which nobody can write until it is dropped.
struct ReadOnly(HKEY);

impl ReadOnly {
    fn now() -> Self {
        let path: Vec<u16> = r"SOFTWARE\Policies\WSL".encode_utf16().chain([0]).collect();
        // READ_CONTROL and WRITE_DAC.
        const ACCESS: u32 = 0x0006_0000;
        let mut key: HKEY = std::ptr::null_mut();
        // SAFETY: a predefined root, a NUL-terminated path, and a handle that
        // lives for the call.
        let code = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, ACCESS, &mut key) };
        assert_eq!(code, 0, "open the key of WSL's policy");
        let key = ReadOnly(key);
        key.secure("D:P(A;;KR;;;SY)(A;;KR;;;BA)(A;;KR;;;BU)");
        key
    }

    fn secure(&self, sddl: &str) {
        let descriptor = cg_agent::custody::Descriptor::from_sddl(sddl).expect("a descriptor");
        let descriptor: PSECURITY_DESCRIPTOR = descriptor.as_ptr();
        // SAFETY: an open key, and a descriptor that lives for the call.
        let code = unsafe { RegSetKeySecurity(self.0, DACL_SECURITY_INFORMATION, descriptor) };
        assert_eq!(code, 0, "set the key's access list");
    }
}

impl Drop for ReadOnly {
    fn drop(&mut self) {
        self.secure("D:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)");
        // SAFETY: the handle the open gave, closed once.
        unsafe { RegCloseKey(self.0) };
    }
}

#[test]
fn response_ac_009_wsl_that_cannot_be_given_back_is_16_and_says_so() {
    let _isolation = Isolation::allowed();
    let before = isolated_by_an_agent_that_is_gone();
    let read_only = ReadOnly::now();
    let (code, stdout, stderr) = release();
    let left = (wfp::read().expect("read the filters"), wsl_record());
    drop(read_only);
    assert_eq!(code, Some(16));
    assert_eq!(stdout, "");
    // ERROR_ACCESS_DENIED.
    assert_eq!(
        stderr,
        "cg-agent: the host has its network back, and WSL is still off: write WSL's policy: \
         Win32 error 5"
    );
    assert_eq!(left, (vec![], Record::Of(before.clone())));
    assert_eq!(release(), released(), "with the cause gone");
    assert_nothing_is_left("after the verb");
    assert_eq!(wsl_policy(), before);
    assert!(wsl_starts("after the verb"));
}

/// The real agent in process, its server on loopback, which an isolation
/// permits: a server on the host itself, so WSL is left alone and the state is
/// `partial`, with every filter there (Amendment 2026-12-26, point 6).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_009_the_agent_reports_it_and_puts_nothing_back() {
    const BOUND: Duration = Duration::from_secs(15);
    let isolation = tokio::task::block_in_place(Isolation::allowed);
    let policy = wsl_policy();
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    let body = response::answer(&[response::order(1, "isolate")]);
    mock.set_answer_body(Arc::new(move |_, _| Some(body.clone())));
    let common::SecureFixture {
        config,
        identity,
        trust_anchor: _anchor,
    } = common::secure_fixture(&mock.base_url, &pki);
    let acts = Arc::new(InstalledActs::new());
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let run = tokio::spawn(cg_agent::run_secure_with(
        config,
        identity,
        Capture::Ring(Arc::new(EventRing::new(16))),
        async move {
            let _ = stopped.await;
            Some(Duration::from_secs(20)).into()
        },
        SecureOptions {
            sets: None,
            response: Setup::service(response::pinned(None), Arc::clone(&acts) as Arc<dyn Acts>),
            power: Arc::default(),
        },
    ));
    let states = |mock: &common::TlsMockServer| -> Vec<String> {
        mock.received()
            .iter()
            .map(|envelope| {
                command_state(envelope)["isolation"]
                    .as_str()
                    .expect("a state")
                    .to_string()
            })
            .collect()
    };
    let last = |mock: &common::TlsMockServer| states(mock).pop().unwrap_or_default();
    assert!(
        common::wait_until(BOUND, || last(&mock) == "partial").await,
        "{:?}",
        states(&mock)
    );
    assert_eq!(acts.filters(), Filters::Whole);
    assert_eq!(wsl_policy(), policy);
    assert_eq!(wsl_record(), Record::None);

    let released_now = tokio::task::spawn_blocking(release).await.expect("join");
    assert_eq!(released_now, released());
    assert!(
        common::wait_until(BOUND, || last(&mock) == "released_locally").await,
        "{:?}",
        states(&mock)
    );
    // Three POSTs more: it stays so, and nothing comes back.
    let count = mock.received_count();
    assert!(common::wait_until(BOUND, || mock.received_count() >= count + 3).await);
    note("the states it reported", states(&mock));
    assert_eq!(last(&mock), "released_locally");
    tokio::task::block_in_place(|| assert_nothing_is_left("after the verb"));
    stop.send(()).expect("the agent runs");
    run.await.expect("join").expect("a clean stop");
    tokio::task::block_in_place(|| drop(isolation));
}
