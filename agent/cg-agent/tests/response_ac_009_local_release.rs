//! SPEC-037 response_ac_009 (the local release) [R], and SPEC-024
//! install_ac_022's removal and code 16, on the filters of the host it runs
//! on, under response_ac_006's terms: `cg-agent.exe --release-isolation`
//! removes everything and exits 0, again with nothing to remove, with no
//! service running, and with one filter deleted by hand before; it exits 16
//! when Windows refuses. The agent then reports `released_locally` and puts
//! nothing back.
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
use cg_agent::response::{filters, wfp, Acts, Filters, Plan, Setup};
use cg_agent::{Capture, SecureOptions};
use response::{command_state, AGENT_ID};
use response_runner::{assert_nothing_is_left, note, ByHand, Isolation};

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

/// The real agent in process, its server on loopback, which an isolation
/// permits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_009_the_agent_reports_it_and_puts_nothing_back() {
    const BOUND: Duration = Duration::from_secs(15);
    let isolation = tokio::task::block_in_place(Isolation::allowed);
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
        common::wait_until(BOUND, || last(&mock) == "isolated").await,
        "{:?}",
        states(&mock)
    );
    assert_eq!(acts.filters(), Filters::Whole);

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
