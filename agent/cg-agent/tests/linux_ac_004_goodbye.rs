//! SPEC-043 linux_ac_004, the goodbye (§Operational §5): at the signal the
//! service asks the system whether it is stopping, for 3 seconds at most, and
//! says `shutdown` when it is and `stop` in every other case, in its final
//! request; and it ends within 10 seconds of the signal, whatever its server
//! does. A script stands for `systemctl`.
#![cfg(target_os = "linux")]

mod common;
mod linux;

use std::sync::Arc;
use std::time::{Duration, Instant};

use linux::Machine;
use serde_json::Value;

const AGENT_ID: &str = "01934abc-def0-7000-89ab-0000000000e4";
const ALIVE: Duration = Duration::from_secs(15);
/// §Operational §5: from the signal to the end.
const LIMIT: Duration = Duration::from_secs(10);

/// One service stopped by `signal`, with `systemctl` answering as `script`
/// does: what its bodies said, its code, and how long it took to end.
async fn stopped_by(
    signal: &str,
    script: impl Fn(&Machine),
    responder: Option<common::Responder>,
) -> (Vec<Value>, Option<i32>, Duration, String) {
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = match responder {
        None => common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await,
        Some(responder) => common::TlsMockServer::start_with_responder(&pki, responder).await,
    };
    let machine = Machine::enrolled_in(&pki, &mock.base_url);
    script(&machine);
    let mut service = machine.serve();
    assert!(
        common::wait_until(ALIVE, || !mock.attempts().is_empty()).await,
        "a heartbeat: {}",
        service.text()
    );
    // Its answer is read, so that the stop finds nothing on its way.
    common::wait_until(Duration::from_secs(2), || {
        service.line("signed heartbeat sent").is_some()
    })
    .await;
    let started = Instant::now();
    service.signal(signal);
    // A second one changes nothing: it says goodbye once.
    service.signal(signal);
    let status = service.ended(ALIVE);
    let took = started.elapsed();
    let status = status.unwrap_or_else(|| panic!("it did not end: {}", service.text()));
    let bodies = mock
        .attempts()
        .iter()
        .map(|attempt| attempt.envelope["body"].clone())
        .collect();
    (bodies, status.code(), took, service.text())
}

fn answering(text: &'static str) -> impl Fn(&Machine) {
    move |machine| machine.systemctl(text)
}

#[track_caller]
fn said_goodbye(case: &str, bodies: &[Value], word: &str) {
    let [online @ .., last] = bodies else {
        panic!("{case}: no body");
    };
    for body in online {
        assert_eq!(body["status"], "online", "{case}: one goodbye");
        assert_eq!(body["host_state"].get("leaving"), None, "{case}");
    }
    assert_eq!(last["status"], "going_offline", "{case}");
    assert_eq!(last["host_state"]["leaving"], word, "{case}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_004_a_system_that_stops_is_a_shutdown() {
    for signal in ["TERM", "INT"] {
        // `is-system-running` ends with 1 for any word but `running`.
        let script = answering("echo stopping; exit 1");
        let (bodies, code, took, text) = stopped_by(signal, script, None).await;
        said_goodbye(signal, &bodies, "shutdown");
        assert_eq!(code, Some(0), "{signal}: {text}");
        assert!(took < LIMIT, "{signal}: {took:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_004_anything_else_is_a_stop() {
    for (case, answer) in [
        ("running", "echo running"),
        ("degraded", "echo degraded; exit 1"),
        ("nothing", "exit 0"),
        ("an error", "echo 'Failed to connect to bus' >&2; exit 1"),
        ("a longer word", "echo stopping soon"),
    ] {
        let (bodies, code, took, text) = stopped_by("TERM", answering(answer), None).await;
        said_goodbye(case, &bodies, "stop");
        assert_eq!(code, Some(0), "{case}: {text}");
        assert!(took < Duration::from_secs(3), "{case}: {took:?}");
    }
    let absent = |machine: &Machine| {
        std::fs::remove_file(&machine.environment.systemctl).expect("removed");
    };
    let (bodies, code, _, text) = stopped_by("TERM", absent, None).await;
    said_goodbye("no systemctl", &bodies, "stop");
    assert_eq!(code, Some(0), "{text}");
}

/// An answer that takes a minute is not waited for, though it would have been
/// `stopping`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_004_no_answer_in_3_seconds_is_a_stop() {
    for (case, script) in [
        ("says nothing", "sleep 60; echo stopping"),
        ("does not end", "echo stopping; sleep 60"),
    ] {
        let (bodies, code, took, text) = stopped_by("TERM", answering(script), None).await;
        said_goodbye(case, &bodies, "stop");
        assert_eq!(code, Some(0), "{case}: {text}");
        assert!(
            took >= Duration::from_secs(3) && took < Duration::from_secs(5),
            "{case}: {took:?}"
        );
    }
}

/// With a server that answers nothing, the process still ends in time, with
/// 12 as on Windows, and the log says what was left.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_004_a_server_that_does_not_answer_does_not_hold_it() {
    for (case, held) in [("the goodbye alone", false), ("nothing", true)] {
        let responder: common::Responder = Arc::new(move |envelope| {
            let last = common::envelope_status(envelope) == "going_offline";
            (held || last).then_some(common::STALL)
        });
        let slow = answering("sleep 60");
        let (_, code, took, text) = stopped_by("TERM", slow, Some(responder)).await;
        assert_eq!(code, Some(12), "{case}: {text}");
        assert!(took < LIMIT, "{case}: {took:?}");
        assert!(
            text.contains("the service stop could not end within its 10 s deadline"),
            "{case}: {text}"
        );
    }
}

/// SPEC-001 §Failure modes: a console hears SIGTERM too, as it hears Ctrl+C.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_004_a_console_hears_sigterm() {
    let mock = common::MockServer::start().await;
    let config = common::write_temp_config(&format!(
        "[server]\nurl = \"{}\"\n[agent]\nid = \"{AGENT_ID}\"\nhostname = \"web-01\"\n",
        mock.base_url
    ));
    let mut agent = std::process::Command::new(env!("CARGO_BIN_EXE_cg-agent"))
        .arg("--config")
        .arg(config.path())
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("start the agent");
    assert!(common::wait_until(ALIVE, || mock.received_count() == 1).await);
    linux::signal(agent.id(), "TERM");
    let ended = common::wait_until(ALIVE, || agent.try_wait().expect("its state").is_some()).await;
    if !ended {
        let _ = agent.kill();
    }
    assert_eq!(agent.wait().expect("its end").code(), Some(0));
    let last = mock.received().pop().expect("its goodbye");
    assert_eq!(last["status"], "going_offline");
}
