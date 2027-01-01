//! SPEC-043 linux_ac_005, what the agent's requests say on Linux (§Operational
//! §6): `host_state` with the kind `server` and the counts of `/proc/uptime`,
//! no state of a response channel, and an order in an answer passed over. A
//! logon of each service, as the agent writes it, is member by member CGES's
//! example of SPEC-042.
#![cfg(target_os = "linux")]

mod common;
mod linux;
mod response;

use std::sync::Arc;
use std::time::Duration;

use cg_agent::etw::{EventRing, RingEvent};
use cg_agent::linux::logon::{LinuxLogon, LogonResult, Outcome, Service};
use cg_agent::response::Setup;
use cg_agent::{Capture, SecureOptions};
use linux::Machine;
use serde_json::{json, Value};

const AGENT_ID: &str = "01934abc-def0-7000-89ab-0000000000e5";
const BOUND: Duration = Duration::from_secs(15);

fn uptime() -> u64 {
    let text = std::fs::read_to_string("/proc/uptime").expect("/proc/uptime");
    let whole = text.split('.').next().expect("the whole seconds");
    whole.parse().expect("a number")
}

/// The service's bodies, with an order in each answer: the same members as
/// any other agent's, but for the two that it does not have.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_005_each_body_of_the_service() {
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    let answer = response::answer(&[response::order(1, "isolate")]);
    mock.set_answer_body(Arc::new(move |_, _| Some(answer.clone())));
    let machine = Machine::enrolled_in(&pki, &mock.base_url);
    let before = uptime();
    let mut service = machine.serve();
    assert!(common::wait_until(BOUND, || mock.received_count() == 1).await);
    // An order taken is reported at once, in a request of its own.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(mock.received_count(), 1, "nothing to report");
    service.signal("TERM");
    assert!(service.ended(BOUND).is_some());
    let after = uptime();

    let bodies: Vec<Value> = mock.received().iter().map(|e| e["body"].clone()).collect();
    assert_eq!(bodies.len(), 2, "a heartbeat and the goodbye");
    for (body, leaving) in bodies.iter().zip([None, Some("stop")]) {
        let members: Vec<&String> = body.as_object().expect("an object").keys().collect();
        assert_eq!(
            members,
            [
                "agent",
                "envelope_version",
                "host_state",
                "sent_at",
                "sequence_number",
                "status",
                "uptime_seconds"
            ],
            "no command_state, no command_results"
        );
        assert_eq!(body["agent"]["agent_platform"], "linux");
        let state = &body["host_state"];
        assert_eq!(state["kind"], "server");
        let system = state["windows_seconds"].as_u64().expect("whole seconds");
        assert!((before..=after).contains(&system), "{state}");
        let agent = state["agent_seconds"].as_u64().expect("whole seconds");
        assert!(agent <= after - before + 1, "{state}");
        assert_eq!(state.get("leaving").and_then(Value::as_str), leaving);
    }
}

/// An example of CGES, without what ingest or the envelope adds to an event.
fn example(name: &str) -> Value {
    let path = format!(
        "{}/../../schemas/cges/v0.1/examples/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(path).expect("the example");
    let mut example: Value = serde_json::from_str(&text).expect("JSON");
    let members = example.as_object_mut().expect("an object");
    for added in [
        "schema_version",
        "ocsf_version",
        "cg_ingested_at",
        "severity_id",
        "cg_agent",
        "cg_org",
    ] {
        assert!(members.remove(added).is_some(), "{added} in {name}");
    }
    example
}

/// The events of one run over `logons`, as the server gets them.
async fn sent(logons: Vec<RingEvent>) -> Vec<Value> {
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    let common::SecureFixture {
        config,
        identity,
        trust_anchor: _anchor,
    } = common::secure_fixture(&mock.base_url, &pki);
    let ring = Arc::new(EventRing::new(16));
    for logon in logons {
        ring.enqueue_or_drop(logon);
    }
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let run = tokio::spawn(cg_agent::run_secure_with(
        config,
        identity,
        Capture::Ring(ring),
        async move {
            let _ = stopped.await;
            None.into()
        },
        SecureOptions {
            sets: None,
            response: Setup::none(),
            power: Arc::default(),
        },
    ));
    assert!(common::wait_until(BOUND, || mock.received_count() >= 1).await);
    stop.send(()).expect("stop");
    run.await.expect("join").expect("a clean stop");
    mock.received()
        .iter()
        .flat_map(common::envelope_events)
        .collect()
}

fn refused_by_ssh() -> LinuxLogon {
    LinuxLogon {
        time_unix_ms: 1_798_707_680_120,
        service: Service::Ssh,
        result: LogonResult::Refused(Outcome::NoSuchAccount),
        method: "password".to_string(),
        src_ip: Some("203.0.113.24".parse().expect("an address")),
        user_name: "<withheld>".to_string(),
        user_uid: "-".to_string(),
        target_user: None,
    }
}

fn accepted_by_sudo() -> LinuxLogon {
    LinuxLogon {
        time_unix_ms: 1_798_707_681_120,
        service: Service::Sudo,
        result: LogonResult::Accepted,
        method: "-".to_string(),
        src_ip: None,
        user_name: "j.lopez".to_string(),
        user_uid: "1000".to_string(),
        target_user: Some("root".to_string()),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_005_a_logon_of_each_service_is_the_example_of_cges() {
    let with_id = |logon, event_id: &str| RingEvent::LinuxLogon {
        event_id: event_id.to_string(),
        logon,
    };
    let events = sent(vec![
        with_id(refused_by_ssh(), "01a2cb55-1378-7100-89ab-00000000000a"),
        with_id(accepted_by_sudo(), "01a2cb55-1760-7100-89ab-00000000000b"),
    ])
    .await;
    assert_eq!(
        events,
        [
            example("10_auth_ssh_refused.json"),
            example("11_auth_sudo.json")
        ]
    );
}

/// The other forms of the contract, and the id that an event gets when it
/// enters the queue.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_005_the_other_forms_of_a_logon() {
    let events = sent(vec![
        LinuxLogon {
            result: LogonResult::Accepted,
            method: "publickey".to_string(),
            src_ip: Some("2001:db8::24".parse().expect("an address")),
            user_name: "j.lopez".to_string(),
            user_uid: "1000".to_string(),
            ..refused_by_ssh()
        }
        .into(),
        LinuxLogon {
            result: LogonResult::Refused(Outcome::NotAllowed),
            method: "-".to_string(),
            src_ip: None,
            user_name: "root".to_string(),
            user_uid: "0".to_string(),
            ..refused_by_ssh()
        }
        .into(),
        LinuxLogon {
            result: LogonResult::Refused(Outcome::WrongCredential),
            target_user: None,
            ..accepted_by_sudo()
        }
        .into(),
        LinuxLogon {
            result: LogonResult::Refused(Outcome::Unknown),
            target_user: Some("<withheld>".to_string()),
            ..accepted_by_sudo()
        }
        .into(),
    ])
    .await;
    let [key, kept_out, password, target] = &events[..] else {
        panic!("four events: {events:?}");
    };
    for event in &events {
        let id = event["event_id"].as_str().expect("an id");
        let id = uuid::Uuid::parse_str(id).expect("a UUID");
        assert_eq!(id.get_version_num(), 7);
    }
    assert_eq!(key["status_id"], 1);
    assert_eq!(key["auth_protocol"], "publickey");
    assert_eq!(key["src_endpoint"], json!({ "ip": "2001:db8::24" }));
    assert_eq!(key.get("cg_logon_outcome"), None);
    assert_eq!(key.get("cg_target_user"), None);
    assert_eq!(kept_out["status_id"], 2);
    assert_eq!(kept_out["auth_protocol"], "-");
    assert_eq!(kept_out.get("src_endpoint"), None);
    assert_eq!(kept_out["cg_logon_outcome"], "not_allowed");
    assert_eq!(password["status_id"], 2);
    assert_eq!(password["cg_logon_outcome"], "wrong_credential");
    assert_eq!(password["cg_target_user"], json!({ "name": "-" }));
    assert_eq!(target["cg_logon_outcome"], "unknown");
    assert_eq!(target["cg_target_user"], json!({ "name": "<withheld>" }));
}
