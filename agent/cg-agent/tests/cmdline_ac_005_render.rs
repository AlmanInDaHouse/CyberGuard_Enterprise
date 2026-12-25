//! SPEC-021 cmdline_ac_005 — what a process event carries on the wire
//! (§Data contracts §2).
//!
//! Synthetic records through the two callbacks' own code, then rendered. What
//! the rules hide is cmdline_ac_001's; here the line sent is the one they
//! give, with their markers. No ETW.

mod common;
mod kernel_join;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use cg_agent::cges::emit_process_activity;
use cg_agent::cges::redact::render_command_line;
use cg_agent::etw::RingEvent;
use cg_agent::Capture;
use kernel_join::{terminate, Fed, FILETIME_BASE, MILLISECOND};
use serde_json::{json, Value};

const SID: &str = "S-1-5-21-1111-2222-3333-1001";
const MARKERS: [&str; 3] = [
    "cg_cmd_line_redacted",
    "cg_cmd_line_possibly_truncated",
    "cg_kernel_record_unavailable",
];

/// The `process` of each event in the ring, as sent.
fn sent(fed: &Fed) -> Vec<Value> {
    fed.ring
        .drain_events()
        .into_iter()
        .filter_map(RingEvent::into_process)
        .map(|event| serde_json::to_value(emit_process_activity(&event, "agent")).expect("JSON"))
        .map(|element| element["process"].clone())
        .collect()
}

fn markers(process: &Value) -> [Option<bool>; 3] {
    MARKERS.map(|marker| process[marker].as_bool())
}

/// A joined Launch carries the line the rules give, its user and the three
/// markers, and no longer the field the agent always sent empty.
#[test]
fn cmdline_ac_005_a_joined_launch_carries_its_line_and_its_user() {
    let padded = format!("tool.exe {}", "x".repeat(2000));
    let lines = [
        "\"C:\\Program Files\\Tool\\tool.exe\" /plain",
        "tool.exe --password Hunter2 --verbose",
        &padded,
    ];
    for line in lines {
        let fed = Fed::new(4);
        fed.launch(1);
        fed.record(1, line, SID);
        let process = sent(&fed).remove(0);
        let rendered = render_command_line(line);
        assert_eq!(process["command_line"], json!(rendered.text));
        assert!(!rendered.text.is_empty());
        assert_eq!(process["user"], json!({ "uid": SID }));
        assert_eq!(
            markers(&process),
            [
                Some(rendered.redacted),
                Some(rendered.possibly_truncated),
                Some(false)
            ]
        );
        assert_eq!(process.get("subject_user_sid"), None);
    }
}

/// A record with no SID gives a joined Launch without a user, and one whose
/// line is empty a joined Launch with an empty line: neither is unknown.
#[test]
fn cmdline_ac_005_a_joined_launch_without_a_sid_or_a_line() {
    let fed = Fed::new(4);
    fed.launch(1);
    fed.record(1, "tool.exe", "");
    fed.launch(2);
    fed.record(2, "", SID);
    let sent = sent(&fed);
    assert_eq!(sent[0]["command_line"], json!("tool.exe"));
    assert_eq!(sent[0].get("user"), None);
    assert_eq!(sent[1]["command_line"], json!(""));
    assert_eq!(sent[1]["user"], json!({ "uid": SID }));
    for process in &sent {
        assert_eq!(markers(process), [Some(false); 3]);
    }
}

/// A Launch without its record says so, and still carries the creation time an
/// order needs to end its process.
#[test]
fn cmdline_ac_005_an_unknown_launch_says_so() {
    let fed = Fed::new(4);
    fed.launch(1);
    let process = sent(&fed).remove(0);
    assert_eq!(process["command_line"], json!(""));
    assert_eq!(process.get("user"), None);
    assert_eq!(markers(&process), [Some(false), Some(false), Some(true)]);
    assert_eq!(
        process["cg_kernel_created_time"],
        json!("1798156799999900000")
    );
}

/// A Terminate has neither, and its three markers are false: it waits for no
/// record, so none is missing.
#[test]
fn cmdline_ac_005_a_terminate_carries_neither() {
    let fed = Fed::new(4);
    fed.launch(1);
    fed.record(1, "tool.exe", SID);
    fed.dispatch(terminate(1, FILETIME_BASE + MILLISECOND));
    let process = sent(&fed).remove(1);
    assert_eq!(process["exit_code"], json!(0));
    assert_eq!(process["command_line"], json!(""));
    assert_eq!(process.get("user"), None);
    assert_eq!(process.get("subject_user_sid"), None);
    assert_eq!(markers(&process), [Some(false); 3]);
}

/// The element of a POST sent again is the same, byte for byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cmdline_ac_005_a_resent_element_is_the_same() {
    let fed = Fed::new(16);
    fed.launch(1);
    fed.record(1, "tool.exe --password Hunter2", SID);
    fed.launch(2);
    fed.clock.advance(cg_agent::etw::JOIN_BOUND);

    let pki = common::generate_test_pki(common::TEST_AGENT_ID);
    let refusals = AtomicUsize::new(2);
    let responder: common::Responder = Arc::new(move |_| {
        let left = refusals.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
        left.is_ok().then_some(503)
    });
    let mock = common::TlsMockServer::start_with_responder(&pki, responder).await;
    let agent = common::start_secure_agent(
        &pki,
        &mock.base_url,
        30,
        Capture::Ring(Arc::clone(&fed.ring)),
    );
    let delivered = || !mock.received().is_empty();
    assert!(common::wait_until(Duration::from_secs(10), delivered).await);
    let attempts = mock.attempts();
    agent.stop().await.expect("clean stop");

    assert_eq!(attempts.len(), 3);
    let bodies: Vec<String> = attempts
        .iter()
        .map(|attempt| attempt.envelope["body"]["events"].to_string())
        .collect();
    assert!(bodies[0].contains(SID));
    assert_eq!(bodies[1], bodies[0]);
    assert_eq!(bodies[2], bodies[0]);
}
