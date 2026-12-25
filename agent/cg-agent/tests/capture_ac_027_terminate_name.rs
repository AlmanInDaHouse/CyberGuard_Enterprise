//! SPEC-017 capture_ac_027 — a Terminate whose name ETW cut carries the
//! whole one.
//!
//! ETW's ProcessStop carries the image's base name cut to 14 characters.
//! When the cache holds the Launch of that PID and the cut name begins its
//! base name, the Terminate takes the whole name (SPEC-017's second
//! Amendment 2026-12-24). The synthetic tests drive the platform-independent
//! dispatch logic; the last one reads a real ETW session.

mod common;

use cg_agent::cges::emit_process_activity;
use cg_agent::etw::{
    dispatch_record, ActivityId, CreatedTimeCache, EventRing, RawProcessRecord, RingEvent,
};
use serde_json::Value;

const FOLDER: &str = "\\Device\\HarddiskVolume3\\Users\\someone\\AppData\\";

/// 2026-10-04T00:00:00Z as a FILETIME, in 100 ns intervals since 1601.
const LAUNCH_FILETIME: i64 = 116_444_736_000_000_000 + 17_910_720_000_000_000;

fn launch(pid: u32, image: &str) -> RawProcessRecord {
    RawProcessRecord {
        activity_id: ActivityId::Launch,
        pid,
        parent_pid: 4,
        image_file_name: image.to_string(),
        command_line: String::new(),
        subject_user_sid: String::new(),
        filetime_100ns: LAUNCH_FILETIME,
        create_time_100ns: None,
        exit_status: None,
    }
}

fn terminate(pid: u32, etw_name: &str) -> RawProcessRecord {
    RawProcessRecord {
        activity_id: ActivityId::Terminate,
        filetime_100ns: LAUNCH_FILETIME + 10_000_000,
        exit_status: Some(0),
        ..launch(pid, etw_name)
    }
}

/// The rows of `records`, dispatched in order and rendered as one batch.
fn rows(records: Vec<RawProcessRecord>) -> Vec<Value> {
    let ring = EventRing::new(16);
    let cache = CreatedTimeCache::new();
    for record in records {
        dispatch_record(record, &cache, &ring);
    }
    ring.drain_events()
        .into_iter()
        .filter_map(RingEvent::into_process)
        .map(|event| serde_json::to_value(emit_process_activity(&event, "agent")).unwrap())
        .collect()
}

/// `process.image_file_name` and `process.name` of a row.
fn names(row: &Value) -> (&str, &str) {
    let text = |field: &str| row.pointer(field).and_then(Value::as_str).unwrap();
    (text("/process/image_file_name"), text("/process/name"))
}

#[test]
fn capture_ac_027_a_cut_name_becomes_its_launchs_whole_one() {
    let rows = rows(vec![
        launch(4242, &format!("{FOLDER}smartscreen.exe")),
        terminate(4242, "smartscreen.ex"),
    ]);

    assert_eq!(rows.len(), 2);
    assert_eq!(names(&rows[0]).1, "smartscreen.exe");
    // The name alone: the Launch's path stays on the Launch.
    assert_eq!(names(&rows[1]), ("smartscreen.exe", "smartscreen.exe"));
    assert_eq!(
        rows[1].pointer("/process/uid"),
        rows[0].pointer("/process/uid")
    );
}

#[test]
fn capture_ac_027_a_pid_reused_before_the_batch_does_not_change_the_name() {
    let rows = rows(vec![
        launch(4242, &format!("{FOLDER}RuntimeBroker.exe")),
        terminate(4242, "RuntimeBroker."),
        launch(4242, &format!("{FOLDER}RuntimeBroker.Other.exe")),
    ]);

    assert_eq!(rows.len(), 3);
    assert_eq!(names(&rows[1]), ("RuntimeBroker.exe", "RuntimeBroker.exe"));
}

#[test]
fn capture_ac_027_a_replaced_launch_leaves_the_later_name() {
    let rows = rows(vec![
        launch(4242, &format!("{FOLDER}abcdefghijklmn_first.exe")),
        launch(4242, &format!("{FOLDER}abcdefghijklmn_second.exe")),
        terminate(4242, "abcdefghijklmn"),
    ]);

    assert_eq!(rows.len(), 3);
    assert_eq!(names(&rows[2]).1, "abcdefghijklmn_second.exe");
}

#[test]
fn capture_ac_027_any_other_name_stays_as_etw_gives_it() {
    for (image, etw_name, why) in [
        ("cmd.exe", "cmd.exe", "a short name, whole"),
        ("cmd.exe.old.exe", "cmd.exe", "shorter than 14: not cut"),
        ("abcdefghijklmn", "abcdefghijklmn", "14 characters, whole"),
        (
            "smartscreen.exe",
            "RuntimeBroker.",
            "another process's name",
        ),
        ("SmartScreen.exe", "smartscreen.ex", "another case"),
        (
            "xxRuntimeBroker.exe",
            "RuntimeBroker.",
            "inside the Launch's name, not at its beginning",
        ),
        (
            "RuntimeBroker.exe",
            "RuntimeBroker.e",
            "longer than 14: not cut",
        ),
    ] {
        let rows = rows(vec![
            launch(7, &format!("{FOLDER}{image}")),
            terminate(7, etw_name),
        ]);
        assert_eq!(names(&rows[1]), (etw_name, etw_name), "{why}");
    }

    let rows = rows(vec![terminate(7, "smartscreen.ex")]);
    assert_eq!(
        names(&rows[0]),
        ("smartscreen.ex", "smartscreen.ex"),
        "no Launch of its PID"
    );
}

/// Real ETW on the normal run path. The probe is this test's own executable,
/// whose file name is longer than 14 characters, listing its tests.
#[cfg(windows)]
#[ignore = "real ETW, elevated gate: cargo test -p cg-agent -- --ignored --test-threads=1"]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capture_ac_027_a_real_process_ends_with_the_name_it_started_with() {
    use std::process::{Command, Stdio};
    use std::time::Duration;

    let pki = common::generate_test_pki(common::TEST_AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    let agent = common::start_secure_agent(
        &pki,
        &mock.base_url,
        1,
        cg_agent::Capture::Platform { holds_lock: true },
    );
    // The first heartbeat goes out once the ETW session is open.
    assert!(
        common::wait_until(Duration::from_secs(10), || mock.received_count() >= 1).await,
        "the agent must open its ETW session and heartbeat (elevated?)"
    );

    let exe = std::env::current_exe().unwrap();
    let whole = exe.file_name().unwrap().to_str().unwrap().to_string();
    assert!(whole.chars().count() > 14, "{whole}");
    let mut probe = Command::new(&exe)
        .arg("--list")
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let pid = u64::from(probe.id());
    probe.wait().unwrap();

    let probe_rows = |mock: &common::TlsMockServer| -> Vec<Value> {
        mock.received()
            .iter()
            .flat_map(common::envelope_events)
            .filter(|e| e.pointer("/process/pid").and_then(Value::as_u64) == Some(pid))
            .collect()
    };
    common::wait_until(Duration::from_secs(15), || probe_rows(&mock).len() >= 2).await;
    agent.stop().await.expect("clean stop");

    let rows = probe_rows(&mock);
    let of = |activity: u64| {
        rows.iter()
            .find(|e| e.pointer("/activity_id").and_then(Value::as_u64) == Some(activity))
            .unwrap_or_else(|| panic!("no row of activity {activity}: {rows:?}"))
    };
    assert_eq!(names(of(1)).1, whole);
    assert_eq!(names(of(2)), (whole.as_str(), whole.as_str()));
}
