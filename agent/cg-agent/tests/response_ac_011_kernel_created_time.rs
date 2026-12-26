//! SPEC-037 response_ac_011 (from the event to the end), §Data contracts §5,
//! ADR-0011's Amendment 2026-12-25. A Launch carries the process's creation
//! time as the kernel records it, `process.cg_kernel_created_time`, from its
//! payload to the signed body; nothing else of the event changes.
//!
//! The last test is the criterion itself: for a process it starts, the Launch
//! the agent captures carries the creation time `GetProcessTimes` gives, and a
//! kill made from that Launch's three values, through the agent's own
//! function, ends it. Real ETW, elevated: run with
//! `cargo test -p cg-agent -- --ignored --test-threads=1`.

mod common;

use std::sync::Arc;
use std::time::Duration;

use cg_agent::cges::{render_process_activity, CgesProcessActivity};
use cg_agent::etw::{
    dispatch_record, ActivityId, CreatedTimeCache, EventRing, JoinTable, RawProcessRecord,
    RingEvent,
};
use cg_agent::paths::DevicePathMap;
use serde_json::Value;

const AGENT_ID: &str = "01934abc-def0-7000-89ab-0000000000d1";
const MEMBER: &str = "/process/cg_kernel_created_time";

/// FILETIME of 1970-01-01T00:00:00Z, in 100 ns intervals since 1601.
const FILETIME_UNIX_EPOCH: i64 = 116_444_736_000_000_000;
/// The kernel's creation time, and the event's own, 112.6 µs later: inside
/// what a hosted runner measured (§Context 3).
const CREATED_NS: u64 = 1_798_192_800_123_456_700;
const EVENT_NS: u64 = CREATED_NS + 112_600;

fn filetime(unix_nanos: u64) -> i64 {
    FILETIME_UNIX_EPOCH + (unix_nanos / 100) as i64
}

/// A record whose event is of `EVENT_NS` and whose payload's `CreateTime` is
/// `create_time_100ns`.
fn record(activity_id: ActivityId, pid: u32, create_time_100ns: Option<i64>) -> RawProcessRecord {
    RawProcessRecord {
        activity_id,
        pid,
        parent_pid: 4,
        image_file_name: "\\Device\\HarddiskVolume3\\Users\\somebody\\tool.exe".to_string(),
        filetime_100ns: filetime(EVENT_NS),
        create_time_100ns,
        exit_status: (activity_id == ActivityId::Terminate).then_some(0),
    }
}

/// `records`, dispatched in order and rendered as the agent sends them.
fn sent(records: impl IntoIterator<Item = RawProcessRecord>) -> Vec<Value> {
    let (ring, cache) = (EventRing::new(16), CreatedTimeCache::new());
    for raw in records {
        dispatch_record(raw, &cache, &JoinTable::new(), &ring);
    }
    let paths = DevicePathMap::from_pairs([("\\Device\\HarddiskVolume3", "C:")]);
    ring.drain_events()
        .iter()
        .filter_map(RingEvent::as_process)
        .map(|event| render_process_activity(event, AGENT_ID, &paths))
        .map(|event| serde_json::to_value(event).expect("JSON"))
        .collect()
}

#[test]
fn response_ac_011_a_launch_carries_the_kernels_creation_time() {
    let launch = record(ActivityId::Launch, 7144, Some(filetime(CREATED_NS)));
    let [with, without] = &sent([launch.clone(), record(ActivityId::Launch, 7144, None)])[..]
    else {
        panic!("two events");
    };
    assert_eq!(
        with.pointer(MEMBER),
        Some(&Value::String(CREATED_NS.to_string())),
        "to the 100 ns, as a decimal string: {with}"
    );
    // Beside the event's own time, which `created_time` and the uid keep.
    assert_eq!(with["time"], EVENT_NS.to_string());
    assert_eq!(with["process"]["created_time"], EVENT_NS.to_string());
    assert_eq!(
        with["process"]["uid"],
        format!("{AGENT_ID}:7144:{EVENT_NS}")
    );

    // An event of a payload without it is the same but for the member, which
    // is absent and not null, and for the event's id.
    let mut stripped = with.clone();
    stripped["event_id"] = without["event_id"].clone();
    stripped["process"]
        .as_object_mut()
        .expect("process")
        .remove("cg_kernel_created_time");
    assert_eq!(&stripped, without);
}

/// A time that is none: the member is left out, and the event stays.
#[test]
fn response_ac_011_a_creation_time_that_is_none_is_left_out() {
    for none in [0, i64::MIN, FILETIME_UNIX_EPOCH - 1, FILETIME_UNIX_EPOCH] {
        let events = sent([record(ActivityId::Launch, 7144, Some(none))]);
        assert_eq!(events.len(), 1, "{none}: the Launch is sent");
        assert_eq!(events[0].pointer(MEMBER), None, "{none}: {}", events[0]);
    }
}

/// A Terminate's payload has one too, and its event none; the creation time it
/// takes from the cache is still the Launch's.
#[test]
fn response_ac_011_a_terminate_carries_none() {
    let created = Some(filetime(CREATED_NS));
    let events = sent([
        record(ActivityId::Launch, 7144, created),
        record(ActivityId::Terminate, 7144, created),
    ]);
    let terminate = &events[1];
    assert_eq!(terminate["activity_id"], 2);
    assert_eq!(terminate.pointer(MEMBER), None, "{terminate}");
    assert_eq!(terminate["process"]["created_time"], EVENT_NS.to_string());
}

/// On the wire: in the body the agent signs, which the mock verifies the
/// signature of; and an element without it still reads, an older agent's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_011_the_signed_body_carries_it() {
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    let ring = Arc::new(EventRing::new(16));
    let cache = CreatedTimeCache::new();
    for (pid, created) in [(100, Some(filetime(CREATED_NS))), (104, None)] {
        dispatch_record(
            record(ActivityId::Launch, pid, created),
            &cache,
            &JoinTable::new(),
            &ring,
        );
    }
    let agent = common::start_secure_agent(
        &pki,
        &mock.base_url,
        3600,
        cg_agent::Capture::Ring(Arc::clone(&ring)),
    );
    let launches = |mock: &common::TlsMockServer| -> Vec<Value> {
        mock.received()
            .iter()
            .flat_map(common::envelope_events)
            .collect()
    };
    common::wait_until(Duration::from_secs(10), || launches(&mock).len() >= 2).await;
    agent.stop().await.expect("a clean stop");

    let launches = launches(&mock);
    let of = |pid: u32| {
        launches
            .iter()
            .find(|event| event["process"]["pid"] == pid)
            .unwrap_or_else(|| panic!("the Launch of {pid}: {launches:#?}"))
    };
    let created = Value::String(CREATED_NS.to_string());
    assert_eq!(of(100).pointer(MEMBER), Some(&created));
    assert_eq!(of(104).pointer(MEMBER), None);
    for pid in [100, 104] {
        let read: CgesProcessActivity =
            serde_json::from_value(of(pid).clone()).expect("an element");
        assert_eq!(&serde_json::to_value(read).expect("JSON"), of(pid));
    }
}

#[cfg(windows)]
mod from_the_event_to_the_end {
    use std::os::windows::io::AsRawHandle as _;
    use std::process::{Child, Command, Stdio};

    use cg_agent::response::kill::kill;
    use cg_agent::response::{Ending, KillTarget};
    use windows_sys::Win32::Foundation::{FILETIME, HANDLE};
    use windows_sys::Win32::System::Threading::GetProcessTimes;

    use super::*;

    /// A command interpreter of this test's that waits for a line of its
    /// input, ended with it.
    struct Own(Child);

    impl Drop for Own {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    impl Own {
        fn start() -> Self {
            let child = Command::new("cmd.exe")
                .arg("/k")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("start a process");
            Own(child)
        }

        fn alive(&mut self) -> bool {
            self.0.try_wait().expect("its state").is_none()
        }

        /// Its creation time in Unix nanoseconds, read here and not by the
        /// code under test.
        fn created_time(&self) -> u64 {
            let zero = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let (mut created, mut rest) = (zero, [zero; 3]);
            let [exit, kernel, user] = &mut rest;
            // SAFETY: the child's own handle, and four FILETIMEs of ours.
            let read = unsafe {
                GetProcessTimes(
                    self.0.as_raw_handle() as HANDLE,
                    &mut created,
                    exit,
                    kernel,
                    user,
                )
            };
            assert_ne!(read, 0, "GetProcessTimes");
            let ticks =
                (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
            (ticks - FILETIME_UNIX_EPOCH as u64) * 100
        }
    }

    #[ignore = "real ETW, elevated gate: cargo test -p cg-agent -- --ignored --test-threads=1"]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn response_ac_011_a_kill_made_from_the_captured_launch_ends_the_process() {
        let pki = common::generate_test_pki(common::TEST_AGENT_ID);
        let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
        // Elevated: the agent holds the instance lock (SPEC-024 §1).
        let agent = common::start_secure_agent(
            &pki,
            &mock.base_url,
            1,
            cg_agent::Capture::Platform { holds_lock: true },
        );
        // The first heartbeat goes out once the ETW session is open.
        assert!(
            common::wait_until(Duration::from_secs(10), || mock.received_count() >= 1).await,
            "response_ac_011: the agent must open its ETW session and heartbeat (elevated?)"
        );

        let mut process = Own::start();
        let pid = process.0.id();
        // The last one of the pid: the process runs, so no later one has it.
        let launch_of = |mock: &common::TlsMockServer| -> Option<Value> {
            mock.received()
                .iter()
                .flat_map(common::envelope_events)
                .rfind(|event| {
                    event["class_uid"] == 1007
                        && event["activity_id"] == 1
                        && event["process"]["pid"] == pid
                })
        };
        common::wait_until(Duration::from_secs(25), || launch_of(&mock).is_some()).await;
        agent
            .stop()
            .await
            .expect("response_ac_011: a clean stop of the agent");
        let launch = launch_of(&mock)
            .unwrap_or_else(|| panic!("response_ac_011: no Launch of the process {pid}"));

        let created = process.created_time();
        println!(
            "response_ac_011 kernel_created_time={created} event_time={}",
            launch["time"]
        );
        assert_eq!(
            launch.pointer(MEMBER).and_then(Value::as_str),
            Some(created.to_string().as_str()),
            "the Launch's creation time is the one GetProcessTimes gives: {launch}"
        );
        assert_eq!(launch["process"]["created_time"], launch["time"]);

        // The three values as the api signs them, and nothing else.
        let value = |member: &str| -> String {
            launch["process"][member]
                .as_str()
                .unwrap_or_else(|| panic!("{member}: {launch}"))
                .to_string()
        };
        let target = KillTarget {
            pid: u32::try_from(launch["process"]["pid"].as_u64().expect("pid")).expect("a pid"),
            created_time: value("cg_kernel_created_time").parse().expect("digits"),
            image_path: value("image_file_name"),
        };
        assert!(process.alive(), "it waits for its input until it is ended");
        assert_eq!(
            kill(&target, &DevicePathMap::from_system()),
            Ending::Done,
            "{target:?}"
        );
        assert!(!process.alive(), "`done` is said once it has ended");
    }
}
