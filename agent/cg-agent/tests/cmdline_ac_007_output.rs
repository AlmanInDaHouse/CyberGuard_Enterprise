//! SPEC-021 cmdline_ac_007 — no command line and no SID in the agent's output
//! (§Operational §5).
//!
//! The test runs itself again as a process whose stdout, stderr and log it
//! reads. That process logs to its stdout at `trace`, as the agent does, and
//! takes synthetic records whose line and SID hold markers through the
//! capture, the join, the render and the delivery, and through each way a
//! record or a Launch can be lost. Neither marker is in what it wrote.

mod common;
mod kernel_join;

use std::sync::Arc;
use std::time::Duration;

use cg_agent::etw::{JoinMonitor, KernelRecord, JOIN_BOUND, JOIN_CAPACITY};
use cg_agent::Capture;
use kernel_join::{kernel_record, launch, terminate, Fed, FILETIME_BASE, MILLISECOND};

const LINE_MARKER: &str = "zz-distinctive-line";
const SID: &str = "S-1-5-21-7777-8888-9999-4242";

/// Set in the process whose output is read.
const INSIDE: &str = "CG_CMDLINE_AC_007_INSIDE";

/// What that process says once every step was made.
const DONE: &str = "cmdline_ac_007: the markers were delivered";

fn marked(pid: u32) -> KernelRecord {
    let line = format!("tool.exe --name {LINE_MARKER} --password {LINE_MARKER}");
    kernel_record(pid, FILETIME_BASE, &line, SID)
}

#[test]
fn cmdline_ac_007_no_line_and_no_sid_in_the_agents_output() {
    let output = std::process::Command::new(std::env::current_exe().expect("this test"))
        .args(["--exact", "cmdline_ac_007_the_process_whose_output_is_read"])
        .args(["--ignored", "--nocapture"])
        .env(INSIDE, "1")
        .output()
        .expect("run this test again");
    let [stdout, stderr] =
        [&output.stdout, &output.stderr].map(|bytes| String::from_utf8_lossy(bytes).into_owned());
    // Said without the output, which would show what this test is about.
    for (name, text) in [("stdout and the log", &stdout), ("stderr", &stderr)] {
        assert!(!text.contains(LINE_MARKER), "the line is in {name}");
        assert!(!text.contains(SID), "the SID is in {name}");
    }
    assert!(output.status.success(), "{stderr}");
    assert!(stdout.contains(DONE), "{stdout}");
    // The log was written, at every level.
    for said in [
        "\"level\":\"TRACE\"",
        "signed heartbeat sent",
        "image_file_name_empty",
        "timestamp_before_unix_epoch",
        "process starts not joined to their kernel record",
    ] {
        assert!(stdout.contains(said), "{said}");
    }
}

#[ignore = "run by the test above, in a process of its own"]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cmdline_ac_007_the_process_whose_output_is_read() {
    if std::env::var_os(INSIDE).is_none() {
        return;
    }
    cg_agent::init_logger_with_writer("trace", std::io::stdout()).expect("the agent's log");
    tracing::trace!("the log is at trace");

    let fed = Fed::new(65536);
    // Joined, and its end.
    fed.launch(1);
    fed.join.kernel_record(marked(1));
    fed.dispatch(terminate(1, FILETIME_BASE + MILLISECOND));
    // A Launch without a record, and a record without a Launch.
    fed.launch(2);
    fed.join.kernel_record(marked(3));
    // The anomalies that have a line of their own.
    let mut nameless = launch(4, FILETIME_BASE);
    nameless.image_file_name.clear();
    fed.dispatch(nameless);
    fed.join.kernel_record(marked(4));
    fed.dispatch(launch(5, 0));
    // The bound, a full table, and the counts' line.
    fed.clock.advance(JOIN_BOUND);
    fed.join.purge();
    for pid in 0..=JOIN_CAPACITY as u32 {
        fed.join.kernel_record(marked(10_000 + pid));
    }
    assert_eq!(fed.join.records_dropped(), 3);
    fed.ring.count_unjoined();
    assert!(JoinMonitor::new().observe(&fed.join, &fed.ring));

    // Printed whole, as a line of the log or a failed assertion would.
    println!("{:?} {:#?}", marked(1), marked(1));
    for event in fed.ring.snapshot_events() {
        println!("{event:?} {event:#?}");
        tracing::trace!(?event, "an event");
        let event = event.into_process().expect("a process event");
        println!("{:?}", event.slot);
    }

    let pki = common::generate_test_pki(common::TEST_AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    let agent = common::start_secure_agent(
        &pki,
        &mock.base_url,
        30,
        Capture::Ring(Arc::clone(&fed.ring)),
    );
    let delivered = || !mock.received().is_empty();
    assert!(common::wait_until(Duration::from_secs(10), delivered).await);
    agent.stop().await.expect("clean stop");
    // They did travel: the data is in the envelope, not in the output.
    let sent = mock.received()[0]["body"]["events"].to_string();
    assert!(sent.contains(LINE_MARKER) && sent.contains(SID));
    println!("{DONE}");
}
