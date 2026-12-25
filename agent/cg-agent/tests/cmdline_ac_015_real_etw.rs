//! SPEC-021 cmdline_ac_015 — the two sessions on real ETW (ADR-0020 §6).
//!
//! The capture opens both sessions, `CGAgent-KernelProcess` first, and sees
//! processes of this test: one with a plain line, one for each row of the
//! table under §Data contracts §1's *What is hidden*, and one with 3000 units.
//! Every probe is this test's own executable, told to list its tests and run
//! none, which gets the row's line after that as its arguments and ends.
//! Nothing reads that line as a command, and no shell is started. Every secret
//! is invented.
//!
//! It prints counts, the largest distance between a joined pair's timestamps
//! and nothing of any other process. Real ETW, elevated: run with
//! `cargo test -p cg-agent -- --ignored --test-threads=1 --show-output`.
//!
//! What each row's line becomes is checked without ETW too, so that the lines
//! are known to be hidden before a run that needs an elevated terminal.
#![cfg(windows)]

mod agent_log;

use std::os::windows::process::CommandExt as _;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use agent_log::LogBuffer;
use cg_agent::cges::emit_process_activity;
use cg_agent::cges::redact::render_command_line;
use cg_agent::errors::{AgentError, EtwError};
use cg_agent::etw::{
    events_lost, filetime_to_unix_nanos, ActivityId, CaptureOpenError, CapturedEvent, EtwSession,
    RingEvent, StartMode, KERNEL_TRACE_SESSION_NAME, SESSION_NAME, SESSION_NAMES,
};

/// One line of each row of the table, as typed and as sent.
const ROWS: [(&str, &str, &str); 13] = [
    (
        "R1",
        "docker run --env=DB_PASSWORD=Hunter2 img",
        "docker run --env=DB_PASSWORD=<redacted> img",
    ),
    (
        "R1, a header",
        r#"curl -H "Authorization: Bearer Hunter2" https://h.example/"#,
        r#"curl -H "Authorization: Bearer <redacted>" https://h.example/"#,
    ),
    (
        "R1, a command that sets a secret",
        "rabbitmqctl change_password bob Hunter2",
        "rabbitmqctl change_password bob <redacted>",
    ),
    (
        "R2",
        "git clone https://bob:Hunter2@h.example/r.git",
        "git clone https://bob:<redacted>@h.example/r.git",
    ),
    ("R3", "tool ghp_Hunter2Hunter2Hunter2", "tool <redacted>"),
    (
        "R4, only what is listed stays",
        r"net use \\srv\share /user:d\u Hunter2",
        r"net use \\srv\share /user:d\u <redacted>",
    ),
    (
        "R4, a short switch",
        r#""C:\Program Files\MySQL\bin\mysql.exe" -pHunter2"#,
        r#""C:\Program Files\MySQL\bin\mysql.exe" -p<redacted>"#,
    ),
    (
        "R4, so many words after another",
        "bitsadmin /setcredentials j SERVER BASIC bob Hunter2",
        "bitsadmin /setcredentials j SERVER BASIC bob <redacted>",
    ),
    (
        "R4, an argument by its number",
        r#"powershell -c "$n.MapNetworkDrive('Z:','\\h\s',$false,'bob','Hunter2')""#,
        r#"powershell -c "$n.MapNetworkDrive('Z:','\\h\s',$false,'bob','<redacted>')""#,
    ),
    (
        "R4, a part of a word",
        "sqlplus system/Hunter2@orcl",
        "sqlplus system/<redacted>@orcl",
    ),
    (
        "R4, a name in one place and its value in another",
        r"reg add HKLM\A /v DefaultPassword /d Hunter2",
        r"reg add HKLM\A /v DefaultPassword /d <redacted>",
    ),
    (
        "R4, through a pipe",
        r#"cmd /c "echo Hunter2 | docker login --password-stdin""#,
        r#"cmd /c "echo <redacted> | docker login --password-stdin""#,
    ),
    (
        "R5",
        "anytool -u bob -p Hunter2",
        "anytool -u bob -p <redacted>",
    ),
];

/// This test's own executable, as the probes are started.
fn this_executable() -> String {
    std::env::current_exe()
        .expect("this test")
        .display()
        .to_string()
}

/// What Windows is given for a probe with `arguments`: the executable between
/// quotes, its own switch, and the arguments as they are.
fn line_of(arguments: &str) -> String {
    format!("\"{}\" --list {arguments}", this_executable())
}

/// Start this test's executable with `arguments` in its line, word for word,
/// and wait for its end. It lists its tests, or refuses an argument it does
/// not know, and runs nothing.
fn probe(arguments: &str) -> u32 {
    let mut child = Command::new(this_executable())
        .arg("--list")
        .raw_arg(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start a probe");
    let pid = child.id();
    child.wait().expect("the probe ends");
    pid
}

/// The SID of the account this test runs as, which its probes run as too.
fn own_sid() -> String {
    let output = Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .expect("run whoami");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let sid = text.trim().rsplit(',').next().unwrap_or_default();
    let sid = sid.trim_matches('"').to_string();
    assert!(sid.starts_with("S-1-"), "whoami gives no SID");
    sid
}

/// The Launch of `pid`, once its wait for its record ended.
fn launch_of(session: &EtwSession, pid: u32) -> CapturedEvent {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let launch = session
            .ring
            .snapshot_events()
            .into_iter()
            .filter_map(RingEvent::into_process)
            .find(|event| event.pid == pid && event.activity_id == ActivityId::Launch);
        if let Some(launch) = launch {
            if launch.slot.as_ref().is_some_and(|slot| slot.is_settled()) {
                return launch;
            }
        }
        assert!(Instant::now() < deadline, "no settled Launch of {pid}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The sessions that `log` says were opened, in order.
fn opened(log: &LogBuffer) -> Vec<String> {
    let text = String::from_utf8_lossy(&log.0.lock().unwrap()).into_owned();
    text.lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|line| line["fields"]["message"] == "ETW session opened")
        .filter_map(|line| line["fields"]["session_name"].as_str().map(str::to_string))
        .collect()
}

#[test]
fn cmdline_ac_015_each_rows_line_is_hidden_as_an_argument() {
    for (row, line, expected) in ROWS {
        let rendered = render_command_line(&line_of(line));
        assert_eq!(rendered.text, line_of(expected), "{row}");
        assert!(rendered.redacted, "{row}");
        assert!(!rendered.possibly_truncated, "{row}");
    }
}

#[ignore = "real ETW, elevated gate: cargo test -p cg-agent -- --ignored --test-threads=1"]
#[test]
fn cmdline_ac_015_the_launches_of_a_real_run_carry_their_lines() {
    let log = LogBuffer(Default::default());
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_writer(log.clone())
        .finish();
    let mut session = tracing::subscriber::with_default(subscriber, || {
        EtwSession::open(65536, StartMode::Locked)
    })
    .expect("cmdline_ac_015: both sessions open (elevated?)");
    assert_eq!(opened(&log), SESSION_NAMES, "in this order");
    let running = SESSION_NAMES.map(|name| events_lost(name).is_ok());
    assert_eq!(running, [true; 2], "both run");
    // A process that starts now is seen by both.
    std::thread::sleep(Duration::from_secs(1));

    let sid = own_sid();
    let plain = "cg-cmdline-ac-015 --plain";
    let plain_pid = probe(plain);
    let row_pids = ROWS.map(|(_, line, _)| probe(line));
    let long_pid = probe(&"x".repeat(3000));

    let process = |pid: u32| emit_process_activity(&launch_of(&session, pid), "agent").process;
    let sent = process(plain_pid);
    assert_eq!(sent.command_line, line_of(plain));
    assert_eq!(sent.user.map(|user| user.uid), Some(sid));
    assert!(!sent.cg_kernel_record_unavailable && !sent.cg_cmd_line_redacted);
    assert!(!sent.cg_cmd_line_possibly_truncated);
    for ((row, _, expected), pid) in ROWS.iter().zip(row_pids) {
        let sent = process(pid);
        assert_eq!(sent.command_line, line_of(expected), "{row}");
        assert!(sent.cg_cmd_line_redacted, "{row}");
    }
    let sent = process(long_pid);
    assert!(sent.cg_cmd_line_possibly_truncated);
    assert!(!sent.cg_kernel_record_unavailable);

    session.stop();
    // ERROR_WMI_INSTANCE_NOT_FOUND.
    assert_eq!(SESSION_NAMES.map(events_lost), [Err(4201); 2]);

    let launches: Vec<CapturedEvent> = session
        .ring
        .drain_events()
        .into_iter()
        .filter_map(RingEvent::into_process)
        .filter(|event| event.activity_id == ActivityId::Launch)
        .collect();
    let (mut joined, mut joined_empty, mut unknown, mut farthest) = (0, 0, 0, 0);
    for launch in &launches {
        let slot = launch.slot.as_ref().expect("a Launch has a slot");
        assert!(slot.is_settled(), "every Launch is one of the three");
        let Some(record) = slot.record() else {
            unknown += 1;
            continue;
        };
        if record.command_line.is_empty() {
            joined_empty += 1;
        } else {
            joined += 1;
        }
        let time = filetime_to_unix_nanos(record.filetime_100ns).expect("after 1970");
        farthest = farthest.max(time.abs_diff(launch.etw_timestamp_nanos));
    }
    println!(
        "cmdline_ac_015 launches={} joined={joined} joined_empty={joined_empty} \
         unknown={unknown} farthest_pair_ns={farthest}",
        launches.len()
    );
    assert!(joined >= ROWS.len() + 2);
}

/// Without the lock, a session that holds the second name is not reclaimed:
/// the start fails for privilege, stops the first session it had opened, and
/// leaves the other running.
#[ignore = "real ETW, elevated gate: cargo test -p cg-agent -- --ignored --test-threads=1"]
#[test]
fn cmdline_ac_015_a_held_second_name_stops_the_first_session() {
    let logman = |arguments: &[&str]| {
        Command::new("logman")
            .args(arguments)
            .stdout(Stdio::null())
            .status()
            .expect("run logman")
            .success()
    };
    let _ = SESSION_NAMES.map(|name| logman(&["stop", name, "-ets"]));
    assert!(logman(&["start", KERNEL_TRACE_SESSION_NAME, "-ets", "-rt"]));
    assert_eq!(events_lost(SESSION_NAME), Err(4201));

    let opened = EtwSession::open(16, StartMode::Unlocked);
    let left = SESSION_NAMES.map(events_lost);
    assert!(logman(&["stop", KERNEL_TRACE_SESSION_NAME, "-ets"]));
    let error = match opened {
        Err(error) => error,
        Ok(mut session) => {
            session.stop();
            panic!("the second name was taken");
        }
    };
    assert!(
        matches!(&error, CaptureOpenError::KernelTrace(cause) if cause.is_privilege()),
        "{error:?}"
    );
    assert_eq!(AgentError::from(EtwError::from(error)).exit_code(), 9);
    assert_eq!(left[0], Err(4201), "the first session was stopped");
    assert!(left[1].is_ok(), "the test's own session still ran");
}
