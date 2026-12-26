//! SPEC-017 capture_ac_001 — startup failure — and SPEC-021
//! cmdline_ac_008, the same with the agent's two sessions.
//!
//! A privilege failure of the ETW session start maps to exit code 9 with
//! the SPEC-005 AC-002 line; any other start failure maps to exit code 1
//! with `cg-agent: ETW session open failed: <code> <message>`; a build
//! without a capture backend continues startup. `EtwSession::open`
//! returns the start result itself: on unelevated Windows it is a
//! privilege failure; elevated, the sessions open. Either way no session
//! of either of the agent's names is left behind: the failed start stops it
//! (SPEC-017 Amendment 2026-10-13), and so does `stop`.
//!
//! On unelevated Windows the real binary enrolls, then exits with code 9
//! and the AC-002 line on stderr (and in its log) without a single
//! heartbeat POST, and leaves no session; the in-process secure path
//! returns the same failure. Both are skipped when elevated (the session
//! would open).

mod common;

use cg_agent::errors::{AgentError, EtwError, STDERR_INSUFFICIENT_PRIVILEGE};
use cg_agent::etw::{win32_from_os_error, CaptureOpenError, EtwSession, OpenError, StartMode};
use cg_agent::startup::handle_etw_open_result;

const AC_002_LINE: &str = "cg-agent: insufficient privilege to open \
                           Microsoft-Windows-Kernel-Process ETW session; \
                           run as elevated user or LocalSystem";

#[test]
fn capture_ac_001_privilege_failure_exits_9_with_the_ac_002_line() {
    assert_eq!(STDERR_INSUFFICIENT_PRIVILEGE, AC_002_LINE);
    for open_error in [OpenError::AccessDenied, OpenError::PrivilegeNotHeld] {
        let etw = EtwError::from(open_error.clone());
        assert_eq!(etw.exit_code(), 9, "{open_error:?} must exit 9");
        assert_eq!(etw.stderr_line(), AC_002_LINE);
        assert_eq!(AgentError::Etw(etw).exit_code(), 9);

        let abort = handle_etw_open_result(Err(open_error)).expect_err("privilege must abort");
        assert_eq!(abort.exit_code, 9);
        assert_eq!(abort.stderr_message, AC_002_LINE);
    }
}

#[test]
fn capture_ac_001_other_failure_exits_1_with_its_code() {
    // ERROR_GEN_FAILURE (31): any start failure that is not a privilege one.
    let open_error = OpenError::from_win32(31);
    assert!(matches!(open_error, OpenError::Failed { code: 31, .. }));
    assert!(!open_error.is_privilege());

    let etw = EtwError::from(open_error.clone());
    assert_eq!(etw.exit_code(), 1);
    let line = etw.stderr_line();
    assert!(
        line.starts_with("cg-agent: ETW session open failed: 31 "),
        "unexpected line: {line}"
    );
    assert!(
        !line.contains("os error"),
        "no duplicated code suffix: {line}"
    );
    assert_eq!(AgentError::Etw(etw).exit_code(), 1);

    let abort = handle_etw_open_result(Err(open_error)).expect_err("a start failure must abort");
    assert_eq!(abort.exit_code, 1);
    assert_eq!(abort.stderr_message, line);
}

#[test]
fn capture_ac_001_privilege_codes_are_classified() {
    assert_eq!(OpenError::from_win32(5), OpenError::AccessDenied);
    assert_eq!(OpenError::from_win32(1314), OpenError::PrivilegeNotHeld);
}

#[test]
fn capture_ac_001_hresult_carries_the_win32_code() {
    // ferrisetw reports StartTraceW failures as HRESULT_FROM_WIN32 values.
    assert_eq!(win32_from_os_error(0x8007_0005_u32 as i32), 5);
    assert_eq!(win32_from_os_error(0x8007_0522_u32 as i32), 1314);
    assert_eq!(win32_from_os_error(5), 5);
}

#[test]
fn capture_ac_001_no_backend_continues_startup() {
    assert_eq!(handle_etw_open_result(Err(OpenError::Unsupported)), Ok(()));
    assert_eq!(handle_etw_open_result(Ok(())), Ok(()));
}

/// Real ETW, either way: unelevated, `open` reports the privilege failure
/// (it no longer returns `Ok` before the start runs) and leaves no session
/// of either of the agent's names; elevated, both open and `stop` leaves
/// none. The unlocked case (SPEC-024 §1): an unelevated token runs without
/// the lock, so its start does not reclaim.
#[cfg(windows)]
#[test]
fn capture_ac_001_open_returns_the_start_result() {
    let _etw = ETW_LOCK.blocking_lock();
    match EtwSession::open(16, StartMode::Unlocked) {
        Ok(mut session) => {
            session.stop();
            assert_no_session("elevated: stop must leave no session behind");
        }
        Err(e) => {
            assert!(
                matches!(&e, CaptureOpenError::Process(cause) if cause.is_privilege()),
                "unelevated: open must report the first session's privilege failure, got {e:?}"
            );
            assert_no_session("unelevated: the failed start must leave no session behind");
        }
    }
}

#[cfg(not(windows))]
#[test]
fn capture_ac_001_open_reports_no_backend() {
    assert!(matches!(
        EtwSession::open(16, StartMode::Unlocked),
        Err(CaptureOpenError::Process(OpenError::Unsupported))
    ));
}

/// Serializes the tests of this binary that may open the agent's ETW
/// session: the name is fixed, a second open reclaims the first, and a
/// check for a leftover session must not see another test's. A tokio
/// mutex, so that the async tests hold it across their awaits.
#[cfg(windows)]
static ETW_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// No ETW session of either of the agent's names exists: a query by name
/// answers ERROR_WMI_INSTANCE_NOT_FOUND (4201).
#[cfg(windows)]
fn assert_no_session(context: &str) {
    for name in cg_agent::etw::SESSION_NAMES {
        assert_eq!(
            cg_agent::etw::events_lost(name),
            Err(4201),
            "{context}: {name}"
        );
    }
}

/// `true` when this process may open the agent's ETW sessions (elevated):
/// they are then stopped at once. The caller holds `ETW_LOCK`.
#[cfg(windows)]
fn elevated() -> bool {
    match EtwSession::open(16, StartMode::Unlocked) {
        Ok(mut session) => {
            session.stop();
            true
        }
        Err(e) if e.is_privilege() => false,
        Err(e) => panic!("unexpected ETW start failure: {e:?}"),
    }
}

/// The in-process secure path, unelevated: the capture start fails with
/// exit code 9 before any POST.
#[cfg(windows)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capture_ac_001_unelevated_secure_path_fails_before_any_post() {
    let _etw = ETW_LOCK.lock().await;
    if elevated() {
        eprintln!("skipped: elevated (the ETW session opens)");
        return;
    }
    let pki = common::generate_test_pki(common::TEST_AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    // Unelevated: the agent runs without the lock (SPEC-024 §1).
    let agent = common::start_secure_agent(
        &pki,
        &mock.base_url,
        1,
        cg_agent::Capture::Platform { holds_lock: false },
    );

    let outcome = agent.stop().await;
    let err = outcome.expect_err("the start failure must end run_secure");
    assert_eq!(err.exit_code(), 9);
    assert!(mock.attempts().is_empty(), "no heartbeat or event POST");
    assert_no_session("the failed secure path must leave no session behind");
}

/// The real binary, unelevated with an ordinary token: it enrolls, then
/// exits 9 with the AC-002 line on stderr and in its log, and never POSTs
/// a heartbeat.
///
/// The binary now goes through the instance lock before enrolling
/// (SPEC-024 §1). This exercises the ordinary unprivileged path, which
/// takes no lock and goes on; an elevated token opens ETW instead, and a
/// token that controls trace sessions is refused with code 1 before
/// enrolling (install_ac_009). The test runs only for an ordinary token,
/// gated by `acquire` itself, so it never holds the lock when it launches
/// the binary.
#[cfg(windows)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capture_ac_001_unelevated_binary_exits_9() {
    use std::io::Write as _;

    let _etw = ETW_LOCK.lock().await;
    match cg_agent::instance_lock::acquire() {
        cg_agent::instance_lock::LockOutcome::Unprivileged => {}
        other => {
            eprintln!("skipped: not an ordinary unprivileged token ({other:?})");
            return;
        }
    }
    let pki = common::generate_test_pki(common::TEST_AGENT_ID);
    // Enrollment over TLS, trusting the same anchor (SPEC-023 §Operational §6).
    let enroll = common::TlsEnrollMock::start(&pki, common::TlsMockMode::Normal).await;
    let heartbeat = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;

    let dir = tempfile::tempdir().expect("tempdir");
    let trust_anchor = dir.path().join("server-ca.pem");
    std::fs::File::create(&trust_anchor)
        .and_then(|mut f| f.write_all(pki.trust_anchor_pem.as_bytes()))
        .expect("write trust anchor");
    let config_path = dir.path().join("agent.toml");
    // Paths go in TOML literal strings (single quotes): Windows backslashes.
    let toml = format!(
        "[server]\n\
         url = \"{enroll_url}\"\n\
         heartbeat_url = \"{heartbeat_url}\"\n\
         trust_anchor_path = '{anchor}'\n\
         \n\
         [agent]\n\
         id = \"01934abc-def0-7000-89ab-000000000001\"\n\
         hostname = \"TEST-PC\"\n\
         \n\
         [enrollment]\n\
         token = \"capture-ac-001\"\n\
         cert_path = '{cert}'\n\
         key_path = '{key}'\n\
         identity_path = '{identity}'\n",
        enroll_url = enroll.base_url,
        heartbeat_url = heartbeat.base_url,
        anchor = trust_anchor.display(),
        cert = dir.path().join("cert.pem").display(),
        key = dir.path().join("key.dat").display(),
        identity = dir.path().join("identity.json").display(),
    );
    std::fs::write(&config_path, toml).expect("write agent.toml");

    let output = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_cg-agent"))
            .arg("--config")
            .arg(&config_path)
            .output(),
    )
    .await
    .expect("the agent must exit on its own")
    .expect("launch the agent binary");

    assert_eq!(output.status.code(), Some(9), "{output:?}");
    assert_no_session("a binary that exits 9 must leave no session behind");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(AC_002_LINE), "stderr: {stderr}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout
            .lines()
            .any(|l| l.contains("\"level\":\"ERROR\"") && l.contains(AC_002_LINE)),
        "the AC-002 line is logged at error: {stdout}"
    );
    assert_eq!(
        enroll.enroll_received_count(),
        1,
        "the agent enrolled first"
    );
    assert!(
        heartbeat.attempts().is_empty(),
        "no heartbeat or event POST"
    );
}
