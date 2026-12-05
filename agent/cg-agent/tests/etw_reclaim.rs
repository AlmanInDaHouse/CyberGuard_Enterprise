//! ADR-0008 §Decision part 2 — the startup reclaim.
//!
//! At open the agent stops a live ETW session of its name, left by a
//! prior crash or force-kill, so that its own start does not fail with
//! `ERROR_ALREADY_EXISTS`. No other test asserts it: the elevated
//! marquees exercised it only because each one's forced end left its
//! session for the next agent to reclaim, and since debt #63's fix the
//! harness stops that session itself.
//!
//! A session of the agent's name with no provider, which `logman` starts
//! with or without elevation, stands in for the leftover. Unelevated, the
//! reclaim stops it and the start that follows fails for privilege, not
//! because the name is taken; elevated, the session opens. Either way no
//! session of the name is left. It runs from a host where no session of
//! the agent's name is running: unelevated, one an elevated agent left
//! cannot be stopped (debt #63).
//!
//! The locked case (SPEC-024 §1): the reclaim runs only for a start that
//! holds the instance lock, so the open here passes [`StartMode::Locked`].
//! A start without the lock never reclaims (`install_ac_009`).

#![cfg(windows)]

use cg_agent::etw::{EtwSession, StartMode, SESSION_NAME};
use std::process::Command;
use std::time::Duration;

/// `logman`'s exit code for "The GUID passed was not recognized as valid by
/// a WMI data provider" (4200): `HRESULT_FROM_WIN32(ERROR_WMI_GUID_NOT_FOUND)`.
const WMI_GUID_NOT_FOUND: u32 = 0x8007_1068;

/// How many times, and how often, a query answered [`WMI_GUID_NOT_FOUND`]
/// is asked again: the marquee harness's bound for the same answer
/// (`11c3832`, debt #161).
const QUERY_ATTEMPTS: u32 = 20;
const QUERY_INTERVAL: Duration = Duration::from_millis(250);

/// Whether a session of the agent's name runs, asked of `logman`, not of
/// the agent's own helper that the reclaim uses: the list of running
/// sessions, `logman query -ets`, names each in its first column. On
/// rust-ci's run of `cb77d3b`'s push, the query of the session by name,
/// `logman query <name> -ets`, failed right after the session started with
/// "The GUID passed was not recognized as valid by a WMI data provider"
/// (4200), an error about a provider's GUID where the session has none, and
/// the same tree had passed before. That query also lists the session's
/// providers, the likely cause; the list of sessions names no provider.
///
/// The list failed the same way on rust-ci's run 47472925574 (job
/// 145525539079), right after `logman start` had succeeded. A query answered
/// so is asked again, up to [`QUERY_ATTEMPTS`] times [`QUERY_INTERVAL`]
/// apart, and fails past that; any other failure fails at once.
fn session_running() -> bool {
    let mut output = None;
    for attempt in 1..=QUERY_ATTEMPTS {
        let answer = Command::new("logman")
            .args(["query", "-ets"])
            .output()
            .expect("run logman");
        let transient = answer.status.code().map(|code| code as u32) == Some(WMI_GUID_NOT_FOUND);
        output = Some(answer);
        if !transient {
            break;
        }
        if attempt < QUERY_ATTEMPTS {
            std::thread::sleep(QUERY_INTERVAL);
        }
    }
    let output = output.expect("logman was asked at least once");
    assert!(output.status.success(), "logman query -ets: {output:?}");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .any(|line| line.split_whitespace().next() == Some(SESSION_NAME))
}

#[test]
fn open_reclaims_a_leftover_session_of_the_agents_name() {
    let started = Command::new("logman")
        .args(["start", SESSION_NAME, "-ets", "-rt"])
        .status()
        .expect("run logman");
    assert!(
        started.success(),
        "logman start {SESSION_NAME} -ets -rt: {started:?}"
    );
    assert!(
        session_running(),
        "the leftover session must be running before the open"
    );

    match EtwSession::open(16, StartMode::Locked) {
        Ok(mut session) => session.stop(),
        Err(e) => assert!(
            e.is_privilege(),
            "after the reclaim the start must open (elevated) or fail for privilege \
             (unelevated), got {e:?}"
        ),
    }
    assert!(!session_running(), "no session of the agent's name is left");
}
