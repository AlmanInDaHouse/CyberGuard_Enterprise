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

/// Whether a session of the agent's name runs, asked of `logman`, not of
/// the agent's own helper that the reclaim uses: the list of running
/// sessions, `logman query -ets`, names each in its first column. On
/// rust-ci's run of `cb77d3b`'s push, the query of the session by name,
/// `logman query <name> -ets`, failed right after the session started with
/// "The GUID passed was not recognized as valid by a WMI data provider"
/// (4200), an error about a provider's GUID where the session has none, and
/// the same tree had passed before. That query also lists the session's
/// providers, the likely cause; the list of sessions names no provider.
fn session_running() -> bool {
    let output = Command::new("logman")
        .args(["query", "-ets"])
        .output()
        .expect("run logman");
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
