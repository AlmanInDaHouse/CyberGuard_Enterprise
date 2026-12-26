//! SPEC-021 cmdline_ac_017 — the agent's exit when its second session cannot
//! open (§Operational §1).
//!
//! The mapping of a start failure of `CGAgent-KernelTrace` to the exit code
//! and the stderr line, through `AgentError`. No ETW.

use cg_agent::errors::{AgentError, EtwError};
use cg_agent::etw::{CaptureOpenError, OpenError, StartMode};

const PRIVILEGE_LINE: &str = "cg-agent: insufficient privilege to open the kernel process ETW \
                              session; run as elevated user or LocalSystem";

/// What a start of the second session that failed with `code` makes of the
/// agent.
fn failed(code: u32, mode: StartMode) -> AgentError {
    let cause = OpenError::from_win32(code).with_lock_mode(mode);
    AgentError::from(EtwError::from(CaptureOpenError::KernelTrace(cause)))
}

#[test]
fn cmdline_ac_017_a_privilege_failure_exits_9_with_its_own_line() {
    for mode in [StartMode::Locked, StartMode::Unlocked] {
        for code in [5, 1314] {
            let error = failed(code, mode);
            assert_eq!(error.exit_code(), 9, "Win32 {code}, {mode:?}");
            assert_eq!(error.stderr_line(), PRIVILEGE_LINE);
        }
    }
}

#[test]
fn cmdline_ac_017_any_other_failure_exits_1_with_its_code() {
    // ERROR_NO_SYSTEM_RESOURCES: no logger slot is free.
    for mode in [StartMode::Locked, StartMode::Unlocked] {
        let error = failed(1450, mode);
        assert_eq!(error.exit_code(), 1, "{mode:?}");
        let line = error.stderr_line();
        let message = line
            .strip_prefix("cg-agent: kernel process ETW session open failed: 1450 ")
            .unwrap_or_else(|| panic!("{line}"));
        assert!(!message.is_empty() && !message.contains("os error"));
    }
}

/// A session of the name that this start may not reclaim is a failure for
/// privilege; with the lock, which reclaims, it is any other.
#[test]
fn cmdline_ac_017_a_name_already_taken_is_the_locks_to_tell() {
    let without = failed(183, StartMode::Unlocked);
    assert_eq!(without.exit_code(), 9);
    assert_eq!(without.stderr_line(), PRIVILEGE_LINE);
    let with = failed(183, StartMode::Locked);
    assert_eq!(with.exit_code(), 1);
    let line = with.stderr_line();
    assert!(
        line.starts_with("cg-agent: kernel process ETW session open failed: 183 "),
        "{line}"
    );
}

/// The first session's failures keep their own lines.
#[test]
fn cmdline_ac_017_the_first_sessions_lines_do_not_change() {
    for code in [5, 31] {
        let cause = OpenError::from_win32(code);
        let own = EtwError::from(cause.clone());
        let through = EtwError::from(CaptureOpenError::Process(cause));
        assert_eq!(through.exit_code(), own.exit_code());
        assert_eq!(through.stderr_line(), own.stderr_line());
    }
}
