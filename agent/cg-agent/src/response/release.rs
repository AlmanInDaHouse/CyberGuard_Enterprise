//! The local release (SPEC-037 §Operational §9): `cg-agent.exe
//! --release-isolation`, with which an administrator lifts an isolation on
//! the host itself. It needs no configuration, no server and no service, and
//! takes no instance lock, so that it works when none of them does. The
//! service sees the filters gone at its next POST and reports
//! `released_locally`. Then it gives WSL back, as the end of any isolation
//! does (Amendment 2026-12-26, point 5).
//!
//! The setup ends an isolation the same way before it uninstalls the agent
//! (SPEC-024 Amendment 2026-12-26, point 1), with lines and a code of its own.

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Instant;

use super::wsl::{self, End, Policy, Wsl};
use super::Refusal;
use crate::service::EXIT_RELEASE_REFUSED;

/// The line of a release that left nothing.
pub const RELEASED: &str = "cg-agent: no filter of an isolation is left on this host";
/// The line that follows it when the policy still turns WSL off, by a 0 that
/// is not the isolation's to undo.
pub const WSL_STAYS_OFF: &str =
    "cg-agent: WSL stays off, by a policy that no record of an isolation explains";
/// The line for a token that is not an elevated administrator's or SYSTEM's.
pub const STDERR_NOT_ELEVATED: &str =
    "cg-agent: --release-isolation must run as administrator, in an elevated terminal";

/// The line for what Windows refused.
pub fn stderr_refused(reason: impl std::fmt::Display) -> String {
    format!("cg-agent: the isolation could not be lifted: {reason}")
}

/// The line for the filters gone, and WSL not given back.
pub fn stderr_wsl_off(reason: impl std::fmt::Display) -> String {
    format!("cg-agent: the host has its network back, and WSL is still off: {reason}")
}

/// What a release that left nothing says: this verb has no log, so it is told
/// here that WSL stays off (the Amendment, point 5).
pub fn ended(end: End) -> String {
    if end.left_off {
        format!("{RELEASED}\n{WSL_STAYS_OFF}")
    } else {
        RELEASED.to_string()
    }
}

/// What Windows left of an isolation, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Left {
    /// Its filters. WSL was not touched.
    Filters(Refusal),
    /// WSL off, or a record of it that could not be read, with the filters
    /// gone.
    Wsl(Refusal),
}

impl Left {
    /// The verb's code and line.
    pub fn answer(self) -> (u8, String) {
        let line = match self {
            Left::Filters(refusal) => stderr_refused(refusal),
            Left::Wsl(refusal) => stderr_wsl_off(refusal),
        };
        (EXIT_RELEASE_REFUSED, line)
    }
}

/// End an isolation from outside the agent: its filters, then WSL, whether
/// or not there were any filters.
pub fn end(
    remove_filters: impl FnOnce() -> Result<(), Refusal>,
    policy: Arc<dyn Policy>,
) -> Result<End, Left> {
    remove_filters().map_err(Left::Filters)?;
    Wsl::new(policy)
        .give_back(Instant::now() + wsl::BOUND)
        .map_err(Left::Wsl)
}

/// [`end`], of this host's: the filters and the policy of the computer.
#[cfg(windows)]
pub fn end_on_this_host() -> Result<End, Left> {
    let policy = super::wsl_policy::Registry::of_this_host();
    end(super::wfp::remove, Arc::new(policy))
}

/// Remove everything of the product's and give WSL back, and say how it went:
/// 0 when neither a filter nor the record is left, 9 without elevation, 16
/// when Windows refuses. A platform without the filtering platform has nothing
/// to remove.
pub fn run() -> ExitCode {
    match release() {
        Ok(end) => {
            println!("{}", ended(end));
            ExitCode::SUCCESS
        }
        Err((code, line)) => {
            eprintln!("{line}");
            ExitCode::from(code)
        }
    }
}

#[cfg(windows)]
fn release() -> Result<End, (u8, String)> {
    use crate::service::EXIT_NOT_ELEVATED;

    match crate::instance_lock::is_elevated() {
        Ok(true) => {}
        Ok(false) => return Err((EXIT_NOT_ELEVATED, STDERR_NOT_ELEVATED.to_string())),
        Err(code) => {
            let step = "read this process's token";
            return Err(Left::Filters(Refusal { step, code }).answer());
        }
    }
    end_on_this_host().map_err(Left::answer)
}

#[cfg(not(windows))]
fn release() -> Result<End, (u8, String)> {
    Ok(End {
        recorded: false,
        left_off: false,
    })
}
