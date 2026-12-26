//! The local release (SPEC-037 §Operational §9): `cg-agent.exe
//! --release-isolation`, with which an administrator lifts an isolation on
//! the host itself. It needs no configuration, no server and no service, and
//! takes no instance lock, so that it works when none of them does. The
//! service sees the filters gone at its next POST and reports
//! `released_locally`. Then it gives WSL back, as the end of any isolation
//! does (Amendment 2026-12-26, point 5).

use std::process::ExitCode;

/// The line of a release that left nothing.
pub const RELEASED: &str = "cg-agent: no filter of an isolation is left on this host";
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

/// Remove everything of the product's and give WSL back, and say how it went:
/// 0 when neither a filter nor the record is left, 9 without elevation, 16
/// when Windows refuses. A platform without the filtering platform has nothing
/// to remove.
pub fn run() -> ExitCode {
    match release() {
        Ok(()) => {
            println!("{RELEASED}");
            ExitCode::SUCCESS
        }
        Err((code, line)) => {
            eprintln!("{line}");
            ExitCode::from(code)
        }
    }
}

#[cfg(windows)]
fn release() -> Result<(), (u8, String)> {
    use std::sync::Arc;
    use std::time::Instant;

    use super::wsl::Wsl;
    use super::wsl_policy::Registry;
    use crate::service::{EXIT_NOT_ELEVATED, EXIT_RELEASE_REFUSED};

    let refused = |reason: String| (EXIT_RELEASE_REFUSED, stderr_refused(reason));
    match crate::instance_lock::is_elevated() {
        Ok(true) => {}
        Ok(false) => return Err((EXIT_NOT_ELEVATED, STDERR_NOT_ELEVATED.to_string())),
        Err(code) => {
            return Err(refused(format!(
                "read this process's token: Win32 error {code}"
            )))
        }
    }
    super::wfp::remove().map_err(|refusal| refused(refusal.to_string()))?;
    Wsl::new(Arc::new(Registry::of_this_host()))
        .give_back(Instant::now() + super::wsl::BOUND)
        .map(drop)
        .map_err(|refusal| (EXIT_RELEASE_REFUSED, stderr_wsl_off(refusal)))
}

#[cfg(not(windows))]
fn release() -> Result<(), (u8, String)> {
    Ok(())
}
