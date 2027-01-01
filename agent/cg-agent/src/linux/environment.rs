//! Where the agent finds what it uses, and how one of its checks refuses.

use std::fmt::Display;
use std::path::PathBuf;

use crate::errors::EnrollmentError;
use crate::service::names;

/// The places of SPEC-043 §Data contracts §1. A test gives its own.
#[derive(Debug, Clone)]
pub struct Environment {
    /// The directory of `agent.toml` and `server-ca.pem`.
    pub configuration: PathBuf,
    /// The user whose those are.
    pub administrator: u32,
    /// The agent's own directory.
    pub state: PathBuf,
    pub systemctl: PathBuf,
    pub journalctl: PathBuf,
    /// The system's own list of accounts.
    pub accounts: PathBuf,
}

impl Environment {
    /// An installed agent's.
    pub fn system() -> Self {
        Environment {
            configuration: PathBuf::from("/etc/cyberguard"),
            administrator: 0,
            state: PathBuf::from("/var/lib/cg-agent"),
            systemctl: PathBuf::from("/usr/bin/systemctl"),
            journalctl: PathBuf::from("/usr/bin/journalctl"),
            accounts: PathBuf::from("/etc/passwd"),
        }
    }

    pub(super) fn config(&self) -> PathBuf {
        self.configuration.join(names::CONFIG)
    }

    pub(super) fn anchor(&self) -> PathBuf {
        self.configuration.join(names::ANCHOR)
    }

    pub(super) fn identity(&self) -> PathBuf {
        self.state.join(names::IDENTITY_DIRECTORY)
    }
}

/// A check that ends the process: its code, and its line for standard error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: u8,
    pub line: String,
}

impl Refusal {
    pub(super) fn new(code: u8, reason: impl Display) -> Self {
        Refusal {
            code,
            line: format!("cg-agent: {reason}"),
        }
    }

    /// Say why, and give the code to end with.
    pub(super) fn said(self) -> u8 {
        eprintln!("{}", self.line);
        self.code
    }
}

impl From<EnrollmentError> for Refusal {
    fn from(error: EnrollmentError) -> Self {
        Refusal {
            code: error.exit_code(),
            line: error.stderr_line(),
        }
    }
}
