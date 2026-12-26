//! The response channel (SPEC-037, ADR-0023): the orders the server's
//! answers carry, each signed by the api's command key, and what the agent
//! reports of them. What an order changes on the host is behind [`Acts`].
//!
//!   - `command`      — an order's form and the five checks (§Data contracts
//!     §1, §Operational §4), a pure function.
//!   - `state`        — `response.json` and what it holds (§Operational §7).
//!   - `first_answer` — the wait for an answer under a new isolation (§6).
//!   - `channel`      — what the delivery loop and its connections see: the
//!     body's members, the answers' orders, the acknowledgements, the state
//!     by the filters, and the server's addresses while isolated.
//!   - `worker`       — the thread that obeys, one order at a time.
//!   - `filters`      — the exact set of an isolation's filters, and what a
//!     host's say of it (§5), pure functions.
//!   - `kill`         — the process an order names, checked and ended (§8).
//!   - `resolvers`    — the host's DNS resolvers (§5).
//!   - `release`      — the local release's verb (§9).
//!   - `wsl`          — WSL turned off while an isolation lasts, and given
//!     back at its end (Amendment 2026-12-26).
//!   - `wfp`, `wsl_policy`, `acts` — on Windows, the filters in the filtering
//!     platform, WSL's policy in the registry, and the implementations of
//!     [`Acts`].
//!
//! Every line it logs names ids, actions, outcomes and steps, never a path
//! or an account (§Operational §11).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

#[cfg(windows)]
pub mod acts;
#[cfg(windows)]
pub mod adapters;
pub mod channel;
pub mod command;
pub mod filters;
pub mod first_answer;
pub mod kill;
pub mod release;
pub mod resolvers;
pub mod state;
#[cfg(windows)]
pub mod wfp;
mod worker;
pub mod wsl;
#[cfg(windows)]
pub mod wsl_policy;

pub use channel::{Channel, Fault, Guard, Moment, Setup};
pub use command::{KillTarget, Pin};

/// The most commands taken of one answer (§Operational §1).
pub const COMMANDS_PER_ANSWER: usize = 8;
/// The most orders waiting for the worker: the api's bound on an agent's
/// pending ones (§Operational §1). One left out comes again.
pub const MAX_WAITING: usize = 16;
/// The most reports in one body (§Data contracts §2).
pub const RESULTS_PER_BODY: usize = 16;
/// The refusals kept, in memory alone (§Operational §4).
pub const REFUSALS_KEPT: usize = 16;

/// A time as §Data contracts §1 writes it: UTC, to the millisecond.
pub fn stamp(time: DateTime<Utc>) -> String {
    time.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// What Windows refused, and with which code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    pub step: &'static str,
    pub code: u32,
}

impl std::fmt::Display for Refusal {
    /// A code of the filtering platform's as Microsoft writes it, in
    /// hexadecimal; any other in decimal, as the agent's other lines.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Refusal { step, code } = self;
        if *code > u32::from(u16::MAX) {
            write!(f, "{step}: Win32 error {code:#010x}")
        } else {
            write!(f, "{step}: Win32 error {code}")
        }
    }
}

/// How an order ended (§Data contracts §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Done,
    Already,
    NotFound,
    Protected,
    Denied,
    Failed,
    Interrupted,
    Refused,
}

/// Why an order is `failed` (§Data contracts §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Detail {
    NoAddress,
    FilteringPlatform,
    ServerUnreachable,
    StillEnding,
    StateNotWritten,
    NotInstalled,
    WindowsError,
}

/// The check an order is `refused` at (§Operational §4), in their order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    Signature,
    Agent,
    Time,
    Replay,
    Form,
}

/// The host's isolation as the agent reports it (§Data contracts §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationState {
    None,
    Isolated,
    Partial,
    ReleasedLocally,
    Undone,
    Unknown,
}

/// One element of `command_results` (§Data contracts §2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandResult {
    pub command_id: String,
    pub outcome: Outcome,
    pub detail: Option<Detail>,
    pub step: Option<Step>,
    pub at: String,
}

/// `command_state` (§Data contracts §2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandState {
    pub key_id: Option<String>,
    pub last_sequence: u64,
    pub isolation: IsolationState,
    pub isolation_since: Option<String>,
}

/// Which of the product's filters the host has, read at the start and before
/// each POST (§Operational §7: the filters decide, not the file).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filters {
    None,
    /// The whole set.
    Whole,
    /// Some of the set and not the rest.
    Partial,
    /// They cannot be read.
    Unknown,
}

/// What an isolation permits, beyond what every one does (§Operational §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Each address of the server, with its port.
    pub server: Vec<SocketAddr>,
    /// The host's resolvers at that moment; empty when the server is given
    /// by address.
    pub resolvers: Vec<IpAddr>,
}

/// How a kill ended (§Operational §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    Done,
    NotFound,
    Protected,
    Denied,
    Failed(Detail),
}

/// What the worker asks of the host. Every call may block: none is made on
/// the delivery loop's thread. A failure is one of §Data contracts §2's
/// words; its cause, a Windows code say, is the implementation's to log.
pub trait Acts: Send + Sync {
    /// Which of the product's filters are there.
    fn filters(&self) -> Filters;
    /// The resolvers the host has now.
    fn resolvers(&self) -> Vec<IpAddr>;
    /// Put the whole set for `plan` in place of whatever is left of one, in
    /// one transaction that leaves the host as it was when it fails.
    fn isolate(&self, plan: &Plan) -> Result<(), Detail>;
    /// Put the permits of `server` in place of the server's, in one
    /// transaction that changes nothing else of what is there (§Operational
    /// §5, *Following the server*).
    fn replace_server(&self, server: &[SocketAddr]) -> Result<(), Detail>;
    /// Remove everything of the product's, in one transaction.
    fn release(&self) -> Result<(), Detail>;
    /// WSL's policy on this host, where it has one that is the agent's to
    /// write (Amendment 2026-12-26).
    fn wsl(&self) -> Option<Arc<dyn wsl::Policy>>;
    /// Whether `address` is one of this host's own, or is reached through an
    /// adapter it has toward its own machines; `None` when Windows does not
    /// say (the same Amendment, point 6).
    fn is_behind(&self, address: SocketAddr) -> Option<bool>;
    /// End the one process `target` names.
    fn kill(&self, target: &KillTarget) -> Ending;
}

/// The acts of a platform that has none: no filter, and each order is
/// `failed`, `not_installed`.
#[derive(Debug, Clone, Copy, Default)]
pub struct NotInstalled;

impl Acts for NotInstalled {
    fn filters(&self) -> Filters {
        Filters::None
    }

    fn resolvers(&self) -> Vec<IpAddr> {
        Vec::new()
    }

    fn isolate(&self, _plan: &Plan) -> Result<(), Detail> {
        Err(Detail::NotInstalled)
    }

    fn replace_server(&self, _server: &[SocketAddr]) -> Result<(), Detail> {
        Err(Detail::NotInstalled)
    }

    fn release(&self) -> Result<(), Detail> {
        Err(Detail::NotInstalled)
    }

    fn wsl(&self) -> Option<Arc<dyn wsl::Policy>> {
        None
    }

    fn is_behind(&self, _address: SocketAddr) -> Option<bool> {
        None
    }

    fn kill(&self, _target: &KillTarget) -> Ending {
        Ending::Failed(Detail::NotInstalled)
    }
}
