//! The agent on Linux (SPEC-043, ADR-0025): a service of systemd, with an
//! account of its own and no capability, that says that its server is alive
//! and tells who enters by SSH and who uses sudo.
//!
//!   - `environment` — where everything is, and how a check refuses.
//!   - `custody`     — whose a file is, and how one is made, renamed and
//!     deleted (§Data contracts §1).
//!   - `config`      — the configuration's three keys and the trust anchor
//!     (§Data contracts §2).
//!   - `state`       — the agent's own directory: its lock and its identity.
//!   - `process`     — who the process runs as.
//!   - `systemd`     — what systemd is told and asked.
//!   - `service`     — `--service`: the start, the run and the goodbye
//!     (§Operational §1 and §5).
//!   - `enroll`      — `--enroll` (§Operational §2).
//!   - `command_line` — what a release can be asked: those two and nothing
//!     else (Amendment 2027-01-01, item 9).
//!   - `journal`     — `journalctl`, which it runs, and the queue that it fills
//!     (§Operational §1, check 5, and §3).
//!
//! What reads the lines is compiled for every platform's tests. It runs
//! nothing, waits for nothing and logs nothing:
//!
//!   - `reader`      — from the bytes that `journalctl` writes to the logons
//!     that are told.
//!   - `line`        — one line of its JSON, and whose it is (§Data contracts §3
//!     and §4).
//!   - `forms`       — the texts that are events (§Data contracts §5).
//!   - `accounts`    — the server's own list, and the names that are withheld
//!     (§Data contracts §6).
//!   - `tries`       — one try, one event (§Operational §4).
//!   - `logon`       — a logon as it is told.
//!   - `tally`       — what the log says of all of it (§Operational §9).

mod accounts;
mod forms;
mod line;
pub mod logon;
mod reader;
mod tally;
mod tries;

#[cfg(test)]
mod tests;

#[cfg(target_os = "linux")]
pub mod command_line;
#[cfg(target_os = "linux")]
pub mod config;
#[cfg(target_os = "linux")]
pub(crate) mod custody;
#[cfg(target_os = "linux")]
pub mod enroll;
#[cfg(target_os = "linux")]
mod environment;
#[cfg(target_os = "linux")]
mod journal;
#[cfg(target_os = "linux")]
mod process;
#[cfg(target_os = "linux")]
pub mod service;
#[cfg(target_os = "linux")]
pub mod state;
#[cfg(target_os = "linux")]
mod systemd;

#[cfg(target_os = "linux")]
pub use environment::{Environment, Refusal};
