//! A logon by SSH or a use of sudo, as the reader of the journal tells it
//! and the wire takes it (SPEC-042 §Data contracts §4, ADR-0025 §3). The
//! ring holds it on Linux alone; the type is compiled for Windows in its
//! tests.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// What the journal told of one logon or one use of sudo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxLogon {
    /// The line's own time, in milliseconds since 1970, UTC.
    pub time_unix_ms: i64,
    pub service: Service,
    pub result: LogonResult,
    /// The method as OpenSSH names it; `-` when the line names none, and for
    /// sudo.
    pub method: String,
    /// Where it came from, for SSH; `None` when the line has no address.
    pub src_ip: Option<IpAddr>,
    /// The account, `-` when it is not known, or `<withheld>` when it does
    /// not exist.
    pub user_name: String,
    /// The account's number, or `-` when it is not known.
    pub user_uid: String,
    /// The account sudo turns into, or `<withheld>` when the server does not
    /// have it; `None` when it is not known, and for SSH.
    pub target_user: Option<String>,
}

/// What was entered or used. Its name is `service.name` on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Service {
    Ssh,
    Sudo,
}

/// How it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogonResult {
    Accepted,
    Refused(Outcome),
}

/// Why it was refused: `cg_logon_outcome` on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    NoSuchAccount,
    WrongCredential,
    NotAllowed,
    Unknown,
}
