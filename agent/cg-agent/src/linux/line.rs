//! One line of the journal, as `journalctl --output=json` gives it
//! (SPEC-043 §Data contracts §3), and whose it is (§4).
//!
//! The user that the kernel gave proves who wrote a line, and the program's
//! path helps. The name that the line gives itself proves nothing: any local
//! user writes any text under any name (ADR-0025 Context 5).
//!
//! No type here has `Debug`: no line goes to the log, not even by mistake
//! (SPEC-043 §Operational §9).

use serde_json::{Map, Value};

/// The paths of OpenSSH's programs, one to three by its version. These, the
/// names and sudo's are also what `journalctl` is asked for (§3).
pub const SSH_PATHS: [&str; 3] = [
    "/usr/sbin/sshd",
    "/usr/lib/openssh/sshd-session",
    "/usr/lib/openssh/sshd-auth",
];

/// The names that OpenSSH's programs give themselves.
pub const SSH_NAMES: [&str; 3] = ["sshd", "sshd-session", "sshd-auth"];

/// The paths of the three sudos.
pub const SUDO_PATHS: [&str; 3] = [
    "/usr/bin/sudo",
    "/usr/bin/sudo.ws",
    "/usr/lib/cargo/bin/sudo",
];

/// The names that the three sudos give themselves.
pub const SUDO_NAMES: [&str; 3] = ["sudo", "sudo-rs", "sudo.ws"];

/// What the agent reads of one line.
pub struct Line {
    /// `None` when the line has none, or more than one, or one that
    /// `journalctl` gives as `null` for its length.
    pub message: Option<String>,
    /// The user that the kernel gave.
    pub uid: Option<u32>,
    pub pid: Option<u32>,
    /// The program's path. `None` only when the journal has none: one that is
    /// there and is not text is an empty one, which is no program's.
    pub path: Option<String>,
    /// The name that the line gives itself.
    pub name: Option<String>,
    /// When it was written, or when the journal got it if it does not say.
    pub time_unix_ms: i64,
    /// From where another `journalctl` goes on.
    pub cursor: Option<String>,
}

/// Whose a line is, by §4's table.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Author {
    /// OpenSSH's server: root, and the distribution's path.
    Ssh,
    /// sudo, by the distribution's path.
    Sudo,
    /// One that says that it is sudo's and has no path: sudo's if it is a
    /// refusal.
    SudoWithNoPath,
    /// Nobody's that is known.
    Other,
}

impl Line {
    /// `None` when `bytes` are not a line of the journal.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let mut fields: Map<String, Value> = serde_json::from_slice(bytes).ok()?;
        let micros = |field| digits::<u64>(fields.get(field)?.as_str()?);
        let time =
            micros("_SOURCE_REALTIME_TIMESTAMP").or_else(|| micros("__REALTIME_TIMESTAMP"))?;
        let number = |field| digits::<u32>(fields.get(field)?.as_str()?);
        let (uid, pid) = (number("_UID"), number("_PID"));
        let mut take = |field| fields.remove(field);
        Some(Self {
            message: take("MESSAGE").and_then(text),
            // The last number is no user: the kernel's word for none.
            uid: uid.filter(|uid| *uid != u32::MAX),
            pid,
            path: take("_EXE").map(|path| text(path).unwrap_or_default()),
            name: take("SYSLOG_IDENTIFIER").and_then(text),
            time_unix_ms: i64::try_from(time / 1_000).ok()?,
            cursor: take("__CURSOR").and_then(text),
        })
    }

    pub fn author(&self) -> Author {
        if self.pid.is_none() || self.uid.is_none() {
            return Author::Other;
        }
        match self.path.as_deref() {
            Some(path) if SSH_PATHS.contains(&path) && self.uid == Some(0) => Author::Ssh,
            Some(path) if SUDO_PATHS.contains(&path) => Author::Sudo,
            None if self.says_it_is(&SUDO_NAMES) => Author::SudoWithNoPath,
            _ => Author::Other,
        }
    }

    /// The process of SSH's that wrote it, whatever its path: a connection is
    /// the lines of root with one number (§Operational §4).
    pub fn connection(&self) -> Option<u32> {
        let of_ssh = self.has_a_path_of_ssh() || self.says_it_is(&SSH_NAMES);
        self.pid.filter(|_| self.uid == Some(0) && of_ssh)
    }

    /// Whether a user that is not root wrote it with the path of one of
    /// OpenSSH's programs or, when it has none, with one of their names.
    pub fn is_of_ssh_as_a_user(&self) -> bool {
        let by_name = self.path.is_none() && self.says_it_is(&SSH_NAMES);
        self.uid.is_some_and(|uid| uid != 0) && (by_name || self.has_a_path_of_ssh())
    }

    fn has_a_path_of_ssh(&self) -> bool {
        self.path
            .as_deref()
            .is_some_and(|path| SSH_PATHS.contains(&path))
    }

    fn says_it_is(&self, names: &[&str]) -> bool {
        self.name
            .as_deref()
            .is_some_and(|name| names.contains(&name))
    }
}

/// A field's text: itself or, when it is not UTF-8, its bytes as numbers,
/// with what is not UTF-8 replaced. `null`, and a field that the line has
/// more than once, are neither.
fn text(value: Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text),
        Value::Array(bytes) => {
            let bytes: Option<Vec<u8>> = bytes
                .iter()
                .map(|byte| u8::try_from(byte.as_u64()?).ok())
                .collect();
            Some(String::from_utf8_lossy(&bytes?).into_owned())
        }
        _ => None,
    }
}

/// A number in decimal digits and nothing else.
pub fn digits<T: std::str::FromStr>(text: &str) -> Option<T> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}
