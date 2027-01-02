//! The front: from the bytes that `journalctl` writes to the logons that are
//! told, and the counts of SPEC-043 §Operational §9.

use std::path::PathBuf;
use std::time::Instant;

use super::accounts::Accounts;
use super::forms::{self, Reading, SudoLine, Target};
use super::line::{Author, Line};
use super::logon::{LinuxLogon, LogonResult, Outcome, Service};
use super::tries::{Heard, Tries};
use crate::logon::NO_VALUE;

/// The longest line that is read (§Operational §3).
pub const MAX_LINE: usize = 256 * 1024;

/// What a pipe holds, which is read at once. One that takes no more may have
/// pages that are not full, but any two in a row have more than a page between
/// them: it has half of this at least.
pub const PIPE: usize = 64 * 1024;

/// What the log counts (§Operational §9), since the start. A line is in one
/// of them at most.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// Lines that say that they are `sshd`'s or `sudo`'s and that fail §Data
    /// contracts §4, but for the next ones.
    pub not_theirs: u64,
    /// Lines that OpenSSH writes at the end of a session, when it is no longer
    /// root. They fail §Data contracts §4 too, and mean nothing by themselves
    /// (Amendment 2027-01-01, item 2).
    pub session_ends: u64,
    /// Lines that begin as a form of §Data contracts §5 and are not one, that
    /// have no message or more than one, or that are not the journal's.
    pub not_read: u64,
    /// Lines of more than [`MAX_LINE`].
    pub too_long: u64,
    /// sudo's own lines of an accepted use.
    pub sudo_accepted: u64,
    /// PAM's sessions of sudo: fewer than the ones above is uses not told.
    pub sudo_sessions: u64,
}

/// Reads the journal's lines and tells each logon once.
///
/// Who runs `journalctl` gives what it writes to [`Reader::read`], in pieces
/// of any size, and calls it at [`Reader::next_due`] too, with what there is to
/// read or with nothing. In that order: a line that waited to be read can take
/// away the target of a refusal that is due.
pub struct Reader {
    accounts: Accounts,
    tries: Tries,
    counts: Counts,
    cursor: Option<String>,
    /// The beginning of a line whose end has not come.
    piece: Vec<u8>,
    /// That line is too long: it is dropped to its end.
    dropping: bool,
}

impl Reader {
    /// A reader that looks accounts up in `passwd`.
    pub fn new(passwd: impl Into<PathBuf>) -> Self {
        Self {
            accounts: Accounts::new(passwd.into()),
            tries: Tries::default(),
            counts: Counts::default(),
            cursor: None,
            piece: Vec::new(),
            dropping: false,
        }
    }

    /// Read `bytes`, which arrived at `now`, and then give what is told by then.
    ///
    /// When they are so many that `journalctl` may have waited to write more,
    /// or end inside a line, it may be behind, and the rest of a refusal of
    /// sudo with it: one that is due has no target (Amendment 2027-01-02, item
    /// 2).
    #[must_use]
    pub fn read(&mut self, bytes: &[u8], now: Instant) -> Vec<LinuxLogon> {
        let mut told = Vec::new();
        let mut rest = bytes;
        while let Some(end) = rest.iter().position(|byte| *byte == b'\n') {
            self.keep(&rest[..end]);
            if !std::mem::take(&mut self.dropping) {
                let line = std::mem::take(&mut self.piece);
                self.line(&line, now, &mut told);
            }
            rest = &rest[end + 1..];
        }
        self.keep(rest);
        let behind = bytes.len() >= PIPE / 2 || self.dropping || !self.piece.is_empty();
        self.tries.tell_due(now, behind, &mut told);
        told
    }

    /// When something that is held is due, if anything is.
    pub fn next_due(&self) -> Option<Instant> {
        self.tries.next_due()
    }

    /// Tell what is held: the agent stops.
    #[must_use]
    pub fn stop(&mut self) -> Vec<LinuxLogon> {
        let mut told = Vec::new();
        self.tries.tell_all(&mut told);
        told
    }

    /// `journalctl` ended, and all that it wrote is read. What there is of a
    /// line that it did not finish is dropped: the next one starts after
    /// [`Reader::cursor`], and writes that line whole.
    pub fn source_ended(&mut self) {
        self.piece = Vec::new();
        self.dropping = false;
        self.no_later_part_in_time();
    }

    /// `journalctl` ended, though there may be something of it to read. The
    /// next one may not be there before a refusal of sudo is due, so the
    /// target of one that is held is not known.
    pub fn no_later_part_in_time(&mut self) {
        self.tries.no_later_part_in_time();
    }

    /// The cursor of the last line that was read.
    pub fn cursor(&self) -> Option<&str> {
        self.cursor.as_deref()
    }

    pub fn counts(&self) -> Counts {
        self.counts
    }

    /// Whether the last look at the list of accounts could read it. While it
    /// cannot, events name nobody (§Data contracts §6).
    pub fn accounts_read(&self) -> bool {
        self.accounts.read()
    }

    /// Keep one more piece of a line, up to the longest that is read.
    fn keep(&mut self, piece: &[u8]) {
        if self.dropping {
            return;
        }
        if self.piece.len() + piece.len() > MAX_LINE {
            self.counts.too_long += 1;
            self.piece = Vec::new();
            self.dropping = true;
            return;
        }
        self.piece.extend_from_slice(piece);
    }

    fn line(&mut self, bytes: &[u8], now: Instant, told: &mut Vec<LinuxLogon>) {
        if bytes.is_empty() {
            return;
        }
        let Some(mut line) = Line::parse(bytes) else {
            self.counts.not_read += 1;
            return;
        };
        if let Some(cursor) = line.cursor.take() {
            self.cursor = Some(cursor);
        }
        let author = line.author();
        // A later part takes the target away whatever its path: it is of the
        // same process.
        let message = line.message.as_deref();
        let of_a_refusal = match (line.pid, message) {
            (Some(pid), Some(message)) if forms::is_a_later_part(message) => {
                self.tries.later_part(pid)
            }
            _ => false,
        };
        match author {
            Author::Sudo => self.sudo(&line, now, told),
            // A refusal, a part of it among it, may have no path.
            Author::SudoWithNoPath if of_a_refusal || is_a_refusal(message) => {
                self.sudo(&line, now, told);
            }
            Author::Ssh => {}
            Author::Other
                if line.is_of_ssh_as_a_user() && message.is_some_and(forms::ends_a_session) =>
            {
                self.counts.session_ends += 1;
            }
            Author::SudoWithNoPath | Author::Other => self.counts.not_theirs += 1,
        }
        if let Some(pid) = line.connection() {
            self.ssh(&line, pid, author == Author::Ssh, now, told);
        }
    }

    /// A line of root's of a connection. When it does not count by its path
    /// it gives no event, and is still a line of that connection.
    fn ssh(
        &mut self,
        line: &Line,
        pid: u32,
        counts: bool,
        now: Instant,
        told: &mut Vec<LinuxLogon>,
    ) {
        let message = line.message.as_deref();
        let form = match message.map(forms::ssh) {
            Some(Reading::Form(form)) => Some(form),
            Some(Reading::Other) => None,
            Some(Reading::Broken) | None => {
                self.counts.not_read += u64::from(counts);
                None
            }
        };
        let logon = form.as_ref().filter(|_| counts).map(|form| {
            let person = self
                .accounts
                .of_ssh(form.name, form.invalid, form.form.result());
            LinuxLogon {
                time_unix_ms: line.time_unix_ms,
                service: Service::Ssh,
                result: person.result,
                method: form.method.to_string(),
                src_ip: form.address,
                user_name: person.name,
                user_uid: person.uid,
                target_user: None,
            }
        });
        let heard = Heard {
            pid,
            message: message.unwrap_or_default(),
            form: form.as_ref().map(|form| form.form),
            logon,
            name: form.map_or("", |form| form.name),
        };
        self.tries.hear(heard, now, told);
    }

    /// A line that is sudo's.
    fn sudo(&mut self, line: &Line, now: Instant, told: &mut Vec<LinuxLogon>) {
        // `Line::author` gives no line to sudo without them.
        let (Some(uid), Some(pid)) = (line.uid, line.pid) else {
            return;
        };
        let form = match line.message.as_deref().map(forms::sudo) {
            Some(Reading::Form(form)) => form,
            Some(Reading::Other) => return,
            Some(Reading::Broken) | None => {
                self.counts.not_read += 1;
                return;
            }
        };
        let (result, target) = match form {
            SudoLine::Session { target } => {
                self.counts.sudo_sessions += 1;
                (LogonResult::Accepted, Target::Named(target))
            }
            SudoLine::WrongPassword => (
                LogonResult::Refused(Outcome::WrongCredential),
                Target::NotKnown,
            ),
            SudoLine::Refusal { outcome, target } => (LogonResult::Refused(outcome), target),
            SudoLine::OwnAccepted => {
                self.counts.sudo_accepted += 1;
                return;
            }
            SudoLine::AlreadyTold | SudoLine::LaterPart => return,
        };
        let logon = LinuxLogon {
            time_unix_ms: line.time_unix_ms,
            service: Service::Sudo,
            result,
            method: NO_VALUE.to_string(),
            src_ip: None,
            user_name: self.accounts.of_number(uid),
            user_uid: uid.to_string(),
            target_user: self.accounts.of_target(target),
        };
        if matches!(form, SudoLine::Refusal { .. }) {
            let target_may_change = !matches!(target, Target::Absent);
            self.tries
                .hold_a_use(pid, logon, target_may_change, now, told);
        } else {
            told.push(logon);
        }
    }
}

/// Whether the text is a refusal of sudo's: with no path, no other counts.
fn is_a_refusal(message: Option<&str>) -> bool {
    matches!(
        message.map(forms::sudo),
        Some(Reading::Form(
            SudoLine::WrongPassword | SudoLine::Refusal { .. } | SudoLine::AlreadyTold
        ))
    )
}
