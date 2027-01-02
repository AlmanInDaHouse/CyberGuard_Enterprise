//! One try, one event (SPEC-043 §Operational §4), and the two seconds that a
//! refusal of sudo waits for the rest of its line (§Data contracts §5, U3).
//!
//! One try at SSH writes one line or several, and the last of them can say
//! what the first did not: that the password was right, or where it came
//! from. So what a line gives may be held for a while. Every limit is on the
//! clock that the caller gives, which does not step.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::forms::{address_of_an_end, ends_a_connection, SshForm};
use super::logon::{LinuxLogon, LogonResult, Outcome};

/// How long a try waits for the next line of its process.
pub const TRY: Duration = Duration::from_secs(2);

/// How long a notice waits for the end of its connection: ten seconds more
/// than OpenSSH gives by default to log in. A connection that holds nothing
/// is forgotten when as long has passed since its last line.
pub const NOTICE: Duration = Duration::from_secs(130);

/// How long a refusal of sudo waits for the later parts of its line.
pub const USE: Duration = Duration::from_secs(2);

/// How many connections are followed, and how many refusals of sudo wait.
pub const MOST: usize = 1_024;

/// One line of root's, of a connection of SSH.
pub struct Heard<'a> {
    pub pid: u32,
    pub message: &'a str,
    /// The form that the text has, whoever wrote it.
    pub form: Option<SshForm>,
    /// The event that it gives: none for a line that fails §Data contracts
    /// §4, which still goes on with its connection or ends it.
    pub logon: Option<LinuxLogon>,
    /// The account as the line has it.
    pub name: &'a str,
}

/// What waits to be told.
#[derive(Default)]
pub struct Tries {
    /// Oldest first.
    connections: VecDeque<Connection>,
    /// Oldest first, which is also the first that is due.
    uses: VecDeque<Use>,
}

/// An SSH connection: the lines of root with one number of process.
struct Connection {
    pid: u32,
    last_line: Instant,
    held: Option<Try>,
    notice: Option<Notice>,
    /// What it has had, told or not.
    had_try: bool,
    had_notice: bool,
    had_end: bool,
    accepted: bool,
}

struct Try {
    logon: LinuxLogon,
    due: Instant,
    /// It is a *Failed*, or PAM's line and the *Failed* right after it.
    failed: bool,
}

struct Notice {
    logon: LinuxLogon,
    due: Instant,
    /// The account as its line had it, when that line had no address.
    without_address: Option<String>,
}

struct Use {
    pid: u32,
    logon: LinuxLogon,
    due: Instant,
    /// Whether a later part of the line may have another target.
    target_may_change: bool,
}

impl Tries {
    /// Take a line of a connection, and tell what it ends the wait of.
    pub fn hear(&mut self, heard: Heard<'_>, now: Instant, told: &mut Vec<LinuxLogon>) {
        let mut followed = self
            .connections
            .iter()
            .position(|known| known.pid == heard.pid);
        // One that is over left its number to another process, whose line this
        // is. Nothing woke the reader to forget it when it held nothing.
        if let Some(at) = followed.filter(|at| self.connections[*at].is_over(now)) {
            let over = self.connections.remove(at);
            told.extend(over.into_iter().flat_map(Connection::tell_all));
            followed = None;
        }
        let ends = ends_a_connection(heard.message);
        let at = match followed {
            Some(at) => at,
            // An end with nothing before it is told, and there is nothing
            // to follow.
            None if ends || heard.logon.is_none() => return told.extend(heard.logon),
            None => self.follow(heard.pid, now, told),
        };
        let message = heard.message;
        let connection = &mut self.connections[at];
        connection.hear(heard, now, told);
        if ends {
            if let Some(mut notice) = connection.notice.take() {
                if let Some(name) = &notice.without_address {
                    notice.logon.src_ip = address_of_an_end(message, name);
                }
                told.push(notice.logon);
            }
            self.connections.remove(at);
        }
    }

    /// Follow one more connection, and tell the oldest to make room.
    fn follow(&mut self, pid: u32, now: Instant, told: &mut Vec<LinuxLogon>) -> usize {
        if self.connections.len() == MOST {
            let oldest = self.connections.pop_front();
            told.extend(oldest.into_iter().flat_map(Connection::tell_all));
        }
        self.connections.push_back(Connection {
            pid,
            last_line: now,
            held: None,
            notice: None,
            had_try: false,
            had_notice: false,
            had_end: false,
            accepted: false,
        });
        self.connections.len() - 1
    }

    /// Hold a refusal of sudo. One that is told to make room has no target:
    /// the rest of its line may be on its way.
    pub fn hold_a_use(
        &mut self,
        pid: u32,
        logon: LinuxLogon,
        target_may_change: bool,
        now: Instant,
        told: &mut Vec<LinuxLogon>,
    ) {
        if self.uses.len() == MOST {
            told.extend(self.uses.pop_front().map(Use::tell_before_its_time));
        }
        self.uses.push_back(Use {
            pid,
            logon,
            due: now + USE,
            target_may_change,
        });
    }

    /// A later part of a line of `pid`'s: whether it is of a refusal that is
    /// held, whose target is then not known.
    pub fn later_part(&mut self, pid: u32) -> bool {
        let mut of_a_refusal = false;
        for held in self.uses.iter_mut().filter(|held| held.pid == pid) {
            held.forget_the_target();
            of_a_refusal = true;
        }
        of_a_refusal
    }

    /// The lines may have a gap in time now: no refusal that is held can wait
    /// for the rest of its own.
    pub fn no_later_part_in_time(&mut self) {
        self.uses.iter_mut().for_each(Use::forget_the_target);
    }

    /// Tell what is due at `now`. A refusal of sudo has no target when the
    /// lines are `behind`: the rest of its own may be on its way.
    pub fn tell_due(&mut self, now: Instant, behind: bool, told: &mut Vec<LinuxLogon>) {
        self.connections.retain_mut(|connection| {
            told.extend(
                connection
                    .held
                    .take_if(|held| held.due <= now)
                    .map(|held| held.logon),
            );
            let notice = connection.notice.take_if(|notice| notice.due <= now);
            told.extend(notice.map(|notice| notice.logon));
            let holds = connection.held.is_some() || connection.notice.is_some();
            holds || !connection.is_over(now)
        });
        while let Some(mut held) = self.uses.pop_front_if(|held| held.due <= now) {
            if behind {
                held.forget_the_target();
            }
            told.push(held.logon);
        }
    }

    /// When something that is held is due.
    pub fn next_due(&self) -> Option<Instant> {
        let of_a_connection = |connection: &Connection| {
            let held = connection.held.as_ref().map(|held| held.due);
            let notice = connection.notice.as_ref().map(|notice| notice.due);
            held.into_iter().chain(notice)
        };
        self.connections
            .iter()
            .flat_map(of_a_connection)
            .chain(self.uses.front().map(|held| held.due))
            .min()
    }

    /// Tell all that is held: the agent stops.
    pub fn tell_all(&mut self, told: &mut Vec<LinuxLogon>) {
        told.extend(self.connections.drain(..).flat_map(Connection::tell_all));
        told.extend(self.uses.drain(..).map(Use::tell_before_its_time));
    }
}

impl Connection {
    /// Whether nothing was heard of it for as long as a notice waits.
    fn is_over(&self, now: Instant) -> bool {
        now >= self.last_line + NOTICE
    }

    fn hear(&mut self, heard: Heard<'_>, now: Instant, told: &mut Vec<LinuxLogon>) {
        self.last_line = now;
        // Any line ends the wait of a try, and two are still part of it.
        match (heard.form, &mut self.held) {
            (Some(SshForm::Failed), Some(held)) if !held.failed => {
                held.failed = true;
                held.due = now + TRY;
                return;
            }
            // Somebody had the right password of a closed account. The
            // program is ending, so this line may have no path: root wrote it
            // all the same.
            (Some(SshForm::AccessDenied), Some(held)) if held.failed => {
                held.logon.result = LogonResult::Refused(Outcome::NotAllowed);
            }
            _ => {}
        }
        told.extend(self.held.take().map(|held| held.logon));

        let (Some(form), Some(logon)) = (heard.form, heard.logon) else {
            return;
        };
        match form {
            SshForm::Accepted => {
                self.accepted = true;
                self.notice = None;
                told.push(logon);
            }
            SshForm::Failed | SshForm::PamFailure | SshForm::AccountExpired => {
                self.had_try = true;
                self.notice = None;
                self.held = Some(Try {
                    logon,
                    due: now + TRY,
                    failed: form == SshForm::Failed,
                });
            }
            SshForm::InvalidUser | SshForm::NotAllowed => {
                if !(self.had_try || self.had_notice || self.accepted) {
                    self.had_notice = true;
                    self.notice = Some(Notice {
                        without_address: logon.src_ip.is_none().then(|| heard.name.to_string()),
                        logon,
                        due: now + NOTICE,
                    });
                }
            }
            SshForm::AccessDenied | SshForm::TooManyTries | SshForm::Left => {
                if !(self.had_try || self.had_notice || self.had_end) {
                    self.had_end = true;
                    told.push(logon);
                }
            }
        }
    }

    fn tell_all(self) -> impl Iterator<Item = LinuxLogon> {
        let held = self.held.map(|held| held.logon);
        held.into_iter()
            .chain(self.notice.map(|notice| notice.logon))
    }
}

impl Use {
    fn forget_the_target(&mut self) {
        if self.target_may_change {
            self.logon.target_user = None;
        }
    }

    fn tell_before_its_time(mut self) -> LinuxLogon {
        self.forget_the_target();
        self.logon
    }
}
