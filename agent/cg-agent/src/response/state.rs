//! `response.json` (SPEC-037 §Operational §7, SPEC-024's second Amendment
//! 2026-12-25, points 3 and 4): what the response channel must remember
//! across a stop, so that an order acts at most once and an isolation is
//! known for what it is.
//!
//! It holds the pinned key, the last sequence and the accepted orders with
//! their reports, the id of the key they belong to, the isolation (its order,
//! whether it is planned, applied or confirmed, since when, the server's
//! addresses and the resolvers) and the state last reported. It names no
//! process and no path.
//!
//! The service's file is owned by SYSTEM with a protected DACL for SYSTEM
//! alone, and each write is a new file with that security moved over the old
//! one; a console's has the access its directory gives it. A file that is
//! missing or damaged is replaced; one that is not the service's alone is
//! neither read nor touched, and the agent then has no key until one is given
//! to it again.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, SubsecRound, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::command::{Marks, Order, Pin, MAX_SEQUENCE};
use super::{CommandResult, Detail, Filters, IsolationState, Outcome};

/// The format this agent writes, and the only one it reads.
const FORMAT: u32 = 1;
/// How long an accepted id is kept past its expiry, when `time` refuses it
/// (§Operational §4).
const KEPT_PAST_EXPIRY: Duration = Duration::minutes(5);

/// The service's file: owner SYSTEM, a protected DACL for SYSTEM alone.
#[cfg(windows)]
pub const FILE_SDDL: &str = "O:SYD:P(A;;FA;;;SY)";

/// The file's times, as the channel's (`super::stamp`).
mod when {
    use chrono::{DateTime, Utc};
    use serde::{de::Error as _, Deserialize as _, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(time: &DateTime<Utc>, to: S) -> Result<S::Ok, S::Error> {
        to.serialize_str(&crate::response::stamp(*time))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<DateTime<Utc>, D::Error> {
        let text = String::deserialize(from)?;
        crate::response::command::exact_time(&text).ok_or_else(|| D::Error::custom("not a time"))
    }

    pub mod optional {
        use super::*;

        pub fn serialize<S: Serializer>(
            time: &Option<DateTime<Utc>>,
            to: S,
        ) -> Result<S::Ok, S::Error> {
            match time {
                Some(time) => super::serialize(time, to),
                None => to.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            from: D,
        ) -> Result<Option<DateTime<Utc>>, D::Error> {
            Option::<String>::deserialize(from)?
                .map(|text| {
                    crate::response::command::exact_time(&text)
                        .ok_or_else(|| D::Error::custom("not a time"))
                })
                .transpose()
        }
    }
}

/// The pinned key, as its text.
mod pinned {
    use super::Pin;
    use serde::{de::Error as _, Deserialize as _, Deserializer, Serialize as _, Serializer};

    pub fn serialize<S: Serializer>(pin: &Option<Pin>, to: S) -> Result<S::Ok, S::Error> {
        pin.as_ref().map(Pin::text).serialize(to)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<Option<Pin>, D::Error> {
        Option::<String>::deserialize(from)?
            .map(|text| Pin::parse(&text).ok_or_else(|| D::Error::custom("not a key")))
            .transpose()
    }
}

/// How an accepted order ended, until a `2xx` answers a body that said so.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub outcome: Outcome,
    pub detail: Option<Detail>,
    pub at: String,
}

/// An order the agent accepted. It keeps its id until 5 minutes after its
/// expiry, and longer while its report is not acknowledged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedOrder {
    pub command_id: String,
    pub sequence: u64,
    #[serde(with = "when")]
    pub expires_at: DateTime<Utc>,
    /// `None` between the acceptance and the end of the act.
    pub report: Option<Report>,
    pub acknowledged: bool,
}

/// How far an isolation went (§Operational §5 and §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Written before the filters: it says nothing of the state.
    Planned,
    /// The filters are there; no request was answered under them yet.
    Applied,
    /// The server answered under it: only an order lifts it.
    Confirmed,
}

/// Why the agent is about to remove the filters, written before it does, so
/// that a stop in between is not taken for a local release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lift {
    /// By an order.
    Release,
    /// Because no answer came (§Operational §6).
    Undo,
}

/// The isolation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Isolation {
    /// Its order; `None` for filters found with nothing here that says whose
    /// they are.
    pub command_id: Option<String>,
    pub phase: Phase,
    #[serde(with = "when")]
    pub since: DateTime<Utc>,
    /// The addresses the filters permit.
    pub server: Vec<SocketAddr>,
    /// The last address that answered over verified TLS.
    pub last_address: Option<SocketAddr>,
    pub resolvers: Vec<IpAddr>,
    pub lifting: Option<Lift>,
}

/// The state last reported, and since when.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Standing {
    pub state: IsolationState,
    #[serde(with = "when::optional")]
    pub since: Option<DateTime<Utc>>,
}

impl Standing {
    pub(super) const NONE: Standing = Standing {
        state: IsolationState::None,
        since: None,
    };

    pub(super) fn new(state: IsolationState, since: DateTime<Utc>) -> Self {
        Standing {
            state,
            since: Some(since),
        }
    }
}

/// What the file holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Document {
    format_version: u32,
    #[serde(with = "pinned")]
    pin: Option<Pin>,
    /// The key the sequence and the orders belong to: the pin's, or the one
    /// removed last.
    marks_key_id: Option<String>,
    pub last_sequence: u64,
    pub orders: Vec<AcceptedOrder>,
    pub isolation: Option<Isolation>,
    pub standing: Standing,
}

impl Default for Document {
    fn default() -> Self {
        Document {
            format_version: FORMAT,
            pin: None,
            marks_key_id: None,
            last_sequence: 0,
            orders: Vec::new(),
            isolation: None,
            standing: Standing::NONE,
        }
    }
}

/// What a key given to the agent changed, by the keys' ids.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinChange {
    Unchanged,
    Changed {
        from: Option<String>,
        to: Option<String>,
    },
}

/// What a reading of the filters changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Settled {
    /// The state went to this one.
    To(IsolationState),
    /// A plan whose filters are not there was taken out.
    PlanDropped,
}

impl Document {
    /// What the bytes of a file are: a document, or a damaged one, whose pin
    /// may still be read.
    fn parse(bytes: &[u8]) -> Read {
        if let Ok(document) = serde_json::from_slice::<Document>(bytes) {
            if document.format_version == FORMAT && document.last_sequence <= MAX_SEQUENCE {
                return Read::Document(document);
            }
        }
        let pin = serde_json::from_slice::<Value>(bytes)
            .ok()
            .and_then(|value| Pin::parse(value.get("pin")?.as_str()?));
        Read::Damaged(pin, "it is not of the form this agent writes".to_string())
    }

    /// The document that replaces a damaged one: its pin, and marks from 0.
    fn pinned(pin: Option<Pin>) -> Self {
        Document {
            marks_key_id: pin.as_ref().map(|pin| pin.id().to_string()),
            pin,
            ..Document::default()
        }
    }

    pub fn pin(&self) -> Option<&Pin> {
        self.pin.as_ref()
    }

    /// SPEC-024's second Amendment 2026-12-25, point 3. The isolation stays,
    /// whatever the key.
    fn give_pin(&mut self, pin: Option<&Pin>) -> PinChange {
        let id = |pin: Option<&Pin>| pin.map(|pin| pin.id().to_string());
        let (from, to) = (id(self.pin()), id(pin));
        if from == to {
            return PinChange::Unchanged;
        }
        if to.is_some() && self.marks_key_id != to {
            self.last_sequence = 0;
            self.orders.clear();
            self.marks_key_id.clone_from(&to);
        }
        self.pin = pin.cloned();
        PinChange::Changed { from, to }
    }

    pub(super) fn marks(&self) -> Marks {
        Marks {
            last_sequence: self.last_sequence,
            accepted: self
                .orders
                .iter()
                .map(|order| order.command_id.clone())
                .collect(),
        }
    }

    pub(super) fn accept(&mut self, order: &Order) {
        self.last_sequence = order.sequence;
        self.orders.push(AcceptedOrder {
            command_id: order.command_id.clone(),
            sequence: order.sequence,
            expires_at: order.expires_at,
            report: None,
            acknowledged: false,
        });
    }

    /// Set the report of the order `command_id`.
    pub(super) fn report(
        &mut self,
        command_id: &str,
        outcome: Outcome,
        detail: Option<Detail>,
        now: DateTime<Utc>,
    ) {
        if let Some(order) = self.orders.iter_mut().find(|o| o.command_id == command_id) {
            order.report = Some(Report {
                outcome,
                detail,
                at: super::stamp(now),
            });
        }
    }

    /// At a start: an order with no outcome is `interrupted`, and never
    /// repeated.
    pub(super) fn interrupt(&mut self, now: DateTime<Utc>) -> Vec<String> {
        let left: Vec<String> = self
            .orders
            .iter()
            .filter(|order| order.report.is_none())
            .map(|order| order.command_id.clone())
            .collect();
        for command_id in &left {
            self.report(command_id, Outcome::Interrupted, None, now);
        }
        left
    }

    /// The reports no `2xx` answered.
    pub(super) fn unacknowledged(&self) -> impl Iterator<Item = CommandResult> + '_ {
        self.orders
            .iter()
            .filter(|order| !order.acknowledged)
            .filter_map(|order| {
                let report = order.report.as_ref()?;
                Some(CommandResult {
                    command_id: order.command_id.clone(),
                    outcome: report.outcome,
                    detail: report.detail,
                    step: None,
                    at: report.at.clone(),
                })
            })
    }

    /// A `2xx` answered a body that carried `result`; a report that changed
    /// since is still to be sent.
    pub(super) fn acknowledge(&mut self, result: &CommandResult) {
        if self.unacknowledged().any(|pending| pending == *result) {
            for order in &mut self.orders {
                if order.command_id == result.command_id {
                    order.acknowledged = true;
                }
            }
        }
    }

    /// Forget the acknowledged orders that `time` refuses by now.
    pub(super) fn prune(&mut self, now: DateTime<Utc>) {
        self.orders
            .retain(|order| !order.acknowledged || now <= order.expires_at + KEPT_PAST_EXPIRY);
    }

    /// Whether the server's addresses are the filters' to follow.
    pub(super) fn followed(&self) -> Option<&Isolation> {
        self.isolation
            .as_ref()
            .filter(|isolation| isolation.phase != Phase::Planned)
    }

    /// The agent removed the filters because no answer came (§Operational
    /// §6): `undone`, and the order `failed` in place of a `done` that no
    /// `2xx` acknowledged.
    pub(super) fn undo(&mut self, now: DateTime<Utc>) {
        let order = self.isolation.take().and_then(|i| i.command_id);
        self.standing = Standing::new(IsolationState::Undone, now);
        let unsaid = self.orders.iter().find(|o| {
            Some(&o.command_id) == order.as_ref()
                && !o.acknowledged
                && o.report
                    .as_ref()
                    .is_some_and(|report| report.outcome == Outcome::Done)
        });
        if let Some(command_id) = unsaid.map(|o| o.command_id.clone()) {
            let detail = Some(Detail::ServerUnreachable);
            self.report(&command_id, Outcome::Failed, detail, now);
        }
    }

    /// Take what the filters say (§Operational §7: they decide, not the
    /// file), and, under a whole set, whether WSL is off (Amendment 2026-12-26,
    /// point 3): with `None`, it was not read, and what was last said of it
    /// stands. `installed` is false for a console, whose file records no
    /// isolation. What it changed, for the log.
    pub(super) fn settle(
        &mut self,
        filters: Filters,
        wsl_off: Option<bool>,
        installed: bool,
        now: DateTime<Utc>,
    ) -> Option<Settled> {
        let before = self.standing.state;
        let state = match filters {
            Filters::Unknown => return None,
            Filters::None => {
                match self.isolation.take() {
                    // Whatever the last isolation came to stands.
                    None => {
                        if matches!(before, IsolationState::Isolated | IsolationState::Partial) {
                            self.standing = Standing::NONE;
                        }
                    }
                    Some(isolation) => match (isolation.lifting, isolation.phase) {
                        (Some(Lift::Release), _) => self.standing = Standing::NONE,
                        (Some(Lift::Undo), _) => {
                            self.isolation = Some(isolation);
                            self.undo(now);
                        }
                        (None, Phase::Planned) => {
                            self.standing = Standing::NONE;
                            return Some(Settled::PlanDropped);
                        }
                        (None, Phase::Applied | Phase::Confirmed) => {
                            self.standing = Standing::new(IsolationState::ReleasedLocally, now);
                        }
                    },
                }
                self.standing.state
            }
            Filters::Whole if wsl_off.unwrap_or(before == IsolationState::Isolated) => {
                IsolationState::Isolated
            }
            Filters::Whole | Filters::Partial => IsolationState::Partial,
        };
        if filters != Filters::None {
            let mut since = now;
            match &mut self.isolation {
                Some(isolation) => {
                    if isolation.phase == Phase::Planned {
                        isolation.phase = Phase::Applied;
                        since = isolation.since;
                    }
                    isolation.lifting = None;
                }
                // Filters nothing here explains, an agent installed again
                // over an isolated host say: they stay until an order.
                None if installed => {
                    self.isolation = Some(Isolation {
                        command_id: None,
                        phase: Phase::Confirmed,
                        since,
                        server: Vec::new(),
                        last_address: None,
                        resolvers: Vec::new(),
                        lifting: None,
                    });
                }
                None => {}
            }
            if state != before {
                self.standing = Standing::new(state, since);
            }
        }
        (state != before).then_some(Settled::To(state))
    }
}

/// The clock's time as the file keeps it, to the millisecond.
pub(super) fn to_the_millisecond(time: DateTime<Utc>) -> DateTime<Utc> {
    time.trunc_subsecs(3)
}

/// Where the state is kept.
#[derive(Debug, Clone)]
enum Location {
    /// Nowhere: a console with no `[response]` table.
    Memory,
    /// A console's file, with the access its directory gives it.
    Console(PathBuf),
    /// The service's.
    #[cfg(windows)]
    Custody {
        path: PathBuf,
        temporary: PathBuf,
        policy: crate::custody::Policy,
        sddl: String,
    },
}

/// The state's file, not yet read.
#[derive(Debug, Clone)]
pub struct StateFile(Location);

/// What a reading of the file gave.
enum Read {
    Document(Document),
    Missing,
    /// It cannot be read or parsed: the pin, when it can be, and why.
    Damaged(Option<Pin>, String),
    /// It is there and is not the service's alone.
    #[cfg_attr(not(windows), allow(dead_code))]
    Refused(String),
}

impl StateFile {
    pub fn memory() -> Self {
        StateFile(Location::Memory)
    }

    pub fn console(path: &Path) -> Self {
        StateFile(Location::Console(path.to_path_buf()))
    }

    /// The service's `response.json`, SYSTEM's alone.
    #[cfg(windows)]
    pub fn installed(paths: &crate::service::InstalledPaths) -> Self {
        Self::in_custody(
            &paths.response(),
            &paths.response_temporary(),
            crate::custody::Policy::system_only(),
            FILE_SDDL,
        )
    }

    /// A file whose reads must pass `policy` and whose writes have `sddl`.
    #[cfg(windows)]
    pub fn in_custody(
        path: &Path,
        temporary: &Path,
        policy: crate::custody::Policy,
        sddl: &str,
    ) -> Self {
        StateFile(Location::Custody {
            path: path.to_path_buf(),
            temporary: temporary.to_path_buf(),
            policy,
            sddl: sddl.to_string(),
        })
    }

    fn read(&self) -> Read {
        match &self.0 {
            Location::Memory => Read::Document(Document::default()),
            Location::Console(path) => match std::fs::read(path) {
                Ok(bytes) => Document::parse(&bytes),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Read::Missing,
                Err(e) => Read::Damaged(None, e.to_string()),
            },
            #[cfg(windows)]
            Location::Custody { path, policy, .. } => {
                use crate::custody::{read_checked_within, Unread, OPEN_WAIT};
                // A file replaced for having been unreadable loses the pin:
                // another process that holds it for a moment, an antivirus
                // say, must not cost that.
                const TRIES: u32 = 5;
                const BETWEEN: std::time::Duration = std::time::Duration::from_millis(200);
                let mut tries = 0;
                loop {
                    tries += 1;
                    match read_checked_within(path, policy, OPEN_WAIT) {
                        Ok(Some(bytes)) => return Document::parse(&bytes),
                        Ok(None) => return Read::Missing,
                        Err(Unread::Refused(reason)) => return Read::Refused(reason),
                        Err(Unread::Unreadable(reason)) if tries == TRIES => {
                            return Read::Damaged(None, reason)
                        }
                        Err(Unread::Unreadable(_)) => std::thread::sleep(BETWEEN),
                    }
                }
            }
        }
    }

    fn write(&self, document: &Document) -> Result<(), String> {
        if matches!(self.0, Location::Memory) {
            return Ok(());
        }
        let bytes = serde_json::to_vec_pretty(document).map_err(|e| e.to_string())?;
        match &self.0 {
            Location::Memory => Ok(()),
            Location::Console(path) => write_plain(path, &bytes).map_err(|e| e.to_string()),
            #[cfg(windows)]
            Location::Custody {
                path,
                temporary,
                sddl,
                ..
            } => crate::custody::replace_with_security(path, temporary, sddl, &bytes),
        }
    }

    /// `reason` without the file's directories, which can name an account
    /// (§Operational §11).
    fn nameless(&self, reason: &str) -> String {
        let named = |path: &Path| {
            let name = path.file_name().map(|name| name.to_string_lossy());
            let name = name.unwrap_or_default().into_owned();
            (path.display().to_string(), name)
        };
        let paths = match &self.0 {
            Location::Memory => Vec::new(),
            Location::Console(path) => vec![named(path)],
            #[cfg(windows)]
            Location::Custody {
                path, temporary, ..
            } => vec![named(temporary), named(path)],
        };
        paths
            .iter()
            .filter(|(path, _)| !path.is_empty())
            .fold(reason.to_string(), |reason, (path, name)| {
                reason.replace(path, name)
            })
    }
}

/// A console's file: a new temporary beside it, flushed, renamed over it.
fn write_plain(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".rewrite-tmp");
    let temporary = PathBuf::from(temporary);
    let written = std::fs::File::create(&temporary)
        .and_then(|mut file| file.write_all(bytes).and_then(|()| file.sync_all()))
        .and_then(|()| std::fs::rename(&temporary, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written
}

/// What the file was at the start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opening {
    /// Read, or kept in memory alone.
    Read,
    /// Not there: created, with no pin.
    Missing,
    /// It could not be read or parsed: replaced, the sequence from 0.
    Replaced { pin_kept: bool },
    /// Not the service's alone: not read, not touched, and the agent has no
    /// pin.
    Refused,
}

/// The state read, and the file it goes back to.
#[derive(Debug)]
pub struct State {
    pub(super) document: Document,
    pub(super) writer: Writer,
    opening: Opening,
    /// Why the file was replaced or refused, or could not be created, without
    /// its directories.
    note: Option<String>,
}

impl State {
    /// Read the file, replacing one that is missing or damaged.
    pub fn open(file: StateFile) -> Self {
        let (document, opening, note) = match file.read() {
            Read::Document(document) => (document, Opening::Read, None),
            Read::Missing => (Document::default(), Opening::Missing, None),
            Read::Damaged(pin, reason) => {
                let pin_kept = pin.is_some();
                let opening = Opening::Replaced { pin_kept };
                (Document::pinned(pin), opening, Some(reason))
            }
            Read::Refused(reason) => (Document::default(), Opening::Refused, Some(reason)),
        };
        let mut writer = Writer {
            written: (opening == Opening::Read).then(|| document.clone()),
            refused: opening == Opening::Refused,
            file,
        };
        let mut note = note.map(|reason| writer.file.nameless(&reason));
        if matches!(opening, Opening::Missing | Opening::Replaced { .. }) {
            if let Err(reason) = writer.write(&document) {
                note = Some(reason);
            }
        }
        State {
            document,
            writer,
            opening,
            note,
        }
    }

    pub fn opening(&self) -> &Opening {
        &self.opening
    }

    pub fn document(&self) -> &Document {
        &self.document
    }

    /// Pin `pin`, or none, as SPEC-024's second Amendment 2026-12-25, point 3,
    /// says, and write it. The key already there writes nothing. On a file
    /// that was refused, a key given replaces the file: only its holder's
    /// administrator can give one. An error leaves the pin as it was.
    pub fn set_pin(&mut self, pin: Option<&Pin>) -> Result<PinChange, String> {
        let mut document = self.document.clone();
        let change = document.give_pin(pin);
        if change == PinChange::Unchanged {
            return Ok(change);
        }
        let refused = std::mem::take(&mut self.writer.refused);
        if let Err(reason) = self.writer.write(&document) {
            self.writer.refused = refused;
            return Err(reason);
        }
        self.document = document;
        Ok(change)
    }

    /// Say in the log what the file was: an insecure one is an `error`.
    pub(super) fn log_opening(&self) {
        let reason = self.note.as_deref();
        match self.opening {
            Opening::Read | Opening::Missing => {
                if let Some(reason) = reason {
                    tracing::warn!(reason, "the response channel's state cannot be written");
                }
            }
            Opening::Replaced { pin_kept } => tracing::warn!(
                pin_kept,
                reason,
                "the response channel's state could not be read and starts anew"
            ),
            Opening::Refused if self.writer.refused => tracing::error!(
                reason,
                "the response channel's state is not the service's alone: it is not read, and the agent takes no order"
            ),
            // A key given to this start replaced it (`set_pin`).
            Opening::Refused => tracing::error!(
                reason,
                "the response channel's state was not the service's alone: it was not read, and the key given replaced it"
            ),
        }
    }
}

/// Writes the state's file, and nothing when it already says so.
#[derive(Debug)]
pub(super) struct Writer {
    file: StateFile,
    /// What the file holds, as far as this process knows.
    written: Option<Document>,
    /// The file is not the service's alone and stays as it is.
    refused: bool,
}

impl Writer {
    /// The reason of a failure names no directory.
    pub(super) fn write(&mut self, document: &Document) -> Result<(), String> {
        if self.refused {
            return Err("its file is not the service's alone".to_string());
        }
        if self.written.as_ref() == Some(document) {
            return Ok(());
        }
        self.file
            .write(document)
            .map_err(|reason| self.file.nameless(&reason))?;
        self.written = Some(document.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// §Operational §7: a file that is not the service's alone is an `error`
    /// line, whose words are true of a start that was given a key too: the
    /// key replaced it.
    #[test]
    fn response_ac_002_an_insecure_file_is_an_error_line_whatever_the_key() {
        let refused = || State {
            document: Document::default(),
            writer: Writer {
                file: StateFile::memory(),
                written: None,
                refused: true,
            },
            opening: Opening::Refused,
            note: Some("response.json is hard-linked".to_string()),
        };
        let opening = |state: &State| {
            let ((), lines) = crate::test_log::capture(|| state.log_opening());
            assert_eq!(lines.len(), 1, "one line: {lines:#?}");
            assert_eq!(lines[0]["level"], "ERROR");
            let fields = &lines[0]["fields"];
            assert_eq!(fields["reason"], "response.json is hard-linked");
            fields["message"].as_str().expect("a message").to_string()
        };

        let mut state = refused();
        state.set_pin(None).expect("no key");
        assert!(opening(&state).ends_with("the agent takes no order"));

        // The basepoint's bytes: any valid key does.
        let key = "WGZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmY";
        let mut state = refused();
        state.set_pin(Pin::parse(key).as_ref()).expect("written");
        assert!(state.document().pin().is_some(), "a valid key");
        assert!(opening(&state).ends_with("the key given replaced it"));
    }
}
