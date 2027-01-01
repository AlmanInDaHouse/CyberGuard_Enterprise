//! The server's own list of accounts, and the names that are withheld
//! (SPEC-043 §Data contracts §6).
//!
//! People type passwords where an account's name goes, by SSH and in sudo's
//! target. So a name that somebody typed leaves the server only when the list
//! has it, or when OpenSSH says that it is there (ADR-0025 §3).

use std::collections::HashMap;
use std::fs::{self, File, Metadata};
use std::io::Read;
use std::path::PathBuf;
use std::time::SystemTime;

use super::forms::Target;
use super::line::digits;
use super::logon::{LogonResult, Outcome};
use crate::logon::{NO_VALUE, WITHHELD};

/// The longest name that the server of events takes, in characters (SPEC-042
/// §Data contracts §4).
const LONGEST: usize = 256;

/// `/etc/passwd`, read again whenever it has changed.
pub struct Accounts {
    path: PathBuf,
    /// What the file was when `list` was read.
    stamp: Option<Stamp>,
    /// `None` when it could not be read.
    list: Option<List>,
}

/// Who an event of SSH is about, and how it ended.
pub struct Person {
    pub name: String,
    pub uid: String,
    pub result: LogonResult,
}

impl Accounts {
    pub fn new(path: PathBuf) -> Self {
        let mut accounts = Self {
            path,
            stamp: None,
            list: None,
        };
        accounts.refresh();
        accounts
    }

    /// Whether the last look at the list could read it.
    pub fn read(&self) -> bool {
        self.list.is_some()
    }

    /// The account of a line of SSH, by the four rows of §6. `invalid` is the
    /// line's own word for it.
    pub fn of_ssh(&mut self, name: &str, invalid: bool, result: LogonResult) -> Person {
        self.refresh();
        let uid = self.list.as_ref().map(|list| list.numbers.get(name));
        // What *invalid* means is the list's to say, and the form's outcome
        // stands for any other.
        let (name, uid, invalid_means) = match uid {
            None => (NO_VALUE.to_string(), None, Outcome::Unknown),
            Some(Some(uid)) => (sent(name), Some(uid), Outcome::NotAllowed),
            Some(None) if invalid => (WITHHELD.to_string(), None, Outcome::NoSuchAccount),
            // A directory's: OpenSSH says that it is there.
            Some(None) => (sent(name), None, Outcome::Unknown),
        };
        Person {
            name,
            uid: uid.map_or(NO_VALUE.to_string(), u32::to_string),
            result: if invalid {
                LogonResult::Refused(invalid_means)
            } else {
                result
            },
        }
    }

    /// The name of who uses sudo: the first of the list with that number.
    pub fn of_number(&mut self, uid: u32) -> String {
        self.refresh();
        let name = self.list.as_ref().and_then(|list| list.names.get(&uid));
        name.map_or(NO_VALUE.to_string(), |name| sent(name))
    }

    /// The account that a use of sudo turns into, or `None` when it is not
    /// known.
    pub fn of_target(&mut self, target: Target<'_>) -> Option<String> {
        self.refresh();
        let list = self.list.as_ref()?;
        let name = match target {
            Target::NotKnown => return None,
            Target::Absent => None,
            Target::Named(typed) => match typed.strip_prefix('#').and_then(digits) {
                Some(uid) => list.names.get(&uid).map(String::as_str),
                None => list.numbers.contains_key(typed).then_some(typed),
            },
        };
        match name {
            Some(name) => may_be_sent(name).then(|| name.to_string()),
            None => Some(WITHHELD.to_string()),
        }
    }

    fn refresh(&mut self) {
        let stamp = fs::metadata(&self.path).ok().map(|file| Stamp::of(&file));
        if stamp.is_some() && stamp == self.stamp {
            return;
        }
        (self.stamp, self.list) = self.read_list().unzip();
    }

    /// The stamp is the open file's, before it is read: one that changes
    /// meanwhile, or takes its place, has another at the next look.
    fn read_list(&self) -> Option<(Stamp, List)> {
        let mut file = File::open(&self.path).ok()?;
        let stamp = Stamp::of(&file.metadata().ok()?);
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).ok()?;
        let list = List::parse(&bytes);
        // A list with nobody in it is one that somebody is writing.
        (!list.numbers.is_empty()).then_some((stamp, list))
    }
}

/// A name as it is sent: `-` when it may not be.
fn sent(name: &str) -> String {
    let name = if may_be_sent(name) { name } else { NO_VALUE };
    name.to_string()
}

/// Not one that is too long or has a control character.
fn may_be_sent(name: &str) -> bool {
    (1..=LONGEST).contains(&name.chars().count()) && !name.contains(char::is_control)
}

/// The accounts of the list, each way. Where two have a name or a number, the
/// first of them has it, as for the system.
#[derive(Default)]
struct List {
    numbers: HashMap<String, u32>,
    names: HashMap<u32, String>,
}

impl List {
    /// Read by bytes: a comment in other letters than UTF-8's hides no
    /// account.
    fn parse(bytes: &[u8]) -> Self {
        let mut list = Self::default();
        for line in bytes.split(|byte| *byte == b'\n') {
            let mut fields = line.split(|byte| *byte == b':');
            let mut field = |at| {
                fields
                    .nth(at)
                    .and_then(|field| std::str::from_utf8(field).ok())
            };
            let (Some(name), Some(uid)) = (field(0), field(1).and_then(digits)) else {
                continue;
            };
            if name.is_empty() || name.starts_with('#') {
                continue;
            }
            list.numbers.entry(name.to_string()).or_insert(uid);
            list.names.entry(uid).or_insert_with(|| name.to_string());
        }
        list
    }
}

/// What tells one state of the file from another.
#[derive(PartialEq, Eq)]
struct Stamp {
    length: u64,
    modified: Option<SystemTime>,
    /// The file itself and the last change of any kind, which nobody sets by
    /// hand as they can set the other.
    #[cfg(unix)]
    file: (u64, u64, i64, i64),
}

impl Stamp {
    fn of(file: &Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Self {
            length: file.len(),
            modified: file.modified().ok(),
            #[cfg(unix)]
            file: (file.dev(), file.ino(), file.ctime(), file.ctime_nsec()),
        }
    }
}
