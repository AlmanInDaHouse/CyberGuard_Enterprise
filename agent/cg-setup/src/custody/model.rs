//! What the custody verb tells apart (SPEC-024 Amendment 2026-11-19, point 4,
//! its Amendment 2026-11-19 (second), §1, as its Amendment 2026-12-03, D,
//! reads them), and which mode a host is (that amendment's F and G): a pure
//! reading of what `read` gathered through handles, so that it is the same
//! code whatever read it, and is tested with any accounts.
//!
//! The readings run in §1's order, each taking only what the ones before it
//! give: an entry *twice* first (D), then the SYSTEM mark, `logs`, the
//! console installation's names, `identity`, the setup's and the
//! migration's names, and the configuration's; every other entry is the
//! agent's when its name is the product's and its kind the one the layout
//! gives it there (point 4), and foreign otherwise. On a setup's host a
//! staging or legacy directory, `migration.json` and its temporary are
//! foreign whatever they hold (D). The response channel's state, which SYSTEM
//! alone reads, is read as `identity` is (the second Amendment 2026-12-25,
//! point 4).

use cg_agent::service::names::{
    self, ANCHOR, ATTEMPT, CERT, CONFIG, DATA_ROOT, IDENTITY, IDENTITY_DIRECTORY, KEY, LEGACY,
    LOGS_DIRECTORY, RECORD, RECORD_TEMPORARY, RESPONSE_FILES, STAGED_ANCHOR, STAGED_CONFIG,
    STAGING, TEMPORARY,
};

use super::Mode;

/// `FILE_ATTRIBUTE_DIRECTORY` and `FILE_ATTRIBUTE_REPARSE_POINT`.
const DIRECTORY: u32 = 0x10;
const REPARSE_POINT: u32 = 0x400;

/// A whole SID in its binary form.
pub type Sid = Vec<u8>;

/// `S-1-5-18`.
pub const LOCAL_SYSTEM: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
/// `S-1-5-32-544`.
pub const BUILTIN_ADMINISTRATORS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];

/// The accounts the readings trust: SYSTEM and Administrators, or, in a
/// test, the SIDs that stand in their places.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accounts {
    pub system: Sid,
    pub administrators: Sid,
}

impl Accounts {
    /// The host's: `S-1-5-18` and `S-1-5-32-544`.
    pub fn host() -> Self {
        Accounts {
            system: LOCAL_SYSTEM.to_vec(),
            administrators: BUILTIN_ADMINISTRATORS.to_vec(),
        }
    }

    fn trusted(&self, sid: &[u8]) -> bool {
        sid == self.system.as_slice() || sid == self.administrators.as_slice()
    }
}

/// An object's owner, or that Administrators cannot read it (the Amendment
/// 2026-11-19 (second): Windows denies the open that asks `READ_CONTROL`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    Sid(Sid),
    NotRead,
}

/// An entry of a DACL as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ace {
    /// An allow entry; any other type is not.
    pub allow: bool,
    /// An allow or deny entry; another type (an object or conditional one).
    pub plain: bool,
    pub inherit_only: bool,
    pub mask: u32,
    pub sid: Sid,
}

/// A DACL as stored, and its text for the lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dacl {
    /// No DACL, which admits everyone.
    pub null: bool,
    pub protected: bool,
    pub aces: Vec<Ace>,
    /// Its SDDL, as the lines print it.
    pub text: Vec<u16>,
}

impl Dacl {
    /// Whether every entry that acts on the object itself and allows
    /// anything names one of `allowed`, and no entry is of another type.
    fn allows_only(&self, allowed: &[&[u8]]) -> bool {
        !self.null
            && self.aces.iter().all(|ace| {
                ace.plain
                    && (!ace.allow || ace.inherit_only || allowed.contains(&ace.sid.as_slice()))
            })
    }
}

/// A name of a file: its parent directory's file ID and the name in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub parent: u64,
    pub name: Vec<u16>,
}

/// An entry of a held directory as the verb read it: its listing, then an
/// open by that one name whose file ID is the one listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The name as the directory stores it.
    pub name: Vec<u16>,
    pub id: u64,
    pub attributes: u32,
    pub reparse_tag: u32,
    /// `None` where it was not read (the Amendment 2026-11-19 (second), §4).
    pub links: Option<u32>,
    pub owner: Owner,
    /// `None` where Administrators cannot read it.
    pub dacl: Option<Dacl>,
    /// Every name of a file, read for the files of the agent's.
    pub names: Option<Vec<Link>>,
}

impl Entry {
    pub fn is_directory(&self) -> bool {
        self.attributes & DIRECTORY != 0
    }

    pub fn is_reparse_point(&self) -> bool {
        self.attributes & REPARSE_POINT != 0
    }

    /// A regular file: not a directory, not a reparse point.
    pub fn is_regular_file(&self) -> bool {
        !self.is_directory() && !self.is_reparse_point()
    }

    /// A directory, not a reparse point.
    pub fn is_plain_directory(&self) -> bool {
        self.is_directory() && !self.is_reparse_point()
    }

    fn owner_is(&self, sid: &[u8]) -> bool {
        matches!(&self.owner, Owner::Sid(owner) if owner == sid)
    }

    fn owner_trusted(&self, accounts: &Accounts) -> bool {
        matches!(&self.owner, Owner::Sid(owner) if accounts.trusted(owner))
    }

    /// Owned so by `sid` (the Amendment 2026-11-19 (second)): a regular
    /// file whose owner Administrators can read and is that account.
    fn owned_so_by(&self, sid: &[u8]) -> bool {
        self.is_regular_file() && self.owner_is(sid)
    }

    fn owned_so_by_trusted(&self, accounts: &Accounts) -> bool {
        self.is_regular_file() && self.owner_trusted(accounts)
    }

    fn protected(&self) -> bool {
        self.dacl.as_ref().is_some_and(|dacl| dacl.protected)
    }
}

/// A directory the verb holds, or tried to: `<P>` or the data root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directory {
    pub id: u64,
    pub attributes: u32,
    pub reparse_tag: u32,
    pub owner: Owner,
    pub dacl: Option<Dacl>,
    pub case_sensitive: bool,
    /// Whether the token may write its DACL.
    pub dacl_writable: bool,
    /// Its entries; `None` where Administrators cannot list it, or it is not
    /// a directory the verb lists.
    pub entries: Option<Vec<Entry>>,
}

impl Directory {
    /// In reach (the Amendment 2026-12-03): a directory, not a reparse
    /// point, whose owner Administrators can read and is SYSTEM or
    /// Administrators, which Administrators can list, and whose DACL their
    /// token can write.
    pub fn in_reach(&self, accounts: &Accounts) -> bool {
        self.attributes & DIRECTORY != 0
            && self.attributes & REPARSE_POINT == 0
            && matches!(&self.owner, Owner::Sid(owner) if accounts.trusted(owner))
            && self.entries.is_some()
            && self.dacl_writable
    }

    fn entries(&self) -> &[Entry] {
        self.entries.as_deref().unwrap_or(&[])
    }
}

/// What the verb read: `<P>`, absent when `None`, and its data root, the
/// entry named `agent` held as a directory, when it is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tree {
    pub product_root: Option<Directory>,
    pub data_root: Option<Directory>,
}

/// Why an entry is what it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Its name and another's in the same directory are equal but for the
    /// case of ASCII letters (D).
    Twice,
    /// The agent's: a product name of the right kind. `<P>`'s `agent` is the
    /// data root.
    Agent,
    /// An `identity` or `logs` taken for the service's (§1): never opened
    /// beyond its owner, moved but with `<P>` whole, or deleted.
    Service,
    Foreign,
}

impl Verdict {
    /// The word a line begins with.
    pub fn word(self) -> &'static str {
        match self {
            Verdict::Twice => "twice",
            Verdict::Agent => "agent",
            Verdict::Service => "service",
            Verdict::Foreign => "foreign",
        }
    }
}

/// The readings of a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reading {
    /// One verdict per entry of `<P>`, in its listing's order.
    pub product_root: Vec<Verdict>,
    /// One verdict per entry of the data root.
    pub data_root: Vec<Verdict>,
    /// The data root holds a SYSTEM mark (§1).
    pub mark: bool,
    /// The data root is a console installation's (point 4, as D reads it).
    pub console: bool,
    /// The mode the host is, `None` where `<P>` does not exist.
    pub mode: Option<Mode>,
}

fn twice(entries: &[Entry]) -> Vec<bool> {
    let fold = |unit: u16| {
        if (u16::from(b'A')..=u16::from(b'Z')).contains(&unit) {
            unit + 32
        } else {
            unit
        }
    };
    let folded: Vec<Vec<u16>> = entries
        .iter()
        .map(|entry| entry.name.iter().copied().map(fold).collect())
        .collect();
    (0..entries.len())
        .map(|i| (0..entries.len()).any(|j| i != j && folded[i] == folded[j]))
        .collect()
}

fn is(entry: &Entry, name: &str, case_sensitive: bool) -> bool {
    names::same(&entry.name, name, case_sensitive)
}

/// The verdicts of `<P>`'s entries.
fn product_root(directory: &Directory) -> Vec<Verdict> {
    let entries = directory.entries();
    let twice = twice(entries);
    entries
        .iter()
        .zip(twice)
        .map(|(entry, twice)| {
            if twice {
                Verdict::Twice
            } else if is(entry, DATA_ROOT, directory.case_sensitive) && entry.is_plain_directory() {
                Verdict::Agent
            } else {
                // The staging and the legacy directory included (D).
                Verdict::Foreign
            }
        })
        .collect()
}

/// The verdicts of the data root's entries, whether it holds a SYSTEM mark,
/// and whether it is a console installation's.
fn data_root(directory: &Directory, accounts: &Accounts) -> (Vec<Verdict>, bool, bool) {
    let entries = directory.entries();
    let sensitive = directory.case_sensitive;
    let twice = twice(entries);
    let system = accounts.system.as_slice();
    let administrators = accounts.administrators.as_slice();
    let named = |entry: &Entry, name: &str| is(entry, name, sensitive);
    // `identity` and `logs` in any case of their ASCII letters, whatever the
    // lookup (point 3).
    let service_named = |entry: &Entry, name: &str| is(entry, name, false);

    // The SYSTEM mark (§1's first reading, as D reads its `agent.toml`).
    let mark = entries.iter().zip(&twice).any(|(entry, &twice)| {
        !twice
            && entry.protected()
            && ((named(entry, CONFIG) && entry.is_regular_file() && entry.owner_is(system))
                || ((named(entry, STAGED_CONFIG) || named(entry, TEMPORARY))
                    && entry.owned_so_by(system)))
    });
    // `logs` (§1's second reading), and whether SYSTEM owns the service's.
    let service_logs = |entry: &Entry| {
        service_named(entry, LOGS_DIRECTORY)
            && entry.is_plain_directory()
            && entry.owner_trusted(accounts)
            && entry
                .dacl
                .as_ref()
                .is_some_and(|dacl| dacl.allows_only(&[system, administrators]))
    };
    let system_logs = entries
        .iter()
        .zip(&twice)
        .any(|(entry, &twice)| !twice && service_logs(entry) && entry.owner_is(system));
    let identity_file = |entry: &Entry| [CERT, KEY, IDENTITY].iter().any(|name| named(entry, name));
    // The console installation's names (§1's third reading, and D).
    let console_file = |entry: &Entry| {
        identity_file(entry)
            && entry.owned_so_by_trusted(accounts)
            && !(mark && system_logs && !(entry.owned_so_by(system) && entry.links == Some(1)))
    };
    let console = entries
        .iter()
        .zip(&twice)
        .any(|(entry, &twice)| !twice && console_file(entry));

    let verdicts = entries
        .iter()
        .zip(twice)
        .map(|(entry, twice)| {
            if twice {
                return Verdict::Twice;
            }
            if service_named(entry, LOGS_DIRECTORY) {
                return if service_logs(entry) {
                    Verdict::Service
                } else {
                    Verdict::Foreign
                };
            }
            if identity_file(entry) {
                return if console_file(entry) {
                    Verdict::Agent
                } else {
                    Verdict::Foreign
                };
            }
            if service_named(entry, IDENTITY_DIRECTORY) {
                // §1's fifth reading, as D reads it.
                let owner = matches!(entry.owner, Owner::NotRead) || entry.owner_trusted(accounts);
                return if entry.is_plain_directory() && owner && mark {
                    Verdict::Service
                } else {
                    Verdict::Foreign
                };
            }
            if named(entry, STAGING)
                || named(entry, LEGACY)
                || named(entry, RECORD)
                || named(entry, RECORD_TEMPORARY)
            {
                return Verdict::Foreign;
            }
            if RESPONSE_FILES.iter().any(|name| named(entry, name)) {
                // The service's own hide their owner. Beside a SYSTEM mark
                // they are the agent's; without one, what a purge left, which
                // `in-place` moves.
                let hidden = matches!(entry.owner, Owner::NotRead) && mark;
                return if entry.is_regular_file() && (hidden || entry.owner_trusted(accounts)) {
                    Verdict::Agent
                } else {
                    Verdict::Foreign
                };
            }
            if [STAGED_CONFIG, STAGED_ANCHOR, ATTEMPT, TEMPORARY]
                .iter()
                .any(|name| named(entry, name))
            {
                // §1's sixth reading: an `agent.toml.hygiene-tmp` item 2.2
                // refuses for its links alone stays the agent's, for F.
                return if entry.owned_so_by_trusted(accounts) {
                    Verdict::Agent
                } else {
                    Verdict::Foreign
                };
            }
            if named(entry, CONFIG) || named(entry, ANCHOR) {
                // D: one another account owns, or whose owner cannot be
                // read, or of another kind, is foreign.
                return if entry.owned_so_by_trusted(accounts) {
                    Verdict::Agent
                } else {
                    Verdict::Foreign
                };
            }
            Verdict::Foreign
        })
        .collect();
    (verdicts, mark, console)
}

/// Read the host: each entry's verdict, and its mode.
pub fn read(tree: &Tree, accounts: &Accounts) -> Reading {
    let Some(root) = &tree.product_root else {
        return Reading {
            product_root: Vec::new(),
            data_root: Vec::new(),
            mark: false,
            console: false,
            mode: None,
        };
    };
    let product = product_root(root);
    let (data, mark, console) = match &tree.data_root {
        Some(directory) => data_root(directory, accounts),
        None => (Vec::new(), false, false),
    };
    let agent_entry = root
        .entries()
        .iter()
        .position(|entry| is(entry, DATA_ROOT, root.case_sensitive));
    // F: `<P>` in reach with no entry twice, and its `agent`, if any, a
    // data root in reach, not a console installation's, with none twice.
    let data_root_fits = match agent_entry {
        None => true,
        Some(index) => {
            product[index] == Verdict::Agent
                && tree.data_root.as_ref().is_some_and(|directory| {
                    directory.in_reach(accounts) && !console && !data.contains(&Verdict::Twice)
                })
        }
    };
    let in_place = root.in_reach(accounts) && !product.contains(&Verdict::Twice) && data_root_fits;
    Reading {
        product_root: product,
        data_root: data,
        mark,
        console,
        mode: Some(if in_place { Mode::InPlace } else { Mode::Aside }),
    }
}
