//! A mode's dry run (SPEC-024 Amendment 2026-11-19, points 1, 5 and 10, its
//! Amendment 2026-11-19 (second), §4, and its Amendment 2026-12-03, A, B, E,
//! F and G): `cg-setup custody --mode=<mode>` reads what that mode would act
//! on with the code show reads with, changes nothing and takes no lock, and
//! prints the lines its plan binds, the plan, then the product service's
//! state, for `in-place` the installed agent's version, and last the token's
//! privileges.
//!
//! - A `<P>` that does not exist is no mode's, and one that is the other
//!   mode's is refused (48).
//! - `in-place` refuses (29) an installed agent newer than the verb, and (48)
//!   a `%ProgramFiles%\CyberGuard` or `Agent` that is a reparse point. Where
//!   `<P>` or the data root is not closed, or looks names up with case, its
//!   plan is that close alone, binding the directories and not what they
//!   hold; with both closed, it plans the rest: each foreign entry moved but
//!   another name of a file of the agent's, those other names deleted where
//!   every name lies in `<P>` or the data root, a temporary item 2.2 refuses
//!   for its links deleted, and, as not repaired, a file with a name
//!   elsewhere, a file two product names share, and a file of the agent's
//!   the service's own check would refuse.
//! - `aside` reads no file's names, and binds `<P>`'s security and each
//!   listed entry's owner and DACL; it plans the move of `<P>` whole and its
//!   creation.
//! - Each names every identity its act would move, and every directory it
//!   would move that may hold one (E).

use std::collections::BTreeSet;

use cg_agent::service::names::{
    self, ANCHOR, CERT, CONFIG, DATA_ROOT, IDENTITY, IDENTITY_DIRECTORY, KEY, LEGACY, RESPONSE,
    STAGED_ANCHOR, STAGED_CONFIG, STAGING, TEMPORARY,
};
use cg_agent::service::InstalledPaths;

use super::escape::{bracketed, escape};
use super::model::{self, Accounts, Directory, Entry, Link, Owner, Reading, Tree, Verdict};
use super::read::{self, path_units, refuse, Host};
use super::show::{self, ASIDE, SHOW};
use super::trust::{self, State};
use super::{installed, nt, plan, Mode};
use crate::codes::{Refusal, CUSTODY_REFUSED};
use crate::scm;
use crate::service::PRODUCT_SERVICE;
use crate::version::{self, InstalledVersion, SETUP_VERSION};

/// `SERVICE_STOPPED`.
const SERVICE_STOPPED: u32 = 1;

/// The product service as the service control manager reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    /// No service of the product's name.
    Absent,
    /// The product's service in this state (`SERVICE_STOPPED` and the
    /// others).
    State(u32),
}

impl Service {
    /// Its line, after the plan, which does not bind it.
    pub fn line(self) -> String {
        match self {
            Service::Absent => "service absent".to_string(),
            Service::State(SERVICE_STOPPED) => "service stopped".to_string(),
            Service::State(state) => format!("service not-stopped state={state}"),
        }
    }
}

/// The product service on this host (B): a service of the product's name
/// that is not the product's, or whose configuration or state cannot be
/// read, is refused (48), as preflight refuses it (26, 40).
pub fn product_service(host: &Host) -> Result<Service, Refusal> {
    service_of(host, PRODUCT_SERVICE)
}

/// The service `name` read as the product service of `host`: its state when
/// its configuration is the product's, `Absent` when there is none, and 48
/// otherwise (debt #182's test names a service of its own).
pub fn service_of(host: &Host, name: &str) -> Result<Service, Refusal> {
    let custody = |refusal: Refusal| Refusal {
        code: CUSTODY_REFUSED,
        line: refusal.line,
    };
    let manager = scm::Manager::open().map_err(custody)?;
    let binary = crate::verbs::installed_binary(&host.program_files());
    let config = InstalledPaths::under(&host.program_data()).config;
    let state = scm::product_state(&manager, name, &binary, &config).map_err(custody)?;
    Ok(state.map_or(Service::Absent, Service::State))
}

fn installed_line(version: Option<[u16; 4]>) -> String {
    match version {
        Some([a, b, c, d]) => format!("installed version={a}.{b}.{c}.{d}"),
        None => "installed absent".to_string(),
    }
}

/// A directory `in-place` acts in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    ProductRoot,
    DataRoot,
}

impl Role {
    /// As the lines name it.
    pub fn word(self) -> &'static str {
        match self {
            Role::ProductRoot => "product-root",
            Role::DataRoot => "data-root",
        }
    }
}

/// An act of `in-place`'s plan (F), each naming the entry it acts on by its
/// directory, file ID and name as listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Act {
    /// The directory's DACL written closed, through its handle.
    Close(Role),
    /// The directory's case-sensitive lookup turned off.
    CaseInsensitive(Role),
    /// A foreign entry moved into the verb's own directory.
    Move { role: Role, id: u64, name: Vec<u16> },
    /// Another name of a file of the agent's deleted.
    DeleteName { role: Role, id: u64, name: Vec<u16> },
    /// A temporary item 2.2 refuses for its links alone, its own name
    /// deleted, or moved when the deletion fails.
    Delete { role: Role, id: u64, name: Vec<u16> },
}

/// The installed agent `in-place` reads (B, C): 29 for one newer than the
/// verb, 48 for a `%ProgramFiles%\CyberGuard` or `Agent` that is a reparse
/// point; its version, `None` when none is installed. Its dry run reads it,
/// and its act again under the lock.
pub fn installed_agent(host: &Host, prepared: &Prepared) -> Result<Option<[u16; 4]>, Refusal> {
    let found = installed::read(host, &prepared.held.drive)?;
    let own = version::numeric(SETUP_VERSION).ok_or_else(|| {
        Refusal::new(
            CUSTODY_REFUSED,
            "custody: the verb's own version is not X.Y.Z",
        )
    })?;
    let as_installed = found.map(|file_version| InstalledVersion {
        file_version,
        product_version: None,
    });
    version::check_downgrade(as_installed.as_ref(), own)?;
    Ok(found)
}

/// What a mode reads before it prints or acts: the holds, the inputs'
/// directory held, the tree and its readings, `<P>` being that mode's.
pub struct Prepared {
    pub held: read::Held,
    pub inputs: nt::Object,
    pub tree: Tree,
    pub reading: Reading,
}

/// Check the privileges, read the host as `mode` reads it (`aside` reads no
/// file's names) and the inputs' directory, and refuse (48) a `<P>` that
/// does not exist or is the other mode's.
pub fn prepare(host: &Host, privileges: &[State; 4], mode: Mode) -> Result<Prepared, Refusal> {
    trust::check_privileges(privileges)?;
    let (held, tree) = read::host(host, mode == Mode::InPlace)?;
    let (volume, _) = nt::volume(&held.program_data).map_err(|failure| {
        refuse(
            &path_units(&host.program_data()),
            format!("cannot be read: {failure}"),
        )
    })?;
    let inputs = trust::inputs(host, volume)?;
    let reading = model::read(&tree, &host.accounts);
    let product_path = path_units(&host.product_root());
    match (&tree.product_root, reading.mode) {
        (Some(_), Some(found)) if found == mode => {}
        (Some(_), Some(found)) => {
            return Err(refuse(
                &product_path,
                format!(
                    "is {}'s, not {}'s: its dry run is --mode={}",
                    found.word(),
                    mode.word(),
                    found.word()
                ),
            ))
        }
        _ => return Err(refuse(&product_path, "does not exist: no mode acts on it")),
    }
    Ok(Prepared {
        held,
        inputs,
        tree,
        reading,
    })
}

/// The lines a plan of `mode` binds, the plan's input (point 5).
pub fn bound_lines(mode: Mode, prepared: &Prepared, host: &Host) -> Vec<String> {
    let Some(root) = &prepared.tree.product_root else {
        return Vec::new();
    };
    match mode {
        Mode::InPlace => in_place(root, &prepared.tree, &prepared.reading, host).0,
        Mode::Aside => aside(root, &prepared.tree, &prepared.reading, host),
    }
}

/// `in-place`'s plan: the lines it binds and, in their order, its acts.
pub fn in_place_plan(prepared: &Prepared, host: &Host) -> (Vec<String>, Vec<Act>) {
    match &prepared.tree.product_root {
        Some(root) => in_place(root, &prepared.tree, &prepared.reading, host),
        None => (Vec::new(), Vec::new()),
    }
}

/// The dry run of `mode` on `host`, the product service read as `service`:
/// its lines, or a refusal, having changed nothing.
pub fn dry_run(
    host: &Host,
    privileges: &[State; 4],
    mode: Mode,
    service: Service,
) -> Result<Vec<String>, Refusal> {
    let prepared = prepare(host, privileges, mode)?;
    let installed = match mode {
        Mode::InPlace => Some(installed_agent(host, &prepared)?),
        Mode::Aside => None,
    };
    let mut lines = bound_lines(mode, &prepared, host);
    let plan = plan::digest(mode, &lines);
    lines.push(format!("plan {plan}"));
    lines.push(service.line());
    if let Some(found) = installed {
        lines.push(installed_line(found));
    }
    lines.push(trust::privileges_line(privileges));
    Ok(lines)
}

/// Closed (the Amendment 2026-11-19), its DACL as stored.
fn closed(directory: &Directory, accounts: &Accounts) -> bool {
    directory
        .dacl
        .as_ref()
        .is_some_and(|dacl| trust::closed(&directory.owner, dacl, accounts))
}

/// An entry of `<P>` or the data root, with its directory and verdict.
struct Listed<'a> {
    role: Role,
    directory: u64,
    entry: &'a Entry,
    verdict: Verdict,
}

impl Listed<'_> {
    /// The act `make` names on this entry.
    fn act(&self, make: fn(Role, u64, Vec<u16>) -> Act) -> Act {
        make(self.role, self.entry.id, self.entry.name.clone())
    }
}

/// Whether `entry`'s name is `name` in any case of its ASCII letters.
fn named(entry: &Entry, name: &str) -> bool {
    names::same(&entry.name, name, false)
}

fn entry_line(keyword: &str, listed: &Listed<'_>) -> String {
    format!(
        "{keyword} {} id={:016x} name={}",
        listed.role.word(),
        listed.entry.id,
        bracketed(&listed.entry.name)
    )
}

/// `in-place`'s lines (F, and point 5's close alone), and its acts in the
/// order of their lines.
fn in_place(
    root: &Directory,
    tree: &Tree,
    reading: &Reading,
    host: &Host,
) -> (Vec<String>, Vec<Act>) {
    let accounts = &host.accounts;
    let product_path = path_units(&host.product_root());
    let mut directories = vec![(Role::ProductRoot, product_path.clone(), root)];
    if let (Some(data), Some(path)) = (&tree.data_root, show::data_root_path(tree, &product_path)) {
        directories.push((Role::DataRoot, path, data));
    }
    let first = directories
        .iter()
        .any(|(_, _, directory)| !closed(directory, accounts) || directory.case_sensitive);
    if !first {
        let mut lines = show::lines(tree, reading, host, SHOW);
        let (rest, acts) = in_place_rest(root, tree, reading, accounts);
        lines.extend(rest);
        return (lines, acts);
    }
    let mut lines: Vec<String> = directories
        .iter()
        .map(|(role, path, directory)| {
            show::directory_line(role.word(), path, directory, directory.in_reach(accounts))
        })
        .collect();
    lines.push(show::mode_line(Some(Mode::InPlace)));
    let mut acts = Vec::new();
    for (role, path, directory) in &directories {
        if !closed(directory, accounts) {
            lines.push(format!("act close {} path={}", role.word(), escape(path)));
            acts.push(Act::Close(*role));
        }
        if directory.case_sensitive {
            lines.push(format!(
                "act case-insensitive {} path={}",
                role.word(),
                escape(path)
            ));
            acts.push(Act::CaseInsensitive(*role));
        }
    }
    (lines, acts)
}

/// What the service's own check would refuse of a file of the agent's that
/// stays (the Amendment 2026-11-04, item 3, the adoption's check of the
/// staged files, the Amendment 2026-11-09, item 6, and the check of
/// `response.json`, SPEC-037 §Operational §7): its owner, its DACL, or another
/// link it keeps.
fn service_refusal(entry: &Entry, keeps_links: bool, accounts: &Accounts) -> Vec<&'static str> {
    let system = accounts.system.as_slice();
    let administrators = accounts.administrators.as_slice();
    // Its owners, and whom its DACL may allow.
    let (owners, allowed): (&[&[u8]], &[&[u8]]) = if named(entry, CONFIG) || named(entry, ANCHOR) {
        (&[system], &[system, administrators])
    } else if named(entry, STAGED_CONFIG) || named(entry, STAGED_ANCHOR) {
        (&[system, administrators], &[system, administrators])
    } else if named(entry, RESPONSE) {
        (&[system], &[system])
    } else {
        return Vec::new();
    };
    let mut reasons = Vec::new();
    // A `response.json` whose owner Administrators cannot read is as the
    // service leaves it, or as only the service can tell.
    let hidden = named(entry, RESPONSE) && matches!(entry.owner, Owner::NotRead);
    if !hidden {
        if !matches!(&entry.owner, Owner::Sid(owner) if owners.contains(&owner.as_slice())) {
            reasons.push("owner");
        }
        let dacl_passes = entry.dacl.as_ref().is_some_and(|dacl| {
            !dacl.null
                && dacl.protected
                && dacl
                    .aces
                    .iter()
                    .all(|ace| ace.plain && (!ace.allow || allowed.contains(&ace.sid.as_slice())))
        });
        if !dacl_passes {
            reasons.push("dacl");
        }
    }
    if keeps_links {
        reasons.push("links");
    }
    reasons
}

/// `in-place`'s plan with both directories closed (F, E).
fn in_place_rest(
    root: &Directory,
    tree: &Tree,
    reading: &Reading,
    accounts: &Accounts,
) -> (Vec<String>, Vec<Act>) {
    let mut listed: Vec<Listed<'_>> = Vec::new();
    let product_entries = root.entries.as_deref().unwrap_or(&[]);
    for (entry, verdict) in product_entries.iter().zip(&reading.product_root) {
        listed.push(Listed {
            role: Role::ProductRoot,
            directory: root.id,
            entry,
            verdict: *verdict,
        });
    }
    let mut scope = vec![root.id];
    if let Some(data) = &tree.data_root {
        scope.push(data.id);
        for (entry, verdict) in data
            .entries
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .zip(&reading.data_root)
        {
            listed.push(Listed {
                role: Role::DataRoot,
                directory: data.id,
                entry,
                verdict: *verdict,
            });
        }
    }
    let files: Vec<&Listed<'_>> = listed
        .iter()
        .filter(|item| item.verdict == Verdict::Agent && item.entry.is_regular_file())
        .collect();
    let agent_ids: BTreeSet<u64> = files.iter().map(|item| item.entry.id).collect();

    let mut deletions = Vec::new();
    let mut deletion_acts = Vec::new();
    let mut temporaries = Vec::new();
    let mut temporary_acts = Vec::new();
    let mut not_repaired = Vec::new();
    let mut seen = BTreeSet::new();
    for file in &files {
        let id = file.entry.id;
        if !seen.insert(id) {
            continue;
        }
        let product: Vec<&Listed<'_>> = files
            .iter()
            .copied()
            .filter(|item| item.entry.id == id)
            .collect();
        // A temporary item 2.2 refuses for its links alone is deleted,
        // whatever its other names (§1's sixth reading).
        let (temporary, kept): (Vec<&Listed<'_>>, Vec<&Listed<'_>>) =
            product.iter().copied().partition(|item| {
                item.role == Role::DataRoot
                    && named(item.entry, TEMPORARY)
                    && item.entry.links.is_some_and(|links| links > 1)
            });
        for item in &temporary {
            temporaries.push(entry_line("act delete", item));
            temporary_acts.push(item.act(|role, id, name| Act::Delete { role, id, name }));
        }
        // Its own name alone: its other names are neither deleted nor moved.
        if kept.is_empty() {
            continue;
        }
        let names: &[Link] = file.entry.names.as_deref().unwrap_or(&[]);
        let is_product_name = |link: &Link| {
            product
                .iter()
                .any(|item| item.directory == link.parent && item.entry.name == link.name)
        };
        let others: Vec<&Link> = names.iter().filter(|link| !is_product_name(link)).collect();
        let listed_other = |link: &Link| {
            listed.iter().find(|item| {
                item.directory == link.parent && item.entry.name == link.name && item.entry.id == id
            })
        };
        let multiple = file.entry.links.is_some_and(|links| links > 1) || names.len() > 1;
        if multiple {
            let elsewhere = others.iter().any(|link| !scope.contains(&link.parent));
            let unlisted = others
                .iter()
                .any(|link| scope.contains(&link.parent) && listed_other(link).is_none());
            let two = kept.len() >= 2;
            if !kept.is_empty() && (elsewhere || two || unlisted || names.len() < 2) {
                let mut reasons = Vec::new();
                if elsewhere {
                    reasons.push("name-elsewhere");
                }
                if two {
                    reasons.push("two-product-names");
                }
                if unlisted || names.len() < 2 {
                    reasons.push("names-changed");
                }
                for item in &kept {
                    let mut all = reasons.clone();
                    all.extend(service_refusal(item.entry, true, accounts));
                    not_repaired.push(format!(
                        "{} reason={}",
                        entry_line("not-repaired", item),
                        all.join(",")
                    ));
                }
                continue;
            }
            for link in &others {
                if let Some(item) = listed_other(link) {
                    deletions.push(entry_line("act delete-name", item));
                    deletion_acts.push(item.act(|role, id, name| Act::DeleteName {
                        role,
                        id,
                        name,
                    }));
                }
            }
        }
        // Every other name deleted, the file keeps one link.
        for item in &kept {
            let reasons = service_refusal(item.entry, false, accounts);
            if !reasons.is_empty() {
                not_repaired.push(format!(
                    "{} reason={}",
                    entry_line("not-repaired", item),
                    reasons.join(",")
                ));
            }
        }
    }

    let mut identities = Vec::new();
    let mut moves = Vec::new();
    // The acts in the order of their lines: the moves, the other names, the
    // temporaries (F).
    let mut acts = Vec::new();
    for item in &listed {
        if item.verdict != Verdict::Foreign || agent_ids.contains(&item.entry.id) {
            continue;
        }
        moves.push(entry_line("act move", item));
        acts.push(item.act(|role, id, name| Act::Move { role, id, name }));
        if item.role == Role::DataRoot
            && [IDENTITY_DIRECTORY, CERT, KEY, IDENTITY]
                .iter()
                .any(|name| named(item.entry, name))
        {
            identities.push(format!("{} service=no", entry_line("identity", item)));
        }
        if item.role == Role::ProductRoot
            && item.entry.is_plain_directory()
            && (named(item.entry, STAGING) || named(item.entry, LEGACY))
        {
            identities.push(entry_line("may-hold-identity", item));
        }
    }
    let mut lines = identities;
    lines.extend(moves);
    lines.extend(deletions);
    lines.extend(temporaries);
    lines.extend(not_repaired);
    acts.extend(deletion_acts);
    acts.extend(temporary_acts);
    (lines, acts)
}

/// `aside`'s lines (G, E): what it binds, each identity and each directory
/// that may hold one it moves with `<P>`, then the move and the creation.
fn aside(root: &Directory, tree: &Tree, reading: &Reading, host: &Host) -> Vec<String> {
    let product_path = path_units(&host.product_root());
    let mut lines = show::lines(tree, reading, host, ASIDE);
    if root.attributes & 0x10 != 0 && root.attributes & 0x400 == 0 && root.entries.is_none() {
        lines.push(format!(
            "may-hold-identity product-root path={}",
            escape(&product_path)
        ));
    }
    let data_id = tree.data_root.as_ref().map(|data| data.id);
    for (entry, verdict) in root
        .entries
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .zip(&reading.product_root)
    {
        let listed = Listed {
            role: Role::ProductRoot,
            directory: root.id,
            entry,
            verdict: *verdict,
        };
        let staging = named(entry, STAGING) || named(entry, LEGACY);
        let unread_data_root = named(entry, DATA_ROOT) && data_id != Some(entry.id);
        if entry.is_plain_directory() && (staging || unread_data_root) {
            lines.push(entry_line("may-hold-identity", &listed));
        }
    }
    if let (Some(data), Some(path)) = (&tree.data_root, show::data_root_path(tree, &product_path)) {
        if data.entries.is_none() {
            lines.push(format!(
                "may-hold-identity data-root path={}",
                escape(&path)
            ));
        }
        for (entry, verdict) in data
            .entries
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .zip(&reading.data_root)
        {
            let listed = Listed {
                role: Role::DataRoot,
                directory: data.id,
                entry,
                verdict: *verdict,
            };
            if named(entry, IDENTITY_DIRECTORY) {
                let service = if *verdict == Verdict::Service {
                    "yes"
                } else {
                    "no"
                };
                lines.push(format!(
                    "{} service={service}",
                    entry_line("identity", &listed)
                ));
            } else if [CERT, KEY, IDENTITY].iter().any(|name| named(entry, name)) {
                lines.push(format!("{} service=no", entry_line("identity", &listed)));
            }
        }
    }
    lines.push(format!(
        "act move product-root path={}",
        escape(&product_path)
    ));
    lines.push(format!(
        "act create product-root path={}",
        escape(&product_path)
    ));
    lines
}
