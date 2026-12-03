//! What the custody verb reads of the host (SPEC-024 Amendment 2026-11-19,
//! points 2 and 3, as its Amendment 2026-12-03, B and C, leaves them): from
//! the drive's root, one name at a time, `ProgramData`, refusing a reparse
//! point there, then `<P>`, opened as the link it may be, and its data root;
//! each directory held and listed through its handle; each entry opened by
//! the one name its listing gave, relative to the held parent, for its
//! owner, DACL, link count and names, and acted on only where its file ID is
//! the one listed. An `identity` whose owner Administrators cannot
//! read is opened no further when the readings take it for the service's
//! (the Amendment 2026-11-19 (second), §4).
//!
//! Every failure is 48 before any act, one line that names a path and a
//! condition, escaped (point 10), never a SID.

use std::path::{Path, PathBuf};

use cg_agent::service::names::{self, DATA_ROOT, IDENTITY_DIRECTORY, PRODUCT_ROOT};
use windows_sys::Wdk::Storage::FileSystem::FILE_DIRECTORY_FILE;
use windows_sys::Win32::Foundation::{
    STATUS_ACCESS_DENIED, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES, READ_CONTROL, WRITE_DAC};

use super::escape::escape;
use super::model::{Accounts, Directory, Entry, Link, Owner, Tree};
use super::nt::{self, Failure, Object, HOLD, HOLD_SHARE, SHARE_ALL};
use super::security;
use crate::codes::{Refusal, CUSTODY_REFUSED};

/// `%ProgramData%`'s name on the drive (the Amendment 2026-11-19).
pub const PROGRAM_DATA: &str = "ProgramData";
/// `%ProgramFiles%`'s name on the drive.
pub const PROGRAM_FILES: &str = "Program Files";

/// The host the verb reads: the drive's root, the inputs' directory and the
/// running executable's name in it, and the accounts it trusts. A test gives
/// a temporary root and its own account in the places of SYSTEM and
/// Administrators.
#[derive(Debug, Clone)]
pub struct Host {
    pub drive_root: PathBuf,
    pub inputs: PathBuf,
    pub own_name: Vec<u16>,
    pub accounts: Accounts,
}

impl Host {
    /// `drive_root\ProgramData`.
    pub fn program_data(&self) -> PathBuf {
        self.drive_root.join(PROGRAM_DATA)
    }

    /// `<P>`.
    pub fn product_root(&self) -> PathBuf {
        self.program_data().join(PRODUCT_ROOT)
    }

    /// `drive_root\Program Files`.
    pub fn program_files(&self) -> PathBuf {
        self.drive_root.join(PROGRAM_FILES)
    }
}

/// A path's units, for the lines.
pub fn path_units(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str().encode_wide().collect()
}

/// `parent`'s units, a backslash, and `name`.
pub fn child_units(parent: &[u16], name: &[u16]) -> Vec<u16> {
    let mut units = parent.to_vec();
    units.push(u16::from(b'\\'));
    units.extend_from_slice(name);
    units
}

/// 48 with a line that names `path`, escaped, and `condition`.
pub fn refuse(path: &[u16], condition: impl std::fmt::Display) -> Refusal {
    Refusal::new(
        CUSTODY_REFUSED,
        format!("custody: {} {condition}", escape(path)),
    )
}

fn failed(path: &[u16], failure: Failure) -> Refusal {
    if failure.in_use() {
        refuse(path, format!("is in use: {failure}"))
    } else {
        refuse(path, format!("cannot be read: {failure}"))
    }
}

/// What the verb holds while it runs: the drive's root, `ProgramData`, and
/// `<P>` and its data root where it could hold them.
pub struct Held {
    pub drive: Object,
    pub program_data: Object,
    pub product_root: Option<Object>,
    pub data_root: Option<Object>,
}

/// A directory read, and its hold where Administrators can list it.
struct Read {
    directory: Directory,
    hold: Option<Object>,
}

/// Open `name` in `parent` for `access`, `None` when nothing is there or the
/// open is denied.
fn open(
    parent: &Object,
    name: &[u16],
    access: u32,
    path: &[u16],
) -> Result<Result<Object, Failure>, Refusal> {
    match nt::open_child(parent, name, access, SHARE_ALL, 0) {
        Ok(object) => Ok(Ok(object)),
        Err(failure @ Failure::Status(STATUS_ACCESS_DENIED)) => Ok(Err(failure)),
        Err(
            failure @ Failure::Status(STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND),
        ) => Ok(Err(failure)),
        Err(failure) => Err(failed(path, failure)),
    }
}

/// The file ID of `object`, refused when it is not `id`: another process
/// renamed the name between two opens.
fn same_object(object: &Object, id: u64, path: &[u16]) -> Result<nt::Info, Refusal> {
    let info = nt::info(object).map_err(|failure| failed(path, failure))?;
    if info.id != id {
        return Err(refuse(path, "changed while it was read"));
    }
    Ok(info)
}

/// Read the directory `name` of `parent`: `None` when it does not exist.
fn directory(
    parent: &Object,
    name: &[u16],
    path: &[u16],
    data_root: bool,
    names: bool,
) -> Result<Option<Read>, Refusal> {
    let not_found = |failure: &Failure| {
        matches!(
            failure,
            Failure::Status(STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND)
        )
    };
    let (probe, owner, dacl) = match open(parent, name, READ_CONTROL | FILE_READ_ATTRIBUTES, path)?
    {
        Ok(object) => {
            let (owner, dacl) = security::of(&object)
                .map_err(|error| refuse(path, format!("cannot be read: Win32 error {error}")))?;
            (object, owner, Some(dacl))
        }
        Err(failure) if not_found(&failure) => return Ok(None),
        Err(_) => match open(parent, name, FILE_READ_ATTRIBUTES, path)? {
            Ok(object) => (object, Owner::NotRead, None),
            Err(failure) if not_found(&failure) => return Ok(None),
            Err(failure) => return Err(failed(path, failure)),
        },
    };
    let info = nt::info(&probe).map_err(|failure| failed(path, failure))?;
    let mut read = Read {
        directory: Directory {
            id: info.id,
            attributes: info.attributes,
            reparse_tag: info.reparse_tag,
            owner,
            dacl,
            case_sensitive: false,
            dacl_writable: false,
            entries: None,
        },
        hold: None,
    };
    let plain = info.directory && info.attributes & 0x400 == 0;
    if !plain {
        return Ok(Some(read));
    }
    read.directory.dacl_writable = match open(parent, name, WRITE_DAC | FILE_READ_ATTRIBUTES, path)?
    {
        Ok(object) => {
            same_object(&object, info.id, path)?;
            true
        }
        Err(Failure::Status(STATUS_ACCESS_DENIED)) => false,
        Err(_) => return Err(refuse(path, "changed while it was read")),
    };
    match nt::hold(parent, name) {
        Ok(hold) => {
            same_object(&hold, info.id, path)?;
            // Its owner and DACL as stored, read again through the hold that
            // binds them for the plan (point 5).
            let (owner, dacl) = security::of(&hold)
                .map_err(|error| refuse(path, format!("cannot be read: Win32 error {error}")))?;
            read.directory.owner = owner;
            read.directory.dacl = Some(dacl);
            read.directory.case_sensitive =
                nt::case_sensitive(&hold).map_err(|failure| failed(path, failure))?;
            let listing = nt::list(&hold).map_err(|failure| failed(path, failure))?;
            let mut entries = Vec::with_capacity(listing.len());
            for listed in listing {
                entries.push(entry(&hold, listed, path, data_root, names)?);
            }
            read.directory.entries = Some(entries);
            read.hold = Some(hold);
        }
        Err(Failure::Status(STATUS_ACCESS_DENIED)) => {}
        Err(failure) => return Err(failed(path, failure)),
    }
    Ok(Some(read))
}

/// Read one listed entry of the held `directory`.
fn entry(
    directory: &Object,
    listed: nt::Entry,
    parent: &[u16],
    data_root: bool,
    names: bool,
) -> Result<Entry, Refusal> {
    let path = child_units(parent, &listed.name);
    let (object, owner, dacl) = match open(
        directory,
        &listed.name,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        &path,
    )? {
        Ok(object) => {
            let (owner, dacl) = security::of(&object)
                .map_err(|error| refuse(&path, format!("cannot be read: Win32 error {error}")))?;
            (Some(object), owner, Some(dacl))
        }
        Err(Failure::Status(STATUS_ACCESS_DENIED)) => (None, Owner::NotRead, None),
        Err(_) => return Err(refuse(&path, "changed while it was read")),
    };
    // An `identity` whose owner cannot be read is opened no further until
    // the readings tell whether it is the service's (`link_counts`).
    let service_name = data_root && names::same(&listed.name, IDENTITY_DIRECTORY, false);
    let object = match object {
        Some(object) => Some(object),
        None if service_name => None,
        None => match open(directory, &listed.name, FILE_READ_ATTRIBUTES, &path)? {
            Ok(object) => Some(object),
            Err(failure) => return Err(failed(&path, failure)),
        },
    };
    let mut read = Entry {
        name: listed.name,
        id: listed.id,
        attributes: listed.attributes,
        reparse_tag: listed.reparse_tag,
        links: None,
        owner,
        dacl,
        names: None,
    };
    if let Some(object) = object {
        let info = same_object(&object, listed.id, &path)?;
        read.attributes = info.attributes;
        read.reparse_tag = info.reparse_tag;
        read.links = Some(info.links);
        if names && read.is_regular_file() {
            let links = nt::names(&object).map_err(|failure| failed(&path, failure))?;
            read.names = Some(
                links
                    .into_iter()
                    .map(|link| Link {
                        parent: link.parent,
                        name: link.name,
                    })
                    .collect(),
            );
        }
    }
    Ok(read)
}

/// Read the host: hold the drive's root and `ProgramData`, then read `<P>`
/// and, where `<P>` lists an `agent` that is a plain directory, its data
/// root, each regular file's names where `names` asks for them (`aside`'s
/// plan reads none, the Amendment 2026-12-03, E). The holds stay with the
/// caller.
pub fn host(host: &Host, names: bool) -> Result<(Held, Tree), Refusal> {
    let drive_path = path_units(&host.drive_root);
    let drive_name = nt::nt_name(&host.drive_root)
        .ok_or_else(|| refuse(&drive_path, "is not a local drive's path"))?;
    let drive = nt::open_path(&drive_name, HOLD, HOLD_SHARE, FILE_DIRECTORY_FILE)
        .map_err(|failure| failed(&drive_path, failure))?;
    let program_data_name: Vec<u16> = PROGRAM_DATA.encode_utf16().collect();
    let program_data_path = path_units(&host.program_data());
    let program_data = nt::hold(&drive, &program_data_name).map_err(|failure| {
        if failure == Failure::Status(nt::STATUS_NOT_A_PLAIN_DIRECTORY) {
            refuse(&program_data_path, "is a reparse point or not a directory")
        } else {
            failed(&program_data_path, failure)
        }
    })?;
    let product_name: Vec<u16> = PRODUCT_ROOT.encode_utf16().collect();
    let product_path = path_units(&host.product_root());
    let mut held = Held {
        drive,
        program_data,
        product_root: None,
        data_root: None,
    };
    let Some(product) = directory(
        &held.program_data,
        &product_name,
        &product_path,
        false,
        names,
    )?
    else {
        return Ok((
            held,
            Tree {
                product_root: None,
                data_root: None,
            },
        ));
    };
    held.product_root = product.hold;
    let mut data_root = None;
    if let (Some(hold), Some(entries)) = (&held.product_root, &product.directory.entries) {
        let agents: Vec<&Entry> = entries
            .iter()
            .filter(|entry| names::same(&entry.name, DATA_ROOT, product.directory.case_sensitive))
            .collect();
        // One `agent`, a plain directory; two are twice, which `aside` moves.
        if let [agent] = agents.as_slice() {
            if agent.is_plain_directory() {
                let path = child_units(&product_path, &agent.name);
                if let Some(read) = directory(hold, &agent.name, &path, true, names)? {
                    if read.directory.id != agent.id {
                        return Err(refuse(&path, "changed while it was read"));
                    }
                    held.data_root = read.hold;
                    data_root = Some(read.directory);
                }
            }
        }
    }
    let mut tree = Tree {
        product_root: Some(product.directory),
        data_root,
    };
    link_counts(&held, &mut tree, host, &product_path)?;
    Ok((held, tree))
}

/// The link count of an `identity` whose owner cannot be read, which the
/// readings do not take for the service's (the Amendment 2026-11-19
/// (second), §4: only the service's is printed as not read), through an
/// open for `FILE_READ_ATTRIBUTES` that the data root's listing grants.
fn link_counts(
    held: &Held,
    tree: &mut Tree,
    host: &Host,
    product_path: &[u16],
) -> Result<(), Refusal> {
    let reading = super::model::read(tree, &host.accounts);
    let (Some(hold), Some(directory)) = (&held.data_root, tree.data_root.as_mut()) else {
        return Ok(());
    };
    let parent = child_units(product_path, &units(DATA_ROOT));
    let Some(entries) = directory.entries.as_mut() else {
        return Ok(());
    };
    for (entry, verdict) in entries.iter_mut().zip(&reading.data_root) {
        if entry.links.is_some() || *verdict == super::model::Verdict::Service {
            continue;
        }
        let path = child_units(&parent, &entry.name);
        let object = match open(hold, &entry.name, FILE_READ_ATTRIBUTES, &path)? {
            Ok(object) => object,
            Err(failure) => return Err(failed(&path, failure)),
        };
        let info = same_object(&object, entry.id, &path)?;
        entry.attributes = info.attributes;
        entry.reparse_tag = info.reparse_tag;
        entry.links = Some(info.links);
    }
    Ok(())
}

fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}
