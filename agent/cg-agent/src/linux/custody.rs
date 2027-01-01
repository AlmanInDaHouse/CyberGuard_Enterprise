//! Whose the agent's files are (SPEC-043 §Data contracts §1), as `crate::custody`
//! is for the Windows service. The configuration is root's, and nobody else
//! can write it; the state is the agent's alone. A link is never followed.
//!
//! Only root and the agent can change what is in those directories once they
//! pass, so what was checked is what is then used.

use std::fs::{DirBuilder, File, Metadata, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;

const DIRECTORY_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;
/// Written by the group, or by everybody. An access list that lets somebody
/// else write shows in the group's.
const WRITTEN_BY_OTHERS: u32 = 0o022;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Directory,
    File,
}

/// What an object is to be, by the number of its owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Guard {
    /// The configuration's: nobody else can write it.
    Written(u32),
    /// The state's: its owner's alone, `0700` or `0600`, and a file has one
    /// name.
    Private(u32),
}

/// Whether `path` is there; when it is, it is a `kind` under `guard`. An
/// error names the path and what fails, here and below.
pub(crate) fn check(path: &Path, kind: Kind, guard: Guard) -> Result<bool, String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => judge(path, &metadata, kind, guard).map(|()| true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("cannot inspect {}: {e}", path.display())),
    }
}

/// [`check`], of an object that has to be there.
pub(crate) fn require(path: &Path, kind: Kind, guard: Guard) -> Result<(), String> {
    if check(path, kind, guard)? {
        Ok(())
    } else {
        Err(format!("{} does not exist", path.display()))
    }
}

fn judge(path: &Path, metadata: &Metadata, kind: Kind, guard: Guard) -> Result<(), String> {
    let fails = |what: String| Err(format!("{} {what}", path.display()));
    if metadata.is_symlink() {
        return fails("is a link".to_string());
    }
    match kind {
        Kind::Directory if !metadata.is_dir() => return fails("is not a directory".to_string()),
        Kind::File if !metadata.is_file() => return fails("is not a file".to_string()),
        Kind::Directory | Kind::File => {}
    }
    let (Guard::Written(owner) | Guard::Private(owner)) = guard;
    if metadata.uid() != owner {
        return fails(format!("is not owned by user {owner}"));
    }
    let mode = metadata.mode() & 0o7777;
    if let Guard::Written(_) = guard {
        if mode & WRITTEN_BY_OTHERS != 0 {
            return fails("can be written by others than its owner".to_string());
        }
        return Ok(());
    }
    let wanted = match kind {
        Kind::Directory => DIRECTORY_MODE,
        Kind::File => FILE_MODE,
    };
    if mode != wanted {
        return fails(format!("has mode {mode:04o} and not {wanted:04o}"));
    }
    if kind == Kind::File && metadata.nlink() != 1 {
        return fails("has more than one link".to_string());
    }
    Ok(())
}

/// The bytes of a file under `guard`, read from what was judged.
pub(crate) fn read(path: &Path, guard: Guard) -> Result<Vec<u8>, String> {
    require(path, Kind::File, guard)?;
    let cannot = |e| format!("cannot read {}: {e}", path.display());
    let mut file = File::open(path).map_err(cannot)?;
    judge(path, &file.metadata().map_err(cannot)?, Kind::File, guard)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(cannot)?;
    Ok(bytes)
}

/// A new directory, its owner's alone from the moment it exists.
pub(crate) fn create_directory(path: &Path) -> Result<(), String> {
    DirBuilder::new()
        .mode(DIRECTORY_MODE)
        .create(path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    flush_entry(path)
}

/// A new file with `bytes`, its owner's alone from the moment it exists, and
/// on the disk when this returns. Never over another.
pub(crate) fn create(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .open(path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    flush_entry(path)
}

/// Put `from`, a file under `guard`, in the place of `to`, on the disk when
/// this returns.
pub(crate) fn replace(from: &Path, to: &Path, guard: Guard) -> Result<(), String> {
    require(from, Kind::File, guard)?;
    std::fs::rename(from, to).map_err(|e| {
        format!(
            "cannot replace {} with {}: {e}",
            to.display(),
            from.display()
        )
    })?;
    flush_entry(to)
}

/// Delete a file under `guard`, if it is there.
pub(crate) fn delete(path: &Path, guard: Guard) -> Result<(), String> {
    if !check(path, Kind::File, guard)? {
        return Ok(());
    }
    std::fs::remove_file(path).map_err(|e| format!("cannot delete {}: {e}", path.display()))?;
    flush_entry(path)
}

/// Have what its directory says of `path` on the disk.
fn flush_entry(path: &Path) -> Result<(), String> {
    let directory = path.parent().unwrap_or(Path::new("/"));
    File::open(directory)
        .and_then(|directory| directory.sync_all())
        .map_err(|e| format!("cannot flush {}: {e}", directory.display()))
}
