//! `cg-setup custody` alone, *show* (SPEC-024 Amendment 2026-11-19, point
//! 1, as its Amendment 2026-12-03, A and B, leave it): it reads the host and
//! changes nothing, takes no lock, and prints, in ASCII and English, a line
//! for each directory it read and each entry it listed, each beginning with
//! its verdict or keyword, then the mode the host is and, last, the token's
//! privileges (point 10). Every name, path and DACL is escaped, a name and a
//! DACL between brackets; an owner is its full SID. A dry run prints the
//! same lines for what it binds (`dry_run`).

use super::escape::{bracketed, escape};
use super::model::{self, Directory, Entry, Owner, Reading, Tree, Verdict};
use super::read::{self, child_units, path_units, Host};
use super::security::sid_text;
use super::trust;
use super::Mode;
use crate::codes::Refusal;

fn owner(owner: &Owner) -> String {
    match owner {
        Owner::Sid(sid) => sid_text(sid),
        Owner::NotRead => "not-read".to_string(),
    }
}

fn dacl(dacl: Option<&model::Dacl>) -> String {
    match dacl {
        Some(dacl) => bracketed(&dacl.text),
        None => "not-read".to_string(),
    }
}

fn yes(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

fn kind(attributes: u32, tag: u32) -> String {
    if attributes & 0x400 != 0 {
        format!("reparse-point:{tag:08x}")
    } else if attributes & 0x10 != 0 {
        "directory".to_string()
    } else {
        "file".to_string()
    }
}

/// What the lines of a reading carry beside each entry's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Style {
    /// Each entry's owner and DACL on its line (`aside`'s plan, E).
    pub security: bool,
    /// A `file` line for each regular file of the agent's: its owner, DACL
    /// and every name.
    pub files: bool,
}

/// Show's, and `in-place`'s plan's.
pub const SHOW: Style = Style {
    security: false,
    files: true,
};

/// `aside`'s plan's: no file's names are read (E).
pub const ASIDE: Style = Style {
    security: true,
    files: false,
};

/// A held directory's line.
pub fn directory_line(role: &str, path: &[u16], directory: &Directory, in_reach: bool) -> String {
    format!(
        "directory {role} path={} id={:016x} kind={} owner={} dacl={} case-sensitive={} listed={} dacl-writable={} in-reach={}",
        escape(path),
        directory.id,
        kind(directory.attributes, directory.reparse_tag),
        owner(&directory.owner),
        dacl(directory.dacl.as_ref()),
        if directory.case_sensitive { "on" } else { "off" },
        yes(directory.entries.is_some()),
        yes(directory.dacl_writable),
        yes(in_reach),
    )
}

fn entry_lines(role: &str, entry: &Entry, verdict: Verdict, style: Style) -> Vec<String> {
    let links = entry
        .links
        .map_or_else(|| "not-read".to_string(), |links| links.to_string());
    let mut line = format!(
        "{} {role} kind={} links={links} attributes={:08x} id={:016x} name={}",
        verdict.word(),
        kind(entry.attributes, entry.reparse_tag),
        entry.attributes,
        entry.id,
        bracketed(&entry.name),
    );
    if style.security {
        line.push_str(&format!(
            " owner={} dacl={}",
            owner(&entry.owner),
            dacl(entry.dacl.as_ref())
        ));
    }
    let mut lines = vec![line];
    if style.files && verdict == Verdict::Agent && entry.is_regular_file() {
        let names = entry.names.as_deref().map_or_else(
            || "not-read".to_string(),
            |names| {
                names
                    .iter()
                    .map(|link| format!("{:016x}/{}", link.parent, bracketed(&link.name)))
                    .collect::<Vec<_>>()
                    .join(",")
            },
        );
        lines.push(format!(
            "file {role} name={} owner={} dacl={} names={names}",
            bracketed(&entry.name),
            owner(&entry.owner),
            dacl(entry.dacl.as_ref()),
        ));
    }
    lines
}

/// The path of the data root, `<P>`'s entry that `tree` read as one.
pub fn data_root_path(tree: &Tree, product_path: &[u16]) -> Option<Vec<u16>> {
    let data_root = tree.data_root.as_ref()?;
    let entries = tree.product_root.as_ref()?.entries.as_deref()?;
    let entry = entries.iter().find(|entry| entry.id == data_root.id)?;
    Some(child_units(product_path, &entry.name))
}

/// The lines of a reading of `tree`, `<P>` at `product_path`.
pub fn lines(tree: &Tree, reading: &Reading, host: &Host, style: Style) -> Vec<String> {
    let product_path = path_units(&host.product_root());
    let mut lines = Vec::new();
    let Some(product_root) = &tree.product_root else {
        lines.push(format!(
            "absent product-root path={}",
            escape(&product_path)
        ));
        lines.push("mode none".to_string());
        return lines;
    };
    lines.push(directory_line(
        "product-root",
        &product_path,
        product_root,
        product_root.in_reach(&host.accounts),
    ));
    let entries = product_root.entries.as_deref().unwrap_or(&[]);
    for (entry, verdict) in entries.iter().zip(&reading.product_root) {
        lines.extend(entry_lines("product-root", entry, *verdict, style));
    }
    if let Some(data_root) = &tree.data_root {
        let path = data_root_path(tree, &product_path).unwrap_or_default();
        lines.push(directory_line(
            "data-root",
            &path,
            data_root,
            data_root.in_reach(&host.accounts),
        ));
        let entries = data_root.entries.as_deref().unwrap_or(&[]);
        for (entry, verdict) in entries.iter().zip(&reading.data_root) {
            lines.extend(entry_lines("data-root", entry, *verdict, style));
        }
    }
    lines.push(format!(
        "layout mark={} console-installation={}",
        yes(reading.mark),
        yes(reading.console)
    ));
    lines.push(mode_line(reading.mode));
    lines
}

/// `mode in-place`, `mode aside` or `mode none`.
pub fn mode_line(mode: Option<Mode>) -> String {
    match mode {
        Some(mode) => format!("mode {}", mode.word()),
        None => "mode none".to_string(),
    }
}

/// Show: check what the verb trusts, read the host, and return its lines,
/// the token's privileges last.
pub fn show(host: &Host, privileges: &[trust::State; 4]) -> Result<Vec<String>, Refusal> {
    trust::check_privileges(privileges)?;
    let (held, tree) = read::host(host, true)?;
    let (volume, _) = super::nt::volume(&held.program_data).map_err(|failure| {
        read::refuse(
            &path_units(&host.program_data()),
            format!("cannot be read: {failure}"),
        )
    })?;
    let _inputs = trust::inputs(host, volume)?;
    let reading = model::read(&tree, &host.accounts);
    let mut lines = lines(&tree, &reading, host, SHOW);
    lines.push(trust::privileges_line(privileges));
    Ok(lines)
}
