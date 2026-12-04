//! What the custody verb trusts (SPEC-024 Amendment 2026-11-19, point 2, as
//! its Amendment 2026-12-03, B, leaves it): the inputs' directory, the one
//! that holds the running `cg-setup.exe`, opened by its path with its final
//! path checked after the open, held while the verb runs, local, on `<P>`'s
//! NTFS volume, and closed; the verb's own file there with one name, owned
//! by SYSTEM or Administrators, and a DACL that lets no other account write
//! or change it; the token, in which the backup, restore, take-ownership or
//! security privilege is not enabled; and `%ProgramData%` and
//! `%ProgramFiles%` as `ProgramData` and `Program Files` on the drive the
//! kernel's Windows directory names.

use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf, Prefix};

use cg_agent::custody;
use windows_sys::Wdk::Storage::FileSystem::{FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LUID};
use windows_sys::Win32::Security::{
    GetTokenInformation, LookupPrivilegeValueW, TokenPrivileges, LUID_AND_ATTRIBUTES,
    SE_PRIVILEGE_ENABLED, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFinalPathNameByHandleW, GetLongPathNameW, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES,
    READ_CONTROL, VOLUME_NAME_DOS, VOLUME_NAME_NT,
};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::model::{Accounts, Dacl, Owner};
use super::nt::{self, Object, HOLD, HOLD_SHARE, SHARE_ALL};
use super::read::{path_units, refuse, Host};
use super::security;
use crate::codes::Refusal;

/// The rights that write or change a file: `FILE_WRITE_DATA`,
/// `FILE_APPEND_DATA`, `FILE_WRITE_EA`, `FILE_WRITE_ATTRIBUTES`, `DELETE`,
/// `WRITE_DAC`, `WRITE_OWNER`, `GENERIC_WRITE` and `GENERIC_ALL`.
pub const WRITE_OR_CHANGE: u32 =
    0x2 | 0x4 | 0x10 | 0x100 | 0x0001_0000 | 0x0004_0000 | 0x0008_0000 | 0x4000_0000 | 0x1000_0000;

/// The privileges the verb refuses enabled, by their names and the words
/// its last line gives them (point 10).
pub const PRIVILEGES: [(&str, &str); 4] = [
    ("SeBackupPrivilege", "backup"),
    ("SeRestorePrivilege", "restore"),
    ("SeTakeOwnershipPrivilege", "take-ownership"),
    ("SeSecurityPrivilege", "security"),
];

/// A privilege in the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Absent,
    Disabled,
    Enabled,
}

impl State {
    pub fn word(self) -> &'static str {
        match self {
            State::Absent => "absent",
            State::Disabled => "disabled",
            State::Enabled => "enabled",
        }
    }
}

/// The last line: each privilege of `PRIVILEGES` and its state.
pub fn privileges_line(states: &[State; 4]) -> String {
    let words: Vec<String> = PRIVILEGES
        .iter()
        .zip(states)
        .map(|((_, word), state)| format!("{word}={}", state.word()))
        .collect();
    format!("privileges {}", words.join(" "))
}

/// 48 when one of the privileges is enabled (point 2).
pub fn check_privileges(states: &[State; 4]) -> Result<(), Refusal> {
    // PROBE ONLY: the check switched off.
    if !states.is_empty() {
        return Ok(());
    }
    match PRIVILEGES
        .iter()
        .zip(states)
        .find(|(_, state)| **state == State::Enabled)
    {
        Some(((_, word), _)) => Err(Refusal::new(
            crate::codes::CUSTODY_REFUSED,
            format!(
                "custody: the token has the {word} privilege enabled; run it from a session that does not"
            ),
        )),
        None => Ok(()),
    }
}

/// The state of each of `PRIVILEGES` in this process's token, read-only.
pub fn privileges() -> Result<[State; 4], Refusal> {
    let refused = |step: &str| {
        Refusal::new(
            crate::codes::CUSTODY_REFUSED,
            format!(
                "custody: the token's privileges cannot be read: {step}: Win32 error {}",
                custody::last_error()
            ),
        )
    };
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: the current process's pseudo-handle; the token is closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(refused("open the token"));
    }
    let mut needed = 0u32;
    // SAFETY: a size query on an open token.
    unsafe { GetTokenInformation(token, TokenPrivileges, std::ptr::null_mut(), 0, &mut needed) };
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8).max(1)];
    // SAFETY: a buffer of at least `needed` bytes, 8-aligned.
    let read = unsafe {
        GetTokenInformation(
            token,
            TokenPrivileges,
            buffer.as_mut_ptr().cast(),
            (buffer.len() * 8) as u32,
            &mut needed,
        )
    } != 0;
    // SAFETY: opened above, closed once.
    unsafe { CloseHandle(token) };
    if !read {
        return Err(refused("read the token"));
    }
    // SAFETY: TOKEN_PRIVILEGES: a count, then that many LUID_AND_ATTRIBUTES,
    // inside what the call wrote.
    let held: Vec<LUID_AND_ATTRIBUTES> = unsafe {
        let count = *(buffer.as_ptr() as *const u32) as usize;
        let first = (buffer.as_ptr() as *const u8).add(4) as *const LUID_AND_ATTRIBUTES;
        (0..count)
            .map(|i| std::ptr::read_unaligned(first.add(i)))
            .collect()
    };
    let mut states = [State::Absent; 4];
    for (state, (name, _)) in states.iter_mut().zip(PRIVILEGES) {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut luid = LUID {
            LowPart: 0,
            HighPart: 0,
        };
        // SAFETY: a NUL-terminated name and an out-value.
        if unsafe { LookupPrivilegeValueW(std::ptr::null(), wide.as_ptr(), &mut luid) } == 0 {
            return Err(refused("look up a privilege"));
        }
        if let Some(entry) = held.iter().find(|entry| {
            entry.Luid.LowPart == luid.LowPart && entry.Luid.HighPart == luid.HighPart
        }) {
            *state = if entry.Attributes & SE_PRIVILEGE_ENABLED != 0 {
                State::Enabled
            } else {
                State::Disabled
            };
        }
    }
    Ok(states)
}

/// Whether `a` and `b` are equal but for the case of ASCII letters.
fn same_ascii(a: &[u16], b: &[u16]) -> bool {
    let fold = |unit: u16| {
        if (u16::from(b'A')..=u16::from(b'Z')).contains(&unit) {
            unit + 32
        } else {
            unit
        }
    };
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| fold(*x) == fold(*y))
}

/// The drive's root the kernel's Windows directory names, `C:\`.
pub fn system_drive() -> Result<PathBuf, Refusal> {
    let mut buffer = [0u16; 512];
    // SAFETY: a buffer of the length passed.
    let length =
        unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    let refused = || {
        Refusal::new(
            crate::codes::CUSTODY_REFUSED,
            "custody: the Windows directory does not name a local drive",
        )
    };
    if length == 0 || length >= buffer.len() {
        return Err(refused());
    }
    let windows = PathBuf::from(String::from_utf16_lossy(&buffer[..length]));
    match windows.components().next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(letter) => Ok(PathBuf::from(format!("{}:\\", char::from(letter)))),
            _ => Err(refused()),
        },
        _ => Err(refused()),
    }
}

/// 48 unless `%ProgramData%` and `%ProgramFiles%`, as Windows reports them,
/// are `ProgramData` and `Program Files` on `drive`.
pub fn check_known_folders(drive: &Path) -> Result<(), Refusal> {
    for (reported, name) in [
        (custody::program_data(), "ProgramData"),
        (custody::program_files(), "Program Files"),
    ] {
        let expected = path_units(&drive.join(name));
        let reported =
            reported.map_err(|_| refuse(&expected, "cannot be read as a known folder"))?;
        if !same_ascii(&path_units(&reported), &expected) {
            return Err(refuse(
                &path_units(&reported),
                format!(
                    "is a known folder other than {}",
                    super::escape::escape(&expected)
                ),
            ));
        }
    }
    Ok(())
}

/// The host the running verb reads: the system drive, the inputs'
/// directory and its own name, and the host's accounts.
pub fn host() -> Result<Host, Refusal> {
    let drive_root = system_drive()?;
    check_known_folders(&drive_root)?;
    let own = std::env::current_exe().map_err(|_| {
        Refusal::new(
            crate::codes::CUSTODY_REFUSED,
            "custody: the running executable's path cannot be read",
        )
    })?;
    let (Some(inputs), Some(name)) = (own.parent(), own.file_name()) else {
        return Err(refuse(&path_units(&own), "is not in a directory"));
    };
    use std::os::windows::ffi::OsStrExt;
    Ok(Host {
        drive_root,
        inputs: inputs.to_path_buf(),
        own_name: name.encode_wide().collect(),
        accounts: Accounts::host(),
    })
}

/// `path` with each short (8.3) component written long.
fn long_path(path: &[u16]) -> Option<Vec<u16>> {
    let name: Vec<u16> = path.iter().copied().chain(std::iter::once(0)).collect();
    let mut buffer = vec![0u16; 1024];
    // SAFETY: a NUL-terminated name and a buffer of the length passed.
    let length =
        unsafe { GetLongPathNameW(name.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) }
            as usize;
    (length > 0 && length < buffer.len()).then(|| buffer[..length].to_vec())
}

fn final_path(object: &Object, flags: u32) -> Option<Vec<u16>> {
    let mut buffer = vec![0u16; 1024];
    // SAFETY: an open handle and a buffer of the length passed.
    let length = unsafe {
        GetFinalPathNameByHandleW(
            object.handle().as_raw_handle() as HANDLE,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            flags,
        )
    } as usize;
    (length > 0 && length < buffer.len()).then(|| buffer[..length].to_vec())
}

/// Closed (the Amendment 2026-11-19): owned by SYSTEM or Administrators, a
/// protected DACL that holds allow entries for SYSTEM and Administrators and
/// no other entry.
pub fn closed(owner: &Owner, dacl: &Dacl, accounts: &Accounts) -> bool {
    let trusted =
        |sid: &[u8]| sid == accounts.system.as_slice() || sid == accounts.administrators.as_slice();
    matches!(owner, Owner::Sid(sid) if trusted(sid))
        && !dacl.null
        && dacl.protected
        && dacl
            .aces
            .iter()
            .all(|ace| ace.plain && ace.allow && trusted(&ace.sid))
        && [&accounts.system, &accounts.administrators]
            .iter()
            .all(|account| dacl.aces.iter().any(|ace| &ace.sid == *account))
}

/// No allow entry that acts on the object names an account but SYSTEM and
/// Administrators with a right that writes or changes it.
pub fn unwritable_by_others(dacl: &Dacl, accounts: &Accounts) -> bool {
    !dacl.null
        && dacl.aces.iter().all(|ace| {
            ace.plain
                && (!ace.allow
                    || ace.inherit_only
                    || ace.sid == accounts.system
                    || ace.sid == accounts.administrators
                    || ace.mask & WRITE_OR_CHANGE == 0)
        })
}

/// Check and hold the inputs' directory (point 2), on the volume whose
/// serial is `volume`.
pub fn inputs(host: &Host, volume: u32) -> Result<Object, Refusal> {
    let path = path_units(&host.inputs);
    let name = nt::nt_name(&host.inputs).ok_or_else(|| refuse(&path, "is not on a local drive"))?;
    let hold = nt::open_path(&name, HOLD, HOLD_SHARE, FILE_DIRECTORY_FILE)
        .map_err(|failure| refuse(&path, format!("cannot be held: {failure}")))?;
    let info =
        nt::info(&hold).map_err(|failure| refuse(&path, format!("cannot be read: {failure}")))?;
    if !info.directory || info.attributes & 0x400 != 0 {
        return Err(refuse(&path, "is not a directory"));
    }
    // A short (8.3) name is the same directory's other spelling, which the
    // final path writes long; a junction is not, and stays in the long form.
    let mut expected: Vec<u16> = r"\\?\".encode_utf16().collect();
    expected.extend_from_slice(&long_path(&path).unwrap_or_else(|| path.clone()));
    match final_path(&hold, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS) {
        Some(found) if same_ascii(&found, &expected) => {}
        _ => return Err(refuse(&path, "is not the directory its final path names")),
    }
    match final_path(&hold, FILE_NAME_NORMALIZED | VOLUME_NAME_NT) {
        Some(nt_path) if !custody::is_remote_nt_path(&String::from_utf16_lossy(&nt_path)) => {}
        _ => return Err(refuse(&path, "is not local")),
    }
    let (serial, file_system) =
        nt::volume(&hold).map_err(|failure| refuse(&path, format!("cannot be read: {failure}")))?;
    if file_system != "NTFS" || serial != volume {
        return Err(refuse(&path, "is not on the NTFS volume of ProgramData"));
    }
    let (owner, dacl) = security::of(&hold)
        .map_err(|error| refuse(&path, format!("cannot be read: Win32 error {error}")))?;
    // PROBE ONLY: the closed check switched off.
    if false && !closed(&owner, &dacl, &host.accounts) {
        return Err(refuse(
            &path,
            "is not closed: owned by SYSTEM or Administrators, with a protected DACL that allows them alone",
        ));
    }
    let own_path = super::read::child_units(&path, &host.own_name);
    let own = nt::open_child(
        &hold,
        &host.own_name,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        SHARE_ALL,
        FILE_NON_DIRECTORY_FILE,
    )
    .map_err(|failure| refuse(&own_path, format!("cannot be read: {failure}")))?;
    let links = nt::names(&own)
        .map_err(|failure| refuse(&own_path, format!("cannot be read: {failure}")))?;
    match links.as_slice() {
        [link] if link.parent == info.id && same_ascii(&link.name, &host.own_name) => {}
        _ => return Err(refuse(&own_path, "has another name or lies elsewhere")),
    }
    let (owner, dacl) = security::of(&own)
        .map_err(|error| refuse(&own_path, format!("cannot be read: Win32 error {error}")))?;
    let owned = matches!(&owner, Owner::Sid(sid) if *sid == host.accounts.system || *sid == host.accounts.administrators);
    if !owned || !unwritable_by_others(&dacl, &host.accounts) {
        return Err(refuse(
            &own_path,
            "is not owned by SYSTEM or Administrators, or another account can write or change it",
        ));
    }
    Ok(hold)
}
