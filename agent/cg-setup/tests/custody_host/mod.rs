//! A temporary host for the custody verb's tests (SPEC-024 install_ac_017):
//! a drive's root standing in `C:\`, its `ProgramData`, and an inputs'
//! directory, closed, that holds a file standing for the running
//! `cg-setup.exe`. The token's default owner, which owns what the test
//! creates, stands in SYSTEM's place, and the current user in
//! Administrators' (the same account on a developer's terminal; on CI's
//! runner, Administrators and the runner's account), so that what the test
//! creates is SYSTEM's, as the service writes it, and a SYSTEM mark can be
//! built. An object whose owner Administrators cannot read
//! stands as one whose DACL holds an `OWNER RIGHTS` entry that grants
//! `WRITE_DAC` alone: its owner cannot read its owner or DACL, and resets it
//! before the root is removed.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use cg_setup::custody::model::Accounts;
use cg_setup::custody::read::Host;
use cg_setup::custody::security::sid_text;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, GENERIC_WRITE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetFileSecurityW, SetFileSecurityW, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, CreateHardLinkW, GetFileAttributesW, WriteFile, CREATE_NEW,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, INVALID_FILE_ATTRIBUTES,
};

use crate::fixtures;

/// Each object under a root: its stored owner and DACL, and its contents.
pub type Snapshot = BTreeMap<String, (Option<Vec<u8>>, Option<Vec<u8>>)>;

/// The running executable's stand-in.
pub const OWN: &str = "cg-setup.exe";

pub fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

/// The verbatim form of `path` and `name`, NUL-terminated, so that a name
/// ending with a dot or a space is created as it is.
pub fn verbatim(path: &Path, name: &[u16]) -> Vec<u16> {
    let mut wide: Vec<u16> = units(r"\\?\");
    wide.extend(path.as_os_str().encode_wide());
    if !name.is_empty() {
        wide.push(u16::from(b'\\'));
        wide.extend_from_slice(name);
    }
    wide.push(0);
    wide
}

/// The SIDs standing in SYSTEM's and Administrators' places, as text.
pub fn system_sid() -> String {
    sid_text(fixtures::default_owner())
}

pub fn administrators_sid() -> String {
    sid_text(fixtures::user())
}

/// Closed, with the stand-ins: SYSTEM and Administrators alone.
pub fn closed_sddl() -> String {
    format!(
        "D:P(A;OICI;FA;;;{})(A;OICI;FA;;;{})",
        system_sid(),
        administrators_sid()
    )
}

/// Owner rights that grant `WRITE_DAC` alone: the owner cannot read it.
pub const UNREAD: &str = "D:P(A;;WD;;;OW)";

fn set_dacl_units(wide: &[u16], sddl: &str) -> bool {
    let text: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: the text lives for the call; the descriptor is freed below.
    unsafe {
        assert_ne!(
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            ),
            0,
            "{sddl}"
        );
        let written = SetFileSecurityW(wide.as_ptr(), DACL_SECURITY_INFORMATION, descriptor) != 0;
        LocalFree(descriptor.cast());
        written
    }
}

/// Write `sddl`'s DACL to `path`, which is no reparse point.
pub fn set_dacl(path: &Path, sddl: &str) {
    assert!(
        set_dacl_units(&verbatim(path, &[]), sddl),
        "{}",
        path.display()
    );
}

pub fn attributes(path: &Path) -> u32 {
    // SAFETY: a NUL-terminated name.
    unsafe { GetFileAttributesW(verbatim(path, &[]).as_ptr()) }
}

/// A host under a temporary root.
pub struct TestHost {
    pub dir: tempfile::TempDir,
    pub host: Host,
}

impl TestHost {
    /// `ProgramData` and the inputs' directory, closed, with the verb's
    /// stand-in in it; no `<P>`.
    pub fn new() -> Self {
        let dir = tempfile::tempdir().expect("temporary root");
        let drive = dir.path().to_path_buf();
        std::fs::create_dir(drive.join("ProgramData")).expect("ProgramData");
        let inputs = drive.join("inputs");
        std::fs::create_dir(&inputs).expect("inputs");
        let test = TestHost {
            dir,
            host: Host {
                drive_root: drive,
                inputs: inputs.clone(),
                own_name: units(OWN),
                accounts: Accounts {
                    system: fixtures::default_owner().to_vec(),
                    administrators: fixtures::user().to_vec(),
                },
            },
        };
        test.file(&inputs, OWN, b"MZ", &closed_sddl());
        set_dacl(&inputs, &closed_sddl());
        test
    }

    pub fn product_root(&self) -> PathBuf {
        self.host.product_root()
    }

    pub fn data_root(&self) -> PathBuf {
        self.product_root().join("agent")
    }

    /// `<P>` and its data root, closed.
    pub fn with_directories(self) -> Self {
        self.directory(&self.host.program_data(), "CyberGuard", &closed_sddl());
        self.directory(&self.product_root(), "agent", &closed_sddl());
        self
    }

    /// The directory `name` in `dir`, with `sddl`'s DACL.
    pub fn directory(&self, dir: &Path, name: &str, sddl: &str) -> PathBuf {
        self.directory_units(dir, &units(name), sddl)
    }

    pub fn directory_units(&self, dir: &Path, name: &[u16], sddl: &str) -> PathBuf {
        let wide = verbatim(dir, name);
        // SAFETY: a NUL-terminated name.
        assert_ne!(
            unsafe { CreateDirectoryW(wide.as_ptr(), std::ptr::null()) },
            0,
            "create {}: {}",
            String::from_utf16_lossy(name),
            // SAFETY: no call between.
            unsafe { GetLastError() }
        );
        assert!(set_dacl_units(&wide, sddl));
        dir.join(String::from_utf16_lossy(name))
    }

    /// The file `name` in `dir` holding `contents`, with `sddl`'s DACL.
    pub fn file(&self, dir: &Path, name: &str, contents: &[u8], sddl: &str) -> PathBuf {
        self.file_units(dir, &units(name), contents, sddl)
    }

    pub fn file_units(&self, dir: &Path, name: &[u16], contents: &[u8], sddl: &str) -> PathBuf {
        let wide = verbatim(dir, name);
        // SAFETY: a NUL-terminated name; the handle is closed below.
        unsafe {
            let handle = CreateFileW(
                wide.as_ptr(),
                GENERIC_WRITE,
                0,
                std::ptr::null(),
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            );
            assert_ne!(handle, INVALID_HANDLE_VALUE, "create {:?}", name);
            let mut written = 0u32;
            assert_ne!(
                WriteFile(
                    handle,
                    contents.as_ptr(),
                    contents.len() as u32,
                    &mut written,
                    std::ptr::null_mut()
                ),
                0
            );
            CloseHandle(handle);
        }
        assert!(set_dacl_units(&wide, sddl));
        dir.join(String::from_utf16_lossy(name))
    }

    /// A second name `link` of the file `target`.
    pub fn hard_link(&self, link: &Path, target: &Path) {
        let (link, target) = (verbatim(link, &[]), verbatim(target, &[]));
        // SAFETY: two NUL-terminated names.
        assert_ne!(
            unsafe { CreateHardLinkW(link.as_ptr(), target.as_ptr(), std::ptr::null()) },
            0,
            "CreateHardLinkW"
        );
    }

    /// Every object under the root, by its path relative to the root: its
    /// owner and DACL as bytes, where the test's account can read them, and
    /// a file's contents. What `show` and a dry run read must leave it so.
    pub fn snapshot(&self) -> Snapshot {
        let mut found = BTreeMap::new();
        walk(self.dir.path(), self.dir.path(), &mut found);
        found
    }
}

impl Drop for TestHost {
    fn drop(&mut self) {
        reset_tree(self.dir.path());
    }
}

fn stored(path: &Path) -> Option<Vec<u8>> {
    let wide = verbatim(path, &[]);
    let information = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut needed = 0u32;
    // SAFETY: a size query.
    unsafe {
        GetFileSecurityW(
            wide.as_ptr(),
            information,
            std::ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if needed == 0 {
        return None;
    }
    let mut buffer = vec![0u8; needed as usize];
    // SAFETY: a buffer of `needed` bytes.
    let ok = unsafe {
        GetFileSecurityW(
            wide.as_ptr(),
            information,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    (ok != 0).then_some(buffer)
}

fn walk(root: &Path, path: &Path, found: &mut Snapshot) {
    let relative = path
        .strip_prefix(root)
        .map(|relative| relative.display().to_string())
        .unwrap_or_default();
    let reparse = attributes(path) & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    let metadata = std::fs::symlink_metadata(path).ok();
    let contents = match &metadata {
        Some(metadata) if metadata.is_file() => std::fs::read(path).ok(),
        _ => None,
    };
    found.insert(relative, (stored(path), contents));
    if reparse {
        return;
    }
    if metadata.is_some_and(|metadata| metadata.is_dir()) {
        if let Ok(entries) = std::fs::read_dir(path) {
            for entry in entries.flatten() {
                walk(root, &entry.path(), found);
            }
        }
    }
}

/// A handle on `path` with `access`, not following a reparse point; closed
/// by the caller.
fn open(path: &Path, access: u32) -> windows_sys::Win32::Foundation::HANDLE {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    let wide = verbatim(path, &[]);
    // SAFETY: a NUL-terminated name.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(
        handle,
        INVALID_HANDLE_VALUE,
        "open {}: {}",
        path.display(),
        // SAFETY: no call between.
        unsafe { GetLastError() }
    );
    handle
}

/// Turn the directory `path`'s case-sensitive lookup on or off.
pub fn set_case_sensitive(path: &Path, on: bool) {
    use windows_sys::Wdk::Storage::FileSystem::{
        FileCaseSensitiveInformation, NtSetInformationFile, FILE_CASE_SENSITIVE_INFORMATION,
    };
    use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES, FILE_WRITE_ATTRIBUTES};
    let handle = open(path, FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES);
    let value = FILE_CASE_SENSITIVE_INFORMATION {
        Flags: u32::from(on),
    };
    // SAFETY: an all-zero IO_STATUS_BLOCK is a valid out-value; the handle
    // was opened for synchronous I/O and is closed below.
    let status = unsafe {
        let mut io: windows_sys::Win32::System::IO::IO_STATUS_BLOCK = std::mem::zeroed();
        let status = NtSetInformationFile(
            handle,
            &mut io,
            std::ptr::from_ref(&value).cast(),
            std::mem::size_of::<FILE_CASE_SENSITIVE_INFORMATION>() as u32,
            FileCaseSensitiveInformation,
        );
        CloseHandle(handle);
        status
    };
    assert!(
        status >= 0,
        "case-sensitive lookup {on} on {}: NTSTATUS 0x{:08X}",
        path.display(),
        status as u32
    );
}

/// Whether the directory `path`'s case-sensitive lookup is on.
pub fn case_sensitive(path: &Path) -> bool {
    use windows_sys::Wdk::Storage::FileSystem::{
        FileCaseSensitiveInformation, NtQueryInformationFile, FILE_CASE_SENSITIVE_INFORMATION,
    };
    use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;
    let handle = open(path, FILE_READ_ATTRIBUTES);
    let mut value = FILE_CASE_SENSITIVE_INFORMATION { Flags: 0 };
    // SAFETY: as in `set_case_sensitive`, with an out-value of the size passed.
    let status = unsafe {
        let mut io: windows_sys::Win32::System::IO::IO_STATUS_BLOCK = std::mem::zeroed();
        let status = NtQueryInformationFile(
            handle,
            &mut io,
            std::ptr::from_mut(&mut value).cast(),
            std::mem::size_of::<FILE_CASE_SENSITIVE_INFORMATION>() as u32,
            FileCaseSensitiveInformation,
        );
        CloseHandle(handle);
        status
    };
    assert!(status >= 0, "NTSTATUS 0x{:08X}", status as u32);
    value.Flags & 1 != 0
}

/// Set or clear the file `path`'s read-only attribute, which every name of
/// the file shares.
pub fn set_read_only(path: &Path, on: bool) {
    use windows_sys::Win32::Storage::FileSystem::{SetFileAttributesW, FILE_ATTRIBUTE_READONLY};
    let attributes = if on {
        FILE_ATTRIBUTE_READONLY
    } else {
        FILE_ATTRIBUTE_NORMAL
    };
    // SAFETY: a NUL-terminated name.
    assert_ne!(
        unsafe { SetFileAttributesW(verbatim(path, &[]).as_ptr(), attributes) },
        0,
        "{}",
        path.display()
    );
}

/// The file `path`'s link count.
pub fn links(path: &Path) -> u32 {
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_READ_ATTRIBUTES,
    };
    let handle = open(path, FILE_READ_ATTRIBUTES);
    // SAFETY: an all-zero structure is a valid out-value; the handle is
    // closed below.
    unsafe {
        let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        let read = GetFileInformationByHandle(handle, &mut info);
        CloseHandle(handle);
        assert_ne!(read, 0, "{}", path.display());
        info.nNumberOfLinks
    }
}

/// A minimal PE32+ image whose version resource holds `version`.
pub fn pe_with_version(version: [u16; 4]) -> Vec<u8> {
    let mut image = vec![0u8; 0x400];
    let put16 = |image: &mut Vec<u8>, at: usize, value: u16| {
        image[at..at + 2].copy_from_slice(&value.to_le_bytes())
    };
    let put32 = |image: &mut Vec<u8>, at: usize, value: u32| {
        image[at..at + 4].copy_from_slice(&value.to_le_bytes())
    };
    image[0..2].copy_from_slice(b"MZ");
    put32(&mut image, 0x3c, 0x40);
    image[0x40..0x44].copy_from_slice(b"PE\0\0");
    let coff = 0x44;
    put16(&mut image, coff, 0x8664);
    put16(&mut image, coff + 2, 1);
    put16(&mut image, coff + 16, 240);
    put16(&mut image, coff + 18, 0x22);
    let optional = coff + 20;
    put16(&mut image, optional, 0x20b);
    put32(&mut image, optional + 32, 0x1000);
    put32(&mut image, optional + 36, 0x200);
    put32(&mut image, optional + 56, 0x2000);
    put32(&mut image, optional + 60, 0x200);
    put16(&mut image, optional + 68, 2);
    put32(&mut image, optional + 108, 16);
    // The resource directory, entry 2.
    put32(&mut image, optional + 112 + 16, 0x1000);
    put32(&mut image, optional + 112 + 20, 0xb4);
    let section = optional + 240;
    image[section..section + 8].copy_from_slice(b".rsrc\0\0\0");
    put32(&mut image, section + 8, 0xb4);
    put32(&mut image, section + 12, 0x1000);
    put32(&mut image, section + 16, 0x200);
    put32(&mut image, section + 20, 0x200);
    put32(&mut image, section + 36, 0x4000_0040);
    let rsrc = 0x200;
    // RT_VERSION, then the resource 1, then one language.
    put16(&mut image, rsrc + 14, 1);
    put32(&mut image, rsrc + 16, 16);
    put32(&mut image, rsrc + 20, 0x8000_0018);
    put16(&mut image, rsrc + 0x18 + 14, 1);
    put32(&mut image, rsrc + 0x18 + 16, 1);
    put32(&mut image, rsrc + 0x18 + 20, 0x8000_0030);
    put16(&mut image, rsrc + 0x30 + 14, 1);
    put32(&mut image, rsrc + 0x30 + 16, 0x409);
    put32(&mut image, rsrc + 0x30 + 20, 0x48);
    put32(&mut image, rsrc + 0x48, 0x1000 + 0x58);
    put32(&mut image, rsrc + 0x48 + 4, 92);
    let block = rsrc + 0x58;
    put16(&mut image, block, 92);
    put16(&mut image, block + 2, 52);
    for (index, unit) in "VS_VERSION_INFO".encode_utf16().enumerate() {
        put16(&mut image, block + 6 + 2 * index, unit);
    }
    let fixed = block + 40;
    put32(&mut image, fixed, 0xFEEF_04BD);
    put32(&mut image, fixed + 4, 0x0001_0000);
    let [a, b, c, d] = version.map(u32::from);
    put32(&mut image, fixed + 8, (a << 16) | b);
    put32(&mut image, fixed + 12, (c << 16) | d);
    put32(&mut image, fixed + 16, (a << 16) | b);
    put32(&mut image, fixed + 20, (c << 16) | d);
    image
}

/// Give `path` and everything under it the test's account, not following a
/// reparse point.
pub fn reset_tree(path: &Path) {
    let wide = verbatim(path, &[]);
    let found = attributes(path);
    if found == INVALID_FILE_ATTRIBUTES || found & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return;
    }
    set_dacl_units(&wide, &format!("D:(A;OICI;FA;;;{})", system_sid()));
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            reset_tree(&entry.path());
        }
    }
}
