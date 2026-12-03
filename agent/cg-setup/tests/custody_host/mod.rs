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
