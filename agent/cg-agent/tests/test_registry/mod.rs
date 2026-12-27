//! WSL's policy and its record in keys of a test's own (SPEC-037 and SPEC-024,
//! their Amendments 2026-12-26), in the hive of the user that runs it, under a
//! random name and removed at the end: the computer's policy is not one of
//! them. And the access list of a key, changed for a while, which the tests
//! of a disposable runner use on the computer's. cg-setup's tests include
//! this file too.
#![cfg(windows)]
#![allow(dead_code)]

use cg_agent::custody::Descriptor;
use cg_agent::response::wsl::{Policy as _, Setting, Value};
use cg_agent::response::wsl_policy::Registry;
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS};
use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteKeyValueW, RegDeleteTreeW, RegGetKeySecurity, RegOpenKeyExW,
    RegSetKeySecurity, RegSetKeyValueW, HKEY, HKEY_CURRENT_USER,
};

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// A key of this test's alone, removed on drop.
pub struct Own(String);

impl Own {
    pub fn new() -> Self {
        Own(format!(
            r"Software\cg-agent-test-{}",
            uuid::Uuid::now_v7().simple()
        ))
    }

    fn policy(&self) -> String {
        format!(r"{}\Policies\WSL", self.0)
    }

    fn record(&self) -> String {
        format!(r"{}\Agent\Isolation", self.0)
    }

    /// The record's list lets this test's user remove it, elevated or not.
    pub fn registry(&self) -> Registry {
        Registry::new(
            HKEY_CURRENT_USER,
            &self.policy(),
            &self.record(),
            "D:P(A;;KA;;;WD)",
        )
    }

    pub fn set(&self, setting: &Setting) {
        if setting.key {
            // With the value or, for a key without one, with one that goes.
            let registry = self.registry();
            let there = Value::number(0);
            let value = setting.value.as_ref();
            registry
                .write(Some(value.unwrap_or(&there)))
                .expect("set the policy");
            if value.is_none() {
                registry.write(None).expect("delete the value");
            }
        }
    }

    /// Write, or delete, one of the record's values by hand.
    pub fn damage(&self, name: &str, value: Option<&Value>) {
        let (key, name) = (wide(&self.record()), wide(name));
        // SAFETY: a predefined root, NUL-terminated names, and data of the
        // length passed.
        let code = unsafe {
            match value {
                Some(value) => RegSetKeyValueW(
                    HKEY_CURRENT_USER,
                    key.as_ptr(),
                    name.as_ptr(),
                    value.kind,
                    value.data.as_ptr().cast(),
                    value.data.len() as u32,
                ),
                None => RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr()),
            }
        };
        assert_eq!(code, 0, "change the record");
    }

    /// Let nobody write the policy.
    pub fn refuse_the_policy(&self) -> Secured {
        Secured::new(HKEY_CURRENT_USER, &self.policy(), "D:P(A;;KR;;;WD)")
    }

    /// Let nobody read the record.
    pub fn hide_the_record(&self) -> Secured {
        Secured::new(HKEY_CURRENT_USER, &self.record(), "D:P(A;;KW;;;WD)")
    }
}

impl Drop for Own {
    fn drop(&mut self) {
        assert!(self.0.starts_with(r"Software\cg-agent-test-"));
        let key = wide(&self.0);
        // SAFETY: a predefined root and a NUL-terminated name, this test's
        // own.
        unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, key.as_ptr()) };
    }
}

/// A key whose access list is another one until this is dropped.
pub struct Secured {
    key: HKEY,
    /// Its former descriptor, aligned as Windows reads one.
    before: Vec<u32>,
}

impl Secured {
    pub fn new(root: HKEY, path: &str, sddl: &str) -> Self {
        // READ_CONTROL and WRITE_DAC.
        const ACCESS: u32 = 0x0006_0000;
        let wide_path = wide(path);
        let mut key: HKEY = std::ptr::null_mut();
        // SAFETY: a predefined root, a NUL-terminated path, and a handle that
        // lives for the call.
        let code = unsafe { RegOpenKeyExW(root, wide_path.as_ptr(), 0, ACCESS, &mut key) };
        assert_eq!(code, ERROR_SUCCESS, "open {path}");
        let mut secured = Secured {
            key,
            before: Vec::new(),
        };
        let mut size = 0;
        loop {
            let before: PSECURITY_DESCRIPTOR = secured.before.as_mut_ptr().cast();
            // SAFETY: an open key, and a buffer of the size passed.
            let code = unsafe {
                RegGetKeySecurity(secured.key, DACL_SECURITY_INFORMATION, before, &mut size)
            };
            match code {
                ERROR_SUCCESS => break,
                ERROR_INSUFFICIENT_BUFFER => {
                    secured.before = vec![0; (size as usize).div_ceil(4)];
                }
                code => {
                    // Nothing was changed, so nothing is to be put back.
                    secured.before.clear();
                    panic!("read the access list of {path}: Win32 error {code}");
                }
            }
        }
        let descriptor = Descriptor::from_sddl(sddl).expect("a descriptor");
        assert_eq!(secured.set(descriptor.as_ptr()), 0, "secure {path}");
        secured
    }

    fn set(&self, descriptor: PSECURITY_DESCRIPTOR) -> u32 {
        // SAFETY: an open key, and a descriptor that lives for the call.
        unsafe { RegSetKeySecurity(self.key, DACL_SECURITY_INFORMATION, descriptor) }
    }
}

impl Drop for Secured {
    fn drop(&mut self) {
        if !self.before.is_empty() {
            let code = self.set(self.before.as_ptr().cast_mut().cast());
            if code != 0 {
                eprintln!("cleanup: a key's access list is not put back: Win32 error {code}");
            }
        }
        // SAFETY: the handle the open gave, closed once.
        unsafe { RegCloseKey(self.key) };
    }
}
