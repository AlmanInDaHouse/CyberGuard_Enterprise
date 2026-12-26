//! WSL's policy in Windows' registry, the agent's record of what it was, and
//! the processes that are WSL's machine (SPEC-037 Amendment 2026-12-26). When
//! each is read or written is `super::wsl`'s to decide.
//!
//! The product's two keys are named here alone, and only
//! [`Registry::of_this_host`] reaches them: a policy of 0 there ends the WSL
//! of every user of the computer at once. A test has keys of its own.

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER,
    ERROR_INVALID_SECURITY_DESCR, ERROR_KEY_DELETED, ERROR_MORE_DATA, ERROR_NO_MORE_FILES,
    ERROR_PATH_NOT_FOUND, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SUCCESS, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyExW, RegDeleteValueW, RegFlushKey, RegOpenKeyExW,
    RegQueryInfoKeyW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE,
    KEY_SET_VALUE, KEY_WOW64_64KEY, REG_OPTION_NON_VOLATILE, REG_SAM_FLAGS,
};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_HANDLE,
    SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_STATUS, SERVICE_STOPPED,
};

use super::wsl::{Policy, Record, Setting, Value};
use super::Refusal;
use crate::custody::Descriptor;
use crate::host_state;

/// Where Microsoft's policy to turn WSL off is.
const POLICY: &str = r"SOFTWARE\Policies\WSL";
/// The agent's record (point 2).
const RECORD: &str = r"SOFTWARE\CyberGuard\Agent\Isolation";
/// Who may read the record and change it: SYSTEM and the Administrators all
/// of it, since the local release and the setup need it too, and the users
/// read it. Protected, so that it inherits nothing.
pub const RECORD_SDDL: &str = "D:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)";

/// The policy's value, and what the record has of it under the same name:
/// its type and its data, when there was one.
const ALLOW_WSL: &str = "AllowWSL";
/// The record's two other values, 1 or 0. The second is written last: a
/// record without it is one that was not finished.
const KEY_EXISTED: &str = "PolicyKeyExisted";
const VALUE_EXISTED: &str = "AllowWSLExisted";

/// The name of WSL's machine, and the one of any machine that has no name of
/// its own.
const MACHINE: &str = "vmmemWSL";
const ANY_MACHINE: &str = "vmmem";
/// The first build on which every machine of WSL's package has its own name
/// (WSL 2.6.3, `WslCoreVm.cpp:59` and `:951-960`).
const OWN_NAME_SINCE: u32 = 22420;
/// The service of the WSL inside Windows, which was not read: its machine can
/// have the other name on any build.
const WSL_INSIDE_WINDOWS: &str = "LxssManager";

type Done<T = ()> = Result<T, Refusal>;

fn refused(step: &'static str) -> impl Fn(u32) -> Refusal {
    move |code| Refusal { step, code }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn check(code: u32) -> Result<(), u32> {
    match code {
        ERROR_SUCCESS => Ok(()),
        code => Err(code),
    }
}

/// `result`, where what is not there is no failure, nor is a key deleted once
/// it was open: the agent and the setup can give WSL back at the same time.
fn if_there<T>(result: Result<T, u32>) -> Result<Option<T>, u32> {
    match result {
        Ok(done) => Ok(Some(done)),
        Err(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_KEY_DELETED) => Ok(None),
        Err(code) => Err(code),
    }
}

/// An open key, closed on drop.
struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: a handle RegOpenKeyExW or RegCreateKeyExW gave, closed once.
        unsafe { RegCloseKey(self.0) };
    }
}

impl Key {
    fn value(&self, name: &str) -> Result<Option<Value>, u32> {
        let name = wide(name);
        let mut data = vec![0u8; 64];
        loop {
            let (mut kind, mut size) = (0, data.len() as u32);
            // SAFETY: an open key, a NUL-terminated name, and a buffer of the
            // size passed, all living for the call.
            let code = unsafe {
                RegQueryValueExW(
                    self.0,
                    name.as_ptr(),
                    std::ptr::null(),
                    &mut kind,
                    data.as_mut_ptr(),
                    &mut size,
                )
            };
            if code == ERROR_MORE_DATA {
                data.resize(size as usize, 0);
                continue;
            }
            return if_there(check(code).map(|()| {
                data.truncate(size as usize);
                Value { kind, data }
            }));
        }
    }

    fn set(&self, name: &str, value: &Value) -> Result<(), u32> {
        let name = wide(name);
        // SAFETY: an open key, a NUL-terminated name, and data of the length
        // passed, all living for the call.
        check(unsafe {
            RegSetValueExW(
                self.0,
                name.as_ptr(),
                0,
                value.kind,
                value.data.as_ptr(),
                value.data.len() as u32,
            )
        })
    }

    fn delete_value(&self, name: &str) -> Result<(), u32> {
        let name = wide(name);
        // SAFETY: an open key and a NUL-terminated name.
        check(unsafe { RegDeleteValueW(self.0, name.as_ptr()) })
    }

    fn is_empty(&self) -> Result<bool, u32> {
        let (mut keys, mut values) = (0, 0);
        // SAFETY: an open key, and two counts that live for the call; nothing
        // else is asked for.
        let there = if_there(check(unsafe {
            RegQueryInfoKeyW(
                self.0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null(),
                &mut keys,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut values,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        }))?;
        Ok(there.is_some() && keys == 0 && values == 0)
    }

    fn flush(&self) -> Result<(), u32> {
        // SAFETY: an open key.
        check(unsafe { RegFlushKey(self.0) })
    }
}

/// The policy and the record, each a key under one of the registry's roots.
pub struct Registry {
    root: HKEY,
    policy: String,
    record: String,
    record_sddl: String,
}

// SAFETY: `root` is one of the registry's predefined roots, a constant that
// no thread closes.
unsafe impl Send for Registry {}
// SAFETY: as above.
unsafe impl Sync for Registry {}

impl Registry {
    /// The product's: the policy WSL obeys on this computer.
    pub fn of_this_host() -> Self {
        Self::new(HKEY_LOCAL_MACHINE, POLICY, RECORD, RECORD_SDDL)
    }

    /// `root` is a predefined one, and `record_sddl` the security a record is
    /// made with.
    pub fn new(root: HKEY, policy: &str, record: &str, record_sddl: &str) -> Self {
        Registry {
            root,
            policy: policy.to_string(),
            record: record.to_string(),
            record_sddl: record_sddl.to_string(),
        }
    }

    fn open(&self, path: &str, access: REG_SAM_FLAGS) -> Result<Option<Key>, u32> {
        let path = wide(path);
        let mut key: HKEY = std::ptr::null_mut();
        // SAFETY: a predefined root, a NUL-terminated path, and a handle that
        // lives for the call.
        let code = unsafe {
            RegOpenKeyExW(
                self.root,
                path.as_ptr(),
                0,
                access | KEY_WOW64_64KEY,
                &mut key,
            )
        };
        if_there(check(code).map(|()| Key(key)))
    }

    /// Open `path`, made if it is not there, then with `security` or, with
    /// none, with what it inherits.
    fn create(
        &self,
        path: &str,
        access: REG_SAM_FLAGS,
        security: Option<&Descriptor>,
    ) -> Result<Key, u32> {
        let path = wide(path);
        let attributes = security.map(Descriptor::attributes);
        let attributes = attributes
            .as_ref()
            .map_or(std::ptr::null(), |attributes| attributes as *const _);
        let mut key: HKEY = std::ptr::null_mut();
        // SAFETY: a predefined root, a NUL-terminated path, and attributes,
        // with the descriptor they point to, and a handle that live for the
        // call.
        check(unsafe {
            RegCreateKeyExW(
                self.root,
                path.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                access | KEY_WOW64_64KEY,
                attributes,
                &mut key,
                std::ptr::null_mut(),
            )
        })?;
        Ok(Key(key))
    }

    fn delete(&self, path: &str) -> Result<(), u32> {
        let path = wide(path);
        // SAFETY: a predefined root and a NUL-terminated path.
        let code = unsafe { RegDeleteKeyExW(self.root, path.as_ptr(), KEY_WOW64_64KEY, 0) };
        if_there(check(code)).map(drop)
    }

    fn write_record(&self, former: &Setting) -> Done {
        let security = Descriptor::from_sddl(&self.record_sddl).map_err(|_| Refusal {
            step: "build the record's security",
            code: ERROR_INVALID_SECURITY_DESCR,
        })?;
        let access = KEY_QUERY_VALUE | KEY_SET_VALUE;
        let record = self
            .create(&self.record, access, Some(&security))
            .map_err(refused("make the record of WSL's policy"))?;
        let flag = |there: bool| Value::number(u32::from(there));
        let written = || {
            if let Some(value) = &former.value {
                record.set(ALLOW_WSL, value)?;
            }
            record.set(KEY_EXISTED, &flag(former.key))?;
            record.set(VALUE_EXISTED, &flag(former.value.is_some()))?;
            record.flush()
        };
        written().map_err(refused("write the record of WSL's policy"))
    }
}

impl Policy for Registry {
    fn read(&self) -> Done<Setting> {
        let refused = refused("read WSL's policy");
        let Some(key) = self.open(&self.policy, KEY_QUERY_VALUE).map_err(&refused)? else {
            return Ok(Setting {
                key: false,
                value: None,
            });
        };
        let value = key.value(ALLOW_WSL).map_err(refused)?;
        Ok(Setting { key: true, value })
    }

    fn write(&self, value: Option<&Value>) -> Done {
        let refused = refused("write WSL's policy");
        match value {
            Some(value) => self
                .create(&self.policy, KEY_SET_VALUE, None)
                .and_then(|key| key.set(ALLOW_WSL, value)),
            None => self
                .open(&self.policy, KEY_SET_VALUE)
                .and_then(|key| match key {
                    Some(key) => if_there(key.delete_value(ALLOW_WSL)).map(drop),
                    None => Ok(()),
                }),
        }
        .map_err(refused)
    }

    fn remove_empty_key(&self) -> Done {
        let refused = refused("remove the key of WSL's policy");
        let empty = match self.open(&self.policy, KEY_QUERY_VALUE).map_err(&refused)? {
            Some(key) => key.is_empty().map_err(&refused)?,
            None => false,
        };
        if empty {
            self.delete(&self.policy).map_err(refused)?;
        }
        Ok(())
    }

    fn record(&self) -> Done<Record> {
        let refused = refused("read the record of WSL's policy");
        let Some(key) = self.open(&self.record, KEY_QUERY_VALUE).map_err(&refused)? else {
            return Ok(Record::None);
        };
        let value = |name| key.value(name).map_err(&refused);
        let flag = |value: Option<Value>| match value {
            Some(value) if value == Value::number(1) => Some(true),
            Some(value) if value == Value::number(0) => Some(false),
            _ => None,
        };
        let Some(existed) = value(VALUE_EXISTED)? else {
            return Ok(Record::Unfinished);
        };
        let (key, former) = (flag(value(KEY_EXISTED)?), value(ALLOW_WSL)?);
        Ok(match (key, flag(Some(existed))) {
            // A value has its key.
            (Some(key), Some(existed)) if existed == former.is_some() && (key || !existed) => {
                Record::Of(Setting { key, value: former })
            }
            _ => Record::Damaged,
        })
    }

    fn keep(&self, former: &Setting) -> Done {
        // What the one before left would be read with this one's.
        self.forget()?;
        let written = self.write_record(former);
        if written.is_err() {
            // With no 0 after it, it records nothing.
            let _ = self.forget();
        }
        written
    }

    fn forget(&self) -> Done {
        self.delete(&self.record)
            .map_err(refused("remove the record of WSL's policy"))
    }

    fn machine_runs(&self) -> Done<bool> {
        let names = names_of_the_machine(host_state::build(), || runs(WSL_INSIDE_WINDOWS));
        let sessions = sessions_of(names).map_err(refused("list the processes"))?;
        Ok(sessions.into_iter().any(is_a_machine))
    }
}

/// The names that WSL's machine can have here (point 3). Where its own does
/// not tell it from another's, as on an older build, any machine counts.
fn names_of_the_machine(
    build: Option<u32>,
    wsl_inside_windows_runs: impl FnOnce() -> bool,
) -> &'static [&'static str] {
    let named = build.is_some_and(|build| build >= OWN_NAME_SINCE);
    if named && !wsl_inside_windows_runs() {
        &[MACHINE]
    } else {
        &[MACHINE, ANY_MACHINE]
    }
}

/// Whether a service runs, or Windows does not say; not one that is absent or
/// stopped.
fn runs(service: &str) -> bool {
    /// A handle of the service manager's, closed on drop.
    struct Handle(SC_HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: a handle the calls below gave, closed once.
            unsafe { CloseServiceHandle(self.0) };
        }
    }
    // SAFETY: this computer's manager, to connect alone.
    let manager = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        return true;
    }
    let manager = Handle(manager);
    let name = wide(service);
    // SAFETY: a live manager and a name that ends in a NUL.
    let service = unsafe { OpenServiceW(manager.0, name.as_ptr(), SERVICE_QUERY_STATUS) };
    if service.is_null() {
        // SAFETY: reads the calling thread's last error.
        return unsafe { GetLastError() } != ERROR_SERVICE_DOES_NOT_EXIST;
    }
    let service = Handle(service);
    // SAFETY: an all-zero SERVICE_STATUS is a valid one.
    let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    // SAFETY: a live service and an out-value of the size the call writes.
    let read = unsafe { QueryServiceStatus(service.0, &mut status) };
    read == 0 || status.dwCurrentState != SERVICE_STOPPED
}

/// Whether a process with one of the names, in `session`, is a machine: a
/// user's programs, which can have any name, do not run in session 0. One
/// whose session Windows does not tell counts.
fn is_a_machine(session: Option<u32>) -> bool {
    session.is_none_or(|session| session == 0)
}

/// The sessions of the processes that have one of `names`, whole, `None`
/// where Windows does not say.
fn sessions_of(names: &[&str]) -> Result<Vec<Option<u32>>, u32> {
    /// A snapshot, closed on drop.
    struct Snapshot(HANDLE);
    impl Drop for Snapshot {
        fn drop(&mut self) {
            // SAFETY: the handle the call below gave, closed once.
            unsafe { CloseHandle(self.0) };
        }
    }
    // SAFETY: reads the calling thread's last error.
    let last_error = || unsafe { GetLastError() };

    // SAFETY: a snapshot of the processes alone, for which the id is not read.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(last_error());
    }
    let snapshot = Snapshot(snapshot);
    let names: Vec<Vec<u16>> = names.iter().map(|name| wide(name)).collect();
    // SAFETY: an all-zero PROCESSENTRY32W is a valid one.
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut sessions = Vec::new();
    // SAFETY: a live snapshot, and an entry with its size, as in the loop.
    let mut more = unsafe { Process32FirstW(snapshot.0, &mut entry) };
    while more != 0 {
        if names.iter().any(|name| entry.szExeFile.starts_with(name)) {
            let mut session = 0;
            // SAFETY: an out-value that lives for the call.
            if unsafe { ProcessIdToSessionId(entry.th32ProcessID, &mut session) } != 0 {
                sessions.push(Some(session));
            } else if last_error() != ERROR_INVALID_PARAMETER {
                sessions.push(None);
            }
            // Otherwise it ended since the snapshot.
        }
        // SAFETY: as above.
        more = unsafe { Process32NextW(snapshot.0, &mut entry) };
    }
    match last_error() {
        ERROR_NO_MORE_FILES => Ok(sessions),
        code => Err(code),
    }
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;

    use super::*;

    /// The product's keys, by their names alone: nothing here opens them.
    #[test]
    fn response_ac_014_the_products_keys_are_the_ones_the_spec_names() {
        let registry = Registry::of_this_host();
        assert_eq!(registry.root, HKEY_LOCAL_MACHINE);
        assert_eq!(registry.policy, r"SOFTWARE\Policies\WSL");
        assert_eq!(registry.record, r"SOFTWARE\CyberGuard\Agent\Isolation");
        assert_eq!(
            registry.record_sddl,
            "D:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)"
        );
        assert!(Descriptor::from_sddl(RECORD_SDDL).is_ok());
    }

    /// The setup and the agent can end an isolation at the same time: a key
    /// that the other deleted under an open handle is one that is not there.
    #[test]
    fn response_ac_014_a_key_deleted_while_it_is_open_is_not_there() {
        let path = format!(r"Software\cg-agent-test-{}", uuid::Uuid::now_v7().simple());
        let own = Registry::new(HKEY_CURRENT_USER, &path, &path, "D:P(A;;KA;;;WD)");
        own.write(Some(&Value::number(0))).expect("make a key");
        let access = KEY_QUERY_VALUE | KEY_SET_VALUE;
        let open = own.open(&path, access).expect("open it").expect("a key");
        own.delete(&path).expect("delete it");
        assert_eq!(open.value(ALLOW_WSL), Ok(None));
        assert_eq!(if_there(open.delete_value(ALLOW_WSL)), Ok(None));
        assert_eq!(open.is_empty(), Ok(false), "nothing to remove");
    }

    /// Hyper-V's machines and containers are `vmmem` too: where WSL's has its
    /// own name they do not keep the host at `partial`.
    #[test]
    fn response_ac_015_another_machine_counts_only_where_wsls_has_no_name_of_its_own() {
        for (build, inside_windows, named) in [
            (Some(26_300), false, true),
            (Some(OWN_NAME_SINCE), false, true),
            (Some(26_300), true, false),
            (Some(OWN_NAME_SINCE - 1), false, false),
            (Some(20_348), false, false),
            (None, false, false),
        ] {
            let names = names_of_the_machine(build, || inside_windows);
            assert!(names.contains(&MACHINE), "{build:?}");
            assert_eq!(
                !names.contains(&ANY_MACHINE),
                named,
                "{build:?} {inside_windows}"
            );
        }
    }

    #[test]
    fn response_ac_015_a_machine_is_a_process_of_session_0() {
        assert!(is_a_machine(Some(0)));
        assert!(!is_a_machine(Some(1)));
        assert!(is_a_machine(None), "Windows does not say");
    }

    #[test]
    fn response_ac_015_a_service_runs_or_does_not() {
        assert!(runs("EventLog"));
        assert!(!runs("cg-no-such-service"));
    }

    /// A program of this test's user, by the whole of its name, and one of
    /// Windows' own in session 0.
    #[test]
    fn response_ac_015_the_processes_are_read_by_name_and_session() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("cg-not-a-machine");
        let system = std::env::var("SystemRoot").expect("SystemRoot");
        std::fs::copy(format!(r"{system}\System32\cmd.exe"), &path).expect("copy a program");
        let mut program = std::process::Command::new(&path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("start it");
        let mut own = 0;
        // SAFETY: an out-value that lives for the call.
        let read = unsafe { ProcessIdToSessionId(std::process::id(), &mut own) };
        let found = sessions_of(&["cg-not-a-machine"]);
        let part = sessions_of(&["cg-not-a-mach"]);
        program.kill().expect("end it");
        program.wait().expect("its end");
        assert_ne!(read, 0);
        assert_eq!(found, Ok(vec![Some(own)]));
        assert_eq!(part, Ok(vec![]), "a part of its name");
        // An unelevated test is not told the session of this one.
        let services = sessions_of(&["services.exe"]).expect("list the processes");
        assert!(!services.is_empty());
        assert!(services.into_iter().all(is_a_machine));
    }
}
