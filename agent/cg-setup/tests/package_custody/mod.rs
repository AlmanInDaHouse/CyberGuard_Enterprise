//! The real `cg-setup custody` against the host (SPEC-024 Amendment
//! 2026-12-03, *Tests*, `package-ci`'s `host` job): run as the runner's
//! Administrator from an inputs' directory this test creates closed, with
//! the standard local account the test creates and removes:
//! - that account's planted `<P>`, preflight's 27, `aside`, then preflight
//!   past 27 with `<P>` Administrators';
//! - a `<P>` of Administrators' that the runner's Administrator opened to
//!   that account, preflight's 27, `in-place`, then preflight past 27;
//! - a legacy directory moved by `in-place`;
//! - a plan refused after that account changed what it controls;
//! - another process holding `<P>` for deletion;
//! - the verb run from a directory that account can change;
//! - the token's privileges.
//!
//! These tests share the host guard of `package_setup_host`: they fail
//! without acting outside a GitHub-hosted runner, and `Host` removes `<P>` on
//! every exit path; `Inputs` removes the inputs' directory, and with it what
//! the verb moved there.

use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, LUID};

use super::{
    assert_security, exists, owner_and_dacl, run_as, run_program, token_without_privileges, Host,
    Run, Token,
};
use crate::fixtures::{bootstrap_text, certificate};
use crate::package_host::{as_token, TestUser};

/// What the runbook gives the inputs' directory, and the verb gives what it
/// creates: owner Administrators, a protected DACL for SYSTEM and
/// Administrators.
const CLOSED: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// An inputs' directory at the system drive's root, created new with
/// `sddl`, holding a copy of the `cg-setup.exe` under test; removed on drop.
struct Inputs {
    directory: PathBuf,
    exe: PathBuf,
}

impl Inputs {
    fn new(sddl: &str) -> Self {
        let program_data = cg_agent::custody::program_data().expect("%ProgramData%");
        let root = program_data.parent().expect("the system drive's root");
        let name = format!("cg-custody-inputs-{}", uuid::Uuid::now_v7().simple());
        let directory = root.join(name);
        cg_agent::custody::create_new_directory(&directory, sddl).expect("the inputs' directory");
        let inputs = Inputs {
            exe: directory.join("cg-setup.exe"),
            directory,
        };
        std::fs::copy(super::EXE, &inputs.exe).expect("the verb's own file");
        inputs
    }
}

impl Drop for Inputs {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.directory) {
            eprintln!("remove {}: {error}", self.directory.display());
        }
    }
}

fn custody(token: &Token, inputs: &Inputs, arguments: &[&str]) -> Run {
    let mut all = vec!["custody"];
    all.extend_from_slice(arguments);
    run_program(token, &inputs.exe, &all)
}

fn plan_of(run: &Run) -> String {
    run.stdout
        .lines()
        .find_map(|line| line.strip_prefix("plan "))
        .unwrap_or_else(|| panic!("a plan in {run:?}"))
        .to_string()
}

/// The account creates `path`, a directory, as an ordinary user can in
/// `%ProgramData%`.
fn plant(user: &TestUser, path: &Path) {
    let path = path.to_path_buf();
    as_token(&user.token, move || std::fs::create_dir(&path)).expect("the account plants it");
}

/// Preflight with an operator's bootstrap file and anchor.
fn preflight(token: &Token) -> Run {
    let operator = tempfile::tempdir().expect("the operator's directory");
    let certificate = certificate("host.example.test");
    let anchor = operator.path().join("server-ca.pem");
    std::fs::write(&anchor, &certificate.pem).expect("the anchor's source");
    let bootstrap = operator.path().join("bootstrap.toml");
    cg_agent::custody::create_new_file(
        &bootstrap,
        "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)",
        bootstrap_text(
            anchor.to_str().expect("a Unicode path"),
            &[&certificate.fingerprint],
        )
        .as_bytes(),
    )
    .expect("the bootstrap file");
    let argument = format!("--bootstrap={}", bootstrap.display());
    run_as(token, &["preflight", &argument])
}

/// An owner neither SYSTEM nor Administrators.
fn assert_not_administrators(path: &Path) {
    let sddl = owner_and_dacl(path);
    assert!(
        !sddl.starts_with("O:BA") && !sddl.starts_with("O:SYD"),
        "{}: the account's: {sddl}",
        path.display()
    );
}

/// The account's planted `<P>` is preflight's 27; `aside` moves it whole into
/// a directory of its own in the inputs' directory and creates `<P>` new,
/// Administrators'; preflight then goes past 27.
#[test]
fn package_setup_host_custody_aside_moves_a_planted_product_root() {
    let host = Host::take();
    let user = TestUser::create();
    let token = token_without_privileges();
    plant(&user, &host.paths.product_root);
    let planted = host.paths.product_root.join("planted.txt");
    as_token(&user.token, move || {
        std::fs::write(&planted, b"the account's")
    })
    .expect("planted");
    let run = preflight(&token);
    assert_eq!(run.code, 27, "preflight refuses the planted <P>: {run:?}");

    let inputs = Inputs::new(CLOSED);
    let show = custody(&token, &inputs, &[]);
    assert_eq!(show.code, 0, "show: {show:?}");
    assert!(show.stdout.lines().any(|l| l == "mode aside"), "{show:?}");
    let dry = custody(&token, &inputs, &["--mode=aside"]);
    assert_eq!(dry.code, 0, "the dry run: {dry:?}");
    assert!(dry.stdout.lines().any(|l| l == "service absent"), "{dry:?}");
    let plan = format!("--plan={}", plan_of(&dry));
    let acted = custody(&token, &inputs, &["--mode=aside", &plan]);
    assert_eq!(acted.code, 0, "aside: {acted:?}");
    let lines: Vec<&str> = acted.stdout.lines().collect();
    assert_eq!(lines.len(), 4, "{acted:?}");
    assert!(lines[0].starts_with("made directory path="), "{acted:?}");
    assert!(
        lines[1].starts_with("made move product-root path="),
        "{acted:?}"
    );
    assert!(
        lines[2].starts_with("made create product-root path="),
        "{acted:?}"
    );
    assert!(lines[3].starts_with("privileges "), "{acted:?}");

    assert_security(&host.paths.product_root);
    let own = inputs.directory.join("custody-1");
    assert_security(&own);
    let moved = own.join("CyberGuard");
    assert!(exists(&moved), "moved whole");
    assert_not_administrators(&moved);
    assert_eq!(
        std::fs::read(moved.join("planted.txt")).expect("what it held moved with it"),
        b"the account's"
    );
    assert_eq!(
        std::fs::read_dir(&host.paths.product_root)
            .expect("the new <P>")
            .count(),
        0,
        "the new <P> is empty"
    );

    let run = preflight(&token);
    assert_eq!(run.code, 0, "preflight past 27: {run:?}");
    let run = run_as(&token, &["reverse"]);
    assert_eq!(run.code, 0, "reverse: {run:?}");
}

/// `<P>` as the runner's Administrator opens it to ordinary users: theirs to
/// write in.
const OPENED: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)";

/// A legacy directory's DACL, as the migration restricts it: SYSTEM alone.
const SYSTEM_ALONE: &str = "D:P(A;OICI;FA;;;SY)";

/// Write `sddl`'s DACL to `path` as the runner's Administrator: whether it
/// was written.
fn try_set_dacl(path: &Path, sddl: &str) -> bool {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        SetFileSecurityW, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    let text = super::wide(std::ffi::OsStr::new(sddl));
    let name = super::wide(path.as_os_str());
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: NUL-terminated texts; the descriptor is freed below.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        ) == 0
        {
            return false;
        }
        let written = SetFileSecurityW(name.as_ptr(), DACL_SECURITY_INFORMATION, descriptor) != 0;
        LocalFree(descriptor.cast());
        written
    }
}

/// Write `sddl`'s DACL to `path` as the runner's Administrator.
fn set_dacl(path: &Path, sddl: &str) {
    assert!(
        try_set_dacl(path, sddl),
        "set the DACL of {}: Win32 error {}",
        path.display(),
        // SAFETY: no call between.
        unsafe { GetLastError() }
    );
}

/// A `<P>` of Administrators' that the runner's Administrator opened to the
/// account, which put a file in it, is preflight's 27; `in-place`'s first
/// plan closes `<P>` through its handle, the file keeping its owner, and its
/// second moves the file into a directory of its own; preflight then goes
/// past 27.
#[test]
fn package_setup_host_custody_in_place_closes_an_opened_product_root() {
    let host = Host::take();
    let user = TestUser::create();
    let token = token_without_privileges();
    cg_agent::custody::create_new_directory(&host.paths.product_root, OPENED).expect("<P>, opened");
    let planted = host.paths.product_root.join("planted.txt");
    let path = planted.clone();
    as_token(&user.token, move || std::fs::write(&path, b"the account's"))
        .expect("the account writes in it");
    let run = preflight(&token);
    assert_eq!(run.code, 27, "preflight refuses the opened <P>: {run:?}");

    let inputs = Inputs::new(CLOSED);
    let show = custody(&token, &inputs, &[]);
    assert_eq!(show.code, 0, "show: {show:?}");
    assert!(
        show.stdout.lines().any(|l| l == "mode in-place"),
        "{show:?}"
    );
    let dry = custody(&token, &inputs, &["--mode=in-place"]);
    assert_eq!(dry.code, 0, "the first dry run: {dry:?}");
    assert!(
        dry.stdout
            .lines()
            .any(|l| l.starts_with("act close product-root path=")),
        "{dry:?}"
    );
    assert!(
        !dry.stdout.contains("act move "),
        "the close alone: {dry:?}"
    );
    let plan = format!("--plan={}", plan_of(&dry));
    let acted = custody(&token, &inputs, &["--mode=in-place", &plan]);
    assert_eq!(acted.code, 0, "the close: {acted:?}");
    let lines: Vec<&str> = acted.stdout.lines().collect();
    assert_eq!(lines.len(), 2, "{acted:?}");
    assert!(
        lines[0].starts_with("made close product-root path="),
        "{acted:?}"
    );
    assert!(lines[1].starts_with("privileges "), "{acted:?}");
    assert_security(&host.paths.product_root);
    assert_not_administrators(&planted);

    let dry = custody(&token, &inputs, &["--mode=in-place"]);
    assert_eq!(dry.code, 0, "the second dry run: {dry:?}");
    assert!(
        dry.stdout
            .lines()
            .any(|l| l.starts_with("act move product-root ") && l.contains("name=[planted.txt]")),
        "{dry:?}"
    );
    let plan = format!("--plan={}", plan_of(&dry));
    let acted = custody(&token, &inputs, &["--mode=in-place", &plan]);
    assert_eq!(acted.code, 0, "the moves: {acted:?}");
    let lines: Vec<&str> = acted.stdout.lines().collect();
    assert_eq!(lines.len(), 3, "{acted:?}");
    assert!(lines[0].starts_with("made directory path="), "{acted:?}");
    assert!(
        lines[1].starts_with("made move product-root ") && lines[1].contains("name=[planted.txt]"),
        "{acted:?}"
    );
    assert!(lines[2].starts_with("privileges "), "{acted:?}");
    let own = inputs.directory.join("custody-1");
    assert_security(&own);
    let moved = own.join("1");
    assert_eq!(
        std::fs::read(&moved).expect("moved"),
        b"the account's",
        "moved unchanged"
    );
    assert_not_administrators(&moved);
    assert!(!exists(&planted), "moved out");
    assert_security(&host.paths.product_root);

    let run = preflight(&token);
    assert_eq!(run.code, 0, "preflight past 27: {run:?}");
    let run = run_as(&token, &["reverse"]);
    assert_eq!(run.code, 0, "reverse: {run:?}");
}

/// The legacy directory, where it is, opened to Administrators again on
/// drop, so that `Inputs` and `Host` can remove it.
struct Reopened([PathBuf; 2]);

impl Drop for Reopened {
    fn drop(&mut self) {
        for path in &self.0 {
            if exists(path) && !try_set_dacl(path, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)") {
                eprintln!("reopen {}", path.display());
            }
        }
    }
}

/// A legacy directory closed to Administrators in a closed `<P>` is
/// preflight's 28; `in-place` moves it whole, its security unchanged, naming
/// it as a directory that may hold an identity; preflight then goes past 28.
#[test]
fn package_setup_host_custody_in_place_moves_a_legacy_directory() {
    let host = Host::take();
    let token = token_without_privileges();
    let inputs = Inputs::new(CLOSED);
    let legacy = host.paths.product_root.join("agent.legacy");
    let moved = inputs.directory.join("custody-1").join("1");
    // Dropped before `inputs` and `host`, so that each can remove what it
    // holds on every exit path.
    let _reopened = Reopened([legacy.clone(), moved.clone()]);
    cg_agent::custody::create_new_directory(&host.paths.product_root, CLOSED).expect("<P>");
    cg_agent::custody::create_new_directory(&legacy, CLOSED).expect("agent.legacy");
    cg_agent::custody::create_new_file(
        &legacy.join("key.dat"),
        "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)",
        b"sealed",
    )
    .expect("a file in it");
    set_dacl(&legacy, SYSTEM_ALONE);
    let run = preflight(&token);
    assert_eq!(run.code, 28, "preflight reads a migration: {run:?}");

    let dry = custody(&token, &inputs, &["--mode=in-place"]);
    assert_eq!(dry.code, 0, "the dry run: {dry:?}");
    for start in ["may-hold-identity product-root ", "act move product-root "] {
        assert!(
            dry.stdout
                .lines()
                .any(|l| l.starts_with(start) && l.contains("name=[agent.legacy]")),
            "{start}: {dry:?}"
        );
    }
    let plan = format!("--plan={}", plan_of(&dry));
    let acted = custody(&token, &inputs, &["--mode=in-place", &plan]);
    assert_eq!(acted.code, 0, "in-place: {acted:?}");
    let lines: Vec<&str> = acted.stdout.lines().collect();
    assert_eq!(lines.len(), 3, "{acted:?}");
    assert!(lines[0].starts_with("made directory path="), "{acted:?}");
    assert!(
        lines[1].starts_with("made move product-root ") && lines[1].contains("name=[agent.legacy]"),
        "{acted:?}"
    );
    assert!(!exists(&legacy), "moved out");
    let sddl = owner_and_dacl(&moved);
    assert!(
        sddl.starts_with("O:BAD:P")
            && sddl.ends_with("(A;OICI;FA;;;SY)")
            && sddl.matches('(').count() == 1,
        "its security unchanged: {sddl}"
    );
    set_dacl(&moved, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    assert_eq!(
        std::fs::read(moved.join("key.dat")).expect("what it held"),
        b"sealed"
    );

    let run = preflight(&token);
    assert_eq!(run.code, 0, "preflight past 28: {run:?}");
    let run = run_as(&token, &["reverse"]);
    assert_eq!(run.code, 0, "reverse: {run:?}");
}

/// A plan refused (48) after the account changed what it controls: nothing
/// moved.
#[test]
fn package_setup_host_custody_refuses_a_plan_the_account_changed() {
    let host = Host::take();
    let user = TestUser::create();
    let token = token_without_privileges();
    plant(&user, &host.paths.product_root);
    let inputs = Inputs::new(CLOSED);
    let dry = custody(&token, &inputs, &["--mode=aside"]);
    assert_eq!(dry.code, 0, "the dry run: {dry:?}");
    let plan = format!("--plan={}", plan_of(&dry));

    let later = host.paths.product_root.join("later.txt");
    as_token(&user.token, move || std::fs::write(&later, b"x")).expect("the account writes");
    let acted = custody(&token, &inputs, &["--mode=aside", &plan]);
    assert_eq!(acted.code, 48, "a changed plan: {acted:?}");
    assert!(acted.stderr.contains("differs"), "{acted:?}");
    assert!(
        !acted.stdout.contains("plan "),
        "no plan printed: {acted:?}"
    );
    assert_not_administrators(&host.paths.product_root);
    assert!(!exists(&inputs.directory.join("custody-1")), "nothing made");
}

/// A handle open on `path` for deletion, sharing everything, as another
/// process would hold it; closed on drop.
struct HeldForDeletion(HANDLE);

impl HeldForDeletion {
    fn open(path: &Path) -> Self {
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        };
        let name = super::wide(path.as_os_str());
        // SAFETY: a NUL-terminated path; the handle is closed on drop.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                DELETE | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
        assert!(
            handle as isize != -1,
            "open {} for deletion: Win32 error {}",
            path.display(),
            // SAFETY: no call between.
            unsafe { GetLastError() }
        );
        HeldForDeletion(handle)
    }
}

impl Drop for HeldForDeletion {
    fn drop(&mut self) {
        // SAFETY: a handle this value owns, closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// Another process holding `<P>` for deletion: the dry run and the act are
/// refused (48) as in use, nothing moved.
#[test]
fn package_setup_host_custody_refuses_a_product_root_held_for_deletion() {
    let host = Host::take();
    let user = TestUser::create();
    let token = token_without_privileges();
    plant(&user, &host.paths.product_root);
    let inputs = Inputs::new(CLOSED);
    let dry = custody(&token, &inputs, &["--mode=aside"]);
    assert_eq!(dry.code, 0, "the dry run: {dry:?}");
    let plan = format!("--plan={}", plan_of(&dry));

    let held = HeldForDeletion::open(&host.paths.product_root);
    let dry = custody(&token, &inputs, &["--mode=aside"]);
    assert_eq!(dry.code, 48, "the dry run: {dry:?}");
    assert!(dry.stderr.contains("in use"), "{dry:?}");
    let acted = custody(&token, &inputs, &["--mode=aside", &plan]);
    assert_eq!(acted.code, 48, "the act: {acted:?}");
    assert!(acted.stderr.contains("in use"), "{acted:?}");
    drop(held);
    assert_not_administrators(&host.paths.product_root);
    assert!(!exists(&inputs.directory.join("custody-1")), "nothing made");
}

/// The verb run from a directory the account can change is refused (48):
/// its inputs' directory is not closed.
#[test]
fn package_setup_host_custody_refuses_inputs_the_account_can_change() {
    let host = Host::take();
    let token = token_without_privileges();
    let inputs = Inputs::new("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)");
    for arguments in [&[][..], &["--mode=aside"][..]] {
        let run = custody(&token, &inputs, arguments);
        assert_eq!(run.code, 48, "{arguments:?}: {run:?}");
        assert!(run.stderr.contains("is not closed"), "{run:?}");
    }
    assert!(!exists(&host.paths.product_root));
}

/// This process's primary token, restricted by nothing, with
/// `SeBackupPrivilege` enabled.
fn token_with_backup_enabled() -> Token {
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, CreateRestrictedToken, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES,
        SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE,
        TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut process: HANDLE = std::ptr::null_mut();
    // SAFETY: the current process's pseudo-handle and an out-value.
    assert_ne!(
        unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_PRIVILEGES,
                &mut process,
            )
        },
        0,
        "OpenProcessToken"
    );
    let process = Token(process);
    let mut copy: HANDLE = std::ptr::null_mut();
    // SAFETY: a primary token opened for duplication; nothing restricted.
    assert_ne!(
        unsafe {
            CreateRestrictedToken(
                process.0,
                0,
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                &mut copy,
            )
        },
        0,
        "CreateRestrictedToken"
    );
    let token = Token(copy);
    let name = super::wide(std::ffi::OsStr::new("SeBackupPrivilege"));
    let mut luid = LUID {
        LowPart: 0,
        HighPart: 0,
    };
    // SAFETY: a NUL-terminated name and an out-value.
    assert_ne!(
        unsafe { LookupPrivilegeValueW(std::ptr::null(), name.as_ptr(), &mut luid) },
        0
    );
    let privileges = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    // SAFETY: a token opened with TOKEN_ADJUST_PRIVILEGES and one entry.
    let adjusted = unsafe {
        AdjustTokenPrivileges(
            token.0,
            0,
            &privileges,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    // SAFETY: read right after the call.
    let error = unsafe { GetLastError() };
    assert!(
        adjusted != 0 && error == 0,
        "enable SeBackupPrivilege: Win32 error {error}"
    );
    token
}

/// The token's privileges: none enabled is the last line's `absent` or
/// `disabled`; the backup privilege enabled is refused (48).
#[test]
fn package_setup_host_custody_the_tokens_privileges() {
    let host = Host::take();
    let inputs = Inputs::new(CLOSED);
    let run = custody(&token_without_privileges(), &inputs, &[]);
    assert_eq!(run.code, 0, "show: {run:?}");
    assert_eq!(
        run.stdout.lines().last(),
        Some("privileges backup=absent restore=absent take-ownership=absent security=absent"),
        "{run:?}"
    );
    let run = custody(&token_with_backup_enabled(), &inputs, &[]);
    assert_eq!(run.code, 48, "an enabled privilege: {run:?}");
    assert!(run.stderr.contains("backup privilege enabled"), "{run:?}");
    assert!(!exists(&host.paths.product_root));
}
