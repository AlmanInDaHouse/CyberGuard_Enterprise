//! Shared by the response channel's [R] tests (SPEC-037 §Acceptance
//! criteria), which isolate the host they run on: they run on a disposable
//! GitHub-hosted runner alone, behind the test-only feature `response-tests`
//! and the guard of the SCM tests, one at a time.
//!
//! Each one bounds itself. [`Isolation::allowed`] starts, before the first
//! filter, another process that removes every filter of the product's, and
//! gives WSL back, [`LIMIT`] later, whatever this one does; the test does both
//! itself when it ends, by a failed assertion too, and only then ends that
//! process.
//!
//! The other process, and the "other program" that an isolation cuts, are
//! this test executable run again with [`ROLE`] in its environment: a target
//! that includes this module has an ignored test named `helper_process`,
//! which calls [`helper_process`] and is no test.
#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cg_agent::response::filters::{PROVIDER, SUBLAYER};
use cg_agent::response::wsl::{self, Policy as _, Record, Setting, Wsl};
use cg_agent::response::wsl_policy::Registry;
use cg_agent::response::{wfp, Refusal};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{LocalFree, HANDLE};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterDeleteByKey0, FwpmFilterGetSecurityInfoByKey0,
    FwpmFreeMemory0, FwpmProviderGetSecurityInfoByKey0, FwpmSubLayerGetSecurityInfoByKey0,
    FwpmTransactionBegin0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_REGISTRY_KEY,
};
use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

use crate::scm::{refuse_unless_disposable_runner, Scm};

/// How long the host can stay isolated, whatever a test does.
pub const LIMIT: Duration = Duration::from_secs(3600);
/// How long something that must not come is waited for.
pub const SILENCE: Duration = Duration::from_secs(5);

/// An isolation cuts GitHub's runner too. It renews its hold on the job each
/// minute. When that fails it tries five times, 5 to 15 seconds apart, and
/// after the fifth it cancels the job (probe pull request #281). So the tests
/// give it its network back for longer than the longest of those waits...
const REST: Duration = Duration::from_secs(16);
/// ...each time that they have taken it for this long. The longest isolation of
/// a test, some 12 seconds, may follow: together they are shorter than the
/// five tries can be.
const WITHOUT_REST: Duration = Duration::from_secs(8);
/// How long this process's tests have isolated the host since the last rest.
/// Its first one rests too: another process's tests may have ended just now.
static SINCE_REST: Mutex<Duration> = Mutex::new(WITHOUT_REST);

/// What the executable is run again as: [`WATCHDOG`] or [`PROGRAM`].
const ROLE: &str = "CG_RESPONSE_TESTS_ROLE";
const WATCHDOG: &str = "watchdog";
const PROGRAM: &str = "program";
/// The watchdog's bound, in milliseconds.
const BOUND: &str = "CG_RESPONSE_TESTS_BOUND_MS";
/// Before each line a helper writes for its test, after what the test harness
/// writes on the same line.
const MARK: &str = "helper: ";

/// The body of a target's ignored test `helper_process`.
pub fn helper_process() {
    match std::env::var(ROLE).as_deref() {
        Ok(WATCHDOG) => watchdog(),
        Ok(PROGRAM) => program(),
        _ => {}
    }
}

/// This executable at `path`, or a copy of it, run again as `role`.
fn helper(path: &std::path::Path, role: &str) -> Command {
    let mut command = Command::new(path);
    command
        .args(["--exact", "helper_process", "--ignored", "--nocapture"])
        .env(ROLE, role)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    command
}

/// The next line a helper wrote for its test.
fn answer(output: &mut impl BufRead) -> String {
    let mut line = String::new();
    loop {
        line.clear();
        let read = output.read_line(&mut line).expect("the helper's output");
        assert_ne!(read, 0, "the helper ended");
        if let Some(at) = line.find(MARK) {
            return line[at + MARK.len()..].trim_end().to_string();
        }
    }
}

fn say(text: &str) {
    println!("{MARK}{text}");
}

/// Wait, then remove every filter and give WSL back. It is alone by then: its
/// test may be gone, and its output with it.
fn watchdog() {
    let bound = std::env::var(BOUND).ok().and_then(|ms| ms.parse().ok());
    let bound = bound.map_or(LIMIT, Duration::from_millis);
    let until = Instant::now() + bound;
    say("ready");
    std::thread::sleep(until.saturating_duration_since(Instant::now()));
    for _ in 0..30 {
        if wfp::remove().is_ok() && give_wsl_back().is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// What lets a test isolate this host, and ends what it did.
pub struct Isolation {
    watchdog: Child,
    since: Instant,
}

impl Isolation {
    /// Refuse anywhere but on a disposable runner; there, start the process
    /// that removes the filters in [`LIMIT`].
    pub fn allowed() -> Self {
        Self::bounded(LIMIT)
    }

    pub fn bounded(bound: Duration) -> Self {
        refuse_unless_disposable_runner(&Scm::open());
        rest();
        assert_eq!(wfp::read().expect("read the filters"), [], "none before");
        assert_eq!(wsl_record(), Record::None, "none before");
        let path = std::env::current_exe().expect("this executable");
        let since = Instant::now();
        let mut watchdog = helper(&path, WATCHDOG)
            .env(BOUND, bound.as_millis().to_string())
            .spawn()
            .expect("start the watchdog");
        let output = watchdog.stdout.take().expect("its output");
        let mut output = BufReader::new(output);
        assert_eq!(answer(&mut output), "ready");
        // Its output stays open while it runs.
        std::thread::spawn(move || {
            let _ = output.read_to_end(&mut Vec::new());
        });
        Isolation { watchdog, since }
    }

    /// How long ago the watchdog began to count.
    pub fn elapsed(&self) -> Duration {
        self.since.elapsed()
    }

    /// Whether the watchdog acted, and ended, within `bound` from now.
    pub fn watchdog_acted(&mut self, bound: Duration) -> bool {
        let until = Instant::now() + bound;
        while Instant::now() < until {
            if self.watchdog.try_wait().expect("the watchdog").is_some() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        false
    }
}

/// Leaves the runner its network when the tests have had it for long.
fn rest() {
    let mut isolated = SINCE_REST.lock().unwrap_or_else(|e| e.into_inner());
    if *isolated >= WITHOUT_REST {
        std::thread::sleep(REST);
        *isolated = Duration::ZERO;
    }
}

impl Drop for Isolation {
    fn drop(&mut self) {
        *SINCE_REST.lock().unwrap_or_else(|e| e.into_inner()) += self.elapsed();
        // The filters first: a failure leaves the rest to the watchdog.
        match wfp::remove().and_then(|()| give_wsl_back()) {
            Ok(()) => {
                let _ = self.watchdog.kill();
                let _ = self.watchdog.wait();
            }
            Err(refusal) => eprintln!("the isolation is left to the watchdog: {refusal}"),
        }
    }
}

/// A line of the evidence a probe pull request's log keeps.
pub fn note(what: &str, seen: impl std::fmt::Debug) {
    eprintln!("[evidence] {what}: {seen:?}");
}

// The other program.

/// Another program on this host: a copy of this executable at another path,
/// which is what a filter tells programs apart by.
pub struct OtherProgram {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    _directory: tempfile::TempDir,
}

impl OtherProgram {
    pub fn start() -> Self {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("other-program.exe");
        std::fs::copy(std::env::current_exe().expect("this executable"), &path)
            .expect("copy this executable");
        let mut child = helper(&path, PROGRAM)
            .spawn()
            .expect("start another program");
        let input = child.stdin.take().expect("its input");
        let mut output = BufReader::new(child.stdout.take().expect("its output"));
        assert_eq!(answer(&mut output), "ready");
        OtherProgram {
            child,
            input,
            output,
            _directory: directory,
        }
    }

    fn ask(&mut self, what: &str) -> String {
        writeln!(self.input, "{what}").expect("ask the other program");
        let answer = answer(&mut self.output);
        note(&format!("another program, {what}"), &answer);
        answer
    }

    /// Whether it opens a TCP connection to `to`.
    pub fn connects(&mut self, to: SocketAddr) -> bool {
        self.ask(&format!("tcp {to}")) == "yes"
    }

    /// Open a TCP connection to `to` and keep it.
    pub fn opens(&mut self, to: SocketAddr) -> bool {
        self.ask(&format!("open {to}")) == "yes"
    }

    /// Send a request to `host` over the connection it keeps; whether any
    /// byte came back.
    pub fn is_answered(&mut self, host: &str) -> bool {
        self.ask(&format!("request {host}")) == "yes"
    }

    /// Ask the resolver at `to` for a name over UDP; whether it answered.
    pub fn resolves_at(&mut self, to: SocketAddr) -> bool {
        self.ask(&format!("dns {to}")) == "yes"
    }
}

impl Drop for OtherProgram {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Whether this process opens a TCP connection to `to`.
pub fn connects(to: SocketAddr) -> bool {
    match TcpStream::connect_timeout(&to, SILENCE) {
        Ok(_) => true,
        Err(e) => {
            note(&format!("connect to {to}"), e.raw_os_error());
            false
        }
    }
}

fn resolves_at(to: SocketAddr) -> std::io::Result<bool> {
    let socket = UdpSocket::bind(if to.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })?;
    socket.set_read_timeout(Some(SILENCE))?;
    // A query for `github.com`, type A, recursion desired.
    let mut query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["github", "com"] {
        query.push(label.len() as u8);
        query.extend(label.as_bytes());
    }
    query.extend([0, 0, 1, 0, 1]);
    socket.send_to(&query, to)?;
    let mut answer = [0u8; 512];
    let (length, _) = socket.recv_from(&mut answer)?;
    Ok(length > 12 && answer[..2] == query[..2])
}

fn request(kept: &mut TcpStream, host: &str) -> std::io::Result<bool> {
    kept.set_read_timeout(Some(SILENCE))?;
    write!(kept, "HEAD / HTTP/1.1\r\nHost: {host}\r\n\r\n")?;
    let mut bytes = [0u8; 8192];
    Ok(kept.read(&mut bytes)? > 0)
}

/// The other program: it does what each line of its input asks, and answers
/// each with one line.
fn program() {
    say("ready");
    let mut kept: Option<TcpStream> = None;
    for line in std::io::stdin().lines() {
        let line = line.expect("a line of the test's");
        let (what, of) = line.split_once(' ').expect("what, and of whom");
        let address = || of.parse::<SocketAddr>().expect("an address");
        let done = match what {
            "tcp" => TcpStream::connect_timeout(&address(), SILENCE).map(|_| true),
            "open" => TcpStream::connect_timeout(&address(), SILENCE).map(|stream| {
                kept = Some(stream);
                true
            }),
            "request" => request(kept.as_mut().expect("a connection it keeps"), of),
            "dns" => resolves_at(address()),
            other => panic!("the other program does not know {other}"),
        };
        match done {
            Ok(true) => say("yes"),
            Ok(false) => say("no"),
            Err(e) => say(&format!("no: {:?} {:?}", e.kind(), e.raw_os_error())),
        }
    }
}

/// Whether `ping.exe` has an echo of `to`.
pub fn echoes(to: std::net::IpAddr) -> bool {
    let output = Command::new("ping.exe")
        .args(["-n", "1", "-w", "3000", &to.to_string()])
        .output()
        .expect("run ping");
    let text = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    note(&format!("ping {to}"), lines.get(1));
    text.contains("TTL=") || (to.is_ipv6() && output.status.success())
}

/// A listener on this host's loopback that takes connections until it is
/// dropped with its thread.
pub fn loopback(bind: &str) -> SocketAddr {
    let listener = TcpListener::bind(bind).expect("listen on loopback");
    let address = listener.local_addr().expect("its address");
    std::thread::spawn(move || for _ in listener.incoming() {});
    address
}

// The filtering platform, by hand and by Windows' own tool.

fn braced(key: u128) -> String {
    let hex = format!("{key:032x}");
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

/// Whether `netsh wfp show state` names the product's provider or sublayer:
/// Windows' own reading, beside the product's.
pub fn netsh_names_the_product() -> bool {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("state.xml");
    let output = Command::new("netsh.exe")
        .args(["wfp", "show", "state", &format!("file={}", path.display())])
        .output()
        .expect("run netsh");
    assert!(output.status.success(), "{output:?}");
    let state = std::fs::read(&path).expect("the state netsh wrote");
    let state = String::from_utf8_lossy(&state).to_lowercase();
    // Windows' own provider is always there: a state without it was not read.
    assert!(
        state.contains("microsoft corporation"),
        "a state of {} bytes",
        state.len()
    );
    [PROVIDER, SUBLAYER]
        .iter()
        .any(|key| state.contains(&braced(*key)))
}

// WSL, on this runner's own policy.

/// The policy WSL obeys on this runner.
pub fn wsl_policy() -> Setting {
    let policy = Registry::of_this_host().read().expect("read WSL's policy");
    note("WSL's policy", &policy);
    policy
}

pub fn wsl_record() -> Record {
    Registry::of_this_host().record().expect("read the record")
}

/// Whether Windows shows a machine of WSL's.
pub fn wsl_machine_runs() -> bool {
    Registry::of_this_host()
        .machine_runs()
        .expect("list the processes")
}

fn give_wsl_back() -> Result<(), Refusal> {
    Wsl::new(Arc::new(Registry::of_this_host()))
        .give_back(Instant::now() + wsl::BOUND)
        .map(drop)
}

/// The variable with the name of the WSL 2 distribution the job made.
pub const GUEST: &str = "CG_RESPONSE_TESTS_GUEST";

/// `wsl.exe` running `command` in the job's distribution, its output as text.
pub fn in_the_guest(command: &[&str]) -> Command {
    let name = std::env::var(GUEST).expect("the name of a WSL 2 distribution");
    let mut wsl = Command::new("wsl.exe");
    wsl.args(["-d", &name, "-e"])
        .args(command)
        .env("WSL_UTF8", "1");
    wsl
}

/// Whether the distribution starts, or runs, and a program in it: `false` is
/// WSL's refusal by its policy, and any other failure is the test's.
pub fn wsl_starts(when: &str) -> bool {
    let output = in_the_guest(&["true"]).output().expect("run wsl.exe");
    let text = [output.stdout, output.stderr].concat();
    let text = String::from_utf8_lossy(&text).into_owned();
    note(&format!("wsl.exe, {when}"), (output.status.code(), &text));
    let refused = text.contains("ERROR_ACCESS_DISABLED_BY_POLICY");
    assert!(output.status.success() != refused, "{when}: {text}");
    !refused
}

/// Assert that nothing of the product's is left, by both readings, nor a
/// record of WSL's policy: an undo says that it is done before it gives WSL
/// back.
pub fn assert_nothing_is_left(when: &str) {
    let until = Instant::now() + 2 * wsl::BOUND;
    while wsl_record() != Record::None && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(wsl_record(), Record::None, "{when}");
    assert_eq!(wfp::read().expect("read the filters"), [], "{when}");
    assert!(!wfp::has_remains().expect("read the provider"), "{when}");
    assert!(!netsh_names_the_product(), "{when}");
}

/// A session with the filtering engine that is not the product's code.
pub struct ByHand(HANDLE);

impl ByHand {
    pub fn open() -> Self {
        let mut handle: HANDLE = std::ptr::null_mut();
        // SAFETY: the local engine, this process's identity, a default
        // session, and a handle that lives for the call.
        let code = unsafe {
            FwpmEngineOpen0(
                std::ptr::null(),
                RPC_C_AUTHN_WINNT,
                std::ptr::null(),
                std::ptr::null(),
                &mut handle,
            )
        };
        assert_eq!(code, 0, "open the filtering engine: {code:#x}");
        ByHand(handle)
    }

    /// Delete the one filter `key`, as an administrator can.
    pub fn delete(&self, key: u128) {
        // SAFETY: an open session and a key.
        let code = unsafe { FwpmFilterDeleteByKey0(self.0, &GUID::from_u128(key)) };
        assert_eq!(code, 0, "delete a filter: {code:#x}");
    }

    /// The access lists, in SDDL, of the product's provider and sublayer and
    /// of the `filters`.
    pub fn access_lists(&self, filters: &[u128]) -> Vec<String> {
        let objects = [(PROVIDER, "provider"), (SUBLAYER, "sublayer")];
        let filters = filters.iter().map(|key| (*key, "filter"));
        objects
            .into_iter()
            .chain(filters)
            .map(|(key, what)| {
                let read = match what {
                    "provider" => FwpmProviderGetSecurityInfoByKey0,
                    "sublayer" => FwpmSubLayerGetSecurityInfoByKey0,
                    _ => FwpmFilterGetSecurityInfoByKey0,
                };
                let mut security: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
                let (mut owner, mut group) = (std::ptr::null_mut(), std::ptr::null_mut());
                let (mut dacl, mut sacl) = (std::ptr::null_mut(), std::ptr::null_mut());
                // SAFETY: an open session, a key, and out-values that live for
                // the call; the descriptor is freed below.
                let code = unsafe {
                    read(
                        self.0,
                        &GUID::from_u128(key),
                        DACL_SECURITY_INFORMATION,
                        &mut owner,
                        &mut group,
                        &mut dacl,
                        &mut sacl,
                        &mut security,
                    )
                };
                assert_eq!(code, 0, "read the security of a {what}: {code:#x}");
                let sddl = sddl_of(security);
                // SAFETY: memory the platform returned, freed once.
                unsafe { FwpmFreeMemory0((&raw mut security).cast()) };
                sddl
            })
            .collect()
    }

    /// Hold the engine's one read-write transaction until this session is
    /// dropped: no other begins.
    pub fn hold_a_transaction(&self) {
        // SAFETY: an open session with no transaction.
        let code = unsafe { FwpmTransactionBegin0(self.0, 0) };
        assert_eq!(code, 0, "begin a transaction: {code:#x}");
    }
}

/// The access list, in SDDL, of the record of WSL's policy.
pub fn record_access_list() -> String {
    let path: Vec<u16> = r"MACHINE\SOFTWARE\CyberGuard\Agent\Isolation"
        .encode_utf16()
        .chain([0])
        .collect();
    let mut security: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: a NUL-terminated path, and a pointer that lives for the call,
    // which sets it to memory freed below; nothing else is asked for.
    let code = unsafe {
        GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_REGISTRY_KEY,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut security,
        )
    };
    assert_eq!(code, 0, "read the security of the record");
    let sddl = sddl_of(security);
    // SAFETY: memory the call returned, freed once.
    unsafe { LocalFree(security) };
    note("the access list of the record", &sddl);
    // As the filters' lists: Windows' mark of a list it keeps.
    sddl.replacen("D:PAI(", "D:P(", 1)
}

/// `security`'s access list in SDDL.
fn sddl_of(security: PSECURITY_DESCRIPTOR) -> String {
    let mut text = std::ptr::null_mut();
    // SAFETY: a live descriptor, and a pointer the call sets to a
    // NUL-terminated string LocalFree frees.
    unsafe {
        let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
            security,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            std::ptr::null_mut(),
        );
        assert_ne!(ok, 0, "write an access list as SDDL");
        let length = (0..).take_while(|&at| *text.add(at) != 0).count();
        let sddl = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        sddl
    }
}

impl Drop for ByHand {
    fn drop(&mut self) {
        // SAFETY: the session's handle, closed once; Windows aborts its
        // transaction.
        unsafe { FwpmEngineClose0(self.0) };
    }
}
