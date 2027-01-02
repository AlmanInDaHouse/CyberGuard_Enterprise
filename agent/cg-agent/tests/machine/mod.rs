//! A real system, with systemd, a journal and a package manager, which the tests of the agent's
//! package use up (SPEC-043, the [M] criteria). The package is installed on it, configured and
//! enrolled by the operator's own commands, and runs under its unit. The CyberGuard that it talks to
//! is the test server of the agent's other tests, on this system's loopback.
//!
//! `CG_TEST_DEB` is a package built from a commit, and `CG_TEST_DEB_NEXT` one of a release, which
//! is later. Nothing here acts before [`guard`] has said that it may.
#![allow(dead_code)]

pub mod guard;
pub mod people;
pub mod second;

use std::io::Write as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::time::{Duration, Instant};

use serde_json::Value;
use tempfile::TempDir;

use crate::common::{self, TlsEnrollMock, TlsMockMode, TlsMockServer, TlsTestPki, TEST_AGENT_ID};

pub const PACKAGE: &str = "cyberguard-agent";
pub const UNIT: &str = "cg-agent.service";
pub const ACCOUNT: &str = "cg-agent";
pub const CONFIGURATION: &str = "/etc/cyberguard";
pub const STATE: &str = "/var/lib/cg-agent";

/// What a start, a stop or a heartbeat may take.
pub const SOON: Duration = Duration::from_secs(30);

/// How a command ended, and what it wrote.
#[derive(Debug)]
pub struct Said {
    pub code: Option<i32>,
    pub out: String,
    pub err: String,
}

impl Said {
    /// Its standard output, when it ended well.
    #[track_caller]
    pub fn ok(self) -> String {
        assert_eq!(self.code, Some(0), "{self:?}");
        self.out
    }
}

/// What any command may take, the installation of packages among them. One that does not end would
/// hold the whole run.
const COMMAND_BOUND: Duration = Duration::from_secs(10 * 60);

/// Run a command to its end, with `input` on its standard input. Past [`COMMAND_BOUND`] it is ended
/// by force with whatever it started, and then has no code.
#[track_caller]
pub fn run_with(command: &mut Command, input: &str) -> Said {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap_or_else(|e| panic!("{command:?} does not run: {e}"));
    let mut stdin = child.stdin.take().expect("its input");
    // One that ends early may close its input before it is written.
    let _ = stdin.write_all(input.as_bytes());
    drop(stdin);
    let (ended, end) = channel::<()>();
    let group = format!("-{}", child.id());
    let watch = std::thread::spawn(move || {
        if end.recv_timeout(COMMAND_BOUND) == Err(RecvTimeoutError::Timeout) {
            let _ = Command::new("kill").args(["-KILL", "--", &group]).status();
        }
    });
    let output = child.wait_with_output().expect("its end");
    drop(ended);
    watch.join().expect("the watch ends");
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim_end().to_string();
    Said {
        code: output.status.code(),
        out: text(&output.stdout),
        err: text(&output.stderr),
    }
}

/// Run a program with its arguments.
#[track_caller]
pub fn run(words: &[&str]) -> Said {
    run_with(Command::new(words[0]).args(&words[1..]), "")
}

/// Run lines of a shell, which stop at the first that fails.
#[track_caller]
pub fn shell(lines: &str) -> Said {
    run(&["bash", "-euo", "pipefail", "-c", lines])
}

/// Install packages of the system, at their last version.
#[track_caller]
pub fn add(packages: &[&str]) {
    apt(&["update"]).ok();
    apt(&[&["install", "--no-install-recommends"], packages].concat()).ok();
}

/// `apt-get`, as an operator would use `apt`, but for the questions.
#[track_caller]
pub fn apt(words: &[&str]) -> Said {
    let mut command = Command::new("apt-get");
    command
        // What the system may be doing with its packages by itself is waited for, and a file of its
        // configuration that somebody has changed stays as it is.
        .args(["-y", "-o", "DPkg::Lock::Timeout=300"])
        .args(["-o", "Dpkg::Options::=--force-confold"])
        .args(words)
        .env("DEBIAN_FRONTEND", "noninteractive")
        // It restarts services by itself after an installation, where the system has it.
        .env("NEEDRESTART_SUSPEND", "1");
    run_with(&mut command, "")
}

/// The package of `variable`.
pub fn package(variable: &str) -> String {
    let path = std::env::var(variable).unwrap_or_else(|_| panic!("{variable} names no package"));
    assert!(Path::new(&path).is_file(), "{variable}: no file {path}");
    path
}

/// One field of a package's file.
#[track_caller]
pub fn field(package: &str, name: &str) -> String {
    run(&["dpkg-deb", "--field", package, name]).ok()
}

/// What systemd says of the agent's unit.
#[track_caller]
pub fn show(property: &str) -> String {
    run(&["systemctl", "show", UNIT, "--value", "--property", property]).ok()
}

/// A number of the same.
#[track_caller]
pub fn measured(property: &str) -> u64 {
    let text = show(property);
    text.parse()
        .unwrap_or_else(|_| panic!("{property} is {text:?}"))
}

/// The processes of the agent's account, a line each.
pub fn processes() -> Vec<String> {
    let said = run(&["ps", "-u", ACCOUNT, "-o", "pid=,args="]);
    said.out.lines().map(String::from).collect()
}

/// Whether the package manager knows the package, its files or its configuration.
fn is_known() -> bool {
    run(&["dpkg-query", "--show", PACKAGE]).code == Some(0)
}

/// Leave no package, no file of its own and no account.
fn clean() {
    if is_known() {
        apt(&["purge", PACKAGE]);
    }
    let _ = run(&["systemctl", "stop", UNIT]);
    for path in [
        "/etc/systemd/system/cg-agent.service.d",
        "/run/systemd/system/cg-agent.service.d",
        CONFIGURATION,
        STATE,
    ] {
        let _ = std::fs::remove_dir_all(path);
    }
    let _ = run(&["systemctl", "daemon-reload"]);
    let _ = run(&["systemctl", "reset-failed", UNIT]);
    let _ = run(&["userdel", ACCOUNT]);
}

/// The system, for one test.
pub struct Machine {
    pub pki: TlsTestPki,
    pub enroll: TlsEnrollMock,
    pub server: TlsMockServer,
    /// The enrollment token. It is made as the test runs, so that no source, no executable and no
    /// log has it: where one of them is, a search for it would find them.
    pub token: String,
    /// The accounts that were here before the test's people, but for root.
    pub others: Vec<String>,
    work: TempDir,
    /// The journal's last line before the test.
    since: String,
}

impl Machine {
    /// This system with nothing of the agent's, and a CyberGuard for it.
    pub async fn take() -> Self {
        if let Some(refusal) = guard::Facts::here().refusal() {
            panic!("{refusal}");
        }
        clean();
        let pki = common::generate_test_pki(TEST_AGENT_ID);
        let enroll = TlsEnrollMock::start(&pki, TlsMockMode::Normal).await;
        let server = TlsMockServer::start_for_enrolled(&pki, &enroll, 0, None).await;
        Machine {
            pki,
            enroll,
            server,
            token: format!("zz-{}", uuid::Uuid::now_v7()),
            others: others(),
            work: tempfile::tempdir().expect("a folder"),
            since: last_cursor(),
        }
    }

    /// This system with the agent installed, configured, enrolled and running, by the four commands
    /// of §Operational §2, and its first heartbeat.
    pub async fn running() -> Self {
        let machine = Self::take().await;
        machine.install();
        machine.configure();
        machine.enroll(&machine.token).ok();
        machine.starts().await;
        machine
    }

    /// A folder of the test's.
    pub fn work(&self) -> &Path {
        self.work.path()
    }

    /// `sudo apt install ./cyberguard-agent_<version>_amd64.deb`.
    #[track_caller]
    pub fn install(&self) {
        apt(&["install", &package("CG_TEST_DEB")]).ok();
    }

    /// The package's example of `agent.toml`, with this test's CyberGuard in it.
    fn toml(&self) -> String {
        let anchor = pem::parse(&self.pki.trust_anchor_pem).expect("a certificate");
        let fingerprint = cg_agent::service::anchor::fingerprint(anchor.contents());
        let mut text = std::fs::read_to_string("/usr/share/cyberguard-agent/agent.toml")
            .expect("the package's example");
        for (example, own) in [
            ("https://cyberguard.example.org:8444", &self.enroll.base_url),
            ("https://cyberguard.example.org:8443", &self.server.base_url),
            ("sha256:<64 hexadecimal digits>", &fingerprint),
        ] {
            assert_eq!(text.matches(example).count(), 1, "{example} in {text}");
            text = text.replace(example, own);
        }
        text
    }

    /// `sudo install -m 0644 agent.toml server-ca.pem /etc/cyberguard/`.
    #[track_caller]
    pub fn configure(&self) {
        let (toml, anchor) = (
            self.work().join("agent.toml"),
            self.work().join("server-ca.pem"),
        );
        std::fs::write(&toml, self.toml()).expect("agent.toml");
        std::fs::write(&anchor, &self.pki.trust_anchor_pem).expect("server-ca.pem");
        let (toml, anchor) = (toml.display().to_string(), anchor.display().to_string());
        run(&["install", "-m", "0644", &toml, &anchor, CONFIGURATION]).ok();
    }

    /// The line of §Operational §2, with `token` typed and its end given back.
    #[track_caller]
    pub fn enroll(&self, token: &str) -> Said {
        let line = "read -rsp 'Enrollment token: ' T; \
                    printf '%s' \"$T\" | sudo -u cg-agent cg-agent --enroll; \
                    code=$?; unset T; exit $code";
        run_with(
            Command::new("bash").args(["-c", line]),
            &format!("{token}\n"),
        )
    }

    /// `sudo systemctl enable --now cg-agent`.
    #[track_caller]
    pub fn start(&self) -> Said {
        run(&["systemctl", "enable", "--now", "cg-agent"])
    }

    /// The same, and its first heartbeat.
    pub async fn starts(&self) {
        self.reports_after(|| self.start().ok()).await;
    }

    /// Do `action`, after which the last that is heard of the agent is that it is there.
    pub async fn reports_after<T>(&self, action: impl FnOnce() -> T) -> T {
        let before = self.server.received_count();
        let done = action();
        let reports = || {
            let bodies = self.bodies();
            bodies.len() > before && bodies.last().is_some_and(|last| last["status"] == "online")
        };
        let reports = common::wait_until(SOON, reports).await;
        assert!(reports, "no heartbeat: {:#?}", self.said());
        done
    }

    /// For `journalctl`: what was written during the test.
    pub fn since(&self) -> String {
        format!("--after-cursor={}", self.since)
    }

    /// What the agent wrote in the journal during the test, a line each.
    pub fn said(&self) -> Vec<String> {
        let after = self.since();
        let words = ["journalctl", "--no-pager", "-o", "cat", &after];
        let said = run(&[&words[..], &["SYSLOG_IDENTIFIER=cg-agent"]].concat());
        said.ok().lines().map(String::from).collect()
    }

    /// Everything that the journal took during the test, and all it knows of each line.
    pub fn journal(&self) -> String {
        let after = self.since();
        run(&["journalctl", "--no-pager", "--all", "-o", "json", &after]).ok()
    }

    /// The bodies that the agent sent and the server took, in their order.
    pub fn bodies(&self) -> Vec<Value> {
        let received = self.server.received();
        received.iter().map(|sent| sent["body"].clone()).collect()
    }

    /// Keep the configuration and the identity as they are, to put them back.
    #[track_caller]
    pub fn keep(&self) -> Kept {
        let folder = self.work().join("kept");
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir(&folder).expect("a folder");
        let to = folder.display().to_string();
        run(&["cp", "-a", CONFIGURATION, STATE, &to]).ok();
        Kept(folder)
    }

    /// Lines for the unit's `[Service]`, until the next [`Kept::put_back`].
    #[track_caller]
    pub fn override_unit(&self, lines: &str) {
        let folder = "/run/systemd/system/cg-agent.service.d";
        std::fs::create_dir_all(folder).expect("a folder");
        std::fs::write(
            format!("{folder}/test.conf"),
            format!("[Service]\n{lines}\n"),
        )
        .expect("its lines");
        run(&["systemctl", "daemon-reload"]).ok();
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("the agent said: {:#?}", self.said());
            eprintln!("{}", run(&["systemctl", "status", "--no-pager", UNIT]).out);
        }
        clean();
    }
}

/// The configuration and the identity at a moment.
pub struct Kept(PathBuf);

impl Kept {
    /// Put them back, and the unit as its package has it, stopped.
    #[track_caller]
    pub fn put_back(&self) {
        let _ = run(&["systemctl", "stop", UNIT]);
        let _ = std::fs::remove_dir_all("/run/systemd/system/cg-agent.service.d");
        for (kept, path) in [("cyberguard", CONFIGURATION), ("cg-agent", STATE)] {
            std::fs::remove_dir_all(path).expect("what the test changed");
            let kept = self.0.join(kept).display().to_string();
            run(&["cp", "-a", &kept, path]).ok();
        }
        run(&["systemctl", "daemon-reload"]).ok();
        let _ = run(&["systemctl", "reset-failed", UNIT]);
    }
}

fn others() -> Vec<String> {
    let list = std::fs::read_to_string("/etc/passwd").expect("the accounts");
    let names = list.lines().filter_map(|line| line.split(':').next());
    names
        .filter(|name| *name != "root")
        .map(String::from)
        .collect()
}

fn last_cursor() -> String {
    let said = run(&["journalctl", "-q", "--no-pager", "-n", "0", "--show-cursor"]).ok();
    let cursor = said
        .lines()
        .find_map(|line| line.strip_prefix("-- cursor: "));
    cursor.expect("the journal's last line").to_string()
}

/// Wait, at most `bound`, for `condition`.
pub fn wait_until(bound: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let started = Instant::now();
    while started.elapsed() < bound {
        if condition() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    condition()
}

/// The version of the system, by `/etc/os-release`.
pub fn system() -> String {
    shell(". /etc/os-release; echo \"$VERSION_ID\"").ok()
}

/// This very executable, started again in a place that has neither the mark of the container nor
/// a runner's variables: each of its tests refuses to act, and says so. `besides` is the one that
/// asks.
pub fn refuses_anywhere_else(besides: &str) {
    if let Some(refusal) = guard::Facts::here().refusal() {
        panic!("{refusal}");
    }
    let executable = std::env::current_exe().expect("this executable");
    let executable = executable.display().to_string();
    let names = |which: &[&str]| -> Vec<String> {
        let list = run(&[&[&*executable, "--list"], which].concat()).ok();
        let names = list.lines().filter_map(|line| line.strip_suffix(": test"));
        names.map(String::from).collect()
    };
    let ignored = names(&["--ignored"]);
    let tests = names(&[])
        .iter()
        .filter(|name| !ignored.contains(name) && *name != besides)
        .count();
    assert!(tests > 1, "{tests}");
    let said = run(&[
        "systemd-run",
        "--quiet",
        "--wait",
        "--pipe",
        "--collect",
        "--property=TemporaryFileSystem=/etc",
        &executable,
        "--test-threads=1",
        "--skip",
        besides,
    ]);
    assert_eq!(said.code, Some(101), "{said:?}");
    let refused = said.out.matches("refusing to act on this system").count()
        + said.err.matches("refusing to act on this system").count();
    assert!(refused >= tests, "{refused} of {tests}: {said:?}");
    let count = format!("0 passed; {tests} failed");
    assert!(said.out.contains(&count), "{count}: {said:?}");
}
