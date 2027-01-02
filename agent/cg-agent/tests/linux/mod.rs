//! The agent on Linux in a process of its own, as systemd or an operator
//! starts it (SPEC-043, the [L] criteria): the test gives it its folders, its
//! user, a list of accounts, and scripts for `systemctl` and `journalctl`.
//!
//! The process is the test's own executable, which runs the library's service,
//! its enrollment or one of its writes in [`agent_process`]. The test's user stands for root as
//! the owner of the configuration. Where the test is root itself, the agent
//! runs as another user, since it refuses root.
#![allow(dead_code)]

use std::fs::{File, Permissions};
use std::io::Write as _;
use std::os::unix::fs::{symlink, MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant};

use cg_agent::crypto::pubkey_fingerprint;
use cg_agent::enrollment::EnrolledIdentity;
use cg_agent::identity::sets::IdentitySets;
use cg_agent::linux::{enroll, service, state, Environment};
use cg_agent::secure_storage::default_store;
use cg_agent::service::anchor;
use serde_json::{json, Value};

/// What the process runs, and the folder that holds its own.
const VERB: &str = "CG_LINUX_TEST_VERB";
const ROOT: &str = "CG_LINUX_TEST_ROOT";
const ADMINISTRATOR: &str = "CG_LINUX_TEST_ADMINISTRATOR";

/// The user the agent runs as when the test is root: Debian's `nobody`.
const NOBODY: u32 = 65534;

/// What a run that ends by itself may take.
const RUN_BOUND: Duration = Duration::from_secs(60);

/// Not a test: the agent, in the process that [`Machine::command`] starts.
#[ignore = "the agent itself, which the tests start in a process of its own"]
#[test]
fn agent_process() {
    let Ok(verb) = std::env::var(VERB) else {
        return;
    };
    let root = PathBuf::from(std::env::var_os(ROOT).expect("the folder"));
    let administrator = std::env::var(ADMINISTRATOR).expect("the administrator");
    let environment = Environment {
        administrator: administrator.parse().expect("a number"),
        ..environment_under(&root)
    };
    let words: Vec<&str> = verb.split(' ').collect();
    let code = match words[..] {
        ["service"] => service::run(&environment),
        ["enroll"] => enroll::run(&environment, std::io::stdin()),
        [write, certificate, date] => {
            let size = |text: &str| text.parse().expect("a size");
            write_identity(&environment, write, size(certificate), size(date))
        }
        _ => panic!("no verb {verb}"),
    };
    std::process::exit(code.into());
}

/// Write an identity as an enrollment does (`write`), or as a renewal does
/// (`write_next`), with a certificate and a date of those sizes.
fn write_identity(environment: &Environment, write: &str, certificate: usize, date: usize) -> u8 {
    let identity = EnrolledIdentity {
        agent_id: "web-01".to_string(),
        client_certificate_pem: "c".repeat(certificate),
        issued_at: "d".repeat(date),
        expires_at: String::new(),
        secret_seed: zeroize::Zeroizing::new([7; 32]),
        public_key: [7; 32],
    };
    let written = match write {
        "write" => state::write(environment, &identity).is_ok(),
        "write_next" => IdentitySets::on_linux(&environment.state.join("identity"), me())
            .write_next(&identity)
            .is_ok(),
        other => panic!("no write {other}"),
    };
    u8::from(!written)
}

fn environment_under(root: &Path) -> Environment {
    Environment {
        configuration: root.join("etc"),
        administrator: me(),
        state: root.join("var"),
        systemctl: root.join("systemctl"),
        journalctl: root.join("journalctl"),
        accounts: root.join("passwd"),
    }
}

/// The accounts of a server of these tests.
pub const ACCOUNTS: &str = "\
root:x:0:0:root:/root:/bin/bash
alice:x:1001:1001:Alice,,,:/home/alice:/bin/bash
bob:x:1002:1002:Bob,,,:/home/bob:/bin/bash
";

/// The user this test runs as.
pub fn me() -> u32 {
    std::fs::metadata("/proc/self").expect("/proc").uid()
}

/// Who the agent's process runs as.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Who {
    /// An ordinary user: the test's own, or nobody when that is root.
    Ordinary,
    /// Root. It needs `sudo` with no password, or a test that is root.
    Root,
    /// That ordinary user with one capability. It needs the same.
    WithACapability,
}

/// How the process is started.
#[derive(Clone, Copy)]
pub struct Start {
    pub who: Who,
    /// The shell's commands before it becomes the agent.
    pub before: &'static str,
}

/// As systemd starts the unit's program: `SYSTEMD_EXEC_PID` is its own.
pub const BY_SYSTEMD: Start = Start {
    who: Who::Ordinary,
    before: "export SYSTEMD_EXEC_PID=$$",
};

/// As a shell starts it, with a mask that takes no permission away: what the
/// agent creates has the mode it asks for.
pub const BY_A_SHELL: Start = Start {
    who: Who::Ordinary,
    before: "umask 0",
};

/// A server with the two files of the configuration and the agent's folder,
/// under a folder of the test's.
pub struct Machine {
    _root: tempfile::TempDir,
    pub environment: Environment,
}

/// `agent.toml` with the three keys.
pub fn agent_toml(url: &str, heartbeat_url: &str, fingerprints: &[String]) -> String {
    format!(
        "[server]\nurl = \"{url}\"\nheartbeat_url = \"{heartbeat_url}\"\n\n\
         [setup]\ntrust_anchor_sha256 = {fingerprints:?}\n"
    )
}

/// The fingerprint of a PEM document's only certificate.
pub fn fingerprint(pem: &str) -> String {
    anchor::fingerprint(pem::parse(pem).expect("a PEM document").contents())
}

fn mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, Permissions::from_mode(mode)).expect("the mode");
}

impl Machine {
    /// A server that is not enrolled, whose CyberGuard has the two addresses
    /// and `anchor_pem`.
    pub fn new(url: &str, heartbeat_url: &str, anchor_pem: &str) -> Self {
        let root = tempfile::tempdir().expect("a folder");
        mode(root.path(), 0o755);
        let machine = Machine {
            environment: environment_under(root.path()),
            _root: root,
        };
        std::fs::create_dir(&machine.environment.configuration).expect("the configuration's");
        mode(&machine.environment.configuration, 0o755);
        machine.configure(&agent_toml(url, heartbeat_url, &[fingerprint(anchor_pem)]));
        let anchor = machine.anchor();
        std::fs::write(&anchor, anchor_pem).expect("the anchor");
        mode(&anchor, 0o644);
        std::fs::create_dir(&machine.environment.state).expect("the state's");
        machine.give(&machine.environment.state, 0o700);
        symlink("/bin/sh", &machine.environment.systemctl).expect("a shell");
        machine.systemctl("echo running");
        std::fs::write(&machine.environment.accounts, ACCOUNTS).expect("the accounts");
        mode(&machine.environment.accounts, 0o644);
        let journal = machine.journal();
        std::fs::create_dir(&journal).expect("the journal's");
        mode(&journal, 0o777);
        std::fs::write(journal.join("lines"), "").expect("the journal");
        mode(&journal.join("lines"), 0o666);
        let text = format!("#!/bin/sh\ncd {}\n{WHO}\n. ./answers\n", journal.display());
        program(&machine.environment.journalctl, &text);
        machine.journalctl(ONE_LINE, FOLLOW);
        machine
    }

    /// The same, enrolled as `agent_id` with `seed` and its certificate.
    pub fn enrolled(
        heartbeat_url: &str,
        anchor_pem: &str,
        agent_id: &str,
        seed: [u8; 32],
        cert_pem: &str,
    ) -> Self {
        let machine = Self::new("https://127.0.0.1:9", heartbeat_url, anchor_pem);
        let key = cg_agent::crypto::AgentKeypair::from_secret_bytes(&seed).public_key_bytes();
        std::fs::create_dir(machine.identity()).expect("identity/");
        machine.give(&machine.identity(), 0o700);
        machine.put("cert.pem", cert_pem.as_bytes());
        machine.put("key.dat", &default_store().seal(&seed).expect("the key"));
        let identity = json!({
            "agent_id": agent_id,
            "agent_pubkey_fingerprint": pubkey_fingerprint(&key),
            "issued_at": "2026-12-01T00:00:00Z",
            "expires_at": "2027-03-01T00:00:00Z",
        });
        machine.put("identity.json", identity.to_string().as_bytes());
        machine
    }

    /// [`Self::enrolled`], with the pair of the test servers' PKI.
    pub fn enrolled_in(pki: &crate::common::TlsTestPki, heartbeat_url: &str) -> Self {
        Self::enrolled(
            heartbeat_url,
            &pki.trust_anchor_pem,
            &pki.agent_id,
            pki.agent_seed,
            &pki.client_cert_pem,
        )
    }

    pub fn root(&self) -> &Path {
        self._root.path()
    }

    pub fn toml(&self) -> PathBuf {
        self.environment.configuration.join("agent.toml")
    }

    pub fn anchor(&self) -> PathBuf {
        self.environment.configuration.join("server-ca.pem")
    }

    pub fn identity(&self) -> PathBuf {
        self.environment.state.join("identity")
    }

    /// Write `agent.toml`.
    pub fn configure(&self, text: &str) {
        std::fs::write(self.toml(), text).expect("agent.toml");
        mode(&self.toml(), 0o644);
    }

    /// Write one file of the identity, the agent's alone.
    pub fn put(&self, name: &str, bytes: &[u8]) {
        let path = self.identity().join(name);
        std::fs::write(&path, bytes).expect("a file of the identity");
        self.give(&path, 0o600);
    }

    /// Make `path` the agent's, with `bits` for its mode.
    pub fn give(&self, path: &Path, bits: u32) {
        mode(path, bits);
        if me() == 0 {
            std::os::unix::fs::chown(path, Some(NOBODY), Some(NOBODY)).expect("its owner");
        }
    }

    /// What `systemctl` does when it is asked for the one thing the agent
    /// asks. It is the system's shell, which then reads the file of that name
    /// where the agent runs, and no program that the test writes: while one is
    /// open to be written, in a process that another test is starting too, the
    /// system does not run it (ETXTBSY).
    pub fn systemctl(&self, answer: &str) {
        let script = format!("[ $# = 0 ] || exit 64\n{answer}\n");
        std::fs::write(self.root().join("is-system-running"), script).expect("the script");
    }

    /// The folder of what stands for the journal: `lines`, whose line `N` has
    /// the cursor `N`, and what each `journalctl` was started with.
    pub fn journal(&self) -> PathBuf {
        self.root().join("journal")
    }

    /// What `journalctl` does: `check` answers the two questions of the start,
    /// for one line of root's and for the last, and `follow` the other, with
    /// the line that it goes on after in `$from`. Its process is in
    /// `followers` once it knows that line: what is written from then on is
    /// new to it.
    pub fn journalctl(&self, check: &str, follow: &str) {
        let path = self.journal().join("answers");
        let answers = format!(
            "case \" $* \" in\n*' --follow '*) {FROM}\necho $$ >> followers\n{follow}\n;;\n\
             *) {check}\n;;\nesac\n"
        );
        std::fs::write(&path, answers).expect("the answers");
        mode(&path, 0o644);
    }

    /// Write lines in the journal, each with the next cursor.
    pub fn write(&self, lines: impl IntoIterator<Item = Value>) {
        let mut cursor = self.of_journalctl("lines").len();
        let mut bytes = Vec::new();
        for mut line in lines {
            cursor += 1;
            line["__CURSOR"] = cursor.to_string().into();
            bytes.extend_from_slice(format!("{line}\n").as_bytes());
        }
        self.write_bytes(&bytes);
    }

    pub fn write_bytes(&self, bytes: &[u8]) {
        let path = self.journal().join("lines");
        let mut file = File::options()
            .append(true)
            .open(path)
            .expect("the journal");
        file.write_all(bytes).expect("written");
    }

    /// What a file of [`Self::journal`] holds, a line each.
    pub fn of_journalctl(&self, name: &str) -> Vec<String> {
        let text = std::fs::read_to_string(self.journal().join(name)).unwrap_or_default();
        text.lines().map(String::from).collect()
    }

    /// The process of the last `journalctl` that follows.
    pub fn follower(&self) -> u32 {
        let followers = self.of_journalctl("followers");
        let last = followers.last().expect("a journalctl that follows");
        last.parse().expect("a number")
    }

    /// The command that starts `verb` as `start` says.
    pub fn command(&self, verb: &str, start: Start) -> Command {
        let root = me() == 0;
        let (uid, gid) = if root {
            (NOBODY, NOBODY)
        } else {
            let own = std::fs::metadata("/proc/self").expect("/proc");
            (own.uid(), own.gid())
        };
        let mut words: Vec<String> = Vec::new();
        if start.who != Who::Ordinary && !root {
            // The bound of a run, since only root can end what sudo starts.
            let bound = RUN_BOUND.as_secs().to_string();
            words.extend(["sudo", "-n", "timeout", "--signal=KILL", &bound].map(String::from));
        }
        if start.who == Who::WithACapability {
            words.extend([
                "setpriv".to_string(),
                format!("--reuid={uid}"),
                format!("--regid={gid}"),
                "--clear-groups".to_string(),
                "--inh-caps=+net_bind_service".to_string(),
                "--ambient-caps=+net_bind_service".to_string(),
            ]);
        }
        if start.who == Who::Ordinary && root {
            words.extend([
                "setpriv".to_string(),
                format!("--reuid={uid}"),
                format!("--regid={gid}"),
                "--clear-groups".to_string(),
            ]);
        }
        // `env` and not the command's own: sudo passes none on.
        words.push("env".to_string());
        words.push(format!("{VERB}={verb}"));
        words.push(format!("{ROOT}={}", self.root().display()));
        words.push(format!("{ADMINISTRATOR}={}", me()));
        words.extend(["sh", "-c"].map(String::from));
        words.push(format!("{}; exec \"$0\" \"$@\"", start.before));
        let executable = std::env::current_exe().expect("this executable");
        words.push(executable.display().to_string());
        // Two threads: with one, libtest writes the test's name before the
        // agent's first line.
        words.extend(
            [
                "--exact",
                "linux::agent_process",
                "--ignored",
                "--nocapture",
                "--test-threads=2",
            ]
            .map(String::from),
        );
        let mut command = Command::new(&words[0]);
        command
            .args(&words[1..])
            .current_dir(self.root())
            .stdin(Stdio::null());
        command
    }

    /// The socket where systemd would hear the next process, and its path.
    fn notified(&self) -> (UnixDatagram, PathBuf) {
        let path = self.root().join("notify");
        let _ = std::fs::remove_file(&path);
        let socket = UnixDatagram::bind(&path).expect("the socket of systemd");
        mode(&path, 0o777);
        (socket, path)
    }

    /// Run `verb` to its end, with `input` on its standard input.
    pub fn run(&self, verb: &str, start: Start, input: &str) -> Ended {
        let (notified, socket) = self.notified();
        let mut child = self
            .command(verb, start)
            .env("NOTIFY_SOCKET", &socket)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start the agent");
        let mut stdin = child.stdin.take().expect("its input");
        // One that refuses to start may close its input before it is written.
        let _ = stdin.write_all(input.as_bytes());
        drop(stdin);
        // A start that should have been refused would serve for ever.
        let (ended, end) = std::sync::mpsc::channel::<()>();
        let id = child.id();
        let watch = std::thread::spawn(move || {
            if end.recv_timeout(RUN_BOUND) == Err(RecvTimeoutError::Timeout) {
                signal(id, "KILL");
            }
        });
        let output = child.wait_with_output().expect("the agent ends");
        drop(ended);
        watch.join().expect("the watch ends");
        notified.set_nonblocking(true).expect("no wait");
        Ended::of(output, received(&notified))
    }

    /// The service, as systemd starts it, running.
    pub fn serve(&self) -> Running {
        let (notified, socket) = self.notified();
        notified
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("a bound");
        let log = self.root().join("service.log");
        let output = File::create(&log).expect("the journal's place");
        let errors = output.try_clone().expect("the journal's place");
        let child = self
            .command("service", BY_SYSTEMD)
            .env("NOTIFY_SOCKET", &socket)
            // Not what systemd gives: one to see that no other process gets.
            .stdin(Stdio::piped())
            .stdout(output)
            .stderr(errors)
            .spawn()
            .expect("start the service");
        Running {
            child,
            notified,
            log,
        }
    }
}

/// Write a program of the test's, by a process of its own. While this one has
/// it open to write, a process that another test is starting has it too, and
/// the system does not run it (ETXTBSY).
fn program(path: &Path, text: &str) {
    let mut shell = Command::new("sh")
        .args(["-c", "cat > \"$0\" && chmod 755 \"$0\""])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .expect("run sh");
    let mut input = shell.stdin.take().expect("its input");
    input.write_all(text.as_bytes()).expect("the program");
    drop(input);
    assert!(shell.wait().expect("its end").success());
}

/// What a `journalctl` was started with: its arguments, a line for each
/// process, and the last one's environment and where its input and its errors
/// go.
const WHO: &str = r#"echo "$*" >> asked
tr '\0' '\n' < /proc/$$/environ > environment
readlink /proc/$$/fd/0 /proc/$$/fd/2 > ends"#;

/// The last line of the journal, whoever's it is. That of root's is older
/// than any of its lines.
pub const ONE_LINE: &str = r#"case " $* " in *' _UID=0 '*) last=0;; *) last=$(wc -l < lines);; esac
echo "{\"__CURSOR\":\"$last\",\"_UID\":\"0\"}""#;

/// The cursor that it is given.
const FROM: &str =
    r#"for word in "$@"; do case $word in --after-cursor=*) from=${word#*=};; esac; done"#;

/// The lines after that one, as they come.
pub const FOLLOW: &str = "exec tail -n +$((from + 1)) -f lines";

/// The next word for systemd, if one comes.
fn received(notified: &UnixDatagram) -> Option<String> {
    let mut text = [0u8; 256];
    let read = notified.recv(&mut text).ok()?;
    Some(String::from_utf8_lossy(&text[..read]).into_owned())
}

/// How a run ended, and what it said.
#[derive(Debug)]
pub struct Ended {
    pub code: Option<i32>,
    /// What it told systemd first.
    pub told: Option<String>,
    pub stdout: String,
    pub stderr: String,
}

impl Ended {
    fn of(output: Output, told: Option<String>) -> Self {
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        Ended {
            code: output.status.code(),
            told,
            stdout: text(&output.stdout),
            stderr: text(&output.stderr),
        }
    }

    /// It ended with `code` and one line on standard error, which holds
    /// `reason`, and never said that it was ready.
    #[track_caller]
    pub fn refused(&self, code: i32, reason: &str) {
        assert_eq!(self.code, Some(code), "{reason}: {self:?}");
        assert_eq!(self.stderr.lines().count(), 1, "one line: {self:?}");
        assert!(self.stderr.starts_with("cg-agent: "), "{self:?}");
        assert!(self.stderr.contains(reason), "{reason:?} in {self:?}");
        assert_eq!(self.told, None, "{self:?}");
    }
}

/// The service, running.
pub struct Running {
    child: Child,
    notified: UnixDatagram,
    log: PathBuf,
}

impl Running {
    /// What it told systemd first; `None` when it ended or said nothing.
    pub fn told(&self) -> Option<String> {
        received(&self.notified)
    }

    pub fn is_running(&mut self) -> bool {
        self.child.try_wait().expect("its state").is_none()
    }

    /// Send it `signal`, by its name.
    pub fn signal(&self, signal: &str) {
        self::signal(self.child.id(), signal);
    }

    /// Wait for its end, `bound` at most.
    pub fn ended(&mut self, bound: Duration) -> Option<ExitStatus> {
        let started = Instant::now();
        while started.elapsed() < bound {
            if let Some(status) = self.child.try_wait().expect("its state") {
                return Some(status);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        None
    }

    /// Everything it wrote: its log, and its standard error.
    pub fn text(&self) -> String {
        std::fs::read_to_string(&self.log).expect("its log")
    }

    /// The lines of its log.
    pub fn lines(&self) -> Vec<Value> {
        self.text()
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect()
    }

    /// The line of its log with `message`.
    pub fn line(&self, message: &str) -> Option<Value> {
        self.lines()
            .into_iter()
            .find(|line| line["fields"]["message"] == message)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Send `signal`, by its name, to the process `pid`.
pub fn signal(pid: u32, signal: &str) {
    let sent = Command::new("sh")
        .args(["-c", "kill -s \"$0\" \"$1\"", signal])
        .arg(pid.to_string())
        .status()
        .expect("run kill");
    assert!(sent.success(), "{signal} was not sent");
}

/// The owner, the mode and the links of `path`, without following it.
pub fn guard_of(path: &Path) -> (u32, u32, u64) {
    let metadata = std::fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("{} is there: {e}", path.display()));
    (metadata.uid(), metadata.mode() & 0o7777, metadata.nlink())
}

/// The user the agent of these tests runs as.
pub fn agent_uid() -> u32 {
    if me() == 0 {
        NOBODY
    } else {
        me()
    }
}

/// The names in a folder, sorted.
pub fn names_in(folder: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(folder)
        .expect("a folder")
        .map(|entry| {
            let name = entry.expect("an entry").file_name();
            name.to_string_lossy().into_owned()
        })
        .collect();
    names.sort_unstable();
    names
}
