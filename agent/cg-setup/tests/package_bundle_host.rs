//! The agent's setup on the host (SPEC-024 Amendment 2026-11-12 (second)
//! and its *Tests*, over the Amendment 2026-11-09, items 1 to 8, and the
//! Amendment 2026-11-12): the real `cyberguard-agent-<version>-x64-setup.exe`
//! against cg-agent's test enrollment and heartbeat servers. A fresh
//! installation is operational (0), registers one program, its own, and
//! keeps the token to the bootstrap file and the configuration; preflight's
//! refusals pass through with the reversal run; an upgrade, a downgrade
//! refused with 1638, and the restores of the installed setup after a failed
//! upgrade; a second build of the same version; a repair; an uninstallation
//! while the agent's final request never answers; an uninstallation and a
//! reinstallation with no new enrollment; the payloads it carries, the raw
//! executables, and a changed payload refused before preflight runs; and
//! cg-setup's system-directory loading. Only the test build of the MSI carries
//! a custom action. The wizard (the Amendment 2026-11-13): quiet and passive
//! runs ask nothing; with the setup's full window, driven by its controls'
//! messages, a cancelled wizard is 22 with the reversal run, an installation
//! through it is operational with the token in none of those places, and a
//! pending host's configuration is kept or replaced. The purge (the
//! Amendment 2026-11-15): a default uninstallation keeps the data and the
//! identity; `-uninstall CG_PURGE=yes` removes the product and its data; a
//! junction planted in the data root is left with its canary, 47, and the
//! purge run again completes; another value is 40; and an installation, a
//! second build, a repair and an upgrade with `CG_PURGE=yes` never purge.
//! The canary's scan reads the registry by its own interface too, every
//! value's data as stored, and finds a canary planted under each key it reads
//! as binary data, as a value's name and as a subkey's name (the Amendment
//! 2026-12-04 (second)). The custody verb (the Amendment 2026-12-03,
//! *Tests*), run as the runbook runs it, the release build's `cg-setup.exe`
//! copied into an inputs' directory created closed: a first installation
//! refused with 27, a `<P>` an ordinary user created in the way, `aside`,
//! then the setup's 0; and, the product installed and its service stopped by
//! a purge that exited 0, a `<P>` that user re-created, the service's 13,
//! `aside`, whose dry run reads the product's service stopped (debt #182),
//! then the setup's 0. The command key (the second Amendment 2026-12-25,
//! points 1 to 3): the agent names the key an installation, an upgrade or the
//! wizard gave it, an upgrade without one keeps it, `none` removes it, and a
//! malformed one is 24. The isolation (its point 6), on filters of the
//! product's that no traffic meets: an upgrade leaves them, one whose
//! configure fails too; an uninstallation removes them, or is 50 with nothing
//! changed. WSL (the Amendment 2026-12-26), on the runner's own policy, turned
//! off as an isolation does: an upgrade leaves it so, one whose configure fails
//! too; an uninstallation gives back what was there and leaves no record, or is
//! 50 with the product installed, and 0 when it is run again.
//!
//! The test installs the product on the machine, so it builds only with the
//! test-only `host-tests` feature and runs only in `package-ci`, on a
//! GitHub-hosted runner discarded after the job (CLAUDE.md, *Local pre-commit
//! gate*, *Windows package*). It fails without acting outside such a runner,
//! when a product service, `%ProgramData%\CyberGuard`,
//! `%ProgramFiles%\CyberGuard`, a product of the MSI's upgrade family or a
//! setup of the bundle's exists; `Host` uninstalls each setup it ran, the
//! products of the family, the service and the data root on every exit path.
//! No test holds `cg-agent.exe` open from its own process: Windows
//! Installer's Restart Manager closes such a process.
//!
//! Its inputs come from the job, each built with the release version this
//! test is built with unless named otherwise: `CG_TEST_SETUP`, the setup;
//! `CG_TEST_SETUP_NEXT`, the setup at `NEXT_VERSION`; `CG_TEST_SETUP_FAILING`,
//! the setup at `NEXT_VERSION` whose MSI is the test build that fails inside
//! its transaction; `CG_TEST_SETUP_REBUILT`, a second build of the setup;
//! `CG_TEST_MSI` and `CG_TEST_MSI_FAILING`, the MSIs the first and third
//! carry; `CG_TEST_AGENT_EXE` and `CG_TEST_SETUP_EXE`, the raw executables the
//! first carries; and `CG_TEST_BURN_LOGS`, if set, where Burn's logs go. The
//! payloads Burn extracts and verifies are read where it runs them, in its
//! package cache.
#![cfg(windows)]

#[path = "../../cg-agent/tests/common/mod.rs"]
mod common;
mod fixtures;
mod package_host;
#[path = "../../cg-agent/tests/test_registry/mod.rs"]
mod test_registry;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use cg_agent::response::wsl::{Policy as _, Record, Setting, Value};
use cg_agent::response::wsl_policy::Registry;
use package_host::*;
use test_registry::Secured;
use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;
use windows_sys::Win32::System::Registry::{HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use windows_sys::Win32::System::Services::{
    SERVICE_AUTO_START, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_STOPPED,
};

/// The setup's upgrade family (`Bundle.wxs`), as Windows lists it.
const BUNDLE_UPGRADE_CODE: &str = "{B3D1FE6C-5F20-4E58-9B7A-3A7C8E1D4F10}";

/// The version the job builds the higher setups at.
const NEXT_VERSION: &str = "1.2.4";

/// The failure actions configure applies (the Amendment 2026-11-09, item
/// 8): restart after 60, 120 and 300 seconds, the count reset after a day.
fn configured_failure_actions() -> FailureActions {
    FailureActions {
        reset_seconds: 86_400,
        restarts_ms: vec![60_000, 120_000, 300_000],
    }
}

/// `LOAD_LIBRARY_SEARCH_SYSTEM32`, cg-setup's `DependentLoadFlags` (point 10).
const LOAD_LIBRARY_SEARCH_SYSTEM32: u16 = 0x0800;

/// Burn's exit for a setup older than the installed one (point 4).
const ERROR_PRODUCT_VERSION: i32 = 1638;

/// Windows Installer's failure (point 3's injected failure).
const ERROR_INSTALL_FAILURE: i32 = 1603;

/// The test build of the MSI's one custom action (`Package.wxs`).
const INJECTED_FAILURE: &str = "CgInjectedFailure";

// --- Inputs and the servers ----------------------------------------------------------

struct Setups {
    current: PathBuf,
    next: PathBuf,
    failing: PathBuf,
    rebuilt: PathBuf,
}

fn setups() -> Setups {
    Setups {
        current: input("CG_TEST_SETUP"),
        next: input("CG_TEST_SETUP_NEXT"),
        failing: input("CG_TEST_SETUP_FAILING"),
        rebuilt: input("CG_TEST_SETUP_REBUILT"),
    }
}

/// cg-agent's test enrollment server and a heartbeat server that verifies
/// under the key the enrollment certified, with switches to answer every
/// heartbeat 401 or to hold each final `going_offline` request open; and an
/// operator's directory for the anchor and the bootstrap files, whose token
/// is a canary.
struct Servers {
    runtime: tokio::runtime::Runtime,
    pki: common::TlsTestPki,
    enroll: Option<common::TlsEnrollMock>,
    heartbeat: Option<common::TlsMockServer>,
    stall: Arc<AtomicBool>,
    reject: Arc<AtomicBool>,
    operator: tempfile::TempDir,
    canary: String,
}

impl Servers {
    fn start() -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .expect("a runtime");
        let pki = common::generate_test_pki(common::TEST_AGENT_ID);
        let stall = Arc::new(AtomicBool::new(false));
        let reject = Arc::new(AtomicBool::new(false));
        let (enroll, heartbeat) = runtime.block_on(async {
            let enroll = common::TlsEnrollMock::start(&pki, common::TlsMockMode::Normal).await;
            let (stall, reject) = (stall.clone(), reject.clone());
            let responder: common::Responder = Arc::new(move |envelope| {
                if reject.load(Ordering::SeqCst) {
                    return Some(401);
                }
                if stall.load(Ordering::SeqCst)
                    && common::envelope_status(envelope) == "going_offline"
                {
                    return Some(common::STALL);
                }
                None
            });
            let heartbeat =
                common::TlsMockServer::start_for_enrolled(&pki, &enroll, 0, Some(responder)).await;
            (enroll, heartbeat)
        });
        Servers {
            runtime,
            pki,
            enroll: Some(enroll),
            heartbeat: Some(heartbeat),
            stall,
            reject,
            operator: tempfile::tempdir().expect("the operator's directory"),
            canary: format!("cgcanary{}", uuid::Uuid::now_v7().simple()),
        }
    }

    fn enroll(&self) -> &common::TlsEnrollMock {
        self.enroll.as_ref().expect("the enrollment server")
    }

    fn heartbeat(&self) -> &common::TlsMockServer {
        self.heartbeat.as_ref().expect("the heartbeat server")
    }

    fn enrollments(&self) -> usize {
        self.enroll().enroll_received_count()
    }

    fn online(&self) -> usize {
        self.heartbeat()
            .received()
            .iter()
            .filter(|envelope| common::envelope_status(envelope) == "online")
            .count()
    }

    /// The key IDs the agent's requests named, each once for as long as it
    /// went on (SPEC-037 §Data contracts §2, `command_state.key_id`): `None`
    /// is an agent with no key.
    fn key_ids(&self) -> Vec<Option<String>> {
        let mut ids: Vec<Option<String>> = self
            .heartbeat()
            .received()
            .iter()
            .map(|envelope| {
                let id = envelope
                    .pointer("/body/command_state/key_id")
                    .expect("an agent with the channel says its key in every request");
                id.as_str().map(str::to_string)
            })
            .collect();
        ids.dedup();
        ids
    }

    fn fingerprint(&self) -> String {
        let der = pem::parse(&self.pki.trust_anchor_pem)
            .expect("the anchor is PEM")
            .into_contents();
        cg_agent::service::anchor::fingerprint(&der)
    }

    /// The anchor's source, in the operator's directory.
    fn anchor(&self) -> PathBuf {
        let anchor = self.operator.path().join("server-ca.pem");
        if !anchor.exists() {
            std::fs::write(&anchor, &self.pki.trust_anchor_pem).expect("the anchor's source");
        }
        anchor
    }

    /// A bootstrap file only SYSTEM and Administrators can reach, with the
    /// canary as its token and `fingerprint` as its list (§Data contracts §3).
    fn bootstrap_with(&self, name: &str, fingerprint: &str) -> PathBuf {
        self.bootstrap_file(name, &self.enroll().base_url, fingerprint)
    }

    /// `bootstrap_with` to the enrollment server at `url`.
    fn bootstrap_to(&self, name: &str, url: &str) -> PathBuf {
        self.bootstrap_file(name, url, &self.fingerprint())
    }

    fn bootstrap_file(&self, name: &str, url: &str, fingerprint: &str) -> PathBuf {
        let anchor = self.anchor();
        let text = format!(
            "[server]\nurl = {}\nheartbeat_url = {}\ntrust_anchor_path = {}\n\n\
             [enrollment]\ntoken = {}\n\n[setup]\ntrust_anchor_sha256 = [{}]\n",
            fixtures::quoted(url),
            fixtures::quoted(&self.heartbeat().base_url),
            fixtures::quoted(anchor.to_str().expect("a UTF-8 path")),
            fixtures::quoted(&self.canary),
            fixtures::quoted(fingerprint),
        );
        let path = self.operator.path().join(name);
        cg_agent::custody::create_new_file(
            &path,
            "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)",
            text.as_bytes(),
        )
        .expect("the bootstrap file");
        path
    }

    fn bootstrap(&self, name: &str) -> PathBuf {
        self.bootstrap_with(name, &self.fingerprint())
    }

    /// Wait, up to `timeout`, until more than `seen` online heartbeats came.
    fn wait_online_beyond(&self, seen: usize, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.online() > seen {
                return true;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        false
    }
}

impl Drop for Servers {
    fn drop(&mut self) {
        let (enroll, heartbeat) = (self.enroll.take(), self.heartbeat.take());
        self.runtime.block_on(async move {
            drop(enroll);
            drop(heartbeat);
        });
    }
}

/// A server's command key, from a private half of the test's: its public half
/// as `command-key.js` prints it, and its ID, the SHA-256 of its 32 bytes
/// (SPEC-037 §Data contracts §1 and §6).
struct CommandKey {
    text: String,
    id: String,
}

impl CommandKey {
    fn of(seed: u8) -> Self {
        use base64::Engine as _;
        let public = ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes();
        CommandKey {
            text: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public),
            id: digest(&public),
        }
    }

    /// The setup's variable that gives it.
    fn variable(&self) -> String {
        format!("CG_COMMAND_KEY={}", self.text)
    }

    /// The variable with the key's last character left out.
    fn malformed(&self) -> String {
        format!("CG_COMMAND_KEY={}", &self.text[..42])
    }
}

// --- Burn's logs ---------------------------------------------------------------------

/// A run of the setup: its exit code, how long it took, and its logs, Burn's
/// own first, each by its file name.
struct Outcome {
    name: String,
    code: i32,
    took: Duration,
    logs: Vec<(String, String)>,
}

impl Outcome {
    /// Burn's own log, its lines without their process and time prefixes.
    fn burn(&self) -> Vec<String> {
        burn_lines(&self.logs.first().expect("Burn's log").1)
    }

    /// The log Burn names `<stem>_NNN_<tail>` for this run, a package's or a
    /// related bundle's; not one of the logs that related bundle names after
    /// its own.
    fn log_named(&self, tail: &str) -> Option<&str> {
        let prefix = format!("{}_", self.name);
        self.logs
            .iter()
            .skip(1)
            .find(|(file, _)| {
                file.strip_prefix(&prefix)
                    .and_then(|rest| rest.split_once('_'))
                    .is_some_and(|(number, rest)| {
                        number.len() == 3
                            && number.bytes().all(|b| b.is_ascii_digit())
                            && rest == tail
                    })
            })
            .map(|(_, text)| text.as_str())
    }

    /// Windows Installer's log of the MSI this run applied.
    fn msi_log(&self) -> &str {
        self.log_named("Agent.log")
            .unwrap_or_else(|| panic!("{}: the MSI's log\n{}", self.name, self.summary()))
    }

    /// The restore's log: the installed setup `code` run again by this run's
    /// rollback (point 3).
    fn restore(&self, code: &str) -> Vec<String> {
        burn_lines(
            self.log_named(&format!("{code}_rollback.log"))
                .unwrap_or_else(|| panic!("{}: a restore's log\n{}", self.name, self.summary())),
        )
    }

    /// What ran and how it ended, for a failure's message: Burn's lines of
    /// detection, plan, application and exit, which carry no secret (the
    /// bundle variables name files).
    fn summary(&self) -> String {
        format!(
            "{}: exit {} after {:.1} s\n{}",
            self.name,
            self.code,
            self.took.as_secs_f64(),
            chain(&self.burn()).join("\n")
        )
    }
}

/// A Burn log's lines without the `[pid:tid][time]` prefixes, so that each
/// starts with its message's identifier (`i301: ...`).
fn burn_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(|line| {
            let mut rest = line;
            while let Some(after) = rest.strip_prefix('[').and_then(|r| r.split_once(']')) {
                rest = after.1;
            }
            rest.to_string()
        })
        .collect()
}

/// The lines that say what Burn detected, planned, ran, rolled back and
/// returned.
fn chain(lines: &[String]) -> Vec<String> {
    const KEPT: [&str; 13] = [
        "i102", "i103", "i201", "i207", "i301", "i318", "i319", "i366", "i399", "i007", "w224",
        "w350", "e000",
    ];
    lines
        .iter()
        .filter(|line| KEPT.iter().any(|id| line.starts_with(id)))
        .map(|line| line.chars().take(240).collect())
        .collect()
}

/// Whether Burn applied package `package` in its `kind` pass (`execute` or
/// `rollback`).
fn applied(lines: &[String], kind: &str, package: &str) -> bool {
    let start = format!("i301: Applying {kind} package: {package}, ");
    lines.iter().any(|line| line.starts_with(&start))
}

/// The results Burn recorded for package `package` in its `kind` pass.
fn results(lines: &[String], kind: &str, package: &str) -> Vec<String> {
    let start = format!("i319: Applied {kind} package: {package}, result: ");
    lines
        .iter()
        .filter_map(|line| line.strip_prefix(&start))
        .map(|rest| rest.split(',').next().unwrap_or_default().to_string())
        .collect()
}

/// The third amendment's point 1: the failed step's own line, "Applied
/// execute package: (step), result:", carries `code` as an HRESULT whose
/// last four hexadecimal digits are the code.
fn assert_failed_step(outcome: &Outcome, step: &str, code: u32) {
    assert_eq!(
        results(&outcome.burn(), "execute", step)
            .last()
            .map(String::as_str),
        Some(format!("0x{:x}", 0x8007_0000 | code).as_str()),
        "{step}'s failure on its own line\n{}",
        outcome.summary()
    );
}

/// Point 1: Burn ran the MSI with the chain's property, whatever the action.
fn assert_chain_property(outcome: &Outcome) {
    assert!(
        outcome.burn().iter().any(|line| {
            line.starts_with("i301: Applying execute package: Agent, ")
                && line.contains(r#"CG_SETUP_CHAIN="1""#)
        }),
        "the MSI is run with the chain's property\n{}",
        outcome.summary()
    );
}

/// The exit codes Burn read from package `package`'s process.
fn exits(lines: &[String], package: &str) -> Vec<u32> {
    let start = format!("i366: The process for package: {package} exited with code: 0x");
    lines
        .iter()
        .filter_map(|line| line.strip_prefix(&start))
        .map(|rest| {
            let hex = rest.split('.').next().unwrap_or_default();
            u32::from_str_radix(hex, 16).unwrap_or_else(|_| panic!("an exit code: {rest}"))
        })
        .collect()
}

/// Burn's plan line for package `package`.
fn plan(lines: &[String], package: &str) -> String {
    let start = format!("i201: Planned package: {package}, ");
    lines
        .iter()
        .find(|line| line.starts_with(&start))
        .unwrap_or_else(|| panic!("a plan line for {package}"))
        .clone()
}

// --- The host ------------------------------------------------------------------------

/// What a test runs, undone on drop: each setup it ran uninstalled, newest
/// first, then any product of the MSI's family, the service and the data
/// root.
struct Host {
    paths: Paths,
    logs: PathBuf,
    _temporary: Option<tempfile::TempDir>,
    test: &'static str,
    ran: Vec<PathBuf>,
}

impl Host {
    fn take(test: &'static str) -> Self {
        let paths = Paths::machine();
        refuse_unless_disposable_runner(&paths, "run the setup");
        assert!(
            setups_registered().is_empty(),
            "refusing to act: a setup of the bundle's family is registered"
        );
        let (logs, temporary) = match std::env::var_os("CG_TEST_BURN_LOGS") {
            Some(logs) => {
                let logs = PathBuf::from(logs);
                std::fs::create_dir_all(&logs).expect("the logs' directory");
                (logs, None)
            }
            None => {
                let temporary = tempfile::tempdir().expect("a directory for Burn's logs");
                (temporary.path().to_path_buf(), Some(temporary))
            }
        };
        Host {
            paths,
            logs,
            _temporary: temporary,
            test,
            ran: Vec::new(),
        }
    }

    /// `setup` with `arguments`, quiet, without a restart, and its logs under
    /// `<test>-<name>`: Burn names each package's and related bundle's log
    /// after its own.
    fn setup(&mut self, name: &str, setup: &Path, arguments: &[&str]) -> Outcome {
        self.run(name, setup, arguments, "-quiet", |_| {})
    }

    /// `setup` with its full window, which `drive` is given once it shows
    /// (the Amendment 2026-11-13).
    fn windowed(&mut self, name: &str, setup: &Path, drive: impl FnOnce(ui::Window)) -> Outcome {
        self.run(name, setup, &[], "", |_| {
            drive(ui::wait(ui::SETUP, Duration::from_secs(90)))
        })
    }

    /// `setup` with `arguments` and `mode` (`-quiet`, `-passive`, or none
    /// for its full window), without a restart, `during` given its process ID
    /// while it runs. A failure in `during` ends the setup and `cg-setup`, so
    /// that the cleanup runs.
    fn run(
        &mut self,
        name: &str,
        setup: &Path,
        arguments: &[&str],
        mode: &str,
        during: impl FnOnce(u32),
    ) -> Outcome {
        if !self.ran.iter().any(|known| known == setup) {
            self.ran.push(setup.to_path_buf());
        }
        let stem = format!("{}-{name}", self.test);
        let log = self.logs.join(format!("{stem}.log"));
        let started = Instant::now();
        let mut child = Command::new(setup)
            .args(arguments)
            .args([mode].into_iter().filter(|mode| !mode.is_empty()))
            .args(["-norestart", "-log"])
            .arg(&log)
            .spawn()
            .expect("run the setup");
        let driven = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| during(child.id())));
        let end = |child: &mut std::process::Child| {
            let _ = child.kill();
            let _ = Command::new("taskkill.exe")
                .args(["/F", "/T", "/IM", "cg-setup.exe"])
                .status();
            let _ = child.wait();
        };
        if let Err(panic) = driven {
            end(&mut child);
            std::panic::resume_unwind(panic);
        }
        let deadline = Instant::now() + Duration::from_secs(900);
        let status = loop {
            if let Some(status) = child.try_wait().expect("the setup's state") {
                break status;
            }
            if Instant::now() >= deadline {
                end(&mut child);
                panic!("{stem}: the setup still runs after 15 minutes");
            }
            std::thread::sleep(Duration::from_millis(250));
        };
        let code = status.code().expect("the setup's exit code");
        let took = started.elapsed();
        let mut logs = vec![(format!("{stem}.log"), read_log(&log))];
        let mut others: Vec<(String, String)> = std::fs::read_dir(&self.logs)
            .expect("the logs' directory")
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|file| file.starts_with(&format!("{stem}_")))
            .map(|file| {
                let text = read_log(&self.logs.join(&file));
                (file, text)
            })
            .collect();
        others.sort();
        logs.extend(others);
        let outcome = Outcome {
            name: stem,
            code,
            took,
            logs,
        };
        eprintln!("{}", outcome.summary());
        // SPEC-024 Amendment 2026-11-12 (third), point 1: Burn's last line
        // carries the code setup.exe exits with, in hexadecimal.
        let exit_line = format!("i007: Exit code: 0x{:x}, restarting: ", code as u32);
        assert!(
            outcome
                .burn()
                .iter()
                .rev()
                .find(|line| !line.trim().is_empty())
                .is_some_and(|line| line.starts_with(&exit_line)),
            "Burn's last line names setup.exe's exit code\n{}",
            outcome.summary()
        );
        outcome
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        for setup in std::mem::take(&mut self.ran).into_iter().rev() {
            let code = Command::new(&setup)
                .args(["-uninstall", "-quiet", "-norestart"])
                .status()
                .map(|status| status.code().unwrap_or(-1))
                .unwrap_or(-1);
            eprintln!("cleanup: {} -uninstall: exit {code}", setup.display());
        }
        for product in msi_products() {
            let code = Command::new("msiexec.exe")
                .args(["/x", &product.key, "/qn", "/norestart"])
                .status()
                .map(|status| status.code().unwrap_or(-1))
                .unwrap_or(-1);
            eprintln!("cleanup: msiexec /x {}: exit {code}", product.key);
        }
        let _ = Command::new("sc.exe")
            .args(["stop", PRODUCT_SERVICE])
            .status();
        let _ = wait_for_state(SERVICE_STOPPED, Duration::from_secs(90));
        let _ = Command::new("sc.exe")
            .args(["delete", PRODUCT_SERVICE])
            .status();
        remove_product_root(&self.paths.product_root);
    }
}

/// A log Burn or Windows Installer wrote, UTF-16 when it starts with a BOM.
fn read_log(path: &Path) -> String {
    text_of(&std::fs::read(path).unwrap_or_default())
}

/// Take ownership of the data root and remove it, the identity included,
/// which only SYSTEM can reach otherwise.
fn remove_product_root(root: &Path) {
    if !exists(root) {
        return;
    }
    let path = root.to_str().expect("a UTF-8 path");
    let _ = Command::new("takeown.exe")
        .args(["/F", path, "/R", "/A", "/D", "Y"])
        .output();
    let _ = Command::new("icacls.exe")
        .args([path, "/reset", "/T", "/C", "/Q"])
        .output();
    if let Err(error) = std::fs::remove_dir_all(root) {
        eprintln!("remove {}: {error}", root.display());
    }
}

// --- The machine's state -------------------------------------------------------------

/// The setups of the bundle's family that Windows lists.
fn setups_registered() -> Vec<Program> {
    programs()
        .into_iter()
        .filter(|program| program.bundle_upgrade_code.as_deref() == Some(BUNDLE_UPGRADE_CODE))
        .collect()
}

/// The programs Windows lists for a user to see: hidden ones are not.
fn visible_programs() -> Vec<Program> {
    programs().into_iter().filter(|p| !p.hidden).collect()
}

/// The MSI's products: the programs named as the product that are no setup.
fn msi_products() -> Vec<Program> {
    programs()
        .into_iter()
        .filter(|program| program.bundle_upgrade_code.is_none())
        .collect()
}

/// The package cache's folders of the setup: the setups' own and their
/// packages', cg-setup's and the MSI's.
fn cached() -> Vec<String> {
    let cache = program_data().join("Package Cache");
    let Ok(entries) = std::fs::read_dir(&cache) else {
        return Vec::new();
    };
    let mut found: Vec<String> = entries
        .flatten()
        .filter(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.starts_with("cg-setup-")
                || std::fs::read_dir(entry.path())
                    .map(|files| {
                        files.flatten().any(|file| {
                            file.file_name()
                                .to_string_lossy()
                                .to_ascii_lowercase()
                                .starts_with("cyberguard-agent")
                        })
                    })
                    .unwrap_or(false)
        })
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    found.sort();
    found
}

/// The package cache's folders of cg-setup's step `step`, each named for
/// its version and its build.
fn step_folders(step: &str) -> Vec<String> {
    cached()
        .into_iter()
        .filter(|name| name.starts_with(&format!("cg-setup-{step}-")))
        .collect()
}

fn program_data() -> PathBuf {
    cg_agent::custody::program_data().expect("%ProgramData%")
}

/// What the product service is: its state, process, start type, failure
/// actions and DACL.
#[derive(Debug, PartialEq, Eq)]
struct ServiceFacts {
    state: u32,
    pid: u32,
    start_type: u32,
    failure_actions: FailureActions,
    dacl: String,
}

fn service_facts() -> ServiceFacts {
    let service = open_service(
        PRODUCT_SERVICE,
        SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | READ_CONTROL,
    )
    .unwrap_or_else(|error| panic!("open {PRODUCT_SERVICE}: Win32 error {error}"));
    let (state, pid) = service_process(&service);
    ServiceFacts {
        state,
        pid,
        start_type: service_config(&service).start_type,
        failure_actions: failure_actions_of(&service),
        dacl: service_dacl(&service),
    }
}

/// The product service running, automatic, with configure's failure actions
/// and the MSI's DACL (the Amendment 2026-11-12, point 2).
fn assert_operational_service(context: &str) -> ServiceFacts {
    let facts = service_facts();
    assert_eq!(
        (
            facts.state,
            facts.start_type,
            &facts.failure_actions,
            facts.dacl.as_str()
        ),
        (
            SERVICE_RUNNING,
            SERVICE_AUTO_START,
            &configured_failure_actions(),
            SERVICE_DACL
        ),
        "{context}: the service runs, automatic, with its failure actions and DACL"
    );
    facts
}

/// Wait, up to `timeout`, for the product service to reach `state`, or to
/// be absent when `state` is `SERVICE_STOPPED`.
fn wait_for_state(state: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        match open_service(PRODUCT_SERVICE, SERVICE_QUERY_STATUS) {
            Ok(service) if service_process(&service).0 == state => return true,
            Err(_) if state == SERVICE_STOPPED => return true,
            _ => {}
        }
        if Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The installed binary's version string, from its version resource.
fn installed_version(paths: &Paths) -> Option<String> {
    cg_setup::version::read_installed(&paths.binary)
        .expect("the binary's version is readable")
        .and_then(|version| version.product_version)
}

/// The record preflight writes and configure deletes.
fn record(paths: &Paths) -> PathBuf {
    paths.product_root.join("agent").join("setup-attempt.json")
}

/// After a fresh installation: operational (0), one enrollment, an online
/// heartbeat, the service as configure leaves it, and one program listed,
/// the setup at this version, the MSI's entry hidden.
fn install_operational(host: &mut Host, servers: &Servers, setup: &Path) -> Outcome {
    let bootstrap = servers.bootstrap("bootstrap.toml");
    let outcome = host.setup(
        "install",
        setup,
        &[&format!("CG_BOOTSTRAP={}", bootstrap.display())],
    );
    assert_eq!(outcome.code, 0, "operational\n{}", outcome.summary());
    assert_eq!(servers.enrollments(), 1, "one enrollment");
    assert!(servers.online() >= 1, "an online heartbeat came");
    assert_operational_service("a fresh installation");
    outcome
}

// --- The token's canary --------------------------------------------------------------

/// Whether `bytes` holds `canary` as UTF-8 or UTF-16LE.
fn holds(bytes: &[u8], canary: &str) -> bool {
    let utf8 = canary.as_bytes();
    let utf16: Vec<u8> = canary.encode_utf16().flat_map(u16::to_le_bytes).collect();
    bytes.windows(utf8.len()).any(|w| w == utf8) || bytes.windows(utf16.len()).any(|w| w == utf16)
}

/// The files under `root` that hold the canary, and how many could not be
/// read.
fn scan_tree(root: &Path, canary: &str, hits: &mut Vec<String>, unread: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(root) else {
        unread.push(root.display().to_string());
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            unread.push(path.display().to_string());
            continue;
        };
        if kind.is_symlink() {
            continue;
        }
        if kind.is_dir() {
            scan_tree(&path, canary, hits, unread);
        } else {
            match std::fs::read(&path) {
                Ok(bytes) if holds(&bytes, canary) => hits.push(path.display().to_string()),
                Ok(_) => {}
                Err(_) => unread.push(path.display().to_string()),
            }
        }
    }
}

/// The registry's keys where `canary_hits` looks for the canary, as
/// `reg.exe` names them.
const CANARY_KEYS: [&str; 7] = [
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer",
    r"HKLM\SOFTWARE\Classes\Installer",
    r"HKLM\SYSTEM\CurrentControlSet\Services\CyberGuardAgent",
    r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
    r"HKCU",
];

/// The places of the Amendment 2026-11-12 (second)'s *Tests* where the
/// canary is found, but the bootstrap file and the staged and adopted
/// configuration: Burn's and Windows Installer's logs (`logs`), the temporary
/// folders, the package cache, Windows Installer's cache and the data root;
/// the registry's installation, uninstallation, `RunOnce`, service,
/// environment and current-user keys, where Windows Installer keeps a
/// product's properties, each read by `reg query /f` and by the registry's
/// own interface, every value's data as stored (the Amendment 2026-12-04
/// (second)); and the latest entries of the Application, System and
/// PowerShell logs.
fn canary_hits(servers: &Servers, paths: &Paths, logs: &Path) -> Vec<String> {
    let canary = servers.canary.as_str();
    let mut hits = Vec::new();
    let mut unread = Vec::new();
    let windows = PathBuf::from(std::env::var_os("SystemRoot").expect("%SystemRoot%"));
    for root in [
        logs.to_path_buf(),
        std::env::temp_dir(),
        windows.join("Temp"),
        windows.join("SystemTemp"),
        program_data().join("Package Cache"),
        windows.join("Installer"),
        paths.product_root.clone(),
    ] {
        scan_tree(&root, canary, &mut hits, &mut unread);
    }
    // What could not be read, such as a file in use or the identity only
    // SYSTEM reaches, is listed for the record; it holds no hit.
    eprintln!(
        "the canary's scan: {} files or folders could not be read: {:?}",
        unread.len(),
        &unread[..unread.len().min(40)]
    );
    let operator = servers.operator.path().display().to_string();
    let config = paths.config.display().to_string();
    let staged = format!("{config}.setup");
    hits.retain(|hit| !hit.starts_with(&operator) && *hit != config && *hit != staged);
    let mut unread = Vec::new();
    for key in CANARY_KEYS {
        let output = Command::new("reg.exe")
            .args(["query", key, "/s", "/f", canary])
            .output()
            .expect("run reg.exe");
        if String::from_utf8_lossy(&output.stdout).contains(canary) {
            hits.push(format!("registry {key}"));
        }
        for path in registry_hits(key, canary, &mut unread) {
            let hit = format!("registry {path}");
            if !hits.contains(&hit) {
                hits.push(hit);
            }
        }
    }
    eprintln!(
        "the canary's scan: {} registry keys or values could not be read: {:?}",
        unread.len(),
        &unread[..unread.len().min(40)]
    );
    for log in [
        "Application",
        "System",
        "Microsoft-Windows-PowerShell/Operational",
    ] {
        let output = Command::new("wevtutil.exe")
            .args(["qe", log, "/c:2000", "/rd:true", "/f:text"])
            .output()
            .expect("run wevtutil.exe");
        assert!(output.status.success(), "wevtutil reads {log}");
        if String::from_utf8_lossy(&output.stdout).contains(canary) {
            hits.push(format!("event log {log}"));
        }
    }
    hits
}

/// A registry key opened to be read, in the 64-bit view, closed on drop.
struct RegistryKey(HKEY);

impl RegistryKey {
    /// The key `name` under `parent`: `None` when it does not exist, the
    /// Win32 error when it exists and cannot be opened.
    fn open(parent: HKEY, name: &[u16]) -> Result<Option<RegistryKey>, u32> {
        use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
        use windows_sys::Win32::System::Registry::{RegOpenKeyExW, KEY_READ, KEY_WOW64_64KEY};
        let name: Vec<u16> = name.iter().copied().chain(Some(0)).collect();
        let mut handle = std::ptr::null_mut();
        // SAFETY: a NUL-terminated name and an out-value, owned below.
        let error = unsafe {
            RegOpenKeyExW(
                parent,
                name.as_ptr(),
                0,
                KEY_READ | KEY_WOW64_64KEY,
                &mut handle,
            )
        };
        match error {
            0 => Ok(Some(RegistryKey(handle))),
            ERROR_FILE_NOT_FOUND => Ok(None),
            error => Err(error),
        }
    }
}

impl Drop for RegistryKey {
    fn drop(&mut self) {
        // SAFETY: a key this value owns, closed once.
        unsafe { windows_sys::Win32::System::Registry::RegCloseKey(self.0) };
    }
}

/// The predefined key, and the path under it, of a key as `reg.exe` names
/// it.
fn registry_root(key: &str) -> (HKEY, &str) {
    match key.split_once('\\') {
        Some(("HKLM", path)) => (HKEY_LOCAL_MACHINE, path),
        Some(("HKCU", path)) => (HKEY_CURRENT_USER, path),
        None if key == "HKCU" => (HKEY_CURRENT_USER, ""),
        _ => panic!("{key}: not a key of HKLM or HKCU"),
    }
}

/// The registry's own limit on a key's depth, past which a key is listed as
/// not read.
const REGISTRY_DEPTH: usize = 512;

/// The keys, `key` as `reg.exe` names it and every subkey under it, that
/// hold `canary` in a subkey's name, a value's name or a value's data as
/// stored, of every type, read by the registry's own interface in the 64-bit
/// view (the Amendment 2026-12-04 (second)), each named by its own path. A
/// key that does not exist holds nothing; one that exists and cannot be
/// read, or a value that cannot be, is listed in `unread`.
fn registry_hits(key: &str, canary: &str, unread: &mut Vec<String>) -> Vec<String> {
    let (root, path) = registry_root(key);
    let mut hits = Vec::new();
    match RegistryKey::open(root, &path.encode_utf16().collect::<Vec<u16>>()) {
        Ok(Some(opened)) => read_key(&opened, key, canary, 0, &mut hits, unread),
        Ok(None) => {}
        Err(error) => unread.push(format!("{key}: Win32 error {error}")),
    }
    hits
}

/// `key`, whose path is `path`, and its subkeys, as `registry_hits` reads
/// them.
fn read_key(
    key: &RegistryKey,
    path: &str,
    canary: &str,
    depth: usize,
    hits: &mut Vec<String>,
    unread: &mut Vec<String>,
) {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS};
    use windows_sys::Win32::System::Registry::{RegEnumKeyExW, RegEnumValueW, RegQueryInfoKeyW};
    let bytes =
        |name: &[u16]| -> Vec<u8> { name.iter().flat_map(|unit| unit.to_le_bytes()).collect() };
    let (mut longest_name, mut longest_data) = (0u32, 0u32);
    // SAFETY: an open key and two out-values; the rest are not asked for.
    let error = unsafe {
        RegQueryInfoKeyW(
            key.0,
            null_mut(),
            null_mut(),
            null(),
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut longest_name,
            &mut longest_data,
            null_mut(),
            null_mut(),
        )
    };
    if error != 0 {
        unread.push(format!("{path}: Win32 error {error}"));
        return;
    }
    let mut held = false;
    // A value written since may outgrow the buffers: a value's name has at
    // most 16,383 characters, and the call gives the data's size.
    let mut name = vec![0u16; longest_name as usize + 1];
    let mut data = vec![0u8; longest_data.max(1) as usize];
    let (mut index, mut retries) = (0u32, 0);
    loop {
        let mut name_size = name.len() as u32;
        let mut data_size = data.len() as u32;
        // SAFETY: buffers of `name_size` units and `data_size` bytes; the
        // type is not asked for.
        let error = unsafe {
            RegEnumValueW(
                key.0,
                index,
                name.as_mut_ptr(),
                &mut name_size,
                null(),
                null_mut(),
                data.as_mut_ptr(),
                &mut data_size,
            )
        };
        match error {
            0 => {
                held |= holds(&bytes(&name[..name_size as usize]), canary)
                    || holds(&data[..data_size as usize], canary);
                (index, retries) = (index + 1, 0);
            }
            ERROR_MORE_DATA if retries < 4 => {
                name.resize(16_384, 0);
                data.resize(data.len().max(data_size as usize), 0);
                retries += 1;
            }
            ERROR_NO_MORE_ITEMS => break,
            error => {
                unread.push(format!("{path}: value {index}: Win32 error {error}"));
                (index, retries) = (index + 1, 0);
            }
        }
    }
    let mut subkeys = Vec::new();
    for index in 0u32.. {
        let mut name = [0u16; 256];
        let mut size = name.len() as u32;
        // SAFETY: a buffer of `size` units; the rest are not asked for.
        let error = unsafe {
            RegEnumKeyExW(
                key.0,
                index,
                name.as_mut_ptr(),
                &mut size,
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        match error {
            0 => subkeys.push(name[..size as usize].to_vec()),
            ERROR_NO_MORE_ITEMS => break,
            error => {
                unread.push(format!("{path}: subkey {index}: Win32 error {error}"));
                break;
            }
        }
    }
    held |= subkeys.iter().any(|name| holds(&bytes(name), canary));
    if held {
        hits.push(path.to_string());
    }
    for name in subkeys {
        let child = format!(r"{path}\{}", String::from_utf16_lossy(&name));
        if depth + 1 >= REGISTRY_DEPTH {
            unread.push(format!("{child}: deeper than {REGISTRY_DEPTH} keys"));
            continue;
        }
        match RegistryKey::open(key.0, &name) {
            Ok(Some(opened)) => read_key(&opened, &child, canary, depth + 1, hits, unread),
            Ok(None) => {}
            Err(error) => unread.push(format!("{child}: Win32 error {error}")),
        }
    }
}

// --- The tests -----------------------------------------------------------------------

/// A fresh installation, operational, its registration and where the token
/// is not; a default uninstallation; a reinstallation over the preserved
/// identity with no new enrollment (point 1 and *Tests*).
#[test]
fn package_bundle_a_fresh_installation_keeps_the_token_and_survives_a_reinstallation() {
    let setups = setups();
    let mut host = Host::take("fresh");
    let servers = Servers::start();
    let version = release_version();

    // The registry sampled for the canary while the setup applies, where
    // Burn writes its resume command line and its RunOnce entry.
    let sampling = Arc::new(AtomicBool::new(true));
    let sampler = {
        let (sampling, canary) = (sampling.clone(), servers.canary.clone());
        std::thread::spawn(move || {
            let mut seen = Vec::new();
            let mut unread = std::collections::BTreeSet::new();
            while sampling.load(Ordering::SeqCst) {
                for key in [
                    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                ] {
                    let output = Command::new("reg.exe")
                        .args(["query", key, "/s", "/f", &canary])
                        .output()
                        .expect("run reg.exe");
                    if String::from_utf8_lossy(&output.stdout).contains(&canary) {
                        seen.push(key.to_string());
                    }
                    // The registry's own reading too (the Amendment
                    // 2026-12-04 (second)). What it cannot read, such as a
                    // key the setup deletes while it is read, holds no hit
                    // and is listed for the record.
                    let mut missed = Vec::new();
                    seen.extend(registry_hits(key, &canary, &mut missed));
                    unread.extend(missed);
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            eprintln!(
                "the sampler: {} registry keys or values could not be read: {:?}",
                unread.len(),
                unread.iter().take(40).collect::<Vec<_>>()
            );
            seen
        })
    };
    let outcome = install_operational(&mut host, &servers, &setups.current);
    sampling.store(false, Ordering::SeqCst);
    let seen = sampler.join().expect("the sampler");
    assert!(
        seen.is_empty(),
        "the canary in the registry while applying: {seen:?}"
    );

    // The chain as built (point 1): preflight rolled back by the reversal,
    // the MSI with the chain's property, the purge installed, purge with no
    // option, and rolled back by its uninstallation (the Amendment
    // 2026-11-15, point 2), configure rolled back by nothing.
    let burn = outcome.burn();
    for (package, action) in [
        ("Preflight", "execute: Install, rollback: Uninstall,"),
        ("Agent", "execute: Install, rollback: Uninstall,"),
        ("Purge", "execute: Install, rollback: Uninstall,"),
        ("Configure", "execute: Install, rollback: None,"),
    ] {
        let line = plan(&burn, package);
        assert!(line.contains(action), "{package}'s plan: {line}");
    }
    assert!(
        burn.iter().any(
            |line| line.starts_with("i301: Applying execute package: Agent, ")
                && line.contains(r#"CG_SETUP_CHAIN="1""#)
        ),
        "the MSI is run with the chain's property\n{}",
        outcome.summary()
    );

    // One program listed, the setup's, at this version; the MSI's hidden.
    let setups_listed = setups_registered();
    assert_eq!(
        visible_programs(),
        setups_listed,
        "the setup is the one program listed"
    );
    assert_eq!(
        setups_listed
            .iter()
            .map(|p| p.version.as_str())
            .collect::<Vec<_>>(),
        [version],
        "one setup, this version"
    );
    let products = msi_products();
    assert!(
        products.len() == 1 && products[0].hidden && products[0].version == version,
        "one MSI product, hidden, this version: {products:?}"
    );
    // The bundle variables are not persisted: a repair or an uninstallation
    // from the registered setup passes none (point 1).
    let variables = format!(r"{UNINSTALL_KEY}\{}\variables", setups_listed[0].key);
    for name in [
        "CG_BOOTSTRAP",
        "CG_MIGRATE_LEGACY",
        "CG_TRUST_ANCHORS",
        "CG_COMMAND_KEY",
        "CG_PURGE",
    ] {
        assert_eq!(
            registry_value(&variables, name),
            None,
            "{name} is not persisted"
        );
    }
    assert!(!cached().is_empty(), "the setup is cached");
    assert_eq!(
        installed_version(&host.paths).as_deref(),
        Some(version),
        "the binary is this version"
    );

    // The payloads Burn extracted and verified, where it runs them: the raw
    // executables, digest for digest, and cg-setup loading its imports from
    // the system directory alone (point 10).
    let cache = program_data().join("Package Cache");
    let raw_setup = std::fs::read(input("CG_TEST_SETUP_EXE")).expect("the raw cg-setup.exe");
    for step in ["preflight", "purge", "configure"] {
        let folders = step_folders(step);
        assert_eq!(folders.len(), 1, "one cached {step}: {folders:?}");
        let carried = cache.join(&folders[0]).join(step).join("cg-setup.exe");
        assert_eq!(
            digest(
                &std::fs::read(&carried).unwrap_or_else(|e| panic!("{}: {e}", carried.display()))
            ),
            digest(&raw_setup),
            "{step}'s cg-setup.exe is the raw executable"
        );
        assert_eq!(
            fixtures::dependent_load_flags(&carried),
            Some(LOAD_LIBRARY_SEARCH_SYSTEM32),
            "{step}'s cg-setup.exe loads its imports from the system directory"
        );
    }
    let msi = input("CG_TEST_MSI");
    let msi_name = msi.file_name().expect("the MSI's name").to_owned();
    let cached_msi: Vec<PathBuf> = std::fs::read_dir(&cache)
        .expect("the package cache")
        .flatten()
        .map(|entry| entry.path().join(&msi_name))
        .filter(|path| path.is_file())
        .collect();
    assert_eq!(cached_msi.len(), 1, "one cached MSI: {cached_msi:?}");
    assert_eq!(
        digest(&std::fs::read(&cached_msi[0]).expect("the cached MSI")),
        digest(&std::fs::read(&msi).expect("the MSI")),
        "the MSI is the one built"
    );
    assert_eq!(
        digest(&std::fs::read(&host.paths.binary).expect("the binary")),
        digest(&std::fs::read(input("CG_TEST_AGENT_EXE")).expect("the raw executable")),
        "the installed binary is the raw agent executable"
    );
    assert!(
        !exists(&record(&host.paths)),
        "configure deleted the record"
    );

    // The token: in the bootstrap file and the configuration alone.
    let enrolled = servers
        .enroll()
        .enroll_received()
        .iter()
        .any(|request| request.to_string().contains(&servers.canary));
    assert!(
        enrolled,
        "the enrollment carried the token: the canary is the token"
    );
    let hits = canary_hits(&servers, &host.paths, &host.logs);
    assert!(
        hits.is_empty(),
        "the token found after the installation: {hits:?}"
    );

    // A default uninstallation: the program, the MSI, the service, the
    // binary and the cache removed; the data root kept (§Operational §4).
    let outcome = host.setup("uninstall", &setups.current, &["-uninstall"]);
    assert_eq!(outcome.code, 0, "{}", outcome.summary());
    assert!(
        !applied(&outcome.burn(), "execute", "Preflight")
            && !applied(&outcome.burn(), "execute", "Configure"),
        "on uninstall neither step runs (item 1)\n{}",
        outcome.summary()
    );
    assert_chain_property(&outcome);
    assert!(programs().is_empty(), "no program listed: {:?}", programs());
    assert!(
        open_service(PRODUCT_SERVICE, SERVICE_QUERY_STATUS).is_err(),
        "the service is removed"
    );
    assert!(
        !exists(&host.paths.program_files_root),
        "the binary is removed"
    );
    assert!(cached().is_empty(), "the cache is removed: {:?}", cached());
    assert!(exists(&host.paths.product_root), "the data root is kept");
    let hits = canary_hits(&servers, &host.paths, &host.logs);
    assert!(
        hits.is_empty(),
        "the token found after the uninstallation: {hits:?}"
    );

    // A reinstallation over the preserved identity, with no input: no new
    // enrollment, operational again.
    let online = servers.online();
    let outcome = host.setup("reinstall", &setups.current, &[]);
    assert_eq!(outcome.code, 0, "{}", outcome.summary());
    assert_eq!(servers.enrollments(), 1, "no new enrollment");
    assert!(
        servers.wait_online_beyond(online, Duration::from_secs(5)),
        "the reinstalled agent heartbeats"
    );
    assert_operational_service("the reinstallation");
}

/// Preflight's refusals pass through Burn with the reversal run, and leave
/// nothing registered, cached, installed or created (points 1 and 2): no
/// input (22), an anchor the fingerprints do not match (25), a quote in a
/// bundle variable that adds an option (40), a migration variable (28,
/// SPEC-024 Amendment 2026-11-20, point 2), and a command key that is not one
/// beside a bootstrap file that is right (24, install_ac_021). Burn refuses to
/// set its own variables from the command line.
#[test]
fn package_bundle_refusals_pass_through_with_the_reversal() {
    let setups = setups();
    let mut host = Host::take("refusals");
    let servers = Servers::start();
    let wrong = servers.bootstrap_with("wrong.toml", &format!("sha256:{}", "0".repeat(64)));
    let bootstrap = servers.bootstrap("quoted.toml");
    let cases: [(&str, Vec<String>, i32); 6] = [
        ("no-input", vec![], 22),
        (
            "wrong-anchor",
            vec![format!("CG_BOOTSTRAP={}", wrong.display())],
            25,
        ),
        (
            "quote",
            vec![format!(
                "CG_BOOTSTRAP={}\" --migrate-legacy=\"remove",
                bootstrap.display()
            )],
            40,
        ),
        ("ui-level", vec!["WixBundleUILevel=4".to_string()], 22),
        ("migration", vec!["CG_MIGRATE_LEGACY=keep".to_string()], 28),
        (
            "command-key",
            vec![
                format!("CG_BOOTSTRAP={}", bootstrap.display()),
                CommandKey::of(7).malformed(),
            ],
            24,
        ),
    ];
    for (name, arguments, code) in cases {
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let outcome = host.setup(name, &setups.current, &arguments);
        let burn = outcome.burn();
        assert_eq!(outcome.code, code, "{name}\n{}", outcome.summary());
        assert_failed_step(&outcome, "Preflight", code as u32);
        assert_eq!(
            exits(&burn, "Preflight"),
            [code as u32, 0],
            "{name}: preflight, then its reversal\n{}",
            outcome.summary()
        );
        assert!(
            burn.iter().any(|line| line
                .starts_with("i301: Applying rollback package: Preflight, action: Uninstall, ")
                && line.ends_with(r#"cg-setup.exe" reverse'"#)),
            "{name}: Burn ran the reversal\n{}",
            outcome.summary()
        );
        assert_eq!(
            results(&burn, "rollback", "Preflight"),
            ["0x0"],
            "{name}: the reversal succeeded"
        );
        assert!(
            !applied(&burn, "execute", "Agent"),
            "{name}: the MSI did not run"
        );
        assert!(
            programs().is_empty(),
            "{name}: nothing registered: {:?}",
            programs()
        );
        assert!(
            cached().is_empty(),
            "{name}: nothing cached: {:?}",
            cached()
        );
        assert!(
            open_service(PRODUCT_SERVICE, SERVICE_QUERY_STATUS).is_err(),
            "{name}: no service"
        );
        assert!(!exists(&host.paths.product_root), "{name}: no data root");
        if name == "ui-level" {
            // The setup's window as Burn set it, not the variable given
            // (SPEC-024 Amendment 2026-11-13, point 1).
            assert_ui_level(&outcome, "2");
            assert!(
                burn.iter().any(|line| {
                    line
                    == "e000: Ignoring attempt to set non-overridable variable: 'WixBundleUILevel'."
                }),
                "Burn ignores its own variable on the command line\n{}",
                outcome.summary()
            );
        }
    }
    assert_eq!(servers.enrollments(), 0, "no enrollment");
}

/// SPEC-024 Amendment 2026-11-20, point 2: the setup run with a non-empty
/// `CG_MIGRATE_LEGACY` and `CG_TRUST_ANCHORS` on a console installation's
/// layout is 28 at preflight, with its reversal: no migration route, the MSI
/// not run, nothing registered or cached, no service, and the layout's names
/// and contents as they were.
#[test]
fn package_bundle_a_migration_variable_is_28_on_a_console_layout() {
    let setups = setups();
    let mut host = Host::take("migration");
    let data_root = data_root(&host.paths);
    std::fs::create_dir_all(&data_root).expect("a console layout's data root");
    let files = [
        "agent.toml",
        "server-ca.pem",
        "cert.pem",
        "key.dat",
        "identity.json",
    ];
    for name in files {
        std::fs::write(data_root.join(name), format!("s86 console {name}")).expect("a file");
    }
    let listing = |root: &Path| -> Vec<(String, Vec<u8>)> {
        let mut names: Vec<(String, Vec<u8>)> = std::fs::read_dir(root)
            .expect("the data root lists")
            .map(|entry| {
                let path = entry.expect("an entry").path();
                let bytes = std::fs::read(&path).unwrap_or_default();
                (path.display().to_string(), bytes)
            })
            .collect();
        names.sort();
        names
    };
    let before = listing(&data_root);
    let anchors = format!("CG_TRUST_ANCHORS=sha256:{}", "a".repeat(64));
    let outcome = host.setup(
        "console",
        &setups.current,
        &["CG_MIGRATE_LEGACY=keep", anchors.as_str()],
    );
    let burn = outcome.burn();
    assert_eq!(outcome.code, 28, "{}", outcome.summary());
    assert_failed_step(&outcome, "Preflight", 28);
    assert_eq!(
        exits(&burn, "Preflight"),
        [28, 0],
        "preflight, then its reversal\n{}",
        outcome.summary()
    );
    assert!(!applied(&burn, "execute", "Agent"), "the MSI did not run");
    assert!(
        programs().is_empty(),
        "nothing registered: {:?}",
        programs()
    );
    assert!(cached().is_empty(), "nothing cached: {:?}", cached());
    assert!(
        open_service(PRODUCT_SERVICE, SERVICE_QUERY_STATUS).is_err(),
        "no service"
    );
    assert_eq!(
        listing(&data_root),
        before,
        "the console layout is unchanged"
    );
    for name in ["agent.migrating", "agent.legacy"] {
        assert!(
            !exists(&host.paths.product_root.join(name)),
            "{name} was not created"
        );
    }
}

/// An upgrade with no new enrollment, then a downgrade Burn refuses with
/// 1638 before any package runs (points 1 and 4).
#[test]
fn package_bundle_an_upgrade_and_a_refused_downgrade() {
    let setups = setups();
    let mut host = Host::take("upgrade");
    let servers = Servers::start();
    install_operational(&mut host, &servers, &setups.current);
    let installed = setups_registered();

    let outcome = host.setup("upgrade", &setups.next, &[]);
    let burn = outcome.burn();
    assert_eq!(outcome.code, 0, "{}", outcome.summary());
    for step in ["Preflight", "Configure"] {
        assert_eq!(
            exits(&burn, step),
            [0],
            "{step} runs on an upgrade (item 1)"
        );
    }
    assert_chain_property(&outcome);
    assert_eq!(
        results(&burn, "execute", &installed[0].key),
        ["0x0"],
        "the installed setup was removed by the upgrade\n{}",
        outcome.summary()
    );
    assert_eq!(servers.enrollments(), 1, "no new enrollment");
    assert_eq!(
        installed_version(&host.paths).as_deref(),
        Some(NEXT_VERSION)
    );
    let listed = setups_registered();
    assert!(
        listed.len() == 1 && listed[0].version == NEXT_VERSION && listed[0].key != installed[0].key,
        "the higher setup alone: {listed:?}"
    );
    assert_eq!(
        msi_products()
            .iter()
            .map(|p| p.version.as_str())
            .collect::<Vec<_>>(),
        [NEXT_VERSION]
    );
    let running = assert_operational_service("the upgrade");

    let outcome = host.setup("downgrade", &setups.current, &[]);
    let burn = outcome.burn();
    assert_eq!(outcome.code, ERROR_PRODUCT_VERSION, "{}", outcome.summary());
    assert!(
        burn.iter().any(|line| line
            .starts_with("w224: Plan skipped due to related bundle of plan type Downgrade")),
        "Burn refused the downgrade itself\n{}",
        outcome.summary()
    );
    assert!(
        !burn.iter().any(|line| line.starts_with("i301: ")),
        "no package ran\n{}",
        outcome.summary()
    );
    assert_eq!(
        installed_version(&host.paths).as_deref(),
        Some(NEXT_VERSION)
    );
    assert_eq!(setups_registered(), listed, "the higher setup stays alone");
    assert_eq!(
        assert_operational_service("the refused downgrade").pid,
        running.pid,
        "the agent was not restarted"
    );
}

/// The restores of point 3: an upgrade whose MSI fails inside its
/// transaction (1603) and an upgrade preflight refuses (30) each end with the
/// installed setup run again, its agent operational with its DACL and
/// failure actions; an upgrade whose configure fails (44), after the
/// rollback boundary, runs no reversal, and the installed setup's own
/// preflight refuses the downgrade (29), the higher agent running and both
/// setups registered.
#[test]
fn package_bundle_failed_upgrades_restore_the_installed_setup() {
    let setups = setups();
    let mut host = Host::take("restore");
    let servers = Servers::start();
    let version = release_version();
    install_operational(&mut host, &servers, &setups.current);
    let installed = setups_registered();
    let old = installed[0].key.clone();

    // The machine's paths, read apart from the host the closure would borrow.
    let paths = Paths::machine();
    let assert_restored = |outcome: &Outcome, context: &str| {
        let burn = outcome.burn();
        assert_eq!(
            results(&burn, "rollback", "Preflight"),
            ["0x0"],
            "{context}: the reversal ran and succeeded\n{}",
            outcome.summary()
        );
        assert_eq!(
            results(&burn, "rollback", &old),
            ["0x0"],
            "{context}: Burn ran the installed setup again\n{}",
            outcome.summary()
        );
        let restore = outcome.restore(&old);
        assert_eq!(
            exits(&restore, "Preflight"),
            [0],
            "{context}: the restore's preflight"
        );
        assert_eq!(
            exits(&restore, "Configure"),
            [0],
            "{context}: the restore's configure"
        );
        assert_eq!(
            installed_version(&paths).as_deref(),
            Some(version),
            "{context}"
        );
        assert_eq!(
            setups_registered(),
            installed,
            "{context}: the installed setup alone"
        );
        assert_eq!(
            msi_products()
                .iter()
                .map(|p| p.version.as_str())
                .collect::<Vec<_>>(),
            [version],
            "{context}: the installed MSI"
        );
        assert_operational_service(context);
        assert!(!exists(&record(&paths)), "{context}: no record left");
    };

    let outcome = host.setup("injected-failure", &setups.failing, &[]);
    assert_eq!(outcome.code, ERROR_INSTALL_FAILURE, "{}", outcome.summary());
    assert_failed_step(&outcome, "Agent", ERROR_INSTALL_FAILURE as u32);
    assert!(
        outcome.msi_log().contains(INJECTED_FAILURE),
        "the MSI failed in its injected action"
    );
    assert_restored(&outcome, "the MSI's failure");

    let bootstrap = servers.bootstrap("again.toml");
    let outcome = host.setup(
        "refused",
        &setups.next,
        &[&format!("CG_BOOTSTRAP={}", bootstrap.display())],
    );
    assert_eq!(outcome.code, 30, "{}", outcome.summary());
    assert_failed_step(&outcome, "Preflight", 30);
    assert_eq!(exits(&outcome.burn(), "Preflight"), [30, 0]);
    assert!(
        !applied(&outcome.burn(), "execute", "Agent"),
        "the MSI did not run"
    );
    assert_restored(&outcome, "preflight's refusal");
    assert_eq!(servers.enrollments(), 1, "no new enrollment");

    servers.reject.store(true, Ordering::SeqCst);
    let outcome = host.setup("configure-fails", &setups.next, &[]);
    let burn = outcome.burn();
    assert_eq!(outcome.code, 44, "{}", outcome.summary());
    assert_failed_step(&outcome, "Configure", 44);
    assert!(
        !applied(&burn, "rollback", "Preflight") && !applied(&burn, "rollback", "Configure"),
        "no reversal after the rollback boundary\n{}",
        outcome.summary()
    );
    assert!(
        applied(&burn, "rollback", &old),
        "the installed setup ran again"
    );
    let restore = outcome.restore(&old);
    assert_eq!(
        exits(&restore, "Preflight"),
        [29, 0],
        "the installed setup's preflight refuses the downgrade, then reverses"
    );
    assert!(!applied(&restore, "execute", "Configure"));
    assert!(
        !exists(&record(&paths)),
        "the installed setup's preflight refused before its record"
    );
    assert_eq!(
        installed_version(&host.paths).as_deref(),
        Some(NEXT_VERSION)
    );
    let mut versions: Vec<String> = setups_registered().into_iter().map(|p| p.version).collect();
    versions.sort();
    assert_eq!(
        versions,
        [version, NEXT_VERSION],
        "both setups stay registered"
    );
    assert_eq!(
        service_facts().state,
        SERVICE_RUNNING,
        "the higher agent runs"
    );
    servers.reject.store(false, Ordering::SeqCst);
}

/// Point 9 (#157): a second build of the installed version replaces the
/// first, the later MSI removing the earlier inside its own transaction; one
/// setup and one MSI left, the agent running, no new enrollment.
#[test]
fn package_bundle_a_second_build_of_the_same_version_replaces_the_first() {
    let setups = setups();
    let mut host = Host::take("rebuilt");
    let servers = Servers::start();
    let version = release_version();
    install_operational(&mut host, &servers, &setups.current);
    let (first_setup, first_msi) = (setups_registered(), msi_products());

    let outcome = host.setup("rebuilt", &setups.rebuilt, &[]);
    assert_eq!(outcome.code, 0, "{}", outcome.summary());
    let msi_log = outcome.msi_log();
    let detected = format!(
        "PROPERTY CHANGE: Adding WIX_UPGRADE_DETECTED property. Its value is '{}'.",
        first_msi[0].key
    );
    assert!(
        msi_log.contains(&detected),
        "the later MSI found the earlier one of its version, to remove it in its own transaction"
    );
    let (setup_now, msi_now) = (setups_registered(), msi_products());
    assert!(
        setup_now.len() == 1
            && setup_now[0].key != first_setup[0].key
            && setup_now[0].version == version,
        "one setup, the later build: {setup_now:?}"
    );
    assert!(
        msi_now.len() == 1 && msi_now[0].key != first_msi[0].key && msi_now[0].version == version,
        "one MSI, the later build: {msi_now:?}"
    );
    let earlier = burn_lines(
        outcome
            .log_named(&format!("{}.log", first_setup[0].key))
            .expect("the earlier setup's uninstallation log"),
    );
    let detected: Vec<&String> = earlier
        .iter()
        .filter(|line| line.starts_with("i101: Detected package: Agent, state: "))
        .collect();
    assert!(
        !detected.is_empty()
            && detected
                .iter()
                .all(|line| !line.starts_with("i101: Detected package: Agent, state: Present,")),
        "the earlier setup found its MSI already removed\n{}",
        chain(&earlier).join("\n")
    );
    for step in ["preflight", "purge", "configure"] {
        assert_eq!(
            step_folders(step).len(),
            1,
            "the later build's {step} stays cached: {:?}",
            cached()
        );
    }
    assert_eq!(servers.enrollments(), 1, "no new enrollment");
    assert_operational_service("the second build");

    let outcome = host.setup("rebuilt-repair", &setups.rebuilt, &["-repair"]);
    assert_eq!(outcome.code, 0, "{}", outcome.summary());
    assert_operational_service("the second build's repair");
}

/// A repair runs the same build again: a changed binary, start type and
/// failure actions restored, with no new enrollment (point 9).
#[test]
fn package_bundle_a_repair_restores_the_binary_and_the_service() {
    let setups = setups();
    let mut host = Host::take("repair");
    let servers = Servers::start();
    install_operational(&mut host, &servers, &setups.current);
    let raw = std::fs::read(input("CG_TEST_AGENT_EXE")).expect("the raw executable");

    let stopped = Command::new("sc.exe")
        .args(["stop", PRODUCT_SERVICE])
        .status()
        .expect("sc stop");
    assert!(stopped.success(), "sc stop");
    assert!(
        wait_for_state(SERVICE_STOPPED, Duration::from_secs(90)),
        "the agent stops"
    );
    let mut changed = raw.clone();
    changed.extend_from_slice(b"changed");
    // The stopped agent's process may still be closing its image.
    let deadline = Instant::now() + Duration::from_secs(30);
    while let Err(error) = std::fs::write(&host.paths.binary, &changed) {
        assert!(Instant::now() < deadline, "change the binary: {error}");
        std::thread::sleep(Duration::from_millis(500));
    }
    for arguments in [
        &["config", PRODUCT_SERVICE, "start=", "demand"][..],
        &["failure", PRODUCT_SERVICE, "reset=", "0", "actions=", ""],
    ] {
        let status = Command::new("sc.exe")
            .args(arguments)
            .status()
            .expect("run sc.exe");
        assert!(status.success(), "sc {arguments:?}");
    }
    assert_ne!(
        service_facts().failure_actions,
        configured_failure_actions(),
        "the failure actions changed"
    );

    let outcome = host.setup("repair", &setups.current, &["-repair"]);
    assert_eq!(outcome.code, 0, "{}", outcome.summary());
    for step in ["Preflight", "Configure"] {
        assert_eq!(
            exits(&outcome.burn(), step),
            [0],
            "{step} runs on a repair (item 1)"
        );
    }
    assert_chain_property(&outcome);
    assert_eq!(
        std::fs::read(&host.paths.binary).expect("the binary"),
        raw,
        "the binary is restored"
    );
    assert_operational_service("the repair");
    assert_eq!(servers.enrollments(), 1, "no new enrollment");
}

/// Point 7 (#156): an uninstallation while the agent's final request never
/// answers, under a request timeout of 55 seconds, which Windows Installer
/// waits out past its own 30 seconds, then removes the service and the
/// binary.
#[test]
fn package_bundle_an_uninstallation_waits_out_a_final_request_that_never_answers() {
    let setups = setups();
    let mut host = Host::take("stalled");
    let servers = Servers::start();
    install_operational(&mut host, &servers, &setups.current);

    // A configuration an administrator edited, as a migrated one can be.
    let text =
        std::fs::read_to_string(&host.paths.config).expect("agent.toml, as an administrator");
    let mut table: toml::Table = text.parse().expect("agent.toml is TOML");
    table
        .entry("heartbeat")
        .or_insert_with(|| toml::Value::Table(toml::Table::new()))
        .as_table_mut()
        .expect("a table")
        .insert("request_timeout_seconds".into(), toml::Value::Integer(55));
    std::fs::write(&host.paths.config, toml::to_string(&table).expect("TOML"))
        .expect("edit agent.toml");
    let status = Command::new("sc.exe")
        .args(["stop", PRODUCT_SERVICE])
        .status()
        .expect("sc stop");
    assert!(status.success() && wait_for_state(SERVICE_STOPPED, Duration::from_secs(90)));
    let online = servers.online();
    let status = Command::new("sc.exe")
        .args(["start", PRODUCT_SERVICE])
        .status()
        .expect("sc start");
    assert!(status.success(), "sc start");
    assert!(
        servers.wait_online_beyond(online, Duration::from_secs(90)),
        "the agent heartbeats under the edited configuration"
    );

    servers.stall.store(true, Ordering::SeqCst);
    let outcome = host.setup("uninstall", &setups.current, &["-uninstall"]);
    assert_eq!(outcome.code, 0, "{}", outcome.summary());
    assert!(
        outcome.took > Duration::from_secs(40) && outcome.took < Duration::from_secs(120),
        "Windows Installer waited past its 30 seconds for the agent's bounded stop: {:.1} s",
        outcome.took.as_secs_f64()
    );
    assert!(programs().is_empty(), "no program listed: {:?}", programs());
    assert!(
        open_service(PRODUCT_SERVICE, SERVICE_QUERY_STATUS).is_err(),
        "the service is removed"
    );
    assert!(
        !exists(&host.paths.program_files_root),
        "the binary is removed"
    );
    let (renames, _) = cg_setup::version::pending_renames();
    assert!(
        !renames
            .iter()
            .any(|name| name.to_ascii_lowercase().contains("cyberguard")),
        "no rename waits for a restart: {renames:?}"
    );
}

/// A setup whose carried payload was changed is refused before preflight
/// runs: Burn extracts and verifies its packages before any runs (point 1),
/// and no step runs, nothing is installed and no data root is created. Its
/// registration and cache are the guard's and Host's to clean.
#[test]
fn package_bundle_a_changed_payload_is_refused_before_preflight() {
    let setups = setups();
    let mut host = Host::take("changed");
    let servers = Servers::start();
    let copy = tempfile::tempdir().expect("a directory for the copy");
    let changed = copy
        .path()
        .join(setups.current.file_name().expect("the setup's name"));
    let mut bytes = std::fs::read(&setups.current).expect("the setup");
    let (start, length) = payload_container(&bytes);
    for quarter in 1..=3 {
        bytes[start + length * quarter / 4] ^= 0xFF;
    }
    std::fs::write(&changed, &bytes).expect("the changed setup");

    let bootstrap = servers.bootstrap("bootstrap.toml");
    let outcome = host.setup(
        "install",
        &changed,
        &[&format!("CG_BOOTSTRAP={}", bootstrap.display())],
    );
    assert_ne!(outcome.code, 0, "{}", outcome.summary());
    let burn = outcome.burn();
    assert!(
        burn.iter()
            .any(|line| line.starts_with("e310: Failed to verify payload")
                || line.starts_with("e312: Failed to extract payloads from container")),
        "Burn refused the changed payload\n{}",
        burn.iter()
            .filter(|line| line.starts_with('e') || line.starts_with('w'))
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(
        !burn.iter().any(|line| line.starts_with("i301: ")),
        "no package ran\n{}",
        outcome.summary()
    );
    assert!(
        open_service(PRODUCT_SERVICE, SERVICE_QUERY_STATUS).is_err(),
        "no service"
    );
    assert!(!exists(&host.paths.product_root), "no data root");
    assert!(!exists(&host.paths.program_files_root), "no binary");
    assert_eq!(servers.enrollments(), 0, "no enrollment");
}

/// Only the test build of the MSI carries a custom action: the release build
/// the setup carries has none (the Amendment 2026-11-12 (second), *Tests*).
/// Reading the packages' databases acts on nothing.
#[test]
fn package_bundle_only_the_test_msi_carries_a_custom_action() {
    assert_eq!(
        custom_actions(&input("CG_TEST_MSI")),
        Vec::<String>::new(),
        "the release MSI has no custom action"
    );
    assert_eq!(
        custom_actions(&input("CG_TEST_MSI_FAILING")),
        [INJECTED_FAILURE],
        "the test MSI has its one"
    );
}

// --- The purge (SPEC-024 Amendment 2026-11-15) ---------------------------------------

/// Burn's lines that apply the purge step in its `kind` pass (`execute` or
/// `rollback`), each naming the arguments Burn ran `cg-setup.exe` with.
fn purge_runs(lines: &[String], kind: &str) -> Vec<String> {
    let start = format!("i301: Applying {kind} package: Purge, ");
    lines
        .iter()
        .filter(|line| line.starts_with(&start))
        .cloned()
        .collect()
}

/// Whether a line of `purge_runs` ran the step's `cg-setup.exe`, from its
/// cache folder, with `arguments` alone.
fn ran_with(line: &str, arguments: &str) -> bool {
    line.ends_with(&format!(r#"\purge\cg-setup.exe" {arguments}'"#))
}

/// The lines of every log of `outcome`, Burn's, the packages' and the
/// related bundles', where a step ran with `--confirm="yes"`: point 7's
/// record of a purge, with the setup's action, the uninstallation's 4 alone
/// purging (the Amendment 2026-11-16, item 2).
fn confirmed_purges(outcome: &Outcome) -> Vec<String> {
    outcome
        .logs
        .iter()
        .flat_map(|(file, text)| {
            burn_lines(text)
                .into_iter()
                .filter(|line| line.contains(r#"purge --confirm="yes""#))
                .map(move |line| format!("{file}: {line}"))
        })
        .collect()
}

/// The purge step ran in the execute pass before the MSI did (point 2).
fn assert_purge_before_the_msi(outcome: &Outcome) {
    let burn = outcome.burn();
    let position = |start: &str| burn.iter().position(|line| line.starts_with(start));
    let purge = position("i301: Applying execute package: Purge, ");
    let msi = position("i301: Applying execute package: Agent, ");
    assert!(
        matches!((purge, msi), (Some(purge), Some(msi)) if purge < msi),
        "the purge step runs before the MSI\n{}",
        outcome.summary()
    );
}

/// The data root, beside the configuration.
fn data_root(paths: &Paths) -> PathBuf {
    paths.config.parent().expect("the data root").to_path_buf()
}

/// What install_ac_012's first half keeps on a default uninstallation, each
/// with its security descriptor: `agent.toml`, `server-ca.pem`, `logs\`, the
/// data root and `<P>`.
fn kept(paths: &Paths) -> Vec<(PathBuf, String)> {
    let data_root = data_root(paths);
    [
        paths.config.clone(),
        data_root.join("server-ca.pem"),
        data_root.join("logs"),
        data_root.clone(),
        paths.product_root.clone(),
    ]
    .into_iter()
    .map(|path| {
        assert!(exists(&path), "{} is there", path.display());
        let descriptor = descriptor_of(&path);
        (path, descriptor)
    })
    .collect()
}

/// The agent IDs of the file log's identity lines, in order (the agent's
/// `agent identity ready`, its `agent.id`); Administrators read the log.
fn identity_lines(paths: &Paths) -> Vec<String> {
    let log = data_root(paths).join("logs").join("agent.jsonl");
    let text = std::fs::read_to_string(&log).unwrap_or_else(|e| panic!("{}: {e}", log.display()));
    text.lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|line| line["fields"]["message"] == "agent identity ready")
        .map(|line| {
            line["fields"]["agent.id"]
                .as_str()
                .expect("the identity line's agent.id")
                .to_string()
        })
        .collect()
}

/// After a purge that ended 0: the setup, the MSI, the service, the binary,
/// the package cache and `<P>` gone.
fn assert_purged(host: &Host, context: &str) {
    assert!(
        programs().is_empty(),
        "{context}: no program listed: {:?}",
        programs()
    );
    assert!(
        open_service(PRODUCT_SERVICE, SERVICE_QUERY_STATUS).is_err(),
        "{context}: the service is removed"
    );
    assert!(
        !exists(&host.paths.program_files_root),
        "{context}: the binary is removed"
    );
    assert!(
        cached().is_empty(),
        "{context}: the cache is removed: {:?}",
        cached()
    );
    assert!(
        !exists(&host.paths.product_root),
        "{context}: <P> is removed"
    );
}

/// A step that exits `code` on an uninstallation: the uninstallation ends
/// with it before the MSI, and Burn's rollback of the step, `cg-setup.exe
/// purge` with no option, exits 0 (points 2 and 3).
fn assert_purge_refused_then_rolled_back(host: &Host, outcome: &Outcome, code: u32) {
    let burn = outcome.burn();
    assert_eq!(outcome.code, code as i32, "{}", outcome.summary());
    assert_failed_step(outcome, "Purge", code);
    assert_eq!(
        exits(&burn, "Purge"),
        [code, 0],
        "the step, then its rollback\n{}",
        outcome.summary()
    );
    let rollback = purge_runs(&burn, "rollback");
    assert!(
        rollback.len() == 1
            && rollback[0].starts_with("i301: Applying rollback package: Purge, action: Install, ")
            && ran_with(&rollback[0], "purge"),
        "Burn's rollback runs the step's installation, purge with no option: {rollback:?}"
    );
    assert_eq!(
        results(&burn, "rollback", "Purge"),
        ["0x0"],
        "the rollback changes nothing and exits 0"
    );
    assert!(
        !applied(&burn, "execute", "Agent"),
        "the MSI did not run\n{}",
        outcome.summary()
    );
    assert_eq!(setups_registered().len(), 1, "the setup stays registered");
    assert_eq!(msi_products().len(), 1, "the MSI stays installed");
    assert!(exists(&host.paths.binary), "the binary stays");
}

/// A directory outside `<P>` that passes the purge's checks of a directory,
/// owned by Administrators with entries for SYSTEM and Administrators alone,
/// holding a canary file of a name the purge removes in `logs\`, of one link
/// and the same owner: a purge that followed a junction to it would remove
/// both.
fn canary_directory(parent: &Path, name: &str) -> PathBuf {
    let any = cg_agent::custody::Policy {
        owners: vec![],
        allowed: vec![],
        protected: false,
    };
    let target = parent.join(name);
    cg_agent::custody::ensure_directory(&target, "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", &any)
        .expect("the canary's directory");
    cg_agent::custody::create_new_file(
        &target.join("agent.jsonl"),
        "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)",
        b"canary",
    )
    .expect("the canary");
    target
}

fn assert_canary_intact(target: &Path, context: &str) {
    assert_eq!(
        std::fs::read(target.join("agent.jsonl")).ok().as_deref(),
        Some(b"canary".as_slice()),
        "{context}: the canary in {} is intact",
        target.display()
    );
}

/// install_ac_012's first half: a default uninstallation runs the purge step
/// with no value, which changes nothing, before the MSI; it keeps
/// `agent.toml`, `server-ca.pem`, `logs\`, the data root and `<P>` with the
/// security they had; the reinstallation with no input enrolls nothing, its
/// identity line names the agent ID the first installation's did, and it
/// heartbeats to a server that verifies under the key the first enrollment
/// certified (points 2 and 3, and *Tests*).
#[test]
fn package_bundle_purge_a_default_uninstallation_keeps_the_data_and_the_identity() {
    let setups = setups();
    let mut host = Host::take("purge-default");
    let servers = Servers::start();
    install_operational(&mut host, &servers, &setups.current);
    let first = identity_lines(&host.paths);
    let id = first.first().expect("an identity line").clone();
    assert!(
        first.iter().all(|line| *line == id),
        "one agent ID: {first:?}"
    );
    let before = kept(&host.paths);

    let outcome = host.setup("uninstall", &setups.current, &["-uninstall"]);
    let burn = outcome.burn();
    assert_eq!(outcome.code, 0, "{}", outcome.summary());
    let runs = purge_runs(&burn, "execute");
    assert!(
        runs.len() == 1
            && runs[0].starts_with("i301: Applying execute package: Purge, action: Uninstall, ")
            && ran_with(&runs[0], r#"purge --confirm="" --action="4""#),
        "the step runs with no value: {runs:?}"
    );
    assert_eq!(exits(&burn, "Purge"), [0], "{}", outcome.summary());
    assert_purge_before_the_msi(&outcome);
    assert!(
        confirmed_purges(&outcome).is_empty(),
        "no step ran with yes"
    );
    assert!(programs().is_empty(), "no program listed: {:?}", programs());
    assert!(
        open_service(PRODUCT_SERVICE, SERVICE_QUERY_STATUS).is_err(),
        "the service is removed"
    );
    assert!(cached().is_empty(), "the cache is removed: {:?}", cached());
    let after: Vec<(PathBuf, String)> = before
        .iter()
        .map(|(path, _)| {
            assert!(exists(path), "{} is kept", path.display());
            (path.clone(), descriptor_of(path))
        })
        .collect();
    assert_eq!(after, before, "kept with the security they had");

    let online = servers.online();
    let outcome = host.setup("reinstall", &setups.current, &[]);
    assert_eq!(outcome.code, 0, "{}", outcome.summary());
    assert_eq!(servers.enrollments(), 1, "no second enrollment");
    // The heartbeat server verifies each envelope under the key the one
    // enrollment certified, and answers anything else 401: an online
    // heartbeat is the key's.
    assert!(
        servers.wait_online_beyond(online, Duration::from_secs(30)),
        "the reinstalled agent heartbeats under the enrolled key"
    );
    let lines = identity_lines(&host.paths);
    assert!(
        lines.len() > first.len() && lines[first.len()..].iter().all(|line| *line == id),
        "the reinstallation's identity line names the first installation's agent ID: {lines:?}"
    );
    assert_operational_service("the reinstallation");
}

/// `-uninstall CG_PURGE=yes` (point 1): the step runs with `yes` before the
/// MSI and exits 0, and `<P>`, the service, the binary, the MSI and the setup
/// are gone, Burn's log holding the step's `--confirm="yes"` (point 7); a
/// reinstallation with no input then finds neither an identity nor a
/// configuration, preflight's 22 (point 8).
#[test]
fn package_bundle_purge_removes_the_product_and_its_data() {
    let setups = setups();
    let mut host = Host::take("purge-yes");
    let servers = Servers::start();
    install_operational(&mut host, &servers, &setups.current);

    let outcome = host.setup("purge", &setups.current, &["-uninstall", "CG_PURGE=yes"]);
    let burn = outcome.burn();
    assert_eq!(outcome.code, 0, "{}", outcome.summary());
    let runs = purge_runs(&burn, "execute");
    assert!(
        runs.len() == 1 && ran_with(&runs[0], r#"purge --confirm="yes" --action="4""#),
        "Burn's log records the step's confirmation: {runs:?}"
    );
    assert_eq!(exits(&burn, "Purge"), [0], "{}", outcome.summary());
    assert_purge_before_the_msi(&outcome);
    assert_chain_property(&outcome);
    assert_purged(&host, "the purge");

    let outcome = host.setup("reinstall", &setups.current, &[]);
    assert_eq!(
        outcome.code,
        22,
        "a fresh host needs a token\n{}",
        outcome.summary()
    );
    assert_failed_step(&outcome, "Preflight", 22);
    assert!(
        programs().is_empty(),
        "nothing registered: {:?}",
        programs()
    );
    assert_eq!(servers.enrollments(), 1, "no second enrollment");
}

/// An entry an administrator planted in the data root, a junction to a
/// directory holding a canary, in place of `logs\` and under another name:
/// the purge leaves each with its canary, 47, the product installed and the
/// service stopped, Burn's rollback of the step exiting 0; the junctions
/// removed, the purge run again completes, 0 (point 5 and *Tests*).
#[test]
fn package_bundle_purge_leaves_a_planted_junction_then_completes() {
    let setups = setups();
    let mut host = Host::take("purge-junction");
    let servers = Servers::start();
    install_operational(&mut host, &servers, &setups.current);

    // The file log holds agent.jsonl open while the agent runs.
    let stopped = Command::new("sc.exe")
        .args(["stop", PRODUCT_SERVICE])
        .status()
        .expect("run sc.exe");
    assert!(stopped.success(), "sc stop");
    assert!(
        wait_for_state(SERVICE_STOPPED, Duration::from_secs(90)),
        "the agent stops"
    );
    // On <P>'s volume, so that logs\ moves there.
    let outside = tempfile::tempdir_in(program_data()).expect("a directory outside <P>");
    let data_root = data_root(&host.paths);
    let logs = data_root.join("logs");
    std::fs::rename(&logs, outside.path().join("moved-logs")).expect("move logs\\ aside");
    let canaries = [
        (logs, canary_directory(outside.path(), "logs-target")),
        (
            data_root.join("planted"),
            canary_directory(outside.path(), "planted-target"),
        ),
    ];
    for (link, target) in &canaries {
        fixtures::junction(link, target);
    }

    let outcome = host.setup(
        "purge-left",
        &setups.current,
        &["-uninstall", "CG_PURGE=yes"],
    );
    assert_purge_refused_then_rolled_back(&host, &outcome, 47);
    assert!(
        purge_runs(&outcome.burn(), "execute")
            .iter()
            .any(|line| ran_with(line, r#"purge --confirm="yes" --action="4""#)),
        "the step ran with yes\n{}",
        outcome.summary()
    );
    assert!(
        wait_for_state(SERVICE_STOPPED, Duration::from_secs(5))
            && open_service(PRODUCT_SERVICE, SERVICE_QUERY_STATUS).is_ok(),
        "the service is installed and stopped"
    );
    for (link, target) in &canaries {
        assert!(exists(link), "{} is left", link.display());
        assert_canary_intact(target, "left");
    }
    assert!(
        !exists(&host.paths.config),
        "the purge removed what precedes the junctions (point 6)"
    );

    for (link, _) in &canaries {
        std::fs::remove_dir(link).expect("remove the junction");
    }
    let outcome = host.setup(
        "purge-again",
        &setups.current,
        &["-uninstall", "CG_PURGE=yes"],
    );
    assert_eq!(outcome.code, 0, "{}", outcome.summary());
    assert_eq!(exits(&outcome.burn(), "Purge"), [0]);
    assert_purged(&host, "the purge run again");
    for (_, target) in &canaries {
        assert_canary_intact(target, "after the purge");
    }
}

/// `CG_PURGE` of another value is 40 before anything changes: the agent
/// still runs, as the same process, with its data, and the setup and the MSI
/// stay installed (point 1).
#[test]
fn package_bundle_purge_another_value_is_40_and_changes_nothing() {
    let setups = setups();
    let mut host = Host::take("purge-other");
    let servers = Servers::start();
    install_operational(&mut host, &servers, &setups.current);
    let running = assert_operational_service("installed");
    let before = kept(&host.paths);

    let outcome = host.setup("purge-no", &setups.current, &["-uninstall", "CG_PURGE=no"]);
    assert_purge_refused_then_rolled_back(&host, &outcome, 40);
    assert_eq!(
        assert_operational_service("after 40").pid,
        running.pid,
        "the agent was not stopped"
    );
    let after: Vec<(PathBuf, String)> = before
        .iter()
        .map(|(path, _)| (path.clone(), descriptor_of(path)))
        .collect();
    assert_eq!(after, before, "nothing changed");
    assert!(
        confirmed_purges(&outcome).is_empty(),
        "no step ran with yes"
    );
}

/// An upgrade given `CG_PURGE=yes` whose configure fails (44): Burn rolls
/// the newer setup's step back with its uninstallation, which carries `yes`
/// with the installation's action, 6, so that `cg-setup` purges nothing and
/// exits 0; the agent keeps its configuration and its one enrollment (the
/// Amendment 2026-11-16, item 2, and *Tests*), and an isolated host its
/// filters (install_ac_023, the second Amendment 2026-12-25, point 6) and its
/// WSL turned off (the Amendment 2026-12-26, point 2).
#[test]
fn package_bundle_purge_an_installation_s_rollback_purges_nothing() {
    let setups = setups();
    let mut host = Host::take("purge-rollback");
    let servers = Servers::start();
    install_operational(&mut host, &servers, &setups.current);
    let before = kept(&host.paths);
    let filters = IsolationFilters::add(&host);
    let wsl = WslOff::turn_off(&host, None);

    servers.reject.store(true, Ordering::SeqCst);
    let outcome = host.setup("configure-fails", &setups.next, &["CG_PURGE=yes"]);
    servers.reject.store(false, Ordering::SeqCst);
    let burn = outcome.burn();
    assert_eq!(outcome.code, 44, "{}", outcome.summary());
    assert_failed_step(&outcome, "Configure", 44);
    let runs = purge_runs(&burn, "execute");
    assert!(
        runs.len() == 1 && ran_with(&runs[0], "purge"),
        "the newer setup's step installed, purge with no option: {runs:?}"
    );
    let rollback = purge_runs(&burn, "rollback");
    assert!(
        rollback.len() == 1
            && rollback[0]
                .starts_with("i301: Applying rollback package: Purge, action: Uninstall, ")
            && ran_with(&rollback[0], r#"purge --confirm="yes" --action="6""#),
        "Burn rolls the step back with yes and the installation's action: {rollback:?}"
    );
    assert_eq!(
        results(&burn, "rollback", "Purge"),
        ["0x0"],
        "the rollback purges nothing and exits 0"
    );
    filters.assert_there("an upgrade whose configure failed");
    wsl.assert_off("an upgrade whose configure failed");
    for (path, _) in &before {
        assert!(exists(path), "{} is kept", path.display());
    }
    assert_eq!(servers.enrollments(), 1, "no second enrollment");
    assert_eq!(service_facts().state, SERVICE_RUNNING, "the agent runs");
}

/// An installation, a second build, a repair and an upgrade, each with
/// `CG_PURGE=yes`, never purge: the step runs on none of them with `yes`, the
/// setup replaced runs its own with no value, and the agent keeps its data
/// and its one enrollment (points 1 and 2, and *Tests*).
#[test]
fn package_bundle_purge_an_installation_upgrade_repair_or_second_build_never_purges() {
    let setups = setups();
    let mut host = Host::take("purge-never");
    let servers = Servers::start();

    let bootstrap = servers.bootstrap("bootstrap.toml");
    let outcome = host.setup(
        "install",
        &setups.current,
        &[
            &format!("CG_BOOTSTRAP={}", bootstrap.display()),
            "CG_PURGE=yes",
        ],
    );
    assert_eq!(outcome.code, 0, "{}", outcome.summary());
    let line = plan(&outcome.burn(), "Purge");
    assert!(
        line.contains("execute: Install, rollback: Uninstall,"),
        "an installation runs the step's installation: {line}"
    );
    let runs = purge_runs(&outcome.burn(), "execute");
    assert!(
        runs.len() == 1 && ran_with(&runs[0], "purge"),
        "an installation runs purge with no option, whatever CG_PURGE is: {runs:?}"
    );
    assert_eq!(exits(&outcome.burn(), "Purge"), [0]);
    assert!(
        confirmed_purges(&outcome).is_empty(),
        "no step ran with yes"
    );
    assert_eq!(servers.enrollments(), 1, "one enrollment");
    assert_operational_service("the installation");
    let installed = setups_registered();
    let variables = format!(r"{UNINSTALL_KEY}\{}\variables", installed[0].key);
    assert_eq!(
        registry_value(&variables, "CG_PURGE"),
        None,
        "CG_PURGE is not persisted"
    );

    let steps: [(&str, &Path, &[&str]); 3] = [
        ("second-build", &setups.rebuilt, &["CG_PURGE=yes"]),
        ("repair", &setups.rebuilt, &["-repair", "CG_PURGE=yes"]),
        ("upgrade", &setups.next, &["CG_PURGE=yes"]),
    ];
    for (name, setup, arguments) in steps {
        let replaced = setups_registered();
        let online = servers.online();
        let outcome = host.setup(name, setup, arguments);
        assert_eq!(outcome.code, 0, "{name}\n{}", outcome.summary());
        assert!(
            confirmed_purges(&outcome).is_empty(),
            "{name}: no step ran with yes: {:?}",
            confirmed_purges(&outcome)
        );
        // The newer setup is not installed yet on a second build or an
        // upgrade: its step's installation runs, purge with no option; on a
        // repair it is, and the step runs nothing.
        let runs = purge_runs(&outcome.burn(), "execute");
        if name == "repair" {
            assert!(runs.is_empty(), "{name}: the step runs nothing: {runs:?}");
        } else {
            assert!(
                runs.len() == 1 && ran_with(&runs[0], "purge"),
                "{name}: the newer setup's step runs purge with no option: {runs:?}"
            );
            assert_eq!(exits(&outcome.burn(), "Purge"), [0], "{name}");
        }
        if name != "repair" {
            // The setup replaced is uninstalled after the newer chain, with
            // no bundle variable: its step runs with no value.
            let log = outcome
                .log_named(&format!("{}.log", replaced[0].key))
                .unwrap_or_else(|| {
                    panic!("{name}: the replaced setup's log\n{}", outcome.summary())
                });
            let runs = purge_runs(&burn_lines(log), "execute");
            assert!(
                runs.len() == 1 && ran_with(&runs[0], r#"purge --confirm="" --action="4""#),
                "{name}: the replaced setup's step runs with no value: {runs:?}"
            );
            assert_eq!(exits(&burn_lines(log), "Purge"), [0], "{name}");
        }
        assert!(
            exists(&host.paths.config),
            "{name}: the configuration is kept"
        );
        assert_eq!(servers.enrollments(), 1, "{name}: no second enrollment");
        assert!(
            servers.wait_online_beyond(online, Duration::from_secs(30)),
            "{name}: the agent heartbeats under its enrolled key"
        );
        assert_operational_service(name);
    }
}

// --- The command key and the isolation (SPEC-024's second Amendment 2026-12-25) ------

/// install_ac_021: an installation given `CG_COMMAND_KEY` leaves an agent that
/// names that key in every request, from the first; the variable is not
/// persisted; the installed setup run again with a malformed key is 24 before
/// the agent is stopped; and an upgrade without the variable keeps the key.
#[test]
fn package_bundle_the_command_key_is_pinned_by_an_installation_and_kept_by_an_upgrade() {
    let setups = setups();
    let mut host = Host::take("command-key");
    let servers = Servers::start();
    let key = CommandKey::of(7);
    let bootstrap = servers.bootstrap("bootstrap.toml");
    let outcome = host.setup(
        "install",
        &setups.current,
        &[
            &format!("CG_BOOTSTRAP={}", bootstrap.display()),
            &key.variable(),
        ],
    );
    assert_eq!(outcome.code, 0, "operational\n{}", outcome.summary());
    assert_eq!(servers.enrollments(), 1, "one enrollment");
    let named = [Some(key.id.clone())];
    assert_eq!(servers.key_ids(), named, "the key given, from the start");
    let variables = format!(r"{UNINSTALL_KEY}\{}\variables", setups_registered()[0].key);
    assert_eq!(
        registry_value(&variables, "CG_COMMAND_KEY"),
        None,
        "CG_COMMAND_KEY is not persisted"
    );

    let running = assert_operational_service("the installation with a key");
    let malformed = CommandKey::of(8).malformed();
    let outcome = host.setup("malformed", &setups.current, &["-repair", &malformed]);
    assert_eq!(outcome.code, 24, "{}", outcome.summary());
    assert_failed_step(&outcome, "Preflight", 24);
    assert_eq!(
        exits(&outcome.burn(), "Preflight"),
        [24, 0],
        "preflight, then its reversal\n{}",
        outcome.summary()
    );
    assert!(
        !applied(&outcome.burn(), "execute", "Agent"),
        "the MSI did not run"
    );
    assert_eq!(
        assert_operational_service("after 24").pid,
        running.pid,
        "the agent was not stopped"
    );

    let online = servers.online();
    let outcome = host.setup("upgrade", &setups.next, &[]);
    assert_eq!(outcome.code, 0, "{}", outcome.summary());
    assert_eq!(
        installed_version(&host.paths).as_deref(),
        Some(NEXT_VERSION)
    );
    assert!(servers.online() > online, "the newer agent heartbeats");
    assert_eq!(servers.key_ids(), named, "the key the endpoint had");
    assert_eq!(servers.enrollments(), 1, "no new enrollment");
}

/// install_ac_021 on an endpoint that an earlier setup installed without a
/// key: its upgrade with `CG_COMMAND_KEY` pins it, with no new enrollment and
/// `agent.toml` and the trust anchor as they were; and the installed setup run
/// again with `none` removes it (points 1 and 3).
#[test]
fn package_bundle_the_command_key_is_pinned_by_an_upgrade_and_removed_by_none() {
    let setups = setups();
    let mut host = Host::take("command-key-later");
    let servers = Servers::start();
    install_operational(&mut host, &servers, &setups.current);
    assert_eq!(servers.key_ids(), [None], "no key given, none named");
    let files = [
        host.paths.config.clone(),
        data_root(&host.paths).join("server-ca.pem"),
    ];
    let read = || {
        files
            .each_ref()
            .map(|path| std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display())))
    };
    let before = read();

    let key = CommandKey::of(7);
    let outcome = host.setup("upgrade", &setups.next, &[&key.variable()]);
    assert_eq!(outcome.code, 0, "{}", outcome.summary());
    assert_operational_service("the upgrade with a key");
    let id = Some(key.id);
    assert_eq!(
        servers.key_ids(),
        [None, id.clone()],
        "the newer agent names the key the upgrade gave"
    );

    let outcome = host.setup("none", &setups.next, &["-repair", "CG_COMMAND_KEY=none"]);
    assert_eq!(outcome.code, 0, "{}", outcome.summary());
    assert_operational_service("the installed setup run again with none");
    assert_eq!(servers.key_ids(), [None, id, None], "no key any longer");
    assert_eq!(servers.enrollments(), 1, "no new enrollment");
    assert!(read() == before, "agent.toml and the anchor as they were");
}

/// Filters of the product's provider that no traffic meets (install_ac_023):
/// they block what goes to a documentation address that no host has, so the
/// runner keeps its network. They are there as an isolation's are, some
/// persistent and some of the boot's, and their marks count one more than
/// there are, so that the agent takes them for a part of a set. Removed on
/// drop with whatever the agent added to them.
struct IsolationFilters(Vec<u128>);

impl IsolationFilters {
    /// `_host` is what refused every host but a disposable runner.
    fn add(_host: &Host) -> Self {
        use cg_agent::response::filters::{Action, Condition, Filter, Layer, Life, Mark, Part};
        let places = [
            (Layer::ConnectV4, Life::Persistent),
            (Layer::AcceptV4, Life::Persistent),
            (Layer::ConnectV4, Life::Boot),
            (Layer::AcceptV4, Life::Boot),
        ];
        let set: Vec<Filter> = places
            .into_iter()
            .map(|(layer, life)| Filter {
                key: uuid::Uuid::now_v7().as_u128(),
                name: "CyberGuard isolation: a filter of the package's test",
                layer,
                life,
                action: Action::Block,
                weight: 0,
                conditions: vec![
                    Condition::Protocol(6),
                    Condition::RemoteAddress([192, 0, 2, 1].into()),
                    Condition::RemotePort(9),
                ],
                mark: Mark {
                    part: Part::Frame,
                    of: places.len() as u16 + 1,
                },
            })
            .collect();
        cg_agent::response::wfp::apply(&set).expect("add the filters");
        let filters = IsolationFilters(set.iter().map(|filter| filter.key).collect());
        filters.assert_there("once added");
        filters
    }

    /// Every one is there. The agent may have added its server's permits to
    /// them, as it does to an isolation it finds.
    fn assert_there(&self, context: &str) {
        let found = cg_agent::response::wfp::read().expect("read the filters");
        for key in &self.0 {
            assert!(
                found.iter().any(|filter| filter.key == *key),
                "{context}: the filter {key:032x} is there: {found:?}"
            );
        }
    }
}

impl Drop for IsolationFilters {
    fn drop(&mut self) {
        if let Err(refusal) = cg_agent::response::wfp::remove() {
            eprintln!("cleanup: the filters are left: {refusal}");
        }
    }
}

/// WSL turned off on this computer as an isolation does (install_ac_023, the
/// Amendment 2026-12-26): its policy at 0, and the agent's record of what was
/// there. To be done under [`IsolationFilters`], since the agent that runs
/// gives WSL back when it reads that no filter is there. On drop the policy is
/// again what the test found, with no record.
struct WslOff {
    registry: Registry,
    found: Setting,
    former: Setting,
}

impl WslOff {
    /// With `former` as the policy's value before. `_host` is what refused
    /// every host but a disposable runner.
    fn turn_off(_host: &Host, former: Option<Value>) -> Self {
        let registry = Registry::of_this_host();
        assert_eq!(registry.record(), Ok(Record::None), "a runner has none");
        let found = registry.read().expect("read WSL's policy");
        let mut wsl = WslOff {
            registry,
            former: found.clone(),
            found,
        };
        wsl.registry.write(former.as_ref()).expect("write a value");
        wsl.former = wsl.registry.read().expect("read WSL's policy");
        wsl.registry.keep(&wsl.former).expect("keep the record");
        let off = Value::number(0);
        wsl.registry.write(Some(&off)).expect("write a 0");
        wsl.assert_off("once turned off");
        wsl
    }

    fn assert_off(&self, context: &str) {
        let off = Setting {
            key: true,
            value: Some(Value::number(0)),
        };
        assert_eq!(self.registry.read(), Ok(off), "{context}: the policy");
        let kept = Record::Of(self.former.clone());
        assert_eq!(self.registry.record(), Ok(kept), "{context}: the record");
    }

    fn assert_given_back(&self, context: &str) {
        let former = Ok(self.former.clone());
        assert_eq!(self.registry.read(), former, "{context}: the policy");
        let record = self.registry.record();
        assert_eq!(record, Ok(Record::None), "{context}: the record");
    }
}

impl Drop for WslOff {
    fn drop(&mut self) {
        let found = self.registry.write(self.found.value.as_ref());
        let undone = found
            .and_then(|()| match self.found.key {
                true => Ok(()),
                false => self.registry.remove_empty_key(),
            })
            .and_then(|()| self.registry.forget());
        if let Err(refusal) = undone {
            eprintln!("cleanup: WSL's policy is left: {refusal}");
        }
    }
}

/// A transaction of the filtering platform that this process holds until it is
/// dropped: Windows refuses every change of another's meanwhile.
struct HeldPlatform(windows_sys::Win32::Foundation::HANDLE);

impl HeldPlatform {
    fn hold() -> Self {
        use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
            FwpmEngineOpen0, FwpmTransactionBegin0,
        };
        use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
        let mut engine = std::ptr::null_mut();
        // SAFETY: the local engine, this process's identity, a default
        // session, and a handle that lives for the call.
        let code = unsafe {
            FwpmEngineOpen0(
                std::ptr::null(),
                RPC_C_AUTHN_WINNT,
                std::ptr::null(),
                std::ptr::null(),
                &mut engine,
            )
        };
        assert_eq!(code, 0, "open the filtering engine: {code:#x}");
        let held = HeldPlatform(engine);
        // SAFETY: an open session with no transaction.
        let code = unsafe { FwpmTransactionBegin0(held.0, 0) };
        assert_eq!(code, 0, "begin a transaction: {code:#x}");
        held
    }
}

impl Drop for HeldPlatform {
    fn drop(&mut self) {
        // SAFETY: the session's handle, closed once; Windows aborts its
        // transaction.
        unsafe {
            windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmEngineClose0(
                self.0,
            )
        };
    }
}

/// install_ac_023 (point 6): an upgrade leaves an isolated host its filters,
/// the replaced setup's own uninstallation included, which finds the newer
/// agent; an uninstallation whose removal of them Windows refuses is 50
/// before anything changes, `CG_PURGE=yes` too, the agent running as the same
/// process with its data; and the uninstallation then leaves none, with no
/// `CG_PURGE`. WSL goes with them (the Amendment 2026-12-26, points 1 and 2):
/// off through the upgrade and through the 50, which touches it no more than
/// the filters, and with neither value nor record after the uninstallation.
/// The upgrade whose configure fails is
/// `package_bundle_purge_an_installation_s_rollback_purges_nothing`'s.
#[test]
fn package_bundle_an_isolation_outlives_an_upgrade_and_ends_with_the_uninstallation() {
    let setups = setups();
    let mut host = Host::take("isolation");
    let servers = Servers::start();
    install_operational(&mut host, &servers, &setups.current);
    let replaced = setups_registered();
    let filters = IsolationFilters::add(&host);
    let wsl = WslOff::turn_off(&host, None);

    let outcome = host.setup("upgrade", &setups.next, &[]);
    assert_eq!(outcome.code, 0, "{}", outcome.summary());
    let log = outcome
        .log_named(&format!("{}.log", replaced[0].key))
        .unwrap_or_else(|| panic!("the replaced setup's log\n{}", outcome.summary()));
    let runs = purge_runs(&burn_lines(log), "execute");
    assert!(
        runs.len() == 1 && ran_with(&runs[0], r#"purge --confirm="" --action="4""#),
        "the replaced setup's step ran as an uninstallation's: {runs:?}"
    );
    filters.assert_there("an upgrade");
    wsl.assert_off("an upgrade");
    let running = assert_operational_service("the upgrade of an isolated host");
    let before = kept(&host.paths);

    let held = HeldPlatform::hold();
    let outcome = host.setup("refused", &setups.next, &["-uninstall", "CG_PURGE=yes"]);
    drop(held);
    assert_purge_refused_then_rolled_back(&host, &outcome, 50);
    assert_eq!(
        assert_operational_service("after 50").pid,
        running.pid,
        "the agent was not stopped"
    );
    let after: Vec<(PathBuf, String)> = before
        .iter()
        .map(|(path, _)| (path.clone(), descriptor_of(path)))
        .collect();
    assert_eq!(after, before, "nothing was purged");
    filters.assert_there("a removal Windows refused");
    wsl.assert_off("a removal of the filters Windows refused");

    let outcome = host.setup("uninstall", &setups.next, &["-uninstall"]);
    assert_eq!(outcome.code, 0, "{}", outcome.summary());
    assert_eq!(
        cg_agent::response::wfp::read().expect("read the filters"),
        [],
        "an uninstallation leaves no filter"
    );
    assert!(
        !cg_agent::response::wfp::has_remains().expect("read the provider"),
        "nor the provider or its sublayer"
    );
    wsl.assert_given_back("an uninstallation");
    assert_eq!(wsl.former.value, None, "which leaves no value");
    assert!(programs().is_empty(), "no program listed: {:?}", programs());
}

/// install_ac_023 (the Amendment 2026-12-26, point 1): an uninstallation that
/// removes the filters and to which Windows refuses WSL's policy is 50 before
/// anything else changes, `CG_PURGE=yes` too: the agent runs as the same
/// process with its data, no filter is left, and WSL is off with its record.
/// Run again with the cause gone, and with no agent running that would do it
/// first, it is 0 and gives back the 1 that was there.
#[test]
fn package_bundle_wsl_that_cannot_be_given_back_is_50_and_then_is_given_back() {
    let setups = setups();
    let mut host = Host::take("wsl");
    let servers = Servers::start();
    install_operational(&mut host, &servers, &setups.current);
    let running = assert_operational_service("the isolated host");
    let before = kept(&host.paths);
    let filters = IsolationFilters::add(&host);
    let wsl = WslOff::turn_off(&host, Some(Value::number(1)));
    filters.assert_there("WSL turned off");

    let read_only = Secured::new(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\WSL",
        "D:P(A;;KR;;;SY)(A;;KR;;;BA)(A;;KR;;;BU)",
    );
    let outcome = host.setup("refused", &setups.current, &["-uninstall", "CG_PURGE=yes"]);
    assert_purge_refused_then_rolled_back(&host, &outcome, 50);
    assert_eq!(
        assert_operational_service("after 50").pid,
        running.pid,
        "the agent was not stopped"
    );
    let after: Vec<(PathBuf, String)> = before
        .iter()
        .map(|(path, _)| (path.clone(), descriptor_of(path)))
        .collect();
    assert_eq!(after, before, "nothing was purged");
    assert_eq!(
        cg_agent::response::wfp::read().expect("read the filters"),
        [],
        "the filters are gone"
    );
    wsl.assert_off("a policy Windows refused");

    // The agent that runs tries too, at each of its readings.
    let stopped = Command::new("sc.exe")
        .args(["stop", PRODUCT_SERVICE])
        .status()
        .expect("run sc.exe");
    assert!(stopped.success(), "stop the service: {stopped}");
    assert!(
        wait_for_state(SERVICE_STOPPED, Duration::from_secs(90)),
        "the service stops"
    );
    drop(read_only);
    wsl.assert_off("the agent stopped");

    let outcome = host.setup("uninstall", &setups.current, &["-uninstall"]);
    assert_eq!(outcome.code, 0, "{}", outcome.summary());
    wsl.assert_given_back("the uninstallation run again");
    assert_eq!(wsl.former.value, Some(Value::number(1)), "the 1 it was");
    assert!(programs().is_empty(), "no program listed: {:?}", programs());
}

// --- The custody verb (SPEC-024 Amendment 2026-12-03, *Tests*, the bundle job) ------

/// What the runbook gives the inputs' directory, and the verb what it
/// creates: owner Administrators, a protected DACL for SYSTEM and
/// Administrators.
const CLOSED: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// An inputs' directory at the system drive's root, created new and closed,
/// holding the release build's `cg-setup.exe`, the one the setup carries
/// (point 11, J); removed on drop with what the verb moved there.
struct Inputs {
    directory: PathBuf,
    exe: PathBuf,
}

/// A run of the verb: its exit code and its two streams.
#[derive(Debug)]
struct Custody {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Inputs {
    fn new() -> Self {
        let root = program_data()
            .parent()
            .expect("the system drive's root")
            .to_path_buf();
        let directory = root.join(format!(
            "cg-custody-inputs-{}",
            uuid::Uuid::now_v7().simple()
        ));
        cg_agent::custody::create_new_directory(&directory, CLOSED).expect("the inputs' directory");
        let inputs = Inputs {
            exe: directory.join("cg-setup.exe"),
            directory,
        };
        std::fs::copy(input("CG_TEST_SETUP_EXE"), &inputs.exe).expect("the verb's own file");
        inputs
    }

    /// `cg-setup custody` with `arguments`, as the runner's Administrator.
    fn custody(&self, arguments: &[&str]) -> Custody {
        let output = Command::new(&self.exe)
            .arg("custody")
            .args(arguments)
            .output()
            .expect("run the verb");
        Custody {
            code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }
}

impl Drop for Inputs {
    fn drop(&mut self) {
        remove_product_root(&self.directory);
    }
}

/// `aside` from the inputs' directory, as the runbook runs it: `show` reads
/// `mode aside`, the dry run prints the product service as `service`, and
/// the act on its plan moves `<P>` whole and creates it new (G).
fn custody_aside(inputs: &Inputs, service: &str) {
    let show = inputs.custody(&[]);
    assert_eq!(show.code, 0, "show: {show:?}");
    assert!(show.stdout.lines().any(|l| l == "mode aside"), "{show:?}");
    let dry = inputs.custody(&["--mode=aside"]);
    assert_eq!(dry.code, 0, "the dry run: {dry:?}");
    assert!(
        dry.stdout.lines().any(|l| l == service),
        "{service}: {dry:?}"
    );
    let plan = dry
        .stdout
        .lines()
        .find_map(|line| line.strip_prefix("plan "))
        .unwrap_or_else(|| panic!("a plan in {dry:?}"))
        .to_string();
    let acted = inputs.custody(&["--mode=aside", &format!("--plan={plan}")]);
    assert_eq!(acted.code, 0, "aside: {acted:?}");
    assert!(
        acted.stderr.is_empty(),
        "nothing on standard error: {acted:?}"
    );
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
    assert!(
        exists(&inputs.directory.join("custody-1").join("CyberGuard")),
        "moved whole"
    );
}

/// The test's standard account creates `<P>`, as an ordinary user can in
/// `%ProgramData%`.
fn plant_product_root(user: &TestUser, paths: &Paths) {
    let product_root = paths.product_root.clone();
    as_token(&user.token, move || std::fs::create_dir(&product_root))
        .expect("the account creates <P>");
}

/// The product service's Win32 exit code and its own.
fn service_exit() -> (u32, u32) {
    use windows_sys::Win32::System::Services::{
        QueryServiceStatusEx, SC_STATUS_PROCESS_INFO, SERVICE_STATUS_PROCESS,
    };
    let service = open_service(PRODUCT_SERVICE, SERVICE_QUERY_STATUS)
        .unwrap_or_else(|error| panic!("open {PRODUCT_SERVICE}: Win32 error {error}"));
    // SAFETY: an all-zero SERVICE_STATUS_PROCESS is valid.
    let mut status: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
    let mut needed = 0u32;
    // SAFETY: the out-buffer is one SERVICE_STATUS_PROCESS of the size passed.
    let ok = unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    };
    assert_ne!(ok, 0, "QueryServiceStatusEx: Win32 error {}", last_error());
    (status.dwWin32ExitCode, status.dwServiceSpecificExitCode)
}

/// A first installation refused with 27, the account's `<P>` in the way; the
/// release build's `cg-setup.exe` run from the inputs' directory with
/// `aside`; then the setup's 0 (the Amendment 2026-12-03, *Tests*).
#[test]
fn package_bundle_custody_aside_after_a_refused_first_installation() {
    let setups = setups();
    let mut host = Host::take("custody-first");
    let servers = Servers::start();
    let user = TestUser::create();
    plant_product_root(&user, &host.paths);
    let bootstrap = servers.bootstrap("refused.toml");
    let outcome = host.setup(
        "refused",
        &setups.current,
        &[&format!("CG_BOOTSTRAP={}", bootstrap.display())],
    );
    assert_eq!(outcome.code, 27, "{}", outcome.summary());
    assert_failed_step(&outcome, "Preflight", 27);

    let inputs = Inputs::new();
    custody_aside(&inputs, "service absent");
    install_operational(&mut host, &servers, &setups.current);
}

/// With the product installed and its service stopped by a purge that
/// exited 0, a `<P>` the account re-created is the service's 13; `aside`,
/// whose dry run reads the product's service stopped (debt #182), then the
/// setup's 0, a new enrollment (the Amendment 2026-12-03, *Tests*).
#[test]
fn package_bundle_custody_aside_after_a_purge_and_a_re_created_product_root() {
    let setups = setups();
    let mut host = Host::take("custody-purged");
    let servers = Servers::start();
    install_operational(&mut host, &servers, &setups.current);
    let purge = Command::new(input("CG_TEST_SETUP_EXE"))
        .args(["purge", "--confirm=yes"])
        .output()
        .expect("the purge");
    assert_eq!(purge.status.code(), Some(0), "the purge: {purge:?}");
    assert!(!exists(&host.paths.product_root), "<P> purged");
    assert_eq!(
        service_facts().state,
        SERVICE_STOPPED,
        "installed, its service stopped"
    );

    let user = TestUser::create();
    plant_product_root(&user, &host.paths);
    // `sc start` may itself report the stop, which comes before RUNNING:
    // the service's state and codes after it are what is asserted.
    let status = Command::new("sc.exe")
        .args(["start", PRODUCT_SERVICE])
        .status()
        .expect("sc start");
    eprintln!("sc start: {status}");
    assert!(
        wait_for_state(SERVICE_STOPPED, Duration::from_secs(90)),
        "the service stops"
    );
    assert_eq!(service_exit(), (1066, 13), "the service's 13");

    let inputs = Inputs::new();
    custody_aside(&inputs, "service stopped");
    let bootstrap = servers.bootstrap("again.toml");
    let outcome = host.setup(
        "again",
        &setups.current,
        &[&format!("CG_BOOTSTRAP={}", bootstrap.display())],
    );
    assert_eq!(outcome.code, 0, "{}", outcome.summary());
    assert_eq!(servers.enrollments(), 2, "a new enrollment");
    assert_operational_service("after aside");
}

// --- The wizard (SPEC-024 Amendment 2026-11-13) --------------------------------------

/// The setup's window and the wizard's dialog, driven by their controls'
/// messages from this process, as pull request #127 drove the setup's.
mod ui {
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumChildWindows, FindWindowW, GetDlgItem, GetWindowLongPtrW, GetWindowTextW,
        IsWindowVisible, PostMessageW, SendMessageTimeoutW, BM_CLICK, BN_CLICKED, GWL_STYLE,
        SMTO_ABORTIFHUNG, WM_COMMAND, WM_SETTEXT, WS_DISABLED,
    };

    /// The setup's window, the standard bootstrapper application's with the
    /// project's caption.
    pub const SETUP: &str = "CyberGuard Agent Setup";

    /// A window of another process, as this one holds it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Window(pub isize);

    impl Window {
        pub fn hwnd(self) -> HWND {
            self.0 as HWND
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(Some(0)).collect()
    }

    pub fn text(window: Window) -> String {
        let mut buffer = [0u16; 512];
        // SAFETY: the buffer holds 512 units.
        let length = unsafe { GetWindowTextW(window.hwnd(), buffer.as_mut_ptr(), 512) };
        String::from_utf16_lossy(&buffer[..length.max(0) as usize])
    }

    fn visible(window: Window) -> bool {
        // SAFETY: any handle.
        unsafe { IsWindowVisible(window.hwnd()) != 0 }
    }

    /// The visible top-level window titled `title`, if there is one.
    pub fn find(title: &str) -> Option<Window> {
        let title = wide(title);
        // SAFETY: a null class and a title that lives for the call.
        let window = Window(unsafe { FindWindowW(std::ptr::null(), title.as_ptr()) } as isize);
        (window.0 != 0 && visible(window)).then_some(window)
    }

    /// Wait for `title`'s window, up to `timeout`.
    pub fn wait(title: &str, timeout: Duration) -> Window {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(window) = find(title) {
                return window;
            }
            assert!(
                Instant::now() < deadline,
                "no window titled {title:?} within {timeout:?}"
            );
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    unsafe extern "system" fn collect(window: HWND, list: LPARAM) -> BOOL {
        // SAFETY: `list` is the Vec `children` passes, for the call.
        unsafe { (*(list as *mut Vec<isize>)).push(window as isize) };
        1
    }

    fn children(parent: Window) -> Vec<Window> {
        let mut list: Vec<isize> = Vec::new();
        // SAFETY: the callback writes into `list`, which outlives the call.
        unsafe {
            EnumChildWindows(
                parent.hwnd(),
                Some(collect),
                std::ptr::addr_of_mut!(list) as LPARAM,
            )
        };
        list.into_iter().map(Window).collect()
    }

    /// The visible and enabled button of `parent` among `texts`, waited for up
    /// to `timeout`.
    pub fn button(parent: Window, texts: &[&str], timeout: Duration) -> Window {
        let deadline = Instant::now() + timeout;
        loop {
            let found = children(parent).into_iter().find(|child| {
                // SAFETY: any handle.
                visible(*child)
                    && unsafe { GetWindowLongPtrW(child.hwnd(), GWL_STYLE) } as u32 & WS_DISABLED
                        == 0
                    && texts.contains(&text(*child).as_str())
            });
            if let Some(button) = found {
                return button;
            }
            assert!(
                Instant::now() < deadline,
                "no button {texts:?} on {:?} within {timeout:?}; its controls: {:?}",
                text(parent),
                children(parent)
                    .into_iter()
                    .filter(|c| visible(*c))
                    .map(text)
                    .collect::<Vec<_>>()
            );
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    /// A click on a button of the setup's window.
    pub fn click(button: Window) {
        // SAFETY: a posted message carries no pointer.
        unsafe { PostMessageW(button.hwnd(), BM_CLICK, 0, 0) };
    }

    /// The dialog's control `id`, given `text`.
    pub fn set(dialog: Window, id: i32, text: &str) {
        let text = wide(text);
        let mut result = 0usize;
        // SAFETY: WM_SETTEXT's string is marshalled to the dialog's process
        // and lives for the call.
        let sent = unsafe {
            SendMessageTimeoutW(
                GetDlgItem(dialog.hwnd(), id),
                WM_SETTEXT,
                0,
                text.as_ptr() as LPARAM,
                SMTO_ABORTIFHUNG,
                10_000,
                &mut result,
            )
        };
        assert_ne!(sent, 0, "WM_SETTEXT to control {id}");
    }

    /// The dialog's button `id`, clicked as its own command.
    pub fn command(dialog: Window, id: i32) {
        let wparam = (id as u32 as usize & 0xFFFF) | ((BN_CLICKED as usize) << 16);
        // SAFETY: a posted message; the control's handle is a value.
        let control = unsafe { GetDlgItem(dialog.hwnd(), id) } as LPARAM;
        // SAFETY: as above.
        unsafe { PostMessageW(dialog.hwnd(), WM_COMMAND, wparam, control) };
    }
}

/// Whether the wizard's dialog showed, sampled while a run goes on.
struct DialogWatch {
    running: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<bool>,
}

impl DialogWatch {
    fn start() -> Self {
        let running = Arc::new(AtomicBool::new(true));
        let thread = {
            let running = running.clone();
            std::thread::spawn(move || {
                let mut seen = false;
                while running.load(Ordering::SeqCst) {
                    seen |= ui::find(cg_setup::dialog::TITLE).is_some();
                    std::thread::sleep(Duration::from_millis(100));
                }
                seen
            })
        };
        DialogWatch { running, thread }
    }

    /// Whether the dialog was seen.
    fn stop(self) -> bool {
        self.running.store(false, Ordering::SeqCst);
        self.thread.join().expect("the watch")
    }
}

/// The wizard's fields for `servers`, the canary as the token, its
/// server's URL `url`, and `key` as the server's command key.
fn wizard_fields(servers: &Servers, url: &str, key: &CommandKey) -> Vec<(i32, String)> {
    use cg_setup::dialog::{
        ID_ANCHOR_PATH, ID_COMMAND_KEY, ID_FINGERPRINTS, ID_HEARTBEAT_URL, ID_SERVER_URL, ID_TOKEN,
    };
    let anchor = servers.anchor();
    vec![
        (ID_SERVER_URL, url.to_string()),
        (ID_HEARTBEAT_URL, servers.heartbeat().base_url.clone()),
        (
            ID_ANCHOR_PATH,
            anchor.to_str().expect("a UTF-8 path").to_string(),
        ),
        (ID_FINGERPRINTS, format!("{}\r\n", servers.fingerprint())),
        (ID_TOKEN, servers.canary.clone()),
        (ID_COMMAND_KEY, key.text.clone()),
    ]
}

/// The setup's first page's button, Install on a host with no setup
/// registered, Repair on one with this setup registered.
fn start_applying(window: ui::Window) {
    ui::click(ui::button(
        window,
        &["&Install", "&Repair"],
        Duration::from_secs(60),
    ));
}

/// The dialog, once preflight shows it.
fn wait_dialog() -> ui::Window {
    ui::wait(cg_setup::dialog::TITLE, Duration::from_secs(180))
}

/// The setup's last page closed, its success or its failure.
fn close_last_page(window: ui::Window) {
    ui::click(ui::button(window, &["&Close"], Duration::from_secs(300)));
}

/// Preflight's command line as Burn ran it, with `--ui="<level>"`.
fn assert_ui_level(outcome: &Outcome, level: &str) {
    let ui = format!(r#"--ui="{level}""#);
    assert!(
        outcome.burn().iter().any(|line| line
            .starts_with("i301: Applying execute package: Preflight, ")
            && line.contains(&ui)),
        "preflight ran with {ui}\n{}",
        outcome.summary()
    );
}

/// Nothing registered, cached, installed or created.
fn assert_nothing_left(host: &Host, name: &str) {
    assert!(programs().is_empty(), "{name}: {:?}", programs());
    assert!(cached().is_empty(), "{name}: {:?}", cached());
    assert!(
        open_service(PRODUCT_SERVICE, SERVICE_QUERY_STATUS).is_err(),
        "{name}: no service"
    );
    assert!(!exists(&host.paths.product_root), "{name}: no data root");
}

/// The wizard (SPEC-024 Amendment 2026-11-13, *Tests*): quiet and passive
/// runs are 22 with no dialog; a cancelled wizard is 22 with the reversal
/// run; a fresh installation through it is operational, with the token in
/// none of the places the Amendment 2026-11-12 (second)'s *Tests* list, and
/// its agent names the command key typed (the second Amendment 2026-12-25,
/// point 2).
#[test]
fn package_bundle_the_wizard_installs_and_its_cancellation_is_22() {
    let setups = setups();
    let mut host = Host::take("wizard");
    let servers = Servers::start();
    let key = CommandKey::of(9);

    for (name, mode, level) in [("quiet", "-quiet", "2"), ("passive", "-passive", "3")] {
        let watch = DialogWatch::start();
        let outcome = host.run(name, &setups.current, &[], mode, |_| {});
        assert!(!watch.stop(), "{name}: no dialog");
        assert_eq!(outcome.code, 22, "{name}\n{}", outcome.summary());
        assert_ui_level(&outcome, level);
        assert_eq!(exits(&outcome.burn(), "Preflight"), [22, 0], "{name}");
        assert_nothing_left(&host, name);
    }

    // Cancelled, with the token typed: 22, the reversal run, nothing left.
    let outcome = host.windowed("cancelled", &setups.current, |window| {
        start_applying(window);
        let dialog = wait_dialog();
        for (id, text) in wizard_fields(&servers, &servers.enroll().base_url, &key) {
            ui::set(dialog, id, &text);
        }
        ui::command(dialog, cg_setup::dialog::ID_CANCEL);
        close_last_page(window);
    });
    assert_eq!(outcome.code, 22, "{}", outcome.summary());
    assert_ui_level(&outcome, "4");
    assert_failed_step(&outcome, "Preflight", 22);
    assert_eq!(
        exits(&outcome.burn(), "Preflight"),
        [22, 0],
        "preflight, then its reversal\n{}",
        outcome.summary()
    );
    assert!(
        applied(&outcome.burn(), "rollback", "Preflight"),
        "Burn ran the reversal\n{}",
        outcome.summary()
    );
    assert_eq!(
        results(&outcome.burn(), "rollback", "Preflight"),
        ["0x0"],
        "the reversal succeeded"
    );
    assert_nothing_left(&host, "cancelled");
    assert_eq!(servers.enrollments(), 0, "no enrollment");
    let hits = canary_hits(&servers, &host.paths, &host.logs);
    assert!(
        hits.is_empty(),
        "the token typed before the cancellation found: {hits:?}"
    );

    // Through the wizard: operational, the token in none of the places.
    let outcome = host.windowed("install", &setups.current, |window| {
        start_applying(window);
        let dialog = wait_dialog();
        for (id, text) in wizard_fields(&servers, &servers.enroll().base_url, &key) {
            ui::set(dialog, id, &text);
        }
        ui::command(dialog, cg_setup::dialog::ID_SUBMIT);
        close_last_page(window);
    });
    assert_eq!(outcome.code, 0, "operational\n{}", outcome.summary());
    assert_ui_level(&outcome, "4");
    assert_eq!(servers.enrollments(), 1, "one enrollment");
    assert!(servers.online() >= 1, "an online heartbeat came");
    assert_operational_service("an installation through the wizard");
    assert_eq!(servers.key_ids(), [Some(key.id)], "the key typed");
    assert!(
        servers
            .enroll()
            .enroll_received()
            .iter()
            .any(|request| request.to_string().contains(&servers.canary)),
        "the enrollment carried the token typed in the wizard"
    );
    let hits = canary_hits(&servers, &host.paths, &host.logs);
    assert!(
        hits.is_empty(),
        "the token found after the installation: {hits:?}"
    );
}

/// A pending host (the Amendment 2026-11-13, point 2): an installation whose
/// agent could not enroll leaves `agent.toml` and no identity; the wizard
/// offers to keep it, which stages nothing and starts the service on it as
/// it is, or to replace it, which installs the agent operational.
#[test]
fn package_bundle_the_wizard_keeps_or_replaces_a_pending_hosts_configuration() {
    let setups = setups();
    let mut host = Host::take("pending");
    let servers = Servers::start();
    let key = CommandKey::of(9);

    // An enrollment server no one listens on: configure fails after the MSI
    // committed, and the host is pending.
    let unreachable = "https://127.0.0.1:9";
    let bootstrap = servers.bootstrap_to("unreachable.toml", unreachable);
    let outcome = host.setup(
        "unenrolled",
        &setups.current,
        &[&format!("CG_BOOTSTRAP={}", bootstrap.display())],
    );
    assert!(
        (41..=45).contains(&outcome.code),
        "configure fails, the MSI kept\n{}",
        outcome.summary()
    );
    assert!(exists(&host.paths.config), "agent.toml adopted");
    assert!(
        !exists(&host.paths.config.with_file_name("identity")),
        "no identity: a pending host"
    );
    let kept = std::fs::read(&host.paths.config).expect("agent.toml");

    // Kept: preflight takes no input, and configure starts the service on
    // the configuration as it was, which still cannot enroll.
    let outcome = host.windowed("keep", &setups.current, |window| {
        start_applying(window);
        let dialog = wait_dialog();
        ui::command(dialog, cg_setup::dialog::ID_KEEP);
        close_last_page(window);
    });
    assert_ui_level(&outcome, "4");
    assert_eq!(
        exits(&outcome.burn(), "Preflight"),
        [0],
        "preflight kept the configuration\n{}",
        outcome.summary()
    );
    assert!(
        (41..=45).contains(&outcome.code),
        "the kept configuration still cannot enroll\n{}",
        outcome.summary()
    );
    assert_eq!(
        std::fs::read(&host.paths.config).expect("agent.toml"),
        kept,
        "the configuration is kept as it was"
    );
    assert!(!exists(&PathBuf::from(format!(
        "{}.setup",
        host.paths.config.display()
    ))));
    assert_eq!(servers.enrollments(), 0, "no enrollment");

    // Replaced: operational on the new input.
    let outcome = host.windowed("replace", &setups.current, |window| {
        start_applying(window);
        let dialog = wait_dialog();
        for (id, text) in wizard_fields(&servers, &servers.enroll().base_url, &key) {
            ui::set(dialog, id, &text);
        }
        ui::command(dialog, cg_setup::dialog::ID_SUBMIT);
        close_last_page(window);
    });
    assert_eq!(outcome.code, 0, "operational\n{}", outcome.summary());
    assert_ui_level(&outcome, "4");
    assert_eq!(servers.enrollments(), 1, "one enrollment");
    assert_operational_service("a pending host's configuration replaced");
    assert_eq!(servers.key_ids(), [Some(key.id)], "the key typed");
    assert_ne!(
        std::fs::read(&host.paths.config).expect("agent.toml"),
        kept,
        "the configuration is the new input's"
    );
    let hits = canary_hits(&servers, &host.paths, &host.logs);
    assert!(hits.is_empty(), "the token found: {hits:?}");
}

/// The byte range of the setup's last attached container, its payloads',
/// from its `.wixburn` section (Burn's section header at `v7.0.1`:
/// magic, version, bundle code, stub size, original checksum, signature
/// offset and size, format, container count, then each container's size).
/// The setup is unsigned, so its engine ends where the bootstrapper
/// application's container does, and the payloads' container ends the file.
fn payload_container(bytes: &[u8]) -> (usize, usize) {
    let u16_at = |at: usize| usize::from(u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()));
    let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    let pe = u32_at(0x3C);
    assert_eq!(&bytes[pe..pe + 4], b"PE\0\0", "the PE signature");
    let sections = pe + 24 + u16_at(pe + 20);
    let section = (0..u16_at(pe + 6))
        .map(|i| sections + i * 40)
        .find(|section| &bytes[*section..*section + 8] == b".wixburn")
        .expect("a .wixburn section");
    let header = u32_at(section + 20);
    assert_eq!(u32_at(header), 0x00F1_4300, "Burn's section magic");
    assert_eq!(u32_at(header + 4), 2, "Burn's section version");
    let (stub, signature) = (u32_at(header + 24), u32_at(header + 32));
    assert_eq!(signature, 0, "an unsigned setup");
    assert_eq!(
        u32_at(header + 44),
        2,
        "the application's container and the payloads'"
    );
    let (application, payloads) = (u32_at(header + 48), u32_at(header + 52));
    let start = stub + application;
    assert_eq!(
        start + payloads,
        bytes.len(),
        "the payloads' container ends the file"
    );
    (start, payloads)
}

/// The SHA-256 of `bytes`, as the agent computes an anchor's fingerprint,
/// so that a failure prints digests rather than files.
fn digest(bytes: &[u8]) -> String {
    cg_agent::service::anchor::fingerprint(bytes)
}

// --- The canary's registry scan ------------------------------------------------------

/// Create the key `path` under `root`, with the value `name` of `kind` and
/// `data` when one is given.
fn plant_key(root: HKEY, path: &str, value: Option<(&str, u32, &[u8])>) {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, KEY_SET_VALUE, KEY_WOW64_64KEY,
        REG_OPTION_NON_VOLATILE,
    };
    let wide_path = wide(std::ffi::OsStr::new(path));
    let mut handle = std::ptr::null_mut();
    // SAFETY: a NUL-terminated name and an out-value, closed below.
    let error = unsafe {
        RegCreateKeyExW(
            root,
            wide_path.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            std::ptr::null(),
            &mut handle,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(error, 0, "create {path}");
    let set = value.map_or(0, |(name, kind, data)| {
        let name = wide(std::ffi::OsStr::new(name));
        // SAFETY: an open key, a NUL-terminated name and `data`'s bytes.
        unsafe {
            RegSetValueExW(
                handle,
                name.as_ptr(),
                0,
                kind,
                data.as_ptr(),
                data.len() as u32,
            )
        }
    });
    // SAFETY: the key the call created or opened, closed once.
    unsafe { RegCloseKey(handle) };
    assert_eq!(set, 0, "set a value under {path}");
}

/// A key the test planted, removed on drop with every subkey and value
/// under it.
struct Planted {
    root: HKEY,
    path: String,
}

impl Drop for Planted {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Registry::{
            RegDeleteKeyExW, RegDeleteTreeW, KEY_WOW64_64KEY,
        };
        let path = wide(std::ffi::OsStr::new(&self.path));
        // SAFETY: a NUL-terminated name under a predefined key.
        let tree = unsafe { RegDeleteTreeW(self.root, path.as_ptr()) };
        // SAFETY: as above; 2 when the call above removed the key itself.
        let key = unsafe { RegDeleteKeyExW(self.root, path.as_ptr(), KEY_WOW64_64KEY, 0) };
        eprintln!("cleanup: {} removed (Win32 {tree}, then {key})", self.path);
    }
}

/// The canary's registry scan reads, under each key `canary_hits` reads,
/// each value's data as stored, of every type, each value's name and each
/// subkey's name (the Amendment 2026-12-04 (second), point 3). The canary of
/// the test's own servers, planted under each key in subkeys of its own as
/// `REG_BINARY` data in UTF-8 and in UTF-16LE bytes, as a value's name and
/// as a subkey's name, is reported in each subkey by its path, beside the
/// report of `reg query /f`, which finds the names in the key; a near miss in
/// `REG_BINARY` data is not. What the test planted is removed on every exit
/// path, a key that did not exist before, such as the service's without the
/// product, whole.
#[test]
fn package_bundle_the_canary_s_registry_scan_reads_every_value_s_data() {
    use windows_sys::Win32::System::Registry::{REG_BINARY, REG_DWORD};
    let host = Host::take("registry-scan");
    let servers = Servers::start();
    let canary = servers.canary.clone();
    let near = format!("{}z", &canary[..canary.len() - 1]);
    let utf16 =
        |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    let units = |path: &str| -> Vec<u16> { path.encode_utf16().collect() };
    let own = format!("CgRegistryScan{}", uuid::Uuid::now_v7().simple());
    let mut planted = Vec::new();
    let mut expected = Vec::new();
    for key in CANARY_KEYS {
        let (root, path) = registry_root(key);
        let existed = !matches!(RegistryKey::open(root, &units(path)), Ok(None));
        let subkey = if path.is_empty() {
            own.clone()
        } else {
            format!(r"{path}\{own}")
        };
        planted.push(Planted {
            root,
            path: if existed {
                subkey.clone()
            } else {
                path.to_string()
            },
        });
        let data = |leaf: &str, name: &str, bytes: &[u8]| {
            plant_key(
                root,
                &format!(r"{subkey}\{leaf}"),
                Some((name, REG_BINARY, bytes)),
            );
        };
        data("utf8", "data", canary.as_bytes());
        data("utf16", "data", &utf16(&canary));
        data("near", "utf8", near.as_bytes());
        data("near", "utf16", &utf16(&near));
        plant_key(
            root,
            &format!(r"{subkey}\value-name"),
            Some((&canary, REG_DWORD, &1u32.to_le_bytes())),
        );
        plant_key(root, &format!(r"{subkey}\key-name\{canary}"), None);
        expected.push(format!("registry {key}"));
        for leaf in ["utf8", "utf16", "value-name", "key-name"] {
            expected.push(format!(r"registry {key}\{own}\{leaf}"));
        }
    }

    let mut hits = canary_hits(&servers, &host.paths, &host.logs);
    hits.sort();
    expected.sort();
    eprintln!("the planted canary's hits: {hits:#?}");
    assert_eq!(
        hits, expected,
        "the canary planted under each key is reported in each subkey planted to be found, \
         and nowhere else"
    );

    let removed: Vec<(HKEY, String)> = planted
        .iter()
        .map(|plant| (plant.root, plant.path.clone()))
        .collect();
    drop(planted);
    for (root, path) in removed {
        assert!(
            matches!(RegistryKey::open(root, &units(&path)), Ok(None)),
            "{path}: removed after the test"
        );
    }
}
