//! SPEC-043 linux_ac_003, the enrollment by hand and the renewal: the token
//! on standard input enrolls once and is kept nowhere (§Operational §2); the
//! identity's files have their owner and mode from the moment they exist
//! (§Data contracts §1); what is refused writes nothing; and a renewal stopped
//! after each of its steps leaves the next start a pair that matches
//! (SPEC-024 Amendment 2026-11-30, items 2 to 5).
//!
//! The case that needs root runs in rust-ci in a step of its own, by `sudo`.
#![cfg(target_os = "linux")]

mod common;
mod linux;
mod renew_server;

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use cg_agent::crypto::AgentKeypair;
use cg_agent::enrollment::EnrolledIdentity;
use cg_agent::identity::sets::{Fault, IdentitySets, SetError, Step};
use cg_agent::linux::state;
use common::{TlsEnrollMock, TlsMockMode, TlsMockServer, TEST_AGENT_ID};
use linux::{agent_uid, guard_of, me, names_in, Machine, Start, Who, BY_A_SHELL};

const TOKEN: &str = "zz-distinctive-token";
const SET: [&str; 3] = ["cert.pem", "identity.json", "key.dat"];

/// A server that is not enrolled, and the CyberGuard it enrolls in.
async fn not_enrolled() -> (common::TlsTestPki, TlsEnrollMock, Machine) {
    let pki = common::generate_test_pki(TEST_AGENT_ID);
    let mock = TlsEnrollMock::start(&pki, TlsMockMode::Normal).await;
    let machine = Machine::new(&mock.base_url, "https://127.0.0.1:9", &pki.trust_anchor_pem);
    (pki, mock, machine)
}

/// Every file under `folder` that holds `text`.
fn holding(folder: &Path, text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for name in names_in(folder) {
        let path = folder.join(&name);
        if path.is_dir() {
            found.extend(holding(&path, text));
        } else if std::fs::read(&path)
            .unwrap_or_default()
            .windows(text.len())
            .any(|window| window == text.as_bytes())
        {
            found.push(name);
        }
    }
    found
}

/// It enrolls, with the system's own name; the files are the agent's alone
/// though its mask takes nothing away; and the token is in no argument, no
/// environment, no file and no word of it, while it waits for an answer and
/// after it ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_003_the_token_enrolls_once_and_is_kept_nowhere() {
    let (_pki, mock, machine) = not_enrolled().await;
    // Two answers that are tried again, so that it lives for some seconds.
    mock.set_enroll_plan(vec![503, 503]);
    let mut child = machine
        .command("enroll", BY_A_SHELL)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the enrollment");
    let mut stdin = child.stdin.take().expect("its input");
    stdin.write_all(TOKEN.as_bytes()).expect("the token");
    drop(stdin);
    assert!(
        common::wait_until(Duration::from_secs(15), || mock.enroll_received_count() > 0).await,
        "a request"
    );
    for name in ["cmdline", "environ"] {
        let text = std::fs::read(format!("/proc/{}/{name}", child.id())).expect("its /proc");
        let text = String::from_utf8_lossy(&text).into_owned();
        assert!(text.contains("linux::agent_process") || text.contains("CG_LINUX_TEST"));
        assert!(!text.contains(TOKEN), "{name}");
    }
    let output = child.wait_with_output().expect("it ends");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(output.status.code(), Some(0), "{stdout}{stderr}");
    assert!(stdout.contains(TEST_AGENT_ID), "its id: {stdout}");
    assert!(stderr.is_empty(), "{stderr}");
    assert!(!stdout.contains(TOKEN), "{stdout}");
    assert_eq!(holding(machine.root(), TOKEN), [""; 0]);

    let requests = mock.enroll_received();
    assert_eq!(requests.len(), 3, "the two tries and the one that enrolled");
    for request in requests {
        assert_eq!(request["enrollment_token"], TOKEN);
        assert_eq!(request["agent_platform"], "linux");
        let name = std::fs::read_to_string("/proc/sys/kernel/hostname").expect("its name");
        assert_eq!(request["agent_hostname"], name.trim_end());
    }
    assert_eq!(names_in(&machine.identity()), SET);
    assert_eq!(guard_of(&machine.identity()).0, agent_uid());
    assert_eq!(guard_of(&machine.identity()).1, 0o700);
    for name in SET {
        let path = machine.identity().join(name);
        assert_eq!(guard_of(&path), (agent_uid(), 0o600, 1), "{name}");
    }
    // ADR-0025 §6: it says that it is not encrypted.
    let key = std::fs::read(machine.identity().join("key.dat")).expect("key.dat");
    let line = key.split(|byte| *byte == b'\n').next().expect("a line");
    assert!(String::from_utf8_lossy(line).contains("not encrypted"));
    assert_eq!(key.len(), line.len() + 1 + 32);
}

/// Each file has its mode when it is made and not a moment later, at an
/// enrollment and at a renewal. The system ends the process at the first byte
/// that passes the limit of a file's size, so the last file it made stays as
/// it was made; the sizes let the ones before it through.
#[test]
fn linux_ac_003_each_file_is_made_with_its_mode() {
    const NO_BYTE: &str = "umask 0; ulimit -c 0; ulimit -f 0";
    const ONE_BLOCK: &str = "umask 0; ulimit -c 0; ulimit -f 1";
    let anchor = common::generate_test_pki(TEST_AGENT_ID).trust_anchor_pem;
    for (write, before, made) in [
        ("write 4000 0", NO_BYTE, &["cert.pem"][..]),
        ("write 0 0", NO_BYTE, &["cert.pem", "key.dat"]),
        ("write 0 4000", ONE_BLOCK, &SET),
        ("write_next 4000 0", NO_BYTE, &["key.dat.next"]),
        (
            "write_next 4000 0",
            ONE_BLOCK,
            &["cert.pem.next", "key.dat.next"],
        ),
        (
            "write_next 0 4000",
            ONE_BLOCK,
            &["cert.pem.next", "identity.json.next", "key.dat.next"],
        ),
    ] {
        let machine = Machine::new("https://127.0.0.1:9", "https://127.0.0.1:9", &anchor);
        let identity = machine.identity();
        if write.starts_with("write_next") {
            std::fs::create_dir(&identity).expect("identity/");
            machine.give(&identity, 0o700);
        }
        let start = Start {
            before,
            ..BY_A_SHELL
        };
        let ended = machine.run(write, start, "");
        assert_eq!(ended.code, None, "{write}: ended by a signal: {ended:?}");
        assert_eq!(names_in(&identity), made, "{write}");
        assert_eq!(guard_of(&identity).1, 0o700, "{write}");
        for name in made {
            let guard = guard_of(&identity.join(name));
            assert_eq!(guard, (agent_uid(), 0o600, 1), "{write}: {name}");
        }
    }
}

/// A line's end after the token is not part of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_003_a_line_end_is_not_the_tokens() {
    let (_pki, mock, machine) = not_enrolled().await;
    let ended = machine.run("enroll", BY_A_SHELL, &format!("{TOKEN}\n"));
    assert_eq!(ended.code, Some(0), "{ended:?}");
    assert_eq!(mock.enroll_received()[0]["enrollment_token"], TOKEN);
}

/// The server it enrolled is the one that then reports: the service starts
/// with that identity and the envelope verifies under its key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_003_the_service_starts_with_what_it_wrote() {
    let (pki, mock, machine) = not_enrolled().await;
    let heartbeats = TlsMockServer::start_for_enrolled(&pki, &mock, 0, None).await;
    let anchor = linux::fingerprint(&pki.trust_anchor_pem);
    machine.configure(&linux::agent_toml(
        &mock.base_url,
        &heartbeats.base_url,
        &[anchor],
    ));
    assert_eq!(machine.run("enroll", BY_A_SHELL, TOKEN).code, Some(0));
    let mut service = machine.serve();
    assert!(
        common::wait_until(Duration::from_secs(15), || heartbeats.received_count() == 1).await,
        "{}",
        service.text()
    );
    assert_eq!(heartbeats.received()[0]["agent_id"], TEST_AGENT_ID);
    assert!(!service.text().contains(TOKEN));
    service.signal("TERM");
    assert!(service.ended(Duration::from_secs(15)).is_some());
}

/// A second `--enroll` sends nothing and changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_003_a_second_enrollment_is_refused() {
    let (_pki, mock, machine) = not_enrolled().await;
    assert_eq!(machine.run("enroll", BY_A_SHELL, TOKEN).code, Some(0));
    let read = || SET.map(|name| std::fs::read(machine.identity().join(name)).expect("read"));
    let (written, connections) = (read(), mock.connections());
    let again = machine.run("enroll", BY_A_SHELL, "zz-another-token");
    again.refused(
        5,
        "this server is enrolled already; to enroll it again, delete",
    );
    assert_eq!(mock.connections(), connections, "nothing is sent");
    assert_eq!(read(), written);
    // What an enrollment stopped halfway leaves is not written over either.
    std::fs::remove_file(machine.identity().join("identity.json")).expect("removed");
    let again = machine.run("enroll", BY_A_SHELL, "zz-another-token");
    again.refused(5, "this server is enrolled already");
    assert_eq!(names_in(&machine.identity()), ["cert.pem", "key.dat"]);
}

/// No token: an empty input, a line's end alone, one too long to be one, and
/// a terminal, where it would be shown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_003_an_input_with_no_token_is_refused() {
    let (_pki, mock, machine) = not_enrolled().await;
    let reason = "no enrollment token on standard input";
    for input in ["", "\n"] {
        machine.run("enroll", BY_A_SHELL, input).refused(2, reason);
    }
    let long = "z".repeat(100_000);
    let ended = machine.run("enroll", BY_A_SHELL, &long);
    ended.refused(2, "what standard input holds is not an enrollment token");

    // `script` gives the command a terminal, and ends with its code.
    let command = machine.command("enroll", BY_A_SHELL);
    let words: Vec<String> = std::iter::once(command.get_program())
        .chain(command.get_args())
        .map(|word| format!("'{}'", word.to_str().expect("text")))
        .collect();
    let output = Command::new("script")
        .args(["--quiet", "--return", "--command", &words.join(" ")])
        .arg("/dev/null")
        .stdin(Stdio::null())
        .output()
        .expect("run script");
    let said = String::from_utf8_lossy(&output.stdout).into_owned();
    assert_eq!(output.status.code(), Some(2), "{said}");
    assert!(
        said.contains("a terminal would show the enrollment token"),
        "{said}"
    );
    assert_eq!(mock.connections(), 0, "nothing is sent");
    assert!(!machine.identity().exists(), "nothing is written");
}

/// A server that refuses the token, one that does not answer, one that is not
/// the anchor's and an answer that is not this agent's: each ends with its
/// code and writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_003_an_enrollment_that_fails_writes_nothing() {
    for (status, reason) in [
        (401, "enrollment failed: token rejected by server"),
        (409, "enrollment failed: token already used"),
    ] {
        let (_pki, mock, machine) = not_enrolled().await;
        mock.set_enroll_default(status);
        machine.run("enroll", BY_A_SHELL, TOKEN).refused(3, reason);
        assert!(!machine.identity().exists(), "{status}");
    }

    let (pki, mock, machine) = not_enrolled().await;
    mock.set_certificate_override(&pki.client_cert_pem);
    let ended = machine.run("enroll", BY_A_SHELL, TOKEN);
    ended.refused(3, "malformed response");
    assert!(!machine.identity().exists(), "another key's certificate");

    let pki = common::generate_test_pki(TEST_AGENT_ID);
    let rogue = TlsEnrollMock::start(&pki, TlsMockMode::UntrustedServerCert).await;
    let machine = Machine::new(
        &rogue.base_url,
        "https://127.0.0.1:9",
        &pki.trust_anchor_pem,
    );
    let ended = machine.run("enroll", BY_A_SHELL, TOKEN);
    ended.refused(6, "server certificate verification failed");
    assert_eq!(rogue.enroll_received_count(), 0, "the token is not sent");
    assert!(!machine.identity().exists(), "not the anchor's");

    let closed = common::closed_port_url().await;
    let machine = Machine::new(&closed, "https://127.0.0.1:9", &pki.trust_anchor_pem);
    let ended = machine.run("enroll", BY_A_SHELL, TOKEN);
    ended.refused(4, "server unreachable after 3 attempts");
    assert!(!machine.identity().exists(), "no answer");
}

/// Checks 2 and 3 come first, so that a fault does not spend the token.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_003_a_fault_does_not_spend_the_token() {
    let (_pki, mock, machine) = not_enrolled().await;
    let good = std::fs::read_to_string(machine.toml()).expect("read");
    machine.configure(&good.replace("[setup]", "trust_anchor_path = \"x\"\n[setup]"));
    let ended = machine.run("enroll", BY_A_SHELL, TOKEN);
    ended.refused(2, "it holds a key other than");
    machine.configure(&good);
    machine.give(&machine.environment.state, 0o755);
    let ended = machine.run("enroll", BY_A_SHELL, TOKEN);
    ended.refused(5, "var has mode 0755 and not 0700");
    assert_eq!(mock.connections(), 0, "nothing is sent");
}

/// Root would write in a folder that is the agent's.
#[ignore = "needs root, by sudo: run in rust-ci's own step"]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_003_root_does_not_enroll() {
    let (_pki, mock, machine) = not_enrolled().await;
    let start = Start {
        who: Who::Root,
        ..BY_A_SHELL
    };
    let ended = machine.run("enroll", start, TOKEN);
    ended.refused(
        9,
        "--enroll must not run as root: sudo -u cg-agent cg-agent --enroll",
    );
    assert_eq!(mock.connections(), 0, "nothing is sent");
    assert!(!machine.identity().exists(), "nothing is written");
}

// The renewal. These steps run in the test's own process, which stands for
// the agent's user.

/// An enrolled server and the pair a renewal brings.
struct Renewing {
    machine: Machine,
    old: [u8; 32],
    new: common::RenewedPair,
}

fn renewing() -> Renewing {
    let pki = common::generate_test_pki(TEST_AGENT_ID);
    let machine = Machine::enrolled_in(&pki, "https://127.0.0.1:9");
    if me() == 0 {
        for path in [machine.environment.state.clone(), machine.identity()]
            .into_iter()
            .chain(SET.map(|name| machine.identity().join(name)))
        {
            std::os::unix::fs::chown(path, Some(0), Some(0)).expect("the test's own");
        }
    }
    Renewing {
        old: pki.agent_pubkey,
        new: pki.renewed_pair(),
        machine,
    }
}

impl Renewing {
    fn sets(&self) -> IdentitySets {
        IdentitySets::on_linux(&self.machine.identity(), me())
    }

    fn at(&self, step: Step, fault: Fault) -> IdentitySets {
        self.sets()
            .with_fault(move |now| (now == step).then_some(fault))
    }

    fn next(&self) -> EnrolledIdentity {
        EnrolledIdentity {
            agent_id: TEST_AGENT_ID.to_string(),
            client_certificate_pem: self.new.cert_pem.clone(),
            issued_at: "2026-12-31T00:00:00Z".to_string(),
            expires_at: "2027-03-31T00:00:00Z".to_string(),
            secret_seed: zeroize::Zeroizing::new(self.new.seed),
            public_key: self.new.pubkey,
        }
    }

    /// The key a start presents, by its checks 3 and 4, and the files it
    /// leaves.
    fn start(&self) -> ([u8; 32], Vec<String>) {
        // A process that another test is starting has a copy of the last lock
        // until it becomes the agent.
        let started = Instant::now();
        let _lock = loop {
            match state::take(&self.machine.environment, me()) {
                Err(held) if held.code == 10 && started.elapsed() < Duration::from_secs(5) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                taken => break taken.expect("check 3"),
            }
        };
        let identity = state::load(&self.machine.environment, &self.sets())
            .expect("check 4: a pair that matches");
        for name in names_in(&self.machine.identity()) {
            let path = self.machine.identity().join(&name);
            assert_eq!(guard_of(&path), (me(), 0o600, 1), "{name}");
        }
        (
            identity.keypair.public_key_bytes(),
            names_in(&self.machine.identity()),
        )
    }
}

/// A write stopped before `identity.json.next` is whole leaves the old pair,
/// and the start deletes what was written; one that fails is undone.
#[test]
fn linux_ac_003_a_renewals_write_stopped_at_each_step() {
    for step in [Step::WriteKey, Step::WriteCert, Step::WriteIdentity] {
        let server = renewing();
        let stopped = server.at(step, Fault::Crash).write_next(&server.next());
        assert_eq!(stopped, Err(SetError::Crashed), "{step:?}");
        assert_eq!(server.start(), (server.old, names(&SET)), "{step:?}");

        let server = renewing();
        let failed = server.at(step, Fault::Fail).write_next(&server.next());
        assert!(matches!(failed, Err(SetError::Failed(_))), "{step:?}");
        assert_eq!(names_in(&server.machine.identity()), SET, "{step:?}");
        assert_eq!(server.start().0, server.old, "{step:?}");
    }
}

/// From the last write on the start presents the new pair, whichever renames
/// were made, and the ones that remain are made later.
#[test]
fn linux_ac_003_a_renewals_renames_stopped_at_each_step() {
    for step in [Step::RenameKey, Step::RenameCert, Step::RenameIdentity] {
        let server = renewing();
        server.sets().write_next(&server.next()).expect("written");
        assert_eq!(server.start().0, server.new.pubkey, "{step:?}: written");
        let stopped = server.at(step, Fault::Crash).promote();
        assert_eq!(stopped, Err(SetError::Crashed), "{step:?}");
        assert_eq!(server.start().0, server.new.pubkey, "{step:?}");
        server.sets().promote().expect("the renames that remain");
        assert_eq!(server.start(), (server.new.pubkey, names(&SET)), "{step:?}");
    }
}

/// A withdrawal stopped before its first deletion leaves both pairs, and
/// after it the old one.
#[test]
fn linux_ac_003_a_renewals_withdrawal_stopped_at_each_step() {
    for (step, withdrawn) in [
        (Step::DeleteIdentity, false),
        (Step::DeleteCert, true),
        (Step::DeleteKey, true),
    ] {
        let server = renewing();
        server.sets().write_next(&server.next()).expect("written");
        let stopped = server.at(step, Fault::Crash).withdraw();
        assert_eq!(stopped, Err(SetError::Crashed), "{step:?}");
        let expected = if withdrawn {
            server.old
        } else {
            server.new.pubkey
        };
        assert_eq!(server.start().0, expected, "{step:?}");
        server.sets().withdraw().expect("the rest");
        assert_eq!(server.start(), (server.old, names(&SET)), "{step:?}");
    }
}

/// What stands where a next file goes and is not the agent's own file is
/// neither written over nor renamed nor deleted: a link, here.
#[test]
fn linux_ac_003_a_link_stops_a_renewal() {
    let server = renewing();
    let elsewhere = server.machine.root().join("elsewhere");
    std::fs::write(&elsewhere, "not the agent's").expect("a file");
    let link = server.machine.identity().join("key.dat.next");
    std::os::unix::fs::symlink(&elsewhere, &link).expect("a link");
    let written = server.sets().write_next(&server.next());
    assert!(
        matches!(&written, Err(SetError::Failed(reason)) if reason.contains("is a link")),
        "{written:?}"
    );
    std::fs::remove_file(&link).expect("removed");

    server.sets().write_next(&server.next()).expect("written");
    std::fs::rename(&link, &elsewhere).expect("moved");
    std::os::unix::fs::symlink(&elsewhere, &link).expect("a link");
    let promoted = server.sets().promote();
    assert!(
        matches!(&promoted, Err(SetError::Failed(reason)) if reason.contains("is a link")),
        "{promoted:?}"
    );
    assert_eq!(names_in(&server.machine.identity()).len(), 6);
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|name| (*name).to_string()).collect()
}

/// The service renews by itself: the certificate that ends in ten days is
/// another by the end of its first minute, in the same custody, and the next
/// start goes on with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_003_the_service_renews() {
    let pki = Arc::new(renew_server::RenewPki::new(TEST_AGENT_ID));
    let pair = AgentKeypair::generate().expect("a key");
    let cert = pki.agent_cert(pair.public_key_bytes(), 10);
    let server =
        renew_server::RenewServer::start(Arc::clone(&pki), &cert, pair.public_key_bytes()).await;
    let machine = Machine::enrolled(
        &server.base_url,
        &pki.trust_anchor_pem,
        TEST_AGENT_ID,
        *pair.secret_seed(),
        &cert,
    );
    let mut service = machine.serve();
    let renewed = || {
        let text = std::fs::read_to_string(machine.identity().join("cert.pem"));
        text.is_ok_and(|text| text != cert) && names_in(&machine.identity()) == SET
    };
    assert!(
        common::wait_until(Duration::from_secs(20), renewed).await,
        "{}",
        service.text()
    );
    for name in SET {
        let path = machine.identity().join(name);
        assert_eq!(guard_of(&path), (agent_uid(), 0o600, 1), "{name}");
    }
    service.signal("TERM");
    assert!(service.ended(Duration::from_secs(15)).is_some());
    let mut again = machine.serve();
    assert_eq!(again.told().as_deref(), Some("READY=1"), "{}", again.text());
    again.signal("TERM");
    assert!(again.ended(Duration::from_secs(15)).is_some());
}
