//! SPEC-024 install_ac_021, its SCM part (the second Amendment 2026-12-25,
//! point 3): a real Windows service run as LocalSystem and started with
//! `--command-key=` pins the server's key in `response.json`, SYSTEM's alone,
//! on a fresh, a pending and an enrolled endpoint, the identity and
//! `agent.toml` as they were; the same key writes nothing, another replaces
//! it and takes its sequence, `none` removes it, and the first key given
//! again finds the sequence it had. Each malformed form is code 2, a held
//! instance lock 10 and a write that fails 5, before `RUNNING`.
//!
//! These tests create, start, stop and delete Windows services and run the
//! agent as SYSTEM, so they build only with the test-only `scm-tests` feature
//! and run only in rust-ci's Windows job, on a GitHub-hosted runner that is
//! discarded after the job (SPEC-024 Amendment 2026-11-01, point 4). Each one
//! fails without acting outside such a runner or when a service named
//! `CyberGuardAgent` exists; `TestService` and `FixedDataRoot` remove what it
//! created on every exit path. They run one at a time (`--test-threads=1`).
//!
//! The tests spell the names, the argument, the SDDLs and the refusals' lines
//! from the SPEC, not from the agent's code, so that a probe pull request
//! builds them against the tree without the implementation (control 1's
//! exception, point 4's Evidence).
#![cfg(windows)]

mod common;
mod scm;

use std::path::PathBuf;
use std::time::Duration;

use base64::Engine as _;
use cg_agent::instance_lock::{self, LockOutcome};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::CertificateDer;
use scm::*;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use windows_sys::Win32::System::Services::{SERVICE_RUNNING, SERVICE_STOPPED};

/// Point 4: SYSTEM alone reads and writes the state.
const STATE_SDDL: &str = "O:SYD:P(A;;FA;;;SY)";
/// The Amendment 2026-11-09, item 3: what the setup creates.
const SETUP_DIRECTORY_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const STAGED_FILE_SDDL: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";

/// A command key of the test's: its public half as `command-key.js` prints
/// it, and its id.
struct Key {
    text: String,
    id: String,
}

fn key(seed: u8) -> Key {
    let public = ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes();
    Key {
        text: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public),
        id: format!("sha256:{}", hex(&public)),
    }
}

impl Key {
    fn argument(&self) -> String {
        format!("--command-key={}", self.text)
    }
}

/// The lowercase hexadecimal SHA-256 of `bytes`.
fn hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn state_path(root: &FixedDataRoot) -> PathBuf {
    root.paths.data_root.join("response.json")
}

fn state(root: &FixedDataRoot) -> Value {
    serde_json::from_slice(&privileged_read(&state_path(root))).expect("response.json is JSON")
}

/// The state's owner is SYSTEM, and its protected DACL allows SYSTEM alone.
fn assert_systems_alone(root: &FixedDataRoot) {
    let sddl = owner_and_dacl(&state_path(root));
    let security = parse_sddl(&sddl);
    assert_eq!(security.owner, "SY", "{sddl}");
    assert!(security.protected(), "{sddl}");
    assert_eq!(security.aces.len(), 1, "{sddl}");
    let ace = &security.aces[0];
    assert!(
        ace.kind == "A" && ace.is_full_access() && ace.sid == "SY",
        "{sddl}"
    );
}

/// The agent's log lines with `message`, oldest first.
fn logged(root: &FixedDataRoot, message: &str) -> Vec<Value> {
    let log = privileged_read(&root.paths.data_root.join("logs").join("agent.jsonl"));
    String::from_utf8_lossy(&log)
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .filter(|line| line["fields"]["message"] == message)
        .collect()
}

/// Start with `arguments`, up to `RUNNING`.
fn run_with(service: &TestService, arguments: &[&str]) {
    service.start_with(arguments).expect("start");
    let running = service.wait_for(SERVICE_RUNNING, Duration::from_secs(60));
    assert_pending_progress(&running, "START_PENDING");
}

fn stop(service: &TestService) {
    service.control_stop().expect("STOP");
    let stopped = service.wait_for(SERVICE_STOPPED, STOP_DEADLINE + Duration::from_secs(15));
    assert_eq!(
        (
            stopped.status.dwWin32ExitCode,
            stopped.status.dwServiceSpecificExitCode
        ),
        (0, 0),
        "a clean stop"
    );
}

/// A file's bytes and security, read before a start that must leave them.
struct Kept {
    path: PathBuf,
    bytes: Vec<u8>,
    security: String,
}

fn kept(paths: &[&PathBuf]) -> Vec<Kept> {
    paths
        .iter()
        .map(|path| Kept {
            path: path.to_path_buf(),
            bytes: privileged_read(path),
            security: owner_and_dacl(path),
        })
        .collect()
}

fn assert_kept(kept: &[Kept], what: &str) {
    for file in kept {
        assert!(
            privileged_read(&file.path) == file.bytes,
            "{what}: {} keeps its bytes",
            file.path.display()
        );
        assert_eq!(
            owner_and_dacl(&file.path),
            file.security,
            "{what}: {} keeps its owner and DACL",
            file.path.display()
        );
    }
}

/// On an enrolled endpoint, the key alone: pinned, and the agent sends its id;
/// then every change of point 3, each by a start of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn install_ac_021_an_enrolled_endpoints_key_is_pinned_replaced_and_removed() {
    let pki = common::generate_test_pki(common::TEST_AGENT_ID);
    let heartbeat = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    let root = FixedDataRoot::plant();
    root.write_trust_anchor(&pki.trust_anchor_pem);
    // Without a token: an enrolled endpoint's was removed.
    let mut file = ConfigFile::fixed(&root.paths, "https://127.0.0.1:1", &heartbeat.base_url);
    file.token = None;
    root.write_config(&file);
    provision_identity(&root, &pki);
    let files = kept(&[
        &root.paths.config,
        &root.paths.trust_anchor,
        &root.paths.cert,
        &root.paths.key,
        &root.paths.identity,
    ]);
    let service = TestService::create(&service_args(&root.paths.config));
    let (first, second) = (key(11), key(12));

    // Pinned, and reported.
    run_with(&service, &[&first.argument()]);
    assert!(
        common::wait_until(Duration::from_secs(60), || heartbeat.received().iter().any(
            |envelope| envelope["body"]["command_state"]["key_id"] == json!(first.id)
        ))
        .await,
        "the agent sends the key's id"
    );
    stop(&service);
    assert_eq!(state(&root)["pin"], json!(first.text));
    assert_systems_alone(&root);
    assert_kept(&files, "a key pinned");
    let changes = logged(&root, "the command key changed");
    assert_eq!(changes.len(), 1, "{changes:#?}");
    assert_eq!(changes[0]["level"], "WARN");
    assert_eq!(changes[0]["fields"]["from"], "none");
    assert_eq!(changes[0]["fields"]["to"], json!(first.id));

    // The same key writes nothing: a file spelled as no write of the agent's
    // spells it stays so.
    let mut used = state(&root);
    used["last_sequence"] = json!(7);
    let spelled = format!("  {used}").into_bytes();
    root.write_file(&state_path(&root), STATE_SDDL, &spelled);
    run_with(&service, &[&first.argument()]);
    stop(&service);
    assert!(
        privileged_read(&state_path(&root)) == spelled,
        "the same key writes nothing"
    );

    // `none`, then the first key again: the sequence it had.
    run_with(&service, &["--command-key=none"]);
    stop(&service);
    assert_eq!(state(&root)["pin"], Value::Null);
    run_with(&service, &[&first.argument()]);
    stop(&service);
    assert_eq!(state(&root)["pin"], json!(first.text));
    assert_eq!(state(&root)["last_sequence"], 7);

    // Another key: the sequence was the first one's.
    run_with(&service, &[&second.argument()]);
    stop(&service);
    assert_eq!(state(&root)["pin"], json!(second.text));
    assert_eq!(state(&root)["last_sequence"], 0);
    assert_systems_alone(&root);

    // A start with no key keeps it.
    run_with(&service, &[]);
    stop(&service);
    assert_eq!(state(&root)["pin"], json!(second.text));
    assert_kept(&files, "every change of key");
    let changes: Vec<(Value, Value)> = logged(&root, "the command key changed")
        .iter()
        .map(|line| (line["fields"]["from"].clone(), line["fields"]["to"].clone()))
        .collect();
    let none = || json!("none");
    assert_eq!(
        changes,
        [
            (none(), json!(first.id)),
            (json!(first.id), none()),
            (none(), json!(first.id)),
            (json!(first.id), json!(second.id)),
        ],
        "a line for each change and for nothing else"
    );
}

/// On a pending endpoint, whose server cannot be reached: the key is pinned
/// before the enrollment, and `agent.toml` keeps its token.
#[test]
fn install_ac_021_a_pending_endpoints_key_is_pinned() {
    let pki = common::generate_test_pki(common::TEST_AGENT_ID);
    let root = FixedDataRoot::plant();
    write_config(
        &root,
        "https://127.0.0.1:1",
        "https://127.0.0.1:2",
        &pki.trust_anchor_pem,
        &Knobs::default(),
    );
    let files = kept(&[&root.paths.config, &root.paths.trust_anchor]);
    let service = TestService::create(&service_args(&root.paths.config));
    let given = key(11);

    run_with(&service, &[&given.argument()]);
    stop(&service);
    assert_eq!(state(&root)["pin"], json!(given.text));
    assert_systems_alone(&root);
    assert_kept(&files, "a key given to a pending endpoint");
    assert!(
        !privileged_exists(&root.paths.identity),
        "it is still pending"
    );
}

/// On a fresh endpoint, after the adoption's arguments: the staged
/// configuration adopted, then the key pinned.
#[test]
fn install_ac_021_a_fresh_endpoints_key_is_pinned_after_the_adoption() {
    let pki = common::generate_test_pki(common::TEST_AGENT_ID);
    let root = FixedDataRoot::plant();
    set_security(&root.paths.product_root, SETUP_DIRECTORY_SDDL);
    set_security(&root.paths.data_root, SETUP_DIRECTORY_SDDL);
    let staged = root.paths.data_root.join("agent.toml.setup");
    let file = ConfigFile::fixed(&root.paths, "https://127.0.0.1:1", "https://127.0.0.1:2");
    root.write_file(&staged, STAGED_FILE_SDDL, file.toml().as_bytes());
    root.write_file(
        &root.paths.data_root.join("server-ca.pem.setup"),
        STAGED_FILE_SDDL,
        pki.trust_anchor_pem.as_bytes(),
    );
    let service = TestService::create(&service_args(&root.paths.config));
    let given = key(11);

    let mut arguments = vec!["--adopt-staged-config".to_string()];
    arguments.extend(
        CertificateDer::pem_slice_iter(pki.trust_anchor_pem.as_bytes()).map(|certificate| {
            let certificate = certificate.expect("a certificate of the anchor");
            format!("--trust-anchor-sha256=sha256:{}", hex(certificate.as_ref()))
        }),
    );
    arguments.push(given.argument());
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    run_with(&service, &arguments);
    stop(&service);
    assert!(!privileged_exists(&staged), "the configuration is adopted");
    assert!(privileged_exists(&root.paths.config));
    assert_eq!(state(&root)["pin"], json!(given.text));
    assert_systems_alone(&root);
}

/// The refusals, each before `RUNNING` and with nothing changed: code 2 for
/// each malformed form, a key given twice and one beside a purge's argument;
/// 10 while another instance holds the lock; and 5 for a write that fails.
#[test]
fn install_ac_021_a_key_refused_changes_nothing() {
    let pki = common::generate_test_pki(common::TEST_AGENT_ID);
    let root = FixedDataRoot::plant();
    write_config(
        &root,
        "https://127.0.0.1:1",
        "https://127.0.0.1:2",
        &pki.trust_anchor_pem,
        &Knobs::default(),
    );
    let files = kept(&[&root.paths.config, &root.paths.trust_anchor]);
    let names = privileged_listing(&root.paths.data_root);
    let service = TestService::create(&service_args(&root.paths.config));
    let given = key(11).argument();
    let short = given[..given.len() - 1].to_string();
    let padded = format!("{given}=");

    for (arguments, fragment) in [
        (
            vec!["--command-key="],
            "cg-agent: invalid command key argument",
        ),
        (
            vec![short.as_str()],
            "cg-agent: invalid command key argument",
        ),
        (
            vec![padded.as_str()],
            "cg-agent: invalid command key argument",
        ),
        (
            vec![given.as_str(), given.as_str()],
            "cg-agent: invalid command key argument",
        ),
        (
            vec!["--purge", given.as_str()],
            "cg-agent: invalid purge arguments",
        ),
    ] {
        refused_with_arguments(&service, &arguments, 2, &[fragment]);
        assert_kept(&files, &format!("{arguments:?}"));
        assert_eq!(
            privileged_listing(&root.paths.data_root),
            names,
            "{arguments:?}: nothing is written, the log included"
        );
    }

    let held = match instance_lock::acquire() {
        LockOutcome::Acquired(lock) => lock,
        other => panic!("the runner's Administrator takes the lock: {other:?}"),
    };
    refused_with_arguments(
        &service,
        &[&given],
        10,
        &["cg-agent: another CyberGuard agent instance is running on this host"],
    );
    drop(held);
    assert_eq!(privileged_listing(&root.paths.data_root), names);

    // A directory at the state's name, which no write replaces.
    create_directory_with(&state_path(&root), PRIVATE_DIRECTORY_SDDL);
    root.write_file(&state_path(&root).join("inside"), STATE_SDDL, b"x");
    refused_with_arguments(
        &service,
        &[&given],
        5,
        &["cg-agent: identity error", "the command key"],
    );
    assert_kept(&files, "a write that fails");
    assert!(
        !privileged_exists(&root.paths.data_root.join("logs")),
        "the start never opened its log"
    );
}
