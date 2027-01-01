//! SPEC-043 linux_ac_002, what the service refuses at its start (§Operational
//! §1, checks 1 to 4): each fault alone ends it with its code and one line on
//! standard error, before it tells systemd that it is ready and before it
//! opens a connection. Check 5, whether it can read the journal, is part B's.
//!
//! The cases that need root run in rust-ci in a step of their own, by `sudo`.
#![cfg(target_os = "linux")]

mod common;
mod linux;

use std::os::unix::fs::symlink;
use std::time::Duration;

use cg_agent::secure_storage::default_store;
use linux::{agent_toml, fingerprint, Machine, Start, Who, BY_SYSTEMD};

const AGENT_ID: &str = "01934abc-def0-7000-89ab-0000000000e2";
const ALIVE: Duration = Duration::from_secs(15);

/// An enrolled server whose CyberGuard is a mock that counts its connections.
async fn enrolled() -> (common::TlsTestPki, common::TlsMockServer, Machine) {
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    let machine = Machine::enrolled_in(&pki, &mock.base_url);
    (pki, mock, machine)
}

/// A start with no fault: it says that it is ready, once, and sends its first
/// heartbeat. Its log says what this version does not do.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_002_a_start_with_no_fault_is_ready_and_reports() {
    let (_pki, mock, machine) = enrolled().await;
    let mut service = machine.serve();
    assert_eq!(service.told().as_deref(), Some("READY=1"));
    assert!(
        common::wait_until(ALIVE, || mock.received_count() == 1).await,
        "a heartbeat: {}",
        service.text()
    );
    let starting = service.line("agent starting").expect("its first line");
    assert_eq!(starting["level"], "INFO");
    assert_eq!(starting["fields"]["agent.id"], AGENT_ID);
    assert!(
        service
            .line("the journal is not read by this version; sending heartbeats only")
            .is_some(),
        "{}",
        service.text()
    );
    assert!(service.is_running());
    service.signal("TERM");
    let status = service.ended(ALIVE).expect("it ends");
    assert_eq!(status.code(), Some(0), "{}", service.text());
}

/// Check 1: nobody but systemd starts it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_002_only_systemd_starts_it() {
    let (_pki, mock, machine) = enrolled().await;
    for before in ["unset SYSTEMD_EXEC_PID", "export SYSTEMD_EXEC_PID=1"] {
        let who = Who::Ordinary;
        let ended = machine.run("service", Start { who, before }, "");
        ended.refused(11, "--service requires a start by systemd");
    }
    assert_eq!(mock.connections(), 0);
}

/// A change that makes one thing of a sound server wrong.
type Fault = Box<dyn Fn(&Machine, &common::TlsTestPki)>;

/// Each fault of `faults`, alone on a server of its own, ends the start with
/// `code` and its reason, and nothing is sent.
async fn each_alone(code: i32, faults: Vec<(&str, Fault)>) {
    for (reason, fault) in faults {
        let (pki, mock, machine) = enrolled().await;
        fault(&machine, &pki);
        let ended = machine.run("service", BY_SYSTEMD, "");
        ended.refused(code, reason);
        assert_eq!(mock.connections(), 0, "{reason}: nothing is sent");
    }
}

fn chmod(path: &std::path::Path, bits: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).expect("the mode");
}

/// Check 2: whose the configuration is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_002_a_configuration_others_can_change_is_refused() {
    each_alone(
        2,
        vec![
            (
                "agent.toml can be written by others than its owner",
                Box::new(|machine, _| chmod(&machine.toml(), 0o664)),
            ),
            (
                "server-ca.pem can be written by others than its owner",
                Box::new(|machine, _| chmod(&machine.anchor(), 0o646)),
            ),
            (
                "etc can be written by others than its owner",
                Box::new(|machine, _| chmod(&machine.environment.configuration, 0o775)),
            ),
            (
                "agent.toml is a link",
                Box::new(|machine, _| {
                    let elsewhere = machine.root().join("agent.toml");
                    std::fs::rename(machine.toml(), &elsewhere).expect("moved");
                    symlink(&elsewhere, machine.toml()).expect("a link");
                }),
            ),
            (
                "server-ca.pem is a link",
                Box::new(|machine, _| {
                    let elsewhere = machine.root().join("server-ca.pem");
                    std::fs::rename(machine.anchor(), &elsewhere).expect("moved");
                    symlink(&elsewhere, machine.anchor()).expect("a link");
                }),
            ),
            (
                "etc is a link",
                Box::new(|machine, _| {
                    let elsewhere = machine.root().join("elsewhere");
                    std::fs::rename(&machine.environment.configuration, &elsewhere).expect("moved");
                    symlink(&elsewhere, &machine.environment.configuration).expect("a link");
                }),
            ),
            (
                "agent.toml does not exist",
                Box::new(|machine, _| std::fs::remove_file(machine.toml()).expect("removed")),
            ),
            (
                "agent.toml is not a file",
                Box::new(|machine, _| {
                    std::fs::remove_file(machine.toml()).expect("removed");
                    std::fs::create_dir(machine.toml()).expect("a folder");
                }),
            ),
        ],
    )
    .await;
}

/// Check 2: the owner is root, whoever else the files belong to. The test's
/// user stands for root, and here another number does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_002_a_configuration_of_another_owner_is_refused() {
    let (_pki, mock, machine) = enrolled().await;
    let owner = "export SYSTEMD_EXEC_PID=$$ CG_LINUX_TEST_ADMINISTRATOR=4242";
    let who = Who::Ordinary;
    let ended = machine.run("service", Start { who, before: owner }, "");
    ended.refused(2, "etc is not owned by user 4242");
    assert_eq!(mock.connections(), 0);
}

/// Check 2: §Data contracts §2's form. No line repeats what the file holds,
/// which may be a token in the wrong place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_002_a_configuration_of_another_form_is_refused() {
    const TOKEN: &str = "zz-a-token-in-the-wrong-place";
    const URL: &str = "https://127.0.0.1:9";
    let (pki, mock, machine) = enrolled().await;
    let good = agent_toml(URL, &mock.base_url, &[fingerprint(&pki.trust_anchor_pem)]);
    let other_key = "it holds a key other than server.url, server.heartbeat_url and \
                     setup.trust_anchor_sha256";
    let digits = "sha256: and 64 lowercase hexadecimal digits";
    for (text, reason) in [
        (
            format!("{good}\n[enrollment]\ntoken = \"{TOKEN}\"\n"),
            other_key,
        ),
        (format!("{TOKEN} = 1\n{good}"), other_key),
        (
            good.replace(
                "[setup]",
                &format!("trust_anchor_path = \"{TOKEN}\"\n[setup]"),
            ),
            other_key,
        ),
        (format!("{good}{TOKEN} = true\n"), other_key),
        (
            good.replace("url = \"https://127.0.0.1:9\"\n", ""),
            "server.url is required",
        ),
        (
            good.lines()
                .filter(|line| !line.starts_with("heartbeat_url"))
                .collect::<Vec<_>>()
                .join("\n"),
            "server.heartbeat_url is required",
        ),
        (
            good.split("[setup]").next().expect("the first").to_string(),
            "setup.trust_anchor_sha256 is required",
        ),
        (
            good.replace(URL, "http://127.0.0.1:9"),
            "server.url is not an https:// address",
        ),
        (
            good.replace(&mock.base_url, &format!("http://{TOKEN}")),
            "server.heartbeat_url is not an https:// address",
        ),
        (
            good.replace(URL, "https://"),
            "server.url is not an https:// address",
        ),
        (
            good.replace(&format!("\"{URL}\""), "9"),
            "server.url must be a string",
        ),
        (agent_toml(URL, &mock.base_url, &[]), "must not be empty"),
        (
            agent_toml(URL, &mock.base_url, &[TOKEN.to_string()]),
            digits,
        ),
        (
            agent_toml(
                URL,
                &mock.base_url,
                &[fingerprint(&pki.trust_anchor_pem).to_uppercase()],
            ),
            digits,
        ),
        (
            format!("{good}{TOKEN}"),
            "TOML parse error at line 7, column",
        ),
    ] {
        machine.configure(&text);
        let ended = machine.run("service", BY_SYSTEMD, "");
        ended.refused(2, reason);
        assert!(!ended.stderr.contains(TOKEN), "{reason}: {ended:?}");
        assert!(!ended.stdout.contains(TOKEN), "{reason}: {ended:?}");
    }
    assert_eq!(mock.connections(), 0);
    machine.configure(&good);
    let mut service = machine.serve();
    assert_eq!(service.told().as_deref(), Some("READY=1"), "the good one");
    service.signal("TERM");
    assert!(service.ended(ALIVE).is_some());
}

/// Check 2: the anchor's certificates are those of the fingerprints, no more
/// and no fewer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_002_an_anchor_that_is_not_the_fingerprints_is_refused() {
    let reason = "the certificates of server-ca.pem are not exactly those of the fingerprints";
    let other = || common::generate_test_pki(AGENT_ID).trust_anchor_pem;
    each_alone(
        2,
        vec![
            (
                reason,
                Box::new(move |machine, pki| {
                    let both = format!("{}{}", pki.trust_anchor_pem, other());
                    std::fs::write(machine.anchor(), both).expect("one more certificate");
                }),
            ),
            (
                reason,
                Box::new(move |machine, _| {
                    std::fs::write(machine.anchor(), other()).expect("another one");
                }),
            ),
            (
                reason,
                Box::new(|machine, _| {
                    std::fs::write(machine.anchor(), "").expect("none");
                }),
            ),
            (
                "server-ca.pem does not exist",
                Box::new(|machine, _| std::fs::remove_file(machine.anchor()).expect("removed")),
            ),
        ],
    )
    .await;
}

/// Check 3: its folder, `identity/` and each file in them are its own alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_002_a_state_others_can_reach_is_refused() {
    each_alone(
        5,
        vec![
            (
                "var has mode 0750 and not 0700",
                Box::new(|machine, _| chmod(&machine.environment.state, 0o750)),
            ),
            (
                "identity has mode 0755 and not 0700",
                Box::new(|machine, _| chmod(&machine.identity(), 0o755)),
            ),
            (
                "key.dat has mode 0640 and not 0600",
                Box::new(|machine, _| chmod(&machine.identity().join("key.dat"), 0o640)),
            ),
            (
                "cert.pem has more than one link",
                Box::new(|machine, _| {
                    let second = machine.root().join("a second link");
                    std::fs::hard_link(machine.identity().join("cert.pem"), second)
                        .expect("a second link");
                }),
            ),
            (
                "identity.json is a link",
                Box::new(|machine, _| {
                    let path = machine.identity().join("identity.json");
                    let elsewhere = machine.root().join("identity.json");
                    std::fs::rename(&path, &elsewhere).expect("moved");
                    symlink(&elsewhere, &path).expect("a link");
                }),
            ),
            (
                "key.dat.next has mode 0644 and not 0600",
                Box::new(|machine, _| {
                    machine.put("key.dat.next", b"left by a renewal");
                    chmod(&machine.identity().join("key.dat.next"), 0o644);
                }),
            ),
            (
                "something else has mode 0644 and not 0600",
                Box::new(|machine, _| {
                    let path = machine.environment.state.join("something else");
                    std::fs::write(&path, "").expect("a file");
                    machine.give(&path, 0o644);
                }),
            ),
            (
                "identity is a link",
                Box::new(|machine, _| {
                    let elsewhere = machine.root().join("identity");
                    std::fs::rename(machine.identity(), &elsewhere).expect("moved");
                    symlink(&elsewhere, machine.identity()).expect("a link");
                }),
            ),
            (
                "var does not exist",
                Box::new(|machine, _| {
                    std::fs::remove_dir_all(&machine.environment.state).expect("removed");
                }),
            ),
        ],
    )
    .await;
}

/// Check 3: a second agent, while the first goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_002_a_second_agent_is_refused() {
    let (_pki, mock, machine) = enrolled().await;
    let mut first = machine.serve();
    assert_eq!(first.told().as_deref(), Some("READY=1"));
    assert!(common::wait_until(ALIVE, || mock.received_count() == 1).await);
    let connections = mock.connections();
    let second = machine.run("service", BY_SYSTEMD, "");
    second.refused(
        10,
        "another CyberGuard agent instance is running on this host",
    );
    assert_eq!(mock.connections(), connections, "the second sends nothing");
    assert!(first.is_running());
    first.signal("TERM");
    assert!(first.ended(ALIVE).is_some());
    // The lock went with its holder.
    let mut third = machine.serve();
    assert_eq!(third.told().as_deref(), Some("READY=1"), "{}", third.text());
    third.signal("TERM");
    assert!(third.ended(ALIVE).is_some());
}

/// Check 4: with no identity, 2; one that is not whole or does not match, 5,
/// with what to do.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_002_a_server_that_is_not_enrolled_is_refused() {
    let not_enrolled = "this server is not enrolled: run cg-agent --enroll";
    each_alone(
        2,
        vec![
            (
                not_enrolled,
                Box::new(|machine, _| {
                    std::fs::remove_dir_all(machine.identity()).expect("removed");
                }),
            ),
            (
                not_enrolled,
                Box::new(|machine, _| {
                    for name in linux::names_in(&machine.identity()) {
                        std::fs::remove_file(machine.identity().join(name)).expect("removed");
                    }
                }),
            ),
        ],
    )
    .await;
    each_alone(
        5,
        vec![
            (
                "incomplete identity: identity.json missing; remove",
                Box::new(|machine, _| {
                    std::fs::remove_file(machine.identity().join("identity.json"))
                        .expect("removed");
                }),
            ),
            (
                "the certificate's public key is not the agent's key; remove",
                Box::new(|machine, pki| {
                    let cert = pki.renewed_pair().cert_pem;
                    machine.put("cert.pem", cert.as_bytes());
                }),
            ),
            (
                "the certificate's common name is not the agent's id; remove",
                Box::new(|machine, _| {
                    let path = machine.identity().join("identity.json");
                    let text = std::fs::read_to_string(&path).expect("read");
                    let other = text.replace(AGENT_ID, common::TEST_AGENT_ID);
                    machine.put("identity.json", other.as_bytes());
                }),
            ),
            (
                "pubkey fingerprint mismatch; remove",
                Box::new(|machine, pki| {
                    let sealed = default_store().seal(&pki.renewed_pair().seed);
                    machine.put("key.dat", &sealed.expect("a key"));
                }),
            ),
            (
                "cannot decrypt private key",
                Box::new(|machine, pki| machine.put("key.dat", &pki.agent_seed)),
            ),
        ],
    )
    .await;
}

/// Check 1: it runs neither as root nor with a capability, under systemd
/// itself. Check 3: a file of another user's.
#[ignore = "needs root, by sudo: run in rust-ci's own step"]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_002_root_and_a_capability_are_refused() {
    let (_pki, mock, machine) = enrolled().await;
    for (who, reason) in [
        (Who::Root, "the service must not run as root"),
        (Who::WithACapability, "the service must hold no capability"),
    ] {
        let start = Start { who, ..BY_SYSTEMD };
        machine.run("service", start, "").refused(9, reason);
    }
    let key = machine.identity().join("key.dat");
    let given = std::process::Command::new("sudo")
        .args(["-n", "chown", "0"])
        .arg(&key)
        .status()
        .expect("run sudo");
    assert!(given.success());
    let ended = machine.run("service", BY_SYSTEMD, "");
    ended.refused(5, "key.dat is not owned by user");
    assert_eq!(mock.connections(), 0, "nothing is sent");
}
