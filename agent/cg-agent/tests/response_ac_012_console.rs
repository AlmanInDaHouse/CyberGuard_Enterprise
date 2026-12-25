//! SPEC-037 response_ac_012, the console's part: a console takes its key and
//! its state file's path from its own `[response]` table, and an `isolate`
//! or a `release` sent to it is `failed`, `not_installed`, with nothing asked
//! of the host, so that no run on a developer's machine cuts its network
//! (§Operational §7). The service refuses the table with code 2. The whole
//! path, with ingest, Postgres and a process ended, is the elevated gate's.

mod common;
mod response;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use cg_agent::config::{load_from_str, ResponseConfig};
use cg_agent::errors::ConfigError;
use cg_agent::etw::EventRing;
use cg_agent::response::{Acts, Setup};
use cg_agent::service::{check_service_config, check_staged_config, InstalledPaths};
use cg_agent::{Capture, SecureOptions};
use response::{command_results, command_state, Call, Host, Signer, AGENT_ID};
use serde_json::Value;

const BOUND: Duration = Duration::from_secs(10);

/// Run a console against a mock whose first answer carries `orders`, and
/// give every envelope it sent once each has a report.
async fn console(orders: &[Value], host: Option<Arc<Host>>, path: &Path) -> Vec<Value> {
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    let body = response::answer(orders);
    mock.set_answer_body(Arc::new(move |_, _| Some(body.clone())));
    let common::SecureFixture {
        mut config,
        identity,
        trust_anchor: _anchor,
    } = common::secure_fixture(&mock.base_url, &pki);
    config.response = Some(ResponseConfig {
        command_key: Signer::known().text(),
        state_path: path.display().to_string(),
    });
    let mut setup = Setup::console(&config);
    if let Some(host) = host {
        setup = setup.with_acts(host as Arc<dyn Acts>);
    }
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let run = tokio::spawn(cg_agent::run_secure_with(
        config,
        identity,
        Capture::Ring(Arc::new(EventRing::new(16))),
        async move {
            let _ = stopped.await;
            None.into()
        },
        SecureOptions {
            sets: None,
            response: setup,
            power: Arc::default(),
        },
    ));
    let reports = |mock: &common::TlsMockServer| -> usize {
        mock.received()
            .iter()
            .map(|e| command_results(e).len())
            .sum()
    };
    assert!(common::wait_until(BOUND, || reports(&mock) >= orders.len()).await);
    stop.send(()).expect("stop");
    run.await.expect("join").expect("a stop outcome");
    mock.received()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_012_a_console_isolates_and_releases_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("response.json");
    let host = Host::new();
    let orders = [
        response::order(1, "isolate"),
        response::order(2, "release"),
        response::kill(3, 100),
    ];
    let received = console(&orders, Some(host.clone()), &path).await;
    let results: Vec<Value> = received.iter().flat_map(command_results).collect();
    assert_eq!(results.len(), 3, "{results:#?}");
    for (result, order) in results.iter().zip(&orders[..2]) {
        assert_eq!(result["command_id"], order["command_id"]);
        assert_eq!(result["outcome"], "failed");
        assert_eq!(result["detail"], "not_installed");
    }
    assert_eq!(results[2]["outcome"], "done", "it obeys `kill` alone");
    assert!(
        matches!(host.calls().as_slice(), [Call::Kill(_)]),
        "{:#?}",
        host.calls()
    );
    for envelope in &received {
        assert_eq!(command_state(envelope)["isolation"], "none");
    }
    let last = command_state(received.last().unwrap());
    assert_eq!(last["key_id"], Signer::known().pin().id());
    assert_eq!(last["last_sequence"], 3);
    // Its state file is the table's.
    assert_eq!(response::file(&path)["last_sequence"], 3);
}

/// The same on the acts a console has by itself, on every platform.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_012_a_consoles_own_acts_isolate_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("response.json");
    let received = console(&[response::order(1, "isolate")], None, &path).await;
    let results: Vec<Value> = received.iter().flat_map(command_results).collect();
    assert_eq!(results[0]["outcome"], "failed");
    assert_eq!(results[0]["detail"], "not_installed");
}

/// A console without the table has no key: it reports none and keeps no file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_012_a_console_without_the_table_has_no_key() {
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    let body = response::answer(&[response::kill(1, 100)]);
    mock.set_answer_body(Arc::new(move |_, _| Some(body.clone())));
    let agent = common::start_secure_agent(&pki, &mock.base_url, 1, Capture::Off);
    let refused = common::wait_until(BOUND, || {
        mock.received()
            .iter()
            .any(|e| !command_results(e).is_empty())
    });
    assert!(refused.await);
    agent.stop().await.expect("a clean stop");
    let received = mock.received();
    assert_eq!(command_state(&received[0])["key_id"], Value::Null);
    let results: Vec<Value> = received.iter().flat_map(command_results).collect();
    assert_eq!(results[0]["outcome"], "refused");
    assert_eq!(results[0]["step"], "signature");
}

fn toml(table: &str) -> String {
    format!(
        "[server]\n\
         url = \"https://localhost:8443\"\n\
         trust_anchor_path = 'ca.pem'\n\
         [agent]\n\
         id = \"{AGENT_ID}\"\n\
         hostname = \"TEST-PC\"\n\
         {table}"
    )
}

#[test]
fn response_ac_012_the_table_is_read_and_checked() {
    let key = Signer::known().text();
    let config = load_from_str(&toml(&format!(
        "[response]\ncommand_key = \"{key}\"\nstate_path = 'C:\\dev\\response.json'\n"
    )))
    .expect("valid");
    let response = config.response.expect("the table");
    assert_eq!(response.command_key, key);
    assert_eq!(response.state_path, "C:\\dev\\response.json");
    assert!(load_from_str(&toml("")).expect("valid").response.is_none());

    for (table, missing) in [
        (
            "[response]\nstate_path = 'x'\n".to_string(),
            "response.command_key",
        ),
        (
            format!("[response]\ncommand_key = \"{key}\"\n"),
            "response.state_path",
        ),
    ] {
        match load_from_str(&toml(&table)) {
            Err(ConfigError::MissingKey(name)) => assert_eq!(name, missing),
            other => panic!("{missing}: {other:?}"),
        }
    }
    // 43 characters that decode to a point of the curve, or nothing.
    let small_order = "A".repeat(43);
    for (what, bad) in [
        ("empty", String::new()),
        ("padded", format!("{key}=")),
        ("short", key[..42].to_string()),
        ("base64 and not base64url", key.replace('_', "/")),
        ("a small-order point", small_order),
        ("not base64", format!("{}!", &key[..42])),
    ] {
        let table = format!("[response]\ncommand_key = \"{bad}\"\nstate_path = 'x'\n");
        match load_from_str(&toml(&table)) {
            Err(ConfigError::Invalid(reason)) => {
                assert!(reason.contains("response.command_key"), "{what}: {reason}")
            }
            other => panic!("{what}: {other:?}"),
        }
    }
    let table = format!("[response]\ncommand_key = \"{key}\"\nstate_path = ''\n");
    assert!(matches!(
        load_from_str(&toml(&table)),
        Err(ConfigError::Invalid(_))
    ));
}

/// §Operational §7 and SPEC-024's second Amendment 2026-12-25, point 4: the
/// service refuses the table; its caller gives the line code 2, as every
/// refusal of its configuration.
#[test]
fn response_ac_012_the_service_refuses_the_table() {
    let paths = InstalledPaths::under(Path::new("C:\\ProgramData"));
    let text = |path: &Path| path.display().to_string();
    let installed = |table: &str| {
        format!(
            "[server]\n\
             url = \"https://localhost:8080\"\n\
             heartbeat_url = \"https://localhost:8443\"\n\
             trust_anchor_path = '{}'\n\
             [agent]\n\
             id = \"{AGENT_ID}\"\n\
             hostname = \"TEST-PC\"\n\
             [enrollment]\n\
             token = \"a-token\"\n\
             cert_path = '{}'\n\
             key_path = '{}'\n\
             identity_path = '{}'\n\
             {table}",
            text(&paths.trust_anchor),
            text(&paths.cert),
            text(&paths.key),
            text(&paths.identity),
        )
    };
    let plain = installed("");
    let config = load_from_str(&plain).expect("valid");
    check_service_config(&paths.config, &config).expect("without the table");
    check_staged_config(&paths, &paths.config, plain.as_bytes()).expect("nor when staged");

    let table = format!(
        "[response]\ncommand_key = \"{}\"\nstate_path = 'x'\n",
        Signer::known().text()
    );
    let with = installed(&table);
    let config = load_from_str(&with).expect("a console would read it");
    let line = check_service_config(&paths.config, &config).expect_err("refused");
    assert!(line.contains("[response]"), "{line}");
    assert!(line.starts_with("cg-agent: invalid config "), "{line}");
    let line = check_staged_config(&paths, &paths.config, with.as_bytes()).expect_err("refused");
    assert!(line.contains("[response]"), "{line}");
}
