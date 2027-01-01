//! The configuration (SPEC-043 §Data contracts §2): `agent.toml`, whose three
//! keys are all required and no other admitted, and the trust anchor beside
//! it, which its fingerprints name. What it does not set has the default the
//! agent has on Windows.

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::json;
use toml::{Table, Value};

use super::custody::{self, Guard, Kind};
use super::{Environment, Refusal};
use crate::config::{
    parse_error, AgentConfig, AgentIdentity, HeartbeatConfig, LogConfig, ServerConfig,
};
use crate::service::{anchor, config_error_line, names};

/// The name the system gives itself.
const HOSTNAME: &str = "/proc/sys/kernel/hostname";

/// The configuration, once check 2 passes (§Operational §1); code 2. Its
/// `agent.id` is empty: the identity has it. No line repeats what the file
/// holds, which may be a token in the wrong place.
pub fn load(environment: &Environment) -> Result<AgentConfig, Refusal> {
    let guard = Guard::Written(environment.administrator);
    let (config, anchor) = (environment.config(), environment.anchor());
    let refused = |reason: String| Refusal::new(2, format!("invalid config: {reason}"));
    custody::require(&environment.configuration, Kind::Directory, guard).map_err(refused)?;
    let bytes = custody::read(&config, guard).map_err(refused)?;
    let Settings {
        url,
        heartbeat_url,
        fingerprints,
    } = settings(&bytes, &config)?;
    let certificates = custody::read(&anchor, guard).map_err(refused)?;
    anchor::check_anchor(&certificates, &fingerprints).map_err(refused)?;

    let hostname = std::fs::read_to_string(HOSTNAME)
        .map_err(|e| Refusal::new(1, format!("cannot read {HOSTNAME}: {e}")))?;
    let file = |name| path_text(&environment.identity().join(name));
    let enrollment = json!({
        "cert_path": file(names::CERT),
        "key_path": file(names::KEY),
        "identity_path": file(names::IDENTITY),
    });
    Ok(AgentConfig {
        server: ServerConfig {
            url,
            trust_anchor_path: Some(path_text(&anchor)),
            heartbeat_url: Some(heartbeat_url),
        },
        agent: AgentIdentity {
            id: String::new(),
            hostname: hostname.trim_end().to_string(),
        },
        heartbeat: HeartbeatConfig::default(),
        log: LogConfig::default(),
        enrollment: serde_json::from_value(enrollment).expect("the three keys it requires"),
        tls: None,
        envelope: None,
        response: None,
    })
}

fn path_text(path: &Path) -> String {
    path.display().to_string()
}

/// What `agent.toml` says.
struct Settings {
    url: String,
    heartbeat_url: String,
    fingerprints: BTreeSet<String>,
}

fn settings(bytes: &[u8], path: &Path) -> Result<Settings, Refusal> {
    let refused =
        |reason: String| Refusal::new(2, format!("invalid config {}: {reason}", path.display()));
    let text =
        std::str::from_utf8(bytes).map_err(|_| refused("the file is not UTF-8".to_string()))?;
    let document: Table = toml::from_str(text).map_err(|e| Refusal {
        code: 2,
        line: config_error_line(path, &parse_error(text, &e)),
    })?;
    read_keys(document).map_err(refused)
}

fn read_keys(mut document: Table) -> Result<Settings, String> {
    let mut server = take_table(&mut document, "server")?;
    let mut setup = take_table(&mut document, "setup")?;
    let url = take_address(&mut server, "url")?;
    let heartbeat_url = take_address(&mut server, "heartbeat_url")?;
    let fingerprints = match setup.remove("trust_anchor_sha256") {
        None => return Err("setup.trust_anchor_sha256 is required".to_string()),
        Some(Value::Array(values)) => values
            .iter()
            .map(|value| match value.as_str() {
                Some(text) if anchor::is_fingerprint(text) => Ok(text.to_string()),
                _ => Err(
                    "setup.trust_anchor_sha256 holds a value that is not sha256: and 64 \
                     lowercase hexadecimal digits"
                        .to_string(),
                ),
            })
            .collect::<Result<BTreeSet<String>, String>>()?,
        Some(_) => return Err("setup.trust_anchor_sha256 must be an array".to_string()),
    };
    if fingerprints.is_empty() {
        return Err("setup.trust_anchor_sha256 must not be empty".to_string());
    }
    if !(document.is_empty() && server.is_empty() && setup.is_empty()) {
        return Err(
            "it holds a key other than server.url, server.heartbeat_url and \
             setup.trust_anchor_sha256"
                .to_string(),
        );
    }
    Ok(Settings {
        url,
        heartbeat_url,
        fingerprints,
    })
}

/// The table `name`; an empty one when there is none, whose keys are then
/// missed by their names.
fn take_table(document: &mut Table, name: &str) -> Result<Table, String> {
    match document.remove(name) {
        None => Ok(Table::new()),
        Some(Value::Table(table)) => Ok(table),
        Some(_) => Err(format!("{name} must be a table")),
    }
}

/// The `https://` address at `server.<key>`.
fn take_address(server: &mut Table, key: &str) -> Result<String, String> {
    let address = match server.remove(key) {
        None => return Err(format!("server.{key} is required")),
        Some(Value::String(address)) => address,
        Some(_) => return Err(format!("server.{key} must be a string")),
    };
    // Both ways of reading it that the agent has: the enrollment's and the
    // heartbeats'.
    let named = crate::tls::host_and_port(&address)
        .is_some_and(|(host, _)| rustls::pki_types::ServerName::try_from(host).is_ok());
    if named && reqwest::Url::parse(&address).is_ok() {
        Ok(address)
    } else {
        Err(format!("server.{key} is not an https:// address"))
    }
}
