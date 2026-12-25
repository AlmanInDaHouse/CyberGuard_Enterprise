//! Shared by the response channel's tests (SPEC-037): the known answer and
//! its key, orders signed as the api signs them, a host whose filters and
//! processes are a test's, and an agent in process with a channel of the
//! test's. Nothing here touches the machine's network or processes.
#![allow(dead_code)]

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use cg_agent::response::state::{State, StateFile};
use cg_agent::response::{
    Acts, Channel, CommandResult, Detail, Ending, Filters, Guard, KillTarget, Pin, Plan, Setup,
};
use chrono::{DateTime, SecondsFormat, Utc};
use ed25519_dalek::Signer as _;
use serde_json::{json, Value};

/// The agent every order here is for: the known answer's.
pub const AGENT_ID: &str = "01934abc-def0-7000-89ab-0000000000c1";
/// A server nothing here connects to.
pub const SERVER: &str = "https://cyberguard.test:8443";

/// `tests/fixtures/response-command.json`.
pub fn fixture() -> Value {
    serde_json::from_str(include_str!("../fixtures/response-command.json")).expect("the fixture")
}

/// A command key of the test's.
pub struct Signer {
    key: ed25519_dalek::SigningKey,
}

impl Signer {
    /// The known answer's.
    pub fn known() -> Self {
        let hex = fixture()["seed_hex"].as_str().expect("seed").to_string();
        let seed: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex"))
            .collect();
        Signer {
            key: ed25519_dalek::SigningKey::from_bytes(&seed.try_into().expect("32 bytes")),
        }
    }

    pub fn other() -> Self {
        Signer {
            key: ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]),
        }
    }

    /// The public key as `command-key.js` prints it.
    pub fn text(&self) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.key.verifying_key().to_bytes())
    }

    pub fn pin(&self) -> Pin {
        Pin::parse(&self.text()).expect("a valid key")
    }

    /// `command` with this key's id and signature.
    pub fn sign(&self, mut command: Value) -> Value {
        let object = command.as_object_mut().expect("an object");
        object.remove("signature");
        object.insert("key_id".to_string(), json!(self.pin().id()));
        let canonical = serde_jcs::to_vec(&command).expect("JCS");
        let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(self.key.sign(&canonical).to_bytes());
        command["signature"] = json!(signature);
        command
    }
}

pub fn stamp(time: DateTime<Utc>) -> String {
    time.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// An unsigned order issued now, for [`AGENT_ID`].
pub fn unsigned(sequence: u64, action: &str, params: Value) -> Value {
    unsigned_at(Utc::now(), sequence, action, params)
}

pub fn unsigned_at(issued: DateTime<Utc>, sequence: u64, action: &str, params: Value) -> Value {
    json!({
        "command_version": "1",
        "command_id": uuid::Uuid::now_v7().to_string(),
        "org_id": "org-test",
        "agent_id": AGENT_ID,
        "sequence": sequence,
        "action": action,
        "params": params,
        "issued_at": stamp(issued),
        "expires_at": stamp(issued + chrono::Duration::minutes(15)),
    })
}

/// A signed order issued now.
pub fn order(sequence: u64, action: &str) -> Value {
    Signer::known().sign(unsigned(sequence, action, json!({})))
}

/// A signed kill of `pid`, issued now.
pub fn kill(sequence: u64, pid: u32) -> Value {
    Signer::known().sign(unsigned(sequence, "kill", kill_params(pid)))
}

pub fn kill_params(pid: u32) -> Value {
    json!({
        "pid": pid,
        "created_time": "1798192800123456700",
        "image_path": "C:\\Users\\somebody\\tool.exe",
    })
}

pub fn id(command: &Value) -> String {
    command["command_id"]
        .as_str()
        .expect("command_id")
        .to_string()
}

/// An answer's body that carries `commands`, as ingest's (§Data contracts
/// §3).
pub fn answer(commands: &[Value]) -> String {
    json!({ "status": "ok", "commands": commands }).to_string()
}

/// What the agent asked of the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    Isolate(Plan),
    ReplaceServer(Vec<SocketAddr>),
    Release,
    Kill(KillTarget),
}

type OnKill = Box<dyn Fn(&KillTarget) + Send + Sync>;

/// A host whose filters are this value: it cuts nothing and ends nothing.
pub struct Host {
    filters: Mutex<Filters>,
    calls: Mutex<Vec<Call>>,
    /// What the next isolation and release answer when they fail.
    fails: Mutex<Option<Detail>>,
    resolvers: Vec<IpAddr>,
    ending: Mutex<Ending>,
    on_kill: Mutex<Option<OnKill>>,
    changed: Condvar,
}

impl Host {
    pub fn new() -> Arc<Self> {
        Arc::new(Host {
            filters: Mutex::new(Filters::None),
            calls: Mutex::new(Vec::new()),
            fails: Mutex::new(None),
            resolvers: vec!["192.0.2.53".parse().expect("an address")],
            ending: Mutex::new(Ending::Done),
            on_kill: Mutex::new(None),
            changed: Condvar::new(),
        })
    }

    pub fn set_filters(&self, filters: Filters) {
        *self.filters.lock().unwrap() = filters;
    }

    pub fn fail_with(&self, detail: Option<Detail>) {
        *self.fails.lock().unwrap() = detail;
    }

    pub fn end_with(&self, ending: Ending) {
        *self.ending.lock().unwrap() = ending;
    }

    /// Run `act` inside each kill.
    pub fn on_kill(&self, act: impl Fn(&KillTarget) + Send + Sync + 'static) {
        *self.on_kill.lock().unwrap() = Some(Box::new(act));
    }

    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    fn called(&self, call: Call) {
        self.calls.lock().unwrap().push(call);
        self.changed.notify_all();
    }

    /// Wait until the host was asked `count` things; whether it was.
    pub fn wait_calls(&self, count: usize, bound: Duration) -> bool {
        let deadline = Instant::now() + bound;
        let mut calls = self.calls.lock().unwrap();
        while calls.len() < count {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            calls = self.changed.wait_timeout(calls, left).unwrap().0;
        }
        true
    }

    fn failure(&self) -> Result<(), Detail> {
        match *self.fails.lock().unwrap() {
            Some(detail) => Err(detail),
            None => Ok(()),
        }
    }
}

impl Acts for Host {
    fn filters(&self) -> Filters {
        *self.filters.lock().unwrap()
    }

    fn resolvers(&self) -> Vec<IpAddr> {
        self.resolvers.clone()
    }

    fn isolate(&self, plan: &Plan) -> Result<(), Detail> {
        self.called(Call::Isolate(plan.clone()));
        self.failure()?;
        self.set_filters(Filters::Whole);
        Ok(())
    }

    fn replace_server(&self, server: &[SocketAddr]) -> Result<(), Detail> {
        self.called(Call::ReplaceServer(server.to_vec()));
        self.failure()
    }

    fn release(&self) -> Result<(), Detail> {
        self.called(Call::Release);
        self.failure()?;
        self.set_filters(Filters::None);
        Ok(())
    }

    fn kill(&self, target: &KillTarget) -> Ending {
        self.called(Call::Kill(target.clone()));
        if let Some(act) = &*self.on_kill.lock().unwrap() {
            act(target);
        }
        *self.ending.lock().unwrap()
    }
}

/// The state of `path`, or of memory alone, pinned to the known key.
pub fn pinned(path: Option<&Path>) -> State {
    let mut state = State::open(match path {
        Some(path) => StateFile::console(path),
        None => StateFile::memory(),
    });
    state
        .set_pin(Some(&Signer::known().pin()))
        .expect("the pin is written");
    state
}

/// The service's channel on `host`, its name resolved to one address.
pub fn setup(path: Option<&Path>, host: &Arc<Host>) -> Setup {
    Setup::service(pinned(path), Arc::clone(host) as Arc<dyn Acts>)
        .with_resolver(|_, port| Ok(vec![SocketAddr::from(([192, 0, 2, 10], port))]))
}

/// A channel with no delivery loop: the test offers answers and reads bodies.
pub fn start(setup: Setup) -> (Arc<Channel>, Guard) {
    Channel::start(setup, AGENT_ID, SERVER)
}

/// The reports waiting for a `2xx`.
pub fn results(channel: &Channel) -> Vec<CommandResult> {
    channel.body().1
}

/// Poll `cond` every 5 ms until it holds or `bound` passes.
pub fn eventually(bound: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + bound;
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    cond()
}

/// Wait for `count` reports, and give them.
pub fn wait_results(channel: &Channel, count: usize) -> Vec<CommandResult> {
    assert!(
        eventually(Duration::from_secs(10), || results(channel).len() >= count),
        "{count} reports, got {:#?}",
        results(channel)
    );
    results(channel)
}

/// `response.json` as written.
pub fn file(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).expect("read the state file")).expect("JSON")
}

/// `body.command_state` of an envelope the mock received.
pub fn command_state(envelope: &Value) -> Value {
    envelope["body"]["command_state"].clone()
}

/// `body.command_results`, empty when it is absent.
pub fn command_results(envelope: &Value) -> Vec<Value> {
    envelope["body"]["command_results"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}
