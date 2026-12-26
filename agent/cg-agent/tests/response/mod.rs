//! Shared by the response channel's tests (SPEC-037): the known answer and
//! its key, orders signed as the api signs them, a host whose filters,
//! processes and WSL are a test's, and an agent in process with a channel of
//! the test's. Nothing here touches the machine's network, processes or
//! registry.
#![allow(dead_code)]

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use cg_agent::response::state::{State, StateFile};
use cg_agent::response::wsl::{Policy, Record, Setting, Value as PolicyValue};
use cg_agent::response::{
    Acts, Channel, CommandResult, Detail, Ending, Filters, Guard, KillTarget, Pin, Plan, Refusal,
    Setup,
};
use chrono::{DateTime, SecondsFormat, Utc};
use ed25519_dalek::Signer as _;
use serde_json::{json, Value};

/// The agent every order here is for: the known answer's.
pub const AGENT_ID: &str = "01934abc-def0-7000-89ab-0000000000c1";
/// A server nothing here connects to.
pub const SERVER: &str = "https://cyberguard.test:8443";
/// The address [`setup`]'s resolver gives for it.
pub const ADDRESS: ([u8; 4], u16) = ([192, 0, 2, 10], 8443);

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

/// One thing the agent did of WSL's policy (`Policy`'s functions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Touch {
    Read,
    Write,
    RemoveKey,
    Record,
    Keep,
    Forget,
    Machine,
}

type OnTouch = Arc<dyn Fn(Touch) + Send + Sync>;

/// WSL's policy, its record and its machine, as values.
pub struct Wsl {
    inner: Mutex<WslState>,
    changed: Condvar,
}

struct WslState {
    setting: Setting,
    record: Record,
    machine: bool,
    touches: Vec<Touch>,
    fails: HashSet<Touch>,
    hangs: HashSet<Touch>,
    on_touch: Option<OnTouch>,
}

/// The code of what a test makes Windows refuse: `ERROR_ACCESS_DENIED`.
pub const DENIED: u32 = 5;

/// A policy that is not there, its key neither.
pub fn no_policy() -> Setting {
    Setting {
        key: false,
        value: None,
    }
}

/// The policy `value`.
pub fn policy(value: PolicyValue) -> Setting {
    Setting {
        key: true,
        value: Some(value),
    }
}

/// WSL turned off.
pub fn off() -> Setting {
    policy(PolicyValue::number(0))
}

impl Wsl {
    fn new() -> Arc<Self> {
        Arc::new(Wsl {
            inner: Mutex::new(WslState {
                setting: no_policy(),
                record: Record::None,
                machine: false,
                touches: Vec::new(),
                fails: HashSet::new(),
                hangs: HashSet::new(),
                on_touch: None,
            }),
            changed: Condvar::new(),
        })
    }

    pub fn setting(&self) -> Setting {
        self.inner.lock().unwrap().setting.clone()
    }

    pub fn set(&self, setting: Setting) {
        self.inner.lock().unwrap().setting = setting;
    }

    pub fn kept(&self) -> Record {
        self.inner.lock().unwrap().record.clone()
    }

    pub fn set_record(&self, record: Record) {
        self.inner.lock().unwrap().record = record;
    }

    /// Whether a machine of WSL's runs.
    pub fn set_machine(&self, runs: bool) {
        self.inner.lock().unwrap().machine = runs;
    }

    pub fn touches(&self) -> Vec<Touch> {
        self.inner.lock().unwrap().touches.clone()
    }

    /// What it changed, in order.
    pub fn changes(&self) -> Vec<Touch> {
        let changes = [Touch::Write, Touch::RemoveKey, Touch::Keep, Touch::Forget];
        let mut touches = self.touches();
        touches.retain(|touch| changes.contains(touch));
        touches
    }

    /// Windows refuses these from now on, and no others.
    pub fn fail(&self, touches: &[Touch]) {
        self.inner.lock().unwrap().fails = touches.iter().copied().collect();
    }

    /// These do not come back, until another call leaves them out.
    pub fn hang(&self, touches: &[Touch]) {
        self.inner.lock().unwrap().hangs = touches.iter().copied().collect();
        self.changed.notify_all();
    }

    /// Run `act` before each touch.
    pub fn on_touch(&self, act: impl Fn(Touch) + Send + Sync + 'static) {
        self.inner.lock().unwrap().on_touch = Some(Arc::new(act));
    }

    fn touch<T>(&self, touch: Touch, act: impl FnOnce(&mut WslState) -> T) -> Result<T, Refusal> {
        let on_touch = self.inner.lock().unwrap().on_touch.clone();
        if let Some(on_touch) = on_touch {
            on_touch(touch);
        }
        let mut inner = self.inner.lock().unwrap();
        while inner.hangs.contains(&touch) {
            inner = self.changed.wait(inner).unwrap();
        }
        if inner.fails.contains(&touch) {
            return Err(Refusal {
                step: "do what a test refuses",
                code: DENIED,
            });
        }
        inner.touches.push(touch);
        Ok(act(&mut inner))
    }
}

impl Policy for Wsl {
    fn read(&self) -> Result<Setting, Refusal> {
        self.touch(Touch::Read, |wsl| wsl.setting.clone())
    }

    fn write(&self, value: Option<&PolicyValue>) -> Result<(), Refusal> {
        self.touch(Touch::Write, |wsl| {
            wsl.setting.key |= value.is_some();
            wsl.setting.value = value.cloned();
        })
    }

    fn remove_empty_key(&self) -> Result<(), Refusal> {
        self.touch(Touch::RemoveKey, |wsl| {
            wsl.setting.key &= wsl.setting.value.is_some();
        })
    }

    fn record(&self) -> Result<Record, Refusal> {
        self.touch(Touch::Record, |wsl| wsl.record.clone())
    }

    fn keep(&self, former: &Setting) -> Result<(), Refusal> {
        self.touch(Touch::Keep, |wsl| {
            wsl.record = Record::Of(former.clone());
        })
    }

    fn forget(&self) -> Result<(), Refusal> {
        self.touch(Touch::Forget, |wsl| wsl.record = Record::None)
    }

    fn machine_runs(&self) -> Result<bool, Refusal> {
        self.touch(Touch::Machine, |wsl| wsl.machine)
    }
}

/// A host whose filters are this value: it cuts nothing and ends nothing.
pub struct Host {
    filters: Mutex<Filters>,
    calls: Mutex<Vec<Call>>,
    /// What the next isolation and release answer when they fail.
    fails: Mutex<Option<Detail>>,
    /// How long Windows takes to remove the filters.
    slow: Mutex<Duration>,
    resolvers: Vec<IpAddr>,
    ending: Mutex<Ending>,
    on_kill: Mutex<Option<OnKill>>,
    changed: Condvar,
    pub wsl: Arc<Wsl>,
    /// The policy in place of [`Self::wsl`]'s, where a test has one.
    policy: Option<Arc<dyn Policy>>,
    behind: Mutex<Option<bool>>,
    /// The addresses it was asked about.
    asked: Mutex<Vec<SocketAddr>>,
}

impl Host {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::with(None))
    }

    /// One whose WSL is `policy`'s.
    pub fn on(policy: Arc<dyn Policy>) -> Arc<Self> {
        Arc::new(Self::with(Some(policy)))
    }

    fn with(policy: Option<Arc<dyn Policy>>) -> Self {
        Host {
            filters: Mutex::new(Filters::None),
            calls: Mutex::new(Vec::new()),
            fails: Mutex::new(None),
            slow: Mutex::default(),
            resolvers: vec!["192.0.2.53".parse().expect("an address")],
            ending: Mutex::new(Ending::Done),
            on_kill: Mutex::new(None),
            changed: Condvar::new(),
            wsl: Wsl::new(),
            policy,
            behind: Mutex::new(Some(false)),
            asked: Mutex::new(Vec::new()),
        }
    }

    /// Whether the server is on this host or on a machine behind it.
    pub fn set_behind(&self, behind: Option<bool>) {
        *self.behind.lock().unwrap() = behind;
    }

    pub fn asked(&self) -> Vec<SocketAddr> {
        self.asked.lock().unwrap().clone()
    }

    pub fn set_filters(&self, filters: Filters) {
        *self.filters.lock().unwrap() = filters;
    }

    pub fn fail_with(&self, detail: Option<Detail>) {
        *self.fails.lock().unwrap() = detail;
    }

    /// Windows takes `time` to remove the filters from now on.
    pub fn release_in(&self, time: Duration) {
        *self.slow.lock().unwrap() = time;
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
        let slow = *self.slow.lock().unwrap();
        std::thread::sleep(slow);
        self.failure()?;
        self.set_filters(Filters::None);
        Ok(())
    }

    fn wsl(&self) -> Option<Arc<dyn Policy>> {
        let own = || Arc::clone(&self.wsl) as Arc<dyn Policy>;
        Some(self.policy.clone().unwrap_or_else(own))
    }

    fn is_behind(&self, address: SocketAddr) -> Option<bool> {
        self.asked.lock().unwrap().push(address);
        *self.behind.lock().unwrap()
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
        .with_resolver(|_, _| Ok(vec![SocketAddr::from(ADDRESS)]))
}

/// A channel with no delivery loop: the test offers answers and reads bodies.
/// The server answered it at [`ADDRESS`], as it did any agent that has an
/// order of its.
pub fn start(setup: Setup) -> (Arc<Channel>, Guard) {
    let (channel, guard) = Channel::start(setup, AGENT_ID, SERVER);
    channel.answered(SocketAddr::from(ADDRESS), 0);
    (channel, guard)
}

/// Read the host as the delivery loop does before a POST.
pub fn before_a_post(channel: &Arc<Channel>) {
    tokio::runtime::Runtime::new()
        .expect("a runtime")
        .block_on(channel.observe(Duration::from_secs(2)));
}

/// Offer `command` and wait for its report, which the server then has.
pub fn obeyed(channel: &Arc<Channel>, command: Value) -> CommandResult {
    channel.offer(answer(std::slice::from_ref(&command)).as_bytes());
    let results = wait_results(channel, 1);
    assert_eq!(results.len(), 1, "{results:#?}");
    assert_eq!(results[0].command_id, id(&command));
    channel.acknowledged(&results);
    results.into_iter().next().expect("one")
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
