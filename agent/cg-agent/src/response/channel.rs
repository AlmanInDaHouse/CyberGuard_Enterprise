//! What the delivery loop and its connections see of the response channel:
//! the body's members, the orders of an answer, the acknowledgement of a
//! body, the isolation as the filters say it, and where to connect while the
//! host is isolated. None of it waits for the worker, which obeys on a thread
//! of its own (`super::worker`).
//!
//! Three locks, taken in this order and never the other way round: `filters`,
//! held over anything that reads or changes the product's filters; `writer`,
//! held over a write of the state's file; `inner`, held for a moment, over no
//! act and no file. The delivery loop only tries the first: while an act
//! holds it, what was last read stands.

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde_json::Value;

use super::first_answer::{self, FirstAnswer};
use super::state::{
    to_the_millisecond, Document, Phase, Settled, Standing, State, StateFile, Writer,
};
use super::wsl::{self, Wsl};
use super::{
    stamp, Acts, CommandResult, CommandState, Filters, IsolationState, Outcome, Pin, Step,
    COMMANDS_PER_ANSWER, MAX_WAITING, REFUSALS_KEPT, RESULTS_PER_BODY,
};
use crate::config::AgentConfig;
use crate::tls::Connections;

/// How long the loop waits for the filters to be read before a POST; past it
/// the state is `unknown`.
pub(crate) const OBSERVE_BOUND: Duration = Duration::from_secs(2);
/// How long a connection waits for the server's name to resolve before it
/// goes to the recorded addresses, and at most a quarter of its request's
/// time.
const RESOLVE_BOUND: Duration = Duration::from_secs(2);
/// How long an isolation waits for it.
const RESOLVE_BOUND_TO_ISOLATE: Duration = Duration::from_secs(5);
/// How often the filters are read again while a request waits for its retry
/// on an isolated host (Amendment 2026-12-29).
const READ_AGAIN: Duration = Duration::from_secs(5);
/// Refusals make a POST due at once no more often than this: whoever answers
/// the agent can send it bad orders without end, and each answer's would call
/// for the next one, filling the log that is to keep them.
const REFUSALS_HURRY: Duration = Duration::from_secs(30);

type Resolver = Arc<dyn Fn(&str, u16) -> std::io::Result<Vec<SocketAddr>> + Send + Sync>;
type Clock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;
type Hook = Arc<dyn Fn(Moment) -> Option<Fault> + Send + Sync>;

/// A point of an order's course where a test injects a fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Moment {
    /// The write of the accepted order.
    WriteAccepted,
    /// Between that write and the act.
    Act,
    /// The write of the planned isolation.
    WritePlanned,
    /// Between that write and the filters.
    Filters,
    /// The mark that the filters are there.
    WriteApplied,
    /// The mark that they were removed.
    WriteLifted,
    /// The write of the order's report.
    WriteOutcome,
}

/// What a test does there: the write fails, or the agent stops, leaving what
/// was done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    Fail,
    Crash,
}

/// What a channel is made of.
pub struct Setup {
    /// Whether the agent has a channel at all ([`Self::none`]).
    present: bool,
    state: State,
    acts: Arc<dyn Acts>,
    /// Whether this agent isolates and releases: the service, not a console
    /// (§Operational §7).
    installed: bool,
    first_answer: Duration,
    resolver: Resolver,
    clock: Clock,
    fault: Option<Hook>,
}

impl Setup {
    fn new(state: State, acts: Arc<dyn Acts>, installed: bool) -> Self {
        Setup {
            present: true,
            state,
            acts,
            installed,
            first_answer: first_answer::BOUND,
            resolver: Arc::new(|host, port| {
                std::net::ToSocketAddrs::to_socket_addrs(&(host, port)).map(Iterator::collect)
            }),
            clock: Arc::new(Utc::now),
            fault: None,
        }
    }

    /// A console's (§Operational §7): the key and the state's file of its
    /// `[response]` table, or no key and no file. It obeys `kill` alone.
    pub fn console(config: &AgentConfig) -> Self {
        let state = match &config.response {
            None => State::open(StateFile::memory()),
            Some(table) => {
                let mut state = State::open(StateFile::console(table.state_path.as_ref()));
                // The loader checked the key.
                if let Err(reason) = state.set_pin(Pin::parse(&table.command_key).as_ref()) {
                    tracing::warn!(reason, "the command key could not be written");
                }
                state
            }
        };
        Self::new(state, console_acts(), false)
    }

    /// None, for an agent that takes no orders (ADR-0025 §8): its bodies carry
    /// no `command_state`, and an order in an answer is passed over.
    pub fn none() -> Self {
        let state = State::open(StateFile::memory());
        Setup {
            present: false,
            ..Self::new(state, Arc::new(super::NotInstalled), false)
        }
    }

    /// The installed service's, on its own state.
    pub fn service(state: State, acts: Arc<dyn Acts>) -> Self {
        Self::new(state, acts, true)
    }

    /// Other acts (tests).
    pub fn with_acts(mut self, acts: Arc<dyn Acts>) -> Self {
        self.acts = acts;
        self
    }

    /// Another bound for the first answer (tests).
    pub fn with_first_answer(mut self, bound: Duration) -> Self {
        self.first_answer = bound;
        self
    }

    /// Another resolver of the server's name (tests).
    pub fn with_resolver(
        mut self,
        resolver: impl Fn(&str, u16) -> std::io::Result<Vec<SocketAddr>> + Send + Sync + 'static,
    ) -> Self {
        self.resolver = Arc::new(resolver);
        self
    }

    /// Another clock (tests).
    pub fn with_clock(mut self, clock: impl Fn() -> DateTime<Utc> + Send + Sync + 'static) -> Self {
        self.clock = Arc::new(clock);
        self
    }

    /// A fault hook, called at each [`Moment`] (tests).
    pub fn with_fault(
        mut self,
        hook: impl Fn(Moment) -> Option<Fault> + Send + Sync + 'static,
    ) -> Self {
        self.fault = Some(Arc::new(hook));
        self
    }
}

/// A console's acts: a kill where the platform has one, and nothing on the
/// filters anywhere.
fn console_acts() -> Arc<dyn Acts> {
    #[cfg(windows)]
    let acts = super::acts::ConsoleActs::new();
    #[cfg(not(windows))]
    let acts = super::NotInstalled;
    Arc::new(acts)
}

/// An order that waits for the worker, or is with it.
pub(super) struct Waiting {
    /// Its id, or its whole text when it has none.
    key: String,
    pub(super) command: Value,
}

/// What the loop and the worker share.
pub(super) struct Inner {
    pub(super) document: Document,
    /// The refusals no `2xx` answered, the last ones alone.
    refusals: VecDeque<CommandResult>,
    refusals_hurried: Option<Instant>,
    pub(super) queue: VecDeque<Waiting>,
    /// The key of the order the worker has.
    in_hand: Option<String>,
    pub(super) first_answer: FirstAnswer,
    /// The filters could not be read last time.
    pub(super) unknown: bool,
    /// A report no body carried yet.
    due: bool,
    /// How many isolations ended since the start, by whichever end, and how
    /// many had when the last body was made.
    pub(super) isolations_over: u64,
    isolations_told: u64,
    /// An order's release ended one, and the order has no report yet: WSL's
    /// part comes in between.
    pub(super) released: bool,
    pub(super) stopping: bool,
    /// The last address that answered over verified TLS.
    last_address: Option<SocketAddr>,
}

impl Inner {
    /// The next order for the worker, now in its hand.
    pub(super) fn take(&mut self) -> Option<Value> {
        let waiting = self.queue.pop_front()?;
        self.in_hand = Some(waiting.key);
        Some(waiting.command)
    }

    /// The worker is done with the order it had.
    pub(super) fn put_down(&mut self) {
        self.in_hand = None;
    }
}

/// The response channel of a running agent.
pub struct Channel {
    present: bool,
    pub(super) agent_id: String,
    host: String,
    port: u16,
    /// The server is given by name, and not by address.
    pub(super) by_name: bool,
    pub(super) installed: bool,
    pub(super) acts: Arc<dyn Acts>,
    /// WSL's part of an isolation (Amendment 2026-12-26); a console has none.
    pub(super) wsl: Option<Wsl>,
    resolver: Resolver,
    clock: Clock,
    fault: Option<Hook>,
    filters: Mutex<()>,
    writer: Mutex<Writer>,
    inner: Mutex<Inner>,
    /// The worker's wake-up: an order, a stop, or a wait that began.
    pub(super) work: Condvar,
    /// The loop's: a report.
    report: tokio::sync::Notify,
    connections: Connections,
    /// A test stopped the agent: nothing more is written.
    halted: AtomicBool,
}

/// Stops the channel when the run it belongs to ends, however it ends.
pub struct Guard(Arc<Channel>);

impl Drop for Guard {
    fn drop(&mut self) {
        self.0.stop();
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The word an enum of the wire has there, for the log.
pub(super) fn word(value: &impl serde::Serialize) -> String {
    match serde_json::to_value(value) {
        Ok(Value::String(word)) => word,
        _ => String::new(),
    }
}

impl Channel {
    /// Start the channel of `agent_id`, whose server is `server_url`: every
    /// accepted order with no outcome becomes `interrupted` (§Operational
    /// §4), and the worker begins. The filters are read by the first
    /// [`Self::observe`], which the caller makes before it sends anything.
    pub fn start(setup: Setup, agent_id: &str, server_url: &str) -> (Arc<Channel>, Guard) {
        setup.state.log_opening();
        // An address that names no host fails where the connection is made.
        let (host, port) = crate::tls::host_and_port(server_url).unwrap_or_default();
        let State {
            mut document,
            writer,
            ..
        } = setup.state;
        let now = to_the_millisecond((setup.clock)());
        for command_id in document.interrupt(now) {
            tracing::warn!(command_id, "an order was interrupted by the agent's stop");
        }
        let channel = Arc::new(Channel {
            present: setup.present,
            agent_id: agent_id.to_string(),
            by_name: host.parse::<IpAddr>().is_err(),
            host,
            port,
            installed: setup.installed,
            wsl: setup
                .installed
                .then(|| setup.acts.wsl())
                .flatten()
                .map(Wsl::new),
            acts: setup.acts,
            resolver: setup.resolver,
            clock: setup.clock,
            fault: setup.fault,
            filters: Mutex::new(()),
            writer: Mutex::new(writer),
            inner: Mutex::new(Inner {
                last_address: document
                    .isolation
                    .as_ref()
                    .and_then(|isolation| isolation.last_address),
                document,
                refusals: VecDeque::new(),
                refusals_hurried: None,
                queue: VecDeque::new(),
                in_hand: None,
                first_answer: FirstAnswer::new(setup.first_answer),
                unknown: false,
                due: false,
                isolations_over: 0,
                isolations_told: 0,
                released: false,
                stopping: false,
            }),
            work: Condvar::new(),
            report: tokio::sync::Notify::new(),
            connections: Connections::default(),
            halted: AtomicBool::new(false),
        });
        if !channel.present {
            return (Arc::clone(&channel), Guard(channel));
        }
        channel.persist_or_warn();
        let worker = Arc::clone(&channel);
        if let Err(e) = std::thread::Builder::new()
            .name("cg-response".to_string())
            .spawn(move || super::worker::run(&worker))
        {
            tracing::error!(error = %e, "the response channel's worker could not start: no order is obeyed");
        }
        (Arc::clone(&channel), Guard(channel))
    }

    pub(super) fn lock(&self) -> MutexGuard<'_, Inner> {
        locked(&self.inner)
    }

    /// Held over an act on the filters. A reading that has them for WSL's
    /// registry gives them up.
    pub(super) fn hold_filters(&self) -> MutexGuard<'_, ()> {
        let want = |wanted| {
            if let Some(wsl) = &self.wsl {
                wsl.wanted(wanted);
            }
        };
        want(true);
        let held = locked(&self.filters);
        want(false);
        held
    }

    fn try_hold_filters(&self) -> Option<MutexGuard<'_, ()>> {
        match self.filters.try_lock() {
            Ok(guard) => Some(guard),
            Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        }
    }

    /// The agent's clock, to the millisecond.
    pub(super) fn now(&self) -> DateTime<Utc> {
        to_the_millisecond((self.clock)())
    }

    /// The fault a test injects at `moment`.
    pub(super) fn fault(&self, moment: Moment) -> Option<Fault> {
        self.fault.as_ref().and_then(|hook| hook(moment))
    }

    /// A test stopped the agent here.
    pub(super) fn halt(&self) {
        self.halted.store(true, Ordering::SeqCst);
        self.stop();
    }

    /// Write what the channel holds, the ids past their time forgotten. Of
    /// two writes the later has the later state: it is read once the file is
    /// this thread's.
    pub(super) fn persist(&self) -> Result<(), String> {
        let mut writer = locked(&self.writer);
        if self.halted.load(Ordering::SeqCst) {
            return Ok(());
        }
        let now = self.now();
        let document = {
            let mut inner = self.lock();
            inner.document.prune(now);
            inner.document.clone()
        };
        writer.write(&document)
    }

    pub(super) fn persist_or_warn(&self) {
        if let Err(reason) = self.persist() {
            tracing::warn!(reason, "the response channel's state was not written");
        }
    }

    /// [`Self::persist_or_warn`] off the caller's thread, when it is a
    /// runtime's: a write may wait on the disk.
    fn persist_soon(self: &Arc<Self>) {
        let channel = Arc::clone(self);
        let write = move || channel.persist_or_warn();
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn_blocking(write)),
            Err(_) => write(),
        }
    }

    /// Have what the channel holds written, waiting no longer than `bound`:
    /// the end of a stop.
    pub async fn flush(self: &Arc<Self>, bound: Duration) {
        let channel = Arc::clone(self);
        let write = tokio::task::spawn_blocking(move || channel.persist_or_warn());
        let _ = tokio::time::timeout(bound, write).await;
    }

    /// Take no order from now on, not even one that waits. The one being
    /// obeyed is not waited for: its report is the file's, or the next start
    /// says `interrupted`.
    pub fn stop(&self) {
        let mut inner = self.lock();
        inner.stopping = true;
        inner.queue.clear();
        drop(inner);
        self.work.notify_all();
    }

    // The body.

    /// Whether the agent has a channel, and so a state of one to tell.
    pub fn is_present(&self) -> bool {
        self.present
    }

    /// `command_state`, and up to 16 `command_results`, the earliest first
    /// (§Data contracts §2).
    pub fn body(&self) -> (CommandState, Vec<CommandResult>) {
        let mut inner = self.lock();
        inner.due = false;
        inner.isolations_told = inner.isolations_over;
        let Standing { state, since } = if inner.unknown {
            Standing {
                state: IsolationState::Unknown,
                since: None,
            }
        } else {
            inner.document.standing
        };
        let state = CommandState {
            key_id: inner.document.pin().map(|pin| pin.id().to_string()),
            last_sequence: inner.document.last_sequence,
            isolation: state,
            isolation_since: since.map(stamp),
        };
        let mut results: Vec<CommandResult> = inner
            .document
            .unacknowledged()
            .chain(inner.refusals.iter().cloned())
            .collect();
        results.sort_by(|a, b| a.at.cmp(&b.at));
        results.truncate(RESULTS_PER_BODY);
        (state, results)
    }

    /// A `2xx` answered a body that carried `sent`: those reports are the
    /// server's. What is left of the orders the agent took is due at once; a
    /// refusal is as due as it was ([`Self::keep_refusal`]).
    pub fn acknowledged(self: &Arc<Self>, sent: &[CommandResult]) {
        if sent.is_empty() {
            return;
        }
        let left = {
            let mut inner = self.lock();
            for result in sent {
                if result.outcome == Outcome::Refused {
                    inner.refusals.retain(|refusal| refusal != result);
                } else {
                    inner.document.acknowledge(result);
                }
            }
            let left = inner.document.unacknowledged().next().is_some();
            inner.due |= left;
            left
        };
        if left {
            self.report.notify_one();
        }
        self.persist_soon();
    }

    /// Whether a report waits for a POST of its own.
    pub fn report_due(&self) -> bool {
        self.lock().due
    }

    /// Resolves when a report may have become due.
    pub async fn report_ready(&self) {
        self.report.notified().await;
    }

    /// How many isolations ended since the start.
    pub fn isolations_over(&self) -> u64 {
        self.lock().isolations_over
    }

    /// How many of them the last body made could tell of: one that ended later
    /// found its request on its way.
    pub(crate) fn isolations_told(&self) -> u64 {
        self.lock().isolations_told
    }

    /// Resolves once more isolations ended than `seen`, with how many: the
    /// network is back, and a request that waits for its retry has nothing
    /// left to wait for (Amendment 2026-12-29). An end by the agent itself
    /// makes a report due, which wakes this. A release on the host tells the
    /// agent nothing, so an isolated one's filters are read again meanwhile.
    pub async fn isolation_over(self: &Arc<Self>, seen: u64) -> u64 {
        loop {
            let (over, isolated) = {
                let inner = self.lock();
                let isolated = inner.document.followed().is_some();
                (inner.isolations_over, isolated)
            };
            if over > seen {
                return over;
            }
            let told = tokio::time::timeout(READ_AGAIN, self.report.notified()).await;
            if told.is_err() && isolated {
                self.observe(OBSERVE_BOUND).await;
            }
        }
    }

    /// A report is due at once.
    pub(super) fn hurry(&self) {
        self.lock().due = true;
        self.report.notify_one();
    }

    /// Keep a refusal's report, unless the same one is still to be sent.
    pub(super) fn keep_refusal(&self, command_id: String, step: Step) {
        let at = stamp(self.now());
        let hurried = {
            let mut inner = self.lock();
            if inner
                .refusals
                .iter()
                .any(|kept| kept.command_id == command_id && kept.step == Some(step))
            {
                return;
            }
            inner.refusals.push_back(CommandResult {
                command_id,
                outcome: Outcome::Refused,
                detail: None,
                step: Some(step),
                at,
            });
            if inner.refusals.len() > REFUSALS_KEPT {
                inner.refusals.pop_front();
            }
            let hurried = inner
                .refusals_hurried
                .is_some_and(|at| at.elapsed() < REFUSALS_HURRY);
            if !hurried {
                inner.refusals_hurried = Some(Instant::now());
            }
            hurried
        };
        if !hurried {
            self.hurry();
        }
    }

    // The answer.

    /// Take the orders an answer's body carries, at most 8, for the worker
    /// (§Operational §4). A body that is not JSON, or has none, is an answer
    /// without orders. One that waits, or is being obeyed, is not taken
    /// again; one the queue has no room for comes again.
    pub fn offer(&self, body: &[u8]) {
        if !self.present {
            return;
        }
        let Ok(Value::Object(mut answer)) = serde_json::from_slice(body) else {
            return;
        };
        let Some(Value::Array(commands)) = answer.remove("commands") else {
            return;
        };
        let mut inner = self.lock();
        if inner.stopping {
            return;
        }
        for command in commands.into_iter().take(COMMANDS_PER_ANSWER) {
            let key = match command.get("command_id").and_then(Value::as_str) {
                Some(id) => id.to_string(),
                None => command.to_string(),
            };
            let taken = inner.in_hand.as_ref() == Some(&key)
                || inner.queue.iter().any(|waiting| waiting.key == key);
            if !taken && inner.queue.len() < MAX_WAITING {
                inner.queue.push_back(Waiting { key, command });
            }
        }
        drop(inner);
        self.work.notify_all();
    }

    // The filters.

    /// Read which filters the host has, and with them whether WSL is off, and
    /// take what they say (§Operational §7, Amendment 2026-12-26, point 3).
    /// While an act on them is under way, what was read last stands.
    pub async fn observe(self: &Arc<Self>, bound: Duration) {
        let channel = Arc::clone(self);
        // Before the bound passes: WSL alone does not make it pass.
        let latest = Instant::now() + bound * 9 / 10;
        let reading = tokio::task::spawn_blocking(move || {
            if let Some(_held) = channel.try_hold_filters() {
                let filters = channel.acts.filters();
                let until = latest.min(Instant::now() + wsl::TO_READ);
                let wsl_off = channel.read_wsl(filters, until);
                channel.settle(filters, wsl_off);
            }
        });
        if tokio::time::timeout(bound, reading).await.is_err() {
            self.lock().unknown = true;
            tracing::warn!("the isolation's filters could not be read in time");
        }
    }

    /// What there is to read of WSL beside `filters`: under a whole set,
    /// whether it is off; with none, whether an isolation that is over left it
    /// off, and then it is given back. Some filters are partial whatever WSL
    /// is, and with filters that cannot be read it is left as it is.
    fn read_wsl(&self, filters: Filters, until: Instant) -> Option<bool> {
        match (&self.wsl, filters) {
            (Some(wsl), Filters::Whole) => wsl.is_off(until),
            (None, Filters::Whole) => Some(false),
            (Some(wsl), Filters::None) => {
                wsl.isolation_is_over(until);
                None
            }
            (_, Filters::None | Filters::Partial | Filters::Unknown) => None,
        }
    }

    /// Take what a reading of the filters says, and of WSL when it was read;
    /// the caller holds them.
    pub(super) fn settle(&self, filters: Filters, wsl_off: Option<bool>) {
        let now = self.now();
        let (settled, changed, began, over) = {
            let mut inner = self.lock();
            let before = inner.document.clone();
            inner.unknown = filters == Filters::Unknown;
            let settled = inner.document.settle(filters, wsl_off, self.installed, now);
            // Someone released the host, or a stop cut the agent's own lift
            // short (Amendment 2026-12-29).
            let over = before.followed().is_some() && inner.document.isolation.is_none();
            inner.isolations_over += u64::from(over);
            // An isolation nothing answered under yet waits, a start's from
            // the start (§Operational §6).
            let unconfirmed = inner
                .document
                .isolation
                .as_ref()
                .is_some_and(|isolation| isolation.phase == Phase::Applied);
            let began = unconfirmed && !inner.first_answer.waiting();
            if began {
                let from = self.connections.mark();
                inner.first_answer.begin(Instant::now(), from);
            } else if !unconfirmed {
                inner.first_answer.end();
            }
            (settled, inner.document != before, began, over)
        };
        match settled {
            Some(Settled::To(state @ IsolationState::ReleasedLocally)) => tracing::warn!(
                isolation = word(&state),
                "the isolation's filters were removed on the host"
            ),
            Some(Settled::To(state)) => {
                tracing::info!(
                    isolation = word(&state),
                    every_filter = filters == Filters::Whole,
                    "the host's isolation changed"
                )
            }
            Some(Settled::PlanDropped) => {
                tracing::warn!("an isolation was interrupted before its filters")
            }
            None => {}
        }
        if began {
            self.work.notify_all();
        }
        if over {
            self.hurry();
        }
        if changed {
            self.persist_or_warn();
        }
    }

    // The connections.

    /// The agent's connections, which an isolation closes and tells apart.
    pub fn connections(&self) -> &Connections {
        &self.connections
    }

    /// A request over a connection to `address`, marked `mark`, was answered,
    /// whatever the status, by a server whose certificate verified. It
    /// confirms an isolation that waits for it (§Operational §6).
    pub fn answered(self: &Arc<Self>, address: impl Into<Option<SocketAddr>>, mark: u64) {
        let address = address.into();
        let (confirmed, changed) = {
            let mut inner = self.lock();
            let inner = &mut *inner;
            inner.last_address = address.or(inner.last_address);
            match &mut inner.document.isolation {
                None => (false, false),
                Some(isolation) => {
                    let moved = address.is_some() && isolation.last_address != address;
                    if moved {
                        isolation.last_address = address;
                    }
                    let confirmed =
                        isolation.lifting.is_none() && inner.first_answer.answered(mark);
                    if confirmed {
                        isolation.phase = Phase::Confirmed;
                    }
                    (confirmed, moved || confirmed)
                }
            }
        };
        if confirmed {
            tracing::info!("the server answered under the isolation: it is confirmed");
        }
        if changed {
            self.persist_soon();
        }
    }

    /// Where a new connection goes, within a request of `timeout`: `None`
    /// connects by name, as an agent whose host is not isolated does. While
    /// it is, the addresses the filters permit, the last confirmed first,
    /// after the permits followed the name's (§Operational §5, *Following the
    /// server*).
    pub async fn route(self: &Arc<Self>, timeout: Duration) -> Option<Vec<SocketAddr>> {
        let isolation = self.lock().document.followed()?.clone();
        let bound = RESOLVE_BOUND.min(timeout / 4);
        if let Some(resolved) = self.resolve(bound).await {
            // With none confirmed, the recorded ones are all the agent has.
            let known = match isolation.last_address {
                Some(last) => vec![last],
                None => isolation.server.clone(),
            };
            let wanted = union(known, resolved);
            if !same(&wanted, &isolation.server) {
                let channel = Arc::clone(self);
                let _ = tokio::task::spawn_blocking(move || channel.follow(wanted)).await;
            }
        }
        let isolation = self.lock().document.followed()?.clone();
        let last = isolation
            .last_address
            .filter(|last| isolation.server.contains(last));
        Some(union(last.into_iter().collect(), isolation.server))
    }

    /// Put the permits of `server` in place of the server's, and record them.
    /// While an act on the filters is under way, or when Windows refuses, the
    /// recorded ones stand.
    fn follow(&self, server: Vec<SocketAddr>) {
        let Some(_held) = self.try_hold_filters() else {
            return;
        };
        match self.acts.replace_server(&server) {
            Ok(()) => {
                if let Some(isolation) = &mut self.lock().document.isolation {
                    isolation.server = server;
                }
                tracing::info!("the isolation's permits follow the server's addresses");
                self.persist_or_warn();
            }
            Err(detail) => tracing::warn!(
                detail = word(&detail),
                "the isolation's permits could not follow the server's addresses"
            ),
        }
    }

    /// The addresses of the server's name, or `None` when it does not
    /// resolve in `bound`.
    async fn resolve(&self, bound: Duration) -> Option<Vec<SocketAddr>> {
        let (resolver, host, port) = (Arc::clone(&self.resolver), self.host.clone(), self.port);
        let lookup = tokio::task::spawn_blocking(move || resolver(&host, port));
        let resolved = tokio::time::timeout(bound, lookup).await.ok()?.ok()?.ok()?;
        (!resolved.is_empty()).then_some(resolved)
    }

    /// The addresses an isolation permits: those the server's name resolves
    /// to now, with the one of the agent's last connection (§Operational §5).
    /// Called on the worker's thread, with no lock held.
    pub(super) fn server_addresses(&self) -> Vec<SocketAddr> {
        let (resolver, host, port) = (Arc::clone(&self.resolver), self.host.clone(), self.port);
        let (sender, receiver) = std::sync::mpsc::channel();
        let lookup = std::thread::Builder::new()
            .name("cg-response-name".to_string())
            .spawn(move || {
                let _ = sender.send(resolver(&host, port));
            });
        let resolved = match lookup {
            Ok(_) => receiver.recv_timeout(RESOLVE_BOUND_TO_ISOLATE),
            Err(_) => return self.lock().last_address.into_iter().collect(),
        };
        let resolved = resolved.ok().and_then(Result::ok).unwrap_or_default();
        union(resolved, self.lock().last_address.into_iter().collect())
    }

    /// The last address that answered over verified TLS.
    pub(super) fn last_address(&self) -> Option<SocketAddr> {
        self.lock().last_address
    }
}

/// The addresses of both, each once, in order.
fn union(mut first: Vec<SocketAddr>, second: Vec<SocketAddr>) -> Vec<SocketAddr> {
    for address in second {
        if !first.contains(&address) {
            first.push(address);
        }
    }
    first
}

/// The same addresses, in any order.
fn same(a: &[SocketAddr], b: &[SocketAddr]) -> bool {
    a.len() == b.len() && a.iter().all(|address| b.contains(address))
}
