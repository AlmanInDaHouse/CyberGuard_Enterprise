//! `cg-agent` library surface. Public types and the `run()` orchestrator
//! used by both `main.rs` and the integration harness under `tests/`.
//!
//! Module split per SPEC-001 §Behavior:
//!   - `config`   — TOML schema, validation, defaults.
//!   - `envelope` — Heartbeat envelope and identity sub-object types.
//!   - `transport`— HTTP client with retry + exponential backoff.
//!   - `shutdown` — Signal-driven graceful shutdown helper.
//!   - `errors`   — Domain error enums.
//!   - `delivery` — The secure path's at-least-once delivery loop
//!     (SPEC-017).
//!   - `linux`    — The agent on Linux: its service, its enrollment and its
//!     files (SPEC-043).
//!   - `host_state` — What the body says of the computer, and `power` —
//!     its sleep, as the service hears of it (SPEC-036).
//!   - `response` — The orders of the server's answers (SPEC-037).

pub mod canonical;
pub mod cges;
pub mod config;
pub mod crypto;
#[cfg(windows)]
pub mod custody;
pub mod delivery;
pub mod enrollment;
pub mod envelope;
pub mod errors;
pub mod etw;
pub mod host_state;
pub mod identity;
pub mod instance_lock;
#[cfg(any(target_os = "linux", test))]
pub mod linux;
pub mod logon;
pub mod paths;
pub mod power;
pub mod renewal;
pub mod response;
pub mod secure_storage;
pub mod service;
pub mod shutdown;
pub mod signing;
pub mod startup;
#[cfg(test)]
mod test_log;
pub mod tls;
pub mod transport;
pub mod version;
pub mod x509;

pub use version::AGENT_VERSION;

use crate::config::AgentConfig;
use crate::envelope::{build_envelope, AgentBlock, HeartbeatStatus};
use crate::errors::{AgentError, LogonError};
use crate::host_state::Leaving;
use crate::power::Power;
use crate::transport::HeartbeatClient;
use chrono::Utc;
use std::future::Future;
use std::io::Write;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::EnvFilter;

/// Initialise the structured-JSON tracing subscriber, writing to a
/// caller-supplied sink. In production `main.rs` passes
/// `std::io::stdout`; tests inject a thread-safe buffer for inspection.
pub fn init_logger_with_writer<W>(level: &str, writer: W) -> Result<(), AgentError>
where
    W: Write + Send + 'static,
{
    let filter = EnvFilter::try_new(level).unwrap_or_else(|_| EnvFilter::new("info"));
    let writer = SharedWriter(Arc::new(Mutex::new(writer)));
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_writer(writer)
        .with_env_filter(filter)
        .with_target(true)
        .finish();
    // `set_global_default` returns Err if a subscriber is already set
    // in this process; tests can set their own, so we tolerate that.
    let _ = tracing::subscriber::set_global_default(subscriber);
    Ok(())
}

struct SharedWriter<W: Write + Send + 'static>(Arc<Mutex<W>>);

impl<W: Write + Send + 'static> Clone for SharedWriter<W> {
    fn clone(&self) -> Self {
        // Arc::clone is independent of W: Clone.
        Self(self.0.clone())
    }
}

impl<W: Write + Send + 'static> Write for SharedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("writer lock").write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.lock().expect("writer lock").flush()
    }
}

impl<'a, W: Write + Send + 'static> MakeWriter<'a> for SharedWriter<W> {
    type Writer = SharedWriter<W>;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Emit a lifecycle log entry at INFO level. Used by the integration
/// harness (AC-009); `main.rs` emits "agent starting" through
/// [`log_agent_starting`].
pub fn log_lifecycle_event(message: &str, component: &str) {
    tracing::info!(component = component, "{message}");
}

/// The "agent starting" lifecycle line (SPEC-001 §Observability), with the
/// product version (SPEC-024 §Data contracts §1). It comes before the
/// identity step, so its `agent.id` is the configured one, which
/// `agent.id_source` says: with `[enrollment]` that is a placeholder, never
/// a claimed enrolled identity (SPEC-024 §Data contracts §2); the
/// server-issued id follows in [`log_identity_ready`].
pub fn log_agent_starting(config: &AgentConfig) {
    tracing::info!(
        component = "main",
        agent.version = AGENT_VERSION,
        agent.id = %config.agent.id,
        agent.id_source = "configuration",
        agent.platform = detect_platform(),
        agent.hostname = %config.agent.hostname,
        server.url = %config.server.url,
        heartbeat.interval_seconds = config.heartbeat.interval_seconds,
        "agent starting"
    );
}

/// The identity is loaded or enrolled: the server-issued `agent.id`.
pub fn log_identity_ready(agent_id: &str) {
    tracing::info!(
        component = "main",
        agent.id = %agent_id,
        agent.id_source = "identity",
        "agent identity ready"
    );
}

/// Run the agent heartbeat loop to completion.
///
/// Drives the state machine described in SPEC-001 §Behavior:
/// schedule the first heartbeat (sequence_number = 1) immediately,
/// continue on the absolute timeline anchored at the recorded
/// `start_time` (FR-011), and on resolution of `shutdown_signal`
/// send a final heartbeat with `status = "going_offline"` (single
/// attempt, no retry) before returning.
pub async fn run<F>(config: AgentConfig, shutdown_signal: F) -> Result<(), AgentError>
where
    F: Future<Output = ()> + Send + 'static,
{
    let start_time = Instant::now();
    let interval = Duration::from_secs(config.heartbeat.interval_seconds);

    let client = HeartbeatClient::new(config.server.url.clone(), config.heartbeat.clone());
    let agent_block = AgentBlock {
        agent_id: config.agent.id.clone(),
        agent_version: AGENT_VERSION.to_string(),
        agent_platform: detect_platform().to_string(),
        agent_hostname: config.agent.hostname.clone(),
    };

    let mut shutdown_signal = pin!(shutdown_signal);
    let mut sequence: u64 = 0;

    loop {
        sequence += 1;
        // FR-011: tick N fires at start_time + (N − 1) × interval.
        let target = start_time + interval.saturating_mul((sequence - 1) as u32);
        let now = Instant::now();
        let until = target.saturating_duration_since(now);

        tokio::select! {
            _ = tokio::time::sleep(until) => {
                let envelope = build_envelope(
                    &agent_block,
                    sequence,
                    start_time,
                    Utc::now(),
                    HeartbeatStatus::Online,
                );
                match client.send(&envelope).await {
                    Ok(()) => {
                        tracing::info!(
                            sequence_number = envelope.sequence_number,
                            status = "online",
                            sent_at = %envelope.sent_at,
                            "heartbeat sent"
                        );
                    }
                    Err(e) => {
                        tracing::warn!(
                            sequence_number = envelope.sequence_number,
                            error = %e,
                            "heartbeat failed after retries"
                        );
                    }
                }
            }
            _ = &mut shutdown_signal => {
                tracing::info!(signal = "shutdown", "shutdown signal received");
                let final_envelope = build_envelope(
                    &agent_block,
                    sequence,
                    start_time,
                    Utc::now(),
                    HeartbeatStatus::GoingOffline,
                );
                let _ = client.send_single_attempt(&final_envelope).await;
                tracing::info!(uptime_seconds = start_time.elapsed().as_secs(), "agent stopping");
                return Ok(());
            }
        }
    }
}

/// Where the secure path's events come from (SPEC-017 §Operational §1).
pub enum Capture {
    /// The platform capture backend. On Windows, the two ETW sessions
    /// (Kernel-Process and Kernel-Network, the agent's own connections
    /// excluded; then the kernel's process events, SPEC-021) and then the
    /// Security-log subscription (SPEC-020), opened after the identity is
    /// loaded; a failed start of any ends the agent (exit code 9 for
    /// privilege, 1 otherwise). Elsewhere there is no backend: heartbeats
    /// only, and one `info` line.
    ///
    /// `holds_lock` says whether the process holds the per-host instance
    /// lock (SPEC-024 §1): with it the ETW start reclaims a zombie session
    /// of either name; without it the start does not reclaim and an
    /// `ERROR_ALREADY_EXISTS` is a privilege failure (ADR-0008 / ADR-0010
    /// Amendments 2026-11-02). `main` sets it from `instance_lock::acquire`.
    Platform { holds_lock: bool },
    /// Events fed into this ring by the caller (the harness); no ETW.
    Ring(Arc<crate::etw::EventRing>),
    /// A capture already open, stopped as the platform's is (the harness).
    Open(crate::etw::EtwSession),
    /// No events: heartbeats only.
    Off,
}

/// Run the secure path: TLS 1.3 mutual authentication presenting the
/// SPEC-002 `identity`, each POST wrapped in a signed outer envelope
/// (SPEC-003), and the events of `capture` delivered at least once by
/// the loop of SPEC-017 §Operational §2–§4 (`delivery.rs`). Every POST is
/// a heartbeat; ticks follow SPEC-001 FR-011.
///
/// On `shutdown_signal` it stops the capture (the ETW sessions and their
/// threads), then makes one attempt at a final `going_offline` POST
/// carrying the remaining events. A failed capture start, or a fatal
/// TLS or signing failure, returns an [`AgentError`] whose `exit_code()`
/// is 9 or 1 (SPEC-017), or 6/7/8 (SPEC-003 §Failure modes).
pub async fn run_secure<F>(
    config: AgentConfig,
    identity: crate::identity::Identity,
    capture: Capture,
    shutdown_signal: F,
) -> Result<(), AgentError>
where
    F: Future<Output = ()> + Send + 'static,
{
    // The console's identity sets, beside its configured paths (SPEC-024
    // Amendment 2026-11-30, item 8).
    let sets = crate::identity::sets::IdentitySets::console(&config);
    run_secure_within(config, identity, capture, shutdown_signal, None, sets)
        .await
        .map(|_| ())
}

/// How a secure run's stop ended (SPEC-024 §Operational §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopOutcome {
    /// The capture stopped and the final POST was attempted within the
    /// budget; `undelivered` events were lost (logged at `warn`).
    Completed { undelivered: usize },
    /// The budget ran out with `pending` still to do, never a clean stop.
    DeadlineExpired {
        pending: &'static str,
        undelivered: usize,
    },
}

/// What a stop left undone when its deadline expired.
pub const PENDING_TEARDOWN: &str = "the capture teardown and the final going_offline request";
/// The final request was still in flight when the deadline expired.
pub const PENDING_FINAL_REQUEST: &str = "the final going_offline request";

/// [`run_secure`], with a `stop_budget`: the total time from the shutdown
/// signal for the capture teardown and the final POST (inside the service's
/// deadline, SPEC-024 §Operational §3). The final request's timeout is
/// bounded by what is left of it; when it runs out the outcome is
/// [`StopOutcome::DeadlineExpired`]. Without a budget (the console) the stop
/// is unbounded, as before.
pub async fn run_secure_within<F>(
    config: AgentConfig,
    identity: crate::identity::Identity,
    capture: Capture,
    shutdown_signal: F,
    stop_budget: Option<Duration>,
    sets: Option<crate::identity::sets::IdentitySets>,
) -> Result<StopOutcome, AgentError>
where
    F: Future<Output = ()> + Send + 'static,
{
    let options = SecureOptions {
        sets,
        // SPEC-037 §Operational §7: the console's [response] table, if any.
        response: crate::response::Setup::console(&config),
        power: Arc::default(),
    };
    let shutdown_signal = async move {
        shutdown_signal.await;
        StopRequest::from(stop_budget)
    };
    run_secure_with(config, identity, capture, shutdown_signal, options).await
}

/// What a secure run is given beside its configuration.
pub struct SecureOptions {
    /// Where a renewal writes the identity; `None`, and no renewal, without
    /// `[enrollment]`.
    pub sets: Option<crate::identity::sets::IdentitySets>,
    /// The response channel (SPEC-037): a console's, or the service's.
    pub response: crate::response::Setup,
    /// The computer's sleep, which the service is told of and a console is
    /// not (SPEC-036 Amendment 2026-12-25, §1).
    pub power: Arc<Power>,
}

/// What a secure run's stop is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopRequest {
    /// The time it has in all; none, for a console.
    pub budget: Option<Duration>,
    /// What its final request says of it (SPEC-036 Amendment 2026-12-25, §1).
    pub leaving: Leaving,
}

/// A stop that no shutdown of Windows began.
impl From<Option<Duration>> for StopRequest {
    fn from(budget: Option<Duration>) -> Self {
        StopRequest {
            budget,
            leaving: Leaving::Stop,
        }
    }
}

/// [`run_secure_within`], with the response channel its caller sets up: the
/// service's, on its own state and acts. The `shutdown_signal` itself gives
/// the stop's budget and its reason, since the service's depend on what stops
/// it (SPEC-024 Amendment 2026-12-25, point 2).
pub async fn run_secure_with<F>(
    config: AgentConfig,
    identity: crate::identity::Identity,
    capture: Capture,
    shutdown_signal: F,
    options: SecureOptions,
) -> Result<StopOutcome, AgentError>
where
    F: Future<Output = StopRequest> + Send + 'static,
{
    use crate::errors::TlsError;
    use crate::response::Channel;

    let SecureOptions {
        sets,
        response,
        power,
    } = options;
    crate::host_state::mark_start();
    let start_time = Instant::now();

    // The capture source: the identity is already loaded, so the ETW
    // sessions open before anything is sent (SPEC-017 §Operational §1).
    let PlatformCapture {
        ring,
        mut session,
        mut logons,
        paths,
    } = match capture {
        Capture::Platform { holds_lock } => open_platform_capture(holds_lock)?,
        Capture::Ring(ring) => PlatformCapture::events_only(Some(ring)),
        Capture::Open(session) => PlatformCapture {
            ring: Some(Arc::clone(&session.ring)),
            session: Some(session),
            ..PlatformCapture::events_only(None)
        },
        Capture::Off => PlatformCapture::events_only(None),
    };

    // Build the TLS client config from the trust anchor + SPEC-002 identity.
    let trust_anchor_path = config.server.trust_anchor_path.as_ref().ok_or_else(|| {
        TlsError::ClientConfig("secure path requires server.trust_anchor_path".to_string())
    })?;
    let trust_anchor_pem = std::fs::read(trust_anchor_path).map_err(|e| {
        TlsError::ClientConfig(format!("read trust anchor {trust_anchor_path}: {e}"))
    })?;
    // SPEC-003 Amendment 2026-05-22: heartbeat connects to heartbeat_url
    // when set (enroll/heartbeat on different ports), else server.url.
    let timeout = Duration::from_secs(config.heartbeat.request_timeout_seconds);
    let server_url = config.server.heartbeat_target().to_string();
    // SPEC-024 Amendment 2026-11-30, item 5: what the identity step read,
    // read again for the older pair a start keeps while it presents a
    // renewal's next set, when that is the identity it was given.
    let reading = sets
        .as_ref()
        .and_then(|sets| sets.read(false).ok())
        .filter(|reading| {
            reading.identity.keypair.public_key_bytes() == identity.keypair.public_key_bytes()
        });
    // A reading that fails here, where the identity step's passed, keeps a
    // next set on disk counted, so that its renames are still taken and no
    // renewal writes over it (SPEC-024 Amendment 2026-11-30, items 2 and 3).
    let (older, next_on_disk) = match reading {
        Some(reading) => (reading.older, reading.next_on_disk),
        None => (
            None,
            sets.as_ref()
                .is_some_and(|sets| std::fs::symlink_metadata(&sets.next.identity).is_ok()),
        ),
    };
    let agent_id = identity.agent_id.clone();
    // The guard stops the channel however this run ends.
    let (channel, _channel_guard) = Channel::start(response, &agent_id, &server_url);
    let pair = |identity| {
        crate::delivery::Pair::new(identity, &trust_anchor_pem, &server_url, timeout, &channel)
    };
    let active = pair(identity)?;
    if sets.is_some() && !active.renewable() {
        tracing::warn!("the certificate's end cannot be read; the agent will not renew it");
    }
    let older = older.and_then(|older| pair(older).ok());
    let pairs = crate::delivery::Pairs::new(
        active,
        older,
        next_on_disk,
        sets,
        trust_anchor_pem,
        server_url,
        timeout,
    );

    let agent_block = AgentBlock {
        agent_id,
        agent_version: AGENT_VERSION.to_string(),
        agent_platform: detect_platform().to_string(),
        agent_hostname: config.agent.hostname.clone(),
    };

    let mut delivery = crate::delivery::Delivery::new(
        pairs,
        agent_block,
        &config.heartbeat,
        start_time,
        ring,
        paths,
        Arc::clone(&channel),
        power,
    );
    let mut stop = StopRequest::from(None);
    let in_flight = {
        let mut shutdown = pin!(async { stop = shutdown_signal.await });
        delivery.run_until(shutdown.as_mut()).await?
    };

    // SPEC-037 §Operational §4: no order is taken once the stop begins, and
    // the one being obeyed is not waited for.
    channel.stop();
    tracing::info!(signal = "shutdown", "shutdown signal received");
    let deadline = stop
        .budget
        .map(|budget| tokio::time::Instant::now() + budget);
    // Stop the logon thread (it closes its subscription), then the sessions,
    // and wait for them before the final POST, so the events they flushed
    // on the way out ride in it (SPEC-020 §Operational §6, SPEC-021
    // §Operational §1). All move into one blocking task: if the deadline
    // cuts it short, it goes on detached, and nothing is dropped (so
    // stopped) synchronously here.
    let (logons, session) = (logons.take(), session.take());
    let teardown = tokio::task::spawn_blocking(move || {
        if let Some(mut logons) = logons {
            logons.stop();
        }
        if let Some(mut session) = session {
            session.stop();
        }
    });
    let torn_down = match deadline {
        Some(deadline) => tokio::time::timeout_at(deadline, teardown).await.is_ok(),
        None => {
            let _ = teardown.await;
            true
        }
    };
    if !torn_down {
        let undelivered = delivery.undelivered(in_flight.as_ref());
        tracing::error!(
            events_undelivered = undelivered,
            pending = PENDING_TEARDOWN,
            "the stop deadline expired"
        );
        return Ok(StopOutcome::DeadlineExpired {
            pending: PENDING_TEARDOWN,
            undelivered,
        });
    }
    let finished = delivery.finish(in_flight, deadline, stop.leaving).await;
    if finished.expired {
        tracing::error!(
            events_undelivered = finished.undelivered,
            pending = PENDING_FINAL_REQUEST,
            "the stop deadline expired"
        );
        return Ok(StopOutcome::DeadlineExpired {
            pending: PENDING_FINAL_REQUEST,
            undelivered: finished.undelivered,
        });
    }
    tracing::info!(
        uptime_seconds = start_time.elapsed().as_secs(),
        "agent stopping"
    );
    Ok(StopOutcome::Completed {
        undelivered: finished.undelivered,
    })
}

/// What the secure path captures from: the ring, and the sources that
/// fill it on Windows.
struct PlatformCapture {
    ring: Option<Arc<crate::etw::EventRing>>,
    session: Option<crate::etw::EtwSession>,
    logons: Option<LogonSource>,
    paths: crate::paths::DevicePathMap,
}

#[cfg(windows)]
type LogonSource = crate::logon::LogonSubscription;

/// No logon source off Windows (ADR-0002 Rule 2): a type with no value.
#[cfg(not(windows))]
enum LogonSource {}

#[cfg(not(windows))]
impl LogonSource {
    fn stop(&mut self) {
        match *self {}
    }
}

impl PlatformCapture {
    /// A ring the caller fills, or none: no capture source.
    fn events_only(ring: Option<Arc<crate::etw::EventRing>>) -> Self {
        Self {
            ring,
            session: None,
            logons: None,
            paths: crate::paths::DevicePathMap::empty(),
        }
    }
}

/// Open the platform capture: on Windows the ETW sessions, then the
/// Security-log subscription into the same ring (SPEC-020 §Operational
/// §6), with the device-path map; on a build without a backend, nothing
/// (one `info`).
fn open_platform_capture(holds_lock: bool) -> Result<PlatformCapture, AgentError> {
    open_capture_with(holds_lock, open_logons)
}

/// [`open_platform_capture`], the subscription opened by `open_logons`.
fn open_capture_with(
    holds_lock: bool,
    open_logons: impl FnOnce(&Arc<crate::etw::EventRing>) -> Result<Option<LogonSource>, LogonError>,
) -> Result<PlatformCapture, AgentError> {
    use crate::etw::{CaptureOpenError, EtwSession, OpenError, StartMode};

    // Only a start that holds the instance lock reclaims a zombie session
    // of either of the agent's names (ADR-0008 Amendment 2026-11-02).
    let mode = if holds_lock {
        StartMode::Locked
    } else {
        StartMode::Unlocked
    };
    // The agent's own connections are not reported (SPEC-019
    // §Operational §4): the capture excludes this process's id.
    match EtwSession::open_excluding(RING_CAPACITY, std::process::id(), mode) {
        Ok(session) => {
            let (session, logons) = beside(session, open_logons)?;
            Ok(PlatformCapture {
                ring: Some(Arc::clone(&session.ring)),
                session: Some(session),
                logons,
                paths: device_path_map(),
            })
        }
        Err(CaptureOpenError::Process(OpenError::Unsupported)) => {
            tracing::info!(
                platform = detect_platform(),
                "process capture is not available on this platform; sending heartbeats only"
            );
            Ok(PlatformCapture::events_only(None))
        }
        Err(e) => Err(AgentError::Etw(e.into())),
    }
}

/// Open the logon subscription beside the open sessions; when it cannot
/// open, stop both and fail (SPEC-020 §Operational §6, SPEC-021 §Operational
/// §1).
fn beside(
    mut session: crate::etw::EtwSession,
    open_logons: impl FnOnce(&Arc<crate::etw::EventRing>) -> Result<Option<LogonSource>, LogonError>,
) -> Result<(crate::etw::EtwSession, Option<LogonSource>), AgentError> {
    match open_logons(&session.ring) {
        Ok(logons) => Ok((session, logons)),
        Err(e) => {
            session.stop();
            Err(AgentError::Logon(e))
        }
    }
}

#[cfg(windows)]
fn open_logons(ring: &Arc<crate::etw::EventRing>) -> Result<Option<LogonSource>, LogonError> {
    crate::logon::LogonSubscription::open(Arc::clone(ring)).map(Some)
}

#[cfg(not(windows))]
fn open_logons(_ring: &Arc<crate::etw::EventRing>) -> Result<Option<LogonSource>, LogonError> {
    Ok(None)
}

/// The ring capacity (SPEC-005 NFR-005-002).
const RING_CAPACITY: usize = 65536;

/// The device-prefix → drive map, built once at startup (SPEC-017
/// §Operational §5). Empty off Windows, where there is no capture.
fn device_path_map() -> crate::paths::DevicePathMap {
    #[cfg(windows)]
    let map = crate::paths::DevicePathMap::from_system();
    #[cfg(not(windows))]
    let map = crate::paths::DevicePathMap::empty();
    tracing::info!(drive_prefixes = map.len(), "device path map built");
    map
}

/// The compile-time target platform string carried in the heartbeat
/// envelope (SPEC-001) and the enrollment request (SPEC-002 §FR-004,
/// AC-003). Public so the integration harness can assert the value the
/// enrollment request reports matches the host it runs on.
pub fn detect_platform() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "unknown"
    }
}

#[cfg(all(test, windows))]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::etw::{events_lost, EtwSession, EventRing, Pump, StopOutcome, SESSION_NAMES};

    /// A failure to open the subscription, for privilege.
    fn refused() -> LogonError {
        LogonError::from_win32(5)
    }

    /// SPEC-021 cmdline_ac_018, on stand-ins: the subscription is opened with
    /// both sessions open, and when it cannot be, both are stopped, in their
    /// order, before the failure is returned.
    #[test]
    fn cmdline_ac_018_a_failed_subscription_stops_both_stand_ins() {
        let stopped = Arc::new(Mutex::new(Vec::new()));
        let pumps = SESSION_NAMES.map(|name| {
            let (end, ended) = std::sync::mpsc::channel::<()>();
            let thread = std::thread::spawn(move || {
                let _ = ended.recv();
            });
            let stopped = Arc::clone(&stopped);
            Pump::new(name, thread, move || {
                stopped.lock().unwrap().push(name);
                let _ = end.send(());
                Ok(StopOutcome::Stopped)
            })
        });
        let session = EtwSession::stand_in(Arc::new(EventRing::new(1)), pumps.into());
        let refusal = beside(session, |_| {
            assert!(stopped.lock().unwrap().is_empty(), "both run");
            Err(refused())
        });
        assert!(matches!(
            refusal,
            Err(AgentError::Logon(LogonError::AccessDenied))
        ));
        assert_eq!(*stopped.lock().unwrap(), SESSION_NAMES);
    }

    /// SPEC-021 cmdline_ac_018: the capture's own startup, with a subscription
    /// that cannot open in place of the Security log's. It is asked for once
    /// both sessions run, and none is left when the failure is returned.
    #[ignore = "real ETW, elevated gate: cargo test -p cg-agent -- --ignored --test-threads=1"]
    #[test]
    fn cmdline_ac_018_a_failed_subscription_leaves_no_session() {
        let mut running = Vec::new();
        let refusal = open_capture_with(true, |_| {
            running = SESSION_NAMES.map(|name| events_lost(name).is_ok()).to_vec();
            Err(refused())
        });
        match refusal {
            Err(AgentError::Logon(e)) => assert_eq!(e, refused()),
            Err(other) => panic!("both sessions open first (elevated?): {other:?}"),
            Ok(_) => panic!("the subscription was refused"),
        }
        assert_eq!(running, [true; 2]);
        // ERROR_WMI_INSTANCE_NOT_FOUND.
        assert_eq!(SESSION_NAMES.map(events_lost), [Err(4201); 2]);
    }
}
