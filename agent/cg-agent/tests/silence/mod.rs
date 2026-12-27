//! What silent_ac_016's tests share: a secure run stopped as the service's
//! is, the seam in place of Windows' power events, and the body's members.
//!
//! No test sends the computer to sleep: `tell` calls what the service's
//! control handler calls, on a thread of its own as the service control
//! manager's is, and says how long it was held.
#![allow(dead_code)]

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use cg_agent::config::HeartbeatConfig;
use cg_agent::errors::AgentError;
use cg_agent::etw::EventRing;
use cg_agent::power::{Power, PowerEvent};
use cg_agent::response::state::{State, StateFile};
use cg_agent::response::{Acts, Detail, Ending, Filters, KillTarget, NotInstalled, Plan, Setup};
use cg_agent::service::{self, StopCause};
use cg_agent::{Capture, SecureOptions, StopOutcome};
use serde_json::Value;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::common;

/// The contract's most: how long a suspend may hold Windows back.
pub const HELD_AT_MOST: Duration = Duration::from_millis(1500);

/// An interval no test reaches: after the first heartbeat, a request is one
/// the test made due.
pub const NO_TICK: u64 = 3600;

/// A secure run with the service's stop and its power events.
pub struct Run {
    pub power: Arc<Power>,
    pub ring: Arc<EventRing>,
    stop: watch::Sender<Option<StopCause>>,
    join: JoinHandle<Result<StopOutcome, AgentError>>,
    _anchor: tempfile::NamedTempFile,
}

impl Run {
    /// Start one against `url`, its ring holding `pids`' events from before
    /// its first request, which then carries them.
    pub fn start(
        pki: &common::TlsTestPki,
        url: &str,
        pids: impl IntoIterator<Item = u32>,
        tune: impl FnOnce(&mut HeartbeatConfig),
    ) -> Self {
        Self::start_with(pki, url, pids, tune, None)
    }

    /// [`Run::start`], with `acts` as the service's on its host.
    pub fn start_with(
        pki: &common::TlsTestPki,
        url: &str,
        pids: impl IntoIterator<Item = u32>,
        tune: impl FnOnce(&mut HeartbeatConfig),
        acts: Option<Arc<dyn Acts>>,
    ) -> Self {
        let mut fixture = common::secure_fixture(url, pki);
        fixture.config.heartbeat.interval_seconds = NO_TICK;
        tune(&mut fixture.config.heartbeat);
        let ring = Arc::new(EventRing::new(65536));
        common::enqueue_launches(&ring, pids);
        let power = Arc::new(Power::default());
        let (stop, stopped) = watch::channel(None);
        let options = SecureOptions {
            sets: None,
            response: match acts {
                Some(acts) => Setup::service(State::open(StateFile::memory()), acts),
                None => Setup::console(&fixture.config),
            },
            power: Arc::clone(&power),
        };
        let join = tokio::spawn(cg_agent::run_secure_with(
            fixture.config,
            fixture.identity,
            Capture::Ring(Arc::clone(&ring)),
            service::stop_requested_within(stopped),
            options,
        ));
        Run {
            power,
            ring,
            stop,
            join,
            _anchor: fixture.trust_anchor,
        }
    }

    /// The control that stops it; the first one stands.
    pub fn request_stop(&self, cause: StopCause) {
        service::request_stop(&self.stop, cause);
    }

    /// Stop it for `cause` and wait for its end.
    pub async fn stopped_by(self, cause: StopCause) -> StopOutcome {
        self.request_stop(cause);
        self.ended().await
    }

    /// The end of a run already told to stop.
    pub async fn ended(self) -> StopOutcome {
        tokio::time::timeout(Duration::from_secs(20), self.join)
            .await
            .expect("the stop ends")
            .expect("join")
            .expect("a stop outcome")
    }
}

/// A host whose filters take a while to read, as Windows' do, and which counts
/// how often they were.
pub struct SlowToRead {
    pub readings: AtomicUsize,
}

impl SlowToRead {
    pub fn new() -> Arc<Self> {
        Arc::new(SlowToRead {
            readings: AtomicUsize::new(0),
        })
    }

    pub fn count(&self) -> usize {
        self.readings.load(Ordering::SeqCst)
    }
}

impl Acts for SlowToRead {
    fn filters(&self) -> Filters {
        self.readings.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(40));
        Filters::None
    }

    fn resolvers(&self) -> Vec<IpAddr> {
        Vec::new()
    }

    fn isolate(&self, plan: &Plan) -> Result<(), Detail> {
        NotInstalled.isolate(plan)
    }

    fn replace_server(&self, server: &[SocketAddr]) -> Result<(), Detail> {
        NotInstalled.replace_server(server)
    }

    fn release(&self) -> Result<(), Detail> {
        NotInstalled.release()
    }

    fn wsl(&self) -> Option<Arc<dyn cg_agent::response::wsl::Policy>> {
        NotInstalled.wsl()
    }

    fn is_behind(&self, address: SocketAddr) -> Option<bool> {
        NotInstalled.is_behind(address)
    }

    fn kill(&self, target: &KillTarget) -> Ending {
        NotInstalled.kill(target)
    }
}

/// Hand `event` to the service as Windows does, on another thread, and say
/// how long Windows was held.
pub fn telling(power: &Arc<Power>, event: PowerEvent) -> std::thread::JoinHandle<Duration> {
    let power = Arc::clone(power);
    std::thread::spawn(move || {
        let since = Instant::now();
        power.told(event);
        since.elapsed()
    })
}

/// [`telling`], waited for.
pub async fn tell(power: &Arc<Power>, event: PowerEvent) -> Duration {
    let told = telling(power, event);
    tokio::task::spawn_blocking(move || told.join().expect("the handler's thread"))
        .await
        .expect("join")
}

/// The body's `host_state`; `Null` when it has none.
pub fn host_state(envelope: &Value) -> Value {
    envelope
        .pointer("/body/host_state")
        .cloned()
        .unwrap_or_default()
}

/// What the body says of leaving; `None` while the agent goes on.
pub fn leaving(envelope: &Value) -> Option<String> {
    let said = envelope.pointer("/body/host_state/leaving")?;
    Some(said.as_str().expect("a word").to_string())
}

/// Wait until `mock` answered, or was sent and left without an answer, at
/// least `count` requests.
pub async fn attempts(mock: &common::TlsMockServer, count: usize) -> Vec<common::MockAttempt> {
    assert!(
        common::wait_until(Duration::from_secs(15), || mock.attempts().len() >= count).await,
        "{count} requests; the server has seen {}",
        mock.attempts().len()
    );
    mock.attempts()
}

/// The first heartbeat was answered, and the loop is done with the answer:
/// from here nothing is due.
pub async fn settled(mock: &common::TlsMockServer) {
    attempts(mock, 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(mock.attempts().len(), 1, "nothing else was due");
}
