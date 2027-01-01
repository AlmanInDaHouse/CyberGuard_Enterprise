//! `cg-agent --service` on Linux (SPEC-043 §Operational §1 and §5): the
//! checks of its start, each with its code; then `READY=1`, the journal and
//! the secure path's run; and at SIGTERM or SIGINT, or when the journal cannot
//! be read any more, the goodbye, which says whether the system stops or the
//! service alone. Its log is its standard output, which the journal keeps.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;

use super::journal::{self, Journal};
use super::process::Credentials;
use super::{config, state, systemd, Environment, Refusal};
use crate::config::AgentConfig;
use crate::errors::AgentError;
use crate::etw::EventRing;
use crate::host_state::Leaving;
use crate::identity::sets::IdentitySets;
use crate::identity::Identity;
use crate::response::Setup;
use crate::service::{
    ServiceExit, EXIT_JOURNAL, EXIT_NOT_ELEVATED, EXIT_NOT_STARTED_BY_SCM, PENDING_UNKNOWN,
};
use crate::shutdown::StopSignals;
use crate::{Capture, SecureOptions, StopOutcome, StopRequest};

/// The code of an agent with the wrong rights: none here, where Windows asks
/// for all.
pub(super) const EXIT_WRONG_RIGHTS: u8 = EXIT_NOT_ELEVATED;
/// The code of a `--service` that the system's service manager did not start.
const EXIT_NOT_STARTED_BY_SYSTEMD: u8 = EXIT_NOT_STARTED_BY_SCM;

/// From the signal, or the loss of the journal, to the end of the process
/// (§5).
const STOP_LIMIT: Duration = Duration::from_secs(10);
/// The run's part of it, so that it says what it left undone before the
/// watchdog ends it without knowing, and both before the limit.
const RUN_LIMIT: Duration = Duration::from_secs(9);
const WATCHDOG_LIMIT: Duration = Duration::from_millis(9_500);

/// The events that wait for the server (§Operational §3).
const QUEUE_EVENTS: usize = 8_192;
/// The run waits on the network alone, and its unit bounds its threads
/// whatever the server's processors.
const WORKER_THREADS: usize = 2;

/// A start whose checks passed.
struct Start {
    config: AgentConfig,
    identity: Identity,
    sets: IdentitySets,
}

/// Run as the service, and give the code to end with.
pub fn run(environment: &Environment) -> u8 {
    // The agent's start, which its heartbeats count from.
    crate::host_state::mark_start();
    // The lock is held to the end of the process, whatever becomes of the run.
    let (start, _lock) = match check(environment) {
        Ok(checked) => checked,
        Err(refusal) => return refusal.said(),
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(WORKER_THREADS)
        .enable_all()
        .build();
    let exit = match runtime {
        Ok(runtime) => {
            let exit: Result<_, Refusal> = runtime.block_on(async {
                // Check 5, the last.
                let last = journal::can_be_read(&environment.journalctl).await?;
                Ok(supervise(start, environment, last).await)
            });
            // What the deadline cut short is not waited for.
            runtime.shutdown_background();
            match exit {
                Ok(exit) => exit,
                Err(refusal) => return refusal.said(),
            }
        }
        Err(e) => failed(format!("cg-agent: the service runtime failed: {e}")),
    };
    let entry = exit.entry();
    if entry.error {
        tracing::error!(exit_code = exit.specific_code(), "{}", entry.text);
    } else {
        tracing::info!("{}", entry.text);
    }
    exit.specific_code().unwrap_or(0)
}

fn failed(line: String) -> ServiceExit {
    ServiceExit::Failed { code: 1, line }
}

/// §1's checks but for the last, in their order.
fn check(environment: &Environment) -> Result<(Start, state::Lock), Refusal> {
    if !systemd::started_this_process() {
        return Err(Refusal::new(
            EXIT_NOT_STARTED_BY_SYSTEMD,
            "--service requires a start by systemd",
        ));
    }
    let credentials = Credentials::read()?;
    if credentials.is_root() {
        return Err(Refusal::new(
            EXIT_WRONG_RIGHTS,
            "the service must not run as root",
        ));
    }
    if credentials.holds_a_capability() {
        return Err(Refusal::new(
            EXIT_WRONG_RIGHTS,
            "the service must hold no capability",
        ));
    }
    let mut config = config::load(environment)?;
    let lock = state::take(environment, credentials.user())?;
    // From here on what happens has a log to go to.
    crate::init_logger_with_writer(&config.log.level, std::io::stdout())
        .map_err(|e| Refusal::new(1, e))?;
    let sets = IdentitySets::on_linux(&environment.identity(), credentials.user());
    let identity = state::load(environment, &sets)?;
    config.agent.id.clone_from(&identity.agent_id);
    let start = Start {
        config,
        identity,
        sets,
    };
    Ok((start, lock))
}

/// The run as a task of its own, beside the watchdog that ends it at the
/// stop's limit whatever it is doing. `last` is the cursor of the journal's
/// last line.
async fn supervise(start: Start, environment: &Environment, last: String) -> ServiceExit {
    let Start {
        config,
        identity,
        sets,
    } = start;
    // Before systemd hears that the service is ready, and so may stop it.
    let signals = match StopSignals::listen() {
        Ok(signals) => signals,
        Err(e) => return failed(format!("cg-agent: the signals cannot be heard: {e}")),
    };
    tracing::info!(
        component = "service",
        agent.version = crate::AGENT_VERSION,
        agent.id = %config.agent.id,
        agent.platform = crate::detect_platform(),
        agent.hostname = %config.agent.hostname,
        server.url = %config.server.url,
        heartbeat.interval_seconds = config.heartbeat.interval_seconds,
        "agent starting"
    );
    let queue = Arc::new(EventRing::new(QUEUE_EVENTS));
    let journal = Journal::follow(environment, last, Arc::clone(&queue));
    tracing::info!("reading the journal");
    if let Err(e) = systemd::ready() {
        tracing::error!(error = %e, "systemd could not be told that the service is ready");
    }

    let (stopping, stopped) = watch::channel(None);
    let systemctl = environment.systemctl.clone();
    let options = SecureOptions {
        sets: Some(sets),
        response: Setup::none(),
        power: Arc::default(),
    };
    let mut run = tokio::spawn(crate::run_secure_with(
        config,
        identity,
        Capture::Ring(queue),
        goodbye(signals, journal, stopping, systemctl),
        options,
    ));
    let exit = tokio::select! {
        biased;
        joined = &mut run => match joined {
            Ok(outcome) => ended(outcome),
            Err(_) => failed("cg-agent: the service run ended abnormally".to_string()),
        },
        () = overdue(stopped.clone()) => ServiceExit::DeadlineExpired {
            deadline: STOP_LIMIT,
            pending: PENDING_UNKNOWN,
            undelivered: None,
        },
    };
    let stopping = *stopped.borrow();
    match stopping {
        // Whatever became of its goodbye, this is why it ends.
        Some(Stopping {
            journal_lost: true, ..
        }) => ServiceExit::Failed {
            code: EXIT_JOURNAL,
            line: journal::LOST.to_string(),
        },
        _ => exit,
    }
}

/// A stop of the run.
#[derive(Clone, Copy)]
struct Stopping {
    since: Instant,
    /// What began it was no signal.
    journal_lost: bool,
}

/// §5: resolves once a signal has come, the system has said whether it is
/// stopping, and what the journal's reader held is told; with the time that is
/// left and the reason. The run goes on until then, and until the system has
/// answered so does the reader. Later signals change nothing. The loss of the
/// journal is a stop, and asks nothing (§3).
async fn goodbye(
    mut signals: StopSignals,
    mut journal: Journal,
    stopping: watch::Sender<Option<Stopping>>,
    systemctl: PathBuf,
) -> StopRequest {
    let signal = tokio::select! {
        signal = signals.received() => Some(signal),
        () = journal.lost() => None,
    };
    let since = Instant::now();
    stopping.send_replace(Some(Stopping {
        since,
        journal_lost: signal.is_none(),
    }));
    let (leaving, reason) = if signal.is_some() && systemd::is_stopping(&systemctl).await {
        (Leaving::Shutdown, "shutdown")
    } else {
        (Leaving::Stop, "stop")
    };
    tracing::info!(signal, reason, "service stop requested");
    journal.stop().await;
    StopRequest {
        budget: Some(RUN_LIMIT.saturating_sub(since.elapsed())),
        leaving,
    }
}

/// Resolves when a stop has had all its time; never, without a stop.
async fn overdue(mut stopped: watch::Receiver<Option<Stopping>>) {
    let since = match stopped.wait_for(Option::is_some).await {
        Ok(stopping) => stopping.map(|stopping| stopping.since),
        Err(_) => None,
    };
    match since {
        Some(since) => tokio::time::sleep_until(since + WATCHDOG_LIMIT).await,
        None => std::future::pending().await,
    }
}

/// How the run ended, as the service's end.
fn ended(outcome: Result<StopOutcome, AgentError>) -> ServiceExit {
    match outcome {
        Ok(StopOutcome::Completed { undelivered }) => ServiceExit::Clean { undelivered },
        Ok(StopOutcome::DeadlineExpired {
            pending,
            undelivered,
        }) => ServiceExit::DeadlineExpired {
            deadline: STOP_LIMIT,
            pending,
            undelivered: Some(undelivered),
        },
        Err(e) => ServiceExit::Failed {
            code: e.exit_code(),
            line: e.stderr_line(),
        },
    }
}
