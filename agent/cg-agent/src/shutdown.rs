//! Graceful shutdown helper. See SPEC-001 §FR-008, §Behavior /
//! ShuttingDown and §Failure modes.

#[cfg(unix)]
use tokio::signal::unix::{signal, Signal, SignalKind};

/// Resolves when the process should shut down: at `Ctrl+C`, which on
/// Windows includes `Ctrl+Break`, and at SIGTERM elsewhere. Integration
/// tests inject their own future via `cg_agent::run` instead of calling
/// this directly.
pub async fn wait_for_shutdown() {
    #[cfg(unix)]
    if let Ok(mut signals) = StopSignals::listen() {
        signals.received().await;
        return;
    }
    // Best-effort: if signal registration fails (rare; in some
    // sandboxed test runners it can), block until the runtime
    // shuts us down some other way.
    let _ = tokio::signal::ctrl_c().await;
}

/// The two signals that stop the agent, neither of which ends the process
/// by itself from [`Self::listen`] on.
#[cfg(unix)]
pub struct StopSignals {
    terminate: Signal,
    interrupt: Signal,
}

#[cfg(unix)]
impl StopSignals {
    pub fn listen() -> std::io::Result<Self> {
        Ok(StopSignals {
            terminate: signal(SignalKind::terminate())?,
            interrupt: signal(SignalKind::interrupt())?,
        })
    }

    /// Resolves at the next of the two, with its name.
    pub async fn received(&mut self) -> &'static str {
        tokio::select! {
            _ = self.terminate.recv() => "SIGTERM",
            _ = self.interrupt.recv() => "SIGINT",
        }
    }
}
