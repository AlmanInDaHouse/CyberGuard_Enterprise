//! A session's pump thread, and the stop of the agent's two sessions
//! (SPEC-017 §Operational §4, SPEC-021 §Operational §1). Independent of ETW:
//! what ends a session is given with its thread, so that a test can stand in
//! for both.

use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::events_lost_impl::StopOutcome;

/// How long a stop waits for the pump threads after stopping their sessions,
/// both together.
pub const PUMP_JOIN_TIMEOUT: Duration = Duration::from_secs(5);

/// One open session: the thread that pumps it and what ends it.
pub struct Pump {
    session_name: &'static str,
    thread: JoinHandle<()>,
    end: Box<dyn FnOnce() -> Result<StopOutcome, u32> + Send>,
}

impl Pump {
    /// The pump of `session_name` on `thread`, which returns once `end`
    /// stopped the session.
    pub fn new(
        session_name: &'static str,
        thread: JoinHandle<()>,
        end: impl FnOnce() -> Result<StopOutcome, u32> + Send + 'static,
    ) -> Self {
        Self {
            session_name,
            thread,
            end: Box::new(end),
        }
    }

    /// End the session, then wait for its thread until `deadline`.
    fn stop(self, deadline: Instant) {
        let session_name = self.session_name;
        if let Err(rc) = (self.end)() {
            tracing::warn!(
                target: "cg_agent::etw",
                session_name,
                win32_status = rc,
                "ControlTraceW(STOP) of the agent's session failed",
            );
        }
        while !self.thread.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        if self.thread.is_finished() {
            let _ = self.thread.join();
            tracing::info!(
                target: "cg_agent::etw",
                session_name,
                "ETW session closed",
            );
        } else {
            tracing::warn!(
                target: "cg_agent::etw",
                session_name,
                timeout_ms = PUMP_JOIN_TIMEOUT.as_millis() as u64,
                "ETW pump thread did not finish after the session stop",
            );
        }
    }
}

/// Stop `pumps` one after another. Their waits share [`PUMP_JOIN_TIMEOUT`]:
/// a session is stopped even when the waits before it used all of it.
pub fn stop_in_order(pumps: impl IntoIterator<Item = Pump>) {
    let deadline = Instant::now() + PUMP_JOIN_TIMEOUT;
    for pump in pumps {
        pump.stop(deadline);
    }
}
