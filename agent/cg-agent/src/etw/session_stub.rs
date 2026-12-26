//! Non-Windows stub for `EtwSession`.
//!
//! Debug builds: provides a stub `EtwSession::open()` that returns
//! `OpenError::Unsupported` — this build has no capture backend, and
//! the secure path then sends heartbeats only (SPEC-017 §Operational §1).
//! Linux developers can build + run the agent for non-ETW code paths
//! without it crashing at the secure_storage hard-stop (debug builds
//! tolerate non-Windows per `secure_storage.rs:16`
//! `cfg(all(not(windows), not(debug_assertions)))`).
//!
//! Release builds: compile_error per the `secure_storage.rs` precedent.
//! Production deployments on non-Windows are not supported.

#[cfg(all(not(windows), not(debug_assertions)))]
compile_error!(
    "cg-agent has no production ETW backend on non-Windows targets. \
     SPEC-005 explicitly scopes ETW capture to Windows per ADR-0011 \
     Out-of-scope (Linux/macOS deferred). To build for Linux/macOS, \
     use the debug profile (which stubs ETW out)."
);

use std::sync::Arc;

use super::cache::CreatedTimeCache;
use super::ring::EventRing;
use super::types::{CaptureOpenError, OpenError, StartMode};

/// Non-Windows stub for EtwSession.
///
/// `open()` always returns `OpenError::Unsupported`. The ring +
/// cache fields exist so callers compile against the same struct shape
/// as the Windows impl, even though they are never populated here.
pub struct EtwSession {
    pub ring: Arc<EventRing>,
    pub cache: Arc<CreatedTimeCache>,
}

impl EtwSession {
    pub fn open(_ring_capacity: usize, _mode: StartMode) -> Result<Self, CaptureOpenError> {
        Err(CaptureOpenError::Process(OpenError::Unsupported))
    }

    /// Same shape as the Windows session's: no capture backend here.
    pub fn open_excluding(
        _ring_capacity: usize,
        _excluded_pid: u32,
        _mode: StartMode,
    ) -> Result<Self, CaptureOpenError> {
        Err(CaptureOpenError::Process(OpenError::Unsupported))
    }

    /// No session, so no record was discarded.
    pub fn network_records_discarded(&self) -> u64 {
        0
    }

    /// No session, so no record was discarded.
    pub fn first_network_discard(&self) -> Option<super::dispatch::DiscardSample> {
        None
    }

    /// No session to stop on this platform.
    pub fn stop(&mut self) {}
}
