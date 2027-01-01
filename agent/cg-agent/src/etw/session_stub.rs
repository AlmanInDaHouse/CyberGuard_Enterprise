//! Non-Windows stub for `EtwSession`.
//!
//! Provides a stub `EtwSession::open()` that returns
//! `OpenError::Unsupported` — this build has no ETW, and a console's
//! secure path then sends heartbeats only (SPEC-017 §Operational §1).
//! Linux's service does not ask for it: its source is the journal
//! (SPEC-043).
//!
//! Release builds for any other system: compile_error per the
//! `secure_storage.rs` precedent. Production deployments there are not
//! supported.

#[cfg(all(not(any(windows, target_os = "linux")), not(debug_assertions)))]
compile_error!(
    "cg-agent has no production capture backend on this target: ETW is \
     Windows' (SPEC-005, ADR-0011) and the journal is Linux's (SPEC-043). \
     To build for another system, use the debug profile (which stubs it out)."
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
