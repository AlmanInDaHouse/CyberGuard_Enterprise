//! Capture hygiene every 60 s (SPEC-017 §Operational §6): the cache
//! sweep of SPEC-005 NFR-005-006, the `events_lost` poll of SPEC-005
//! §Failure modes, the network-discard check of SPEC-019 §Operational §1,
//! and the join check of SPEC-021 §Operational §1.
//!
//! The monitors are the platform-independent decisions; on Windows a
//! thread of the capture's own (`spawn`) runs the sweep, with
//! `process_is_alive` as its liveness probe, and the rest.

use std::time::Duration;

/// How often the hygiene work runs (SPEC-005 NFR-005-006).
pub const HYGIENE_INTERVAL: Duration = Duration::from_secs(60);

/// What one `events_lost` poll showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LostObservation {
    /// No change since the previous poll (or the first poll, at zero).
    Unchanged,
    /// The kernel counter grew (logged at `warn`).
    Increased { total: u32, delta: u32 },
    /// The counter went backwards: never expected (logged at `error`).
    Decreased { current: u32, previous: u32 },
}

/// Tracks the session's `events_lost` counter across polls.
#[derive(Debug, Default)]
pub struct EventsLostMonitor {
    previous: u32,
}

impl EventsLostMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one poll of the counter and log a change: an increase at
    /// `warn` with the new total, a decrease at `error` (it would falsify
    /// ADR-0008's spike findings).
    pub fn observe(&mut self, current: u32, session_name: &str) -> LostObservation {
        let previous = self.previous;
        self.previous = current;
        if current > previous {
            let delta = current - previous;
            tracing::warn!(
                target: "cg_agent::etw",
                events_lost = current,
                delta_since_last_poll = delta,
                session_name,
                "ETW reported lost events",
            );
            LostObservation::Increased {
                total: current,
                delta,
            }
        } else if current < previous {
            tracing::error!(
                target: "cg_agent::etw",
                events_lost_current = current,
                events_lost_previous = previous,
                session_name,
                "ETW events_lost decreased between polls",
            );
            LostObservation::Decreased { current, previous }
        } else {
            LostObservation::Unchanged
        }
    }
}

/// Tracks the session's count of discarded network records across
/// hygiene passes (SPEC-019 §Operational §1): an increase is logged at
/// `warn` with the new total and the first discarded record.
#[derive(Debug, Default)]
pub struct DiscardMonitor {
    previous: u64,
}

impl DiscardMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one pass over `discards`; returns the increase since the
    /// previous pass (0 when none), after logging it.
    pub fn observe(
        &mut self,
        discards: &super::dispatch::NetworkDiscards,
        session_name: &str,
    ) -> u64 {
        let total = discards.total();
        let delta = total.saturating_sub(self.previous);
        self.previous = total;
        if delta > 0 {
            let first = discards.first();
            tracing::warn!(
                target: "cg_agent::etw",
                network_records_discarded = total,
                delta_since_last_pass = delta,
                first_event_id = first.map(|s| s.event_id),
                first_field_lengths = ?first.map(|s| s.field_lengths),
                session_name,
                "network records discarded",
            );
        }
        delta
    }
}

/// Tracks, across hygiene passes, the kernel records dropped without a Launch
/// and the Launches sent without their record (SPEC-021 §Operational §1): an
/// increase of either is logged at `warn`, as counts alone.
#[derive(Debug, Default)]
pub struct JoinMonitor {
    records_dropped: u64,
    launches_unjoined: u64,
}

impl JoinMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one pass; returns whether either count grew, after logging it.
    pub fn observe(&mut self, join: &super::JoinTable, ring: &super::EventRing) -> bool {
        let records_dropped = join.records_dropped();
        let launches_unjoined = ring.launches_unjoined();
        let records_delta = records_dropped.saturating_sub(self.records_dropped);
        let launches_delta = launches_unjoined.saturating_sub(self.launches_unjoined);
        self.records_dropped = records_dropped;
        self.launches_unjoined = launches_unjoined;
        if records_delta == 0 && launches_delta == 0 {
            return false;
        }
        tracing::warn!(
            target: "cg_agent::etw",
            kernel_records_dropped = records_dropped,
            kernel_records_dropped_since_last_pass = records_delta,
            launches_without_record = launches_unjoined,
            launches_without_record_since_last_pass = launches_delta,
            "process starts not joined to their kernel record",
        );
        true
    }
}

/// Whether a process with this PID exists. `OpenProcess` fails with
/// `ERROR_INVALID_PARAMETER` only when no such process exists; any other
/// failure (e.g. access denied to a protected process) means it does.
#[cfg(windows)]
pub fn process_is_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_INVALID_PARAMETER};
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    // SAFETY: OpenProcess takes no pointers; a non-null handle is ours to
    // close.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if !handle.is_null() {
        // SAFETY: `handle` was just returned by OpenProcess.
        unsafe { CloseHandle(handle) };
        return true;
    }
    // SAFETY: reads the calling thread's last-error value.
    unsafe { GetLastError() != ERROR_INVALID_PARAMETER }
}

/// Start the capture's hygiene thread: every `HYGIENE_INTERVAL` it sweeps
/// the cache, polls `events_lost` of both sessions by name, and checks the
/// discards and the join.
#[cfg(windows)]
pub(super) fn spawn(
    cache: std::sync::Arc<super::CreatedTimeCache>,
    discards: std::sync::Arc<super::NetworkDiscards>,
    join: std::sync::Arc<super::JoinTable>,
    ring: std::sync::Arc<super::EventRing>,
) -> std::io::Result<super::PeriodicThread> {
    let mut lost = super::SESSION_NAMES.map(|name| (name, EventsLostMonitor::new()));
    let mut discarded = DiscardMonitor::new();
    let mut joined = JoinMonitor::new();
    super::PeriodicThread::spawn("cg-etw-hygiene", HYGIENE_INTERVAL, move || {
        let started = std::time::Instant::now();
        let swept = cache.len();
        let evicted = cache.sweep(process_is_alive);
        tracing::debug!(
            target: "cg_agent::etw",
            entries_swept = swept,
            entries_evicted = evicted,
            duration_ms = started.elapsed().as_millis() as u64,
            "cache sweep complete",
        );
        for (session_name, monitor) in &mut lost {
            match super::events_lost(session_name) {
                Ok(current) => {
                    monitor.observe(current, session_name);
                }
                Err(rc) => tracing::warn!(
                    target: "cg_agent::etw",
                    session_name,
                    win32_status = rc,
                    "events_lost query failed",
                ),
            }
        }
        discarded.observe(&discards, super::SESSION_NAME);
        joined.observe(&join, &ring);
    })
}
