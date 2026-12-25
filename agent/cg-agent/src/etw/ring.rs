//! Bounded ring buffer for captured events with FIFO-drop on overflow.
//!
//! Per SPEC-005 §Operational §2 + ADR-0009 §Decision part 3:
//! - The constructor `new(capacity)` accepts any non-zero capacity. The
//!   agent passes the NFR-005-002 production size of 65536. AC-008 uses
//!   `new_for_test(n)` (alias of `new`, kept as a named function so the
//!   call site documents the test-only intent).
//! - On `enqueue_or_drop` against a full ring, the oldest event is
//!   dropped (FIFO) and `events_dropped_total` is incremented.
//! - The dispatch callback path's only concern is "do nothing but
//!   enqueue" per ADR-0009; this implementation honors that — the lock
//!   acquisition is the only operation between event arrival and ring
//!   insertion in the nominal path, and nothing logs while the lock is
//!   held (SPEC-017 §Operational §6).
//!
//! A Launch waits in the ring for its kernel record (SPEC-021 §Operational
//! §3), and what comes behind it waits with it, so that events keep their
//! order: `take_ready` gives the oldest event or, while a Launch at the head
//! waits, nothing. The wait ends when its slot is settled or
//! `JOIN_BOUND` after it was enqueued, at its dispatch.
//!
//! Storage:
//! - `Mutex<VecDeque<(Instant, RingEvent)>>` for the events of the three
//!   classes (SPEC-019 §Operational §5, SPEC-020 §Operational §5), each with
//!   the instant it was enqueued, on the ring's clock (the batching latency
//!   trigger of SPEC-017 §Operational §2 reads the oldest one).
//! - `AtomicU64` for the drop counter (monotonic; no lock acquisition
//!   needed for read, per AC-008 assertion iii), another for its part
//!   dropped for the server's rejections, and one for the Launches sent
//!   without their kernel record.
//!
//! AC-006 (strict normative + log-and-drop): the empty-`image_file_name`
//! filter lives INSIDE `enqueue_or_drop` because the AC-006 test
//! exercises the contract by calling only `ring.enqueue_or_drop(...)`.
//! When a captured process event would render to an empty
//! `process.name`, the method emits an error-level structured log
//! identifying the dropped event by PID, activity, id and reason
//! (`image_file_name_empty`) and returns without enqueueing. The rule is
//! a Process Activity rule; a network event has no image name and is
//! enqueued (SPEC-019 §Operational §5).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::join::{monotonic, Clock, JOIN_BOUND};
use super::types::RingEvent;

/// Whether a Launch may still get its kernel record (SPEC-021 §Operational
/// §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Waits {
    /// The capture runs: a Launch waits for its record until its time ends.
    Running,
    /// The capture stopped, and every wait with it.
    Over,
}

/// Bounded ring buffer for captured events.
pub struct EventRing {
    capacity: usize,
    events: Mutex<VecDeque<(Instant, RingEvent)>>,
    clock: Clock,
    dropped_total: AtomicU64,
    rejected_total: AtomicU64,
    launches_unjoined: AtomicU64,
}

impl EventRing {
    /// Construct a ring with the specified capacity. The agent passes the
    /// NFR-005-002 size (65536).
    pub fn new(capacity: usize) -> Self {
        Self::with_clock(capacity, monotonic())
    }

    /// A ring that measures its events' ages on `clock`.
    pub fn with_clock(capacity: usize, clock: Clock) -> Self {
        Self {
            capacity,
            events: Mutex::new(VecDeque::with_capacity(capacity)),
            clock,
            dropped_total: AtomicU64::new(0),
            rejected_total: AtomicU64::new(0),
            launches_unjoined: AtomicU64::new(0),
        }
    }

    /// Test-only alias for `new(capacity)`. Kept as a named function so
    /// AC-008's call site documents the test-only bypass of the
    /// NFR-005-002 production size.
    pub fn new_for_test(capacity: usize) -> Self {
        Self::new(capacity)
    }

    /// AC-006 filter + FIFO-drop enqueue path.
    ///
    /// If a process event's `image_file_name` is empty (would render
    /// `process.name` empty in the envelope per ADR-0011 §5), emit an
    /// error-level log and return without enqueueing. Otherwise enqueue
    /// at the back; on overflow, drop the oldest event (FIFO) and
    /// increment `events_dropped_total`. Returns whether the event entered.
    pub fn enqueue_or_drop(&self, event: impl Into<RingEvent>) -> bool {
        let event = event.into();
        if let RingEvent::Process(process) = &event {
            if process.image_file_name.is_empty() {
                tracing::error!(
                    pid = process.pid,
                    activity_id = process.activity_id as u64,
                    event_id = %process.event_id,
                    reason = "image_file_name_empty",
                    "captured event with empty process.name dropped"
                );
                return false;
            }
        }

        let now = self.now();
        let mut events = self.events.lock().expect("ring mutex poisoned");
        if events.len() >= self.capacity {
            events.pop_front(); // FIFO drop of oldest
            self.dropped_total.fetch_add(1, Ordering::Relaxed);
        }
        events.push_back((now, event));
        true
    }

    /// Returns the monotonically-increasing count of events dropped: by
    /// the ring across overflow cycles, and by `add_dropped`. Per AC-008
    /// assertion iii: never resets within an agent lifetime.
    pub fn events_dropped_total(&self) -> u64 {
        self.dropped_total.load(Ordering::Relaxed)
    }

    /// The part of the dropped total that `add_dropped` counted.
    pub fn events_rejected_total(&self) -> u64 {
        self.rejected_total.load(Ordering::Relaxed)
    }

    /// Add `n` events dropped outside the ring — a batch dropped after
    /// repeated rejections (SPEC-017 §Operational §3) — to the dropped
    /// total and to its rejected part.
    pub fn add_dropped(&self, n: u64) {
        self.dropped_total.fetch_add(n, Ordering::Relaxed);
        self.rejected_total.fetch_add(n, Ordering::Relaxed);
    }

    /// Count one Launch sent without its kernel record.
    pub fn count_unjoined(&self) {
        self.launches_unjoined.fetch_add(1, Ordering::Relaxed);
    }

    /// The Launches sent so far without their kernel record.
    pub fn launches_unjoined(&self) -> u64 {
        self.launches_unjoined.load(Ordering::Relaxed)
    }

    /// Test-only accessor: returns a snapshot of currently retained
    /// events (cloned). Used by AC-008 to verify FIFO drop semantics.
    /// Production code drains instead.
    pub fn snapshot_events(&self) -> Vec<RingEvent> {
        let events = self.events.lock().expect("ring mutex poisoned");
        events.iter().map(|(_, event)| event.clone()).collect()
    }

    /// Test-only accessor: remove and return all currently retained events
    /// in FIFO order, whether or not a Launch among them waits. The drop
    /// counter (events_dropped_total) is monotonic and is NOT reset by drain.
    pub fn drain_events(&self) -> Vec<RingEvent> {
        let mut events = self.events.lock().expect("ring mutex poisoned");
        events.drain(..).map(|(_, event)| event).collect()
    }

    /// Remove and return the oldest event, with the instant it was enqueued,
    /// unless it is a Launch that waits for its kernel record. A Launch taken
    /// without its record has its slot closed: one that comes later is lost.
    pub fn take_ready(&self, waits: Waits) -> Option<(Instant, RingEvent)> {
        let now = self.now();
        let mut events = self.events.lock().expect("ring mutex poisoned");
        let (at, event) = events.front()?;
        if waits == Waits::Running && waits_for_record(event, *at, now) {
            return None;
        }
        let (at, event) = events.pop_front()?;
        if let Some(slot) = event.as_process().and_then(|process| process.slot.as_ref()) {
            slot.close();
        }
        Some((at, event))
    }

    /// Put back at the head an event `take_ready` gave, for the next batch.
    /// If the ring filled meanwhile it is the oldest, so it is the one
    /// dropped.
    pub fn put_back(&self, at: Instant, event: RingEvent) {
        let mut events = self.events.lock().expect("ring mutex poisoned");
        if events.len() >= self.capacity {
            self.dropped_total.fetch_add(1, Ordering::Relaxed);
            return;
        }
        events.push_front((at, event));
    }

    /// Whether `take_ready` would give an event now, the capture running.
    pub fn head_is_ready(&self) -> bool {
        let now = self.now();
        let events = self.events.lock().expect("ring mutex poisoned");
        events
            .front()
            .is_some_and(|(at, event)| !waits_for_record(event, *at, now))
    }

    /// The present, on the clock its events are timed by.
    pub fn now(&self) -> Instant {
        (self.clock)()
    }

    /// The instant the oldest retained event was enqueued, if any.
    pub fn oldest_enqueued_at(&self) -> Option<Instant> {
        let events = self.events.lock().expect("ring mutex poisoned");
        events.front().map(|(at, _)| *at)
    }

    /// Current number of events retained in the ring (not the capacity).
    /// Used by AC-006 to verify the log-and-drop path did NOT enqueue.
    pub fn len(&self) -> usize {
        let events = self.events.lock().expect("ring mutex poisoned");
        events.len()
    }

    /// Returns true when the ring has zero events retained.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Whether an event enqueued `at` waits for its kernel record `now`.
fn waits_for_record(event: &RingEvent, at: Instant, now: Instant) -> bool {
    event
        .as_process()
        .and_then(|process| process.slot.as_ref())
        .is_some_and(|slot| !slot.is_settled())
        && now.saturating_duration_since(at) < JOIN_BOUND
}

/// The throttled overflow warning of SPEC-017 §Operational §6 (SPEC-005
/// §Failure modes): when the dropped total has grown, one `warn` line
/// with the total and its rejected part (SPEC-017 Amendment 2026-12-24),
/// at most once per `INTERVAL`. Checked by the delivery loop, never by the
/// dispatch callback.
#[derive(Debug, Default)]
pub struct OverflowWarning {
    reported_total: u64,
    last_warn: Option<Instant>,
}

impl OverflowWarning {
    /// At most one overflow warning per this interval.
    pub const INTERVAL: Duration = Duration::from_secs(60);

    pub fn new() -> Self {
        Self::default()
    }

    /// Warn if `ring`'s dropped total grew since the last warning and the
    /// last warning is at least `INTERVAL` before `now`. Returns whether
    /// it warned.
    pub fn check(&mut self, ring: &EventRing, now: Instant) -> bool {
        let total = ring.events_dropped_total();
        if total <= self.reported_total {
            return false;
        }
        if let Some(last) = self.last_warn {
            if now.saturating_duration_since(last) < Self::INTERVAL {
                return false;
            }
        }
        tracing::warn!(
            target: "cg_agent::etw::ring",
            events_dropped_total = total,
            events_rejected_total = ring.events_rejected_total(),
            delta_since_last_log = total - self.reported_total,
            ring_size_current = ring.len(),
            "captured events dropped",
        );
        self.reported_total = total;
        self.last_warn = Some(now);
        true
    }
}
