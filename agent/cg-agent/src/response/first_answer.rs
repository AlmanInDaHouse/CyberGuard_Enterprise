//! The wait for the first answer under a new isolation (SPEC-037
//! §Operational §6): an isolation the server never answered under is undone
//! after a bound, and one it answered is confirmed for good.
//!
//! What counts is an answer, of any status, to a request sent over a
//! connection opened once the filters were there. Connections are told apart
//! by a mark that moves when an isolation closes the kept ones and again when
//! its filters are in place (`crate::tls::Connections`). The time is the
//! caller's.

use std::time::{Duration, Instant};

/// How long a new isolation waits for its first answer (§Operational §1).
pub const BOUND: Duration = Duration::from_secs(5 * 60);

/// Whether an isolation is still waiting for its first answer.
#[derive(Debug)]
pub struct FirstAnswer {
    bound: Duration,
    waiting: Option<Waiting>,
}

#[derive(Debug)]
struct Waiting {
    until: Instant,
    /// The mark of the first connections that count.
    from: u64,
}

impl FirstAnswer {
    pub fn new(bound: Duration) -> Self {
        FirstAnswer {
            bound,
            waiting: None,
        }
    }

    /// An isolation, or the agent on an unconfirmed one, starts at `now`:
    /// answers count over the connections marked `from` or later.
    pub fn begin(&mut self, now: Instant, from: u64) {
        self.waiting = Some(Waiting {
            until: now + self.bound,
            from,
        });
    }

    /// A request over a connection marked `mark` was answered; whether that
    /// confirms the isolation.
    pub fn answered(&mut self, mark: u64) -> bool {
        if self.waiting.as_ref().is_some_and(|w| mark >= w.from) {
            self.waiting = None;
            return true;
        }
        false
    }

    /// Whether the isolation is to be undone at `now`.
    pub fn expired(&self, now: Instant) -> bool {
        self.deadline().is_some_and(|until| now >= until)
    }

    /// When the wait ends without an answer, if there is one.
    pub fn deadline(&self) -> Option<Instant> {
        self.waiting.as_ref().map(|waiting| waiting.until)
    }

    /// The filters could not be removed: try again at `until`, unless an
    /// answer comes first.
    pub fn postpone(&mut self, until: Instant) {
        if let Some(waiting) = &mut self.waiting {
            waiting.until = until;
        }
    }

    /// There is no isolation to wait for any more.
    pub fn end(&mut self) {
        self.waiting = None;
    }

    pub fn waiting(&self) -> bool {
        self.waiting.is_some()
    }
}
