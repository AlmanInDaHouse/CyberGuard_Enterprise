//! The secure path's delivery loop (SPEC-017 §Operational §2–§4).
//!
//! One POST is in flight at a time and POSTs go out in order. A POST is
//! formed, when none is in flight, as soon as 1024 events are buffered,
//! a buffered event is 5000 ms old, or a heartbeat tick is due; it
//! carries at most 1024 events and 3 MiB of them, rendered once (SPEC-017
//! §Data contracts, SPEC-021 §Data contracts §3), and takes the next
//! `sequence_number`. Events of the three classes (process, network,
//! logon) share the ring and leave it in order. A Launch may still wait for
//! its kernel record: a POST carries the events before the first that does,
//! and one that the buffer alone made due is not formed while that is none
//! (SPEC-021 §Operational §3). No POST waits for a Launch. Heartbeat
//! ticks follow SPEC-001 FR-011's absolute timeline; a tick sends a POST
//! without events only if no batch POST was formed since the previous
//! tick.
//!
//! A retry is the same POST — same `sequence_number`, same events — with
//! a fresh `nonce`, `sent_at` and signature. A transient failure (a
//! connection error, a timeout, a 5xx) is retried with the SPEC-001
//! backoff: until delivered or rejected for a POST with events, up to
//! `max_retries` attempts for one without. A rejection (any other
//! non-2xx) is retried up to `max_retries` attempts in total; then the
//! batch is dropped, counted in the ring's dropped total and logged at
//! `error`. Fatal TLS and signing failures end the agent (exit 6, 7, 8).
//!
//! A POST goes over the connection kept from the previous answer when
//! SPEC-003 Amendment 2026-12-06 allows it (`crate::tls`). A kept
//! connection closed before any byte of its answer sends the POST again at
//! once over a new connection, as a new envelope; that is not a retry.
//!
//! On shutdown the caller stops the capture, then `finish` makes one
//! attempt at a final `going_offline` POST carrying the batch in flight,
//! or else the next batch, or no events. The log says what it is about to
//! send, and why it was not delivered (SPEC-017 Amendment 2026-12-24).
//!
//! The certificate renewal (SPEC-025 §Operational §8 to §11) runs here: at
//! the start and before each POST, with none in flight, the agent asks for a
//! certificate when the one it presents ends within 45 days and its last
//! attempt was more than an hour ago; it keeps the answer as the next set
//! (SPEC-024 Amendment 2026-11-30) and presents it through a sender of its
//! own, keeping the older pair until a request under the new one is
//! answered `2xx`, which promotes the next set on disk; a TLS alert that
//! refuses the new certificate, or a `403 agent_superseded` under it (SPEC-025
//! Amendment 2026-12-09), withdraws it and goes back to the older pair.
//!
//! Every body carries the response channel's state and the reports no `2xx`
//! answered yet, and every answer but the final request's may carry orders
//! (SPEC-037 §Data contracts §2 and §3); the loop hands them on and waits for
//! none (`crate::response`). A report makes a POST due at once: it takes the
//! events that wait, as any POST does, and leaves the heartbeat ticks where
//! they were. The end of the host's isolation, whichever it is, does not wait
//! for a retry either (SPEC-037 Amendment 2026-12-29): it cuts the wait short
//! once and starts the backoff again. The attempt counts as any other does. An
//! end that an attempt's body told of only starts the backoff again. An agent
//! with no channel tells no state of one and takes no order (`Setup::none`).
//!
//! Every body on Windows or Linux says what the computer is and how long it and
//! the agent have been running, and the last ones why the agent leaves (SPEC-036
//! Amendment 2026-12-25, §1; `crate::host_state`). A computer going to sleep
//! asks for one POST at once (`crate::power`), which waits for nothing:
//!
//! - with none in flight it is formed as a report's is, before a renewal that
//!   is due or under way, which is then tried again in an hour;
//! - an attempt in flight, whose body was made before the suspend was told,
//!   is let go, and the wait before a retry is cut short: the POST in
//!   flight is sent again, which is the retry above, the same
//!   `sequence_number` and events in a new envelope. The server may have had
//!   the attempt let go, as it may one that timed out, and takes the second
//!   as it takes any retry's. It counts as no failure, and nothing is lost:
//!   the batch leaves the loop when an answer comes, as always.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};

use crate::cges::{
    render_authentication, render_network_activity, render_process_activity, CgesEvent,
};
use crate::config::HeartbeatConfig;
use crate::crypto::AgentKeypair;
use crate::envelope::{build_envelope, AgentBlock, HeartbeatStatus};
use crate::errors::{AgentError, SigningError, TlsError};
use crate::etw::{EventRing, OverflowWarning, RingEvent, Waits};
use crate::host_state::{Host, Leaving};
use crate::identity::sets::IdentitySets;
use crate::identity::Identity;
use crate::paths::{DevicePathMap, UnresolvedPathLog};
use crate::power::Power;
use crate::response::channel::OBSERVE_BOUND;
use crate::response::{Channel, CommandResult};
use crate::tls::{SecureSender, SendResult};

/// A POST carries at most this many events (SPEC-005 NFR-005-002).
pub const MAX_BATCH_EVENTS: usize = 1024;

/// The most JSON bytes of events a POST carries, inside the 4 MiB the server
/// takes of a body (SPEC-021 §Data contracts §3).
pub const MAX_BATCH_BYTES: usize = 3 * 1024 * 1024;

/// A buffered event older than this triggers a POST (SPEC-005
/// NFR-005-002).
pub const MAX_BATCH_LATENCY: Duration = Duration::from_millis(5000);

/// How often the loop re-checks the batch triggers while idle.
const POLL_INTERVAL: Duration = Duration::from_millis(100);

/// How long a stop waits, after the final request, for the response
/// channel's state to be written.
const FLUSH_BOUND: Duration = Duration::from_secs(1);

const HEARTBEAT_PATH: &str = "/v1/agents/heartbeat";

/// The `error` of a `403` that refuses a certificate the agent's row holds
/// neither as its certificate nor as its pending one (SPEC-025 §Operational
/// §3).
const SUPERSEDED: &str = "agent_superseded";

/// One POST: its sequence number and its events, rendered once.
pub(crate) struct Batch {
    sequence: u64,
    events: Vec<CgesEvent>,
}

/// The POST in flight and its retry state.
pub(crate) struct Pending {
    batch: Batch,
    transient_failures: u32,
    rejections: u32,
    backoff_ms: u64,
    /// The isolations that had ended when it was formed, when its last body
    /// was made, or when one last cut its wait short.
    isolations_over: u64,
}

/// Which POST an attempt is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Post {
    /// One of an agent that goes on, whatever the computer does.
    Online,
    /// The stop's last one, with its reason.
    Final(Leaving),
}

impl Post {
    fn status(self) -> HeartbeatStatus {
        match self {
            Post::Online => HeartbeatStatus::Online,
            Post::Final(_) => HeartbeatStatus::GoingOffline,
        }
    }
}

/// How the final POST ended.
pub(crate) struct Finished {
    /// Events not delivered: those left in the ring, and the final
    /// batch's if it was not delivered.
    pub(crate) undelivered: usize,
    /// The stop's deadline cut the final attempt short.
    pub(crate) expired: bool,
}

/// One send of a POST: its result, and what it carried.
struct Sent {
    result: SendResult,
    sent_at: String,
    size: usize,
    /// The reports of its body.
    results: Vec<CommandResult>,
}

/// The result of one attempt at a POST.
enum Attempt {
    Delivered,
    Transient(String),
    /// A non-2xx answer and the `error` its body names.
    Rejected(u16, Option<String>),
}

/// One pair the agent can present: its identity and a sender of its own,
/// whose client configuration resumes no TLS session of another pair
/// (SPEC-025 §Operational §10).
pub(crate) struct Pair {
    identity: Identity,
    sender: SecureSender,
    /// The presented certificate's `notAfter` (§8); `None` when it cannot
    /// be read, and then the agent never asks.
    not_after: Option<chrono::DateTime<Utc>>,
}

impl Pair {
    /// Whether the presented certificate's end can be read (SPEC-025 §8).
    pub(crate) fn renewable(&self) -> bool {
        self.not_after.is_some()
    }

    pub(crate) fn new(
        identity: Identity,
        trust_anchor_pem: &[u8],
        server_url: &str,
        timeout: Duration,
        channel: &Arc<Channel>,
    ) -> Result<Self, TlsError> {
        let config = crate::tls::build_client_config(trust_anchor_pem, &identity)?;
        let not_after = crate::x509::certificate_validity(&identity.client_certificate_pem)
            .ok()
            .map(|validity| validity.not_after);
        let sender = SecureSender::new(config, server_url, timeout)?
            .presenting_until(not_after)
            .over(Arc::clone(channel));
        Ok(Pair {
            identity,
            sender,
            not_after,
        })
    }
}

/// The pair the agent presents, the older one it keeps during a swap, and
/// what the renewal needs (SPEC-025 §Operational §8 to §10).
pub(crate) struct Pairs {
    active: Pair,
    older: Option<Pair>,
    /// A next set is on disk whose renames remain (SPEC-024 Amendment
    /// 2026-11-30, item 3).
    next_on_disk: bool,
    /// Where the identity is written; `None`, and no renewal, when the
    /// configuration names no identity files.
    sets: Option<IdentitySets>,
    schedule: crate::renewal::Schedule,
    trust_anchor_pem: Vec<u8>,
    server_url: String,
    timeout: Duration,
}

impl Pairs {
    pub(crate) fn new(
        active: Pair,
        older: Option<Pair>,
        next_on_disk: bool,
        sets: Option<IdentitySets>,
        trust_anchor_pem: Vec<u8>,
        server_url: String,
        timeout: Duration,
    ) -> Self {
        Pairs {
            active,
            older,
            next_on_disk,
            sets,
            schedule: crate::renewal::Schedule::default(),
            trust_anchor_pem,
            server_url,
            timeout,
        }
    }

    /// A request under the active pair was answered `2xx`: the server has
    /// made its certificate the agent's (SPEC-025 §Operational §3), so the
    /// older pair goes and the next set's renames are taken.
    fn accepted(&mut self) {
        if self.older.take().is_some() {
            tracing::info!("the renewed certificate is in use; the older pair is removed");
        }
        if !self.next_on_disk {
            return;
        }
        let Some(sets) = &self.sets else {
            return;
        };
        match sets.promote() {
            Ok(()) => self.next_on_disk = false,
            Err(e) => tracing::warn!(
                error = %e,
                "the renewed certificate's files could not be renamed; tried again after the next accepted request"
            ),
        }
    }

    /// A TLS alert refused the active certificate, or the server refused it
    /// as superseded (SPEC-025 Amendment 2026-12-09, point 1). With an older
    /// pair, the next set is withdrawn and the older pair presented again
    /// (`true`); without one, the alert is SPEC-003 FR-012's and the refusal
    /// §11's (`false`).
    fn fall_back(&mut self, reason: &str) -> bool {
        let Some(older) = self.older.take() else {
            return false;
        };
        if let Some(sets) = &self.sets {
            if let Err(e) = sets.withdraw() {
                tracing::warn!(error = %e, "the renewed certificate's files could not be deleted");
            }
        }
        self.active = older;
        self.next_on_disk = false;
        tracing::warn!(
            reason = %reason,
            "the renewed certificate was refused; going on with the older one"
        );
        true
    }

    /// Keep a renewal's answer: checked (§10), written as the next set, and
    /// presented through a sender of its own, the active pair kept as the
    /// older one. Anything that fails keeps the active pair, with a line.
    fn keep(&mut self, answer: &[u8], new: &AgentKeypair, channel: &Arc<Channel>) {
        let agent_id = self.active.identity.agent_id.clone();
        let enrolled = match crate::renewal::check_answer(
            answer,
            &agent_id,
            new,
            &self.active.identity.client_certificate_pem,
        ) {
            Ok(enrolled) => enrolled,
            Err(reason) => {
                tracing::warn!(reason = %reason, "certificate renewal answer discarded");
                return;
            }
        };
        let Some(sets) = &self.sets else {
            return;
        };
        if let Err(e) = sets.write_next(&enrolled) {
            tracing::warn!(
                error = %e,
                "the renewed certificate could not be written; the current one is kept"
            );
            return;
        }
        let identity = Identity {
            agent_id,
            keypair: AgentKeypair::from_secret_bytes(&enrolled.secret_seed),
            client_certificate_pem: enrolled.client_certificate_pem.clone(),
        };
        match Pair::new(
            identity,
            &self.trust_anchor_pem,
            &self.server_url,
            self.timeout,
            channel,
        ) {
            Ok(pair) => {
                let not_after = pair.not_after.map(|t| t.to_rfc3339()).unwrap_or_default();
                // SPEC-003 Amendment 2026-12-06, item 1: the pair no longer
                // presented closes its connection.
                self.active.sender.close_kept();
                self.older = Some(std::mem::replace(&mut self.active, pair));
                self.next_on_disk = true;
                tracing::info!(not_after = %not_after, "agent certificate renewed");
            }
            Err(e) => {
                tracing::warn!(error = %e, "the renewed certificate cannot be presented; it is withdrawn");
                if let Err(e) = sets.withdraw() {
                    tracing::warn!(error = %e, "the renewed certificate's files could not be deleted");
                }
            }
        }
    }
}

/// The delivery loop's state.
pub(crate) struct Delivery<'a> {
    pairs: Pairs,
    agent_block: AgentBlock,
    agent_id: String,
    heartbeat: &'a HeartbeatConfig,
    start_time: Instant,
    ring: Option<Arc<EventRing>>,
    paths: DevicePathMap,
    unresolved: UnresolvedPathLog,
    overflow: OverflowWarning,
    sequence: u64,
    channel: Arc<Channel>,
    host: Host,
    power: Arc<Power>,
}

impl<'a> Delivery<'a> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        pairs: Pairs,
        agent_block: AgentBlock,
        heartbeat: &'a HeartbeatConfig,
        start_time: Instant,
        ring: Option<Arc<EventRing>>,
        paths: DevicePathMap,
        channel: Arc<Channel>,
        power: Arc<Power>,
    ) -> Self {
        Self {
            agent_id: pairs.active.identity.agent_id.clone(),
            pairs,
            agent_block,
            heartbeat,
            start_time,
            ring,
            paths,
            unresolved: UnresolvedPathLog::new(),
            overflow: OverflowWarning::new(),
            sequence: 0,
            channel,
            host: Host::system(),
            power,
        }
    }

    /// Run until `shutdown` resolves. Returns the POST still in flight
    /// at that moment, for `finish`; an `Err` only on a fatal TLS or
    /// signing failure.
    pub(crate) async fn run_until<F>(
        &mut self,
        mut shutdown: Pin<&mut F>,
    ) -> Result<Option<Pending>, AgentError>
    where
        F: Future<Output = ()>,
    {
        let interval = Duration::from_secs(self.heartbeat.interval_seconds);
        // Index of the next heartbeat tick: start_time + k · interval.
        let mut next_tick: u32 = 0;
        let mut heartbeat_due = false;
        let mut batch_post_since_tick = false;
        let mut in_flight: Option<Pending> = None;
        let power = Arc::clone(&self.power);
        // Until this loop ends, a suspend's request is made.
        let _attending = power.attend();

        loop {
            let now = Instant::now();
            let tick_at = self.start_time + interval.saturating_mul(next_tick);
            if now >= tick_at {
                if !batch_post_since_tick {
                    heartbeat_due = true;
                }
                batch_post_since_tick = false;
                // Missed ticks collapse into this one (FR-011: the
                // schedule never shifts).
                while self.start_time + interval.saturating_mul(next_tick) <= now {
                    next_tick = next_tick.saturating_add(1);
                }
            }
            if let Some(ring) = &self.ring {
                self.overflow.check(ring, now);
            }

            if in_flight.is_none() {
                let batch_due = self.batch_due();
                // SPEC-037 §Operational §4.
                let report_due = self.channel.report_due();
                let asked = power.is_asked();
                if heartbeat_due || batch_due || report_due || asked {
                    // SPEC-025 §Operational §8: at the start and before each
                    // POST, with no other request in flight; but a suspend's
                    // does not wait for it. A renewal let go is one that timed
                    // out: its attempt is spent and its key discarded.
                    if !asked {
                        tokio::select! {
                            biased;
                            renewed = self.renew_if_due() => renewed?,
                            _ = &mut shutdown => return Ok(None),
                            _ = power.suspending(0) => tracing::warn!(
                                error = "the computer is going to sleep",
                                "certificate renewal failed; tried again in an hour"
                            ),
                        }
                    }
                    let events = self.take_events(Waits::Running);
                    // The buffer alone makes no POST due without events, and
                    // what was ready may have been dropped meanwhile.
                    if heartbeat_due || report_due || asked || !events.is_empty() {
                        // One a report or a suspend alone made due stands for
                        // no tick.
                        if !heartbeat_due && batch_due {
                            batch_post_since_tick = true;
                        }
                        heartbeat_due = false;
                        in_flight = Some(Pending {
                            batch: self.form_batch(events),
                            transient_failures: 0,
                            rejections: 0,
                            backoff_ms: self.heartbeat.backoff_initial_ms,
                            isolations_over: self.channel.isolations_over(),
                        });
                    }
                }
            }

            let Some(pending) = in_flight.as_mut() else {
                let tick_at = self.start_time + interval.saturating_mul(next_tick);
                let wake = tick_at.min(Instant::now() + POLL_INTERVAL);
                tokio::select! {
                    _ = tokio::time::sleep_until(wake.into()) => {}
                    _ = self.channel.report_ready() => {}
                    _ = power.asked() => {}
                    _ = &mut shutdown => return Ok(None),
                }
                continue;
            };

            // An answer that is there is taken, whatever came with it.
            let mark = power.mark();
            let attempt = tokio::select! {
                biased;
                attempt = self.attempt(&pending.batch) => attempt,
                _ = &mut shutdown => return Ok(in_flight),
                // Let go, and sent again by the next turn, which is this
                // suspend's own and is let go by a later one alone.
                _ = power.suspending(mark) => {
                    power.lets_go();
                    continue;
                }
            };
            power.attempt_ended();
            // An end the reading before the body found is one this attempt told
            // of: if it failed, the first wait follows.
            let told = self.channel.isolations_told();
            if told > pending.isolations_over {
                pending.isolations_over = told;
                pending.backoff_ms = self.heartbeat.backoff_initial_ms;
            }

            let retry = match attempt? {
                Attempt::Delivered => false,
                Attempt::Transient(error) => {
                    pending.transient_failures += 1;
                    if pending.batch.events.is_empty()
                        && pending.transient_failures >= self.heartbeat.max_retries
                    {
                        tracing::warn!(
                            sequence_number = pending.batch.sequence,
                            attempts = pending.transient_failures,
                            error = %error,
                            "secure heartbeat failed after retries"
                        );
                        false
                    } else {
                        tracing::warn!(
                            sequence_number = pending.batch.sequence,
                            events_count = pending.batch.events.len(),
                            attempt = pending.transient_failures,
                            backoff_ms = pending.backoff_ms,
                            error = %error,
                            "secure heartbeat retry"
                        );
                        true
                    }
                }
                Attempt::Rejected(status, reason) => {
                    pending.rejections += 1;
                    // SPEC-025 §Operational §11: the reason the body names.
                    match reason {
                        Some(reason) => tracing::warn!(
                            sequence_number = pending.batch.sequence,
                            response_status = status,
                            reason = %reason,
                            attempt = pending.rejections,
                            "signed envelope rejected by server"
                        ),
                        None => tracing::warn!(
                            sequence_number = pending.batch.sequence,
                            response_status = status,
                            attempt = pending.rejections,
                            "signed envelope rejected by server"
                        ),
                    }
                    if pending.rejections >= self.heartbeat.max_retries {
                        self.drop_rejected(&pending.batch, status);
                        false
                    } else {
                        true
                    }
                }
            };

            if !retry {
                in_flight = None;
                continue;
            }
            let backoff = Duration::from_millis(pending.backoff_ms);
            pending.backoff_ms = next_backoff(pending.backoff_ms, self.heartbeat);
            let stopped = tokio::select! {
                _ = tokio::time::sleep(backoff) => false,
                _ = power.suspending(0) => false,
                over = self.channel.isolation_over(pending.isolations_over) => {
                    pending.isolations_over = over;
                    pending.backoff_ms = self.heartbeat.backoff_initial_ms;
                    tracing::info!(
                        sequence_number = pending.batch.sequence,
                        "the host's isolation ended: the request is sent again at once"
                    );
                    false
                }
                _ = &mut shutdown => true,
            };
            if stopped {
                return Ok(in_flight);
            }
        }
    }

    /// The final `going_offline` POST, one attempt (SPEC-017
    /// §Operational §4): the batch in flight, or else the next batch, or
    /// no events. Events left undelivered are counted at `warn`.
    ///
    /// One line before the attempt says what it carries and leaves, so that
    /// a process ended meanwhile (a shutdown of Windows) still has it; one
    /// after a failed attempt says why (SPEC-017 Amendment 2026-12-24).
    ///
    /// With a `deadline` (the service's stop, SPEC-024 §Operational §3)
    /// the attempt's timeout is the request timeout or the time left,
    /// whichever is shorter; an attempt cut short by the deadline is
    /// reported as `expired`. `leaving` is what the body says of the stop,
    /// whatever the computer was doing when it began.
    pub(crate) async fn finish(
        &mut self,
        in_flight: Option<Pending>,
        deadline: Option<tokio::time::Instant>,
        leaving: Leaving,
    ) -> Finished {
        let batch = match in_flight {
            Some(pending) => pending.batch,
            None => {
                let events = self.take_events(Waits::Over);
                self.form_batch(events)
            }
        };
        let request_timeout = Duration::from_secs(self.heartbeat.request_timeout_seconds);
        let (timeout, bounded) = match deadline {
            Some(deadline) => {
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                (left.min(request_timeout), left < request_timeout)
            }
            None => (request_timeout, false),
        };
        tracing::info!(
            sequence_number = batch.sequence,
            events_count = batch.events.len(),
            events_left = self.ring.as_ref().map_or(0, |ring| ring.len()),
            timeout_ms = timeout.as_millis() as u64,
            "final request"
        );
        let started = Instant::now();
        let attempt = self
            .attempt_within(&batch, Post::Final(leaving), timeout)
            .await;
        let delivered = matches!(attempt, Ok(Attempt::Delivered));
        log_final_failure(batch.sequence, started.elapsed(), attempt);
        // SPEC-003 Amendment 2026-12-06, item 3: after the final POST.
        self.pairs.active.sender.close_kept();
        let expired = !delivered
            && bounded
            && deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline);
        let left_in_ring = self.ring.as_ref().map_or(0, |ring| ring.len());
        let undelivered = left_in_ring + if delivered { 0 } else { batch.events.len() };
        if undelivered > 0 {
            tracing::warn!(
                events_undelivered = undelivered,
                "events not delivered before shutdown are lost"
            );
        }
        // SPEC-037 §Operational §7: what the server acknowledged is not
        // reported again by the next start. Within what is left of a deadline.
        let flush = match deadline {
            Some(deadline) => {
                FLUSH_BOUND.min(deadline.saturating_duration_since(tokio::time::Instant::now()))
            }
            None => FLUSH_BOUND,
        };
        self.channel.flush(flush).await;
        Finished {
            undelivered,
            expired,
        }
    }

    /// The events not delivered when a stop gives up before the final
    /// POST: those buffered, and those of the batch in flight.
    pub(crate) fn undelivered(&self, in_flight: Option<&Pending>) -> usize {
        self.ring.as_ref().map_or(0, |ring| ring.len())
            + in_flight.map_or(0, |pending| pending.batch.events.len())
    }

    /// A batch trigger holds, 1024 events buffered or the oldest 5000 ms
    /// old, and the oldest does not wait for its kernel record.
    fn batch_due(&self) -> bool {
        let Some(ring) = &self.ring else {
            return false;
        };
        let due = ring.len() >= MAX_BATCH_EVENTS
            || ring
                .oldest_enqueued_at()
                .is_some_and(|at| ring.now().saturating_duration_since(at) >= MAX_BATCH_LATENCY);
        due && ring.head_is_ready()
    }

    /// Take the ring's oldest events, up to 1024 and 3 MiB and before the
    /// first Launch that waits, each rendered once in its class's shape
    /// (SPEC-019 §Operational §5). The one that would pass the 3 MiB stays at
    /// the head for the next POST; the first is always taken.
    fn take_events(&mut self, waits: Waits) -> Vec<CgesEvent> {
        let Some(ring) = &self.ring else {
            return Vec::new();
        };
        let mut events = Vec::new();
        let mut size = 0;
        while events.len() < MAX_BATCH_EVENTS {
            let Some((at, event)) = ring.take_ready(waits) else {
                break;
            };
            let rendered = render(&event, &self.agent_id, &self.paths);
            size += json_bytes(&rendered);
            if size > MAX_BATCH_BYTES && !events.is_empty() {
                ring.put_back(at, event);
                break;
            }
            if let (RingEvent::Process(event), CgesEvent::Process(rendered)) = (&event, &rendered) {
                self.unresolved
                    .note(&event.image_file_name, &rendered.process.image_file_name);
                if rendered.process.cg_kernel_record_unavailable {
                    ring.count_unjoined();
                }
            }
            events.push(rendered);
        }
        events
    }

    /// A POST of `events`, with the next sequence number.
    fn form_batch(&mut self, events: Vec<CgesEvent>) -> Batch {
        self.sequence += 1;
        Batch {
            sequence: self.sequence,
            events,
        }
    }

    /// Seal and send one attempt at `batch`, `online`: a fresh envelope
    /// (`sent_at`, `uptime_seconds`, `host_state`), nonce and signature
    /// around the same events.
    async fn attempt(&mut self, batch: &Batch) -> Result<Attempt, AgentError> {
        let timeout = Duration::from_secs(self.heartbeat.request_timeout_seconds);
        self.attempt_within(batch, Post::Online, timeout).await
    }

    /// SPEC-025 §Operational §8 and §9: when the presented certificate ends
    /// within 45 days and the last attempt was more than an hour ago, ask for
    /// a certificate for a new key, through the active pair's sender. A
    /// failed attempt keeps the active pair, discards the new key, and is
    /// tried again after an hour; a handshake that refuses the active
    /// certificate is SPEC-003 FR-012's, unless an older pair is kept. While a
    /// swap is incomplete (an older pair kept, or a next set on disk) the
    /// agent does not ask: a renewal's write would delete the next set the
    /// server may have made the agent's (SPEC-024 Amendment 2026-11-30, item
    /// 2).
    async fn renew_if_due(&mut self) -> Result<(), AgentError> {
        let now = Utc::now();
        let Some(not_after) = self.pairs.active.not_after else {
            return Ok(());
        };
        if self.pairs.sets.is_none()
            || self.pairs.older.is_some()
            || self.pairs.next_on_disk
            || !self.pairs.schedule.due(not_after, now)
        {
            return Ok(());
        }
        self.pairs.schedule.attempted(now);
        let new = match AgentKeypair::generate() {
            Ok(new) => new,
            Err(e) => {
                tracing::warn!(error = %e, "certificate renewal failed; tried again in an hour");
                return Ok(());
            }
        };
        // A kept connection closed before the answer: the request is built
        // again for the same new key and sent at once over a new connection
        // (SPEC-003 Amendment 2026-12-06, item 2).
        let mut result = self.send_renewal(&new, now).await;
        if let Some(SendResult::KeptClosed(m)) = &result {
            tracing::debug!(
                error = %m,
                "the kept connection closed before the renewal's answer; sent again over a new one"
            );
            result = self.send_renewal(&new, Utc::now()).await;
        }
        let Some(result) = result else {
            return Ok(());
        };
        match result {
            SendResult::Status(s, body, _) if (200..300).contains(&s) => {
                self.pairs.keep(&body, &new, &self.channel)
            }
            SendResult::Status(s, body, _) => match crate::renewal::error_of(&body) {
                Some(reason) => tracing::warn!(
                    response_status = s,
                    reason = %reason,
                    "certificate renewal refused; tried again in an hour"
                ),
                None => tracing::warn!(
                    response_status = s,
                    "certificate renewal refused; tried again in an hour"
                ),
            },
            SendResult::Transient(m) | SendResult::NoResponse(m) | SendResult::KeptClosed(m) => {
                tracing::warn!(error = %m, "certificate renewal failed; tried again in an hour")
            }
            SendResult::ServerCertFatal(m) => return Err(TlsError::ServerCertUntrusted(m).into()),
            SendResult::CertificateAlert(m) => {
                if !self.pairs.fall_back(&m) {
                    return Err(TlsError::ClientCertRejected(m).into());
                }
            }
        }
        Ok(())
    }

    /// One renewal request for `new`, built at `now` and sent through the
    /// active pair's sender; `None`, with a line, when it cannot be built
    /// (§9: a failed attempt never ends the process, a request that cannot
    /// be built or serialized included).
    async fn send_renewal(&self, new: &AgentKeypair, now: DateTime<Utc>) -> Option<SendResult> {
        let bytes = crate::renewal::request(
            &self.agent_id,
            self.sequence + 1,
            &self.pairs.active.identity.keypair,
            new,
            now,
        )
        .and_then(|request| {
            serde_json::to_vec(&request)
                .map_err(|e| SigningError::Canonical(format!("serialize renewal: {e}")))
        });
        let bytes = match bytes {
            Ok(bytes) => bytes,
            Err(e) => {
                tracing::warn!(error = %e, "certificate renewal failed; tried again in an hour");
                return None;
            }
        };
        let send = self
            .pairs
            .active
            .sender
            .send(crate::renewal::RENEW_PATH, &bytes);
        Some(match tokio::time::timeout(self.pairs.timeout, send).await {
            Ok(result) => result,
            Err(_) => SendResult::Transient("request timed out".to_string()),
        })
    }

    /// [`Self::attempt`], timed out after `timeout`. A kept connection closed
    /// before any byte of the answer sends the POST again at once over a new
    /// connection, as a new envelope, within what is left of `timeout`, so
    /// that a stop's deadline holds; it counts toward neither the backoff nor
    /// `max_retries` (SPEC-003 Amendment 2026-12-06, item 2).
    async fn attempt_within(
        &mut self,
        batch: &Batch,
        post: Post,
        timeout: Duration,
    ) -> Result<Attempt, AgentError> {
        let deadline = tokio::time::Instant::now() + timeout;
        // SPEC-037 §Operational §7: before each POST, which filters are there.
        self.channel.observe(OBSERVE_BOUND.min(timeout)).await;
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let mut sent = self.send_batch(batch, post, left).await?;
        if let SendResult::KeptClosed(m) = &sent.result {
            tracing::debug!(
                sequence_number = batch.sequence,
                error = %m,
                "the kept connection closed before the answer; sent again over a new one"
            );
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            sent = self.send_batch(batch, post, left).await?;
        }
        let Sent {
            result,
            sent_at,
            size,
            results,
        } = sent;
        if let SendResult::Status(s, body, _) = &result {
            if (200..300).contains(s) {
                self.channel.acknowledged(&results);
            }
            // SPEC-037 §Operational §4: orders come in an answer of any
            // status, but the final request's are not taken.
            if post == Post::Online {
                self.channel.offer(body);
            }
        }
        Ok(match result {
            SendResult::Status(s, _, connection) if (200..300).contains(&s) => {
                self.pairs.accepted();
                tracing::info!(
                    sequence_number = batch.sequence,
                    status = ?post.status(),
                    sent_at = %sent_at,
                    events_count = batch.events.len(),
                    body_size_bytes = size,
                    response_status = s,
                    connection = connection.as_str(),
                    "signed heartbeat sent"
                );
                Attempt::Delivered
            }
            SendResult::Status(s, _, _) if (500..600).contains(&s) => {
                Attempt::Transient(format!("server status {s}"))
            }
            // SPEC-025 Amendment 2026-12-09, point 1: under a renewed pair
            // while the older one is kept, a refusal as superseded goes back
            // to the older pair, as an alert does, and the batch is tried
            // again under it, a transient failure; any other refusal, and
            // this one with one pair, is §11's.
            SendResult::Status(s, body, _) => {
                let reason = crate::renewal::error_of(&body);
                if s == 403
                    && reason.as_deref() == Some(SUPERSEDED)
                    && self.pairs.fall_back("403 agent_superseded")
                {
                    Attempt::Transient(format!(
                        "server status {s} {SUPERSEDED} under the renewed certificate"
                    ))
                } else {
                    Attempt::Rejected(s, reason)
                }
            }
            // A second KeptClosed cannot follow the first, which left the
            // sender no connection to keep.
            SendResult::Transient(m) | SendResult::KeptClosed(m) => Attempt::Transient(m),
            SendResult::ServerCertFatal(m) => return Err(TlsError::ServerCertUntrusted(m).into()),
            // SPEC-025 §Operational §10: under a renewed pair while the older
            // one is kept, an alert goes back to the older pair and any other
            // failure but the refusal above is tried again under the new one;
            // with one pair, both are SPEC-003 FR-012's exit 7.
            SendResult::CertificateAlert(m) => {
                if self.pairs.fall_back(&m) {
                    Attempt::Transient(m)
                } else {
                    return Err(TlsError::ClientCertRejected(m).into());
                }
            }
            SendResult::NoResponse(m) => {
                if self.pairs.older.is_some() {
                    Attempt::Transient(m)
                } else {
                    return Err(TlsError::ClientCertRejected(m).into());
                }
            }
        })
    }

    /// One send of `batch` as a new envelope, with a fresh `nonce`, `sent_at`
    /// and signature (SPEC-017 §Operational §3), the response channel's state
    /// and reports and the computer's state as they are now, timed out after
    /// `timeout`.
    async fn send_batch(
        &self,
        batch: &Batch,
        post: Post,
        timeout: Duration,
    ) -> Result<Sent, AgentError> {
        let mut inner = build_envelope(
            &self.agent_block,
            batch.sequence,
            self.start_time,
            Utc::now(),
            post.status(),
        );
        let leaving = match post {
            Post::Online => self.power.leaving(),
            Post::Final(leaving) => Some(leaving),
        };
        inner.host_state = self.host.state(leaving);
        inner.events = batch.events.clone();
        let (state, results) = self.channel.body();
        inner.command_state = self.channel.is_present().then_some(state);
        inner.command_results.clone_from(&results);
        let sent_at = inner.sent_at.clone();
        let outer = crate::signing::seal_envelope(
            inner,
            &self.agent_id,
            &self.pairs.active.identity.keypair,
            &sent_at,
        )?;
        let bytes = serde_json::to_vec(&outer)
            .map_err(|e| SigningError::Canonical(format!("serialize outer envelope: {e}")))?;

        let send = self.pairs.active.sender.send(HEARTBEAT_PATH, &bytes);
        let result = match tokio::time::timeout(timeout, send).await {
            Ok(result) => result,
            Err(_) => SendResult::Transient("request timed out".to_string()),
        };
        Ok(Sent {
            result,
            sent_at,
            size: bytes.len(),
            results,
        })
    }

    /// Drop a batch after its last allowed rejection: its events join
    /// the dropped total and one `error` line records it.
    fn drop_rejected(&self, batch: &Batch, status: u16) {
        let count = batch.events.len();
        if let Some(ring) = &self.ring {
            ring.add_dropped(count as u64);
        }
        tracing::error!(
            sequence_number = batch.sequence,
            response_status = status,
            events_dropped = count,
            attempts = self.heartbeat.max_retries,
            "batch dropped after repeated rejections"
        );
    }
}

/// Render one captured event as the agent sends it. Path translation and the
/// replacement of secrets apply to process events only.
fn render(event: &RingEvent, agent_id: &str, paths: &DevicePathMap) -> CgesEvent {
    match event {
        RingEvent::Process(event) => {
            CgesEvent::Process(render_process_activity(event, agent_id, paths))
        }
        RingEvent::Network(event) => CgesEvent::Network(render_network_activity(event, agent_id)),
        RingEvent::Logon(event) => CgesEvent::Authentication(render_authentication(event)),
        #[cfg(target_os = "linux")]
        RingEvent::LinuxLogon { event_id, logon } => {
            CgesEvent::LinuxLogon(crate::cges::render_linux_logon(event_id, logon))
        }
    }
}

/// The length of an element's JSON.
fn json_bytes(event: &CgesEvent) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    // Members that are text and numbers always serialize; one that did not
    // would fail the envelope's own serialization.
    let _ = serde_json::to_writer(&mut count, event);
    count.0
}

/// Why the final request was not delivered, at `warn`: the server's answer,
/// with the reason its body names, or the failure. Nothing for a delivered
/// one, which has its own line.
fn log_final_failure(sequence: u64, elapsed: Duration, attempt: Result<Attempt, AgentError>) {
    let elapsed_ms = elapsed.as_millis() as u64;
    let error = match attempt {
        Ok(Attempt::Delivered) => return,
        Ok(Attempt::Rejected(status, Some(reason))) => {
            tracing::warn!(
                sequence_number = sequence,
                elapsed_ms,
                response_status = status,
                reason = %reason,
                "final request not delivered"
            );
            return;
        }
        Ok(Attempt::Rejected(status, None)) => {
            tracing::warn!(
                sequence_number = sequence,
                elapsed_ms,
                response_status = status,
                "final request not delivered"
            );
            return;
        }
        Ok(Attempt::Transient(error)) => error,
        Err(error) => error.to_string(),
    };
    tracing::warn!(
        sequence_number = sequence,
        elapsed_ms,
        error = %error,
        "final request not delivered"
    );
}

/// SPEC-001 FR-007 backoff: × `backoff_factor`, capped at
/// `backoff_max_ms`.
fn next_backoff(current_ms: u64, heartbeat: &HeartbeatConfig) -> u64 {
    (((current_ms as f64) * heartbeat.backoff_factor) as u64).min(heartbeat.backoff_max_ms)
}
