//! Windows-only ETW capture: the agent's two sessions.
//!
//! The first, `CGAgent-KernelProcess`, opens the
//! Microsoft-Windows-Kernel-Process provider via ferrisetw and dispatches
//! Launch + Terminate events to the dispatch callback, which parses the
//! EventRecord and hands the fields to `dispatch_record` (timestamp, UUIDv7
//! event_id, cache insert or consult-and-purge, enqueue to the EventRing, a
//! Launch into the join table).
//!
//! The same session enables Microsoft-Windows-Kernel-Network (SPEC-019
//! §Operational §1) with a filter by event id for the TCP connections
//! opened (12, 15, 28, 31); its callback reads the raw bytes of the
//! connection's properties and hands them to `dispatch_network_record`
//! (decode, exclusion of the agent's own PID, cache lookup, enqueue).
//! Records the callback cannot use are counted in `NetworkDiscards`.
//!
//! The second, `CGAgent-KernelTrace` (SPEC-021 §Operational §1), reads the
//! kernel's own process events, which carry a process's command line and its
//! user's SID and no path. Its callback keeps the process starts alone, and
//! hands each to the join table (`join.rs`), which gives it to its Launch.
//!
//! Per ADR-0009 §Decision part 1, as its Amendment 2026-10-13 has it: the
//! dispatch path is constrained to parse, join and enqueue; no I/O, no
//! synchronization of its own beyond the ring's Mutex + AtomicU64, the
//! cache's Mutex<HashMap> and the table's Mutex<VecDeque>, one at a time.
//! ferrisetw's schema and parser caches and the uuid crate's v7 generator
//! lock internally, on every provider's path alike (SPEC-019 Amendment
//! 2026-10-10). The ring drain (POST loop) runs on the agent's async task.
//!
//! Threading (SPEC-017 §Operational §1 and §4): `open` spawns one
//! dedicated pump thread per session, which runs `trace.start()` and then
//! `process_from_handle()` (the pattern ferrisetw documents as its most
//! powerful option). `open` blocks until that thread reports the start
//! result, so a failed start (missing privilege, or any other Win32
//! error) reaches the caller with its code, after the session it may have
//! left behind is stopped by name, and the first session too when it is the
//! second that failed. The trace object stays on its pump thread; `stop`
//! (or `Drop`) ends the session by name through the side-channel helper,
//! which makes `process_from_handle` return, and then waits for the pump
//! thread (`pump.rs`). Two more threads run the hygiene work every 60 s
//! (`hygiene.rs`) and the join table's purge.

use ferrisetw::native::EvntraceNativeError;
use ferrisetw::parser::Parser;
use ferrisetw::provider::{kernel_providers, EventFilter, Provider};
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{KernelTrace, RealTimeTraceTrait, TraceBuilder, TraceError, UserTrace};
use ferrisetw::EventRecord;
use std::sync::mpsc;
use std::sync::Arc;

use super::cache::CreatedTimeCache;
use super::dispatch::{
    dispatch_network_record, dispatch_record, DiscardSample, NetworkDiscards, RawNetworkRecord,
    RawProcessRecord,
};
use super::events_lost_impl::{stop_zombie, StopOutcome};
use super::join::{JoinTable, KernelRecord};
use super::network::{connection_direction, CONNECTION_EVENT_IDS};
use super::periodic::PeriodicThread;
use super::pump::{stop_in_order, Pump};
use super::ring::EventRing;
use super::sid::sid_of_token_user;
use super::types::{win32_from_os_error, ActivityId, CaptureOpenError, OpenError, StartMode};
use super::{hygiene, KERNEL_TRACE_SESSION_NAME, SESSION_NAME, SESSION_NAMES};

const KERNEL_PROCESS_GUID: &str = "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716";

/// `WINEVENT_KEYWORD_PROCESS` — Microsoft-Windows-Kernel-Process keyword for
/// ProcessStart (event_id 1) + ProcessStop (event_id 2). Per provider
/// manifest (`wevtutil get-publisher Microsoft-Windows-Kernel-Process`).
///
/// Passed as `MatchAnyKeyword` to `EnableTraceEx2` via ferrisetw's
/// `Provider::by_guid().any()`. Explicit subscription avoids the ambiguous
/// `MatchAnyKeyword=0` semantics which do not reliably deliver
/// ProcessStart/ProcessStop events across Windows builds.
const WINEVENT_KEYWORD_PROCESS: u64 = 0x10;

/// Microsoft-Windows-Kernel-Network (SPEC-019 §Operational §1).
const KERNEL_NETWORK_GUID: &str = "7dd42a49-5329-4832-8dfd-43d979153a88";

/// `KERNEL_NETWORK_KEYWORD_IPV4` (0x10) | `KERNEL_NETWORK_KEYWORD_IPV6`
/// (0x20), per the provider's metadata.
const KERNEL_NETWORK_KEYWORDS: u64 = 0x10 | 0x20;

/// `EVENT_TRACE_TYPE_START`: a process start, among the kernel's process
/// events. The others are ends, the rundown of the processes that already
/// run, and counters.
const PROCESS_START_OPCODE: u8 = 1;

/// The agent's ETW capture: its two sessions, open.
///
/// Owns the dispatch-side handles on the shared EventRing,
/// CreatedTimeCache and join table, the count of discarded network records,
/// the pump thread of each session, and the threads beside them (hygiene,
/// and the join table's purge).
pub struct EtwSession {
    pub ring: Arc<EventRing>,
    pub cache: Arc<CreatedTimeCache>,
    join: Arc<JoinTable>,
    discards: Arc<NetworkDiscards>,
    /// In the order they stop, as `helpers` are.
    pumps: Vec<Pump>,
    helpers: Vec<PeriodicThread>,
}

impl EtwSession {
    /// Open the capture, reporting the connections of every process (no PID
    /// excluded).
    ///
    /// `mode` says whether the caller holds the per-host instance lock
    /// (SPEC-024 §1): with it the start reclaims a zombie session of either
    /// of the agent's names; without it the start never reclaims (ADR-0008
    /// Amendment 2026-11-02).
    ///
    /// Returns only when both sessions have started (`Ok`) or one's start
    /// has failed (`Err`, with the Win32 code), and then no session the
    /// agent created is left. On success the pump threads deliver events to
    /// the dispatch callbacks until `stop`.
    pub fn open(ring_capacity: usize, mode: StartMode) -> Result<Self, CaptureOpenError> {
        Self::start(ring_capacity, None, mode)
    }

    /// Open the capture, discarding the network records of
    /// `excluded_pid` — the agent passes its own process id (SPEC-019
    /// §Operational §4, ADR-0018 §8). `mode` as in [`open`](Self::open).
    pub fn open_excluding(
        ring_capacity: usize,
        excluded_pid: u32,
        mode: StartMode,
    ) -> Result<Self, CaptureOpenError> {
        Self::start(ring_capacity, Some(excluded_pid), mode)
    }

    /// A capture over `ring` whose sessions are `pumps`, a test's stand-ins,
    /// stopped as real ones are.
    pub fn stand_in(ring: Arc<EventRing>, pumps: Vec<Pump>) -> Self {
        let mut capture = Self::closed(ring);
        capture.pumps = pumps;
        capture
    }

    /// The number of network records discarded so far: an event id
    /// outside 12, 15, 28 and 31, or fields that could not be decoded
    /// (SPEC-019 §Operational §1 and §2).
    pub fn network_records_discarded(&self) -> u64 {
        self.discards.total()
    }

    /// The first discarded network record, if any: its event id and the
    /// byte length of each property read.
    pub fn first_network_discard(&self) -> Option<DiscardSample> {
        self.discards.first()
    }

    /// The capture before any session opens.
    fn closed(ring: Arc<EventRing>) -> Self {
        Self {
            ring,
            cache: Arc::new(CreatedTimeCache::new()),
            join: Arc::new(JoinTable::new()),
            discards: Arc::new(NetworkDiscards::new()),
            pumps: Vec::new(),
            helpers: Vec::new(),
        }
    }

    fn start(
        ring_capacity: usize,
        excluded_pid: Option<u32>,
        mode: StartMode,
    ) -> Result<Self, CaptureOpenError> {
        tracing::info!(target: "cg_agent::etw", ?mode, "EtwSession::open invoked");

        // Reclaim any zombie ETW session with our names left by a prior
        // crash or force-kill — only a start that holds the instance lock
        // does so (ADR-0008 Amendment 2026-11-02). A start without the lock
        // never stops a session it did not create. ferrisetw 1.2 lacks
        // stop_if_exist; same side-channel pattern as events_lost (Phase 0
        // spike validated).
        if mode == StartMode::Locked {
            SESSION_NAMES.into_iter().for_each(reclaim);
        }

        let mut capture = Self::closed(Arc::new(EventRing::new(ring_capacity)));
        capture
            .open_process_session(excluded_pid, mode)
            .map_err(CaptureOpenError::Process)?;
        if let Err(cause) = capture.open_kernel_trace(mode) {
            capture.stop();
            return Err(CaptureOpenError::KernelTrace(cause));
        }
        match hygiene::spawn(
            Arc::clone(&capture.cache),
            Arc::clone(&capture.discards),
            Arc::clone(&capture.join),
            Arc::clone(&capture.ring),
        ) {
            Ok(thread) => capture.helpers.insert(0, thread),
            Err(e) => tracing::warn!(
                target: "cg_agent::etw",
                error = %e,
                "could not spawn the hygiene thread; no cache sweep or events_lost poll",
            ),
        }
        Ok(capture)
    }

    /// Open `CGAgent-KernelProcess`: Kernel-Process and Kernel-Network.
    fn open_process_session(
        &mut self,
        excluded_pid: Option<u32>,
        mode: StartMode,
    ) -> Result<(), OpenError> {
        let ring = Arc::clone(&self.ring);
        let cache = Arc::clone(&self.cache);
        let join = Arc::clone(&self.join);
        let provider = Provider::by_guid(KERNEL_PROCESS_GUID)
            .any(WINEVENT_KEYWORD_PROCESS)
            .add_callback(
                move |record: &EventRecord, schema_locator: &SchemaLocator| {
                    dispatch_callback(record, schema_locator, &ring, &cache, &join);
                },
            )
            .build();

        let ring = Arc::clone(&self.ring);
        let cache = Arc::clone(&self.cache);
        let discards = Arc::clone(&self.discards);
        let network_provider = Provider::by_guid(KERNEL_NETWORK_GUID)
            .any(KERNEL_NETWORK_KEYWORDS)
            .add_filter(EventFilter::ByEventIds(CONNECTION_EVENT_IDS.to_vec()))
            .add_callback(
                move |record: &EventRecord, schema_locator: &SchemaLocator| {
                    network_callback(
                        record,
                        schema_locator,
                        excluded_pid,
                        &ring,
                        &cache,
                        &discards,
                    );
                },
            )
            .build();

        let trace = UserTrace::new()
            .named(String::from(SESSION_NAME))
            .enable(provider)
            .enable(network_provider);
        self.pumps.push(open_pump(SESSION_NAME, trace, mode)?);
        tracing::info!(
            target: "cg_agent::etw",
            session_name = SESSION_NAME,
            provider_guid = KERNEL_PROCESS_GUID,
            network_provider_guid = KERNEL_NETWORK_GUID,
            excluded_pid,
            "ETW session opened",
        );
        Ok(())
    }

    /// Open `CGAgent-KernelTrace`, the kernel's process events, after the
    /// thread that keeps the join table's bound: without it no bound holds,
    /// so its failure is the session's (SPEC-021 §Operational §2).
    fn open_kernel_trace(&mut self, mode: StartMode) -> Result<(), OpenError> {
        let purge = self
            .join
            .keep_bound()
            .map_err(|e| not_spawned("the join table's purge", &e))?;
        self.helpers.push(purge);

        let join = Arc::clone(&self.join);
        let provider = Provider::kernel(&kernel_providers::PROCESS_PROVIDER)
            .add_callback(
                move |record: &EventRecord, schema_locator: &SchemaLocator| {
                    kernel_callback(record, schema_locator, &join);
                },
            )
            .build();
        let trace = KernelTrace::new()
            .named(String::from(KERNEL_TRACE_SESSION_NAME))
            .enable(provider);
        self.pumps
            .push(open_pump(KERNEL_TRACE_SESSION_NAME, trace, mode)?);
        tracing::info!(
            target: "cg_agent::etw",
            session_name = KERNEL_TRACE_SESSION_NAME,
            "ETW session opened",
        );
        Ok(())
    }

    /// Stop the threads beside the sessions, then the sessions in the order
    /// they opened, each with its pump thread (SPEC-017 §Operational §4):
    /// the second last, so that the last Launches still find their records
    /// (SPEC-021 §Operational §1). Idempotent; also run by `Drop`.
    pub fn stop(&mut self) {
        self.helpers.drain(..).for_each(PeriodicThread::stop);
        stop_in_order(self.pumps.drain(..));
        self.join.clear();
    }
}

impl Drop for EtwSession {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Start `trace`, the session `session_name`, on a pump thread of its own,
/// and wait for the start's result.
fn open_pump<T>(
    session_name: &'static str,
    trace: TraceBuilder<T>,
    mode: StartMode,
) -> Result<Pump, OpenError>
where
    T: RealTimeTraceTrait + Send + 'static,
{
    // The pump thread reports the start result once, then blocks in
    // process_from_handle until the session is stopped.
    let (started_tx, started_rx) = mpsc::channel::<Result<(), OpenError>>();
    let thread = std::thread::Builder::new()
        .name("cg-etw-pump".to_string())
        .spawn(move || {
            let (trace_session, handle) = match trace.start() {
                Ok(started) => started,
                Err(e) => {
                    let _ = started_tx.send(Err(open_error(&e)));
                    return;
                }
            };
            let _ = started_tx.send(Ok(()));
            match T::process_from_handle(handle) {
                Ok(()) => {
                    tracing::info!(
                        target: "cg_agent::etw",
                        session_name,
                        "process_from_handle returned Ok (session stopped)",
                    );
                }
                Err(e) => {
                    tracing::error!(
                        target: "cg_agent::etw",
                        session_name,
                        error = ?e,
                        "process_from_handle returned Err",
                    );
                }
            }
            // The trace's Drop stops (already stopped) and closes the
            // trace handle.
            drop(trace_session);
        })
        .map_err(|e| not_spawned("the ETW pump", &e))?;

    let raw = match started_rx.recv() {
        Ok(Ok(())) => {
            return Ok(Pump::new(session_name, thread, move || {
                stop_zombie(session_name)
            }))
        }
        Ok(Err(raw)) => raw,
        Err(_) => OpenError::Failed {
            code: 0,
            message: "the ETW pump thread ended before reporting the session start".to_string(),
        },
    };
    let _ = thread.join();
    // The raw error decides the stop; the lock mode then finalizes its
    // classification (ADR-0008 / ADR-0010 Amendments 2026-11-02).
    if raw.must_stop_after_failed_start(mode) {
        stop_after_failed_start(session_name);
    }
    Err(raw.with_lock_mode(mode))
}

/// A thread of the capture's that could not start: no Win32 code of a
/// session's.
fn not_spawned(what: &str, error: &std::io::Error) -> OpenError {
    OpenError::Failed {
        code: 0,
        message: format!("could not spawn {what} thread: {error}"),
    }
}

/// Stop a session of `session_name` that an earlier run left.
fn reclaim(session_name: &str) {
    match stop_zombie(session_name) {
        Ok(StopOutcome::Stopped) => {
            tracing::warn!(
                target: "cg_agent::etw",
                session_name,
                "reclaimed zombie ETW session (pre-existing session stopped)",
            );
        }
        Ok(StopOutcome::NotFound) => {
            tracing::debug!(
                target: "cg_agent::etw",
                session_name,
                "no pre-existing ETW session (clean state)",
            );
        }
        Err(rc) => {
            tracing::warn!(
                target: "cg_agent::etw",
                session_name,
                win32_status = rc,
                "zombie reclaim ControlTraceW(STOP) failed; continuing (session open may fail with AlreadyExist)",
            );
        }
    }
}

/// Stop the session of `session_name` after a failed start (SPEC-017
/// Amendment 2026-10-13). ferrisetw 1.2 returns a failed `EnableTraceEx2`,
/// or a failed `OpenTraceW`, without stopping the session `StartTraceW`
/// created; unelevated, the first is the privilege failure. A start refused
/// before the session existed leaves nothing to stop (4201).
fn stop_after_failed_start(session_name: &str) {
    match stop_zombie(session_name) {
        Ok(StopOutcome::Stopped) => {
            tracing::info!(
                target: "cg_agent::etw",
                session_name,
                "stopped the ETW session the failed start left behind",
            );
        }
        Ok(StopOutcome::NotFound) => {}
        Err(rc) => {
            tracing::warn!(
                target: "cg_agent::etw",
                session_name,
                win32_status = rc,
                "ControlTraceW(STOP) after the failed start failed",
            );
        }
    }
}

/// Map a ferrisetw start error to the agent's `OpenError`, recovering
/// the Win32 code (ferrisetw carries it as an `HRESULT_FROM_WIN32`).
fn open_error(err: &TraceError) -> OpenError {
    match err {
        TraceError::EtwNativeError(EvntraceNativeError::IoError(io)) => match io.raw_os_error() {
            Some(raw) => OpenError::from_win32(win32_from_os_error(raw)),
            None => OpenError::Failed {
                code: 0,
                message: io.to_string(),
            },
        },
        // ERROR_ALREADY_EXISTS (183): a session of our name survived the
        // startup reclaim.
        TraceError::EtwNativeError(EvntraceNativeError::AlreadyExist) => OpenError::from_win32(183),
        // ERROR_INVALID_HANDLE (6).
        TraceError::EtwNativeError(EvntraceNativeError::InvalidHandle) => OpenError::from_win32(6),
        TraceError::InvalidTraceName => OpenError::Failed {
            code: 0,
            message: "invalid ETW session name".to_string(),
        },
    }
}

fn dispatch_callback(
    record: &EventRecord,
    schema_locator: &SchemaLocator,
    ring: &EventRing,
    cache: &CreatedTimeCache,
    join: &JoinTable,
) {
    let activity_id = match record.event_id() {
        1 => ActivityId::Launch,
        2 => ActivityId::Terminate,
        _ => return,
    };

    let schema = match schema_locator.event_schema(record) {
        Ok(s) => s,
        Err(_) => return,
    };

    let parser = Parser::create(record, &schema);

    let raw = RawProcessRecord {
        activity_id,
        pid: parser.try_parse("ProcessID").unwrap_or(0),
        parent_pid: parser.try_parse("ParentProcessID").unwrap_or(0),
        // Property name is "ImageName" per the Kernel-Process provider manifest (v0–v4).
        image_file_name: parser.try_parse("ImageName").unwrap_or_default(),
        filetime_100ns: record.raw_timestamp(),
        create_time_100ns: match activity_id {
            // A FILETIME, in every version of the event (v0-v4), read as the
            // 64 bits it is: ferrisetw 1.2's own `FileTime` loses its low half
            // when it is converted.
            ActivityId::Launch => parser.try_parse("CreateTime").ok(),
            ActivityId::Terminate => None,
        },
        exit_status: match activity_id {
            // Property name is "ExitCode" per the Kernel-Process provider manifest (v0–v2).
            ActivityId::Terminate => parser.try_parse("ExitCode").ok(),
            ActivityId::Launch => None,
        },
    };

    dispatch_record(raw, cache, join, ring);
}

/// The kernel's process events: its starts go to the join table, and every
/// other record is left at once. A start that cannot be read is one more
/// record without its Launch, which then goes as unknown.
fn kernel_callback(record: &EventRecord, schema_locator: &SchemaLocator, join: &JoinTable) {
    if record.opcode() != PROCESS_START_OPCODE {
        return;
    }
    match read_kernel_record(record, schema_locator) {
        Some(record) => join.kernel_record(record),
        None => join.count_dropped(),
    }
}

/// The fields of a process start (SPEC-021 §Operational §2). Its SID is empty
/// when the record has none; without its PID or its command line it is none.
fn read_kernel_record(
    record: &EventRecord,
    schema_locator: &SchemaLocator,
) -> Option<KernelRecord> {
    let schema = schema_locator.event_schema(record).ok()?;
    let parser = Parser::create(record, &schema);
    // Read as bytes: ferrisetw 1.2 knows no type for a classic event's SID.
    let user: Vec<u8> = parser.try_parse("UserSID").unwrap_or_default();
    Some(KernelRecord {
        pid: parser.try_parse("ProcessId").ok()?,
        filetime_100ns: record.raw_timestamp(),
        command_line: parser.try_parse("CommandLine").ok()?,
        user_sid: sid_of_token_user(&user).unwrap_or_default(),
    })
}

/// The Kernel-Network callback. The event id is checked here too (the
/// filter by id is asked of ETW, not assumed): a record of another id, or
/// one without a schema, is counted as discarded. Otherwise the raw bytes
/// of the five properties go to `dispatch_network_record`.
fn network_callback(
    record: &EventRecord,
    schema_locator: &SchemaLocator,
    excluded_pid: Option<u32>,
    ring: &EventRing,
    cache: &CreatedTimeCache,
    discards: &NetworkDiscards,
) {
    let event_id = record.event_id();
    if connection_direction(event_id).is_none() {
        discards.record(event_id, [0; 5]);
        return;
    }
    let Ok(schema) = schema_locator.event_schema(record) else {
        discards.record(event_id, [0; 5]);
        return;
    };
    let parser = Parser::create(record, &schema);
    // Each property's bytes exactly as the payload carries them; empty when
    // the property cannot be read, which the decoding then refuses.
    let field = |name: &str| parser.try_parse::<Vec<u8>>(name).unwrap_or_default();
    let raw = RawNetworkRecord {
        event_id,
        pid: field("PID"),
        saddr: field("saddr"),
        daddr: field("daddr"),
        sport: field("sport"),
        dport: field("dport"),
        filetime_100ns: record.raw_timestamp(),
    };
    dispatch_network_record(raw, excluded_pid, cache, ring, discards);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::etw::events_lost;

    /// SPEC-021 cmdline_ac_008, for the second session's own start, which an
    /// unelevated capture never reaches: it fails for privilege and leaves no
    /// session. Elevated, it opens, and the stop leaves none.
    #[test]
    fn cmdline_ac_008_the_second_sessions_start_leaves_no_session() {
        let mut capture = EtwSession::closed(Arc::new(EventRing::new(1)));
        let opened = capture.open_kernel_trace(StartMode::Unlocked);
        let running = events_lost(KERNEL_TRACE_SESSION_NAME);
        capture.stop();
        match opened {
            Ok(()) => assert!(running.is_ok(), "{running:?}"),
            Err(cause) => {
                assert!(cause.is_privilege(), "{cause:?}");
                assert_eq!(running, Err(4201));
            }
        }
        // ERROR_WMI_INSTANCE_NOT_FOUND.
        assert_eq!(events_lost(KERNEL_TRACE_SESSION_NAME), Err(4201));
    }
}
