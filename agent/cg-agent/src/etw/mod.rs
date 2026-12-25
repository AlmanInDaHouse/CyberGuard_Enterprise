//! ETW capture path — Windows Kernel-Process and Kernel-Network events, and
//! the kernel's own process events, which give a Launch its command line and
//! its user (SPEC-021).
//!
//! Submodule organization:
//! - `types`: in-memory captured-event shapes (process, network, and the
//!   ring's `RingEvent` of both) + activity discriminants + the
//!   session-start error.
//! - `dispatch`: the dispatch-callback logic, platform-independent.
//! - `join`: the table that joins a Launch to its kernel record, and the
//!   slot the record goes in.
//! - `sid`: a SID's string form from a kernel record's bytes (pure).
//! - `network`: decoding of a Kernel-Network connection record (pure).
//! - `ring`: bounded ring buffer with FIFO-drop + monotonic drop counter,
//!   and the throttled overflow warning.
//! - `uid`: `process.uid` recipe formatter per ADR-0011 §6.
//! - `cache`: `CreatedTimeCache` for Terminate retention.
//! - `pump`: a session's thread, and the stop of both in order.
//! - `periodic`: a thread that does a step at an interval.
//! - `session` (Windows-only): the two ETW sessions + dispatch callbacks.
//! - `session_stub` (non-Windows): no capture backend.
//! - `events_lost_impl`: side-channel helpers (events_lost, stop by name).
//! - `hygiene`: the 60 s cache sweep, `events_lost` poll, and discard and
//!   join checks.
//!
//! Module-level public surface is the union of submodule re-exports below.

mod cache;
mod dispatch;
mod events_lost_impl;
mod hygiene;
mod join;
mod network;
mod periodic;
mod pump;
mod ring;
mod sid;
mod types;
mod uid;

#[cfg(target_os = "windows")]
mod session;
#[cfg(not(target_os = "windows"))]
mod session_stub;

#[cfg(target_os = "windows")]
pub use session::EtwSession;
#[cfg(not(target_os = "windows"))]
pub use session_stub::EtwSession;

/// The name of the agent's first ETW session, Kernel-Process and
/// Kernel-Network. One constant (ADR-0008 §Compliance): ferrisetw's
/// `named(...)` and the side-channel helpers both use it.
pub const SESSION_NAME: &str = "CGAgent-KernelProcess";

/// The name of the second, the kernel's process events (SPEC-021
/// §Operational §1), on the same terms.
pub const KERNEL_TRACE_SESSION_NAME: &str = "CGAgent-KernelTrace";

/// Both, in the order they open and stop.
pub const SESSION_NAMES: [&str; 2] = [SESSION_NAME, KERNEL_TRACE_SESSION_NAME];

pub use cache::{CachedLaunch, CreatedTimeCache};
pub use dispatch::{
    dispatch_network_record, dispatch_record, filetime_to_unix_nanos, DiscardSample,
    NetworkDiscards, RawNetworkRecord, RawProcessRecord,
};
pub use events_lost_impl::{events_lost, stop_zombie, StopOutcome};
#[cfg(target_os = "windows")]
pub use hygiene::process_is_alive;
pub use hygiene::{
    DiscardMonitor, EventsLostMonitor, JoinMonitor, LostObservation, HYGIENE_INTERVAL,
};
pub use join::{Clock, JoinTable, KernelRecord, LaunchSlot, JOIN_BOUND, JOIN_CAPACITY};
pub use network::{
    connection_direction, decode_connection, decode_pid, DecodedConnection, CONNECTION_EVENT_IDS,
    TCP_ACCEPT_V4, TCP_ACCEPT_V6, TCP_CONNECT_V4, TCP_CONNECT_V6,
};
pub use periodic::PeriodicThread;
pub use pump::{stop_in_order, Pump, PUMP_JOIN_TIMEOUT};
pub use ring::{EventRing, OverflowWarning, Waits};
pub use sid::sid_of_token_user;
pub(crate) use types::win32_message;
pub use types::{
    win32_from_os_error, ActivityId, CaptureOpenError, CapturedEvent, Direction, NetworkEvent,
    OpenError, RingEvent, StartMode,
};
pub use uid::format_process_uid;
