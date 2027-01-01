//! In-memory captured-event shapes + activity discriminants + raw ETW
//! open-error variants.
//!
//! `CapturedEvent` is the post-capture pre-emission representation of a
//! Kernel-Process Launch or Terminate event, a Launch with the slot its
//! kernel record goes in (`join.rs`); `NetworkEvent` is that of a
//! Kernel-Network TCP connection opened (SPEC-019). Both are produced by
//! the dispatch logic (`dispatch.rs`, fed by session.rs on Windows),
//! traverse the bounded ring buffer (ring.rs) as a `RingEvent`, and are
//! rendered to CGES JSON once, when their batch is formed (cges/emit.rs).
//!
//! The structs are `Clone` because the ring buffer's snapshot_events
//! accessor (test API) needs to return owned copies.

use std::net::SocketAddr;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use super::join::LaunchSlot;

/// Discriminator between Launch (activity_id=1) and Terminate
/// (activity_id=2) Kernel-Process events. The integer values match the
/// CGES wire format per ADR-0011 §3 and are exposed via `as u64` cast
/// where serialization needs an integer. Deserialize via `TryFrom<u64>`
/// validates unknown discriminants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "u64", try_from = "u64")]
pub enum ActivityId {
    Launch = 1,
    Terminate = 2,
}

impl From<ActivityId> for u64 {
    fn from(activity_id: ActivityId) -> u64 {
        activity_id as u64
    }
}

impl TryFrom<u64> for ActivityId {
    type Error = String;
    fn try_from(value: u64) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(ActivityId::Launch),
            2 => Ok(ActivityId::Terminate),
            n => Err(format!("invalid activity_id: {n}")),
        }
    }
}

/// Post-capture in-memory event representation.
///
/// Fields:
/// - `pid`: PID assigned by Windows at process creation.
/// - `activity_id`: Launch or Terminate.
/// - `image_file_name`: ETW `ImageName` as captured — on Launch the
///   NT-style device path (`\Device\HarddiskVolumeN\...`), translated to
///   Win32 form when the event is rendered (`paths.rs`, SPEC-017
///   §Operational §5); on Terminate only the image's base name, which
///   has nothing to translate and is emitted as is: the Launch's whole one
///   when ETW cut its own and the cache held it, else ETW's.
/// - `parent_pid`: kernel `ParentProcessID`; emitted with `name` absent
///   when the parent is unresolvable per ADR-0011 §5 + AC-007.
/// - `slot`: where a Launch's kernel record goes, its command line and its
///   user's SID (SPEC-021 §Operational §2); `None` for Terminate. A Launch
///   without one has no record to wait for, and goes as unknown.
/// - `etw_timestamp_nanos`: the event's ETW timestamp
///   (FILETIME-converted to UTC nanoseconds at capture per
///   SPEC-005 §Operational §1).
/// - `created_time_nanos`: the process creation time, resolved at
///   dispatch: the event's own timestamp for Launch; for Terminate, the
///   cached Launch timestamp, or `None` on a cache miss (SPEC-005
///   §Operational §2, SPEC-017 §Operational §6).
/// - `kernel_created_time_nanos`: the creation time the kernel records, a
///   Launch's ETW `CreateTime`, a fraction of a millisecond before its
///   timestamp, and what a kill is checked against (SPEC-037 §Data
///   contracts §5); `None` for Terminate, and when the payload has none.
/// - `exit_status`: ETW `ExitStatus` for Terminate events; `None` for
///   Launch (serde-skipped at emit time per AC-005).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedEvent {
    pub pid: u32,
    /// Agent-generated UUIDv7, unique per captured event, generated at
    /// capture (ADR-0009 §1). Retries reuse the same event_id for dedup
    /// at the ClickHouse ReplacingMergeTree merge stage. Per SPEC-005
    /// §AC AC-001 the event_id is part of the persisted row and
    /// round-trips agent → envelope → ingest → cges_events column.
    pub event_id: String,
    pub activity_id: ActivityId,
    pub image_file_name: String,
    pub parent_pid: u32,
    pub slot: Option<Arc<LaunchSlot>>,
    pub etw_timestamp_nanos: u64,
    pub created_time_nanos: Option<u64>,
    pub kernel_created_time_nanos: Option<u64>,
    pub exit_status: Option<i32>,
}

/// The host's point of view on a TCP connection (ADR-0018 §4): it opened
/// it (`outbound`) or accepted it (`inbound`). Serialized as the CGES
/// `connection_info.direction` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Outbound,
    Inbound,
}

/// Post-capture in-memory representation of a TCP connection opened,
/// reported by Kernel-Network (SPEC-019, ADR-0018 §2–§5).
///
/// Fields:
/// - `event_id`: agent-generated UUIDv7, generated at capture (ADR-0009 §1).
/// - `pid`: the provider's `PID`, the local process the connection
///   belongs to (ADR-0018 §5).
/// - `direction`: outbound (the host connected) or inbound (it accepted).
/// - `src` / `dst`: the initiator's and the acceptor's address and port
///   (ADR-0018 §4); an IPv4-mapped IPv6 address is already its IPv4.
/// - `etw_timestamp_nanos`: the event's ETW timestamp in UTC nanoseconds
///   (SPEC-005 §Operational §1).
/// - `created_time_nanos`: the creation time the agent held for `pid` at
///   dispatch, from which `actor.process.uid` is built; `None` when it
///   held none, and the event then carries no uid (SPEC-019 §Operational
///   §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkEvent {
    pub event_id: String,
    pub pid: u32,
    pub direction: Direction,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub etw_timestamp_nanos: u64,
    pub created_time_nanos: Option<u64>,
}

/// One event in the ring: a process, network or logon event (SPEC-019
/// §Operational §5, SPEC-020 §Operational §5). Events of the three classes
/// share one ring and leave it in the order they entered. On Linux, a logon
/// by SSH or with sudo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RingEvent {
    Process(CapturedEvent),
    Network(NetworkEvent),
    Logon(crate::logon::LogonEvent),
    /// A logon by SSH or a use of sudo (SPEC-043), with the UUIDv7 it got as
    /// it was told (ADR-0009 §1).
    #[cfg(target_os = "linux")]
    LinuxLogon {
        event_id: String,
        logon: crate::linux::logon::LinuxLogon,
    },
}

impl RingEvent {
    /// The process event, if this is one.
    pub fn as_process(&self) -> Option<&CapturedEvent> {
        match self {
            RingEvent::Process(event) => Some(event),
            _ => None,
        }
    }

    /// The process event, if this is one.
    pub fn into_process(self) -> Option<CapturedEvent> {
        match self {
            RingEvent::Process(event) => Some(event),
            _ => None,
        }
    }

    /// The network event, if this is one.
    pub fn as_network(&self) -> Option<&NetworkEvent> {
        match self {
            RingEvent::Network(event) => Some(event),
            _ => None,
        }
    }

    /// The logon event, if this is one.
    pub fn as_logon(&self) -> Option<&crate::logon::LogonEvent> {
        match self {
            RingEvent::Logon(event) => Some(event),
            _ => None,
        }
    }
}

impl From<CapturedEvent> for RingEvent {
    fn from(event: CapturedEvent) -> Self {
        RingEvent::Process(event)
    }
}

impl From<NetworkEvent> for RingEvent {
    fn from(event: NetworkEvent) -> Self {
        RingEvent::Network(event)
    }
}

impl From<crate::logon::LogonEvent> for RingEvent {
    fn from(event: crate::logon::LogonEvent) -> Self {
        RingEvent::Logon(event)
    }
}

#[cfg(target_os = "linux")]
impl From<crate::linux::logon::LinuxLogon> for RingEvent {
    fn from(logon: crate::linux::logon::LinuxLogon) -> Self {
        RingEvent::LinuxLogon {
            event_id: uuid::Uuid::now_v7().to_string(),
            logon,
        }
    }
}

/// Whether the ETW start holds the per-host instance lock (SPEC-024
/// second Amendment 2026-11-01 §1; ADR-0008 and ADR-0010 Amendments
/// 2026-11-02). It governs the zombie reclaim, the stop after a failed
/// start, and how `ERROR_ALREADY_EXISTS` is classified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartMode {
    /// The start holds the lock: it reclaims a zombie session of the
    /// agent's name (ADR-0008 §Decision part 2), and an
    /// `ERROR_ALREADY_EXISTS` keeps code 1 — it is the start that reclaims.
    Locked,
    /// The start does not hold the lock: it never reclaims; an
    /// `ERROR_ALREADY_EXISTS` is a privilege failure (the session is
    /// another start's, which this token may not reclaim — code 9,
    /// ADR-0010 Amendment 2026-11-02 item 2); and the stop after a failed
    /// start follows only a privilege failure (SPEC-017 Amendment
    /// 2026-10-13, narrowed by ADR-0008 Amendment 2026-11-02).
    Unlocked,
}

/// Why an ETW session did not start (SPEC-017 §Operational §1, ADR-0010
/// §Decision part 1).
///
/// `EtwSession::open` returns one of these, in a [`CaptureOpenError`], only
/// after the session start has actually run and failed. The agent-level
/// error domain wraps it via `EtwError` in `errors.rs`; `handle_etw_open_result` in
/// `startup.rs` maps it to a startup action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenError {
    /// Win32 `ERROR_PRIVILEGE_NOT_HELD` (1314). The process is not
    /// running with the SeSystemProfilePrivilege or equivalent required
    /// to open the session.
    PrivilegeNotHeld,
    /// Win32 `ERROR_ACCESS_DENIED` (5). What an unelevated process gets
    /// from `StartTraceW`.
    AccessDenied,
    /// Any other start failure: the Win32 code and its system message.
    Failed { code: u32, message: String },
    /// This build has no capture backend (non-Windows platforms).
    Unsupported,
}

impl OpenError {
    /// Classify the Win32 error code a session start failed with.
    pub fn from_win32(code: u32) -> Self {
        match code {
            5 => OpenError::AccessDenied,
            1314 => OpenError::PrivilegeNotHeld,
            other => OpenError::Failed {
                code: other,
                message: win32_message(other),
            },
        }
    }

    /// True for the two privilege failures (exit code 9).
    pub fn is_privilege(&self) -> bool {
        matches!(self, OpenError::PrivilegeNotHeld | OpenError::AccessDenied)
    }

    /// Apply the instance-lock mode to a raw start failure. Without the
    /// lock, `ERROR_ALREADY_EXISTS` (183) becomes a privilege failure: the
    /// start may not reclaim the session that already holds the name
    /// (ADR-0010 Amendment 2026-11-02 item 2; code 9, the part-1 line).
    /// With the lock, 183 keeps its code (ADR-0008 Amendment 2026-11-02),
    /// since that start is the one that reclaims. `from_win32` still maps
    /// only 5 and 1314 to privilege; this is where 183 gains its case.
    /// Every other failure is unchanged.
    pub fn with_lock_mode(self, mode: StartMode) -> Self {
        match (mode, &self) {
            (StartMode::Unlocked, OpenError::Failed { code: 183, .. }) => {
                OpenError::PrivilegeNotHeld
            }
            _ => self,
        }
    }

    /// Whether a start that failed with this *raw* error (before
    /// [`with_lock_mode`](Self::with_lock_mode)) must stop the session its
    /// own start may have left. With the lock, always — the reclaiming
    /// start owns the name. Without it, only a privilege failure, where
    /// `StartTraceW` created the session and `EnableTraceEx2` was refused;
    /// never an `ERROR_ALREADY_EXISTS`, whose session is another start's
    /// (ADR-0008 Amendment 2026-11-02 narrows SPEC-017 Amendment
    /// 2026-10-13).
    pub fn must_stop_after_failed_start(&self, mode: StartMode) -> bool {
        match mode {
            StartMode::Locked => true,
            StartMode::Unlocked => self.is_privilege(),
        }
    }
}

/// Which of the agent's two sessions did not start, and why. The capture
/// opens both or none: when one fails, no session the agent created is left
/// (SPEC-021 §Operational §1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureOpenError {
    /// `SESSION_NAME`, Kernel-Process and Kernel-Network.
    Process(OpenError),
    /// `KERNEL_TRACE_SESSION_NAME`, the kernel's process events.
    KernelTrace(OpenError),
}

impl CaptureOpenError {
    /// The failure, of whichever session.
    pub fn cause(&self) -> &OpenError {
        match self {
            CaptureOpenError::Process(cause) | CaptureOpenError::KernelTrace(cause) => cause,
        }
    }

    /// True for a privilege failure of either session (exit code 9).
    pub fn is_privilege(&self) -> bool {
        self.cause().is_privilege()
    }
}

/// The Win32 error code inside a raw OS error value. ferrisetw reports
/// `StartTraceW` / `EnableTraceEx2` failures as `HRESULT_FROM_WIN32`
/// values (`0x8007xxxx`) carried in an `io::Error`; a plain Win32 code
/// passes through unchanged.
pub fn win32_from_os_error(raw: i32) -> u32 {
    let value = raw as u32;
    if value & 0xFFFF_0000 == 0x8007_0000 {
        value & 0xFFFF
    } else {
        value
    }
}

/// The system message for a Win32 code, without the `(os error N)`
/// suffix the standard library appends.
pub(crate) fn win32_message(code: u32) -> String {
    let text = std::io::Error::from_raw_os_error(code as i32).to_string();
    let suffix = format!(" (os error {code})");
    text.strip_suffix(&suffix).unwrap_or(&text).to_string()
}
