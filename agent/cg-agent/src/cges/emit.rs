//! CGES event emission — translates `CapturedEvent` to `CgesProcessActivity`,
//! `NetworkEvent` to `CgesNetworkActivity` (SPEC-019), `LogonEvent` to
//! `CgesAuthentication` (SPEC-020) and, on Linux, `LinuxLogon` to
//! `CgesLinuxLogon` (SPEC-042); the envelope carries each as a `CgesEvent`.
//!
//! Renders the full SPEC-005 wire shape per the cges_events ClickHouse
//! table DDL (Phase 3.5.E γ), once per event, when its batch is formed
//! (SPEC-017 §Data contracts: a resent event is byte-identical). Three
//! emission entry points:
//! - `render_process_activity(&CapturedEvent, agent_id, &DevicePathMap)`
//!   — what the agent sends: the dispatch-resolved `created_time_nanos`
//!   and `image_file_name` translated to Win32 form when it is a device
//!   path the map resolves (SPEC-017 §Operational §5); a Terminate's base
//!   name passes through unchanged. A Launch's command line has its secrets
//!   replaced here, before anything serializes it (`redact`, SPEC-021
//!   §Data contracts §1).
//! - `emit_process_activity(&CapturedEvent, agent_id)` — the same with
//!   no drive map (device paths stay verbatim; UNC still applies).
//! - `emit_process_activity_with_cache(&CapturedEvent, Option<u64>,
//!   agent_id)` — with the creation time passed in (None for a cache
//!   miss → JSON null; Some → string-encoded nanos).
//!
//! agent_id is a parameter (not on CapturedEvent) so the capture path
//! stays config-free per Phase 3.5.F Option (a); the delivery loop
//! passes the enrolled identity's agent_id.
//!
//! Serialization conventions per the Phase 3.4 RED tests + γ DDL:
//! - `process.exit_code`: `#[serde(skip_serializing_if = "Option::is_none")]`
//!   → ABSENT in JSON output when None (AC-005 Launch contract).
//! - `process.cg_kernel_created_time`: absent when None, as `exit_code`: a
//!   Terminate, or a Launch whose payload had none (SPEC-037 §Data
//!   contracts §5).
//! - `process.user`: absent when None: a Terminate, a Launch without its
//!   kernel record, or one whose record has no SID (SPEC-021 §Data contracts
//!   §2).
//! - `process.created_time`: NO skip_serializing_if → serializes as
//!   JSON null when None (AC-004 cache-miss contract).
//! - `process.parent_pid`: similar to created_time; JSON null when
//!   None (ETW reported 0; SPEC-017 §Data contracts).
//! - All other string fields always present; empty string acceptable.

use serde::{Deserialize, Serialize};

use super::redact::render_command_line;
use crate::etw::{ActivityId, CapturedEvent, Direction, NetworkEvent};
#[cfg(target_os = "linux")]
use crate::linux::logon::{LinuxLogon, LogonResult, Outcome, Service};
#[cfg(target_os = "linux")]
use crate::logon::NO_VALUE;
use crate::logon::{hex_code, LogonEvent, LogonStatus};
use crate::paths::{base_name, DevicePathMap};

/// One element of the envelope's `body.events`: Process Activity (1007),
/// Network Activity (4001) or Authentication (3002), told apart on the
/// wire by `class_uid` (SPEC-019, SPEC-020 §Data contracts). Untagged:
/// each variant serializes as its own shape, with no wrapper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CgesEvent {
    Process(CgesProcessActivity),
    Network(CgesNetworkActivity),
    /// Before Windows' shape, which reads this one too and loses `service`.
    #[cfg(target_os = "linux")]
    LinuxLogon(CgesLinuxLogon),
    Authentication(CgesAuthentication),
}

/// CGES Process Activity event — wire shape per SPEC-005 §AC + OCSF
/// Process Activity (class_uid 1007). The full shape mirrors the
/// cges_events ClickHouse table DDL from Phase 3.5.E γ, with the columns
/// SPEC-037 §Data contracts §5 and SPEC-021 §Data contracts §4 add.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgesProcessActivity {
    pub event_id: String,
    pub class_uid: u32,
    pub activity_id: ActivityId,
    pub process: CgesProcess,
    /// String-encoded integer nanoseconds since Unix epoch, UTC strict.
    /// Serialized as a JSON string (not integer) to avoid IEEE 754
    /// double-precision loss on the server side (u64 nanos > 2^53).
    pub time: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgesProcess {
    pub pid: u32,
    pub uid: String,
    pub name: String,
    /// JSON null when None (cache-miss path); string-encoded integer
    /// nanos when Some. String to avoid IEEE 754 precision loss (> 2^53).
    pub created_time: Option<String>,
    /// The creation time the kernel records, string-encoded nanos as
    /// `created_time`; a Launch's alone, absent when its payload had none
    /// (ADR-0011 Amendment 2026-12-25). CGES extension (ADR-0006).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cg_kernel_created_time: Option<String>,
    /// Absent in JSON output when None (Launch path); integer when Some.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// JSON null when None (ETW reported ParentProcessID 0); integer when
    /// Some. Never a `parent_process` object (SPEC-017 §Data contracts).
    pub parent_pid: Option<u32>,
    /// The kernel record's, its secrets replaced; empty on a Terminate, on a
    /// Launch without its record, and when the record's was.
    pub command_line: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<CgesProcessUser>,
    /// A secret of `command_line` was replaced. This and the two after it are
    /// CGES extensions (ADR-0006), false on a Terminate.
    pub cg_cmd_line_redacted: bool,
    /// The line as delivered has the source's 1024 UTF-16 code units or more.
    pub cg_cmd_line_possibly_truncated: bool,
    /// The Launch went without its kernel record: its line and its user are
    /// unknown, not empty.
    pub cg_kernel_record_unavailable: bool,
    pub image_file_name: String,
}

/// The process's own user: its SID, and no name (ADR-0020 §3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgesProcessUser {
    pub uid: String,
}

/// What a kernel record gives an event, as the wire has it (SPEC-021 §Data
/// contracts §2). The default is a Terminate's.
#[derive(Default)]
struct KernelFields {
    command_line: String,
    user: Option<CgesProcessUser>,
    redacted: bool,
    possibly_truncated: bool,
    record_unavailable: bool,
}

impl KernelFields {
    fn of(event: &CapturedEvent) -> Self {
        if event.activity_id == ActivityId::Terminate {
            return Self::default();
        }
        let Some(record) = event.slot.as_ref().and_then(|slot| slot.record()) else {
            return Self {
                record_unavailable: true,
                ..Self::default()
            };
        };
        let line = render_command_line(&record.command_line);
        let user = (!record.user_sid.is_empty()).then(|| CgesProcessUser {
            uid: record.user_sid.clone(),
        });
        Self {
            command_line: line.text,
            user,
            redacted: line.redacted,
            possibly_truncated: line.possibly_truncated,
            record_unavailable: false,
        }
    }
}

const CGES_PROCESS_ACTIVITY_CLASS_UID: u32 = 1007;

/// CGES Network Activity event — a TCP connection opened, wire shape per
/// SPEC-019 §Data contracts and ADR-0018 §3. Exactly these members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgesNetworkActivity {
    pub event_id: String,
    pub class_uid: u32,
    /// Always `1` (Open, ADR-0018 §2).
    pub activity_id: u32,
    /// String-encoded integer nanoseconds since Unix epoch, UTC strict
    /// (ADR-0018 §6).
    pub time: String,
    /// The initiator (ADR-0018 §4).
    pub src_endpoint: CgesNetworkEndpoint,
    /// The acceptor (ADR-0018 §4).
    pub dst_endpoint: CgesNetworkEndpoint,
    pub connection_info: CgesConnectionInfo,
    pub actor: CgesActor,
}

/// `ip` in text (dotted decimal, or the RFC 5952 form) and the port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgesNetworkEndpoint {
    pub ip: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgesConnectionInfo {
    /// Always `tcp`.
    pub protocol_name: String,
    pub direction: Direction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgesActor {
    pub process: CgesActorProcess,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgesActorProcess {
    pub pid: u32,
    /// The ADR-0011 §6 uid; absent in JSON when the agent held no
    /// creation time for the PID (ADR-0018 §5).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
}

const CGES_NETWORK_ACTIVITY_CLASS_UID: u32 = 4001;
const NETWORK_ACTIVITY_OPEN: u32 = 1;

/// CGES Authentication event — a logon that succeeded or failed, wire
/// shape per SPEC-020 §Data contracts and ADR-0019 §4. Exactly these
/// members; the optional ones are absent when empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgesAuthentication {
    pub event_id: String,
    pub class_uid: u32,
    /// Always `3` (Identity & Access Management).
    pub category_uid: u32,
    /// Always `1` (Logon, ADR-0019 §2).
    pub activity_id: u32,
    /// String-encoded integer nanoseconds since Unix epoch, UTC strict.
    pub time: String,
    /// `1` success, `2` failure.
    pub status_id: u32,
    pub user: CgesLogonUser,
    pub logon_type_id: u8,
    pub auth_protocol: String,
    pub auth_protocol_id: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_endpoint: Option<CgesLogonSource>,
    /// `Status` in lowercase hexadecimal; failures only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<String>,
    /// `SubStatus` in lowercase hexadecimal; failures only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_detail: Option<String>,
    /// CGES extension (ADR-0006, ADR-0019 §4); successes that carry it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cg_elevated_token: Option<bool>,
}

/// The target account: SID, and the name and domain as written, `-`, or
/// `<withheld>` (SPEC-020 §Operational §3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgesLogonUser {
    pub uid: String,
    pub name: String,
    pub domain: String,
}

/// The logon's source: an address in text, and the workstation name when
/// the event gives one. No port (ADR-0019 §4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgesLogonSource {
    pub ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
}

const CGES_AUTHENTICATION_CLASS_UID: u32 = 3002;
const CGES_IAM_CATEGORY_UID: u32 = 3;
const AUTHENTICATION_LOGON: u32 = 1;

/// Render a logon event as the agent sends it (SPEC-020 §Data contracts).
pub fn render_authentication(event: &LogonEvent) -> CgesAuthentication {
    let failure = event.status == LogonStatus::Failure;
    CgesAuthentication {
        event_id: event.event_id.clone(),
        class_uid: CGES_AUTHENTICATION_CLASS_UID,
        category_uid: CGES_IAM_CATEGORY_UID,
        activity_id: AUTHENTICATION_LOGON,
        time: event.timestamp_nanos.to_string(),
        status_id: if failure { 2 } else { 1 },
        user: CgesLogonUser {
            uid: event.user_uid.clone(),
            name: event.user_name.clone(),
            domain: event.user_domain.clone(),
        },
        logon_type_id: event.logon_type_id,
        auth_protocol: event.auth_protocol.clone(),
        auth_protocol_id: event.auth_protocol_id,
        src_endpoint: event.src.as_ref().map(|src| CgesLogonSource {
            ip: src.ip.to_string(),
            hostname: src.hostname.clone(),
        }),
        status_code: failure.then(|| hex_code(event.status_code.unwrap_or(0))),
        status_detail: failure.then(|| hex_code(event.status_detail.unwrap_or(0))),
        cg_elevated_token: if failure { None } else { event.elevated_token },
    }
}

/// A logon by SSH or a use of sudo, CGES's third shape of class 3002 (SPEC-042
/// §Data contracts §4): `service` tells it from Windows' two. Exactly these
/// members; the optional ones are absent when they do not apply.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgesLinuxLogon {
    pub event_id: String,
    pub class_uid: u32,
    pub category_uid: u32,
    pub activity_id: u32,
    /// String-encoded integer nanoseconds since Unix epoch, UTC strict.
    pub time: String,
    /// `1` accepted, `2` refused.
    pub status_id: u32,
    pub service: CgesLogonService,
    pub user: CgesLogonUser,
    pub logon_type_id: u8,
    pub auth_protocol: String,
    pub auth_protocol_id: u8,
    /// SSH's alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_endpoint: Option<CgesLogonSource>,
    /// Refusals only. This and the next are CGES extensions (ADR-0006).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cg_logon_outcome: Option<Outcome>,
    /// sudo's alone, and always there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cg_target_user: Option<CgesTargetUser>,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgesLogonService {
    pub name: Service,
}

/// The account sudo turns into: its name, `-`, or `<withheld>`.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgesTargetUser {
    pub name: String,
}

/// Render a logon on Linux as the agent sends it.
#[cfg(target_os = "linux")]
pub fn render_linux_logon(event_id: &str, logon: &LinuxLogon) -> CgesLinuxLogon {
    let no_value = || NO_VALUE.to_string();
    // OCSF's Remote Interactive and Other; its Other and Unknown protocols.
    let (logon_type_id, auth_protocol_id, auth_protocol) = match logon.service {
        Service::Ssh => (10, 99, logon.method.clone()),
        Service::Sudo => (99, 0, no_value()),
    };
    let src_ip = logon.src_ip.filter(|_| logon.service == Service::Ssh);
    let (status_id, cg_logon_outcome) = match logon.result {
        LogonResult::Accepted => (1, None),
        LogonResult::Refused(outcome) => (2, Some(outcome)),
    };
    CgesLinuxLogon {
        event_id: event_id.to_string(),
        class_uid: CGES_AUTHENTICATION_CLASS_UID,
        category_uid: CGES_IAM_CATEGORY_UID,
        activity_id: AUTHENTICATION_LOGON,
        time: (i128::from(logon.time_unix_ms) * 1_000_000).to_string(),
        status_id,
        service: CgesLogonService {
            name: logon.service,
        },
        user: CgesLogonUser {
            uid: logon.user_uid.clone(),
            name: logon.user_name.clone(),
            domain: no_value(),
        },
        logon_type_id,
        auth_protocol,
        auth_protocol_id,
        src_endpoint: src_ip.map(|ip| CgesLogonSource {
            ip: ip.to_string(),
            hostname: None,
        }),
        cg_logon_outcome,
        cg_target_user: (logon.service == Service::Sudo).then(|| CgesTargetUser {
            name: logon.target_user.clone().unwrap_or_else(no_value),
        }),
    }
}

/// Render a Network Activity event as the agent sends it: the uid is built
/// from the creation time resolved at dispatch, and omitted without one.
pub fn render_network_activity(event: &NetworkEvent, agent_id: &str) -> CgesNetworkActivity {
    CgesNetworkActivity {
        event_id: event.event_id.clone(),
        class_uid: CGES_NETWORK_ACTIVITY_CLASS_UID,
        activity_id: NETWORK_ACTIVITY_OPEN,
        time: event.etw_timestamp_nanos.to_string(),
        src_endpoint: CgesNetworkEndpoint {
            ip: event.src.ip().to_string(),
            port: event.src.port(),
        },
        dst_endpoint: CgesNetworkEndpoint {
            ip: event.dst.ip().to_string(),
            port: event.dst.port(),
        },
        connection_info: CgesConnectionInfo {
            protocol_name: "tcp".to_string(),
            direction: event.direction,
        },
        actor: CgesActor {
            process: CgesActorProcess {
                pid: event.pid,
                uid: event
                    .created_time_nanos
                    .map(|nanos| crate::etw::format_process_uid(agent_id, event.pid, nanos)),
            },
        },
    }
}

/// Render a Process Activity event as the agent sends it: the creation
/// time the dispatch resolved, and `process.image_file_name` in Win32
/// form when `paths` resolves it (verbatim otherwise). `process.name` is
/// the last segment of the rendered path.
pub fn render_process_activity(
    event: &CapturedEvent,
    agent_id: &str,
    paths: &DevicePathMap,
) -> CgesProcessActivity {
    build(
        event,
        event.created_time_nanos,
        paths.translate(&event.image_file_name),
        agent_id,
    )
}

/// Emit a Process Activity event with the creation time the dispatch
/// resolved (`event.created_time_nanos`) and no drive map.
pub fn emit_process_activity(event: &CapturedEvent, agent_id: &str) -> CgesProcessActivity {
    render_process_activity(event, agent_id, &DevicePathMap::empty())
}

/// Emit a Process Activity event with an explicit creation time:
/// - For Launch events: `Some(event.etw_timestamp_nanos)`.
/// - For Terminate events: the cache lookup result (`None` on a miss).
pub fn emit_process_activity_with_cache(
    event: &CapturedEvent,
    cached_created_time: Option<u64>,
    agent_id: &str,
) -> CgesProcessActivity {
    build(
        event,
        cached_created_time,
        DevicePathMap::empty().translate(&event.image_file_name),
        agent_id,
    )
}

fn build(
    event: &CapturedEvent,
    cached_created_time: Option<u64>,
    image_file_name: String,
    agent_id: &str,
) -> CgesProcessActivity {
    let parent_pid = if event.parent_pid == 0 {
        None
    } else {
        Some(event.parent_pid)
    };

    // Never empty: the ring drops an event with no image name before this
    // (AC-006).
    let process_name = base_name(&image_file_name).to_string();
    // Cache-hit: use the Launch creation_time (stable across Launch +
    // Terminate per ADR-0011 §6 amendment 2026-05-28). Cache-miss:
    // fallback to this event's own ETW timestamp (best-effort; the
    // Terminate EventRecord carries the termination timestamp, not the
    // creation timestamp, so the uid is not correlatable with a Launch
    // that was never observed — consistent with created_time = null).
    let uid_nanos = cached_created_time.unwrap_or(event.etw_timestamp_nanos);
    let process_uid = crate::etw::format_process_uid(agent_id, event.pid, uid_nanos);
    let kernel = KernelFields::of(event);

    CgesProcessActivity {
        event_id: event.event_id.clone(),
        class_uid: CGES_PROCESS_ACTIVITY_CLASS_UID,
        activity_id: event.activity_id,
        time: event.etw_timestamp_nanos.to_string(),
        process: CgesProcess {
            pid: event.pid,
            uid: process_uid,
            name: process_name,
            created_time: cached_created_time.map(|n| n.to_string()),
            cg_kernel_created_time: event.kernel_created_time_nanos.map(|n| n.to_string()),
            exit_code: event.exit_status,
            parent_pid,
            command_line: kernel.command_line,
            user: kernel.user,
            cg_cmd_line_redacted: kernel.redacted,
            cg_cmd_line_possibly_truncated: kernel.possibly_truncated,
            cg_kernel_record_unavailable: kernel.record_unavailable,
            image_file_name,
        },
    }
}
