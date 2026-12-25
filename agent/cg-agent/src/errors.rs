//! Domain error types for `cg-agent`. See SPEC-001 §Failure modes.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("config file not found: {0}")]
    NotFound(String),

    #[error("failed to read config file: {0}")]
    Io(String),

    /// The file is not valid TOML, or not of the config's shape. `position`
    /// is the parser's 1-based line and column, when it gives them; the
    /// service's Application-log entry carries those and not `message`,
    /// which can quote a line of the file (SPEC-024 second Amendment
    /// 2026-11-01, item 4).
    #[error("failed to parse config TOML: {message}")]
    Parse {
        message: String,
        position: Option<(usize, usize)>,
    },

    #[error("invalid config: missing key '{0}'")]
    MissingKey(String),

    #[error("invalid config: {0}")]
    Invalid(String),
}

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("transport error: {0}")]
    Network(String),

    #[error("server returned non-2xx: {status}")]
    BadStatus { status: u16 },

    #[error("retry budget exhausted after {attempts} attempts: {last_error}")]
    RetryExhausted { attempts: u32, last_error: String },

    #[error("request timed out after {timeout_ms} ms")]
    Timeout { timeout_ms: u64 },
}

/// At-rest secure-storage errors (SPEC-002 §Security considerations).
#[derive(Debug, Error)]
pub enum SecureStoreError {
    #[error("seal failed: {0}")]
    Seal(String),

    #[error("unseal failed (wrong machine, or corrupted blob): {0}")]
    Unseal(String),
}

/// Enrollment errors (SPEC-002 §Failure modes). Each variant maps to a
/// documented exit code; see `exit_code()`.
#[derive(Debug, Error)]
pub enum EnrollmentError {
    /// First-run enrollment was requested but `enrollment.token` is
    /// absent or empty (FR-002). Shares the config-error exit code (2),
    /// and renders the same `missing key '<path>'` substring as
    /// `ConfigError::MissingKey` so the stderr contract is uniform.
    #[error("invalid config: missing key 'enrollment.token'")]
    MissingToken,

    /// Server refused the token (401/403), token already used (409),
    /// or returned a malformed body. Terminal — no retry. Exit 3.
    #[error("enrollment refused: {0}")]
    Refused(String),

    /// Server 5xx or network failure after exhausting retries. Exit 4.
    #[error("server unreachable after {attempts} attempts: {last_error}")]
    Unreachable { attempts: u32, last_error: String },

    /// Could not persist or load identity artifacts. Exit 5.
    #[error("identity persistence/load failed: {0}")]
    Persistence(String),

    /// Enrollment's TLS (SPEC-023 §Operational §6): the server certificate
    /// did not validate against the trust anchor, which ends enrollment
    /// without the retries of a network failure, or the TLS client could
    /// not be built from the trust anchor. Exit 6, SPEC-003's code for both.
    #[error(transparent)]
    Tls(#[from] TlsError),
}

impl EnrollmentError {
    /// Process exit code per SPEC-002 §Failure modes.
    pub fn exit_code(&self) -> u8 {
        match self {
            EnrollmentError::MissingToken => 2,
            EnrollmentError::Refused(_) => 3,
            EnrollmentError::Unreachable { .. } => 4,
            EnrollmentError::Persistence(_) => 5,
            EnrollmentError::Tls(tls) => tls.exit_code(),
        }
    }

    /// The SPEC-002 §Failure-modes line the agent writes to stderr.
    pub fn stderr_line(&self) -> String {
        match self {
            EnrollmentError::MissingToken => format!("cg-agent: {self}"),
            EnrollmentError::Refused(msg) => format!("cg-agent: enrollment failed: {msg}"),
            EnrollmentError::Unreachable { attempts, .. } => {
                format!("cg-agent: enrollment failed: server unreachable after {attempts} attempts")
            }
            EnrollmentError::Persistence(msg) => format!("cg-agent: identity error: {msg}"),
            EnrollmentError::Tls(tls) => tls.stderr_line(),
        }
    }
}

/// TLS / mutual-auth handshake errors on the secure heartbeat path
/// (SPEC-003 §Failure modes). Terminal; each maps to a documented exit
/// code via `exit_code()`. Transient TLS failures (reset, timeout) are
/// reported through `TransportError` and retried, not represented here.
#[derive(Debug, Error)]
pub enum TlsError {
    /// The server certificate did not validate against the configured
    /// trust anchor (untrusted chain, expired, hostname mismatch). The
    /// agent fails closed. Exit 6.
    #[error("server certificate verification failed: {0}")]
    ServerCertUntrusted(String),

    /// The server rejected our client certificate at the TLS layer
    /// (unknown / revoked / expired). Operator must re-enroll. Exit 7.
    #[error("server rejected client certificate: {0}")]
    ClientCertRejected(String),

    /// The rustls `ClientConfig` could not be built (bad trust-anchor PEM,
    /// unusable client key). A local configuration fault. Exit 6.
    #[error("tls client configuration failed: {0}")]
    ClientConfig(String),
}

impl TlsError {
    /// Process exit code per SPEC-003 §Failure modes.
    pub fn exit_code(&self) -> u8 {
        match self {
            TlsError::ServerCertUntrusted(_) | TlsError::ClientConfig(_) => 6,
            TlsError::ClientCertRejected(_) => 7,
        }
    }

    /// The SPEC-003 §Failure-modes line the agent writes to stderr, on
    /// enrollment's client or the heartbeat's.
    pub fn stderr_line(&self) -> String {
        match self {
            TlsError::ServerCertUntrusted(m) => {
                format!("cg-agent: tls: server certificate verification failed: {m}")
            }
            TlsError::ClientConfig(m) => format!("cg-agent: tls: client configuration failed: {m}"),
            TlsError::ClientCertRejected(_) => {
                "cg-agent: tls: server rejected client certificate".to_string()
            }
        }
    }
}

/// Local signing / canonicalization failure (SPEC-003 §Failure modes).
/// Terminal. Exit 8.
#[derive(Debug, Error)]
pub enum SigningError {
    #[error("canonicalization failed: {0}")]
    Canonical(String),

    #[error("signature operation failed: {0}")]
    Sign(String),
}

impl SigningError {
    /// Process exit code per SPEC-003 §Failure modes.
    pub fn exit_code(&self) -> u8 {
        8
    }
}

/// The exact stderr line for a privilege failure (SPEC-005 AC-002,
/// ADR-0010 §Decision part 1).
pub const STDERR_INSUFFICIENT_PRIVILEGE: &str = "cg-agent: insufficient privilege to open \
     Microsoft-Windows-Kernel-Process ETW session; run as elevated user or LocalSystem";

/// The stderr line for a privilege failure of the second session, the
/// kernel's process events (SPEC-021 §Operational §1).
pub const STDERR_KERNEL_TRACE_PRIVILEGE: &str = "cg-agent: insufficient privilege to open the \
     kernel process ETW session; run as elevated user or LocalSystem";

/// ETW session-start failure (SPEC-017 §Operational §1, SPEC-005
/// §Failure modes, ADR-0010 §Decision part 1), of the agent's first session
/// or of its second (SPEC-021 §Operational §1). Terminal at startup:
/// exit code 9 for a privilege failure, 1 for any other.
#[derive(Debug, Error)]
pub enum EtwError {
    #[error("ETW open refused: insufficient privilege")]
    PrivilegeNotHeld,

    #[error("ETW open refused: access denied")]
    AccessDenied,

    #[error("ETW session open failed: {code} {message}")]
    Failed { code: u32, message: String },

    #[error("kernel process ETW session open refused: insufficient privilege")]
    KernelTracePrivilege,

    #[error("kernel process ETW session open failed: {code} {message}")]
    KernelTraceFailed { code: u32, message: String },

    #[error("ETW capture is not available on this platform")]
    Unsupported,
}

impl EtwError {
    /// Process exit code: 9 for a privilege failure (ADR-0010 §Decision
    /// part 1), 1 otherwise (SPEC-005 §Failure modes).
    pub fn exit_code(&self) -> u8 {
        match self {
            EtwError::PrivilegeNotHeld
            | EtwError::AccessDenied
            | EtwError::KernelTracePrivilege => 9,
            EtwError::Failed { .. }
            | EtwError::KernelTraceFailed { .. }
            | EtwError::Unsupported => 1,
        }
    }

    /// The single stderr line written before the process exits.
    pub fn stderr_line(&self) -> String {
        match self {
            EtwError::PrivilegeNotHeld | EtwError::AccessDenied => {
                STDERR_INSUFFICIENT_PRIVILEGE.to_string()
            }
            EtwError::KernelTracePrivilege => STDERR_KERNEL_TRACE_PRIVILEGE.to_string(),
            other => format!("cg-agent: {other}"),
        }
    }
}

impl From<crate::etw::OpenError> for EtwError {
    fn from(err: crate::etw::OpenError) -> Self {
        match err {
            crate::etw::OpenError::PrivilegeNotHeld => EtwError::PrivilegeNotHeld,
            crate::etw::OpenError::AccessDenied => EtwError::AccessDenied,
            crate::etw::OpenError::Failed { code, message } => EtwError::Failed { code, message },
            crate::etw::OpenError::Unsupported => EtwError::Unsupported,
        }
    }
}

impl From<crate::etw::CaptureOpenError> for EtwError {
    fn from(err: crate::etw::CaptureOpenError) -> Self {
        use crate::etw::{CaptureOpenError, OpenError};
        match err {
            CaptureOpenError::Process(cause) => cause.into(),
            CaptureOpenError::KernelTrace(cause) => match cause {
                OpenError::PrivilegeNotHeld | OpenError::AccessDenied => {
                    EtwError::KernelTracePrivilege
                }
                OpenError::Failed { code, message } => {
                    EtwError::KernelTraceFailed { code, message }
                }
                OpenError::Unsupported => EtwError::Unsupported,
            },
        }
    }
}

/// Failure to open the logon subscription (SPEC-020 §Operational §6).
/// Terminal at startup: exit code 9 for a privilege failure (Win32 5 or
/// 1314, as for the ETW session), 1 for any other.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LogonError {
    #[error("Security log subscription refused: insufficient privilege")]
    AccessDenied,

    #[error("Security log subscription failed: {code} {message}")]
    Failed { code: u32, message: String },
}

impl LogonError {
    /// Classify the Win32 code a subscription failed with.
    pub fn from_win32(code: u32) -> Self {
        match code {
            5 | 1314 => LogonError::AccessDenied,
            other => LogonError::Failed {
                code: other,
                message: crate::etw::win32_message(other),
            },
        }
    }

    /// Process exit code: 9 for a privilege failure (the SPEC-005 code,
    /// amended by scope by SPEC-020), 1 otherwise.
    pub fn exit_code(&self) -> u8 {
        match self {
            LogonError::AccessDenied => 9,
            LogonError::Failed { .. } => 1,
        }
    }

    /// The single stderr line written before the process exits.
    pub fn stderr_line(&self) -> String {
        match self {
            LogonError::AccessDenied => STDERR_LOGON_PRIVILEGE.to_string(),
            other => format!("cg-agent: {other}"),
        }
    }
}

/// The stderr line for a Security log the agent may not read (SPEC-020
/// §Operational §6).
pub const STDERR_LOGON_PRIVILEGE: &str =
    "cg-agent: insufficient privilege to read the Security log; run as elevated user";

#[derive(Debug, Error)]
pub enum AgentError {
    #[error(transparent)]
    Config(#[from] ConfigError),

    #[error(transparent)]
    Transport(#[from] TransportError),

    #[error(transparent)]
    Enrollment(#[from] EnrollmentError),

    #[error(transparent)]
    SecureStore(#[from] SecureStoreError),

    #[error(transparent)]
    Tls(#[from] TlsError),

    #[error(transparent)]
    Signing(#[from] SigningError),

    #[error(transparent)]
    Etw(#[from] EtwError),

    #[error(transparent)]
    Logon(#[from] LogonError),
}

impl AgentError {
    /// The process exit code for a terminal agent error (SPEC-001/002/003
    /// §Failure modes, SPEC-005 exit code 9).
    pub fn exit_code(&self) -> u8 {
        match self {
            AgentError::Tls(t) => t.exit_code(),
            AgentError::Signing(s) => s.exit_code(),
            AgentError::Enrollment(en) => en.exit_code(),
            AgentError::Config(_) => 2,
            AgentError::Etw(e) => e.exit_code(),
            AgentError::Logon(e) => e.exit_code(),
            _ => 1,
        }
    }

    /// The SPEC-003 / SPEC-017 / SPEC-020 §Failure-modes line the agent
    /// writes to stderr for a secure-path error.
    pub fn stderr_line(&self) -> String {
        match self {
            AgentError::Tls(tls) => tls.stderr_line(),
            AgentError::Signing(s) => format!("cg-agent: signing failed: {s}"),
            AgentError::Etw(etw) => etw.stderr_line(),
            AgentError::Logon(logon) => logon.stderr_line(),
            other => format!("cg-agent: {other}"),
        }
    }
}
