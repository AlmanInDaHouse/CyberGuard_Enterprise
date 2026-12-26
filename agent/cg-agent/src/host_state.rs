//! What the heartbeat's body says of the computer (SPEC-036 Amendment
//! 2026-12-25, §1): whether it is a server or a workstation, how long Windows
//! and the agent have been running, and why the agent leaves, when it does.
//!
//! Both counts are of one clock, Windows' tick count, which goes on while the
//! computer sleeps or hibernates and which no correction of the endpoint's
//! time moves. Windows alone has a reading: elsewhere, and when Windows gives
//! none, the body goes without the member.

use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

/// The body's `host_state`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostState {
    pub kind: HostKind,
    /// Whole seconds since Windows started, the time asleep included.
    pub windows_seconds: u64,
    /// Whole seconds since the agent's process started, on the same count.
    pub agent_seconds: u64,
    /// Absent while the agent goes on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaving: Option<Leaving>,
}

/// Windows' product type; a domain controller is a server.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HostKind {
    Server,
    Workstation,
}

/// Why the agent may not be heard again.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Leaving {
    /// The service was told to stop, or its log fails; a console's Ctrl+C.
    Stop,
    /// Windows shuts down or restarts.
    Shutdown,
    /// The computer goes to sleep or hibernates.
    Suspend,
}

/// One reading of Windows, in the milliseconds of its tick count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    pub kind: HostKind,
    pub now: u64,
    /// The count when the agent's process started ([`mark_start`]).
    pub started: u64,
}

impl Reading {
    /// The member this reading makes.
    fn state(self, leaving: Option<Leaving>) -> HostState {
        HostState {
            kind: self.kind,
            windows_seconds: self.now / 1000,
            agent_seconds: self.now.saturating_sub(self.started) / 1000,
            leaving,
        }
    }
}

/// What reads the computer for each body.
pub(crate) struct Host {
    /// `None` on a system with no reading.
    read: Option<fn() -> Result<Reading, String>>,
    /// A read that failed was logged.
    said: AtomicBool,
}

impl Host {
    /// The computer the agent runs on.
    pub(crate) fn system() -> Self {
        #[cfg(windows)]
        let read: Option<fn() -> Result<Reading, String>> = Some(read);
        #[cfg(not(windows))]
        let read = None;
        Host {
            read,
            said: AtomicBool::new(false),
        }
    }

    /// The member as it is now, for one attempt; `None` when the computer
    /// cannot be read, which the log says once.
    pub(crate) fn state(&self, leaving: Option<Leaving>) -> Option<HostState> {
        match self.read?() {
            Ok(reading) => Some(reading.state(leaving)),
            Err(reason) => {
                if !self.said.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        reason,
                        "the computer's state could not be read; the heartbeats go without it"
                    );
                }
                None
            }
        }
    }
}

/// Take the agent's start, once: the first line of `main`'s. A run whose
/// process never did (the tests') has its own start.
pub fn mark_start() {
    #[cfg(windows)]
    windows::started();
}

#[cfg(windows)]
pub(crate) use windows::build;
#[cfg(windows)]
pub use windows::{modern_standby, read};

#[cfg(windows)]
mod windows {
    use std::sync::OnceLock;

    use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::System::Power::{GetPwrCapabilities, SYSTEM_POWER_CAPABILITIES};
    use windows_sys::Win32::System::SystemInformation::{GetTickCount64, OSVERSIONINFOEXW};
    use windows_sys::Win32::System::SystemServices::{
        VER_NT_DOMAIN_CONTROLLER, VER_NT_SERVER, VER_NT_WORKSTATION,
    };

    use super::{HostKind, Reading};

    static STARTED: OnceLock<u64> = OnceLock::new();

    fn tick_count() -> u64 {
        // SAFETY: takes nothing and cannot fail.
        unsafe { GetTickCount64() }
    }

    /// The agent's start, taken now if it was not yet.
    pub(super) fn started() -> u64 {
        *STARTED.get_or_init(tick_count)
    }

    /// Read Windows now.
    pub fn read() -> Result<Reading, String> {
        let started = started();
        Ok(Reading {
            kind: kind()?,
            now: tick_count(),
            started,
        })
    }

    /// The kind, from the product type `RtlGetVersion` gives. A compatibility
    /// mode (`__COMPAT_LAYER`) lowers the version that call reports and
    /// leaves the product type (silent_ac_016's reading of Windows).
    fn kind() -> Result<HostKind, String> {
        match u32::from(version()?.wProductType) {
            VER_NT_WORKSTATION => Ok(HostKind::Workstation),
            VER_NT_SERVER | VER_NT_DOMAIN_CONTROLLER => Ok(HostKind::Server),
            other => Err(format!("RtlGetVersion: product type {other}")),
        }
    }

    /// The build of this Windows, which a compatibility mode can lower; `None`
    /// when it does not say.
    pub(crate) fn build() -> Option<u32> {
        version().ok().map(|version| version.dwBuildNumber)
    }

    fn version() -> Result<OSVERSIONINFOEXW, String> {
        // SAFETY: OSVERSIONINFOEXW is plain data; all zeros is a valid value.
        let mut info: OSVERSIONINFOEXW = unsafe { std::mem::zeroed() };
        info.dwOSVersionInfoSize = std::mem::size_of::<OSVERSIONINFOEXW>() as u32;
        // SAFETY: the extended structure, which the call fills when the size
        // field says so.
        let status = unsafe { RtlGetVersion(std::ptr::from_mut(&mut info).cast()) };
        if status != 0 {
            return Err(format!("RtlGetVersion: status {status:#010x}"));
        }
        Ok(info)
    }

    /// Whether this computer sleeps by Modern Standby (the `AoAc` power
    /// capability), or the Win32 code of a reading that failed.
    pub fn modern_standby() -> Result<bool, u32> {
        // SAFETY: SYSTEM_POWER_CAPABILITIES is plain data; all zeros is a
        // valid value.
        let mut capabilities: SYSTEM_POWER_CAPABILITIES = unsafe { std::mem::zeroed() };
        // SAFETY: a structure of the size the call writes.
        if unsafe { GetPwrCapabilities(&mut capabilities) } == 0 {
            // SAFETY: reads the calling thread's last-error value.
            return Err(unsafe { GetLastError() });
        }
        Ok(capabilities.AoAc != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unread() -> Result<Reading, String> {
        Err("RtlGetVersion: status 0xc0000001".to_string())
    }

    fn a_reading() -> Result<Reading, String> {
        Ok(Reading {
            kind: HostKind::Workstation,
            now: 7_261_999,
            started: 7_200_000,
        })
    }

    /// silent_ac_016: a computer that cannot be read leaves the member out,
    /// and one line at `warn` for all its bodies.
    #[test]
    fn silent_ac_016_a_failed_read_leaves_no_member_and_one_line() {
        let host = Host {
            read: Some(unread),
            said: AtomicBool::new(false),
        };
        let (states, lines) = crate::test_log::capture(|| {
            [
                host.state(None),
                host.state(Some(Leaving::Suspend)),
                host.state(None),
            ]
        });
        assert_eq!(states, [None, None, None]);
        assert_eq!(lines.len(), 1, "one line: {lines:#?}");
        assert_eq!(lines[0]["level"], "WARN");
        assert_eq!(
            lines[0]["fields"]["reason"],
            "RtlGetVersion: status 0xc0000001"
        );
    }

    /// silent_ac_016: the member's names and forms are the contract's, whole
    /// seconds, with `leaving` absent while the agent goes on; and an agent
    /// whose start is ahead of the count has run for no time, not less.
    #[test]
    fn silent_ac_016_the_member_as_it_is_sent() {
        let host = Host {
            read: Some(a_reading),
            said: AtomicBool::new(false),
        };
        let sent = |leaving| serde_json::to_string(&host.state(leaving)).expect("JSON");
        assert_eq!(
            sent(None),
            r#"{"kind":"workstation","windows_seconds":7261,"agent_seconds":61}"#
        );
        for (leaving, word) in [
            (Leaving::Stop, "stop"),
            (Leaving::Shutdown, "shutdown"),
            (Leaving::Suspend, "suspend"),
        ] {
            assert_eq!(
                sent(Some(leaving)),
                format!(
                    r#"{{"kind":"workstation","windows_seconds":7261,"agent_seconds":61,"leaving":"{word}"}}"#
                )
            );
        }
        let ahead = Reading {
            kind: HostKind::Server,
            now: 999,
            started: 5_000,
        };
        assert_eq!(
            serde_json::to_string(&ahead.state(None)).expect("JSON"),
            r#"{"kind":"server","windows_seconds":0,"agent_seconds":0}"#
        );
    }
}
