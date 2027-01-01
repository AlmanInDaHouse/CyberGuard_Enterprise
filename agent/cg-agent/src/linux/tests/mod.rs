//! What the tests of linux_ac_006 to 009 share (SPEC-043 §Acceptance
//! criteria, [U]): lines of the journal as `journalctl` hands them over, a
//! list of accounts, and the loop that reads, on a clock that the test moves.
//!
//! The texts are of lines captured on Ubuntu 24.04.5 and 26.04.1 on
//! 2026-12-31 (ADR-0025 Context 4, SPEC-043 Context 3). They keep their form:
//! accounts and fingerprints are made up, and addresses are of the
//! documentation ranges (§Harness). A text that was not captured says so.

mod ac_006_forms;
mod ac_007_hostile;
mod ac_008_tries;
mod ac_009_names;
mod reading;

use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use super::logon::{LinuxLogon, LogonResult, Outcome, Service};
use super::reader::{Counts, Reader};

/// Where the one who tries comes from. `192.0.2.9` is an address that
/// somebody writes in a text, and that is nobody's.
pub const TRUE: &str = "198.51.100.7";

/// Two systems' programs, as the journal names them.
pub struct System {
    pub sshd: &'static str,
    pub sshd_name: &'static str,
    /// The sudo that writes its own refusals.
    pub sudo: &'static str,
}

pub const NOBLE: System = System {
    sshd: "/usr/sbin/sshd",
    sshd_name: "sshd",
    sudo: "/usr/bin/sudo",
};

pub const RESOLUTE: System = System {
    sshd: "/usr/lib/openssh/sshd-session",
    sshd_name: "sshd-session",
    sudo: "/usr/bin/sudo.ws",
};

/// 26.04's own sudo.
pub const SUDO_RS: &str = "/usr/lib/cargo/bin/sudo";

pub const SYSTEMS: [&System; 2] = [&NOBLE, &RESOLUTE];

/// The accounts of the server of these tests.
pub const PASSWD: &str = "\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
sshd:x:110:65534::/run/sshd:/usr/sbin/nologin
alice:x:1001:1001:Alice,,,:/home/alice:/bin/bash
bob:x:1002:1002:Bob,,,:/home/bob:/bin/bash
carol:x:1003:1003:Carol,,,:/home/carol:/bin/bash
";

/// The time of the lines of these tests, in microseconds, and as an event
/// has it.
pub const TIME_US: u64 = 1_798_747_646_394_469;
pub const TIME_MS: i64 = 1_798_747_646_394;

/// One line of the journal, as `--output-fields` leaves it.
#[derive(Clone)]
pub struct Entry(Map<String, Value>);

impl Entry {
    pub fn new(path: &str, name: &str, uid: u32, pid: u32, message: impl Into<Value>) -> Self {
        let Value::Object(fields) = json!({
            "__CURSOR": format!("s=00112233445566778899aabbccddeeff;i={pid:x}"),
            "__REALTIME_TIMESTAMP": (TIME_US + 32).to_string(),
            "__MONOTONIC_TIMESTAMP": "221380613",
            "__SEQNUM": "75686",
            "__SEQNUM_ID": "00112233445566778899aabbccddeeff",
            "_BOOT_ID": "ffeeddccbbaa99887766554433221100",
            "_SOURCE_REALTIME_TIMESTAMP": TIME_US.to_string(),
            "_EXE": path,
            "_UID": uid.to_string(),
            "_PID": pid.to_string(),
            "SYSLOG_IDENTIFIER": name,
        }) else {
            unreachable!("an object")
        };
        Self(fields).with("MESSAGE", message)
    }

    /// A line of OpenSSH's server on `system`.
    pub fn sshd(system: &System, pid: u32, message: &str) -> Self {
        Self::new(system.sshd, system.sshd_name, 0, pid, message)
    }

    /// A line of classic sudo on `system`, used by `uid`.
    pub fn sudo(system: &System, uid: u32, pid: u32, message: &str) -> Self {
        Self::new(system.sudo, "sudo", uid, pid, message)
    }

    pub fn with(mut self, field: &str, value: impl Into<Value>) -> Self {
        self.0.insert(field.to_string(), value.into());
        self
    }

    pub fn without(mut self, field: &str) -> Self {
        self.0.remove(field);
        self
    }

    /// As it arrives: one line of JSON and its end.
    pub fn bytes(&self) -> Vec<u8> {
        let mut bytes = serde_json::to_vec(&self.0).expect("JSON");
        bytes.push(b'\n');
        bytes
    }
}

/// The loop that runs `journalctl`: it reads what arrives, and wakes when
/// something that is held is due. The test moves its clock.
pub struct Bench {
    pub reader: Reader,
    pub passwd: PathBuf,
    start: Instant,
    _folder: tempfile::TempDir,
}

impl Bench {
    pub fn new() -> Self {
        let folder = tempfile::tempdir().expect("a folder");
        let passwd = folder.path().join("passwd");
        std::fs::write(&passwd, PASSWD).expect("the accounts");
        Self {
            reader: Reader::new(&passwd),
            passwd,
            start: Instant::now(),
            _folder: folder,
        }
    }

    /// The instant `ms` after the start of the test.
    pub fn instant(&self, ms: u64) -> Instant {
        self.start + Duration::from_millis(ms)
    }

    /// What is told up to `ms`, with nothing more to read.
    pub fn wait(&mut self, ms: u64) -> Vec<LinuxLogon> {
        let until = self.instant(ms);
        let mut told = Vec::new();
        while let Some(due) = self.reader.next_due().filter(|due| *due <= until) {
            let now = self.reader.read(&[], due);
            assert!(!now.is_empty(), "it woke for nothing");
            told.extend(now);
        }
        told.extend(self.reader.read(&[], until));
        told
    }

    /// What is told up to `ms`, when `entry` arrives.
    pub fn at(&mut self, ms: u64, entry: &Entry) -> Vec<LinuxLogon> {
        let mut told = self.wait(ms);
        told.extend(self.reader.read(&entry.bytes(), self.instant(ms)));
        told
    }

    /// What is told when `entry` arrives at `ms`, and nothing woke the reader
    /// since the line before.
    pub fn straight_at(&mut self, ms: u64, entry: &Entry) -> Vec<LinuxLogon> {
        self.reader.read(&entry.bytes(), self.instant(ms))
    }

    /// What these lines tell, all at once and then nothing for three minutes.
    pub fn all(&mut self, entries: &[Entry]) -> Vec<LinuxLogon> {
        let mut told = Vec::new();
        for entry in entries {
            told.extend(self.at(0, entry));
        }
        told.extend(self.wait(180_000));
        told
    }

    pub fn counts(&self) -> Counts {
        self.reader.counts()
    }
}

/// What these lines tell a reader of their own, and what it counts.
pub fn told_by(entries: &[Entry]) -> (Vec<LinuxLogon>, Counts) {
    let mut bench = Bench::new();
    let told = bench.all(entries);
    (told, bench.counts())
}

/// The same of one line.
pub fn told_by_one(entry: &Entry) -> (Vec<LinuxLogon>, Counts) {
    told_by(std::slice::from_ref(entry))
}

pub fn ip(text: &str) -> Option<IpAddr> {
    Some(text.parse().expect("an address"))
}

/// A logon by SSH from [`TRUE`].
pub fn ssh(name: &str, uid: &str, method: &str, result: LogonResult) -> LinuxLogon {
    LinuxLogon {
        time_unix_ms: TIME_MS,
        service: Service::Ssh,
        result,
        method: method.to_string(),
        src_ip: ip(TRUE),
        user_name: name.to_string(),
        user_uid: uid.to_string(),
        target_user: None,
    }
}

/// A use of sudo. Its target is `-` when it is not known.
pub fn sudo(name: &str, uid: &str, target: &str, result: LogonResult) -> LinuxLogon {
    LinuxLogon {
        time_unix_ms: TIME_MS,
        service: Service::Sudo,
        result,
        method: "-".to_string(),
        src_ip: None,
        user_name: name.to_string(),
        user_uid: uid.to_string(),
        target_user: (target != "-").then(|| target.to_string()),
    }
}

pub const ACCEPTED: LogonResult = LogonResult::Accepted;
pub const NO_SUCH_ACCOUNT: LogonResult = LogonResult::Refused(Outcome::NoSuchAccount);
pub const WRONG: LogonResult = LogonResult::Refused(Outcome::WrongCredential);
pub const NOT_ALLOWED: LogonResult = LogonResult::Refused(Outcome::NotAllowed);
pub const UNKNOWN: LogonResult = LogonResult::Refused(Outcome::Unknown);
