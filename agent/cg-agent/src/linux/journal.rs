//! `journalctl`, which the agent runs to read the journal (SPEC-043 §Data
//! contracts §3). Two questions are the start's: whether it can be read at all
//! (§Operational §1, check 5), and which line is its last by then. The other
//! follows it while the agent runs, from that line on, and fills the queue with
//! the logons that its lines tell. When `journalctl` ends another goes on from
//! its last line, and when it has ended too often the agent gives up: it never
//! goes on without reading (§Operational §3).

use std::collections::VecDeque;
use std::fs::File;
use std::future::pending;
use std::io::{self, Read as _};
use std::os::fd::AsFd as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::io::AsyncReadExt as _;
use tokio::process::{Child, ChildStdout, Command};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{sleep_until, timeout, timeout_at, Instant};

use super::line::{SSH_NAMES, SSH_PATHS, SUDO_NAMES, SUDO_PATHS};
use super::logon::LinuxLogon;
use super::reader::{Reader, PIPE};
use super::service::EXIT_WRONG_RIGHTS;
use super::tally::Tally;
use super::{Environment, Refusal};
use crate::etw::EventRing;
use crate::service::ServiceExit;

/// The journal does not answer at the start (§Operational §1, check 5), and
/// systemd starts the agent again. The codes before it are those of Windows'
/// service, which its runbook lists.
const EXIT_NO_ANSWER: u8 = 17;
/// The agent cannot go on reading the journal. Its unit does not start it
/// again with this one: each start sends a heartbeat, so the server would
/// never raise the alert of its silence (Amendment 2027-01-02, item 3).
const EXIT_LOST: u8 = 18;

/// How long the journal has to answer the two questions of the start.
const ANSWER_BOUND: Duration = Duration::from_secs(10);
/// From the end of a `journalctl` to the start of the next.
const AGAIN_AFTER: Duration = Duration::from_secs(1);
/// How many times it may end, and in how long, before the agent gives up.
const ENDS: usize = 5;
const WITHIN: Duration = Duration::from_secs(5 * 60);
/// How often the log counts what was read (§Operational §9).
const CHECK_EVERY: Duration = Duration::from_secs(60);
/// What a `journalctl` that has closed its output, or was ended, may take to
/// be gone. None takes it: it is for a pipe that somebody else holds.
const GONE_BOUND: Duration = Duration::from_millis(500);

/// Why the agent reads the journal no more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Loss {
    /// The fifth end within five minutes: a person has to put it right.
    TooManyEnds,
    /// What reads it ended by itself, which is a fault of the agent's own.
    Fault,
}

impl Loss {
    /// What the agent ends with. After its own fault systemd starts it again,
    /// as after any other of its run.
    pub(super) fn exit(self) -> ServiceExit {
        let (code, line) = match self {
            Loss::TooManyEnds => (
                EXIT_LOST,
                "cg-agent: journalctl ended 5 times within 5 minutes: the journal is not read",
            ),
            Loss::Fault => (1, "cg-agent: what reads the journal ended abnormally"),
        };
        ServiceExit::Failed {
            code,
            line: line.to_string(),
        }
    }
}

const FIELDS: &str =
    "--output-fields=MESSAGE,_UID,_EXE,_PID,SYSLOG_IDENTIFIER,_SOURCE_REALTIME_TIMESTAMP";

/// `journalctl` with no shell, no input, its errors to nowhere and one
/// variable. It ends with what holds it.
fn journalctl(program: &Path) -> Command {
    let mut command = Command::new(program);
    command
        .args(["--quiet", "--no-pager"])
        .env_clear()
        .env("LC_ALL", "C.UTF-8")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    command
}

/// Check 5: the journal gives a line of root's, which an account that may not
/// read it does not get, and then its last line, whose cursor this is. Root's
/// would not do: it can be older than the start, and what came after it while
/// no agent ran is not told (Amendment 2027-01-02, item 1). Code 9 without
/// either, and 17 when the two do not come in time.
pub(super) async fn can_be_read(program: &Path) -> Result<String, Refusal> {
    let both = async {
        last_line(program, Some("_UID=0")).await?;
        last_line(program, None).await
    };
    timeout(ANSWER_BOUND, both).await.unwrap_or_else(|_| {
        let reason = "journalctl has not answered in 10 seconds";
        Err(Refusal::new(EXIT_NO_ANSWER, reason))
    })
}

/// The cursor of the last line that the journal gives, of all or of those that
/// `matching` says.
async fn last_line(program: &Path, matching: Option<&str>) -> Result<String, Refusal> {
    let cannot = |reason: String| {
        let reason = format!("the journal cannot be read: {reason}");
        Refusal::new(EXIT_WRONG_RIGHTS, reason)
    };
    let asked = journalctl(program)
        .args(["--lines=1", "--output=json", "--output-fields=_UID"])
        .args(matching)
        .spawn()
        .map_err(|e| cannot(format!("{} does not run: {e}", program.display())))?;
    let output = asked.wait_with_output().await;
    let output = output.map_err(|e| cannot(e.to_string()))?;
    cursor_of(&output.stdout).ok_or_else(|| {
        let end = how_it_ended(output.status);
        cannot(format!(
            "journalctl gave no line ({end}); the unit gives the agent the group systemd-journal"
        ))
    })
}

/// The cursor of the first line of `output`.
fn cursor_of(output: &[u8]) -> Option<String> {
    let line = output.split(|byte| *byte == b'\n').next()?;
    let line: Value = serde_json::from_slice(line).ok()?;
    line.get("__CURSOR")?.as_str().map(String::from)
}

/// A program's end, as the log gives it.
fn how_it_ended(status: ExitStatus) -> String {
    match (status.code(), status.signal()) {
        (Some(code), _) => format!("code {code}"),
        (None, Some(signal)) => format!("signal {signal}"),
        (None, None) => "no code".to_string(),
    }
}

/// The journal, followed by a task of its own.
pub(super) struct Journal {
    stop: oneshot::Sender<()>,
    lost: oneshot::Receiver<()>,
    task: JoinHandle<()>,
}

impl Journal {
    /// Follow it, into `queue`, from the line after `last`, which is the one of
    /// [`can_be_read`]: nothing written since that answer is lost.
    pub(super) fn follow(environment: &Environment, last: String, queue: Arc<EventRing>) -> Self {
        let (stop, stopped) = oneshot::channel();
        let (given_up, lost) = oneshot::channel();
        let mut follower = Follower {
            program: environment.journalctl.clone(),
            reader: Reader::new(&environment.accounts),
            queue,
            tally: Tally::default(),
            last,
            ends: Ends::default(),
            running: None,
            again_at: None,
        };
        // Before this returns, so that it follows when the service is ready.
        follower.start();
        let task = tokio::spawn(follower.run(stopped, given_up));
        Journal { stop, lost, task }
    }

    /// Resolves when the agent does not go on reading it, with the reason.
    pub(super) async fn lost(&mut self) -> Loss {
        match (&mut self.lost).await {
            Ok(()) => Loss::TooManyEnds,
            Err(_) => Loss::Fault,
        }
    }

    /// End `journalctl`, and tell what is held.
    pub(super) async fn stop(self) {
        let _ = self.stop.send(());
        let _ = self.task.await;
    }
}

/// What reads it.
struct Follower {
    program: PathBuf,
    reader: Reader,
    queue: Arc<EventRing>,
    tally: Tally,
    /// The cursor that a `journalctl` starts after, until a line is read.
    last: String,
    ends: Ends,
    running: Option<Running>,
    again_at: Option<Instant>,
}

/// A `journalctl` that follows.
struct Running {
    process: Child,
    output: ChildStdout,
    /// The same pipe, to see what is in it now.
    pipe: File,
}

impl Running {
    fn of(mut process: Child) -> io::Result<Self> {
        let output = process.stdout.take().expect("its output is a pipe");
        let pipe = File::from(output.as_fd().try_clone_to_owned()?);
        Ok(Running {
            process,
            output,
            pipe,
        })
    }

    /// All that is in the pipe now, if anything is, since `buffer` is what a
    /// pipe holds. It does not wait: the runtime made the pipe so.
    fn read_now(&mut self, buffer: &mut [u8]) -> usize {
        self.pipe.read(buffer).unwrap_or(0)
    }

    /// Whether it has ended. Its pipe does not say so while there is something
    /// in it to read.
    fn has_ended(&mut self) -> bool {
        !matches!(self.process.try_wait(), Ok(None))
    }
}

impl Follower {
    /// Until `stop`, or until whoever would send it is gone.
    async fn run(mut self, mut stop: oneshot::Receiver<()>, given_up: oneshot::Sender<()>) {
        let mut given_up = Some(given_up);
        let mut buffer = vec![0; PIPE];
        let mut check_at = Instant::now() + CHECK_EVERY;
        self.tell(Vec::new());
        loop {
            // Not a turn of its own below, where lines that never cease would
            // leave it none.
            if Instant::now() >= check_at {
                self.tally.check(self.reader.counts());
                check_at = Instant::now() + CHECK_EVERY;
            }
            let due = self.reader.next_due().map(Instant::from_std);
            tokio::select! {
                biased;
                _ = &mut stop => break,
                read = read_from(&mut self.running, &mut buffer) => match read {
                    Ok(read @ 1..) => self.arrived(&buffer[..read]),
                    Ok(0) | Err(_) => self.ended().await,
                },
                () = at(due) => {
                    // What arrived is read before what is due is told
                    // (Amendment 2027-01-01, item 6). The turn above may not
                    // know of it yet: a process that was stopped and goes on
                    // hears of its timers first.
                    let waits = match &mut self.running {
                        Some(running) => running.read_now(&mut buffer),
                        None => 0,
                    };
                    self.arrived(&buffer[..waits]);
                }
                () = at(self.again_at) => self.start(),
                () = sleep_until(check_at) => {}
            }
            if self.ends.are_too_many() {
                if let Some(given_up) = given_up.take() {
                    let _ = given_up.send(());
                }
            }
        }
        self.end(&mut buffer).await;
    }

    /// Read what arrived, and tell what it says and what is due. When the
    /// running one has ended that may not have been heard of yet, and what is
    /// due has no target by then (Amendment 2027-01-02, item 2).
    fn arrived(&mut self, bytes: &[u8]) {
        if self.running.as_mut().is_some_and(Running::has_ended) {
            self.reader.no_later_part_in_time();
        }
        let told = self.reader.read(bytes, Instant::now().into_std());
        self.tell(told);
    }

    /// Start a `journalctl` that follows, after the last line that was read.
    /// One that does not start has ended.
    fn start(&mut self) {
        self.again_at = None;
        let last = self.reader.cursor().unwrap_or(&self.last);
        let started = journalctl(&self.program)
            .arg("--follow")
            .arg(format!("--after-cursor={last}"))
            .args(["--output=json", FIELDS])
            .args(
                SSH_PATHS
                    .iter()
                    .chain(&SUDO_PATHS)
                    .map(|path| format!("_EXE={path}")),
            )
            .arg("+")
            .args(
                SSH_NAMES
                    .iter()
                    .chain(&SUDO_NAMES)
                    .map(|name| format!("SYSLOG_IDENTIFIER={name}")),
            )
            .spawn()
            .and_then(Running::of);
        match started {
            Ok(running) => self.running = Some(running),
            Err(e) => self.one_more_end(&e.to_string()),
        }
    }

    /// The running one has closed its output.
    async fn ended(&mut self) {
        self.reader.source_ended();
        let Some(Running { mut process, .. }) = self.running.take() else {
            return;
        };
        let end = match timeout(GONE_BOUND, process.wait()).await {
            Ok(Ok(status)) => how_it_ended(status),
            Ok(Err(e)) => e.to_string(),
            // It goes on with nowhere to write. It is ended as it is let go.
            Err(_) => "its output closed".to_string(),
        };
        self.one_more_end(&end);
    }

    /// Count an end, and start another unless it is one too many. The log
    /// has how it ended, and never what it printed.
    fn one_more_end(&mut self, ended_with: &str) {
        let now = Instant::now();
        self.ends.one_more(now);
        if self.ends.are_too_many() {
            tracing::error!(ended_with, "journalctl ended too often; the agent ends");
        } else {
            tracing::warn!(ended_with, "journalctl ended; it is started again");
            self.again_at = Some(now + AGAIN_AFTER);
        }
    }

    /// Put what was told in the queue, which drops its oldest when it is full
    /// and counts it.
    fn tell(&mut self, told: Vec<LinuxLogon>) {
        for logon in told {
            self.queue.enqueue_or_drop(logon);
        }
        self.tally.accounts(self.reader.accounts_read());
    }

    /// End the running one, read what it had written, and tell what is held. A
    /// refusal of sudo has no target then: the rest of it may not have come.
    async fn end(mut self, buffer: &mut [u8]) {
        self.reader.no_later_part_in_time();
        if let Some(mut running) = self.running.take() {
            let _ = running.process.start_kill();
            let gone = Instant::now() + GONE_BOUND;
            while let Ok(Ok(read @ 1..)) = timeout_at(gone, running.output.read(buffer)).await {
                let now = Instant::now().into_std();
                let told = self.reader.read(&buffer[..read], now);
                self.tell(told);
            }
            let _ = timeout_at(gone, running.process.wait()).await;
        }
        let told = self.reader.stop();
        self.tell(told);
    }
}

/// What the running one writes; nothing ever, without one.
async fn read_from(running: &mut Option<Running>, buffer: &mut [u8]) -> io::Result<usize> {
    match running {
        Some(running) => running.output.read(buffer).await,
        None => pending().await,
    }
}

/// Resolves at `instant`; never, without one.
async fn at(instant: Option<Instant>) {
    match instant {
        Some(instant) => sleep_until(instant).await,
        None => pending().await,
    }
}

/// When `journalctl` ended, the last times.
#[derive(Default)]
struct Ends(VecDeque<Instant>);

impl Ends {
    /// Count one more, at `now`.
    fn one_more(&mut self, now: Instant) {
        self.0.retain(|end| now.duration_since(*end) < WITHIN);
        self.0.push_back(now);
    }

    fn are_too_many(&self) -> bool {
        self.0.len() >= ENDS
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::etw::RingEvent;

    /// A stop finds a refusal of sudo that is due and a last line to read, and
    /// the `journalctl` that wrote it has ended, which nobody has heard of: the
    /// rest of the refusal may never have come.
    #[test]
    fn linux_ac_010_a_stop_after_an_end_that_was_not_heard_of() {
        let folder = tempfile::tempdir().expect("a folder");
        let path = |name: &str| folder.path().join(name);
        let line = |message: &str| {
            let line = serde_json::json!({
                "__CURSOR": "a-cursor",
                "__REALTIME_TIMESTAMP": "1798747646394501",
                "_EXE": "/usr/bin/sudo",
                "_UID": "1002",
                "_PID": "8",
                "SYSLOG_IDENTIFIER": "sudo",
                "MESSAGE": message,
            });
            format!("{line}\n")
        };
        let accounts = "root:x:0:0::/:/bin/sh\nbob:x:1002:1002::/:/bin/sh\n";
        std::fs::write(path("passwd"), accounts).expect("the accounts");
        std::fs::write(path("line"), line("bob : TTY=pts/0 ;")).expect("a line");
        let queue = Arc::new(EventRing::new(16));
        let mut follower = Follower {
            program: PathBuf::new(),
            reader: Reader::new(path("passwd")),
            queue: Arc::clone(&queue),
            tally: Tally::default(),
            last: String::new(),
            ends: Ends::default(),
            running: None,
            again_at: None,
        };
        let refused = line("bob : user NOT in sudoers ; PWD=/ ; USER=root ; COMMAND=/bin/true");
        let before = Instant::now().into_std() - Duration::from_secs(3);
        assert!(follower.reader.read(refused.as_bytes(), before).is_empty());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        runtime.block_on(async {
            let process = Command::new("cat")
                .arg(path("line"))
                .stdout(Stdio::piped())
                .spawn()
                .expect("run cat");
            let mut running = Running::of(process).expect("its pipe");
            running.process.wait().await.expect("its end");
            follower.running = Some(running);
            follower.end(&mut vec![0; PIPE]).await;
        });
        let told = queue.drain_events();
        let [RingEvent::LinuxLogon { logon, .. }] = &told[..] else {
            panic!("one: {told:?}");
        };
        assert_eq!(logon.target_user, None);
    }

    /// A fault of the reader's own is not `journalctl`'s: its line says so,
    /// and its code is one that systemd starts again.
    #[test]
    fn linux_ac_010_a_fault_of_the_reader_is_not_a_fifth_end() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime");
        let lost = |gives_up: bool| {
            let (stop, _stopped) = oneshot::channel();
            let (given_up, lost) = oneshot::channel();
            runtime.block_on(async {
                let task = tokio::spawn(async move {
                    // What is not sent is dropped with its task, as by a panic.
                    let given_up = given_up;
                    if gives_up {
                        let _ = given_up.send(());
                    }
                });
                Journal { stop, lost, task }.lost().await.exit()
            })
        };
        let code_and_line = |exit| match exit {
            ServiceExit::Failed { code, line } => (code, line),
            other => panic!("{other:?}"),
        };
        let (code, line) = code_and_line(lost(true));
        assert_eq!(code, 18);
        assert!(line.contains("journalctl ended 5 times"), "{line}");
        let (code, line) = code_and_line(lost(false));
        assert_eq!(code, 1);
        assert!(!line.contains("journalctl"), "{line}");
    }

    /// The fifth end within five minutes, whichever those are, and no earlier
    /// one counts.
    #[test]
    fn linux_ac_010_five_ends_within_five_minutes() {
        let start = Instant::now();
        let given_up = |seconds: &[u64]| -> Vec<bool> {
            let mut ends = Ends::default();
            seconds
                .iter()
                .map(|second| {
                    ends.one_more(start + Duration::from_secs(*second));
                    ends.are_too_many()
                })
                .collect()
        };
        assert_eq!(
            given_up(&[0, 1, 2, 3, 4]),
            [false, false, false, false, true]
        );
        assert_eq!(
            given_up(&[0, 100, 200, 299, 300]),
            [false, false, false, false, false],
            "the first is five minutes old"
        );
        assert_eq!(
            given_up(&[0, 100, 200, 299, 300, 301, 302]),
            [false, false, false, false, false, true, true]
        );
    }

    /// linux_ac_009: at every level, no line of the log has any of what it
    /// reads, nor what a `journalctl` prints.
    #[test]
    fn linux_ac_009_no_line_of_the_log_has_any_of_what_is_read() {
        let folder = tempfile::tempdir().expect("a folder");
        let path = |name: &str| folder.path().join(name);
        let line = serde_json::json!({
            "__CURSOR": "a-cursor",
            "__REALTIME_TIMESTAMP": "1798747646394501",
            "_EXE": "/usr/sbin/sshd",
            "_UID": "0",
            "_PID": "7",
            "SYSLOG_IDENTIFIER": "sshd",
            "MESSAGE": "Accepted password for alice from 198.51.100.7 port 41612 ssh2",
        });
        std::fs::write(path("line"), format!("{line}\nwhat-it-printed\n")).expect("a line");
        std::fs::write(path("passwd"), "alice:x:1001:1001::/:/bin/sh\n").expect("the accounts");
        // Written by a process of its own: this one may not run what another
        // thread's child still has open to write (ETXTBSY).
        let text = "printf '#!/bin/sh\\ncat %s/line\\nexit 3\\n' \"$0\" > \"$0/journalctl\"
                    chmod 755 \"$0/journalctl\"";
        let written = std::process::Command::new("sh")
            .args(["-c", text])
            .arg(folder.path())
            .status();
        assert!(written.expect("run sh").success());

        let environment = Environment {
            journalctl: path("journalctl"),
            accounts: path("passwd"),
            ..Environment::system()
        };
        let queue = Arc::new(EventRing::new(16));
        let (told, lines) = crate::test_log::capture(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a runtime");
            runtime.block_on(async {
                let last = can_be_read(&environment.journalctl).await;
                let last = last.expect("a line of root's");
                assert_eq!(last, "a-cursor");
                let mut journal = Journal::follow(&environment, last, Arc::clone(&queue));
                let lost = timeout(Duration::from_secs(20), journal.lost()).await;
                lost.expect("it gives up at the fifth end");
                journal.stop().await;
            });
            queue.len()
        });
        assert_eq!(told, 5, "one each time");
        assert_eq!(lines.len(), 5, "{lines:#?}");
        let log = serde_json::json!(lines).to_string();
        for word in ["alice", "198.51", "Accepted", "what-it-printed", "a-cursor"] {
            assert!(!log.contains(word), "{word} in {log}");
        }
    }
}
