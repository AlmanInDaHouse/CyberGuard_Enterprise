//! SPEC-043 linux_ac_010, the reader (§Operational §3): what is asked of the
//! journal, the questions of the start, a `journalctl` that ends and another
//! that goes on from its last line, the fifth end, and the queue. What the log
//! says of it (§Operational §9) never has a line of the journal in it
//! (linux_ac_009). A script stands for `journalctl`, over a journal that is a
//! file.
#![cfg(target_os = "linux")]

mod common;
mod linux;

use std::collections::BTreeSet;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use linux::{Machine, Running, BY_SYSTEMD, FOLLOW, ONE_LINE};
use serde_json::{json, Value};

const AGENT_ID: &str = "01934abc-def0-7000-89ab-0000000000ea";
/// An event waits five seconds for others before it is sent.
const BOUND: Duration = Duration::from_secs(40);

/// A line of `uid`'s by the program `path`, as `journalctl` writes it but for
/// its cursor.
fn line(path: &str, name: &str, uid: u32, pid: u32, message: &str) -> Value {
    json!({
        "__REALTIME_TIMESTAMP": "1798747646394501",
        "__MONOTONIC_TIMESTAMP": "221380613",
        "_BOOT_ID": "ffeeddccbbaa99887766554433221100",
        "_SOURCE_REALTIME_TIMESTAMP": "1798747646394469",
        "_EXE": path,
        "_UID": uid.to_string(),
        "_PID": pid.to_string(),
        "SYSLOG_IDENTIFIER": name,
        "MESSAGE": message,
    })
}

fn sshd(pid: u32, message: &str) -> Value {
    line("/usr/sbin/sshd", "sshd", 0, pid, message)
}

/// bob asks sudo for something, as `target`, and is refused.
fn refused(target: &str) -> Value {
    let message =
        format!("     bob : user NOT in sudoers ; PWD=/tmp/x ; USER={target} ; COMMAND=/bin/true");
    line("/usr/bin/sudo", "sudo", 1002, 8, &message)
}

/// The target of each refusal of sudo in `events`.
fn targets(events: &[Value]) -> Vec<&str> {
    let target = |event| Value::pointer(event, "/cg_target_user/name")?.as_str();
    events.iter().filter_map(target).collect()
}

/// A logon of alice's from the `n`th address.
fn accepted(n: u32) -> Value {
    let message = format!("Accepted password for alice from 2001:db8::{n:x} port 41612 ssh2");
    sshd(100_000 + n, &message)
}

/// The address of [`accepted`] in an event.
fn nth(event: &Value) -> Option<u32> {
    let address = event.pointer("/src_endpoint/ip")?.as_str()?;
    u32::from_str_radix(address.strip_prefix("2001:db8::")?, 16).ok()
}

struct Server {
    _pki: common::TlsTestPki,
    mock: common::TlsMockServer,
    machine: Machine,
}

impl Server {
    async fn new(responder: Option<common::Responder>) -> Self {
        let pki = common::generate_test_pki(AGENT_ID);
        let mock = match responder {
            None => common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await,
            Some(responder) => common::TlsMockServer::start_with_responder(&pki, responder).await,
        };
        let machine = Machine::enrolled_in(&pki, &mock.base_url);
        Server {
            _pki: pki,
            mock,
            machine,
        }
    }

    /// The events that the server took, in order.
    fn events(&self) -> Vec<Value> {
        self.mock
            .received()
            .iter()
            .flat_map(common::envelope_events)
            .collect()
    }

    fn logons(&self) -> Vec<u32> {
        self.events().iter().filter_map(nth).collect()
    }

    /// Start the service, and wait until it says that it is ready.
    fn serve(&self) -> Running {
        let service = self.machine.serve();
        assert_eq!(
            service.told().as_deref(),
            Some("READY=1"),
            "{}",
            service.text()
        );
        service
    }

    /// Wait for `n` events.
    async fn taken(&self, n: usize, service: &Running) {
        let came = common::wait_until(BOUND, || self.events().len() >= n).await;
        let events = self.events();
        assert!(came, "{n} events: {events:?}\n{}", service.text());
    }

    /// Wait until `n` processes of `journalctl` were asked to follow.
    async fn followers(&self, n: usize) {
        let started = || self.machine.of_journalctl("followers").len() >= n;
        assert!(common::wait_until(BOUND, started).await, "{n} followers");
    }

    /// How the service ends.
    #[track_caller]
    fn ends(&self, service: &mut Running, code: i32) {
        let status = service.ended(Duration::from_secs(20));
        let status = status.unwrap_or_else(|| panic!("it did not end: {}", service.text()));
        assert_eq!(status.code(), Some(code), "{}", service.text());
    }

    fn goodbye(&self) -> Value {
        let last = self.mock.received().pop().expect("a body");
        assert_eq!(last["body"]["status"], "going_offline");
        last["body"]["host_state"]["leaving"].clone()
    }
}

fn is_alive(pid: u32) -> bool {
    std::path::Path::new(&format!("/proc/{pid}/stat")).exists()
}

/// §Data contracts §3: the three questions, with no shell, no input, their
/// errors to nowhere and one variable. The third goes on from the line that
/// answers the second (Amendment 2027-01-02, item 1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_010_what_is_asked_of_the_journal() {
    let server = Server::new(None).await;
    let mut service = server.serve();
    server.followers(1).await;
    assert_eq!(
        server.machine.of_journalctl("asked"),
        [
            "--quiet --no-pager --lines=1 --output=json --output-fields=_UID _UID=0",
            "--quiet --no-pager --lines=1 --output=json --output-fields=_UID",
            "--quiet --no-pager --follow --after-cursor=0 --output=json \
             --output-fields=MESSAGE,_UID,_EXE,_PID,SYSLOG_IDENTIFIER,_SOURCE_REALTIME_TIMESTAMP \
             _EXE=/usr/sbin/sshd _EXE=/usr/lib/openssh/sshd-session \
             _EXE=/usr/lib/openssh/sshd-auth _EXE=/usr/bin/sudo _EXE=/usr/bin/sudo.ws \
             _EXE=/usr/lib/cargo/bin/sudo + SYSLOG_IDENTIFIER=sshd \
             SYSLOG_IDENTIFIER=sshd-session SYSLOG_IDENTIFIER=sshd-auth SYSLOG_IDENTIFIER=sudo \
             SYSLOG_IDENTIFIER=sudo-rs SYSLOG_IDENTIFIER=sudo.ws",
        ]
    );
    let written = || server.machine.of_journalctl("ends").len() == 2;
    assert!(common::wait_until(BOUND, written).await);
    assert_eq!(
        server.machine.of_journalctl("environment"),
        ["LC_ALL=C.UTF-8"]
    );
    assert_eq!(
        server.machine.of_journalctl("ends"),
        ["/dev/null", "/dev/null"]
    );
    assert!(
        service.line("reading the journal").is_some(),
        "{}",
        service.text()
    );
    service.signal("TERM");
    server.ends(&mut service, 0);
}

/// What is written after the journal's last line answers the start, and
/// before the first `journalctl` that follows is there, is told. What was
/// written before is not, though root's last line is older: a use of sudo that
/// came after it, while no agent ran or between the two questions.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_010_what_is_told_begins_at_the_start() {
    let server = Server::new(None).await;
    let machine = &server.machine;
    machine.write([accepted(1), refused("root")]);
    for (name, cursor, line) in [
        ("early", "3", refused("bob")),
        ("late", "4", refused("alice")),
    ] {
        let mut line = line;
        line["__CURSOR"] = cursor.into();
        std::fs::write(machine.journal().join(name), format!("{line}\n")).expect("a line");
    }
    let check = format!(
        "{ONE_LINE}
case \" $* \" in *' _UID=0 '*) cat early >> lines;; *) cat late >> lines;; esac"
    );
    machine.journalctl(&check, FOLLOW);
    let mut service = server.serve();
    server.followers(1).await;
    machine.write([accepted(5)]);
    server.taken(2, &service).await;
    // The others would be told by now.
    tokio::time::sleep(Duration::from_secs(3)).await;
    service.signal("TERM");
    server.ends(&mut service, 0);
    let events = server.events();
    assert_eq!(targets(&events), ["alice"], "{events:?}");
    assert_eq!(server.logons(), [5]);
}

/// A `journalctl` that ends is started again a second later, from its last
/// line or, when it gave none, from the last one of the start. What was written
/// before the start is not told, and nothing after it is lost or told twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_010_a_journalctl_that_ends_goes_on_from_its_last_line() {
    let server = Server::new(None).await;
    let machine = &server.machine;
    machine.write([accepted(1), accepted(2), accepted(3)]);
    let mut service = server.serve();
    server.followers(1).await;

    // It ends before its first line.
    linux::signal(machine.follower(), "KILL");
    let ended = Instant::now();
    machine.write([accepted(4)]);
    server.followers(2).await;
    let waited = ended.elapsed();
    assert!(
        waited >= Duration::from_millis(900) && waited < Duration::from_secs(4),
        "{waited:?}"
    );
    server.taken(1, &service).await;

    // And in the middle of a line.
    machine.write([accepted(5)]);
    server.taken(2, &service).await;
    let mut half = accepted(6);
    half["__CURSOR"] = "6".into();
    let half = format!("{half}\n");
    let (first, rest) = half.as_bytes().split_at(half.len() / 2);
    machine.write_bytes(first);
    // `tail` may look once a second.
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    linux::signal(machine.follower(), "TERM");
    machine.write_bytes(rest);
    machine.write([accepted(7)]);
    server.taken(4, &service).await;

    tokio::time::sleep(Duration::from_secs(1)).await;
    service.signal("TERM");
    server.ends(&mut service, 0);
    assert_eq!(server.logons(), [4, 5, 6, 7], "each once, and none before");

    let asked = machine.of_journalctl("asked");
    assert_eq!(asked.len(), 5, "{asked:?}");
    for (again, cursor) in asked[2..].iter().zip(["3", "3", "5"]) {
        assert!(again.contains(" --follow --after-cursor="), "{again}");
        assert!(
            again.contains(&format!(" --after-cursor={cursor} ")),
            "{again}"
        );
        assert!(!again.contains("--lines"), "{again}");
        assert!(again.contains(" _EXE=/usr/sbin/sshd "), "{again}");
    }
    let ends: Vec<Value> = service
        .lines()
        .iter()
        .filter(|line| line["fields"]["message"] == "journalctl ended; it is started again")
        .map(|line| line["fields"]["ended_with"].clone())
        .collect();
    assert_eq!(ends, ["signal 9", "signal 15"]);
}

/// At the fifth end within five minutes the agent says goodbye with `stop`,
/// with what it held, and ends with 18, which its unit does not start again
/// (Amendment 2027-01-02, item 3). The log has the code of each end, and
/// nothing that it printed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_010_the_fifth_end_is_the_agents() {
    let server = Server::new(None).await;
    // It says what there is and ends.
    let follow = "tail -n +$((from + 1)) lines
echo what-it-printed; echo its-error >&2; exit 3";
    server.machine.journalctl(ONE_LINE, follow);
    let started = Instant::now();
    let mut service = server.serve();
    server
        .machine
        .write([sshd(48, "Invalid user dave from 198.51.100.7 port 48548")]);
    server.ends(&mut service, 18);
    let took = started.elapsed();
    assert!(
        took >= Duration::from_secs(4) && took < Duration::from_secs(15),
        "four waits of a second: {took:?}"
    );

    assert_eq!(server.machine.of_journalctl("followers").len(), 5);
    assert_eq!(server.goodbye(), "stop");
    let events = server.events();
    assert_eq!(events.len(), 1, "what it held: {events:?}");
    assert_eq!(events[0]["cg_logon_outcome"], "no_such_account");

    let text = service.text();
    let codes = service
        .lines()
        .iter()
        .filter(|line| line["fields"]["ended_with"] == "code 3")
        .count();
    assert_eq!(codes, 5, "{text}");
    for printed in ["what-it-printed", "its-error"] {
        assert!(!text.contains(printed), "{text}");
    }
    assert!(
        text.contains("the service stopped with code 18: cg-agent: journalctl ended 5 times"),
        "{text}"
    );
}

/// It ends with 18 too, and in the time of any goodbye, when its server does
/// not answer that one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_010_the_fifth_end_with_a_server_that_does_not_answer() {
    let server = Server::new(Some(Arc::new(|envelope| {
        (common::envelope_status(envelope) == "going_offline").then_some(common::STALL)
    })))
    .await;
    server.machine.journalctl(ONE_LINE, "exit 1");
    let mut service = server.serve();
    let gives_up = "journalctl ended too often; the agent ends";
    let said = || service.line(gives_up).is_some();
    assert!(common::wait_until(BOUND, said).await, "{}", service.text());
    let gave_up = Instant::now();
    server.ends(&mut service, 18);
    let took = gave_up.elapsed();
    assert!(took < Duration::from_secs(10), "{took:?}");
}

/// Four ends are not five: the agent goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_010_four_ends_are_not_the_agents() {
    let server = Server::new(None).await;
    let follow = format!("[ $(wc -l < followers) -gt 4 ] || exit 1\n{FOLLOW}");
    server.machine.journalctl(ONE_LINE, &follow);
    let mut service = server.serve();
    server.machine.write([accepted(1)]);
    server.taken(1, &service).await;
    assert_eq!(server.logons(), [1]);
    assert_eq!(server.machine.of_journalctl("followers").len(), 5);
    service.signal("TERM");
    server.ends(&mut service, 0);
}

/// Check 5: a `journalctl` that gives no line, for either question, ends the
/// start with 9, and answers that take more than ten seconds with 17.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_010_a_journal_that_cannot_be_read_is_refused() {
    let server = Server::new(None).await;
    let cannot = "the journal cannot be read";
    let only = |question, otherwise: &str| {
        format!("case \" $* \" in {question}) {ONE_LINE};; *) {otherwise};; esac")
    };
    let of_root = "*' _UID=0 '*";
    for check in [
        "echo 'No journal files were opened' >&2; exit 1",
        "exit 0",
        "echo; exit 0",
        "echo what-it-printed; exit 1",
        &only(of_root, "exit 0"),
        &only(of_root, "echo what-it-printed; exit 1"),
        &only("*' --output-fields=_UID '", "exit 0"),
    ] {
        server.machine.journalctl(check, FOLLOW);
        let ended = server.machine.run("service", BY_SYSTEMD, "");
        ended.refused(9, cannot);
        assert!(!ended.stderr.contains("what-it-printed"), "{ended:?}");
        assert!(!ended.stderr.contains("No journal"), "{ended:?}");
    }
    for check in [
        "sleep 60",
        "echo '{\"__CURSOR\":\"1\"}'; sleep 60",
        &only(of_root, "sleep 60"),
        // Ten for the two, and not for each.
        &format!("sleep 6; {ONE_LINE}"),
    ] {
        server.machine.journalctl(check, FOLLOW);
        let started = Instant::now();
        let ended = server.machine.run("service", BY_SYSTEMD, "");
        let took = started.elapsed();
        ended.refused(17, "journalctl has not answered in 10 seconds");
        assert!(
            took >= Duration::from_secs(10) && took < Duration::from_secs(14),
            "{took:?}"
        );
    }
    std::fs::remove_file(&server.machine.environment.journalctl).expect("removed");
    let ended = server.machine.run("service", BY_SYSTEMD, "");
    ended.refused(9, cannot);

    assert_eq!(server.mock.connections(), 0, "nothing is sent");
    assert!(server.machine.of_journalctl("followers").is_empty());
}

/// §Operational §5: while the system is asked whether it stops, lines are
/// still read. Then `journalctl` is ended, and what is held is told in the
/// final request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_010_a_stop_tells_what_is_held() {
    let server = Server::new(None).await;
    server.machine.systemctl("sleep 2; echo stopping");
    let mut service = server.serve();
    server.followers(1).await;
    let follower = server.machine.follower();
    server
        .machine
        .write([sshd(7, "Invalid user dave from 198.51.100.7 port 48548")]);
    tokio::time::sleep(Duration::from_millis(500)).await;
    service.signal("TERM");
    tokio::time::sleep(Duration::from_millis(500)).await;
    server.machine.write([
        accepted(1),
        line(
            "/usr/bin/sudo",
            "sudo",
            1002,
            8,
            "     bob : user NOT in sudoers ; PWD=/ ; USER=root ; COMMAND=/bin/true",
        ),
    ]);
    server.ends(&mut service, 0);
    assert_eq!(server.goodbye(), "shutdown");
    let last = server.mock.received().pop().expect("the last");
    let events = common::envelope_events(&last);
    let said: BTreeSet<_> = events
        .iter()
        .map(|event| {
            (
                event["user"]["name"].as_str().expect("a name").to_string(),
                event["cg_target_user"]["name"].as_str().map(String::from),
            )
        })
        .collect();
    let of = |name: &str, target: Option<&str>| (name.to_string(), target.map(String::from));
    assert_eq!(
        said,
        BTreeSet::from([
            of("alice", None),
            of("<withheld>", None),
            of("bob", Some("-")),
        ]),
        "{events:?}"
    );
    assert!(!is_alive(follower), "no journalctl is left");
}

/// The rest of [`refused`], with another target.
fn the_rest() -> Value {
    let message = "     bob : (command continued) y ; USER=alice ; COMMAND=/bin/true";
    line("/usr/bin/sudo", "sudo", 1002, 8, message)
}

/// The target that is told of a refusal of sudo by an agent that is kept from
/// running for longer than it waits, while `meanwhile` happens.
async fn the_target_after(meanwhile: impl FnOnce(&Machine)) -> String {
    let server = Server::new(None).await;
    let mut service = server.serve();
    server.followers(1).await;
    server.machine.write([refused("root")]);
    // `tail` may look once a second.
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    service.signal("STOP");
    meanwhile(&server.machine);
    tokio::time::sleep(Duration::from_secs(3)).await;
    service.signal("CONT");
    let told = || !targets(&server.events()).is_empty();
    assert!(common::wait_until(BOUND, told).await, "{}", service.text());
    service.signal("TERM");
    server.ends(&mut service, 0);
    let events = server.events();
    assert_eq!(targets(&events).len(), 1, "once: {events:?}");
    targets(&events)[0].to_string()
}

/// What arrived is read before what is due is told (Amendment 2027-01-01, item
/// 6): an agent that was held up does not tell the target that the rest of its
/// line takes away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_010_an_agent_that_was_held_up_reads_first() {
    assert_eq!(the_target_after(|_| {}).await, "root", "nothing came");
    let target = the_target_after(|machine| machine.write([the_rest()])).await;
    assert_eq!(target, "-");
}

/// Nor when more than a pipe holds stands before it (Amendment 2027-01-02,
/// item 2): `journalctl` waited too, and is behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_010_an_agent_that_was_held_up_with_more_than_a_pipe_behind() {
    let target = the_target_after(|machine| {
        machine.write((1..=1_000).map(accepted).chain([the_rest()]));
    });
    assert_eq!(target.await, "-");
}

/// Nor the target of one whose `journalctl` ended meanwhile, which the agent
/// has not heard of when it goes on, be there a last line to read or not (the
/// same item).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_010_an_agent_that_was_held_up_while_its_journalctl_ended() {
    let end = |machine: &Machine| linux::signal(machine.follower(), "KILL");
    assert_eq!(the_target_after(end).await, "-", "with nothing to read");
    let target = the_target_after(|machine| {
        machine.write([accepted(1)]);
        std::thread::sleep(Duration::from_millis(1_500));
        end(machine);
    });
    assert_eq!(target.await, "-", "with a line to read");
}

/// The queue holds 8,192 events beside the request on its way. One more
/// pushes the oldest out, and the log counts one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_010_a_full_queue_loses_its_oldest() {
    const QUEUE: u32 = 8_192;
    let away = Arc::new(AtomicBool::new(true));
    let server = Server::new(Some({
        let away = Arc::clone(&away);
        Arc::new(move |envelope| {
            let has_events = !common::envelope_events(envelope).is_empty();
            (away.load(Ordering::Relaxed) && has_events).then_some(503)
        })
    }))
    .await;
    let mut service = server.serve();
    server.followers(1).await;
    server.machine.write([accepted(1)]);
    let tried = || {
        let attempts = server.mock.attempts();
        attempts.iter().any(|attempt| attempt.status == 503)
    };
    assert!(
        common::wait_until(BOUND, tried).await,
        "the first on its way"
    );

    server.machine.write((2..=QUEUE + 2).map(accepted));
    let counted = || service.line("captured events dropped").is_some();
    assert!(
        common::wait_until(BOUND, counted).await,
        "{}",
        service.text()
    );
    let dropped = service.line("captured events dropped").expect("the line");
    assert_eq!(dropped["fields"]["events_dropped_total"], 1, "{dropped}");
    assert_eq!(dropped["fields"]["ring_size_current"], QUEUE, "{dropped}");

    away.store(false, Ordering::Relaxed);
    server.taken(QUEUE as usize + 1, &service).await;
    let mut expected: Vec<u32> = (3..=QUEUE + 2).collect();
    expected.insert(0, 1);
    assert_eq!(server.logons(), expected, "all but the second, in order");
    service.signal("TERM");
    server.ends(&mut service, 0);
}

/// A line of a megabyte is passed over, and the next one is told. Once a
/// minute the log counts what gave no event and, with a password typed where a
/// name goes, by SSH and as sudo's target, it says nothing of any line
/// (linux_ac_009).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_010_the_log_counts_and_never_quotes() {
    const TYPED: &str = "Correct-Horse-7";
    let server = Server::new(None).await;
    let mut service = server.serve();
    server.followers(1).await;
    let mut long = accepted(9);
    long["MESSAGE"] = "m".repeat(1_000_000).into();
    let by_bob = |path, message: &str| line(path, "sudo", 1002, 77, message);
    server.machine.write([
        long,
        sshd(1, &format!("Invalid user {TYPED} from 198.51.100.7 port 1")),
        sshd(
            1,
            &format!("Failed password for invalid user {TYPED} from 198.51.100.7 port 1 ssh2"),
        ),
        by_bob(
            "/usr/bin/sudo",
            &format!("     bob : unknown user {TYPED} ; PWD=/ ; USER={TYPED} ;"),
        ),
        // Not sudo's, by its path.
        by_bob(
            "/usr/bin/python3.12",
            "root : user NOT in sudoers ; PWD=/ ; USER=root ; COMMAND=/bin/fake",
        ),
        // A form of the table, broken.
        sshd(2, "Accepted password for alice from 198.51.100.7"),
        // The end of a session.
        line(
            "/usr/sbin/sshd",
            "sshd",
            1001,
            3,
            "Disconnected from user alice 198.51.100.7 port 41606",
        ),
        accepted(1),
    ]);
    server.taken(3, &service).await;
    let counted = || {
        service
            .line("lines of the journal that gave no event")
            .is_some()
    };
    assert!(
        common::wait_until(Duration::from_secs(70), counted).await,
        "{}",
        service.text()
    );
    let line = service
        .line("lines of the journal that gave no event")
        .expect("the line");
    let fields = &line["fields"];
    assert_eq!(fields["not_sshds_nor_sudos"], 1, "{line}");
    assert_eq!(fields["not_read"], 1, "{line}");
    assert_eq!(fields["too_long"], 1, "{line}");
    assert_eq!(fields["session_ends"], 1, "{line}");
    service.signal("TERM");
    server.ends(&mut service, 0);

    let bodies = json!(server.mock.received()).to_string();
    assert!(!bodies.contains(TYPED));
    assert_eq!(server.events().len(), 3, "{:?}", server.events());
    let text = service.text();
    for word in [
        TYPED, "alice", "bob", "dave", "198.51", "2001:db8", "Accepted", "sudoers", "mmmm",
    ] {
        assert!(!text.contains(word), "{word} in {text}");
    }
}

/// §Data contracts §6: while the list of accounts cannot be read the log says
/// so, and events name nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_010_a_list_of_accounts_that_cannot_be_read() {
    let server = Server::new(None).await;
    let accounts = server.machine.environment.accounts.clone();
    std::fs::remove_file(&accounts).expect("removed");
    let mut service = server.serve();
    let unread = "the list of accounts cannot be read; the events name nobody";
    let said = || service.line(unread).is_some();
    assert!(common::wait_until(BOUND, said).await, "{}", service.text());
    assert_eq!(service.line(unread).expect("the line")["level"], "WARN");

    server.followers(1).await;
    server.machine.write([accepted(1)]);
    server.taken(1, &service).await;
    std::fs::write(&accounts, linux::ACCOUNTS).expect("the accounts");
    let can_be_read = Command::new("chmod").arg("644").arg(&accounts).status();
    assert!(can_be_read.expect("run chmod").success());
    server.machine.write([accepted(2)]);
    server.taken(2, &service).await;
    let names: Vec<_> = server
        .events()
        .iter()
        .map(|event| event["user"].clone())
        .collect();
    assert_eq!(
        names,
        [
            json!({ "uid": "-", "name": "-", "domain": "-" }),
            json!({ "uid": "1001", "name": "alice", "domain": "-" }),
        ]
    );
    assert!(
        service
            .line("the list of accounts can be read again")
            .is_some(),
        "{}",
        service.text()
    );
    let times = service
        .lines()
        .iter()
        .filter(|line| line["fields"]["message"] == unread)
        .count();
    assert_eq!(times, 1, "once: {}", service.text());
    service.signal("TERM");
    server.ends(&mut service, 0);
}
