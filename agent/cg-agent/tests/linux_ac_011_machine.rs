//! SPEC-043 linux_ac_011, the agent's package on a real system and under its unit, with the
//! system's own OpenSSH and its sudos; and what linux_ac_002, 003 and 004 say of such a system.
//!
//! It installs a package and makes accounts, as root, so it runs in `package-ci` on a runner of
//! GitHub's, or in the container of `deploy/linux/test`, one test at a time. Anywhere else it
//! fails before it does anything.
#![cfg(target_os = "linux")]

mod common;
mod machine;

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use machine::people::{in_words, password_of, sudos, By, People, Sudo};
use machine::second::Second;
use machine::{
    field, measured, processes, run, run_with, shell, show, wait_until, Machine, ACCOUNT,
    CONFIGURATION, SOON, STATE, UNIT,
};
use serde_json::Value;

const MIB: u64 = 1024 * 1024;

#[test]
fn linux_ac_011_these_tests_act_nowhere_else() {
    machine::refuses_anywhere_else("linux_ac_011_these_tests_act_nowhere_else");
}

/// §Operational §7, line by line: what the package gives systemd is the SPEC's unit and no more,
/// and systemd has no complaint about it. It may have some about the units that this one names,
/// which are the system's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_011_the_unit_is_the_specs() {
    const LINES: &[&str] = &[
        "[Unit]",
        "Description=CyberGuard agent",
        "Wants=network-online.target",
        "After=network-online.target dbus.service systemd-journald.service",
        "StartLimitIntervalSec=0",
        "[Service]",
        "Type=notify",
        "ExecStart=/usr/bin/cg-agent --service",
        "TimeoutStartSec=30",
        "User=cg-agent",
        "Group=cg-agent",
        "SupplementaryGroups=systemd-journal",
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
        "NoNewPrivileges=yes",
        "StateDirectory=cg-agent",
        "StateDirectoryMode=0700",
        "UMask=0077",
        "ProtectSystem=strict",
        "ProtectProc=invisible",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "ProtectClock=yes",
        "ProtectControlGroups=yes",
        "ProtectHostname=yes",
        "ProtectKernelLogs=yes",
        "ProtectKernelModules=yes",
        "ProtectKernelTunables=yes",
        "RestrictNamespaces=yes",
        "RestrictRealtime=yes",
        "RestrictSUIDSGID=yes",
        "RemoveIPC=yes",
        "LockPersonality=yes",
        "MemoryDenyWriteExecute=yes",
        "KeyringMode=private",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        "SystemCallArchitectures=native",
        "SystemCallFilter=@system-service",
        "SystemCallFilter=~@privileged",
        "KillMode=mixed",
        "TimeoutStopSec=15",
        "Restart=on-failure",
        "RestartSec=60",
        "RestartPreventExitStatus=2 5 6 7 8 9 11 18",
        "CPUQuota=20%",
        "TasksMax=64",
        "OOMScoreAdjust=900",
        "MemorySwapMax=0",
        "LimitCORE=0",
        "SyslogIdentifier=cg-agent",
        "[Install]",
        "WantedBy=multi-user.target",
    ];
    let machine = Machine::take().await;
    machine.install();
    let unit = std::fs::read_to_string("/usr/lib/systemd/system/cg-agent.service");
    let unit = unit.expect("the package's unit");
    let (ceiling, mut lines): (Vec<&str>, Vec<&str>) = unit
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .partition(|line| line.starts_with("MemoryMax="));
    let mut expected = LINES.to_vec();
    lines.sort_unstable();
    expected.sort_unstable();
    assert_eq!(lines, expected);
    // The value is linux_ac_011_what_it_costs's, and one of three (§Operational §7).
    let [ceiling] = ceiling[..] else {
        panic!("one ceiling: {ceiling:?}");
    };
    let values = ["MemoryMax=64M", "MemoryMax=128M", "MemoryMax=256M"];
    assert!(values.contains(&ceiling), "{ceiling}");
    let verified = run(&["systemd-analyze", "verify", "--recursive-errors=no", UNIT]);
    let said = format!("{}\n{}", verified.out, verified.err);
    let own: Vec<_> = said
        .lines()
        .filter(|line| line.contains("cg-agent"))
        .collect();
    assert_eq!((verified.code, own), (Some(0), Vec::new()), "{said}");
}

/// §Operational §1 under the unit: each fault alone fails `systemctl start`, ends the agent with
/// its code and one line in the journal, and sends nothing. One that a person has to put right is
/// not tried again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_002_each_fault_ends_the_start_with_its_code() {
    let machine = Machine::take().await;
    machine.install();
    machine.configure();
    machine.enroll(&machine.token).ok();
    let sound = machine.keep();
    let another = common::generate_test_pki(common::TEST_AGENT_ID);
    let one_more = machine.work().join("one-more.pem");
    std::fs::write(&one_more, &another.trust_anchor_pem).expect("a certificate");
    let one_more = format!("cat {} >> server-ca.pem", one_more.display());

    for (reason, code, change, unit) in [
        (
            "it holds a key other than server.url",
            2,
            "echo 'trust_anchor_path = \"x\"' >> agent.toml",
            "",
        ),
        (
            "agent.toml can be written by others than its owner",
            2,
            "chmod g+w agent.toml",
            "",
        ),
        (
            "agent.toml is a link",
            2,
            "mv agent.toml /etc/cyberguard/there; ln -s there agent.toml",
            "",
        ),
        (
            "the certificates of server-ca.pem are not exactly those of the fingerprints",
            2,
            &one_more,
            "",
        ),
        (
            "agent.toml is not owned by user 0",
            2,
            "chown cg-agent agent.toml",
            "",
        ),
        (
            "key.dat has mode 0640 and not 0600",
            5,
            "chmod 0640 /var/lib/cg-agent/identity/key.dat",
            "",
        ),
        (
            "key.dat has more than one link",
            5,
            "ln /var/lib/cg-agent/identity/key.dat /var/lib/cg-agent/other",
            "",
        ),
        (
            "this server is not enrolled: run cg-agent --enroll",
            2,
            "rm -r /var/lib/cg-agent/identity",
            "",
        ),
        ("the service must not run as root", 9, "", "User=root"),
        (
            "the service must hold no capability",
            9,
            "",
            "CapabilityBoundingSet=CAP_NET_BIND_SERVICE\nAmbientCapabilities=CAP_NET_BIND_SERVICE",
        ),
        (
            "the journal cannot be read: journalctl gave no line",
            9,
            "",
            "SupplementaryGroups=",
        ),
    ] {
        shell(&format!("cd {CONFIGURATION}; {change}")).ok();
        machine.override_unit(unit);
        let before = machine.said().len();
        let started = run(&["systemctl", "start", "cg-agent"]);
        assert_eq!(started.code, Some(1), "{reason}: {started:?}");
        assert_eq!(show("ExecMainStatus"), code.to_string(), "{reason}");
        let state = (show("ActiveState"), show("SubState"));
        assert_eq!(state, ("failed".into(), "failed".into()), "{reason}");
        let said = machine.said().split_off(before);
        // Its log begins with check 4, and its refusal is no line of it.
        let lines: Vec<_> = said.iter().filter(|line| !line.starts_with('{')).collect();
        assert!(
            matches!(lines[..], [line] if line.starts_with("cg-agent: ") && line.contains(reason)),
            "{reason}: {said:?}"
        );
        assert_eq!(machine.server.connections(), 0, "{reason}: nothing is sent");
        assert_eq!(processes(), [""; 0], "{reason}");
        sound.put_back();
    }

    // Whoever is not systemd.
    let alone = run(&["sudo", "-u", ACCOUNT, "cg-agent", "--service"]);
    assert_eq!(alone.code, Some(11), "{alone:?}");
    assert!(
        alone.err.contains("requires a start by systemd"),
        "{alone:?}"
    );
    assert_eq!(machine.server.connections(), 0);

    // A second agent, while the first goes on. That is tried again, since the lock may be let go.
    machine.starts().await;
    let second = "cg-agent-second.service";
    let copied = format!("/run/systemd/system/{second}");
    std::fs::copy("/usr/lib/systemd/system/cg-agent.service", copied).expect("a second unit");
    run(&["systemctl", "daemon-reload"]).ok();
    let started = run(&["systemctl", "start", second]);
    let of_second = |property: &str| {
        run(&[
            "systemctl",
            "show",
            second,
            "--value",
            "--property",
            property,
        ])
        .ok()
    };
    let (code, state) = (of_second("ExecMainStatus"), of_second("SubState"));
    let _ = run(&["systemctl", "stop", second]);
    std::fs::remove_file(format!("/run/systemd/system/{second}")).expect("its unit");
    run(&["systemctl", "daemon-reload"]).ok();
    assert_eq!(started.code, Some(1), "{started:?}");
    assert_eq!((&*code, &*state), ("10", "auto-restart"));
    assert_eq!(show("ActiveState"), "active");
}

/// The owner, the group, the mode and the links of a path.
fn guard(path: &str) -> (String, String, u32, u64) {
    let of = |kind: &str| run(&["stat", "--format", kind, path]).ok();
    let metadata = std::fs::symlink_metadata(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    (
        of("%U"),
        of("%G"),
        metadata.mode() & 0o7777,
        metadata.nlink(),
    )
}

/// What an enrollment that fails leaves in the agent's folder: nothing, or its lock.
#[track_caller]
fn nothing_is_written(case: &str) {
    let names: Vec<_> = std::fs::read_dir(STATE)
        .expect("the folder that the package makes")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    assert!(names.iter().all(|name| name == "lock"), "{case}: {names:?}");
}

/// The processes that have `text` in their arguments or their environment.
fn with_in_sight(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir("/proc").expect("/proc") {
        let path = entry.expect("an entry").path();
        for name in ["cmdline", "environ"] {
            let bytes = std::fs::read(path.join(name)).unwrap_or_default();
            if bytes
                .windows(text.len())
                .any(|window| window == text.as_bytes())
            {
                found.push(format!("{}/{name}", path.display()));
            }
        }
    }
    found
}

/// §Operational §2, from the operator's side: what does not enroll writes nothing and gives its
/// code; the operator's own line enrolls once; and the token is in no argument and no environment
/// while it is used, and in no file and no line of the journal after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_003_the_operators_line_enrolls_once() {
    let machine = Machine::take().await;
    machine.install();
    machine.configure();

    let token = &*machine.token;
    let root = run_with(Command::new("cg-agent").arg("--enroll"), token);
    assert_eq!(root.code, Some(9), "{root:?}");
    nothing_is_written("root");
    let empty = machine.enroll("");
    assert_eq!(empty.code, Some(2), "{empty:?}");
    nothing_is_written("an empty input");
    // `script` gives it a terminal, and ends with its code. It is not through sudo, which puts a
    // terminal of its own in between, and once did not end though what it ran had.
    let terminal = run(&[
        "script",
        "--quiet",
        "--return",
        "--command",
        "runuser -u cg-agent -- cg-agent --enroll",
        "/dev/null",
    ]);
    assert_eq!(terminal.code, Some(2), "{terminal:?}");
    assert!(
        terminal.out.contains("a terminal would show"),
        "{terminal:?}"
    );
    nothing_is_written("a terminal");
    assert_eq!(machine.enroll.connections(), 0, "none of them asks");
    machine.enroll.set_enroll_plan(vec![401]);
    let refused = machine.enroll(token);
    assert_eq!(refused.code, Some(3), "{refused:?}");
    nothing_is_written("a token that is refused");

    // Two answers that are tried again, so that it lasts some seconds.
    machine.enroll.reset_enroll();
    machine.enroll.set_enroll_plan(vec![503, 503]);
    let enrolled = std::thread::scope(|scope| {
        let enrolling = scope.spawn(|| machine.enroll(token));
        assert!(
            wait_until(SOON, || machine.enroll.enroll_received_count() > 0),
            "a request"
        );
        assert_eq!(processes().len(), 1, "it is there to be seen");
        assert!(!with_in_sight("--enroll").is_empty(), "the search finds");
        assert_eq!(with_in_sight(token), [""; 0]);
        enrolling.join().expect("the operator's line")
    });
    assert_eq!(enrolled.code, Some(0), "{enrolled:?}");
    assert!(enrolled.out.contains(common::TEST_AGENT_ID), "{enrolled:?}");

    let own = (ACCOUNT.to_string(), ACCOUNT.to_string());
    for (path, mode) in [
        (STATE.to_string(), 0o700),
        (format!("{STATE}/identity"), 0o700),
    ] {
        let (user, group, bits, _) = guard(&path);
        assert_eq!(((user, group), bits), (own.clone(), mode), "{path}");
    }
    for name in ["cert.pem", "identity.json", "key.dat"] {
        let (user, group, mode, links) = guard(&format!("{STATE}/identity/{name}"));
        assert_eq!(
            ((user, group), mode, links),
            (own.clone(), 0o600, 1),
            "{name}"
        );
    }

    // One file that has it, to see that the search finds what there is.
    let planted = "/var/tmp/cg-machine-planted";
    std::fs::write(planted, token).expect("a file");
    let places = ["/etc", "/var/lib", "/var/log", "/var/tmp", "/root", "/home"];
    let search = [
        "grep",
        "--recursive",
        "--files-with-matches",
        "--no-messages",
        "--fixed-strings",
        "--",
        token,
    ];
    let found = run(&[&search[..], &places].concat()).out;
    std::fs::remove_file(planted).expect("the file");
    let found: Vec<_> = found.lines().collect();
    assert_eq!(found, [planted], "no other file has it");
    let journal = machine.journal();
    assert!(journal.contains("--enroll"), "sudo's line is there");
    assert!(!journal.contains(token), "no line has it");

    let connections = machine.enroll.connections();
    let again = machine.enroll("zz-another-token");
    assert_eq!(again.code, Some(5), "{again:?}");
    assert_eq!(machine.enroll.connections(), connections, "it does not ask");
    machine.starts().await;
    // Beside one that runs it is the lock that it meets first (Amendment 2027-01-02, item 5).
    let beside = machine.enroll("zz-another-token");
    assert_eq!(beside.code, Some(10), "{beside:?}");
    assert_eq!(machine.enroll.connections(), connections, "it does not ask");
}

/// §Operational §5: a stop of the unit says `stop`, and turning the system off says `shutdown`.
/// Either is over in time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn linux_ac_004_a_stop_says_one_word_and_a_shutdown_the_other() {
    let machine = Machine::running().await;
    let stopped = Instant::now();
    run(&["systemctl", "stop", "cg-agent"]).ok();
    assert!(stopped.elapsed() < Duration::from_secs(10));
    assert_eq!(show("Result"), "success");
    let last = machine.bodies().pop().expect("its goodbye");
    assert_eq!(last["status"], "going_offline");
    assert_eq!(last["host_state"]["leaving"], "stop");

    let second = machine.reports_after(Second::start).await;
    let first = machine.bodies().pop().expect("its first");
    assert_eq!(first["status"], "online");
    second.turn_off();
    let last = machine.bodies().pop().expect("its goodbye");
    assert_eq!(last["status"], "going_offline", "{}", second.log());
    assert_eq!(last["host_state"]["leaving"], "shutdown");
    let goodbyes = |bodies: &[Value]| {
        let leaving = |body: &&Value| body["status"] == "going_offline";
        bodies.iter().filter(leaving).count()
    };
    assert_eq!(goodbyes(&machine.bodies()), 2, "one for each");
}

/// ADR-0025 §Compliance: no capability, in none of its processes, and nothing left behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_011_it_holds_no_capability_and_leaves_nothing_behind() {
    let machine = Machine::running().await;
    let running = processes();
    assert_eq!(running.len(), 2, "itself and one journalctl: {running:?}");
    assert!(running.iter().any(|line| line.contains("journalctl")));
    for line in &running {
        let pid = line.split_whitespace().next().expect("a number");
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("its status");
        let field = |name: &str| {
            let line = status.lines().find_map(|line| line.strip_prefix(name));
            line.expect("the kernel's form").trim().to_string()
        };
        for set in ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"] {
            assert_eq!(field(set), "0000000000000000", "{set} of {line}");
        }
        assert_eq!(field("NoNewPrivs:"), "1", "{line}");
    }
    // The account alone does not read the journal: the unit gives it the group.
    let groups = run(&["id", "--name", "--groups", ACCOUNT]).ok();
    assert_eq!(groups, ACCOUNT);

    // Also when it is ended by force.
    run(&[
        "systemctl",
        "kill",
        "--kill-whom=main",
        "--signal=KILL",
        "cg-agent",
    ])
    .ok();
    assert!(wait_until(SOON, || show("SubState") == "auto-restart"));
    assert_eq!(processes(), [""; 0]);
    run(&["systemctl", "stop", "cg-agent"]).ok();
    machine
        .reports_after(|| run(&["systemctl", "start", "cg-agent"]).ok())
        .await;
    run(&["systemctl", "stop", "cg-agent"]).ok();
    assert_eq!(processes(), [""; 0]);
}

/// The `journalctl` that follows, by its number.
fn follower() -> Option<String> {
    let found = run(&["pgrep", "-u", ACCOUNT, "--exact", "journalctl"]);
    found.out.lines().next().map(String::from)
}

/// Amendment 2027-01-02, item 3: an agent whose `journalctl` ends five times says goodbye and ends
/// with 18, and systemd does not start it again, so that the alert of its silence comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_011_one_that_cannot_read_any_more_stays_ended() {
    let machine = Machine::running().await;
    let pid = show("MainPID");
    let mut last = None;
    for end in 1..=5 {
        let another = || follower().filter(|now| Some(now) != last.as_ref());
        assert!(
            wait_until(SOON, || another().is_some()),
            "the one of end {end}"
        );
        let one = another().expect("it is there");
        assert_eq!(show("MainPID"), pid, "end {end}: the agent goes on");
        run(&["kill", "-KILL", &one]).ok();
        last = Some(one);
    }
    assert!(wait_until(SOON, || show("MainPID") == "0"), "it ends");
    let ended = || (show("ActiveState"), show("ExecMainStatus"));
    let for_good = ("failed".to_string(), "18".to_string());
    assert_eq!(ended(), for_good);
    let goodbye = machine.bodies().pop().expect("its goodbye");
    assert_eq!(goodbye["status"], "going_offline");
    assert_eq!(goodbye["host_state"]["leaving"], "stop");
    // Longer than the minute after which systemd starts one that it starts again.
    let sent = machine.server.attempts().len();
    std::thread::sleep(Duration::from_secs(70));
    assert_eq!(ended(), for_good);
    assert_eq!(machine.server.attempts().len(), sent, "it is silent");

    machine
        .reports_after(|| run(&["systemctl", "start", "cg-agent"]).ok())
        .await;
}

/// What the agent told, in the tests' words. What another account of the system did with sudo
/// meanwhile, as a runner's own may, is true and is not of the tests.
fn told(machine: &Machine) -> Vec<String> {
    let of_others = |words: &String| {
        let mut words = words.split(' ');
        words.next() == Some("sudo")
            && words
                .nth(1)
                .is_some_and(|who| machine.others.iter().any(|other| other == who))
    };
    let bodies = machine.bodies();
    let events = bodies
        .iter()
        .filter_map(|body| body["events"].as_array())
        .flatten();
    events
        .map(in_words)
        .filter(|words| !of_others(words))
        .collect()
}

/// Everything that somebody does on the machine, and what the agent has to tell of it.
struct Day<'a> {
    machine: &'a Machine,
    people: &'a People,
    expected: Vec<String>,
}

impl Day<'_> {
    /// Somebody tries to enter by SSH. In what it tells, `@` is the address that they come from.
    #[track_caller]
    fn enters(&mut self, who: &str, by: By<'_>, tells: &[&str]) {
        // An address of its own for each, so that none is taken for another.
        let address = format!("127.0.1.{}", self.expected.len() + 1);
        let accepted = tells.iter().any(|words| words.starts_with("accepted"));
        let said = self.people.enter(who, &address, by);
        let code = if accepted { 0 } else { 255 };
        assert_eq!(said.code, Some(code), "{who}, {tells:?}: {said:?}");
        for words in tells {
            self.expected
                .push(format!("ssh {}", words.replace('@', &address)));
        }
    }

    /// The same, for what the server writes in the last line of its process, which holds `mark`, or
    /// their address. The journal does not always know that line's program, and then it is only
    /// counted (§Operational §4). So it is done until the journal knows it.
    #[track_caller]
    fn enters_until_known(
        &mut self,
        who: &str,
        by: impl Fn() -> By<'static>,
        words: &str,
        mark: Option<&str>,
    ) {
        let address = format!("127.0.2.{}", self.expected.len() + 1);
        let words = format!("ssh {}", words.replace('@', &address));
        for _ in 0..30 {
            let said = self.people.enter(who, &address, by());
            assert_eq!(said.code, Some(255), "{who}, {words}: {said:?}");
            std::thread::sleep(Duration::from_millis(500));
            if self.journal_knew(mark.unwrap_or(&address)) {
                break;
            }
        }
        self.expected.push(words);
    }

    /// Whether the journal knows what program wrote the last line with `mark`.
    fn journal_knew(&self, mark: &str) -> bool {
        let journal = self.machine.journal();
        let mut lines = journal
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|line| {
                let text = line["MESSAGE"].as_str();
                text.is_some_and(|text| text.contains(mark))
            });
        let last = lines.next_back();
        last.is_some_and(|line| line["_EXE"].is_string())
    }

    /// Somebody uses a sudo.
    #[track_caller]
    fn uses(&mut self, sudo: Sudo, who: &str, words: &[&str], code: i32, tells: &[&str]) {
        self.uses_from(
            sudo,
            who,
            &password_of(who),
            Path::new("/"),
            words,
            code,
            tells,
        );
    }

    #[track_caller]
    #[allow(clippy::too_many_arguments)]
    fn uses_from(
        &mut self,
        sudo: Sudo,
        who: &str,
        password: &str,
        folder: &Path,
        words: &[&str],
        code: i32,
        tells: &[&str],
    ) {
        let said = self.people.sudo(sudo, who, password, folder, words);
        assert_eq!(said.code, Some(code), "{} {words:?}: {said:?}", sudo.path);
        for words in tells {
            self.expected.push(format!("sudo {words}"));
        }
    }
}

/// Each line of §Data contracts §5 that the system's own programs can write arrives as its event,
/// and nothing else does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn linux_ac_011_each_logon_arrives_and_nothing_else() {
    const WRONG: &str = "another-one";
    let machine = Machine::take().await;
    let people = People::arrive(machine.work());
    machine.install();
    machine.configure();
    machine.enroll(&machine.token).ok();
    // Before the start, which is not told.
    people.enter("alice", "127.0.0.9", By::Key).ok();
    machine.starts().await;
    let mut day = Day {
        machine: &machine,
        people: &people,
        expected: Vec::new(),
    };

    let [alice, carol, eva] = ["alice", "carol", "eva"].map(password_of);
    let (alice, carol, eva) = (&[&*alice][..], &[&*carol][..], &[&*eva][..]);
    day.enters("alice", By::Password(alice), &["accepted password alice @"]);
    day.enters(
        "alice",
        By::Questions(alice),
        &["accepted keyboard-interactive/pam alice @"],
    );
    day.enters("alice", By::Key, &["accepted publickey alice @"]);
    day.enters(
        "alice",
        By::Password(&[WRONG]),
        &["wrong_credential password alice @"],
    );
    day.enters(
        "alice",
        By::Password(&[WRONG, "one-more", "and-another"]),
        &["wrong_credential password alice @"; 3],
    );
    day.enters(
        "alice",
        By::Password(&[WRONG, alice[0]]),
        &[
            "wrong_credential password alice @",
            "accepted password alice @",
        ],
    );
    day.enters(
        "alice",
        By::Questions(&[WRONG]),
        &["wrong_credential keyboard-interactive/pam alice @"],
    );
    day.enters(
        "dave",
        By::Password(&[WRONG]),
        &["no_such_account password <withheld> @"],
    );
    day.enters(
        "Typed-Password-9",
        By::Password(&["x"]),
        &["no_such_account password <withheld> @"],
    );
    day.enters(
        "dave",
        By::OtherKeys(1),
        &["no_such_account - <withheld> @"],
    );
    day.enters(
        "carol",
        By::Password(carol),
        &["not_allowed password carol @"],
    );
    day.enters("carol", By::Key, &["not_allowed - carol @"]);
    day.enters("eva", By::Password(eva), &["not_allowed password eva @"]);
    day.enters(
        "eva",
        By::Questions(eva),
        &["not_allowed keyboard-interactive/pam eva @"],
    );
    // OpenSSH says nothing of a refused key until they are all spent.
    day.enters("alice", By::OtherKeys(6), &["wrong_credential - alice @"]);
    for (who, words) in [("alice", "unknown - alice @"), ("root", "unknown - root @")] {
        day.enters_until_known(who, || By::OtherKeys(1), words, None);
    }
    // The line of an expired account with the right key has no address (SPEC-043, Context 3).
    let denied = Some("Access denied for user eva");
    day.enters_until_known("eva", || By::Key, "not_allowed - eva ?", denied);

    let named = people.folder("x ; USER=carol ; COMMAND=x y");
    let long = "one ; USER=carol ; COMMAND=two ".repeat(200);
    for sudo in sudos() {
        day.uses(
            sudo,
            "alice",
            &["/usr/bin/true", "a-secret"],
            0,
            &["accepted alice root"],
        );
        day.uses(
            sudo,
            "alice",
            &["-u", "bob", "/usr/bin/true"],
            0,
            &["accepted alice bob"],
        );
        day.uses(sudo, "alice", &["-i", "true"], 0, &["accepted alice root"]);
        day.uses(
            sudo,
            "alice",
            &["/usr/bin/true", &long],
            0,
            &["accepted alice root"],
        );
        day.uses(sudo, "fay", &["/usr/bin/id"], 0, &["accepted fay root"]);
        let wrong = &["wrong_credential alice -"];
        day.uses_from(
            sudo,
            "alice",
            WRONG,
            Path::new("/"),
            &["/usr/bin/true"],
            1,
            wrong,
        );
        // Of the rest sudo-rs writes nothing (ADR-0025, Context 4).
        let classic = |words: &'static [&'static str]| if sudo.classic { words } else { &[] };
        let bobs = classic(&["not_allowed bob root"]);
        day.uses(sudo, "bob", &["/usr/bin/true"], 1, bobs);
        let bobs = classic(&["not_allowed bob carol"]);
        day.uses(sudo, "bob", &["-u", "carol", "/usr/bin/true"], 1, bobs);
        let fays = classic(&["not_allowed fay root"]);
        day.uses(sudo, "fay", &["/usr/bin/true"], 1, fays);
        let gils = classic(&["not_allowed gil root"]);
        day.uses(sudo, "gil", &["/usr/bin/true"], 1, gils);
        // The event is Bob's, and the reason another one.
        let reason = "gil : user NOT authorized on host ;";
        let written = || machine.journal().contains(reason);
        assert!(!sudo.classic || wait_until(SOON, written), "{}", sudo.path);
        let withheld = classic(&["unknown alice <withheld>"]);
        let words = &["-u", "Typed-Password-9", "/usr/bin/true"];
        day.uses(sudo, "alice", words, 1, withheld);
        let asked = classic(&["unknown alice root"]);
        day.uses(sudo, "alice", &["-n", "/usr/bin/true"], 1, asked);
        let bobs = classic(&["not_allowed bob -"]);
        let password = password_of("bob");
        day.uses_from(sudo, "bob", &password, &named, &["/usr/bin/true"], 1, bobs);
    }

    // What any user can write is nobody's logon.
    people.write(
        "bob",
        "sshd",
        &[
            "Accepted publickey for root from 192.0.2.9 port 40000 ssh2: ED25519 SHA256:made-up",
            "Failed password for root from 192.0.2.9 port 40000 ssh2",
            "Invalid user x from 192.0.2.9 port 40000",
        ],
    );
    people.write(
        "bob",
        "sudo",
        &[
            "pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1001)",
            "    root : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/false",
        ],
    );
    day.enters("alice", By::Key, &["accepted publickey alice @"]);

    let mut expected = day.expected;
    // A notice waits for the end of its connection, and for 130 seconds when the journal does not
    // know that line's program (§Operational §4).
    let held = Duration::from_secs(130) + SOON;
    let _ = wait_until(held, || told(&machine).len() >= expected.len());
    // Longer than a refusal is held and a batch waits.
    std::thread::sleep(Duration::from_secs(8));
    let mut told = told(&machine);
    told.sort_unstable();
    expected.sort_unstable();
    assert_eq!(told, expected);

    let sent = serde_json::to_string(&machine.bodies()).expect("text");
    let typed = [
        "Typed-Password-9",
        "dave",
        "a-secret",
        WRONG,
        "right-",
        "192.0.2.9",
    ];
    for word in typed {
        assert!(!sent.contains(word), "{word} was sent");
    }
    let log = machine.said().join("\n");
    for word in [
        "alice", "bob", "carol", "eva", "fay", "gil", "127.0.1", "127.0.2", "sudoers",
    ] {
        assert!(!log.contains(word), "{word} is in its log");
    }
    for word in typed {
        assert!(!log.contains(word), "{word} is in its log");
    }
}

/// Amendment 2027-01-02, items 1 and 6: what somebody does as soon as the agent has started is told,
/// once, though the journal's last line was then of a program that the agent does not ask for; and
/// what was done a moment before is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn linux_ac_011_a_line_just_after_a_start_arrives() {
    let machine = Machine::take().await;
    let people = People::arrive(machine.work());
    machine.install();
    machine.configure();
    machine.enroll(&machine.token).ok();
    let mut expected = Vec::new();
    for round in 1..=3 {
        let (before, after) = (format!("127.0.4.{round}"), format!("127.0.5.{round}"));
        people.enter("alice", &before, By::Key).ok();
        people.write("bob", "another-program", &["a line of its own"]);
        machine.start().ok();
        // The first line of a key that is accepted is the one that is told.
        people.enter("alice", &after, By::Key).ok();
        expected.push(format!("ssh accepted publickey alice {after}"));

        let program = program_of_the_last_line();
        assert!(
            !["sshd", "sshd-session", "sshd-auth", "sudo"].contains(&&*program),
            "round {round}: the last line was {program}'s"
        );
        let arrived = wait_until(SOON, || told(&machine).len() >= expected.len());
        assert!(arrived, "round {round}: {:?}", told(&machine));
        run(&["systemctl", "stop", "cg-agent"]).ok();
        // Nothing is held after a stop, so one too many would be here.
        assert_eq!(told(&machine), expected, "round {round}");
    }
}

/// Who wrote the line that the running `journalctl` goes on after, by the name in the journal.
#[track_caller]
fn program_of_the_last_line() -> String {
    let running = processes();
    let mut words = running.iter().flat_map(|line| line.split(' '));
    let cursor = words.find_map(|word| word.strip_prefix("--after-cursor="));
    let cursor = format!("--cursor={}", cursor.expect("a journalctl that follows"));
    let line = run(&["journalctl", "--no-pager", "-o", "json", "-n", "1", &cursor]).ok();
    let line: Value = serde_json::from_str(&line).expect("a line");
    let name = line["SYSLOG_IDENTIFIER"].as_str();
    name.expect("its name").to_string()
}

/// How many lines [`many_lines_of_sshd`] writes.
const LINES: &str = "CG_MACHINE_LINES";

/// Not a test: it writes lines in the journal as the SSH server does. [`write_as_sshd`] starts it
/// with that program's path.
#[ignore = "what stands for an SSH server with many people"]
#[test]
fn many_lines_of_sshd() {
    let Some(lines) = std::env::var_os(LINES) else {
        return;
    };
    let lines: u32 = lines.to_str().expect("text").parse().expect("a number");
    let journal = std::os::unix::net::UnixDatagram::unbound().expect("a socket");
    for number in 0..lines {
        let (host, port) = (number % 250 + 1, 1024 + number % 60_000);
        let line = format!(
            "PRIORITY=6\nSYSLOG_IDENTIFIER=sshd\nMESSAGE=Accepted publickey for alice from \
             192.0.2.{host} port {port} ssh2: ED25519 \
             SHA256:made-up-made-up-made-up-made-up-made-up-made\n"
        );
        journal
            .send_to(line.as_bytes(), "/run/systemd/journal/socket")
            .expect("the journal takes it");
    }
}

/// Write `lines` accepted logons, as root and by a program whose path is the SSH server's: this
/// executable, in a place where it has that name.
#[track_caller]
fn write_as_sshd(lines: u32) {
    let executable = std::env::current_exe().expect("this executable");
    let named = format!(
        "--property=BindReadOnlyPaths={}:/usr/sbin/sshd",
        executable.display()
    );
    run(&[
        "systemd-run",
        "--quiet",
        "--wait",
        "--collect",
        // The journal would drop most of what one service writes so fast.
        "--property=LogRateLimitIntervalSec=0",
        &named,
        &format!("--setenv={LINES}={lines}"),
        "/usr/sbin/sshd",
        "--exact",
        "many_lines_of_sshd",
        "--ignored",
    ])
    .ok();
}

/// Bob writes one message of 60 MB under sudo's name, as any user can, and a short one after it, by
/// the same way so that they arrive in that order. How many bytes of the two the journal has.
#[track_caller]
fn write_60_mb(machine: &Machine) -> usize {
    let folder = machine.work();
    shell(&format!("chmod a+x {}", folder.display())).ok();
    for (name, length) in [("long", LONG), ("short", SHORT)] {
        let path = folder.join(name);
        let text = format!("SYSLOG_IDENTIFIER=sudo\nMESSAGE={}\n", "x".repeat(length));
        std::fs::write(&path, text).expect("the message");
        let path = path.display();
        run(&["chmod", "a+r", &path.to_string()]).ok();
        let journald = format!("--journald={path}");
        run(&["runuser", "-u", "bob", "--", "logger", &journald]).ok();
    }
    // Counted where they are read, each with its line's end.
    let count = format!(
        "journalctl --no-pager --all -o cat '{}' SYSLOG_IDENTIFIER=sudo _UID=$(id -u bob) | wc -c",
        machine.since()
    );
    let mut bytes = 0;
    let both = || {
        bytes = shell(&count).ok().trim().parse().expect("a number");
        [SHORT + 1, LONG + SHORT + 2].contains(&bytes)
    };
    assert!(
        wait_until(SOON, both),
        "the short one has not arrived: {bytes}"
    );
    bytes
}

const LONG: usize = 60_000_000;
const SHORT: usize = 100;

/// ADR-0025 §9, measured under the unit: the processor it takes at rest, how fast it reads, and
/// the most memory it ever had, with its server out of reach, its queue full and a message of 60 MB
/// written by somebody who has an account. That peak is at most half of the unit's ceiling.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn linux_ac_011_what_it_costs() {
    const REST: Duration = Duration::from_secs(5 * 60);
    const QUEUE: usize = 8_192;
    let mut machine = Machine::take().await;
    let people = People::arrive(machine.work());
    machine.install();
    machine.configure();
    machine.enroll(&machine.token).ok();
    machine.starts().await;
    let pid = show("MainPID");
    shell(
        "mkdir -p /var/log/journal; systemd-tmpfiles --create --prefix /var/log/journal; \
         journalctl --flush",
    )
    .ok();

    let before = measured("CPUUsageNSec");
    tokio::time::sleep(REST).await;
    let at_rest = Duration::from_nanos(measured("CPUUsageNSec") - before);
    println!(
        "[evidence] {}: at rest, {at_rest:?} of processor in {REST:?}",
        machine::system()
    );

    // In two halves: all at once are more than the queue holds, and its oldest may go before the first
    // request does (§Operational §3).
    let started = Instant::now();
    let arrived = [5_000, 10_000].into_iter().all(|lines| {
        write_as_sshd(5_000);
        wait_until(Duration::from_secs(60), || told(&machine).len() >= lines)
    });
    let read = started.elapsed();
    println!(
        "[evidence] 10,000 lines told in {read:?} ({})",
        told(&machine).len()
    );
    println!(
        "[evidence] peak of memory so far: {} bytes",
        measured("MemoryPeak")
    );

    // Its server out of reach, and more than the queue holds. In memory the journal keeps less, so it
    // is on the disk, as Ubuntu has it.
    let port = machine.server.base_url.rsplit(':').next().expect("a port");
    let port: u16 = port.parse().expect("a number");
    machine.server.stop();
    write_as_sshd(12_000);
    let kept = write_60_mb(&machine);
    println!("[evidence] of a message of 60 MB and one of {SHORT} bytes the journal has {kept}");
    // 24.04's keeps it whole, and 26.04's refuses it (SPEC-043, Context 3).
    let expected = match &*machine::system() {
        "24.04" => LONG + SHORT + 2,
        _ => SHORT + 1,
    };
    assert_eq!(kept, expected);
    tokio::time::sleep(Duration::from_secs(45)).await;
    println!(
        "[evidence] out of reach, {} bytes at its peak and {} tasks",
        measured("MemoryPeak"),
        show("TasksCurrent")
    );

    machine.server =
        common::TlsMockServer::start_for_enrolled(&machine.pki, &machine.enroll, port, None).await;
    let waited = || told(&machine).len() >= QUEUE;
    let kept = wait_until(Duration::from_secs(120), waited);
    people.enter("alice", "127.0.3.1", By::Key).ok();
    let goes_on = || {
        told(&machine)
            .iter()
            .any(|words| words.ends_with(" 127.0.3.1"))
    };
    let goes_on = wait_until(SOON, goes_on);
    let (peak, ceiling) = (measured("MemoryPeak"), measured("MemoryMax"));
    println!(
        "[evidence] {}: peak {peak} bytes ({:.1} MiB) of {} MiB; {} events kept; {} tasks; \
         {:?} of processor in all",
        machine::system(),
        peak as f64 / MIB as f64,
        ceiling / MIB,
        told(&machine).len(),
        show("TasksCurrent"),
        Duration::from_nanos(measured("CPUUsageNSec")),
    );

    assert!(at_rest < Duration::from_secs(1), "{at_rest:?} at rest");
    assert!(arrived, "10,000 lines were not told");
    assert!(read < Duration::from_secs(60), "10,000 lines took {read:?}");
    assert!(kept, "{} events were kept", told(&machine).len());
    assert!(goes_on, "it does not read any more");
    assert!(
        2 * peak <= ceiling,
        "{peak} bytes, and a ceiling of {ceiling}"
    );
    assert_eq!((show("NRestarts"), show("MainPID")), ("0".to_string(), pid));
}

/// The executable of the package is the one that runs, and says the package's version when that is
/// a release's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_011_a_release_says_its_version() {
    let machine = Machine::take().await;
    let release = machine::package("CG_TEST_DEB_NEXT");
    machine::apt(&["install", &release]).ok();
    let version = field(&release, "Version");
    assert_eq!(
        run(&["cg-agent", "--version"]).ok(),
        format!("cg-agent {version}")
    );
    machine.configure();
    machine.enroll(&machine.token).ok();
    machine.starts().await;
    let body = machine.bodies().pop().expect("a heartbeat");
    assert_eq!(body["agent"]["agent_version"], version, "{body}");
}
