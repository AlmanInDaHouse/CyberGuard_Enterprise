//! SPEC-043 linux_ac_012, the package (§Operational §8 and §Data contracts §1): what it puts on a
//! system, what it starts, what an upgrade, a removal and a purge leave, and that it changes nothing
//! else. Its `copyright` is read against the licence check's list in `deploy/linux/test`.
//!
//! It installs a package and deletes accounts, as root: where it runs, and that it runs nowhere
//! else, is as `linux_ac_011_machine.rs` says.
#![cfg(target_os = "linux")]

mod common;
mod machine;

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use machine::{
    apt, field, package, processes, run, shell, show, Machine, ACCOUNT, CONFIGURATION, PACKAGE,
    STATE, UNIT,
};

/// The package's own files (§Data contracts §1).
const FILES: [&str; 5] = [
    "/usr/bin/cg-agent",
    "/usr/lib/systemd/system/cg-agent.service",
    "/usr/lib/sysusers.d/cyberguard-agent.conf",
    "/usr/share/cyberguard-agent/agent.toml",
    "/usr/share/doc/cyberguard-agent/copyright",
];
/// The folders that are for nothing but those.
const FOLDERS: [&str; 2] = [
    "/usr/share/cyberguard-agent",
    "/usr/share/doc/cyberguard-agent",
];
/// systemd's link to the unit, while it is enabled.
const LINK: &str = "/etc/systemd/system/multi-user.target.wants/cg-agent.service";
/// The system's lists of accounts and groups, and the copies that its tools keep of them.
const LISTS: [&str; 4] = ["passwd", "group", "shadow", "gshadow"];

#[test]
fn linux_ac_012_these_tests_act_nowhere_else() {
    machine::refuses_anywhere_else("linux_ac_012_these_tests_act_nowhere_else");
}

/// The package's own description, and its version: §8's, and the order that `apt` gives them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_012_what_the_package_says_of_itself() {
    let _machine = Machine::take().await;
    let (commit, release) = (package("CG_TEST_DEB"), package("CG_TEST_DEB_NEXT"));
    let of_commit = field(&commit, "Version");
    let of_release = field(&release, "Version");
    for (path, version) in [(&commit, &of_commit), (&release, &of_release)] {
        assert_eq!(field(path, "Package"), PACKAGE);
        assert_eq!(field(path, "Architecture"), "amd64");
        // It needs no other package, nor asks for one. The `journalctl` of a 255 before 255.4 skips
        // the first line after a cursor (Amendment 2027-01-02, item 1).
        assert_eq!(field(path, "Depends"), "systemd (>= 255.4)");
        for name in ["Pre-Depends", "Recommends", "Suggests", "Conflicts"] {
            assert_eq!(field(path, name), "", "{name}");
        }
        let name = Path::new(path).file_name().expect("its name");
        assert_eq!(name, &*format!("cyberguard-agent_{version}_amd64.deb"));
    }

    // 24.04's and 26.04's are enough, as `dpkg` reads their versions, and what came before is not.
    for (version, enough) in [
        ("255.4-1ubuntu8", true),
        ("255.10-1", true),
        ("259.9-0ubuntu0.1", true),
        ("255.3-1ubuntu1", false),
        ("255-1", false),
        ("249.11-0ubuntu3", false),
    ] {
        let said = run(&["dpkg", "--compare-versions", version, "ge", "255.4"]);
        assert_eq!(said.code == Some(0), enough, "{version}");
    }

    // 0.0.0~<the commit's date>.<its SHA>.
    let digits = |text: &str, count: usize, also: &str| {
        let one = |c: char| c.is_ascii_digit() || also.contains(c);
        text.len() == count && text.chars().all(one)
    };
    let (date, sha) = of_commit
        .strip_prefix("0.0.0~")
        .and_then(|rest| rest.split_once('.'))
        .unwrap_or_else(|| panic!("{of_commit}"));
    assert!(
        digits(date, 14, "") && digits(sha, 40, "abcdef"),
        "{of_commit}"
    );
    let parts: Vec<_> = of_release.split('.').collect();
    assert!(
        parts.len() == 3 && parts.iter().all(|part| part.parse::<u32>().is_ok()),
        "{of_release}"
    );
    let later = format!("0.0.0~{}.{}", "20991231235959", "0".repeat(40));
    for (older, newer) in [
        (&of_commit, &of_release),
        (&of_commit, &later),
        (&later, &of_release),
    ] {
        run(&["dpkg", "--compare-versions", older, "lt", newer]).ok();
        run(&["dpkg", "--compare-versions", older, "lt", "0.0.1"]).ok();
    }
}

/// What is known of a path without reading it: its kind, its owner, its mode, and for what is not a
/// folder when it last changed in any way, which nobody can set.
type Entry = (u32, u32, u32, Option<(i64, i64, u64)>);
type Disk = BTreeMap<PathBuf, Entry>;

/// Everything of the system's own disk, but for what `apt`, `dpkg` and systemd keep of any package
/// or service, the logs, and the folders of a runner's own programs, its checkout and cargo's among
/// them.
fn disk() -> Disk {
    const NOT_READ: &[&str] = &[
        "/var/lib/apt",
        "/var/cache/apt",
        "/var/lib/dpkg",
        "/var/cache/debconf",
        "/var/lib/update-notifier",
        "/var/lib/systemd",
        "/var/log",
        "/var/tmp",
        "/tmp",
        "/home/runner",
        "/opt/runner",
        "/opt/runner-cache",
        "/opt/hca",
        "/var/lib/waagent",
        "/var/lib/docker",
        "/var/lib/containerd",
        "/var/lib/snapd",
    ];
    fn read(folder: &Path, disk: u64, found: &mut Disk) {
        let Ok(entries) = std::fs::read_dir(folder) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(metadata) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if metadata.dev() != disk && metadata.is_dir()
                || NOT_READ.iter().any(|not| Path::new(not) == path)
            {
                continue;
            }
            let changed = (!metadata.is_dir()).then(|| {
                let size = metadata.size();
                (metadata.ctime(), metadata.ctime_nsec(), size)
            });
            let entry = (metadata.uid(), metadata.gid(), metadata.mode(), changed);
            if metadata.is_dir() {
                read(&path, disk, found);
            }
            found.insert(path, entry);
        }
    }
    let mut found = BTreeMap::new();
    let disk = std::fs::metadata("/").expect("/").dev();
    read(Path::new("/"), disk, &mut found);
    found
}

/// The paths that are new, changed or gone.
fn changed(before: &Disk, after: &Disk) -> Vec<String> {
    let of = |map: &Disk, other: &Disk| {
        let differ = map
            .iter()
            .filter(|(path, entry)| other.get(*path) != Some(*entry));
        differ
            .map(|(path, _)| path.display().to_string())
            .collect::<Vec<_>>()
    };
    let mut paths = of(after, before);
    paths.extend(of(before, after));
    paths.sort_unstable();
    paths.dedup();
    // The lists of accounts are read by themselves, with their copies.
    let lists: Vec<String> = LISTS
        .iter()
        .flat_map(|list| [format!("/etc/{list}"), format!("/etc/{list}-")])
        .collect();
    paths.retain(|path| !lists.contains(path));
    paths
}

/// Between the two, the paths of `expected` changed and no other. Should there be another, it is the
/// system's when it changes again in a minute in which nobody does anything and the agent is held
/// still, or is in a folder where others come and go: a runner's own programs write where they like.
#[track_caller]
fn assert_changed<'a>(
    what: &str,
    before: &Disk,
    after: &Disk,
    expected: impl IntoIterator<Item = &'a str>,
) {
    let mut expected: Vec<&str> = expected.into_iter().collect();
    expected.sort_unstable();
    let mut paths = changed(before, after);
    if paths != expected {
        let _ = run(&["systemctl", "freeze", UNIT]);
        let (still, started) = (disk(), Instant::now());
        std::thread::sleep(Duration::from_secs(60));
        let then = disk();
        let _ = run(&["systemctl", "thaw", UNIT]);
        let others = changed(&still, &then);
        println!("[evidence] {what}: with nobody doing anything these change: {others:?}");
        let others: Vec<&Path> = others.iter().map(Path::new).collect();
        let come_and_go = |folder: &Path| {
            let mut within = others.iter().filter(|other| other.parent() == Some(folder));
            within.any(|other| still.contains_key(*other) != then.contains_key(*other))
        };
        paths.retain(|path| {
            let (known, path) = (expected.contains(&&**path), Path::new(path));
            known || !(others.contains(&path) || path.parent().is_some_and(come_and_go))
        });
        println!("[evidence] it took {:?} to know", started.elapsed());
    }
    assert_eq!(paths, expected, "{what}");
}

/// The lines of the system's lists of accounts and groups.
fn lists() -> BTreeMap<&'static str, Vec<String>> {
    let read = |list| {
        let text = std::fs::read_to_string(format!("/etc/{list}")).expect("a list");
        (list, text.lines().map(String::from).collect())
    };
    LISTS.into_iter().map(read).collect()
}

/// The lines that `after` has more than `before`, when it has all of that one's in their order.
#[track_caller]
fn added(
    before: &BTreeMap<&'static str, Vec<String>>,
    after: &BTreeMap<&'static str, Vec<String>>,
) -> Vec<String> {
    let mut lines = Vec::new();
    for (list, was) in before {
        let is = &after[list];
        let (own, kept): (Vec<_>, Vec<_>) =
            is.iter().cloned().partition(|line| !was.contains(line));
        assert_eq!(&kept, was, "{list}: the others' lines");
        assert_eq!(own.len(), 1, "{list}: {own:?}");
        lines.extend(own);
    }
    lines
}

/// The path, the owner, the group and the mode of what a package has.
fn guarded(path: &str) -> String {
    run(&["stat", "--format=%n %U %G %a %F", path]).ok()
}

/// §Data contracts §1 and §8: an installation puts its files and no other, makes the account and its
/// folder, and starts nothing. A purge leaves the account alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_012_an_installation_and_a_purge_change_nothing_else() {
    let machine = Machine::take().await;
    let started = Instant::now();
    let (before, lists_before) = (disk(), lists());
    let (paths, took) = (before.len(), started.elapsed());
    println!("[evidence] {paths} paths of the disk read in {took:?}");
    machine.install();
    let (installed, lists_installed) = (disk(), lists());
    let own = [CONFIGURATION, STATE];
    assert_changed(
        "the installation",
        &before,
        &installed,
        FILES.into_iter().chain(FOLDERS).chain(own),
    );
    for expected in [
        "/etc/cyberguard root root 755 directory",
        "/usr/bin/cg-agent root root 755 regular file",
        "/usr/lib/systemd/system/cg-agent.service root root 644 regular file",
        "/usr/lib/sysusers.d/cyberguard-agent.conf root root 644 regular file",
        "/usr/share/cyberguard-agent/agent.toml root root 644 regular file",
        "/usr/share/doc/cyberguard-agent/copyright root root 644 regular file",
        "/var/lib/cg-agent cg-agent cg-agent 700 directory",
    ] {
        let path = expected.split(' ').next().expect("a path");
        assert_eq!(guarded(path), expected);
    }
    assert_eq!(run(&["dpkg", "--verify", PACKAGE]).ok(), "");
    for folder in [CONFIGURATION, STATE] {
        let empty = std::fs::read_dir(folder)
            .expect("a folder")
            .next()
            .is_none();
        assert!(empty, "{folder}");
    }

    // An account of the system with a group of its own, which nobody signs in as.
    let own = added(&lists_before, &lists_installed);
    assert!(
        own.iter().all(|line| line.starts_with("cg-agent:")),
        "{own:?}"
    );
    let account = run(&["getent", "passwd", ACCOUNT]).ok();
    let fields: Vec<_> = account.split(':').collect();
    let number: u32 = fields[2].parse().expect("a number");
    assert!((1..1000).contains(&number), "{account}");
    assert_eq!(fields[6], "/usr/sbin/nologin", "{account}");
    assert_eq!(run(&["id", "--name", "--groups", ACCOUNT]).ok(), ACCOUNT);
    let password = run(&["passwd", "--status", ACCOUNT]).ok();
    assert!(password.starts_with("cg-agent L "), "{password}");

    assert_eq!(show("ActiveState"), "inactive");
    assert_eq!(run(&["systemctl", "is-enabled", UNIT]).out, "disabled");
    assert_eq!(processes(), [""; 0]);

    // Enabled, it is one link more, and its own files.
    machine.configure();
    machine.enroll(&machine.token).ok();
    machine.starts().await;
    // What the operator put in its folder, and the agent in its own.
    let put = ["agent.toml", "server-ca.pem"].map(|name| format!("{CONFIGURATION}/{name}"));
    let identity = ["", "/cert.pem", "/identity.json", "/key.dat"];
    let kept = identity.map(|name| format!("{STATE}/identity{name}"));
    let lock = format!("{STATE}/lock");
    let theirs = put.iter().chain(&kept).chain([&lock]);
    let expected = theirs.map(|path| &**path).chain([LINK]);
    assert_changed("the first start", &installed, &disk(), expected);

    apt(&["purge", PACKAGE]).ok();
    assert_changed("the purge", &before, &disk(), []);
    assert_eq!(lists(), lists_installed, "the account stays");
    assert_eq!(processes(), [""; 0]);
    let state = run(&[
        "systemctl",
        "show",
        UNIT,
        "--value",
        "--property",
        "LoadState",
    ])
    .ok();
    assert_eq!(state, "not-found");
}

/// What an upgrade and a removal keep: each file's bytes, and who may read it.
fn kept() -> String {
    shell(
        "for f in /etc/cyberguard/* /var/lib/cg-agent/identity/*; do \
         sha256sum \"$f\"; stat --format='%n %U %G %a %Y' \"$f\"; done",
    )
    .ok()
}

/// How many times the agent has enrolled.
fn enrolled(machine: &Machine) -> usize {
    machine.enroll.connections()
}

/// §8: an upgrade keeps the identity and the configuration and restarts an agent that was running,
/// which is back long before an alert, at 5 minutes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_012_an_upgrade_restarts_an_agent_that_was_running() {
    let machine = Machine::running().await;
    let (files, asked, pid) = (kept(), enrolled(&machine), show("MainPID"));
    let before = disk();
    let started = Instant::now();
    let release = package("CG_TEST_DEB_NEXT");
    let said = machine.reports_after(|| apt(&["install", &release])).await;
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(started.elapsed() < Duration::from_secs(60));
    assert_changed("the upgrade", &before, &disk(), FILES);
    assert_eq!(show("ActiveState"), "active");
    assert_ne!(show("MainPID"), pid);
    assert_eq!(run(&["systemctl", "is-enabled", UNIT]).out, "enabled");
    assert_eq!(kept(), files);
    assert_eq!(enrolled(&machine), asked, "it did not enroll again");

    let bodies = machine.bodies();
    let goodbye = bodies
        .iter()
        .position(|body| body["status"] == "going_offline");
    let goodbye = goodbye.expect("the one that was running says goodbye");
    assert_eq!(bodies[goodbye]["host_state"]["leaving"], "stop");
    assert_eq!(bodies[goodbye]["agent"]["agent_version"], "0.1.0-dev");
    let next = bodies.last().expect("the new one's");
    assert_eq!(next["status"], "online");
    assert_eq!(next["agent"]["agent_version"], field(&release, "Version"));
    // The question of a configuration file is never asked, since the package has none.
    assert!(!said.out.contains("Configuration file"), "{said:?}");
}

/// §8: an upgrade leaves stopped an agent that was not running, enabled or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_012_an_upgrade_leaves_stopped_one_that_was_not() {
    for enabled in [true, false] {
        let machine = Machine::running().await;
        run(&["systemctl", "stop", UNIT]).ok();
        if !enabled {
            run(&["systemctl", "disable", UNIT]).ok();
        }
        let (files, sent) = (kept(), machine.server.attempts().len());
        apt(&["install", &package("CG_TEST_DEB_NEXT")]).ok();
        std::thread::sleep(Duration::from_secs(3));
        assert_eq!(show("ActiveState"), "inactive", "enabled: {enabled}");
        let is = if enabled { "enabled" } else { "disabled" };
        assert_eq!(run(&["systemctl", "is-enabled", UNIT]).out, is);
        assert_eq!(kept(), files);
        assert_eq!(machine.server.attempts().len(), sent, "it sends nothing");
        // And it is the new one that starts.
        machine
            .reports_after(|| run(&["systemctl", "start", UNIT]).ok())
            .await;
    }
}

/// §8: a removal stops and disables it, and keeps the identity and the configuration, with which a
/// second installation goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_012_a_removal_keeps_what_a_second_installation_goes_on_with() {
    let machine = Machine::running().await;
    let (files, asked) = (kept(), enrolled(&machine));
    let before = disk();
    apt(&["remove", PACKAGE]).ok();
    let gone = FILES.into_iter().chain(FOLDERS).chain([LINK]);
    assert_changed("the removal", &before, &disk(), gone);
    assert_eq!(processes(), [""; 0]);
    let last = machine.bodies().pop().expect("its goodbye");
    assert_eq!(last["host_state"]["leaving"], "stop");
    assert!(std::fs::symlink_metadata(LINK).is_err(), "it is disabled");
    for path in [
        "/usr/bin/cg-agent",
        "/usr/lib/systemd/system/cg-agent.service",
    ] {
        assert!(!Path::new(path).exists(), "{path}");
    }
    assert_eq!(kept(), files);

    machine.install();
    assert_eq!(show("ActiveState"), "inactive", "it starts nothing");
    assert_eq!(kept(), files);
    machine.starts().await;
    assert_eq!(enrolled(&machine), asked, "it did not enroll again");
    let id = &machine.server.received().pop().expect("a heartbeat")["agent_id"];
    assert_eq!(id, common::TEST_AGENT_ID);
}

/// §8: the same package twice is an upgrade too. And one whose agent does not start again leaves the
/// system's packages in order, and says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_ac_012_an_upgrade_whose_agent_does_not_start_is_an_upgrade() {
    let machine = Machine::running().await;
    let (files, pid) = (kept(), show("MainPID"));
    let again = || apt(&["install", "--reinstall", &package("CG_TEST_DEB")]).ok();
    machine.reports_after(again).await;
    assert_ne!(show("MainPID"), pid);
    assert_eq!(kept(), files);

    shell("chmod g+w /etc/cyberguard/agent.toml").ok();
    let said = apt(&["install", &package("CG_TEST_DEB_NEXT")]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        format!("{}{}", said.out, said.err).contains("Job for cg-agent.service failed"),
        "{said:?}"
    );
    let status = run(&["dpkg-query", "--show", "--showformat=${Status}", PACKAGE]).ok();
    assert_eq!(status, "install ok installed");
    assert_eq!(show("ExecMainStatus"), "2");
}
