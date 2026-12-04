//! SPEC-024 install_ac_017, `in-place`'s act over temporary roots (its
//! Amendment 2026-12-03, B, C and F, with the Amendment 2026-11-19, points 3,
//! 5 and 10, and its Amendment 2026-11-19 (second), §1 and §3): `cg-setup
//! custody --mode=in-place --plan=<plan>` holds the instance lock, acts only
//! with the product service stopped or absent, refuses (29) an installed
//! agent newer than the verb and (48) a plan that differs, then acts as its
//! plan says. The first plan closes `<P>`, then the data root, each not
//! closed, writing the closed DACL through its handle, and turns
//! case-sensitive lookup off; the second moves each foreign entry into a
//! directory of its own in the inputs' directory under a number, deletes the
//! other names of a file of the agent's and a refused temporary, or moves the
//! temporary when its deletion fails. No owner, and no DACL but the two
//! directories', is written to an existing object, read after each act. A
//! refusal before an act changes nothing (48, 29); a failure after one is 49,
//! its lines naming what was made.
#![cfg(windows)]

mod custody_host;
mod fixtures;

use std::any::Any;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use cg_setup::codes::{self, Refusal};
use cg_setup::custody::act::{act, Machine, Point};
use cg_setup::custody::dry_run::{dry_run, Service};
use cg_setup::custody::escape::{bracketed, escape};
use cg_setup::custody::read::path_units;
use cg_setup::custody::trust::State;
use cg_setup::custody::{Mode, Plan};
use custody_host::{
    administrators_sid, attributes, case_sensitive, closed_sddl, links, pe_with_version,
    set_case_sensitive, set_dacl, set_read_only, system_sid, units, Snapshot, TestHost, UNREAD,
};

const NONE: [State; 4] = [
    State::Disabled,
    State::Absent,
    State::Disabled,
    State::Absent,
];

/// `FILE_ALL_ACCESS`.
const FULL: u32 = 0x001F_01FF;

/// A machine whose lock and service the test gives.
struct Fake {
    lock: bool,
    service: Service,
}

impl Machine for Fake {
    fn lock(&self) -> Result<Box<dyn Any>, Refusal> {
        if self.lock {
            Ok(Box::new(()))
        } else {
            Err(Refusal::new(
                codes::CUSTODY_REFUSED,
                "custody: the per-host instance lock is held by another process",
            ))
        }
    }

    fn service(&self) -> Result<Service, Refusal> {
        Ok(self.service)
    }
}

const FREE: Fake = Fake {
    lock: true,
    service: Service::Absent,
};

/// Not closed: owned by a trusted account, with a DACL that is not
/// protected.
fn open_sddl() -> String {
    format!(
        "D:(A;OICI;FA;;;{})(A;OICI;FA;;;{})",
        system_sid(),
        administrators_sid()
    )
}

/// A DACL that inherits, for a child a DACL written with inheritance would
/// reach.
fn inheriting_sddl() -> String {
    format!("D:(A;;FA;;;{})", system_sid())
}

fn dry(test: &TestHost) -> Vec<String> {
    dry_run(&test.host, &NONE, Mode::InPlace, Service::Absent).expect("dry run")
}

fn plan_of(test: &TestHost) -> Plan {
    let lines = dry(test);
    let text = lines
        .iter()
        .find_map(|line| line.strip_prefix("plan "))
        .unwrap_or_else(|| panic!("a plan in {lines:#?}"));
    Plan::parse(text).expect("32 digits")
}

/// Run `in-place`'s act; its result and the lines it wrote.
fn run(
    test: &TestHost,
    plan: Plan,
    machine: &dyn Machine,
    watch: &mut dyn FnMut(Point) -> Result<(), ()>,
) -> (Result<(), Refusal>, Vec<String>) {
    let mut out = Vec::new();
    let result = act(
        &test.host,
        &NONE,
        Mode::InPlace,
        plan,
        machine,
        &mut out,
        watch,
    );
    let text = String::from_utf8(out).expect("ASCII");
    let lines = text.lines().map(str::to_string).collect();
    (result, lines)
}

fn quiet(_: Point) -> Result<(), ()> {
    Ok(())
}

fn has(lines: &[String], start: &str, name: &str) -> bool {
    let wanted = format!("name={}", bracketed(&units(name)));
    lines
        .iter()
        .any(|line| line.starts_with(start) && line.contains(&wanted))
}

fn made(lines: &[String]) -> usize {
    lines.iter().filter(|l| l.starts_with("made ")).count()
}

/// `path` as a snapshot names it, relative to the test's root.
fn key(test: &TestHost, path: &Path) -> String {
    path.strip_prefix(test.dir.path())
        .expect("under the root")
        .display()
        .to_string()
}

/// The entries of `snapshot` under `prefix`, by their path below it.
fn below(snapshot: &Snapshot, prefix: &str) -> Snapshot {
    snapshot
        .iter()
        .filter_map(|(path, value)| {
            let rest = path.strip_prefix(prefix)?;
            (rest.is_empty() || rest.starts_with(std::path::MAIN_SEPARATOR))
                .then(|| (rest.to_string(), value.clone()))
        })
        .collect()
}

/// No owner and no DACL but the two directories' written, and no contents
/// changed: every object of `before` still at its path in `now` is as it was.
fn assert_unwritten(test: &TestHost, before: &Snapshot, now: &Snapshot, when: &str) {
    let directories = [
        key(test, &test.product_root()),
        key(test, &test.data_root()),
    ];
    for (path, (security, contents)) in before {
        if directories.contains(path) {
            continue;
        }
        if let Some((now_security, now_contents)) = now.get(path) {
            assert_eq!(security, now_security, "{when}: {path}: owner and DACL");
            assert_eq!(contents, now_contents, "{when}: {path}: contents");
        }
    }
}

/// A watch that reads every object after each act, and records the acts.
fn watching<'a>(
    test: &'a TestHost,
    before: &'a Snapshot,
    seen: &'a mut Vec<Point>,
) -> impl FnMut(Point) -> Result<(), ()> + 'a {
    move |point| {
        assert_unwritten(test, before, &test.snapshot(), &format!("after {point:?}"));
        seen.push(point);
        Ok(())
    }
}

/// `path`, read through a handle: owned by `owner`, and closed with the
/// DACL the service gives each directory, compared by its entries, not its
/// text, which writes a well-known SID by its alias.
fn assert_closed(test: &TestHost, path: &Path, owner: &[u8]) {
    use cg_setup::custody::model::Owner;
    use cg_setup::custody::nt::{nt_name, open_path, SHARE_ALL};
    use cg_setup::custody::security::of;
    use cg_setup::custody::trust::closed;
    let name = nt_name(path).expect("a drive path");
    let object = open_path(&name, 0x0002_0000 | 0x80, SHARE_ALL, 0).expect("open");
    let (found, dacl) = of(&object).expect("its security");
    assert_eq!(found, Owner::Sid(owner.to_vec()), "{}", path.display());
    assert!(
        closed(&found, &dacl, &test.host.accounts)
            && dacl
                .aces
                .iter()
                .all(|ace| ace.mask == FULL && !ace.inherit_only),
        "{}: {}",
        path.display(),
        String::from_utf16_lossy(&dacl.text)
    );
}

/// The path `made move` gave the entry `name` of `role`: a number in the
/// verb's directory `custody-1`.
fn moved_to(test: &TestHost, lines: &[String], role: &str, name: &[u16]) -> PathBuf {
    let start = format!("made move {role} ");
    let wanted = format!(" name={} ", bracketed(name));
    let line = lines
        .iter()
        .find(|l| l.starts_with(&start) && l.contains(&wanted))
        .unwrap_or_else(|| {
            panic!(
                "{role} {} moved in {lines:#?}",
                String::from_utf16_lossy(name)
            )
        });
    let own = test.host.inputs.join("custody-1");
    (1..=lines.len())
        .map(|number| own.join(number.to_string()))
        .find(|path| line.ends_with(&format!(" to={}", escape(&path_units(path)))))
        .unwrap_or_else(|| panic!("a number in custody-1: {line}"))
}

/// The directory of the verb's own: owned by Administrators, the closed
/// DACL given at its creation (point 2).
fn assert_own(test: &TestHost) {
    let own = test.host.inputs.join("custody-1");
    assert_closed(test, &own, &test.host.accounts.administrators);
}

/// The first plan closes `<P>`, then the data root, writing the closed DACL
/// through each one's handle and nothing else: a child whose DACL inherits
/// and another name of a file outside keep theirs (F, C). That plan is then
/// spent, and the next dry run plans the rest.
#[test]
fn install_ac_017_in_place_closes_the_directories_first() {
    let test = TestHost::new().with_directories();
    let data = test.data_root();
    test.file(&data, "planted.txt", b"p", &inheriting_sddl());
    let elsewhere = test.directory(test.dir.path(), "elsewhere", &closed_sddl());
    let canary = test.file(&elsewhere, "canary.txt", b"c", &inheriting_sddl());
    test.hard_link(&data.join("canary.txt"), &canary);
    set_dacl(&test.product_root(), &open_sddl());
    set_dacl(&data, &open_sddl());
    let plan = plan_of(&test);
    let before = test.snapshot();

    let mut seen = Vec::new();
    let (result, lines) = run(&test, plan, &FREE, &mut watching(&test, &before, &mut seen));
    result.expect("in-place");
    assert_eq!(
        lines[0],
        format!(
            "made close product-root path={}",
            escape(&path_units(&test.product_root()))
        )
    );
    assert_eq!(
        lines[1],
        format!("made close data-root path={}", escape(&path_units(&data)))
    );
    assert!(lines[2].starts_with("privileges "), "{lines:#?}");
    assert_eq!(lines.len(), 3, "{lines:#?}");
    assert_eq!(seen, [Point::Closed, Point::Closed]);
    assert_unwritten(&test, &before, &test.snapshot(), "after the run");
    let owner = test.host.accounts.system.clone();
    assert_closed(&test, &test.product_root(), &owner);
    assert_closed(&test, &data, &owner);
    assert_eq!(
        attributes(&test.host.inputs.join("custody-1")),
        u32::MAX,
        "a close makes no directory of its own"
    );

    let after = test.snapshot();
    let (result, lines) = run(&test, plan, &FREE, &mut quiet);
    let refusal = result.expect_err("a spent plan");
    assert_eq!(refusal.code, codes::CUSTODY_REFUSED, "{}", refusal.line);
    assert!(refusal.line.contains("plan"), "{}", refusal.line);
    assert!(lines.is_empty(), "{lines:#?}");
    assert_eq!(after, test.snapshot());

    let lines = dry(&test);
    assert!(
        !lines.iter().any(|l| l.starts_with("act close ")),
        "{lines:#?}"
    );
    for name in ["planted.txt", "canary.txt"] {
        assert!(
            has(&lines, "act move data-root ", name),
            "{name}: {lines:#?}"
        );
    }
}

/// A directory closed already keeps its DACL; the other is closed alone.
#[test]
fn install_ac_017_in_place_closes_only_what_is_not_closed() {
    let test = TestHost::new().with_directories();
    set_dacl(&test.data_root(), &open_sddl());
    let plan = plan_of(&test);
    let before = test.snapshot();
    let (result, lines) = run(&test, plan, &FREE, &mut quiet);
    result.expect("in-place");
    assert_eq!(made(&lines), 1, "{lines:#?}");
    assert!(
        lines[0].starts_with("made close data-root path="),
        "{lines:#?}"
    );
    let after = test.snapshot();
    let root = key(&test, &test.product_root());
    assert_eq!(before[&root], after[&root], "<P> unwritten");
    assert_closed(&test, &test.data_root(), &test.host.accounts.system);
}

/// A directory whose case-sensitive lookup is on, closed already: its
/// lookup turned off, its DACL unwritten (F).
#[test]
fn install_ac_017_in_place_turns_case_sensitive_lookup_off() {
    let test = TestHost::new().with_directories();
    let data = test.data_root();
    set_case_sensitive(&data, true);
    assert!(case_sensitive(&data), "the fixture");
    let lines = dry(&test);
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("act case-insensitive data-root ")),
        "{lines:#?}"
    );
    assert!(
        !lines.iter().any(|l| l.starts_with("act close ")),
        "{lines:#?}"
    );
    let plan = plan_of(&test);
    let before = test.snapshot();
    let mut seen = Vec::new();
    let (result, lines) = run(&test, plan, &FREE, &mut watching(&test, &before, &mut seen));
    result.expect("in-place");
    assert_eq!(
        lines[0],
        format!(
            "made case-insensitive data-root path={}",
            escape(&path_units(&data))
        )
    );
    assert!(lines[1].starts_with("privileges "), "{lines:#?}");
    assert_eq!(lines.len(), 2, "{lines:#?}");
    assert_eq!(seen, [Point::CaseInsensitive]);
    assert!(!case_sensitive(&data), "turned off");
    let after = test.snapshot();
    for path in [test.product_root(), data] {
        let path = key(&test, &path);
        assert_eq!(before[&path], after[&path], "{path}: unwritten");
    }
}

/// With both closed, each foreign entry is moved whole into a directory of
/// the verb's own, under a number, its owner, DACL and contents unchanged: a
/// staging and a legacy directory closed to the current user, a purge's
/// `identity\` holding the next set, `migration.json`, a planted file and a
/// name another account chose; what the service's is stays (F, §1, §3).
#[test]
fn install_ac_017_in_place_moves_what_is_foreign() {
    let test = TestHost::new().with_directories();
    let product = test.product_root();
    let data = test.data_root();
    test.file(&data, "server-ca.pem", b"pem", &closed_sddl());
    test.directory(&data, "logs", &closed_sddl());
    let identity = test.directory(&data, "identity", &closed_sddl());
    let set = [
        "cert.pem",
        "key.dat",
        "identity.json",
        "cert.pem.next",
        "key.dat.next",
        "identity.json.next",
    ];
    for name in set {
        test.file(&identity, name, name.as_bytes(), &closed_sddl());
    }
    set_dacl(&identity, UNREAD);
    test.file(&data, "migration.json", b"{}", &closed_sddl());
    test.file(&data, "planted.txt", b"x", &inheriting_sddl());
    let weird = vec![u16::from(b'x'), 0x200f, u16::from(b'.')];
    test.file_units(&data, &weird, b"w", &closed_sddl());
    for name in ["agent.migrating", "agent.legacy"] {
        let directory = test.directory(&product, name, &closed_sddl());
        test.file(&directory, "key.dat", name.as_bytes(), &closed_sddl());
        set_dacl(&directory, UNREAD);
    }
    let plan = plan_of(&test);
    let before = test.snapshot();

    let mut seen = Vec::new();
    let (result, lines) = run(&test, plan, &FREE, &mut watching(&test, &before, &mut seen));
    result.expect("in-place");
    let own = test.host.inputs.join("custody-1");
    assert_eq!(
        lines[0],
        format!("made directory path={}", escape(&path_units(&own)))
    );
    assert!(
        lines.last().expect("lines").starts_with("privileges "),
        "{lines:#?}"
    );
    let moves = [
        ("data-root", units("identity")),
        ("data-root", units("migration.json")),
        ("data-root", units("planted.txt")),
        ("data-root", weird.clone()),
        ("product-root", units("agent.migrating")),
        ("product-root", units("agent.legacy")),
    ];
    assert_eq!(lines.len(), moves.len() + 2, "{lines:#?}");
    assert_eq!(seen[0], Point::Directory);
    assert_eq!(seen.len(), moves.len() + 1, "{seen:?}");
    assert!(seen[1..].iter().all(|point| *point == Point::EntryMoved));

    let after = test.snapshot();
    let mut numbers = BTreeSet::new();
    for (role, name) in &moves {
        let to = moved_to(&test, &lines, role, name);
        assert!(numbers.insert(to.clone()), "one number each: {lines:#?}");
        let directory = if *role == "data-root" {
            &data
        } else {
            &product
        };
        let from = directory.join(String::from_utf16_lossy(name));
        assert_eq!(attributes(&from), u32::MAX, "{}: moved out", from.display());
        if *name == weird {
            // A name that ends with a dot: the snapshot reads its contents
            // through a path Windows trims, so its security alone is
            // compared, and its contents read where it went.
            assert_eq!(
                before[&key(&test, &from)].0,
                after[&key(&test, &to)].0,
                "moved unchanged"
            );
            assert_eq!(std::fs::read(&to).expect("moved"), b"w");
            continue;
        }
        assert_eq!(
            below(&before, &key(&test, &from)),
            below(&after, &key(&test, &to)),
            "{}: moved unchanged",
            from.display()
        );
    }
    for name in ["server-ca.pem", "logs"] {
        assert_ne!(attributes(&data.join(name)), u32::MAX, "{name} stays");
    }
    assert_unwritten(&test, &before, &after, "after the run");
    assert_own(&test);

    // What the directories closed to the current user held, unread and
    // unchanged.
    let moved_identity = moved_to(&test, &lines, "data-root", &units("identity"));
    set_dacl(&moved_identity, &closed_sddl());
    for name in set {
        assert_eq!(
            std::fs::read(moved_identity.join(name)).expect("the next set"),
            name.as_bytes()
        );
    }
    for name in ["agent.migrating", "agent.legacy"] {
        let moved = moved_to(&test, &lines, "product-root", &units(name));
        set_dacl(&moved, &closed_sddl());
        assert_eq!(
            std::fs::read(moved.join("key.dat")).expect("held"),
            name.as_bytes()
        );
    }
}

/// A file of the agent's with other names in `<P>` and the data root: those
/// names deleted, the file and its security kept (F).
#[test]
fn install_ac_017_in_place_deletes_other_names() {
    let test = TestHost::new().with_directories();
    let data = test.data_root();
    let config = test.file(&data, "agent.toml", b"[server]", &closed_sddl());
    test.hard_link(&data.join("copy.txt"), &config);
    test.hard_link(&test.product_root().join("other.txt"), &config);
    let plan = plan_of(&test);
    let before = test.snapshot();

    let mut seen = Vec::new();
    let (result, lines) = run(&test, plan, &FREE, &mut watching(&test, &before, &mut seen));
    result.expect("in-place");
    assert!(
        has(&lines, "made delete-name data-root ", "copy.txt"),
        "{lines:#?}"
    );
    assert!(
        has(&lines, "made delete-name product-root ", "other.txt"),
        "{lines:#?}"
    );
    assert_eq!(lines.len(), 3, "{lines:#?}");
    assert_eq!(seen, [Point::NameDeleted, Point::NameDeleted]);
    assert_eq!(attributes(&data.join("copy.txt")), u32::MAX);
    assert_eq!(attributes(&test.product_root().join("other.txt")), u32::MAX);
    assert_eq!(links(&config), 1);
    assert_unwritten(&test, &before, &test.snapshot(), "after the run");
    assert_eq!(
        attributes(&test.host.inputs.join("custody-1")),
        u32::MAX,
        "nothing moved: no directory of its own"
    );
}

/// An `agent.toml.hygiene-tmp` that item 2.2 refuses for its links alone:
/// its own name deleted, its other name kept (§1's sixth reading, F).
#[test]
fn install_ac_017_in_place_deletes_a_refused_temporary() {
    let test = TestHost::new().with_directories();
    let data = test.data_root();
    let temporary = test.file(&data, "agent.toml.hygiene-tmp", b"t", &closed_sddl());
    let held = data.join("held.txt");
    test.hard_link(&held, &temporary);
    let plan = plan_of(&test);
    let before = test.snapshot();

    let mut seen = Vec::new();
    let (result, lines) = run(&test, plan, &FREE, &mut watching(&test, &before, &mut seen));
    result.expect("in-place");
    assert!(
        has(&lines, "made delete data-root ", "agent.toml.hygiene-tmp"),
        "{lines:#?}"
    );
    assert_eq!(lines.len(), 2, "{lines:#?}");
    assert_eq!(seen, [Point::Deleted]);
    assert_eq!(attributes(&temporary), u32::MAX);
    assert_eq!(links(&held), 1);
    assert_eq!(std::fs::read(&held).expect("kept"), b"t");
    assert_unwritten(&test, &before, &test.snapshot(), "after the run");
}

/// A refused temporary whose deletion fails, read-only: moved instead, the
/// failure printed (F).
#[test]
fn install_ac_017_in_place_moves_a_temporary_it_cannot_delete() {
    let test = TestHost::new().with_directories();
    let data = test.data_root();
    let temporary = test.file(&data, "agent.toml.hygiene-tmp", b"t", &closed_sddl());
    let held = data.join("held.txt");
    test.hard_link(&held, &temporary);
    set_read_only(&temporary, true);
    let plan = plan_of(&test);
    let before = test.snapshot();

    let (result, lines) = run(&test, plan, &FREE, &mut quiet);
    result.expect("in-place");
    assert!(
        has(&lines, "not-deleted data-root ", "agent.toml.hygiene-tmp"),
        "{lines:#?}"
    );
    assert!(
        lines[0].starts_with("not-deleted data-root ") && lines[0].contains(" failure="),
        "{lines:#?}"
    );
    assert!(lines[1].starts_with("made directory path="), "{lines:#?}");
    let to = moved_to(&test, &lines, "data-root", &units("agent.toml.hygiene-tmp"));
    assert_eq!(lines.len(), 4, "{lines:#?}");
    assert_eq!(attributes(&temporary), u32::MAX);
    assert_eq!(std::fs::read(&to).expect("moved"), b"t");
    assert_eq!(std::fs::read(&held).expect("kept"), b"t");
    assert_unwritten(&test, &before, &test.snapshot(), "after the run");
    set_read_only(&to, false);
}

/// What `in-place` does not repair is printed by the act too, which ends 0
/// with that file's security unchanged (F).
#[test]
fn install_ac_017_in_place_prints_what_it_does_not_repair() {
    let test = TestHost::new().with_directories();
    let data = test.data_root();
    test.file(&data, "agent.toml", b"[server]", &open_sddl());
    test.file(&data, "planted.txt", b"x", &closed_sddl());
    let plan = plan_of(&test);
    let before = test.snapshot();
    let (result, lines) = run(&test, plan, &FREE, &mut quiet);
    result.expect("ends 0");
    let line = lines
        .iter()
        .find(|l| l.starts_with("not-repaired data-root ") && l.contains("name=[agent.toml]"))
        .unwrap_or_else(|| panic!("agent.toml not repaired in {lines:#?}"));
    assert!(line.ends_with("reason=dacl"), "{line}");
    assert!(
        has(&lines, "made move data-root ", "planted.txt"),
        "{lines:#?}"
    );
    assert!(
        lines.last().expect("lines").starts_with("privileges "),
        "{lines:#?}"
    );
    assert_unwritten(&test, &before, &test.snapshot(), "after the run");
}

/// Both closed and nothing foreign: no act, no directory of its own, 0.
#[test]
fn install_ac_017_in_place_with_nothing_to_do() {
    let test = TestHost::new().with_directories();
    test.file(&test.data_root(), "server-ca.pem", b"pem", &closed_sddl());
    let plan = plan_of(&test);
    let before = test.snapshot();
    let (result, lines) = run(&test, plan, &FREE, &mut quiet);
    result.expect("in-place");
    assert_eq!(lines.len(), 1, "{lines:#?}");
    assert!(lines[0].starts_with("privileges "), "{lines:#?}");
    assert_eq!(before, test.snapshot());
}

fn assert_refused(test: &TestHost, plan: Plan, machine: &dyn Machine, what: &str) -> Refusal {
    let before = test.snapshot();
    let (result, lines) = run(test, plan, machine, &mut quiet);
    let refusal = result.expect_err(what);
    assert_eq!(
        refusal.code,
        codes::CUSTODY_REFUSED,
        "{what}: {}",
        refusal.line
    );
    assert!(lines.is_empty(), "{what}: {lines:#?}");
    assert_eq!(before, test.snapshot(), "{what}: nothing changed");
    refusal
}

/// The lock another process holds, the product service in a state other
/// than `STOPPED`, an enabled privilege, a stale plan, a `<P>` that `aside`
/// takes and a `<P>` that does not exist are each refused (48) before any
/// act (B, F, point 5).
#[test]
fn install_ac_017_in_place_refusals_change_nothing() {
    let test = TestHost::new().with_directories();
    set_dacl(&test.product_root(), &open_sddl());
    let plan = plan_of(&test);
    let held = Fake {
        lock: false,
        service: Service::Absent,
    };
    assert_refused(&test, plan, &held, "the lock held");
    for state in [2, 3, 4, 7] {
        let running = Fake {
            lock: true,
            service: Service::State(state),
        };
        let refusal = assert_refused(&test, plan, &running, "the service not stopped");
        assert!(refusal.line.contains("STOPPED"), "{}", refusal.line);
    }
    let before = test.snapshot();
    let mut out = Vec::new();
    let enabled = [State::Absent, State::Absent, State::Enabled, State::Absent];
    let refusal = act(
        &test.host,
        &enabled,
        Mode::InPlace,
        plan,
        &FREE,
        &mut out,
        &mut quiet,
    )
    .expect_err("a privilege");
    assert_eq!(refusal.code, codes::CUSTODY_REFUSED);
    assert!(out.is_empty());
    assert_eq!(before, test.snapshot());

    // The first plan binds the directories, not what they hold (point 5).
    set_dacl(&test.data_root(), &open_sddl());
    let refusal = assert_refused(&test, plan, &FREE, "a stale plan");
    assert!(refusal.line.contains("plan"), "{}", refusal.line);
    set_dacl(&test.data_root(), &closed_sddl());
    let stopped = Fake {
        lock: true,
        service: Service::State(1),
    };
    let (result, _) = run(&test, plan, &stopped, &mut quiet);
    result.expect("a stopped service");

    let any = Plan([0; 16]);
    let test = TestHost::new().with_directories();
    set_dacl(&test.product_root(), UNREAD);
    let refusal = assert_refused(&test, any, &FREE, "<P> aside's");
    assert!(refusal.line.contains("aside"), "{}", refusal.line);
    let test = TestHost::new();
    let refusal = assert_refused(&test, any, &FREE, "no <P>");
    assert!(refusal.line.contains("does not exist"), "{}", refusal.line);
}

/// The installed agent is read again under the lock: one newer than the
/// verb installed after the dry run is refused (29), and an `Agent` that is
/// a reparse point (48), before any act (B).
#[test]
fn install_ac_017_in_place_reads_the_installed_agent_under_the_lock() {
    let test = TestHost::new().with_directories();
    set_dacl(&test.product_root(), &open_sddl());
    let plan = plan_of(&test);
    let program_files = test.directory(test.dir.path(), "Program Files", &closed_sddl());
    let product = test.directory(&program_files, "CyberGuard", &closed_sddl());
    let agent = test.directory(&product, "Agent", &closed_sddl());
    test.file(
        &agent,
        "cg-agent.exe",
        &pe_with_version([65535, 0, 0, 0]),
        &closed_sddl(),
    );
    let before = test.snapshot();
    let (result, lines) = run(&test, plan, &FREE, &mut quiet);
    let refusal = result.expect_err("29");
    assert_eq!(refusal.code, codes::DOWNGRADE, "{}", refusal.line);
    assert!(lines.is_empty(), "{lines:#?}");
    assert_eq!(before, test.snapshot());

    let test = TestHost::new().with_directories();
    set_dacl(&test.product_root(), &open_sddl());
    let plan = plan_of(&test);
    let program_files = test.directory(test.dir.path(), "Program Files", &closed_sddl());
    let product = test.directory(&program_files, "CyberGuard", &closed_sddl());
    let target = test.directory(test.dir.path(), "target", &closed_sddl());
    fixtures::junction(&product.join("Agent"), &target);
    let refusal = assert_refused(&test, plan, &FREE, "a linked Agent");
    assert!(refusal.line.contains("reparse point"), "{}", refusal.line);
}

/// A host whose plan closes both directories.
fn opened() -> TestHost {
    let test = TestHost::new().with_directories();
    set_dacl(&test.product_root(), &open_sddl());
    set_dacl(&test.data_root(), &open_sddl());
    test
}

/// A host whose plan moves, deletes another name and deletes a temporary.
fn planted() -> TestHost {
    let test = TestHost::new().with_directories();
    let data = test.data_root();
    test.file(&data, "planted.txt", b"x", &closed_sddl());
    let config = test.file(&data, "agent.toml", b"[server]", &closed_sddl());
    test.hard_link(&data.join("copy.txt"), &config);
    let temporary = test.file(&data, "agent.toml.hygiene-tmp", b"t", &closed_sddl());
    test.hard_link(&data.join("held.txt"), &temporary);
    test
}

/// A failure after each act is 49, the lines naming what was made (point
/// 10).
#[test]
fn install_ac_017_in_place_stops_after_each_act() {
    for (host, acts) in [(opened as fn() -> TestHost, 2), (planted, 4)] {
        for failing in 0..acts {
            let test = host();
            let plan = plan_of(&test);
            let mut count = 0;
            let mut watch = |_: Point| {
                let fail = count == failing;
                count += 1;
                if fail {
                    Err(())
                } else {
                    Ok(())
                }
            };
            let (result, lines) = run(&test, plan, &FREE, &mut watch);
            let refusal = result.expect_err("stopped");
            assert_eq!(refusal.code, codes::CUSTODY_STOPPED, "{}", refusal.line);
            assert!(refusal.line.contains("; made: "), "{}", refusal.line);
            assert_eq!(made(&lines), failing + 1, "{failing}: {lines:#?}");
            assert!(
                !lines.iter().any(|l| l.starts_with("privileges ")),
                "{lines:#?}"
            );
        }
    }
}

struct Closed;

impl std::io::Write for Closed {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::from_raw_os_error(232))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::Error::from_raw_os_error(232))
    }
}

/// A standard output that cannot be written stops no act: each is made, and
/// the run is 49, saying what it made.
#[test]
fn install_ac_017_in_place_an_unwritable_output_stops_no_act() {
    let test = planted();
    let plan = plan_of(&test);
    let refusal = act(
        &test.host,
        &NONE,
        Mode::InPlace,
        plan,
        &FREE,
        &mut Closed,
        &mut quiet,
    )
    .expect_err("49");
    assert_eq!(refusal.code, codes::CUSTODY_STOPPED, "{}", refusal.line);
    assert!(
        refusal.line.contains("every act was made: "),
        "{}",
        refusal.line
    );
    let data = test.data_root();
    for name in ["planted.txt", "copy.txt", "agent.toml.hygiene-tmp"] {
        assert_eq!(attributes(&data.join(name)), u32::MAX, "{name}");
    }
}

/// A file another process keeps open beneath a foreign directory keeps it
/// in place: the move fails after the directory of its own was made, 49.
#[test]
fn install_ac_017_in_place_a_file_open_beneath() {
    let test = TestHost::new().with_directories();
    let foreign = test.directory(&test.data_root(), "stuff", &closed_sddl());
    let file = test.file(&foreign, "open.txt", b"x", &closed_sddl());
    let plan = plan_of(&test);
    let _open = std::fs::File::open(&file).expect("open");
    let (result, lines) = run(&test, plan, &FREE, &mut quiet);
    let refusal = result.expect_err("in use");
    assert_eq!(refusal.code, codes::CUSTODY_STOPPED, "{}", refusal.line);
    assert_eq!(lines.len(), 1, "{lines:#?}");
    assert!(lines[0].starts_with("made directory path="), "{lines:#?}");
    assert!(file.exists(), "stays");
}

/// A machine whose service is one the verb refuses: a service of the
/// product's name that is not the product's.
struct Foreign;

impl Machine for Foreign {
    fn lock(&self) -> Result<Box<dyn Any>, Refusal> {
        Ok(Box::new(()))
    }

    fn service(&self) -> Result<Service, Refusal> {
        Err(Refusal::new(
            codes::CUSTODY_REFUSED,
            "custody: the service CyberGuardAgent is not the product's",
        ))
    }
}

/// A service of the product's name that is not the product's is refused
/// (48) before any act, as its reading gives it (B).
#[test]
fn install_ac_017_in_place_refuses_a_service_not_the_products() {
    let test = TestHost::new().with_directories();
    set_dacl(&test.product_root(), &open_sddl());
    let plan = plan_of(&test);
    let refusal = assert_refused(&test, plan, &Foreign, "a foreign service");
    assert!(
        refusal.line.contains("not the product's"),
        "{}",
        refusal.line
    );
}

/// A directory act refused by Windows before any act was made is 48,
/// nothing changed: a closed data root with case-sensitive lookup on, whose
/// DACL grants Administrators reading alone, cannot be turned
/// case-insensitive (C, point 10).
#[test]
fn install_ac_017_in_place_a_directory_act_refused_before_any_act() {
    let test = TestHost::new().with_directories();
    let data = test.data_root();
    set_case_sensitive(&data, true);
    set_dacl(
        &data,
        &format!(
            "D:P(A;OICI;FR;;;{})(A;OICI;FR;;;{})",
            system_sid(),
            administrators_sid()
        ),
    );
    let lines = dry(&test);
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("act case-insensitive data-root ")),
        "{lines:#?}"
    );
    assert!(
        !lines.iter().any(|l| l.starts_with("act close ")),
        "closed: {lines:#?}"
    );
    let plan = plan_of(&test);
    let refusal = assert_refused(&test, plan, &FREE, "a lookup it cannot change");
    assert!(refusal.line.contains("cannot be"), "{}", refusal.line);
    assert!(case_sensitive(&data), "unchanged");
}

/// A `logs` whose DACL admits another account is foreign, and moved whole
/// (§1's second reading, F).
#[test]
fn install_ac_017_in_place_moves_a_foreign_logs() {
    let test = TestHost::new().with_directories();
    let data = test.data_root();
    let logs = test.directory(
        &data,
        "logs",
        &format!("D:P(A;OICI;FA;;;{})(A;OICI;FR;;;WD)", system_sid()),
    );
    test.file(&logs, "agent.jsonl", b"{}", &closed_sddl());
    let lines = dry(&test);
    assert!(has(&lines, "foreign data-root ", "logs"), "{lines:#?}");
    let plan = plan_of(&test);
    let before = test.snapshot();
    let mut seen = Vec::new();
    let (result, lines) = run(&test, plan, &FREE, &mut watching(&test, &before, &mut seen));
    result.expect("in-place");
    let to = moved_to(&test, &lines, "data-root", &units("logs"));
    assert_eq!(attributes(&logs), u32::MAX, "moved out");
    assert_eq!(
        below(&before, &key(&test, &logs)),
        below(&test.snapshot(), &key(&test, &to)),
        "moved unchanged"
    );
}
