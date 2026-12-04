//! SPEC-024 install_ac_017, `aside`'s act over temporary roots (its
//! Amendment 2026-12-03, B and G, with the Amendment 2026-11-19, points 2, 3,
//! 5 and 10): `cg-setup custody --mode=aside --plan=<plan>` holds the
//! instance lock, acts only with the product service stopped or absent,
//! reads the host with the dry run's code and refuses (48) a plan that
//! differs; then it creates a directory of its own in the inputs' directory,
//! moves `<P>` into it whole and unopened beyond its handle, and creates
//! `<P>` new, owned by Administrators with a closed DACL given at its
//! creation. Each refusal before an act changes nothing (48); a failure
//! after one is 49, its lines naming what was made.
#![cfg(windows)]

mod custody_host;
mod fixtures;

use std::any::Any;
use std::path::{Path, PathBuf};

use cg_setup::codes::{self, Refusal};
use cg_setup::custody::act::{act, Machine, Point};
use cg_setup::custody::dry_run::{dry_run, Service};
use cg_setup::custody::show::show;
use cg_setup::custody::trust::State;
use cg_setup::custody::{Mode, Plan};
use custody_host::{attributes, closed_sddl, set_dacl, Snapshot, TestHost, UNREAD};

const NONE: [State; 4] = [
    State::Disabled,
    State::Absent,
    State::Disabled,
    State::Absent,
];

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

fn plan_of(test: &TestHost) -> Plan {
    let lines = dry_run(&test.host, &NONE, Mode::Aside, Service::Absent).expect("dry run");
    let text = lines
        .iter()
        .find_map(|line| line.strip_prefix("plan "))
        .expect("a plan");
    Plan::parse(text).expect("32 digits")
}

/// Run `aside`'s act; its result and the lines it wrote.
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
        Mode::Aside,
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

fn relative(parts: &[&str]) -> String {
    parts.iter().collect::<PathBuf>().display().to_string()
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

fn moved(test: &TestHost, number: u32) -> PathBuf {
    test.host
        .inputs
        .join(format!("custody-{number}"))
        .join("CyberGuard")
}

/// What `<P>` is after `aside`: a directory owned by Administrators with
/// the closed DACL, empty, which `in-place` then takes.
fn assert_created(test: &TestHost) {
    let lines = show(&test.host, &NONE).expect("show");
    let first = &lines[0];
    assert!(
        first.starts_with("directory product-root ") && first.contains("kind=directory"),
        "{first}"
    );
    assert_closed_by_administrators(test, &test.product_root());
    assert!(lines.iter().any(|l| l == "mode in-place"), "{lines:#?}");
    assert_eq!(
        std::fs::read_dir(test.product_root()).expect("<P>").count(),
        0,
        "a new <P> is empty"
    );
}

/// `path`, read through a handle: owned by Administrators's stand-in, and
/// closed as the verb reads it (a protected DACL that allows SYSTEM and
/// Administrators and no other entry), compared by its entries, not its
/// text, which writes a well-known SID by its alias.
fn assert_closed_by_administrators(test: &TestHost, path: &Path) {
    use cg_setup::custody::model::Owner;
    use cg_setup::custody::nt::{nt_name, open_path, SHARE_ALL};
    use cg_setup::custody::security::of;
    use cg_setup::custody::trust::closed;
    let name = nt_name(path).expect("a drive path");
    let object = open_path(&name, 0x0002_0000 | 0x80, SHARE_ALL, 0).expect("open");
    let (owner, dacl) = of(&object).expect("its security");
    assert_eq!(
        owner,
        Owner::Sid(test.host.accounts.administrators.clone()),
        "{}",
        path.display()
    );
    assert!(
        closed(&owner, &dacl, &test.host.accounts),
        "{}: {}",
        path.display(),
        String::from_utf16_lossy(&dacl.text)
    );
}

/// The directory of the verb's own: owned by Administrators, the closed
/// DACL given at its creation (point 2).
fn assert_own(test: &TestHost, number: u32) {
    let own = test.host.inputs.join(format!("custody-{number}"));
    assert_closed_by_administrators(test, &own);
}

/// `aside` moves a `<P>` Administrators cannot list whole into a directory
/// of its own in the inputs' directory, its security unchanged, and creates
/// `<P>` new (G).
#[test]
fn install_ac_017_aside_moves_the_product_root_whole() {
    let test = TestHost::new().with_directories();
    test.file(&test.data_root(), "agent.toml", b"[server]", &closed_sddl());
    set_dacl(&test.product_root(), UNREAD);
    let plan = plan_of(&test);
    let before = test.snapshot();

    let (result, lines) = run(&test, plan, &FREE, &mut quiet);
    result.expect("aside");
    assert!(lines[0].starts_with("made directory path="), "{lines:#?}");
    assert!(
        lines[1].starts_with("made move product-root path="),
        "{lines:#?}"
    );
    assert!(
        lines[2].starts_with("made create product-root path="),
        "{lines:#?}"
    );
    assert!(lines[3].starts_with("privileges "), "{lines:#?}");
    assert_eq!(lines.len(), 4, "{lines:#?}");

    let after = test.snapshot();
    let old = relative(&["ProgramData", "CyberGuard"]);
    let new = relative(&["inputs", "custody-1", "CyberGuard"]);
    assert_eq!(below(&before, &old), below(&after, &new), "moved unchanged");
    assert!(attributes(&moved(&test, 1)) != u32::MAX);
    set_dacl(&moved(&test, 1), &closed_sddl());
    assert_own(&test, 1);
    assert_created(&test);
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

/// A standard output that cannot be written does not stop the acts: `<P>`
/// is moved and created new, and the run is 49, saying what it made.
#[test]
fn install_ac_017_aside_an_unwritable_output_stops_no_act() {
    let test = TestHost::new().with_directories();
    set_dacl(&test.product_root(), UNREAD);
    let plan = plan_of(&test);
    let refusal = act(
        &test.host,
        &NONE,
        Mode::Aside,
        plan,
        &FREE,
        &mut Closed,
        &mut quiet,
    )
    .expect_err("49");
    assert_eq!(refusal.code, codes::CUSTODY_STOPPED, "{}", refusal.line);
    assert!(
        refusal.line.contains("every act was made: the directory ")
            && refusal.line.contains(", the move of ")
            && refusal.line.contains(" created"),
        "{}",
        refusal.line
    );
    set_dacl(&moved(&test, 1), &closed_sddl());
    assert_created(&test);
}

/// A console installation's `<P>` is moved whole, its files unread and
/// unchanged (G).
#[test]
fn install_ac_017_aside_moves_a_console_installation_unread() {
    let test = TestHost::new().with_directories();
    let data = test.data_root();
    for name in ["agent.toml", "cert.pem", "key.dat", "identity.json"] {
        test.file(&data, name, name.as_bytes(), &closed_sddl());
    }
    let plan = plan_of(&test);
    let before = test.snapshot();
    let (result, _) = run(&test, plan, &FREE, &mut quiet);
    result.expect("aside");
    let after = test.snapshot();
    let old = relative(&["ProgramData", "CyberGuard"]);
    let new = relative(&["inputs", "custody-1", "CyberGuard"]);
    assert_eq!(below(&before, &old), below(&after, &new));
    assert_created(&test);
}

/// A `<P>` that is a junction is moved as the link: its target stays as it
/// was (G).
#[test]
fn install_ac_017_aside_moves_a_link_as_the_link() {
    let test = TestHost::new();
    let target = test.directory(test.dir.path(), "elsewhere", &closed_sddl());
    test.file(&target, "kept.txt", b"x", &closed_sddl());
    fixtures::junction(&test.product_root(), &target);
    let plan = plan_of(&test);
    let (result, _) = run(&test, plan, &FREE, &mut quiet);
    result.expect("aside");
    assert_ne!(attributes(&moved(&test, 1)) & 0x400, 0, "still a link");
    assert_eq!(
        std::fs::read(target.join("kept.txt")).expect("the target"),
        b"x"
    );
    assert_created(&test);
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

/// A plan that differs from the host's is refused (48), changing nothing
/// and printing no plan (point 5).
#[test]
fn install_ac_017_aside_refuses_a_stale_plan() {
    let test = TestHost::new().with_directories();
    test.file(&test.data_root(), "cert.pem", b"x", &closed_sddl());
    let plan = plan_of(&test);
    test.file(&test.data_root(), "later.txt", b"x", &closed_sddl());
    let refusal = assert_refused(&test, plan, &FREE, "a stale plan");
    assert!(refusal.line.contains("plan"), "{}", refusal.line);
}

/// The lock another process holds, the product service in a state other
/// than `STOPPED`, an enabled privilege, a `<P>` that `in-place` takes and a
/// `<P>` that does not exist are each refused (48) before any act (B, G).
#[test]
fn install_ac_017_aside_refusals_change_nothing() {
    let test = TestHost::new().with_directories();
    test.file(&test.data_root(), "cert.pem", b"x", &closed_sddl());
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
    let stopped = Fake {
        lock: true,
        service: Service::State(1),
    };
    let (result, _) = run(&test, plan, &stopped, &mut quiet);
    result.expect("a stopped service");

    let test = TestHost::new().with_directories();
    let any = Plan([0; 16]);
    let refusal = assert_refused(&test, any, &FREE, "<P> in-place's");
    assert!(refusal.line.contains("in-place"), "{}", refusal.line);
    let test = TestHost::new();
    let refusal = assert_refused(&test, any, &FREE, "no <P>");
    assert!(refusal.line.contains("does not exist"), "{}", refusal.line);

    let test = TestHost::new().with_directories();
    set_dacl(&test.product_root(), UNREAD);
    let plan = plan_of(&test);
    let mut out = Vec::new();
    let enabled = [State::Enabled, State::Absent, State::Absent, State::Absent];
    let refusal = act(
        &test.host,
        &enabled,
        Mode::Aside,
        plan,
        &FREE,
        &mut out,
        &mut quiet,
    )
    .expect_err("a privilege");
    assert_eq!(refusal.code, codes::CUSTODY_REFUSED);
    assert!(out.is_empty());
}

/// A failure after each act is 49, the lines naming what was made (point 10).
#[test]
fn install_ac_017_aside_stops_after_each_act() {
    for (point, made) in [
        (Point::Directory, 1),
        (Point::Moved, 2),
        (Point::Created, 3),
    ] {
        let test = TestHost::new().with_directories();
        set_dacl(&test.product_root(), UNREAD);
        let plan = plan_of(&test);
        let mut watch = |at: Point| if at == point { Err(()) } else { Ok(()) };
        let (result, lines) = run(&test, plan, &FREE, &mut watch);
        let refusal = result.expect_err("stopped");
        assert_eq!(refusal.code, codes::CUSTODY_STOPPED, "{}", refusal.line);
        assert!(
            refusal.line.contains("; made: the directory ")
                && refusal.line.contains("the move of ") == (made >= 2)
                && refusal.line.contains(" created") == (made >= 3),
            "{}",
            refusal.line
        );
        let acts: Vec<&String> = lines.iter().filter(|l| l.starts_with("made ")).collect();
        assert_eq!(acts.len(), made, "{point:?}: {lines:#?}");
        let product_root_there = attributes(&test.product_root()) != u32::MAX;
        assert_eq!(product_root_there, made != 2, "{point:?}");
        if made >= 2 {
            set_dacl(&moved(&test, 1), &closed_sddl());
        }
    }
}

/// An object put at `<P>`'s name between the move and the creation makes the
/// run 49, that object untouched (G).
#[test]
fn install_ac_017_aside_a_name_taken_before_the_creation() {
    let test = TestHost::new().with_directories();
    set_dacl(&test.product_root(), UNREAD);
    let plan = plan_of(&test);
    let product_root = test.product_root();
    let mut watch = |at: Point| {
        if at == Point::Moved {
            std::fs::create_dir(&product_root).expect("taken");
            std::fs::write(product_root.join("planted.txt"), b"p").expect("planted");
        }
        Ok(())
    };
    let (result, lines) = run(&test, plan, &FREE, &mut watch);
    let refusal = result.expect_err("49");
    assert_eq!(refusal.code, codes::CUSTODY_STOPPED, "{}", refusal.line);
    assert_eq!(
        lines.iter().filter(|l| l.starts_with("made ")).count(),
        2,
        "{lines:#?}"
    );
    assert_eq!(
        std::fs::read(product_root.join("planted.txt")).expect("left"),
        b"p"
    );
    set_dacl(&moved(&test, 1), &closed_sddl());
}

/// A second run makes a second directory of its own: what the first moved
/// stays where it is (point 2).
#[test]
fn install_ac_017_aside_a_second_run_keeps_the_first() {
    let test = TestHost::new().with_directories();
    set_dacl(&test.product_root(), UNREAD);
    let first = plan_of(&test);
    run(&test, first, &FREE, &mut quiet).0.expect("first");
    set_dacl(&test.product_root(), UNREAD);
    let second = plan_of(&test);
    let (result, lines) = run(&test, second, &FREE, &mut quiet);
    result.expect("second");
    assert!(lines[0].contains("custody-2"), "{lines:#?}");
    for number in [1, 2] {
        assert!(attributes(&moved(&test, number)) != u32::MAX, "{number}");
        assert_own(&test, number);
        set_dacl(&moved(&test, number), &closed_sddl());
    }
}

/// A file another process keeps open beneath `<P>` keeps it in place: the
/// move fails after the directory of its own was made, 49.
#[test]
fn install_ac_017_aside_a_file_open_beneath() {
    let test = TestHost::new().with_directories();
    let file = test.file(&test.data_root(), "cert.pem", b"x", &closed_sddl());
    let plan = plan_of(&test);
    let _open = std::fs::File::open(&file).expect("open");
    let (result, lines) = run(&test, plan, &FREE, &mut quiet);
    let refusal = result.expect_err("in use");
    assert_eq!(refusal.code, codes::CUSTODY_STOPPED, "{}", refusal.line);
    assert_eq!(lines.len(), 1, "{lines:#?}");
    assert!(attributes(&test.product_root()) != u32::MAX, "<P> stays");
    assert!(Path::new(&file).exists());
}

/// `in-place`'s act is not in this build: a plan is refused (48), changing
/// nothing.
#[test]
fn install_ac_017_aside_in_place_acting_is_refused_in_this_build() {
    let test = TestHost::new().with_directories();
    let before = test.snapshot();
    let mut out = Vec::new();
    let refusal = act(
        &test.host,
        &NONE,
        Mode::InPlace,
        Plan([0; 16]),
        &FREE,
        &mut out,
        &mut quiet,
    )
    .expect_err("refused");
    assert_eq!(refusal.code, codes::CUSTODY_REFUSED);
    assert!(refusal.line.contains("in-place"), "{}", refusal.line);
    assert_eq!(before, test.snapshot());
}

/// The machine's lock (B): another process's lock, or a token that cannot
/// take it, is refused (48); a dry run takes none, so it runs while another
/// process holds it. Elevated, as `rust-ci`'s Windows job runs, the test
/// holds the lock itself; unelevated, the verb cannot take it.
#[test]
fn install_ac_017_aside_the_instance_lock() {
    use cg_agent::instance_lock::{acquire, LockOutcome};
    use cg_setup::custody::act::System;
    let test = TestHost::new().with_directories();
    let held = acquire();
    let elevated = matches!(held, LockOutcome::Acquired(_));
    let system = System::new(&test.host);
    let refusal = system.lock().expect_err("not taken");
    assert_eq!(refusal.code, codes::CUSTODY_REFUSED, "{}", refusal.line);
    // Elevated, this process holds the lock; another take in the same
    // process fails to open the namespace it made (Win32 52) rather than
    // reading it held, which another process's take does.
    assert!(
        refusal.line.contains("instance lock"),
        "{elevated}: {}",
        refusal.line
    );
    dry_run(&test.host, &NONE, Mode::InPlace, Service::Absent).expect("a dry run takes no lock");
    show(&test.host, &NONE).expect("show takes no lock");
    drop(held);
}
