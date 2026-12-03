//! SPEC-024 install_ac_017, the custody verb's dry run over temporary roots
//! (its Amendment 2026-11-19, points 3, 5 and 10, and its Amendment
//! 2026-11-19 (second), §4, as its Amendment 2026-12-03, B, E, F and G,
//! leaves them): `cg-setup custody --mode=<mode>` reads what that mode would
//! act on, changes nothing, and prints its lines, the plan, the product
//! service's state and, last, the token's privileges. `in-place` plans the
//! close of a directory not closed alone, then the rest, with the identities
//! it would move, the names it deletes and what it does not repair, and
//! refuses (29) an installed agent newer than the verb and (48) a
//! `%ProgramFiles%\CyberGuard` or `Agent` that is a reparse point; `aside`
//! plans the move of `<P>` whole and its creation, reading no file's names;
//! each refuses (48) a `<P>` that is the other mode's or does not exist.
#![cfg(windows)]

mod custody_host;
mod fixtures;

use cg_setup::codes;
use cg_setup::custody::dry_run::{dry_run, Service};
use cg_setup::custody::escape::bracketed;
use cg_setup::custody::installed::file_version;
use cg_setup::custody::output::write_lines;
use cg_setup::custody::trust::State;
use cg_setup::custody::Mode;
use cg_setup::version::SETUP_VERSION;
use custody_host::{
    administrators_sid, closed_sddl, set_dacl, system_sid, units, TestHost, UNREAD,
};
use sha2::{Digest, Sha256};

const NONE: [State; 4] = [
    State::Disabled,
    State::Absent,
    State::Disabled,
    State::Absent,
];

/// `SERVICE_STOPPED` and `SERVICE_RUNNING`.
const STOPPED: u32 = 1;
const RUNNING: u32 = 4;

fn dry(test: &TestHost, mode: Mode) -> Vec<String> {
    let before = test.snapshot();
    let lines = dry_run(&test.host, &NONE, mode, Service::Absent).expect("dry run");
    assert_eq!(before, test.snapshot(), "a dry run changes nothing");
    for line in &lines {
        assert!(
            line.chars().all(|c| (' '..='~').contains(&c)),
            "not printable ASCII: {line}"
        );
    }
    lines
}

fn refused(test: &TestHost, mode: Mode) -> cg_setup::codes::Refusal {
    let before = test.snapshot();
    let refusal = dry_run(&test.host, &NONE, mode, Service::Absent).expect_err("refused");
    assert_eq!(before, test.snapshot(), "a refusal changes nothing");
    refusal
}

fn has(lines: &[String], start: &str, name: &str) -> bool {
    let wanted = format!("name={}", bracketed(&units(name)));
    lines
        .iter()
        .any(|line| line.starts_with(start) && line.contains(&wanted))
}

fn plan_of(lines: &[String]) -> String {
    lines
        .iter()
        .find_map(|line| line.strip_prefix("plan "))
        .unwrap_or_else(|| panic!("a plan in {lines:#?}"))
        .to_string()
}

/// Not closed: owned by a trusted account, with a DACL that is not
/// protected.
fn open_sddl() -> String {
    format!(
        "D:(A;OICI;FA;;;{})(A;OICI;FA;;;{})",
        system_sid(),
        administrators_sid()
    )
}

/// The plan is the first 128 bits of the SHA-256 of a prefix naming the
/// verb's version and the mode, and the lines before it (point 5); the
/// lines after it are the service's state and the privileges, last.
#[test]
fn install_ac_017_dry_run_plan_is_the_digest_of_its_lines() {
    let test = TestHost::new().with_directories();
    test.file(&test.data_root(), "planted.txt", b"x", &closed_sddl());
    let lines = dry(&test, Mode::InPlace);
    let at = lines
        .iter()
        .position(|line| line.starts_with("plan "))
        .expect("a plan line");
    let mut digest = Sha256::new();
    digest.update(format!("cg-setup custody {SETUP_VERSION} --mode=in-place\n").as_bytes());
    for line in &lines[..at] {
        digest.update(line.as_bytes());
        digest.update(b"\n");
    }
    let expected: String = digest.finalize()[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(plan_of(&lines), expected);
    assert_eq!(lines[at + 1], "service absent");
    assert_eq!(lines[at + 2], "installed absent");
    assert!(
        lines.last().unwrap().starts_with("privileges "),
        "{lines:#?}"
    );
    assert_eq!(lines.len(), at + 4, "{lines:#?}");

    // The same host reads to the same plan; the service's state is not bound.
    for service in [Service::State(STOPPED), Service::State(RUNNING)] {
        let again = dry_run(&test.host, &NONE, Mode::InPlace, service).expect("again");
        assert_eq!(plan_of(&again), expected);
    }
    // What the plan binds changes it.
    test.file(&test.data_root(), "another.txt", b"y", &closed_sddl());
    assert_ne!(plan_of(&dry(&test, Mode::InPlace)), expected);
}

/// A dry run prints the product service's state, after the plan: stopped,
/// absent, or another state with its number (B).
#[test]
fn install_ac_017_dry_run_prints_the_service_state() {
    let test = TestHost::new().with_directories();
    for (service, word) in [
        (Service::Absent, "service absent"),
        (Service::State(STOPPED), "service stopped"),
        (Service::State(RUNNING), "service not-stopped state=4"),
    ] {
        for mode in [Mode::InPlace, Mode::Aside] {
            if mode == Mode::Aside {
                set_dacl(&test.product_root(), UNREAD);
            }
            let lines = dry_run(&test.host, &NONE, mode, service).expect("dry run");
            assert!(
                lines.iter().any(|line| line == word),
                "{word} in {lines:#?}"
            );
            set_dacl(&test.product_root(), &closed_sddl());
        }
    }
}

/// `in-place` closes a directory that is not closed first, and that dry run
/// plans the close alone: the directories' lines and the act, nothing of
/// what they hold (point 5, E).
#[test]
fn install_ac_017_dry_run_in_place_plans_the_close_alone() {
    let test = TestHost::new().with_directories();
    set_dacl(&test.product_root(), &open_sddl());
    test.file(&test.data_root(), "planted.txt", b"x", &closed_sddl());
    let lines = dry(&test, Mode::InPlace);
    assert!(
        lines[0].starts_with("directory product-root "),
        "{lines:#?}"
    );
    assert!(lines.iter().any(|l| l.starts_with("directory data-root ")));
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("act close product-root ")),
        "{lines:#?}"
    );
    assert!(!lines.iter().any(|l| l.starts_with("act close data-root ")));
    assert!(!has(&lines, "foreign ", "planted.txt"), "{lines:#?}");
    assert!(
        !lines.iter().any(|l| l.starts_with("act move ")),
        "{lines:#?}"
    );
    assert!(lines.iter().any(|l| l == "mode in-place"), "{lines:#?}");

    // The data root not closed too: both closes, `<P>` first.
    set_dacl(&test.data_root(), &open_sddl());
    let lines = dry(&test, Mode::InPlace);
    let first = lines
        .iter()
        .position(|l| l.starts_with("act close product-root "))
        .expect("close <P>");
    let second = lines
        .iter()
        .position(|l| l.starts_with("act close data-root "))
        .expect("close the data root");
    assert!(first < second, "{lines:#?}");
}

/// With both closed, `in-place` plans the rest (F): a foreign entry moved,
/// a staging and a legacy directory closed to the current user moved, each
/// printed as a directory that may hold an identity, a purge's `identity\`
/// with the next set moved and named, `migration.json` owned by the
/// stand-in for SYSTEM moved as foreign, and the service's files left.
#[test]
fn install_ac_017_dry_run_in_place_plans_the_moves() {
    let test = TestHost::new().with_directories();
    let product = test.product_root();
    let data = test.data_root();
    test.file(&data, "server-ca.pem", b"pem", &closed_sddl());
    test.directory(&data, "logs", &closed_sddl());
    let identity = test.directory(&data, "identity", &closed_sddl());
    for name in [
        "cert.pem",
        "key.dat",
        "identity.json",
        "cert.pem.next",
        "key.dat.next",
        "identity.json.next",
    ] {
        test.file(&identity, name, b"x", &closed_sddl());
    }
    set_dacl(&identity, UNREAD);
    test.file(&data, "migration.json", b"{}", &closed_sddl());
    test.file(&data, "planted.txt", b"x", &closed_sddl());
    for name in ["agent.migrating", "agent.legacy"] {
        let directory = test.directory(&product, name, &closed_sddl());
        test.file(&directory, "agent.toml", b"x", &closed_sddl());
        set_dacl(&directory, UNREAD);
    }
    let weird = vec![u16::from(b'x'), 0x200f, u16::from(b'.')];
    test.file_units(&data, &weird, b"x", &closed_sddl());

    let lines = dry(&test, Mode::InPlace);
    for name in ["planted.txt", "migration.json", "identity"] {
        assert!(
            has(&lines, "act move data-root ", name),
            "{name}: {lines:#?}"
        );
    }
    for name in ["agent.migrating", "agent.legacy"] {
        assert!(
            has(&lines, "act move product-root ", name),
            "{name}: {lines:#?}"
        );
        assert!(
            has(&lines, "may-hold-identity product-root ", name),
            "{name}: {lines:#?}"
        );
    }
    let named = lines
        .iter()
        .find(|l| l.starts_with("identity data-root ") && l.contains("name=[identity]"))
        .unwrap_or_else(|| panic!("the identity line in {lines:#?}"));
    assert!(named.ends_with(" service=no"), "{named}");
    let escaped = format!("name={}", bracketed(&weird));
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("act move data-root ") && l.contains(&escaped)),
        "{lines:#?}"
    );
    for name in ["server-ca.pem", "logs"] {
        assert!(!has(&lines, "act ", name), "{name}: {lines:#?}");
    }
    assert!(
        has(&lines, "file data-root ", "server-ca.pem"),
        "{lines:#?}"
    );
    assert!(
        !lines.iter().any(|l| l.starts_with("act close ")),
        "{lines:#?}"
    );
    assert!(
        !lines.iter().any(|l| l.starts_with("not-repaired ")),
        "{lines:#?}"
    );
}

/// A file of the agent's with another link in `<P>` or the data root: its
/// other names deleted, not moved, and the file kept (F).
#[test]
fn install_ac_017_dry_run_in_place_deletes_other_names() {
    let test = TestHost::new().with_directories();
    let data = test.data_root();
    let config = test.file(&data, "agent.toml", b"[server]", &closed_sddl());
    test.hard_link(&data.join("copy.txt"), &config);
    test.hard_link(&test.product_root().join("other.txt"), &config);
    let lines = dry(&test, Mode::InPlace);
    assert!(
        has(&lines, "act delete-name data-root ", "copy.txt"),
        "{lines:#?}"
    );
    assert!(
        has(&lines, "act delete-name product-root ", "other.txt"),
        "{lines:#?}"
    );
    for name in ["copy.txt", "other.txt", "agent.toml"] {
        assert!(!has(&lines, "act move ", name), "{name}: {lines:#?}");
    }
    let file = lines
        .iter()
        .find(|l| l.starts_with("file data-root ") && l.contains("name=[agent.toml]"))
        .unwrap_or_else(|| panic!("agent.toml's file line in {lines:#?}"));
    assert!(file.contains("copy.txt"), "{file}");
    assert!(
        !lines.iter().any(|l| l.starts_with("not-repaired ")),
        "{lines:#?}"
    );
}

/// What `in-place` does not repair is printed by the dry run (F): a file
/// with a name outside `<P>` and the data root, a file two product names
/// share, and an `agent.toml` whose DACL is not protected, which the
/// service's check refuses.
#[test]
fn install_ac_017_dry_run_in_place_prints_what_it_does_not_repair() {
    let test = TestHost::new().with_directories();
    let data = test.data_root();
    let anchor = test.file(&data, "server-ca.pem", b"pem", &closed_sddl());
    let elsewhere = test.directory(test.dir.path(), "elsewhere", &closed_sddl());
    test.hard_link(&elsewhere.join("anchor.pem"), &anchor);
    let staged = test.file(&data, "agent.toml.setup", b"[server]", &closed_sddl());
    test.hard_link(&data.join("server-ca.pem.setup"), &staged);
    test.file(&data, "agent.toml", b"[server]", &open_sddl());

    let lines = dry(&test, Mode::InPlace);
    let line = |name: &str| {
        lines
            .iter()
            .find(|l| {
                l.starts_with("not-repaired data-root ")
                    && l.contains(&format!("name={}", bracketed(&units(name))))
            })
            .unwrap_or_else(|| panic!("{name} not repaired in {lines:#?}"))
            .clone()
    };
    assert!(line("server-ca.pem").contains("name-elsewhere"));
    assert!(line("agent.toml.setup").contains("two-product-names"));
    assert!(line("agent.toml").contains("dacl"));
    assert!(
        !lines.iter().any(|l| l.starts_with("act delete-name ")),
        "{lines:#?}"
    );
    assert!(
        !has(&lines, "act move ", "server-ca.pem.setup"),
        "{lines:#?}"
    );
}

/// An `agent.toml.hygiene-tmp` that item 2.2 refuses for its links alone is
/// deleted, not printed as not repaired (§1's sixth reading, F).
#[test]
fn install_ac_017_dry_run_in_place_deletes_a_refused_temporary() {
    let test = TestHost::new().with_directories();
    let data = test.data_root();
    let temporary = test.file(&data, "agent.toml.hygiene-tmp", b"x", &closed_sddl());
    test.hard_link(&data.join("held.txt"), &temporary);
    let lines = dry(&test, Mode::InPlace);
    assert!(
        has(&lines, "act delete data-root ", "agent.toml.hygiene-tmp"),
        "{lines:#?}"
    );
    assert!(
        !lines.iter().any(|l| l.starts_with("not-repaired ")),
        "{lines:#?}"
    );
    // Its own name alone: its other name is neither moved nor deleted.
    assert!(!has(&lines, "act move ", "held.txt"), "{lines:#?}");
    assert!(!has(&lines, "act delete", "held.txt"), "{lines:#?}");
}

/// A refused temporary that shares its file with `agent.toml`: the
/// temporary's name deleted and `agent.toml` kept, repaired; with a name of
/// that file outside too, `agent.toml` is not repaired and keeps its links.
#[test]
fn install_ac_017_dry_run_in_place_a_temporary_beside_the_configuration() {
    let test = TestHost::new().with_directories();
    let data = test.data_root();
    let config = test.file(&data, "agent.toml", b"[server]", &closed_sddl());
    test.hard_link(&data.join("agent.toml.hygiene-tmp"), &config);
    let lines = dry(&test, Mode::InPlace);
    assert!(
        has(&lines, "act delete data-root ", "agent.toml.hygiene-tmp"),
        "{lines:#?}"
    );
    assert!(!has(&lines, "act ", "agent.toml"), "{lines:#?}");
    assert!(
        !lines.iter().any(|l| l.starts_with("not-repaired ")),
        "{lines:#?}"
    );

    let elsewhere = test.directory(test.dir.path(), "elsewhere", &closed_sddl());
    test.hard_link(&elsewhere.join("config.toml"), &config);
    let lines = dry(&test, Mode::InPlace);
    let line = lines
        .iter()
        .find(|l| l.starts_with("not-repaired data-root ") && l.contains("name=[agent.toml]"))
        .unwrap_or_else(|| panic!("agent.toml not repaired in {lines:#?}"));
    assert!(line.ends_with("reason=name-elsewhere,links"), "{line}");
}

/// The service's `identity\` beside a SYSTEM mark is never acted on by
/// `in-place`, and no identity line names it (§4, E).
#[test]
fn install_ac_017_dry_run_in_place_leaves_the_services_identity() {
    let test = TestHost::new().with_directories();
    let data = test.data_root();
    test.file(&data, "agent.toml", b"[server]", &closed_sddl());
    let identity = test.directory(&data, "identity", &closed_sddl());
    test.file(&identity, "key.dat", b"sealed", &closed_sddl());
    set_dacl(&identity, UNREAD);
    let lines = dry(&test, Mode::InPlace);
    assert!(has(&lines, "service data-root ", "identity"), "{lines:#?}");
    assert!(!has(&lines, "act ", "identity"), "{lines:#?}");
    assert!(
        !has(&lines, "identity data-root ", "identity"),
        "{lines:#?}"
    );
}

/// A staging or legacy name that is no directory holds no identity: no line
/// says it may (E), and it is moved as any foreign entry.
#[test]
fn install_ac_017_dry_run_a_staging_name_that_is_a_file() {
    let test = TestHost::new().with_directories();
    test.file(
        &test.product_root(),
        "agent.migrating",
        b"x",
        &closed_sddl(),
    );
    let lines = dry(&test, Mode::InPlace);
    assert!(
        has(&lines, "act move product-root ", "agent.migrating"),
        "{lines:#?}"
    );
    assert!(
        !lines.iter().any(|l| l.starts_with("may-hold-identity ")),
        "{lines:#?}"
    );
}

/// `aside` plans the move of `<P>` whole and its creation, binding `<P>`'s
/// security and its entries' owners and DACLs, reading no file's names, and
/// names each identity it would move and each directory that may hold one
/// (E, G); `in-place` refuses (48) that `<P>`.
#[test]
fn install_ac_017_dry_run_aside_plans_the_whole_move() {
    let test = TestHost::new().with_directories();
    let data = test.data_root();
    // A console installation's data root: its files owned by the stand-in,
    // and no SYSTEM mark, so that its `identity` is foreign.
    for name in ["cert.pem", "key.dat", "identity.json"] {
        test.file(&data, name, b"x", &closed_sddl());
    }
    test.directory(&data, "identity", &closed_sddl());
    test.directory(&test.product_root(), "agent.legacy", &closed_sddl());
    test.file(
        &test.product_root(),
        "agent.migrating",
        b"x",
        &closed_sddl(),
    );

    let refusal = refused(&test, Mode::InPlace);
    assert_eq!(refusal.code, codes::CUSTODY_REFUSED, "{}", refusal.line);
    assert!(refusal.line.contains("aside"), "{}", refusal.line);

    let lines = dry(&test, Mode::Aside);
    assert!(
        lines[0].starts_with("directory product-root "),
        "{lines:#?}"
    );
    let entry = lines
        .iter()
        .find(|l| l.starts_with("agent data-root ") && l.contains("name=[cert.pem]"))
        .unwrap_or_else(|| panic!("cert.pem in {lines:#?}"));
    assert!(
        entry.contains(" owner=") && entry.contains(" dacl=["),
        "{entry}"
    );
    assert!(!lines.iter().any(|l| l.starts_with("file ")), "{lines:#?}");
    for name in ["cert.pem", "key.dat", "identity.json", "identity"] {
        let line = lines
            .iter()
            .find(|l| {
                l.starts_with("identity data-root ")
                    && l.contains(&format!("name={}", bracketed(&units(name))))
            })
            .unwrap_or_else(|| panic!("{name}: {lines:#?}"));
        assert!(line.ends_with(" service=no"), "{line}");
    }
    assert!(
        has(&lines, "may-hold-identity product-root ", "agent.legacy"),
        "{lines:#?}"
    );
    assert!(
        !has(&lines, "may-hold-identity ", "agent.migrating"),
        "{lines:#?}"
    );

    // The plan binds each entry's DACL.
    let plan = plan_of(&lines);
    set_dacl(&data.join("key.dat"), &open_sddl());
    assert_ne!(plan_of(&dry(&test, Mode::Aside)), plan);
    let moves: Vec<&String> = lines.iter().filter(|l| l.starts_with("act ")).collect();
    assert_eq!(moves.len(), 2, "{lines:#?}");
    assert!(
        moves[0].starts_with("act move product-root path="),
        "{moves:#?}"
    );
    assert!(
        moves[1].starts_with("act create product-root path="),
        "{moves:#?}"
    );
    assert!(lines.iter().any(|l| l == "mode aside"), "{lines:#?}");
    assert!(
        !lines.iter().any(|l| l.starts_with("installed ")),
        "{lines:#?}"
    );
}

/// The service's `identity\` beside a SYSTEM mark, in a data root `aside`
/// moves, is named as the service's (E).
#[test]
fn install_ac_017_dry_run_aside_names_the_services_identity() {
    let test = TestHost::new().with_directories();
    let data = test.data_root();
    test.file(&data, "agent.toml", b"[server]", &closed_sddl());
    test.directory(&data, "logs", &closed_sddl());
    let identity = test.directory(&data, "identity", &closed_sddl());
    set_dacl(&identity, UNREAD);
    // A file SYSTEM owns, with one link, named as a console installation's.
    test.file(&data, "cert.pem", b"x", &closed_sddl());
    let lines = dry(&test, Mode::Aside);
    let line = lines
        .iter()
        .find(|l| l.starts_with("identity data-root ") && l.contains("name=[identity]"))
        .unwrap_or_else(|| panic!("the identity line in {lines:#?}"));
    assert!(line.ends_with(" service=yes"), "{line}");
}

/// A `<P>` Administrators cannot list may hold an identity (E).
#[test]
fn install_ac_017_dry_run_aside_an_unlisted_product_root() {
    let test = TestHost::new().with_directories();
    set_dacl(&test.product_root(), UNREAD);
    let lines = dry(&test, Mode::Aside);
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("may-hold-identity product-root path=")),
        "{lines:#?}"
    );
    assert!(lines
        .iter()
        .any(|l| l.starts_with("act move product-root ")));
}

/// A data root Administrators cannot list may hold an identity (E): its
/// `<P>` is `aside`'s.
#[test]
fn install_ac_017_dry_run_aside_an_unlisted_data_root() {
    let test = TestHost::new().with_directories();
    set_dacl(&test.data_root(), UNREAD);
    let lines = dry(&test, Mode::Aside);
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("may-hold-identity data-root path=")),
        "{lines:#?}"
    );
    assert!(
        !lines
            .iter()
            .any(|l| l.starts_with("may-hold-identity product-root path=")),
        "{lines:#?}"
    );
}

/// A `<P>` that `in-place` takes is refused (48) by `aside`, and a `<P>`
/// that does not exist by both (B, G).
#[test]
fn install_ac_017_dry_run_refuses_the_other_modes_product_root() {
    let test = TestHost::new().with_directories();
    let refusal = refused(&test, Mode::Aside);
    assert_eq!(refusal.code, codes::CUSTODY_REFUSED, "{}", refusal.line);
    assert!(refusal.line.contains("in-place"), "{}", refusal.line);

    let test = TestHost::new();
    for mode in [Mode::InPlace, Mode::Aside] {
        let refusal = refused(&test, mode);
        assert_eq!(refusal.code, codes::CUSTODY_REFUSED, "{}", refusal.line);
        assert!(refusal.line.contains("does not exist"), "{}", refusal.line);
    }
}

/// The verb refuses (48) a token with one of the four privileges enabled.
#[test]
fn install_ac_017_dry_run_refuses_an_enabled_privilege() {
    let test = TestHost::new().with_directories();
    for index in 0..4 {
        let mut enabled = [State::Disabled; 4];
        enabled[index] = State::Enabled;
        for mode in [Mode::InPlace, Mode::Aside] {
            let refusal =
                dry_run(&test.host, &enabled, mode, Service::Absent).expect_err("refused");
            assert_eq!(refusal.code, codes::CUSTODY_REFUSED, "{index}");
            assert!(refusal.line.contains("privilege"), "{}", refusal.line);
        }
    }
}

// ---- The installed agent (B, C) ----

/// A minimal PE32+ image whose version resource holds `version`.
fn pe_with_version(version: [u16; 4]) -> Vec<u8> {
    let mut image = vec![0u8; 0x400];
    let put16 = |image: &mut Vec<u8>, at: usize, value: u16| {
        image[at..at + 2].copy_from_slice(&value.to_le_bytes())
    };
    let put32 = |image: &mut Vec<u8>, at: usize, value: u32| {
        image[at..at + 4].copy_from_slice(&value.to_le_bytes())
    };
    image[0..2].copy_from_slice(b"MZ");
    put32(&mut image, 0x3c, 0x40);
    image[0x40..0x44].copy_from_slice(b"PE\0\0");
    let coff = 0x44;
    put16(&mut image, coff, 0x8664);
    put16(&mut image, coff + 2, 1);
    put16(&mut image, coff + 16, 240);
    put16(&mut image, coff + 18, 0x22);
    let optional = coff + 20;
    put16(&mut image, optional, 0x20b);
    put32(&mut image, optional + 32, 0x1000);
    put32(&mut image, optional + 36, 0x200);
    put32(&mut image, optional + 56, 0x2000);
    put32(&mut image, optional + 60, 0x200);
    put16(&mut image, optional + 68, 2);
    put32(&mut image, optional + 108, 16);
    // The resource directory, entry 2.
    put32(&mut image, optional + 112 + 16, 0x1000);
    put32(&mut image, optional + 112 + 20, 0xb4);
    let section = optional + 240;
    image[section..section + 8].copy_from_slice(b".rsrc\0\0\0");
    put32(&mut image, section + 8, 0xb4);
    put32(&mut image, section + 12, 0x1000);
    put32(&mut image, section + 16, 0x200);
    put32(&mut image, section + 20, 0x200);
    put32(&mut image, section + 36, 0x4000_0040);
    let rsrc = 0x200;
    // RT_VERSION, then the resource 1, then one language.
    put16(&mut image, rsrc + 14, 1);
    put32(&mut image, rsrc + 16, 16);
    put32(&mut image, rsrc + 20, 0x8000_0018);
    put16(&mut image, rsrc + 0x18 + 14, 1);
    put32(&mut image, rsrc + 0x18 + 16, 1);
    put32(&mut image, rsrc + 0x18 + 20, 0x8000_0030);
    put16(&mut image, rsrc + 0x30 + 14, 1);
    put32(&mut image, rsrc + 0x30 + 16, 0x409);
    put32(&mut image, rsrc + 0x30 + 20, 0x48);
    put32(&mut image, rsrc + 0x48, 0x1000 + 0x58);
    put32(&mut image, rsrc + 0x48 + 4, 92);
    let block = rsrc + 0x58;
    put16(&mut image, block, 92);
    put16(&mut image, block + 2, 52);
    for (index, unit) in "VS_VERSION_INFO".encode_utf16().enumerate() {
        put16(&mut image, block + 6 + 2 * index, unit);
    }
    let fixed = block + 40;
    put32(&mut image, fixed, 0xFEEF_04BD);
    put32(&mut image, fixed + 4, 0x0001_0000);
    let [a, b, c, d] = version.map(u32::from);
    put32(&mut image, fixed + 8, (a << 16) | b);
    put32(&mut image, fixed + 12, (c << 16) | d);
    put32(&mut image, fixed + 16, (a << 16) | b);
    put32(&mut image, fixed + 20, (c << 16) | d);
    image
}

fn version_of(bytes: &[u8]) -> Option<[u16; 4]> {
    file_version(&mut |offset: u64, length: usize| {
        let start = usize::try_from(offset).ok()?;
        bytes
            .get(start..start.checked_add(length)?)
            .map(<[u8]>::to_vec)
    })
}

/// The version is read from the image's own resource, as Windows reads it.
#[test]
fn install_ac_017_dry_run_reads_a_version_resource() {
    assert_eq!(
        version_of(&pe_with_version([1, 2, 3, 0])),
        Some([1, 2, 3, 0])
    );
    let own = std::path::Path::new(env!("CARGO_BIN_EXE_cg-setup"));
    let windows = cg_setup::version::read_installed(own)
        .expect("read")
        .expect("a version");
    let bytes = std::fs::read(own).expect("cg-setup.exe");
    assert_eq!(version_of(&bytes), Some(windows.file_version));
    // What is no image, or holds no version, has none.
    let mut broken = pe_with_version([1, 2, 3, 0]);
    broken[0x200 + 0x58 + 40] = 0;
    assert_eq!(version_of(&broken), None);
    assert_eq!(version_of(b"MZ"), None);
    assert_eq!(version_of(&pe_with_version([1, 2, 3, 0])[..0x250]), None);
}

/// `%ProgramFiles%\CyberGuard\Agent`, under the test's drive.
fn agent_directory(test: &TestHost) -> std::path::PathBuf {
    let program_files = test.directory(test.dir.path(), "Program Files", &closed_sddl());
    let product = test.directory(&program_files, "CyberGuard", &closed_sddl());
    test.directory(&product, "Agent", &closed_sddl())
}

/// `in-place` refuses (29) an installed agent newer than the verb and prints
/// an older one's version; `aside` reads none (B).
#[test]
fn install_ac_017_dry_run_in_place_refuses_a_newer_agent() {
    let test = TestHost::new().with_directories();
    let agent = agent_directory(&test);
    let binary = test.file(
        &agent,
        "cg-agent.exe",
        &pe_with_version([65535, 0, 0, 0]),
        &closed_sddl(),
    );
    let refusal = refused(&test, Mode::InPlace);
    assert_eq!(refusal.code, codes::DOWNGRADE, "{}", refusal.line);
    set_dacl(&test.product_root(), UNREAD);
    dry(&test, Mode::Aside);
    set_dacl(&test.product_root(), &closed_sddl());

    std::fs::write(&binary, pe_with_version([0, 0, 1, 0])).expect("older");
    let lines = dry(&test, Mode::InPlace);
    assert!(
        lines.iter().any(|l| l == "installed version=0.0.1.0"),
        "{lines:#?}"
    );

    // The verb's own version is no downgrade; one revision above it is.
    let [x, y, z] = cg_setup::version::numeric(SETUP_VERSION).expect("X.Y.Z");
    std::fs::write(&binary, pe_with_version([x, y, z, 0])).expect("equal");
    dry(&test, Mode::InPlace);
    std::fs::write(&binary, pe_with_version([x, y, z, 1])).expect("newer");
    assert_eq!(refused(&test, Mode::InPlace).code, codes::DOWNGRADE);
}

/// `in-place` refuses (48) a `%ProgramFiles%\CyberGuard` or `Agent` that is
/// a reparse point, whose version it cannot read (B).
#[test]
fn install_ac_017_dry_run_in_place_refuses_a_linked_install_directory() {
    let test = TestHost::new().with_directories();
    let program_files = test.directory(test.dir.path(), "Program Files", &closed_sddl());
    let target = test.directory(test.dir.path(), "target", &closed_sddl());
    fixtures::junction(&program_files.join("CyberGuard"), &target);
    let refusal = refused(&test, Mode::InPlace);
    assert_eq!(refusal.code, codes::CUSTODY_REFUSED, "{}", refusal.line);
    assert!(refusal.line.contains("reparse point"), "{}", refusal.line);

    let test = TestHost::new().with_directories();
    let program_files = test.directory(test.dir.path(), "Program Files", &closed_sddl());
    let product = test.directory(&program_files, "CyberGuard", &closed_sddl());
    let target = test.directory(test.dir.path(), "target", &closed_sddl());
    fixtures::junction(&product.join("Agent"), &target);
    let refusal = refused(&test, Mode::InPlace);
    assert_eq!(refusal.code, codes::CUSTODY_REFUSED, "{}", refusal.line);
    assert!(refusal.line.contains("reparse point"), "{}", refusal.line);
}

// ---- Output ----

struct Closed;

impl std::io::Write for Closed {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::from_raw_os_error(232))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::Error::from_raw_os_error(232))
    }
}

/// The lines are written through a checked writer: a standard output that
/// cannot be written is 48, not a panic (point 10).
#[test]
fn install_ac_017_dry_run_output_is_checked() {
    let lines = vec!["mode none".to_string()];
    let refusal = write_lines(&mut Closed, &lines).expect_err("refused");
    assert_eq!(refusal.code, codes::CUSTODY_REFUSED, "{}", refusal.line);
    let mut written = Vec::new();
    write_lines(&mut written, &lines).expect("written");
    assert_eq!(written, b"mode none\n");
}

/// Acting stays refused (48) in this build: a plan is not acted on before
/// `aside` lands, and the host is not read.
#[test]
fn install_ac_017_dry_run_acting_is_refused_in_this_build() {
    use cg_setup::custody::{run, Plan, Request};
    for mode in [Mode::InPlace, Mode::Aside] {
        let refusal = run(&Request {
            mode: Some(mode),
            plan: Plan::parse("0123456789abcdef0123456789abcdef"),
        })
        .expect_err("refused");
        assert_eq!(refusal.code, codes::CUSTODY_REFUSED, "{}", refusal.line);
        assert!(refusal.line.contains("--plan="), "{}", refusal.line);
    }
}
