//! SPEC-024 install_ac_017, *show* over temporary roots (its Amendment
//! 2026-11-19, points 1 to 4 and 10, as its Amendment 2026-12-03, A to D,
//! leaves them): `cg-setup custody` alone reads the host from the drive's
//! root one name at a time and changes nothing; it refuses (48) a reparse
//! point above `<P>` and an inputs' directory it cannot trust; it opens a
//! `<P>` that is a link as the link; an `identity` whose owner
//! Administrators cannot read is opened no further; every line is printable
//! ASCII, names escaped between brackets; it ends with the mode and the
//! token's privileges.
#![cfg(windows)]

mod custody_host;
mod fixtures;

use cg_setup::codes;
use cg_setup::custody::escape::bracketed;
use cg_setup::custody::show::show;
use cg_setup::custody::trust::{self, State};
use custody_host::{closed_sddl, set_dacl, units, TestHost, UNREAD};

const NONE: [State; 4] = [
    State::Disabled,
    State::Absent,
    State::Disabled,
    State::Absent,
];

fn printable(lines: &[String]) {
    for line in lines {
        assert!(
            line.chars().all(|c| (' '..='~').contains(&c)),
            "not printable ASCII: {line}"
        );
    }
}

fn line<'a>(lines: &'a [String], start: &str, name: &str) -> &'a str {
    let wanted = format!("name={}", bracketed(&units(name)));
    lines
        .iter()
        .find(|line| line.starts_with(start) && line.contains(&wanted))
        .unwrap_or_else(|| panic!("{start} {name} in {lines:#?}"))
}

/// An enrolled host read: each entry's verdict, the service's `identity`
/// not opened beyond its owner, the mode, and the privileges last; nothing
/// changed.
#[test]
fn install_ac_017_show_reads_and_changes_nothing() {
    let test = TestHost::new().with_directories();
    let data = test.data_root();
    test.file(&data, "agent.toml", b"[server]", &closed_sddl());
    test.file(&data, "server-ca.pem", b"pem", &closed_sddl());
    test.directory(&data, "logs", &closed_sddl());
    let identity = test.directory(&data, "identity", &closed_sddl());
    test.file(&identity, "key.dat", b"sealed", &closed_sddl());
    set_dacl(&identity, UNREAD);
    let planted = test.file(&data, "planted.txt", b"x", &closed_sddl());
    set_dacl(&planted, UNREAD);
    test.file(&test.product_root(), "agent.legacy", b"", &closed_sddl());
    let before = test.snapshot();

    let lines = show(&test.host, &NONE).expect("show");
    printable(&lines);
    assert!(
        lines[0].starts_with("directory product-root "),
        "{}",
        lines[0]
    );
    assert!(lines[0].contains("in-reach=yes"), "{}", lines[0]);
    assert!(lines.iter().any(|l| l.starts_with("directory data-root ")));
    assert!(line(&lines, "agent data-root ", "agent.toml").contains("links=1"));
    assert!(lines
        .iter()
        .any(|l| l.starts_with("file data-root ") && l.contains("name=[agent.toml]")));
    let identity_line = line(&lines, "service data-root ", "identity");
    assert!(identity_line.contains("links=not-read"), "{identity_line}");
    let planted_line = line(&lines, "foreign data-root ", "planted.txt");
    assert!(
        planted_line.contains("links=1"),
        "read through the parent: {planted_line}"
    );
    line(&lines, "service data-root ", "logs");
    line(&lines, "foreign product-root ", "agent.legacy");
    line(&lines, "agent product-root ", "agent");
    assert!(lines.contains(&"layout mark=yes console-installation=no".to_string()));
    assert!(lines.contains(&"mode in-place".to_string()), "{lines:#?}");
    assert_eq!(
        lines.last().unwrap(),
        "privileges backup=disabled restore=absent take-ownership=disabled security=absent"
    );
    assert_eq!(test.snapshot(), before, "nothing changed");
}

/// No `<P>`: show says so, and the host is no mode's.
#[test]
fn install_ac_017_show_no_product_root() {
    let test = TestHost::new();
    let lines = show(&test.host, &NONE).expect("show");
    assert!(
        lines[0].starts_with("absent product-root path="),
        "{lines:#?}"
    );
    assert_eq!(lines[1], "mode none");
    assert!(lines[2].starts_with("privileges "));
}

/// A `<P>` of another account's is `aside`'s: here a `<P>` whose owner
/// Administrators cannot read, and one that cannot be listed.
#[test]
fn install_ac_017_show_a_product_root_out_of_reach() {
    let test = TestHost::new().with_directories();
    set_dacl(&test.product_root(), UNREAD);
    let lines = show(&test.host, &NONE).expect("show");
    assert!(lines[0].contains("owner=not-read"), "{}", lines[0]);
    assert!(lines[0].contains("listed=no"), "{}", lines[0]);
    assert!(lines.contains(&"mode aside".to_string()), "{lines:#?}");
}

/// A `<P>` that is a junction is opened as the link: its target is not
/// listed, and the host is `aside`'s.
#[test]
fn install_ac_017_show_a_product_root_that_is_a_link() {
    let test = TestHost::new();
    let target = test.directory(test.dir.path(), "elsewhere", &closed_sddl());
    test.file(&target, "secret.txt", b"x", &closed_sddl());
    fixtures::junction(&test.product_root(), &target);
    let lines = show(&test.host, &NONE).expect("show");
    assert!(
        lines[0].contains("kind=reparse-point:a0000003"),
        "{}",
        lines[0]
    );
    assert!(!lines.iter().any(|l| l.contains("secret")), "{lines:#?}");
    assert!(lines.contains(&"mode aside".to_string()));
}

/// A reparse point above `<P>` is refused (48), as is a `ProgramData` that
/// is not there.
#[test]
fn install_ac_017_show_refuses_a_reparse_point_above() {
    let test = TestHost::new();
    let program_data = test.host.program_data();
    std::fs::remove_dir(&program_data).expect("remove ProgramData");
    let target = test.directory(test.dir.path(), "real", &closed_sddl());
    fixtures::junction(&program_data, &target);
    let refusal = show(&test.host, &NONE).expect_err("refused");
    assert_eq!(refusal.code, codes::CUSTODY_REFUSED);
    assert!(refusal.line.contains("ProgramData"), "{}", refusal.line);
    assert!(refusal.line.contains("reparse point"), "{}", refusal.line);
}

/// The inputs' directory and the verb's own file it cannot trust are
/// refused (48), naming a path and a condition, never a SID.
#[test]
fn install_ac_017_show_refuses_an_untrusted_inputs_directory() {
    let refused = |test: &TestHost, condition: &str| {
        let refusal = show(&test.host, &NONE).expect_err(condition);
        assert_eq!(refusal.code, codes::CUSTODY_REFUSED, "{}", refusal.line);
        assert!(refusal.line.contains(condition), "{}", refusal.line);
        assert!(!refusal.line.contains("S-1-"), "{}", refusal.line);
    };
    // Users may write in it.
    let test = TestHost::new();
    set_dacl(
        &test.host.inputs,
        &format!("{}(A;OICI;0x116;;;BU)", closed_sddl()),
    );
    refused(&test, "is not closed");
    // Its DACL is not protected.
    let test = TestHost::new();
    set_dacl(&test.host.inputs, &closed_sddl().replacen("D:P", "D:", 1));
    refused(&test, "is not closed");
    // The verb's file has a second name.
    let test = TestHost::new();
    let own = test.host.inputs.join(custody_host::OWN);
    test.hard_link(&test.dir.path().join("second.exe"), &own);
    refused(&test, "has another name");
    // Users may write the verb's file.
    let test = TestHost::new();
    set_dacl(&own_path(&test), &format!("{}(A;;FW;;;BU)", closed_sddl()));
    refused(&test, "another account can write or change it");
    // The verb's file is not there.
    let mut test = TestHost::new();
    test.host.own_name = units("other.exe");
    refused(&test, "cannot be read");
    // The inputs' directory is a junction: opened as the link, it is none.
    let mut test = TestHost::new();
    let link = test.dir.path().join("link");
    fixtures::junction(&link, &test.host.inputs);
    test.host.inputs = link;
    refused(&test, "is not a directory");
    // A junction above it: its final path is another.
    let mut test = TestHost::new();
    let above = test.dir.path().join("above");
    fixtures::junction(&above, test.dir.path());
    test.host.inputs = above.join("inputs");
    refused(&test, "final path");
}

fn own_path(test: &TestHost) -> std::path::PathBuf {
    test.host.inputs.join(custody_host::OWN)
}

/// Names another account could choose are printed escaped, between brackets.
#[test]
fn install_ac_017_show_escapes_names() {
    let test = TestHost::new().with_directories();
    let data = test.data_root();
    let names: Vec<Vec<u16>> = vec![
        units("a b"),
        units("tail."),
        units("tail "),
        units("q'&%"),
        vec![0x61, 0x200f, 0x62],
        vec![0x61, 0x00ad, 0x62],
        vec![0x5b, 0x78, 0x5d],
        // An unpaired surrogate.
        vec![0x61, 0xd800, 0x62],
    ];
    for name in &names {
        test.file_units(&data, name, b"", &closed_sddl());
    }
    // A DACL whose conditional entry holds a control character, on a file
    // of the agent's, whose line prints its DACL.
    let control = char::from(1u8);
    let conditional = format!(
        "{}(XA;;FR;;;WD;(@User.cg == \"a{control}b\"))",
        closed_sddl().replace("OICI", "")
    );
    let configuration = test.file(&data, "agent.toml", b"", &closed_sddl());
    set_dacl(&configuration, &conditional);
    let lines = show(&test.host, &NONE).expect("show");
    printable(&lines);
    for name in &names {
        let wanted = format!("name={}", bracketed(name));
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("foreign data-root ") && l.contains(&wanted)),
            "{wanted} in {lines:#?}"
        );
    }
    let escaped_control = format!("{}u0001", char::from(92u8));
    let file_line = line(&lines, "file data-root ", "agent.toml");
    assert!(file_line.contains(&escaped_control), "{file_line}");
}

/// An enabled backup, restore, take-ownership or security privilege is
/// refused (48), and the last line names each privilege's state.
#[test]
fn install_ac_017_show_privileges() {
    for index in 0..4 {
        let mut states = NONE;
        states[index] = State::Enabled;
        let refusal = trust::check_privileges(&states).expect_err("refused");
        assert_eq!(refusal.code, codes::CUSTODY_REFUSED);
        assert!(refusal.line.contains(trust::PRIVILEGES[index].1));
        let test = TestHost::new().with_directories();
        assert_eq!(
            show(&test.host, &states).expect_err("refused").code,
            codes::CUSTODY_REFUSED
        );
    }
    assert_eq!(
        trust::privileges_line(&[State::Absent, State::Disabled, State::Absent, State::Absent]),
        "privileges backup=absent restore=disabled take-ownership=absent security=absent"
    );
    // This process's token, unelevated or as CI's Administrator, enables none.
    let own = trust::privileges().expect("read the token");
    assert!(trust::check_privileges(&own).is_ok(), "{own:?}");
}

/// An owner is printed as its full SID; a `logs`, and an `identity` beside
/// no SYSTEM mark, whose owners cannot be read are foreign, and their link
/// counts are read through the data root's grant (§4: only the service's
/// `identity` is not read).
#[test]
fn install_ac_017_show_owners_and_link_counts() {
    let test = TestHost::new().with_directories();
    let data = test.data_root();
    let logs = test.directory(&data, "logs", &closed_sddl());
    set_dacl(&logs, UNREAD);
    let identity = test.directory(&data, "identity", &closed_sddl());
    set_dacl(&identity, UNREAD);
    let lines = show(&test.host, &NONE).expect("show");
    assert!(
        lines[0].contains(&format!("owner={} ", custody_host::system_sid())),
        "{}",
        lines[0]
    );
    assert!(line(&lines, "foreign data-root ", "logs").contains("links=1"));
    assert!(line(&lines, "foreign data-root ", "identity").contains("links=1"));

    // An `identity` in `<P>` is no service's: its link count is read.
    let test = TestHost::new().with_directories();
    let identity = test.directory(&test.product_root(), "identity", &closed_sddl());
    set_dacl(&identity, UNREAD);
    let lines = show(&test.host, &NONE).expect("show");
    assert!(line(&lines, "foreign product-root ", "identity").contains("links=1"));
}

/// An inputs' directory whose DACL holds inherit-only entries alone admits
/// no one on itself: the verb cannot hold it, and refuses (48).
#[test]
fn install_ac_017_show_an_inputs_directory_that_admits_no_one() {
    let test = TestHost::new();
    set_dacl(
        &test.host.inputs,
        &format!(
            "D:P(A;OICIIO;FA;;;{})(A;OICIIO;FA;;;{})",
            custody_host::system_sid(),
            custody_host::administrators_sid()
        ),
    );
    assert_eq!(
        show(&test.host, &NONE).expect_err("refused").code,
        codes::CUSTODY_REFUSED
    );
}

/// `%ProgramData%` and `%ProgramFiles%` are this host's drive's; another
/// drive's are refused (48).
#[test]
fn install_ac_017_show_known_folders() {
    let drive = trust::system_drive().expect("the system drive");
    trust::check_known_folders(&drive).expect("this host's known folders");
    let other = std::path::Path::new("Q:\\");
    let refusal = trust::check_known_folders(other).expect_err("another drive");
    assert_eq!(refusal.code, codes::CUSTODY_REFUSED);
    assert!(refusal.line.contains("known folder"), "{}", refusal.line);
}

/// A mode is refused (48) in this build, before the host is read.
#[test]
fn install_ac_017_show_a_mode_is_refused_in_this_build() {
    use cg_setup::custody::{run, Mode, Request};
    for mode in [Mode::InPlace, Mode::Aside] {
        let refusal = run(&Request {
            mode: Some(mode),
            plan: None,
        })
        .expect_err("refused");
        assert_eq!(refusal.code, codes::CUSTODY_REFUSED, "{}", refusal.line);
    }
}
