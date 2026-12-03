//! SPEC-024 install_ac_017, the custody verb's command line, codes and
//! escaping (its Amendment 2026-11-19, points 1 and 10, as its Amendment
//! 2026-12-03, A, leaves them): `cg-setup custody` alone is *show*;
//! `--mode=` names `in-place` or `aside`, a dry run; `--plan=`, 32 lowercase
//! hexadecimal digits, with a mode, acts; each option at most once, an empty
//! value not given; `legacy`, `executable` and any other command line are
//! 40, the line quoting no value. The verb's own codes are 48 and 49. Every
//! UTF-16 unit outside `!` to `~`, and `[`, `]` and `\`, is printed as `\u`
//! and four hexadecimal digits, a name between brackets.
#![cfg(windows)]

use std::ffi::OsString;

use cg_setup::cli::{parse, Command};
use cg_setup::codes;
use cg_setup::custody::escape::{bracketed, escape};
use cg_setup::custody::{Mode, Plan, Request};

fn args(text: &[&str]) -> Vec<OsString> {
    text.iter().map(OsString::from).collect()
}

fn custody(text: &[&str]) -> Request {
    let mut line = vec!["custody"];
    line.extend_from_slice(text);
    match parse(&args(&line)) {
        Ok(Command::Custody(request)) => request,
        other => panic!("{line:?}: {other:?}"),
    }
}

fn refused(text: &[&str]) -> String {
    let refusal = parse(&args(text)).expect_err(&format!("{text:?} is refused"));
    assert_eq!(refusal.code, codes::OWN_STATE, "{text:?}: {}", refusal.line);
    refusal.line
}

const PLAN: &str = "0123456789abcdeffedcba9876543210";

fn plan() -> Plan {
    Plan([
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32,
        0x10,
    ])
}

/// Show, a dry run of each mode, and an act with the plan, in any order.
#[test]
fn install_ac_017_cli_the_modes() {
    assert_eq!(custody(&[]), Request::default(), "show");
    assert_eq!(custody(&["--mode="]), Request::default(), "an empty mode");
    assert_eq!(
        custody(&["--mode=in-place"]),
        Request {
            mode: Some(Mode::InPlace),
            plan: None
        }
    );
    assert_eq!(
        custody(&["--mode=aside", "--plan="]),
        Request {
            mode: Some(Mode::Aside),
            plan: None
        },
        "an empty plan is a dry run"
    );
    let plan_given = format!("--plan={PLAN}");
    assert_eq!(
        custody(&["--mode=aside", &plan_given]),
        Request {
            mode: Some(Mode::Aside),
            plan: Some(plan())
        }
    );
    assert_eq!(
        custody(&[&plan_given, "--mode=in-place"]),
        Request {
            mode: Some(Mode::InPlace),
            plan: Some(plan())
        },
        "in any order"
    );
    assert_eq!(plan().to_string(), PLAN, "a plan prints as it is typed");
}

/// `legacy`, `executable` and any other command line are 40.
#[test]
fn install_ac_017_cli_any_other_command_line_is_40() {
    let upper = format!("--plan={}", PLAN.to_uppercase());
    let short = format!("--plan={}", &PLAN[1..]);
    let long = format!("--plan={PLAN}0");
    let not_hex = format!("--plan={}g", &PLAN[1..]);
    let plan_given = format!("--plan={PLAN}");
    for text in [
        &["custody", "--mode=legacy"][..],
        &["custody", "--mode=executable"],
        &["custody", "--mode=legacy", &plan_given],
        &["custody", "--mode=In-Place"],
        &["custody", "--mode=inplace"],
        &["custody", "--mode=show"],
        &["custody", &plan_given],
        &["custody", "--mode=", &plan_given],
        &["custody", "--mode=aside", &upper],
        &["custody", "--mode=aside", &short],
        &["custody", "--mode=aside", &long],
        &["custody", "--mode=aside", &not_hex],
        &["custody", "--mode=aside", "--mode=aside"],
        &["custody", "--mode=aside", "--mode="],
        &["custody", "--mode=aside", &plan_given, &plan_given],
        &["custody", "--mode"],
        &["custody", "--Mode=aside"],
        &["custody", "show"],
        &["custody", "--confirm=yes"],
        &["custody", "--bootstrap=x"],
        &["CUSTODY"],
    ] {
        refused(text);
    }
}

/// A refusal names an option, never a value.
#[test]
fn install_ac_017_cli_a_refusal_quotes_no_value() {
    for text in [
        &["custody", "--mode=SECRET-ONE"][..],
        &["custody", "--mode=aside", "--plan=SECRET-ONE"],
        &["custody", "SECRET-ONE"],
        &["custody", "--SECRET-ONE=x"],
    ] {
        let line = refused(text);
        assert!(!line.contains("SECRET"), "{text:?}: {line}");
    }
}

/// The verb's codes, `cg-setup`'s alone.
#[test]
fn install_ac_017_cli_codes() {
    assert_eq!(codes::CUSTODY_REFUSED, 48);
    assert_eq!(codes::CUSTODY_STOPPED, 49);
}

fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

/// The escape of each unit named by its four digits, built without writing
/// a backslash in this file.
fn escaped(digits: &[&str]) -> String {
    digits
        .iter()
        .map(|four| format!("{}u{four}", char::from(92u8)))
        .collect()
}

/// Point 10's escaping: printable ASCII but `[`, `]` and the backslash as it
/// is, every other unit as the backslash, `u` and four digits, an unpaired
/// surrogate by its unit.
#[test]
fn install_ac_017_cli_escaping() {
    assert_eq!(escape(&units("agent.toml")), "agent.toml");
    assert_eq!(escape(&units("!#$%&'~")), "!#$%&'~");
    assert_eq!(escape(&[0x22]), char::from(0x22u8).to_string(), "a quote");
    assert_eq!(escape(&units("a b")), format!("a{}b", escaped(&["0020"])));
    assert_eq!(
        escape(&[0x5b, 0x78, 0x5d, 0x5c]),
        format!("{}x{}", escaped(&["005b"]), escaped(&["005d", "005c"]))
    );
    assert_eq!(escape(&units("tail.")), "tail.");
    assert_eq!(
        escape(&units("tail ")),
        format!("tail{}", escaped(&["0020"]))
    );
    assert_eq!(
        escape(&[0x0000, 0x001b, 0x000d, 0x000a, 0x007f]),
        escaped(&["0000", "001b", "000d", "000a", "007f"])
    );
    assert_eq!(
        escape(&[0x61, 0x200f, 0x62]),
        format!("a{}b", escaped(&["200f"])),
        "a right-to-left mark"
    );
    assert_eq!(
        escape(&[0x61, 0x00ad, 0x62]),
        format!("a{}b", escaped(&["00ad"])),
        "a soft hyphen"
    );
    assert_eq!(escape(&[0x00e9]), escaped(&["00e9"]));
    assert_eq!(
        escape(&[0xd83d, 0xde00]),
        escaped(&["d83d", "de00"]),
        "a pair, unit by unit"
    );
    assert_eq!(
        escape(&[0xd800, 0x61]),
        format!("{}a", escaped(&["d800"])),
        "an unpaired surrogate"
    );
    assert_eq!(
        bracketed(&units("x y")),
        format!("[x{}y]", escaped(&["0020"]))
    );
    assert_eq!(bracketed(&[]), "[]");
    let all: Vec<u16> = (0..=0xffff_u16).collect();
    let printed = escape(&all);
    assert!(
        printed.chars().all(|c| ('!'..='~').contains(&c)),
        "only printable ASCII"
    );
    assert!(!printed.contains(['[', ']']), "no bracket inside a name");
    assert_eq!(
        printed.len(),
        (0x21..=0x7e).count() - 3 + (0x10000 - ((0x21..=0x7e).count() - 3)) * 6,
        "each unit once"
    );
}
