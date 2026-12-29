//! cmdline_ac_002 (SPEC-021 §Data contracts §1, §2): the unit in which the
//! source's limit counts, and the bound of a rendered line.
//!
//! The two clauses on the generated lines, 3328 units and 56 units read for
//! each, are asserted where the 225 000 lines are made: `render`, in
//! `cmdline_ac_001_redaction.rs`.

use cg_agent::cges::redact::{render_command_line, render_counted};

const MARK: &str = "<redacted>";
const LIMIT: usize = 1024;
const BOUND: usize = 3328;

fn units(text: &str) -> usize {
    text.encode_utf16().count()
}

/// A program's path that brings `rest` to 1024 units.
fn full(rest: &str) -> String {
    let path = "d".repeat(LIMIT - units(rest) - units("C:/.exe "));
    format!("C:/{path}.exe {rest}")
}

#[test]
fn cmdline_ac_002_the_marker_counts_utf16_units() {
    // `é` is one unit, and U+1F600 a pair.
    for (name, one, width) in [
        ("ASCII", "a", 1),
        ("é", "\u{e9}", 1),
        ("a pair", "\u{1f600}", 2),
    ] {
        let below = one.repeat((LIMIT - width) / width) + &"a".repeat(width - 1);
        let line = render_command_line(&below);
        assert_eq!(units(&below), LIMIT - 1, "{name}");
        assert!(!line.possibly_truncated, "{name}: 1023 units");
        let at = one.repeat(LIMIT / width);
        let line = render_command_line(&at);
        assert_eq!(units(&at), LIMIT, "{name}");
        assert!(line.possibly_truncated, "{name}: 1024 units");
        assert_eq!(line.text, at, "{name}: nothing in it is hidden");
    }
}

#[test]
fn cmdline_ac_002_a_pair_cut_in_two() {
    // The source cuts the pair, and its half reaches the agent as U+FFFD.
    let line = "a".repeat(LIMIT - 1) + "\u{fffd}";
    let out = render_command_line(&line);
    assert!(out.possibly_truncated);
    assert_eq!(out.text, line);
    // A line longer than the source gives is cut before a pair, never inside one.
    let line = "a".repeat(LIMIT - 1) + "\u{1f600}";
    let out = render_command_line(&line);
    assert!(out.possibly_truncated);
    assert_eq!(out.text, "a".repeat(LIMIT - 1));
    // It is a cut line all the same: a user whose `:` and `@` may be lost is hidden.
    let whole = full("curl https://Hunter2x");
    let line = whole.replace("Hunter2x", "Hunter2\u{1f600}");
    let out = render_command_line(&line);
    assert_eq!(out.text, whole.replace("Hunter2x", MARK));
}

#[test]
fn cmdline_ac_002_the_marker_is_of_the_line_as_delivered() {
    // 1024 units before the rules, fewer after them.
    let line = full(&format!("tool --password {}", "x".repeat(500)));
    let out = render_command_line(&line);
    assert!(units(&out.text) < LIMIT);
    assert!(out.possibly_truncated && out.redacted);
    // Fewer than 1024 before them, more after.
    let line = format!("net user bob{}", " x".repeat(250));
    let out = render_command_line(&line);
    assert!(units(&out.text) > LIMIT);
    assert!(!out.possibly_truncated && out.redacted);
    // A mark that somebody typed is ten units of it.
    let line = full(&format!("tool {MARK}"));
    assert!(render_command_line(&line).possibly_truncated);
    assert!(!render_command_line(&line[1..]).possibly_truncated);
}

/// So many values of one unit.
fn values(n: usize) -> String {
    format!("net user bob{}", " x".repeat(n))
}

/// The same line with each of them hidden.
fn hidden(n: usize) -> String {
    format!("net user bob{}", format!(" {MARK}").repeat(n))
}

#[test]
fn cmdline_ac_002_the_bound_is_reached() {
    let line = full(&values(256));
    assert_eq!(units(&line), LIMIT);
    let out = render_command_line(&line);
    assert_eq!(units(&out.text), BOUND);
    assert_eq!(out.text, line.replace(&values(256), &hidden(256)));
}

#[test]
fn cmdline_ac_002_the_nearest_marks_are_joined() {
    // One value more than marks: two marks become one, and the end stays.
    let out = render_command_line(&format!("a {} /add", values(257)));
    assert_eq!(out.text, format!("a {} /add", hidden(256)));
    assert!(out.redacted);
    // The same after marks that somebody typed.
    let typed = |n: usize| {
        let marks = format!("{MARK} ").repeat(n);
        format!("cmd /c rem {marks}& second.exe /go h.example")
    };
    let out = render_command_line(&typed(257));
    assert_eq!(out.text, typed(256));
    assert!(out.redacted);
}

#[test]
fn cmdline_ac_002_a_second_command_between_two_marks() {
    let line = |n: usize, gap: &str| {
        let marks = format!("{MARK} {gap}").repeat(n - 2);
        format!("cmd /c rem {marks}{MARK}&x.exe /go {MARK}")
    };
    // 65 marks, twelve units between each two: none is joined.
    let few = line(65, "aaaaaaaaaaaa ");
    let out = render_command_line(&few);
    assert_eq!(out.text, few);
    assert!(!out.redacted);
    // 300 marks: 44 of them are joined, and not across the command.
    let out = render_command_line(&line(300, ""));
    assert_eq!(out.text, line(256, ""));
    assert!(out.redacted);
}

#[test]
fn cmdline_ac_002_shells_one_inside_another() {
    // Each shell of the line may have a script to read, and quotes that it does not get. What
    // is hidden asks for a second pass.
    let quoted = [
        "net user bob \"x;b c\"",
        "\"a;b c\"",
        "\"a b\" (c)",
        "\"x} b\"",
        "",
    ];
    for head in ["", "cmd /c ", "cmd /c \"", "powershell -c \""] {
        for shell in ["pwsh -c ", "powershell ", "pwsh -c a&", "pwsh -c \"a;b\" "] {
            for end in quoted {
                let count = (LIMIT - units(head) - units(end)) / units(shell);
                let line = format!("{head}{}{end}", shell.repeat(count));
                let (out, effort) = render_counted(&line);
                assert!(effort.settled, "{line}");
                assert!(units(&out.text) <= BOUND, "{line}");
                assert!(
                    effort.units_read <= 56 * effort.units,
                    "{} units read of {}: {head}{shell}... {end}",
                    effort.units_read,
                    effort.units
                );
            }
        }
    }
}
