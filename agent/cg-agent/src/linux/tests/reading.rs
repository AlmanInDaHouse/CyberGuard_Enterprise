//! What the front does with bytes, for linux_ac_007 and for what will run
//! `journalctl` (linux_ac_010): pieces of lines, lines that are too long, and
//! the line from which another `journalctl` starts (SPEC-043 §Operational §3).

use super::super::reader::MAX_LINE;
use super::*;

const ACCEPTED_ALICE: &str = "Accepted password for alice from 198.51.100.7 port 41612 ssh2";

fn alice() -> LinuxLogon {
    ssh("alice", "1001", "password", ACCEPTED)
}

fn entry(pid: u32) -> Entry {
    Entry::sshd(&NOBLE, pid, ACCEPTED_ALICE)
}

/// A line of `length` bytes, its end apart.
fn padded(length: usize) -> Vec<u8> {
    let mut bytes = entry(7).bytes();
    bytes.pop();
    bytes.pop();
    bytes.extend_from_slice(b",\"X\":\"");
    bytes.resize(length - 2, b'x');
    bytes.extend_from_slice(b"\"}\n");
    assert_eq!(bytes.len(), length + 1);
    bytes
}

#[test]
fn linux_ac_007_lines_arrive_in_any_pieces() {
    let mut two = entry(1).bytes();
    two.extend_from_slice(&entry(2).bytes());
    let mut bench = Bench::new();
    let now = bench.instant(0);
    for at in 0..=two.len() {
        let mut told = bench.reader.read(&two[..at], now);
        told.extend(bench.reader.read(&two[at..], now));
        assert_eq!(told.len(), 2, "cut at {at}");
    }
    let mut told = Vec::new();
    for byte in &two {
        told.extend(bench.reader.read(std::slice::from_ref(byte), now));
    }
    assert_eq!(told, [alice(), alice()]);
    assert_eq!(bench.counts(), Counts::default());
}

/// A line of more than 256 KiB is dropped to its end and counted, and the
/// next one is read.
#[test]
fn linux_ac_007_a_line_that_is_too_long() {
    assert_eq!(MAX_LINE, 256 * 1024);
    for piece in [1_000, 65_536, usize::MAX] {
        let mut bench = Bench::new();
        let now = bench.instant(0);
        let mut bytes = padded(MAX_LINE);
        bytes.extend_from_slice(&padded(MAX_LINE + 1));
        bytes.extend_from_slice(&padded(1_000_000));
        bytes.extend_from_slice(&entry(8).bytes());
        let mut told = Vec::new();
        for piece in bytes.chunks(piece.min(bytes.len())) {
            told.extend(bench.reader.read(piece, now));
        }
        assert_eq!(told, [alice(), alice()], "by {piece}");
        assert_eq!(
            bench.counts(),
            Counts {
                too_long: 2,
                ..Counts::default()
            },
            "by {piece}"
        );
    }
}

/// `journalctl` ends in the middle of a line, and another starts from the
/// cursor of the last one that was read whole: that line comes again, whole.
#[test]
fn linux_ac_007_the_source_ends_inside_a_line() {
    let mut bench = Bench::new();
    let now = bench.instant(0);
    assert_eq!(bench.reader.cursor(), None);
    let first = entry(1).with("__CURSOR", "s=aa;i=1");
    let second = entry(2).with("__CURSOR", "s=aa;i=2");
    assert_eq!(bench.reader.read(&first.bytes(), now), [alice()]);
    let bytes = second.bytes();
    assert_eq!(bench.reader.read(&bytes[..bytes.len() / 2], now), []);
    assert_eq!(bench.reader.cursor(), Some("s=aa;i=1"));

    bench.reader.source_ended();
    assert_eq!(bench.reader.read(&bytes, now), [alice()]);
    assert_eq!(bench.reader.cursor(), Some("s=aa;i=2"));
    assert_eq!(bench.counts(), Counts::default());

    // And in the middle of one that is too long.
    let long = padded(MAX_LINE + 1);
    assert_eq!(bench.reader.read(&long[..MAX_LINE + 1], now), []);
    bench.reader.source_ended();
    assert_eq!(bench.reader.read(&bytes, now), [alice()]);
    assert_eq!(bench.counts().too_long, 1);
}

/// Half a pipe or more at once, or a line that is not whole yet, says that
/// `journalctl` may be behind, and the rest of a refusal of sudo with it: one
/// that is due by then has no target. One that is not due goes on waiting.
#[test]
fn linux_ac_007_more_may_be_on_its_way() {
    let refused = Entry::sudo(
        &NOBLE,
        1002,
        353,
        "     bob : user NOT in sudoers ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/true",
    );
    let of_bob = |target| sudo("bob", "1002", target, NOT_ALLOWED);
    let half_a_pipe = 32 * 1024;
    let two = [entry(8).bytes(), entry(9).bytes()].concat();
    for (arrives, target) in [
        (&[][..], "root"),
        (&two, "root"),
        (&two[..two.len() - 1], "-"),
        (&two[..1], "-"),
        (&padded(half_a_pipe - 2), "root"),
        (&padded(half_a_pipe - 1), "-"),
    ] {
        let mut bench = Bench::new();
        assert_eq!(bench.at(0, &refused), []);
        let now = bench.instant(5_000);
        let told = bench.reader.read(arrives, now);
        let length = arrives.len();
        assert_eq!(told.last(), Some(&of_bob(target)), "{length} bytes");

        let mut bench = Bench::new();
        assert_eq!(bench.at(0, &refused), []);
        let now = bench.instant(1_999);
        let told = bench.reader.read(arrives, now);
        assert!(!told.contains(&of_bob(target)), "{length} bytes");
        let told = bench.reader.read(b"\n", bench.instant(2_000));
        assert_eq!(told.last(), Some(&of_bob("root")), "{length} bytes");
    }

    // And inside a line that is too long, which is not kept.
    let mut bench = Bench::new();
    assert_eq!(bench.at(0, &refused), []);
    let now = bench.instant(1_000);
    assert_eq!(
        bench.reader.read(&padded(MAX_LINE + 1)[..=MAX_LINE], now),
        []
    );
    assert_eq!(bench.wait(2_000), [of_bob("-")]);
}

/// The cursor is of the last line, whatever it says and whoever wrote it.
#[test]
fn linux_ac_007_every_line_moves_the_cursor() {
    let mut bench = Bench::new();
    for (n, line) in [
        entry(1).with("MESSAGE", Value::Null),
        entry(1).with("_UID", "1002"),
        entry(1).with("MESSAGE", "anything else"),
        entry(1).without("_EXE"),
    ]
    .into_iter()
    .enumerate()
    {
        let cursor = format!("s=bb;i={n}");
        assert_eq!(bench.at(0, &line.with("__CURSOR", cursor.as_str())), []);
        assert_eq!(bench.reader.cursor(), Some(cursor.as_str()));
    }
    let counts = bench.counts();
    assert_eq!((counts.not_read, counts.not_theirs), (1, 2));
}

/// What is not a line of the journal is counted as not read, and an empty
/// line is nothing.
#[test]
fn linux_ac_007_what_is_not_a_line_of_the_journal() {
    let mut bench = Bench::new();
    let now = bench.instant(0);
    let bad: [&[u8]; 9] = [
        b"not JSON",
        b"[]",
        b"7",
        b"null",
        b"{",
        b"{}",
        b"{\"MESSAGE\":\"x\"} {\"MESSAGE\":\"y\"}",
        b"\xFF\xFE",
        b"{\"MESSAGE\":\"\xFF\"}",
    ];
    for line in bad {
        let mut bytes = line.to_vec();
        bytes.push(b'\n');
        assert_eq!(bench.reader.read(&bytes, now), []);
    }
    let deep = [vec![b'['; 100_000], vec![b'\n']].concat();
    assert_eq!(bench.reader.read(&deep, now), []);
    assert_eq!(bench.reader.read(b"\n\n", now), []);
    assert_eq!(
        bench.counts(),
        Counts {
            not_read: 10,
            ..Counts::default()
        }
    );
    assert_eq!(bench.at(0, &entry(1)), [alice()]);
}

/// What §Operational §9 compares: sudo's own accepted lines, and PAM's
/// sessions.
#[test]
fn linux_ac_006_what_the_log_compares() {
    let own = "   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/true";
    let opened = "pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1001)";
    let sudo_line = |message: &str| Entry::new(SUDO_RS, "sudo", 1001, 6_097, message);
    let (_, counts) = told_by(&[sudo_line(own), sudo_line(own), sudo_line(opened)]);
    assert_eq!((counts.sudo_accepted, counts.sudo_sessions), (2, 1));

    // Somebody hides the path of both, as with sudo-rs: they are in the
    // first of the counts, and in neither of these.
    let hidden = |message: &str| sudo_line(message).with("_EXE", "/usr/bin/python3.14");
    let (told, counts) = told_by(&[hidden(opened), hidden(own)]);
    assert_eq!(told, []);
    assert_eq!(
        counts,
        Counts {
            not_theirs: 2,
            ..Counts::default()
        }
    );
}
