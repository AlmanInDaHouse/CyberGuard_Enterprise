//! linux_ac_008 (one try, one event): each sequence of SPEC-043 §Operational
//! §4, on a clock that the test moves.

use super::*;

const PID: u32 = 225;

fn line(message: &str) -> Entry {
    Entry::sshd(&NOBLE, PID, message)
}

/// The same line later: the time it was written moves with the clock.
fn timed(ms: u64, entry: Entry) -> Entry {
    entry.with(
        "_SOURCE_REALTIME_TIMESTAMP",
        (TIME_US + ms * 1_000).to_string(),
    )
}

fn later(ms: i64, logon: LinuxLogon) -> LinuxLogon {
    LinuxLogon {
        time_unix_ms: TIME_MS + ms,
        ..logon
    }
}

const FAILED: &str = "Failed password for alice from 198.51.100.7 port 40184 ssh2";
const PAM: &str = "error: PAM: Authentication failure for alice from 198.51.100.7";
const FAILED_PAM: &str =
    "Failed keyboard-interactive/pam for alice from 198.51.100.7 port 51864 ssh2";
const EXCEEDED: &str = "error: maximum authentication attempts exceeded for alice from \
                        198.51.100.7 port 51864 ssh2 [preauth]";
const DISCONNECTING: &str = "Disconnecting authenticating user alice 198.51.100.7 port 51864: Too \
                             many authentication failures [preauth]";
const LEFT: &str =
    "Connection closed by authenticating user alice 198.51.100.7 port 48534 [preauth]";
const ACCEPTED_ALICE: &str = "Accepted password for alice from 198.51.100.7 port 41612 ssh2";
const INVALID: &str = "Invalid user dave from 198.51.100.7 port 48548";
const FAILED_INVALID: &str =
    "Failed password for invalid user dave from 198.51.100.7 port 48548 ssh2";
const LEFT_INVALID: &str =
    "Connection closed by invalid user dave 198.51.100.7 port 48548 [preauth]";
const EXPIRED: &str = "fatal: Access denied for user carol by PAM account configuration [preauth]";

fn wrong(method: &str) -> LinuxLogon {
    ssh("alice", "1001", method, WRONG)
}

fn absent(method: &str) -> LinuxLogon {
    ssh("<withheld>", "-", method, NO_SUCH_ACCOUNT)
}

/// SPEC-043 Context 3: six wrong answers to questions. From the fourth on, a
/// *Failed* stands beside each.
#[test]
fn linux_ac_008_six_wrong_answers_are_six() {
    for system in SYSTEMS {
        let postponed =
            "Postponed keyboard-interactive for alice from 198.51.100.7 port 51864 ssh2 \
                         [preauth]";
        // PAM's own line comes from another process, a child of this one.
        let child = "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh \
                     ruser= rhost=198.51.100.7  user=alice";
        let mut lines = Vec::new();
        for answer in 0..6_u32 {
            lines.push(Entry::sshd(system, 1_000 + answer, child));
            lines.push(Entry::sshd(system, PID, PAM));
            if answer >= 3 {
                lines.push(Entry::sshd(system, PID, FAILED_PAM));
            }
            if (2..5).contains(&answer) {
                lines.push(Entry::sshd(system, PID, postponed));
            }
        }
        lines.push(Entry::sshd(system, PID, EXCEEDED));
        lines.push(Entry::sshd(system, PID, DISCONNECTING));
        let (told, counts) = told_by(&lines);
        assert_eq!(told, vec![wrong("keyboard-interactive/pam"); 6]);
        assert_eq!(counts, Counts::default());
    }
}

/// And six wrong passwords: one event each, and none for the line that says
/// that they were too many.
#[test]
fn linux_ac_008_six_wrong_passwords_are_six() {
    let mut lines = vec![line(FAILED); 6];
    lines.push(line(EXCEEDED));
    lines.push(line(DISCONNECTING));
    lines.push(line(
        "PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= \
         rhost=198.51.100.7  user=alice",
    ));
    let (told, _) = told_by(&lines);
    assert_eq!(told, vec![wrong("password"); 6]);
}

/// SPEC-043 Context 3: an account that has expired, by its right password
/// and by its key.
#[test]
fn linux_ac_008_a_closed_account() {
    let failed = "Failed password for carol from 198.51.100.7 port 40184 ssh2";
    let (told, _) = told_by(&[
        line("pam_unix(sshd:account): account carol has expired (account expired)"),
        line(failed),
        line(EXPIRED),
    ]);
    assert_eq!(told, [ssh("carol", "1003", "password", NOT_ALLOWED)]);

    // The program is ending: that line may have no path. It is counted, and
    // the try is what it is all the same.
    let (told, counts) = told_by(&[line(failed), line(EXPIRED).without("_EXE")]);
    assert_eq!(told, [ssh("carol", "1003", "password", NOT_ALLOWED)]);
    assert_eq!(counts.not_theirs, 1);

    let by_key = LinuxLogon {
        src_ip: None,
        ..ssh("carol", "1003", "-", NOT_ALLOWED)
    };
    let (told, _) = told_by(&[
        line("pam_unix(sshd:account): account carol has expired (account expired)"),
        line(EXPIRED),
    ]);
    assert_eq!(told, [by_key]);

    // Only right after a *Failed*: with a line between them, and after an
    // answer that PAM refused, the try was of a wrong password.
    let (told, _) = told_by(&[line(failed), line("anything else"), line(EXPIRED)]);
    assert_eq!(told, [ssh("carol", "1003", "password", WRONG)]);
    let (told, _) = told_by(&[
        line("error: PAM: Authentication failure for carol from 198.51.100.7"),
        line(EXPIRED),
    ]);
    assert_eq!(
        told,
        [ssh("carol", "1003", "keyboard-interactive/pam", WRONG)]
    );
}

/// SPEC-043 Amendment 2027-01-01, item 1: the right password of a closed
/// account given by questions, as both systems wrote it.
#[test]
fn linux_ac_008_a_closed_account_by_questions() {
    let expired = "error: PAM: User account has expired for carol from 198.51.100.7";
    let event = ssh("carol", "1003", "keyboard-interactive/pam", NOT_ALLOWED);
    for system in SYSTEMS {
        let child = "pam_unix(sshd:account): account carol has expired (account expired)";
        let (told, counts) = told_by(&[
            Entry::sshd(system, PID + 2, child).without("_EXE"),
            Entry::sshd(system, PID, expired),
            Entry::sshd(system, PID, "fatal: monitor_read: unpermitted request 104"),
        ]);
        assert_eq!(told, std::slice::from_ref(&event));
        assert_eq!(counts.not_read, 0);
    }

    // A *Failed* right after it is the same try, as after S3, and so is
    // what ends it.
    let failed = "Failed keyboard-interactive/pam for carol from 198.51.100.7 port 51864 ssh2";
    let mut bench = Bench::new();
    assert_eq!(bench.at(0, &line(expired)), []);
    assert_eq!(bench.at(1, &line(failed)), []);
    assert_eq!(bench.at(2, &line(EXPIRED)), std::slice::from_ref(&event));
    assert_eq!(bench.wait(400_000), []);

    // It is a try as any other: held for two seconds, and its connection
    // tells no end.
    let mut bench = Bench::new();
    assert_eq!(bench.at(0, &line(expired)), []);
    assert_eq!(bench.wait(1_999), []);
    assert_eq!(bench.wait(2_000), [event]);
    let left = "Connection closed by authenticating user carol 198.51.100.7 port 5 [preauth]";
    assert_eq!(bench.at(3_000, &line(left)), []);
}

/// SPEC-043 Context 3: an account whose shell is not there, and one that the
/// configuration keeps out, with a password and with a key.
#[test]
fn linux_ac_008_an_account_kept_out() {
    let failed = "Failed password for invalid user bob from 198.51.100.7 port 58478 ssh2";
    let end = "Connection closed by invalid user bob 198.51.100.7 port 58478 [preauth]";
    for notice in [
        "User bob not allowed because shell /no/such/shell does not exist",
        "User bob from 198.51.100.7 not allowed because listed in DenyUsers",
    ] {
        let (told, _) = told_by(&[line(notice), line(failed), line(end)]);
        assert_eq!(
            told,
            [ssh("bob", "1002", "password", NOT_ALLOWED)],
            "{notice}"
        );

        // The notice takes its address, when it has none, from the line that
        // ends the connection.
        let (told, _) = told_by(&[line(notice), line(end)]);
        assert_eq!(told, [ssh("bob", "1002", "-", NOT_ALLOWED)], "{notice}");
        let (told, _) = told_by(&[line(notice), line(end).without("_EXE")]);
        assert_eq!(told, [ssh("bob", "1002", "-", NOT_ALLOWED)], "{notice}");
    }
}

/// Each line that ends a connection, and where it has the address.
#[test]
fn linux_ac_008_each_end_gives_its_address() {
    let notice = "User bob not allowed because shell /no/such/shell does not exist";
    for (end, address) in [
        (
            "Connection closed by invalid user bob 198.51.100.7 port 1 [preauth]",
            ip(TRUE),
        ),
        (
            "Connection reset by invalid user bob 198.51.100.7 port 1 [preauth]",
            ip(TRUE),
        ),
        (
            "Disconnected from invalid user bob 198.51.100.7 port 1 [preauth]",
            ip(TRUE),
        ),
        (
            "Disconnecting invalid user bob 198.51.100.7 port 1: Too many authentication \
             failures [preauth]",
            ip(TRUE),
        ),
        // Here the one who tries writes after the address.
        (
            "Disconnecting invalid user bob 198.51.100.7 port 1: Change of username or service \
             not allowed: (bob,ssh-connection) -> (x 192.0.2.9 port 2,ssh-connection) [preauth]",
            ip(TRUE),
        ),
        (
            "Connection closed by invalid user bobby 192.0.2.9 port 1 [preauth]",
            None,
        ),
        ("Connection closed by 198.51.100.7 port 1", None),
    ] {
        let mut bench = Bench::new();
        assert_eq!(bench.at(0, &line(notice)), []);
        let told = bench.at(1_000, &line(end));
        let expected = LinuxLogon {
            src_ip: address,
            ..ssh("bob", "1002", "-", NOT_ALLOWED)
        };
        assert_eq!(told, [expected], "{end}");
    }
}

/// A wrong password at an account that does not exist writes two lines.
#[test]
fn linux_ac_008_a_wrong_password_at_no_account_is_one() {
    let lines = [line(INVALID), line(FAILED_INVALID), line(LEFT_INVALID)];
    let (told, _) = told_by(&lines);
    assert_eq!(told, [absent("password")]);

    // Questions write a third, of PAM's.
    let (told, _) = told_by(&[
        line(INVALID),
        line("error: PAM: Authentication failure for illegal user dave from 198.51.100.7"),
        line(
            "Failed keyboard-interactive/pam for invalid user dave from 198.51.100.7 port 48548 \
             ssh2",
        ),
        line(LEFT_INVALID),
    ]);
    assert_eq!(told, [absent("keyboard-interactive/pam")]);

    // Every key that the client has is one notice, and the end is its event.
    let (told, _) = told_by(&[
        line(INVALID),
        line(
            "error: maximum authentication attempts exceeded for invalid user dave from \
             198.51.100.7 port 48548 ssh2 [preauth]",
        ),
        line(
            "Disconnecting invalid user dave 198.51.100.7 port 48548: Too many authentication \
             failures [preauth]",
        ),
    ]);
    assert_eq!(told, [absent("-")]);
}

/// Three passwords in one connection are three events, each at its own time.
#[test]
fn linux_ac_008_three_passwords_are_three() {
    let mut bench = Bench::new();
    let mut told = Vec::new();
    for ms in [0, 2_500, 5_100] {
        told.extend(bench.at(ms, &timed(ms, line(FAILED))));
    }
    told.extend(bench.at(7_200, &timed(7_200, line(LEFT))));
    told.extend(bench.wait(400_000));
    assert_eq!(
        told,
        [
            wrong("password"),
            later(2_500, wrong("password")),
            later(5_100, wrong("password")),
        ]
    );
}

/// A try is held until the next line of its process, or two seconds.
#[test]
fn linux_ac_008_a_try_is_held_for_two_seconds() {
    let mut bench = Bench::new();
    assert_eq!(bench.at(0, &line(FAILED)), []);
    let other = Entry::sshd(
        &NOBLE,
        PID + 1,
        "Connection closed by 198.51.100.7 port 41356",
    );
    assert_eq!(bench.at(500, &other), [], "another process's line");
    let users = line("anything").with("_UID", "1001");
    assert_eq!(bench.at(600, &users), [], "a user's line");
    assert_eq!(bench.wait(1_999), []);
    assert_eq!(bench.wait(2_000), [wrong("password")]);
    assert_eq!(bench.wait(400_000), []);

    let mut bench = Bench::new();
    assert_eq!(bench.at(0, &line(FAILED)), []);
    assert_eq!(bench.at(1, &line("anything else")), [wrong("password")]);

    // The two lines of one try are one, and it has the time of the first.
    let mut bench = Bench::new();
    assert_eq!(bench.at(0, &line(PAM)), []);
    assert_eq!(bench.at(1, &timed(1, line(FAILED_PAM))), []);
    assert_eq!(
        bench.at(300, &line(LEFT)),
        [wrong("keyboard-interactive/pam")]
    );
}

/// A notice is held until its connection ends, or 130 seconds.
#[test]
fn linux_ac_008_a_connection_whose_end_never_comes() {
    let mut bench = Bench::new();
    assert_eq!(bench.at(0, &line(INVALID)), []);
    assert_eq!(bench.wait(129_999), []);
    assert_eq!(bench.wait(130_000), [absent("-")]);
    assert_eq!(bench.at(131_000, &line(LEFT_INVALID)), []);
    assert_eq!(bench.wait(400_000), []);

    // It is dropped when there was a try, or when somebody got in.
    let mut bench = Bench::new();
    assert_eq!(bench.at(0, &line(INVALID)), []);
    assert_eq!(bench.at(60_000, &line(FAILED_INVALID)), []);
    assert_eq!(bench.wait(400_000), [absent("password")]);
    let (told, _) = told_by(&[line(INVALID), line(ACCEPTED_ALICE)]);
    assert_eq!(told, [ssh("alice", "1001", "password", ACCEPTED)]);

    // The first one counts.
    let (told, _) = told_by(&[
        line("User bob from 198.51.100.7 not allowed because listed in DenyUsers"),
        line(INVALID),
        line(LEFT_INVALID),
    ]);
    assert_eq!(told, [ssh("bob", "1002", "-", NOT_ALLOWED)]);
}

/// An end is told if its connection had neither a try nor a notice.
#[test]
fn linux_ac_008_an_end_by_itself() {
    // Whoever leaves without trying, and a refused key of an account that
    // exists.
    let (told, _) = told_by(&[line(LEFT)]);
    assert_eq!(told, [ssh("alice", "1001", "-", UNKNOWN)]);

    // Every key that the connection allows.
    let (told, _) = told_by(&[line(EXCEEDED), line(DISCONNECTING)]);
    assert_eq!(told, [ssh("alice", "1001", "-", WRONG)]);
    let (told, _) = told_by(&[line(EXCEEDED), line(LEFT)]);
    assert_eq!(told, [ssh("alice", "1001", "-", WRONG)], "one end");

    for before in [FAILED, PAM] {
        let mut bench = Bench::new();
        assert_eq!(bench.at(0, &line(before)), []);
        assert_eq!(bench.at(60_000, &line(LEFT)).len(), 1, "the try alone");
        assert_eq!(bench.wait(400_000), []);
    }

    // With no path it gives no event, and its connection ends all the same:
    // the next one of that process is another.
    let mut bench = Bench::new();
    assert_eq!(bench.at(0, &line(FAILED)), []);
    let end = line(LEFT).without("_EXE");
    assert_eq!(bench.at(1_000, &end), [wrong("password")]);
    assert_eq!(bench.at(1_001, &end), []);
    assert_eq!(
        bench.at(1_002, &line(LEFT)),
        [ssh("alice", "1001", "-", UNKNOWN)]
    );
    assert_eq!(bench.counts().not_theirs, 2);
}

/// Accepted is told at once, whatever came before it, and so is a use of
/// sudo.
#[test]
fn linux_ac_008_what_is_told_at_once() {
    let mut bench = Bench::new();
    assert_eq!(bench.at(0, &line(FAILED)), []);
    assert_eq!(
        bench.at(1_000, &line(ACCEPTED_ALICE)),
        [
            wrong("password"),
            ssh("alice", "1001", "password", ACCEPTED)
        ]
    );
    let opened = "pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1001)";
    assert_eq!(
        bench.at(1_001, &Entry::sudo(&NOBLE, 1001, 1048, opened)),
        [sudo("alice", "1001", "root", ACCEPTED)]
    );
    let refused = "pam_unix(sudo:auth): authentication failure; logname=alice uid=1001 user=alice";
    assert_eq!(
        bench.at(1_002, &Entry::sudo(&NOBLE, 1001, 1049, refused)),
        [sudo("alice", "1001", "-", WRONG)]
    );
}

/// The process of a session that ended gives its number to another: what is
/// known of a connection is forgotten 130 seconds after its last line.
#[test]
fn linux_ac_008_a_number_used_again() {
    for before in [ACCEPTED_ALICE, FAILED] {
        let mut bench = Bench::new();
        bench.at(0, &line(before));
        assert_eq!(
            bench.at(129_000, &line("anything else")).len(),
            usize::from(before == FAILED)
        );
        assert_eq!(
            bench.at(258_000, &line(INVALID)),
            [],
            "it is followed still"
        );
        assert_eq!(bench.at(258_001, &line(LEFT_INVALID)), []);

        let mut bench = Bench::new();
        bench.at(0, &line(before));
        bench.wait(130_000);
        assert_eq!(bench.at(130_001, &line(INVALID)), []);
        assert_eq!(bench.at(130_002, &line(LEFT_INVALID)), [absent("-")]);
    }
}

/// It is so too when nothing wakes the reader in between, as nothing does for
/// a connection that holds nothing: the line that uses the number again ends
/// the old one, and what that held is told.
#[test]
fn linux_ac_008_a_number_used_again_with_no_wake_in_between() {
    for (before, held) in [
        (ACCEPTED_ALICE, vec![]),
        (FAILED, vec![wrong("password")]),
        (EXCEEDED, vec![]),
        (INVALID, vec![absent("-")]),
    ] {
        let mut bench = Bench::new();
        bench.straight_at(0, &line(before));
        assert_eq!(bench.straight_at(130_000, &line(INVALID)), held, "{before}");
        assert_eq!(
            bench.straight_at(130_001, &line(LEFT_INVALID)),
            [absent("-")],
            "{before}"
        );

        let mut bench = Bench::new();
        bench.straight_at(0, &line(before));
        let mut told = held;
        told.push(ssh("alice", "1001", "-", UNKNOWN));
        assert_eq!(bench.straight_at(130_000, &line(LEFT)), told, "{before}");
    }

    // A moment before, it is the same connection still.
    let mut bench = Bench::new();
    bench.straight_at(0, &line(ACCEPTED_ALICE));
    assert_eq!(bench.straight_at(129_999, &line(INVALID)), []);
    assert_eq!(bench.straight_at(130_000, &line(LEFT_INVALID)), []);
}

/// At most 1,024 connections are followed, and the oldest is told to make
/// room.
#[test]
fn linux_ac_008_the_1025th() {
    let mut bench = Bench::new();
    for n in 0..1_024_u32 {
        let notice = format!("Invalid user dave from 203.0.113.{} port 1", n % 250);
        assert_eq!(bench.at(0, &Entry::sshd(&NOBLE, 10_000 + n, &notice)), []);
    }
    // One that leaves with nothing before it takes no room.
    assert_eq!(
        bench.at(0, &Entry::sshd(&NOBLE, 19_999, LEFT)),
        [ssh("alice", "1001", "-", UNKNOWN)]
    );
    let one_more = Entry::sshd(&NOBLE, 20_000, FAILED);
    let oldest = LinuxLogon {
        src_ip: ip("203.0.113.0"),
        ..absent("-")
    };
    assert_eq!(bench.at(1, &one_more), [oldest]);
    assert_eq!(
        bench.at(2, &Entry::sshd(&NOBLE, 10_001, FAILED_INVALID)),
        [],
        "the second is followed still"
    );
    let left = bench.wait(400_000);
    assert_eq!(left.len(), 1_024, "each once");
}

/// A refusal of sudo is told two seconds later, and one process may have
/// several.
#[test]
fn linux_ac_008_a_refusal_of_sudo_waits_two_seconds() {
    let refused = "   alice : user NOT in sudoers ; PWD=/home/alice ; USER=root ; COMMAND=/x";
    let told = sudo("alice", "1001", "root", NOT_ALLOWED);
    let mut bench = Bench::new();
    assert_eq!(bench.at(0, &Entry::sudo(&NOBLE, 1001, 1206, refused)), []);
    assert_eq!(
        bench.at(1_000, &Entry::sudo(&NOBLE, 1001, 1206, refused)),
        []
    );
    assert_eq!(bench.wait(1_999), []);
    assert_eq!(bench.wait(2_000), std::slice::from_ref(&told));
    assert_eq!(bench.wait(3_000), [told]);

    // A user can write them as fast as the journal takes them: 1,024 wait,
    // and one told before its time has no target, since the rest of its line
    // may be on its way.
    let mut bench = Bench::new();
    for n in 0..1_024 {
        assert_eq!(bench.at(0, &Entry::sudo(&NOBLE, 1001, n + 1, refused)), []);
    }
    assert_eq!(
        bench.at(1, &Entry::sudo(&NOBLE, 1001, 2_000, refused)),
        [sudo("alice", "1001", "-", NOT_ALLOWED)]
    );
    assert_eq!(bench.wait(2_001).len(), 1_024);
}

/// At a stop, what is held is told.
#[test]
fn linux_ac_008_a_stop() {
    let mut bench = Bench::new();
    let of = |pid: u32, message: &str| Entry::sshd(&NOBLE, pid, message);
    assert_eq!(bench.at(0, &of(1, FAILED)), []);
    assert_eq!(bench.at(0, &of(2, INVALID)), []);
    assert_eq!(bench.at(0, &of(3, ACCEPTED_ALICE)).len(), 1);
    let refused = "   alice : user NOT in sudoers ; PWD=/home/alice ; USER=root ; COMMAND=/x";
    let absent_target = "   alice : unknown user dave ; PWD=/home/alice ; USER=dave ;";
    assert_eq!(bench.at(0, &Entry::sudo(&NOBLE, 1001, 4, refused)), []);
    assert_eq!(
        bench.at(0, &Entry::sudo(&NOBLE, 1001, 5, absent_target)),
        []
    );
    assert_eq!(
        bench.reader.stop(),
        [
            wrong("password"),
            absent("-"),
            sudo("alice", "1001", "-", NOT_ALLOWED),
            sudo("alice", "1001", "<withheld>", UNKNOWN),
        ]
    );
    assert_eq!(bench.reader.stop(), []);
    assert_eq!(bench.reader.next_due(), None);
}
