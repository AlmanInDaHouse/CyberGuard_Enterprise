//! linux_ac_006 (each form, and whose it is): each row of SPEC-043 §Data
//! contracts §5 gives exactly its event, lines that are not events give
//! none, and each line counts only where §4 says.

use super::*;

/// A line of the table and the event that it gives.
pub struct Row {
    pub form: &'static str,
    pub message: String,
    pub event: LinuxLogon,
}

fn row(form: &'static str, message: impl Into<String>, event: LinuxLogon) -> Row {
    Row {
        form,
        message: message.into(),
        event,
    }
}

/// An event whose line has no address.
fn nowhere(logon: LinuxLogon) -> LinuxLogon {
    LinuxLogon {
        src_ip: None,
        ..logon
    }
}

/// S1 to S9.
pub fn rows_of_ssh() -> Vec<Row> {
    let key = "SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg";
    vec![
        row(
            "S1, a key",
            format!(
                "Accepted publickey for alice from 198.51.100.7 port 41606 ssh2: ED25519 {key}"
            ),
            ssh("alice", "1001", "publickey", ACCEPTED),
        ),
        row(
            "S1, a password",
            "Accepted password for alice from 198.51.100.7 port 41612 ssh2",
            ssh("alice", "1001", "password", ACCEPTED),
        ),
        row(
            "S1, questions",
            "Accepted keyboard-interactive/pam for alice from 198.51.100.7 port 51532 ssh2",
            ssh("alice", "1001", "keyboard-interactive/pam", ACCEPTED),
        ),
        row(
            "S1, a certificate",
            format!(
                "Accepted publickey for alice from 198.51.100.7 port 44120 ssh2: ED25519-CERT \
                 {key} ID work (serial 0) CA ED25519 {key}"
            ),
            ssh("alice", "1001", "publickey", ACCEPTED),
        ),
        row(
            "S2, an account that exists",
            "Failed password for alice from 198.51.100.7 port 41624 ssh2",
            ssh("alice", "1001", "password", WRONG),
        ),
        row(
            "S2, root",
            "Failed password for root from 198.51.100.7 port 49704 ssh2",
            ssh("root", "0", "password", WRONG),
        ),
        row(
            "S2, no such account",
            "Failed password for invalid user dave from 198.51.100.7 port 48548 ssh2",
            ssh("<withheld>", "-", "password", NO_SUCH_ACCOUNT),
        ),
        row(
            "S2, an account that the configuration keeps out",
            "Failed password for invalid user bob from 198.51.100.7 port 44132 ssh2",
            ssh("bob", "1002", "password", NOT_ALLOWED),
        ),
        row(
            "S2, a key, at the level VERBOSE",
            format!("Failed publickey for alice from 198.51.100.7 port 35610 ssh2: ED25519 {key}"),
            ssh("alice", "1001", "publickey", WRONG),
        ),
        row(
            "S2, questions",
            "Failed keyboard-interactive/pam for alice from 198.51.100.7 port 51864 ssh2",
            ssh("alice", "1001", "keyboard-interactive/pam", WRONG),
        ),
        row(
            "S3",
            "error: PAM: Authentication failure for alice from 198.51.100.7",
            ssh("alice", "1001", "keyboard-interactive/pam", WRONG),
        ),
        row(
            "S9",
            "error: PAM: User account has expired for carol from 198.51.100.7",
            ssh("carol", "1003", "keyboard-interactive/pam", NOT_ALLOWED),
        ),
        row(
            "S4",
            "Invalid user dave from 198.51.100.7 port 49690",
            ssh("<withheld>", "-", "-", NO_SUCH_ACCOUNT),
        ),
        row(
            "S5, with an address",
            "User bob from 198.51.100.7 not allowed because listed in DenyUsers",
            ssh("bob", "1002", "-", NOT_ALLOWED),
        ),
        row(
            "S5, without",
            "User bob not allowed because shell /no/such/shell does not exist",
            nowhere(ssh("bob", "1002", "-", NOT_ALLOWED)),
        ),
        row(
            "S5, a locked account",
            "User root not allowed because account is locked",
            nowhere(ssh("root", "0", "-", NOT_ALLOWED)),
        ),
        row(
            "S6",
            "fatal: Access denied for user carol by PAM account configuration [preauth]",
            nowhere(ssh("carol", "1003", "-", NOT_ALLOWED)),
        ),
        row(
            "S7",
            "error: maximum authentication attempts exceeded for alice from 198.51.100.7 \
             port 54764 ssh2 [preauth]",
            ssh("alice", "1001", "-", WRONG),
        ),
        row(
            "S8, closed",
            "Connection closed by authenticating user alice 198.51.100.7 port 48534 [preauth]",
            ssh("alice", "1001", "-", UNKNOWN),
        ),
        // The two below were not captured: they are the table's own words.
        row(
            "S8, reset",
            "Connection reset by authenticating user root 198.51.100.7 port 48536 [preauth]",
            ssh("root", "0", "-", UNKNOWN),
        ),
        row(
            "S8, disconnected",
            "Disconnected from authenticating user root 198.51.100.7 port 48538 [preauth]",
            ssh("root", "0", "-", UNKNOWN),
        ),
    ]
}

/// U1, which needs its path.
pub fn rows_of_a_session() -> Vec<Row> {
    vec![
        row(
            "U1",
            "pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1001)",
            sudo("alice", "1001", "root", ACCEPTED),
        ),
        row(
            "U1, another account",
            "pam_unix(sudo:session): session opened for user bob(uid=1002) by alice(uid=1001)",
            sudo("alice", "1001", "bob", ACCEPTED),
        ),
        row(
            "U1, sudo -i",
            "pam_unix(sudo-i:session): session opened for user root(uid=0) by alice(uid=1001)",
            sudo("alice", "1001", "root", ACCEPTED),
        ),
        row(
            "U1, with no name for who uses it",
            "pam_unix(sudo:session): session opened for user root(uid=0) by (uid=1001)",
            sudo("alice", "1001", "root", ACCEPTED),
        ),
    ]
}

/// U2 and U3, the refusals of sudo.
pub fn rows_of_a_refusal() -> Vec<Row> {
    vec![
        row(
            "U2",
            "pam_unix(sudo:auth): authentication failure; logname=alice uid=1001 euid=0 \
             tty=/dev/pts/0 ruser=alice rhost=  user=alice",
            sudo("alice", "1001", "-", WRONG),
        ),
        row(
            "U2, sudo -i",
            "pam_unix(sudo-i:auth): authentication failure; logname=alice uid=1001 euid=0 \
             tty=/dev/pts/0 ruser=alice rhost=  user=alice",
            sudo("alice", "1001", "-", WRONG),
        ),
        row(
            "U3, not in the rules",
            "   alice : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/alice ; USER=root ; \
             COMMAND=/usr/bin/true",
            sudo("alice", "1001", "root", NOT_ALLOWED),
        ),
        // Not captured: the table's own words.
        row(
            "U3, not on this host",
            "   alice : user NOT authorized on host ; TTY=pts/0 ; PWD=/home/alice ; \
             USER=root ; COMMAND=/usr/bin/true",
            sudo("alice", "1001", "root", NOT_ALLOWED),
        ),
        row(
            "U3, a command that the rules do not give",
            "   alice : command not allowed ; TTY=pts/0 ; PWD=/home/alice ; USER=bob ; \
             COMMAND=/usr/bin/true",
            sudo("alice", "1001", "bob", NOT_ALLOWED),
        ),
        row(
            "U3, no such target",
            "   alice : unknown user dave ; TTY=pts/0 ; PWD=/home/alice ; USER=dave ;",
            sudo("alice", "1001", "<withheld>", UNKNOWN),
        ),
        row(
            "U3, no such target, by number",
            "   alice : unknown user #4321 ; TTY=pts/0 ; PWD=/home/alice ; USER=#4321 ; \
             COMMAND=/usr/bin/true",
            sudo("alice", "1001", "<withheld>", UNKNOWN),
        ),
        row(
            "U3, a password is needed",
            "   alice : a password is required ; PWD=/home/alice ; USER=root ; \
             COMMAND=/usr/bin/true",
            sudo("alice", "1001", "root", UNKNOWN),
        ),
        // Not captured: any other reason.
        row(
            "U3, another reason",
            "   alice : sorry, you must have a tty to run sudo ; PWD=/home/alice ; \
             USER=root ; COMMAND=/usr/bin/true",
            sudo("alice", "1001", "root", UNKNOWN),
        ),
    ]
}

const PID: u32 = 1525;

/// Only the line's author failed.
fn only_not_theirs(counts: Counts) -> bool {
    counts
        == Counts {
            not_theirs: 1,
            ..Counts::default()
        }
}

#[test]
fn linux_ac_006_each_row_gives_exactly_its_event() {
    for system in SYSTEMS {
        for row in rows_of_ssh() {
            let (told, counts) = told_by(&[Entry::sshd(system, PID, &row.message)]);
            assert_eq!(told, [row.event], "{} on {}", row.form, system.sshd);
            assert_eq!(counts, Counts::default(), "{}", row.form);
        }
        for row in rows_of_a_session() {
            for path in [system.sudo, SUDO_RS] {
                let line = Entry::new(path, "sudo", 1001, PID, row.message.as_str());
                let (told, counts) = told_by(&[line]);
                let event = std::slice::from_ref(&row.event);
                assert_eq!(told, event, "{} of {path}", row.form);
                assert_eq!(
                    counts,
                    Counts {
                        sudo_sessions: 1,
                        ..Counts::default()
                    },
                    "{}",
                    row.form
                );
            }
        }
        for row in rows_of_a_refusal() {
            let (told, counts) = told_by(&[Entry::sudo(system, 1001, PID, &row.message)]);
            assert_eq!(told, [row.event], "{} on {}", row.form, system.sudo);
            assert_eq!(counts, Counts::default(), "{}", row.form);
        }
    }
}

/// §4, SSH: root, and the distribution's path. A server that a user starts
/// writes with its true path and with the user's number.
#[test]
fn linux_ac_006_a_line_of_ssh_counts_by_root_and_its_path() {
    for system in SYSTEMS {
        for row in rows_of_ssh() {
            let line = Entry::sshd(system, PID, &row.message);
            let others = [
                ("another user", line.clone().with("_UID", "1002")),
                (
                    "another path",
                    line.clone().with("_EXE", "/usr/bin/python3.12"),
                ),
                (
                    "the path of sudo",
                    line.clone().with("_EXE", "/usr/bin/sudo"),
                ),
                ("no path", line.clone().without("_EXE")),
                ("nobody's number", line.clone().without("_UID")),
            ];
            for (who, line) in others {
                let (told, counts) = told_by(&[line]);
                assert_eq!(told, [], "{} by {who}", row.form);
                if who != "the path of sudo" {
                    assert!(only_not_theirs(counts), "{} by {who}: {counts:?}", row.form);
                }
            }
            // The name that a line gives itself proves nothing, nor takes away.
            let named = line.with("SYSLOG_IDENTIFIER", "something-else");
            let (told, _) = told_by(&[named]);
            assert_eq!(told, [row.event], "{} under another name", row.form);
        }
    }
}

/// §4, sudo: the distribution's path, and for a refusal also none. The
/// person is the one that the kernel gave, whatever the text says.
#[test]
fn linux_ac_006_a_line_of_sudo_counts_by_its_path_and_a_refusal_with_none() {
    for system in SYSTEMS {
        for (rows, refusal) in [(rows_of_a_session(), false), (rows_of_a_refusal(), true)] {
            for row in rows {
                let line = Entry::sudo(system, 1001, PID, &row.message);

                let (told, _) = told_by(&[line.clone().with("_UID", "1003")]);
                let of_carol = LinuxLogon {
                    user_name: "carol".to_string(),
                    user_uid: "1003".to_string(),
                    ..row.event.clone()
                };
                assert_eq!(told, [of_carol], "{} by another user", row.form);

                for path in ["/usr/bin/python3.12", "/usr/sbin/sshd"] {
                    let (told, counts) = told_by(&[line.clone().with("_EXE", path)]);
                    assert_eq!(told, [], "{} of {path}", row.form);
                    assert!(only_not_theirs(counts), "{} of {path}", row.form);
                }

                let no_path = line.without("_EXE");
                let (told, counts) = told_by_one(&no_path);
                if refusal {
                    assert_eq!(told, [row.event], "{} with no path", row.form);
                    assert_eq!(counts, Counts::default(), "{}", row.form);
                } else {
                    assert_eq!(told, [], "{} with no path", row.form);
                    assert!(only_not_theirs(counts), "{} with no path", row.form);
                }

                let not_named = no_path.with("SYSLOG_IDENTIFIER", "something-else");
                let (told, counts) = told_by(&[not_named]);
                assert_eq!(told, [], "{} with no path and no name", row.form);
                assert!(only_not_theirs(counts), "{}", row.form);
            }
        }
    }
}

/// Lines that pass §4 and are not events: none is told and none is counted,
/// but for sudo's own accepted ones. An event after them is still told.
#[test]
fn linux_ac_006_other_lines_give_nothing() {
    let of_ssh = [
        "pam_unix(sshd:session): session opened for user alice(uid=1001) by alice(uid=0)",
        "pam_unix(sshd:session): session closed for user alice",
        "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= \
         rhost=198.51.100.7  user=alice",
        "pam_unix(sshd:auth): check pass; user unknown",
        "Postponed publickey for alice from 198.51.100.7 port 42560 ssh2 [preauth]",
        "Postponed keyboard-interactive for invalid user dave from 198.51.100.7 port 51554 \
         ssh2 [preauth]",
        "error: PAM: Authentication failure for illegal user dave from 198.51.100.7",
        "Connection closed by invalid user dave 198.51.100.7 port 48548 [preauth]",
        "Connection closed by 198.51.100.7 port 41356",
        "Connection from 198.51.100.7 port 35610 on 203.0.113.5 port 22 rdomain \"\"",
        "Disconnecting invalid user dave 198.51.100.7 port 54766: Too many authentication \
         failures [preauth]",
        "PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= \
         rhost=198.51.100.7  user=alice",
        "PAM service(sshd) ignoring max retries; 6 > 3",
        "Server listening on 0.0.0.0 port 22.",
        "Received signal 15; terminating.",
        "syslogin_perform_logout: logout() returned an error",
        // Not captured: PAM's other lines and a method that SPEC-043 leaves
        // out, and two lines of the level VERBOSE that begin as one of the
        // table.
        "error: PAM: User account has expired for illegal user dave from 198.51.100.7",
        // Captured: S4 has told that connection (Amendment 2027-01-01, item
        // 4). Whole or not, it gives nothing and is not counted.
        "error: maximum authentication attempts exceeded for invalid user dave from \
         198.51.100.7 port 54766 ssh2 [preauth]",
        "error: maximum authentication attempts exceeded for invalid user dave from 198.51",
        "error: PAM: pam_open_session(): Permission denied",
        "Failed none for invalid user dave from 198.51.100.7 port 48548 ssh2",
        "Accepted key ED25519 SHA256:abc found at /home/alice/.ssh/authorized_keys:1",
        "User child is on pid 1589",
    ];
    for system in SYSTEMS {
        for message in of_ssh {
            let mut bench = Bench::new();
            let told = bench.all(&[
                Entry::sshd(system, PID, message),
                Entry::sshd(
                    system,
                    PID + 1,
                    "Accepted password for alice from 198.51.100.7 port 41612 ssh2",
                ),
            ]);
            assert_eq!(
                told,
                [ssh("alice", "1001", "password", ACCEPTED)],
                "{message}"
            );
            assert_eq!(bench.counts(), Counts::default(), "{message}");
        }
    }

    let of_sudo = [
        ("pam_unix(sudo:session): session closed for user root", 0),
        ("pam_unix(sudo:auth): conversation failed", 0),
        (
            "pam_unix(sudo:auth): auth could not identify password for [alice]",
            0,
        ),
        // Not captured: another of PAM's modules, with sudo's marks in it.
        ("pam_other(sudo:auth): alice : no answer ; try again", 0),
        (
            "   alice : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/alice ; \
             USER=root ; COMMAND=/usr/bin/true",
            0,
        ),
        (
            "   alice : 1 incorrect password attempt ; TTY=pts/0 ; PWD=/home/alice ; \
             USER=root ; COMMAND=/usr/bin/true",
            0,
        ),
        ("   alice : (command continued) aaaaaaaaaaaa", 0),
        ("[...] aaaaaaaaaaaaaaaaaaaaaaaaaa [...]", 0),
        (
            "   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/true",
            1,
        ),
        (
            "   alice : PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/true",
            1,
        ),
        ("   alice : TTY=pts/0 ;", 1),
        (
            "alice : TTY=/dev/pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/true",
            1,
        ),
        (
            "alice :  PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/true",
            1,
        ),
    ];
    for path in [NOBLE.sudo, RESOLUTE.sudo, SUDO_RS] {
        for (message, accepted) in of_sudo {
            let mut bench = Bench::new();
            let told = bench.all(&[
                Entry::new(path, "sudo", 1001, PID, message),
                Entry::new(
                    path,
                    "sudo",
                    1001,
                    PID + 1,
                    "pam_unix(sudo:session): session opened for user root(uid=0) by \
                     alice(uid=1001)",
                ),
            ]);
            assert_eq!(told, [sudo("alice", "1001", "root", ACCEPTED)], "{message}");
            assert_eq!(
                bench.counts(),
                Counts {
                    sudo_accepted: accepted,
                    sudo_sessions: 1,
                    ..Counts::default()
                },
                "{message}"
            );
        }
    }
}

/// An account may have a name that begins as those of PAM's modules, and
/// classic sudo writes no space before one of eight letters or more. What a
/// module writes is passed over, whatever it says.
#[test]
fn linux_ac_006_an_account_called_as_a_module_of_pams() {
    let mut bench = Bench::new();
    let accounts = format!("{PASSWD}pam_jones:x:1004:1004::/home/pam_jones:/bin/bash\n");
    std::fs::write(&bench.passwd, accounts).expect("the accounts");
    for path in [NOBLE.sudo, RESOLUTE.sudo] {
        let before = bench.counts();
        let told = bench.all(&[
            "pam_jones : user NOT in sudoers ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/true",
            "pam_jones : command not allowed ; PWD=/tmp/pam_x(y ; USER=bob ; COMMAND=/bin/true",
            "pam_jones : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/true",
            "pam_unix(sudo:session): session opened for user root(uid=0) by pam_jones(uid=1004)",
            "pam_krb5(sudo:auth): pam_jones : user NOT in sudoers ; PWD=/ ; USER=root ; \
             COMMAND=/usr/bin/true",
            "pam_krb5(sudo:auth): pam_jones : TTY=pts/0 ; PWD=/tmp ; USER=root ;",
        ]
        .map(|message| Entry::new(path, "sudo", 1004, PID, message)));
        assert_eq!(
            told,
            [
                sudo("pam_jones", "1004", "root", ACCEPTED),
                sudo("pam_jones", "1004", "root", NOT_ALLOWED),
                sudo("pam_jones", "1004", "bob", NOT_ALLOWED),
            ]
        );
        assert_eq!(
            bench.counts(),
            Counts {
                sudo_accepted: before.sudo_accepted + 1,
                sudo_sessions: before.sudo_sessions + 1,
                ..before
            }
        );
    }
}

/// A line that begins as a form of the table and does not match it whole is
/// counted as not read: that is how an update that changes a line is seen.
#[test]
fn linux_ac_006_a_broken_form_is_counted_as_not_read() {
    let of_ssh = [
        "Accepted publickey for alice from 198.51.100.7 port 41606",
        "Accepted publickey for alice from 198.51.100.7 port 416060 ssh2",
        "Accepted publickey for alice from 198.51.100 port 41606 ssh2",
        "Accepted PublicKey for alice from 198.51.100.7 port 41606 ssh2",
        "Failed password for alice at 198.51.100.7 port 41624 ssh2",
        "Failed password for alice from 198.51.100.7 port 41624 ssh3",
        "Failed password for alice from 198.51.100.7 port 41624 ssh2 and more",
        "error: PAM: Authentication failure for alice",
        "error: PAM: User account has expired for alice",
        "error: PAM: User account has expired for alice from a.host.example",
        "error: PAM: Permission denied for alice from 198.51.100.7",
        "error: PAM: User not known to the underlying authentication module for illegal user \
         dave from 198.51.100.7",
        "error: PAM: Authentication failure for alice from 198.51.100.7 port 41624",
        "Invalid user dave from 198.51.100.7",
        "Invalid user dave from 198.51.100.7 port 41624 ssh2",
        "User bob from 198.51.100.7 not allowed: listed in DenyUsers",
        "User bob from a.host.example not allowed because listed in DenyUsers",
        // The name of an account that exists has no address in it.
        "User bob from x from 192.0.2.9 not allowed because listed in DenyUsers",
        "error: PAM: Authentication failure for alice from x from 192.0.2.9",
        "error: PAM: User account has expired for alice from x from 192.0.2.9",
        "error: maximum authentication attempts exceeded for alice from 198.51.100.7 port 1 \
         ssh2 from 192.0.2.9 port 1 ssh2 [preauth]",
        "Failed publickey for alice from 198.51.100.7 port 1 ssh2 from 192.0.2.9 port 1 ssh2",
        // Nor has any name by a key. No version that was read writes this one.
        "Failed publickey for invalid user dave from 198.51.100.7 port 1 ssh2 from 192.0.2.9 port 1 ssh2",
        "fatal: Access denied for user carol by PAM account configuration",
        "error: maximum authentication attempts exceeded for alice from 198.51.100.7 \
         port 54764 ssh2",
        "Connection closed by authenticating user alice 198.51.100.7 port 48534",
        "Connection reset by authenticating user alice 198.51.100.7 [preauth]",
        "Disconnected from authenticating user alice [preauth]",
    ];
    let not_read = Counts {
        not_read: 1,
        ..Counts::default()
    };
    for message in of_ssh {
        let line = Entry::sshd(&NOBLE, PID, message);
        assert_eq!(told_by_one(&line), (vec![], not_read), "{message}");
        // One that fails §4 is counted there, and once.
        let (told, counts) = told_by(&[line.without("_EXE")]);
        assert_eq!(told, [], "{message}");
        assert!(only_not_theirs(counts), "{message}: {counts:?}");
    }
    let of_sudo = [
        "pam_unix(sudo:session): session opened for user root by alice(uid=1001)",
        "pam_unix(sudo:session): session opened for user root(uid=zero) by alice(uid=1001)",
        "pam_unix(sudo:auth): authentication failure, logname=alice",
        "   alice : user NOT in sudoers",
    ];
    for message in of_sudo {
        let (told, counts) = told_by(&[Entry::sudo(&NOBLE, 1001, PID, message)]);
        assert_eq!((told, counts), (vec![], not_read), "{message}");
    }
}

/// The two lines of every session that OpenSSH writes when it is no longer
/// root have a count of their own, with its path or with none and its name:
/// of the 480 captured, 200 had none. Everything else that fails §4 stays in
/// the other one.
#[test]
fn linux_ac_006_the_end_of_a_session_has_its_own_count() {
    let ends = Counts {
        session_ends: 1,
        ..Counts::default()
    };
    for system in SYSTEMS {
        for message in [
            "Received disconnect from 198.51.100.7 port 41606:11: disconnected by user",
            "Disconnected from user alice 198.51.100.7 port 41606",
        ] {
            let of_root = Entry::sshd(system, PID, message);
            assert_eq!(told_by_one(&of_root), (vec![], Counts::default()));
            let line = of_root.with("_UID", "1001");
            assert_eq!(told_by_one(&line), (vec![], ends), "{message}");
            let named = line.clone().with("SYSLOG_IDENTIFIER", "something-else");
            assert_eq!(told_by_one(&named), (vec![], ends), "{message}");
            let no_path = line.clone().without("_EXE");
            assert_eq!(told_by_one(&no_path), (vec![], ends), "{message}");

            for other in [
                named.without("_EXE"),
                no_path.clone().with("SYSLOG_IDENTIFIER", "sudo"),
                no_path.without("_UID"),
                line.clone().with("_EXE", "/usr/bin/python3.12"),
                line.clone().with("_EXE", Value::Null),
                line.clone().without("_UID"),
            ] {
                let (told, counts) = told_by_one(&other);
                assert_eq!(told, [], "{message}");
                assert!(only_not_theirs(counts), "{message}: {counts:?}");
            }
        }
        for message in [
            "Connection closed by 198.51.100.7 port 41606",
            "Disconnected from authenticating user alice 198.51.100.7 port 41606 [preauth]",
            "Accepted password for root from 192.0.2.9 port 1 ssh2",
            "x Received disconnect from 198.51.100.7 port 41606:11: disconnected by user",
        ] {
            let line = Entry::sshd(system, PID, message).with("_UID", "1001");
            for line in [line.clone(), line.without("_EXE")] {
                let (told, counts) = told_by_one(&line);
                assert_eq!(told, [], "{message}");
                assert!(only_not_theirs(counts), "{message}: {counts:?}");
            }
        }
    }
}

/// §3: the time is the writer's, or the journal's own when the line has
/// none.
#[test]
fn linux_ac_006_the_time_is_the_lines() {
    let line = Entry::sshd(
        &NOBLE,
        PID,
        "Accepted password for alice from 198.51.100.7 port 41612 ssh2",
    )
    .with("_SOURCE_REALTIME_TIMESTAMP", "1798747000123999")
    .with("__REALTIME_TIMESTAMP", "1798747000456001");
    let times =
        |line: Entry| -> Vec<i64> { told_by(&[line]).0.iter().map(|e| e.time_unix_ms).collect() };
    assert_eq!(times(line.clone()), [1_798_747_000_123]);
    assert_eq!(
        times(line.without("_SOURCE_REALTIME_TIMESTAMP")),
        [1_798_747_000_456]
    );
}

/// An address as the server of events takes it: without the zone of a local
/// one, and an IPv4 one that comes inside IPv6 as itself.
#[test]
fn linux_ac_006_an_address_in_each_of_its_shapes() {
    for (written, read) in [
        ("2001:db8::7", "2001:db8::7"),
        ("::1", "::1"),
        ("fe80::1%eth0", "fe80::1"),
        ("::ffff:198.51.100.7", "198.51.100.7"),
    ] {
        let (told, _) = told_by(&[Entry::sshd(
            &NOBLE,
            PID,
            &format!("Invalid user dave from {written} port 57426"),
        )]);
        let addresses: Vec<_> = told.iter().map(|e| e.src_ip).collect();
        assert_eq!(addresses, [ip(read)], "{written}");
    }
}
