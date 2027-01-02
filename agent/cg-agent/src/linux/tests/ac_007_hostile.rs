//! linux_ac_007 (hostile lines): none gives a name or an address that is not
//! true, and none stops the reader.

use super::ac_006_forms::{rows_of_a_refusal, rows_of_a_session, rows_of_ssh};
use super::*;

const KEY: &str = "SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg";

/// What OpenSSH writes of a password at an account that does not exist.
fn a_password_at(system: &System, pid: u32, name: &str) -> Vec<Entry> {
    [
        format!("Invalid user {name} from {TRUE} port 41360"),
        "pam_unix(sshd:auth): check pass; user unknown".to_string(),
        format!(
            "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh \
             ruser= rhost={TRUE}"
        ),
        format!("Failed password for invalid user {name} from {TRUE} port 41360 ssh2"),
        format!("Connection closed by invalid user {name} {TRUE} port 41360 [preauth]"),
    ]
    .iter()
    .map(|message| Entry::sshd(system, pid, message))
    .collect()
}

#[test]
fn linux_ac_007_a_name_that_holds_an_address_or_a_form() {
    for system in SYSTEMS {
        for name in [
            "x from 192.0.2.9 port 1 ssh2",
            "x from 192.0.2.9 port 1",
            "x from 192.0.2.9 port 1 ssh2: ED25519 SHA256:abc",
            "invalid user root",
            "invalid user root from 192.0.2.9 port 1 ssh2",
            "root from 192.0.2.9 port 1 ssh2",
            "x from",
            "from 192.0.2.9",
            "",
            " ",
            r"x\377\303\251",
        ] {
            let (told, counts) = told_by(&a_password_at(system, 1840, name));
            assert_eq!(
                told,
                [ssh("<withheld>", "-", "password", NO_SUCH_ACCOUNT)],
                "{name:?}"
            );
            assert_eq!(counts, Counts::default(), "{name:?}");

            // By questions, whose line ends with the address too.
            let failed = format!(
                "Failed keyboard-interactive/pam for invalid user {name} from {TRUE} port 41360 ssh2"
            );
            let (told, counts) = told_by(&[Entry::sshd(system, 1840, &failed)]);
            assert_eq!(
                told,
                [ssh(
                    "<withheld>",
                    "-",
                    "keyboard-interactive/pam",
                    NO_SUCH_ACCOUNT
                )],
                "{name:?}"
            );
            assert_eq!(counts, Counts::default(), "{name:?}");

            // With a key there is no *Failed*: the notice is the event.
            let lines = a_password_at(system, 1840, name);
            let (told, _) = told_by(&[lines[0].clone(), lines[4].clone()]);
            assert_eq!(
                told,
                [ssh("<withheld>", "-", "-", NO_SUCH_ACCOUNT)],
                "{name:?}"
            );
        }
    }
}

/// The text after `ID` is of whoever signed the certificate.
#[test]
fn linux_ac_007_a_certificate_whose_text_imitates_an_address() {
    let id = "x from 192.0.2.9 port 1 ssh2";
    let tail = format!("ED25519-CERT {KEY} ID {id} (serial 0) CA ED25519 {KEY}");
    for system in SYSTEMS {
        let accepted = format!("Accepted publickey for alice from {TRUE} port 44120 ssh2: {tail}");
        let (told, _) = told_by(&[Entry::sshd(system, 1900, &accepted)]);
        assert_eq!(told, [ssh("alice", "1001", "publickey", ACCEPTED)]);

        // Refused: no form has that text, so the line is not read, and the
        // end of the connection tells the refusal.
        let refused = format!("Failed publickey for alice from {TRUE} port 44120 ssh2: {tail}");
        let end =
            format!("Connection closed by authenticating user alice {TRUE} port 44120 [preauth]");
        let (told, counts) = told_by(&[
            Entry::sshd(system, 1900, &refused),
            Entry::sshd(system, 1900, &end),
        ]);
        assert_eq!(told, [ssh("alice", "1001", "-", UNKNOWN)]);
        assert_eq!(counts.not_read, 1);
    }
}

/// An acceptance has its address at the first ` from `, or none that is read.
/// OpenSSH writes UNKNOWN when it cannot tell who is at the other end, and then
/// the certificate's text gives neither an address nor a name.
#[test]
fn linux_ac_007_an_acceptance_from_an_address_that_is_not_known() {
    for id in [
        "x from 192.0.2.9 port 1 ssh2",
        "x from 192.0.2.9 port 1 ssh2: ED25519 y",
        "x",
    ] {
        for system in SYSTEMS {
            let line = format!(
                "Accepted publickey for alice from UNKNOWN port 65535 ssh2: ED25519-CERT {KEY} \
                 ID {id} (serial 0) CA ED25519 {KEY}"
            );
            let (told, counts) = told_by(&[Entry::sshd(system, 1900, &line)]);
            assert_eq!((told, counts.not_read), (vec![], 1), "{line}");
        }
    }
}

/// OpenSSH cuts what it gives the journal at 500 bytes (`log.c`, 9.6 and
/// 10.2), so that whoever makes a long enough certificate chooses how the line
/// of its refusal ends. It is written at the level VERBOSE and, after half of
/// the tries that a connection allows, at the default one too.
#[test]
fn linux_ac_007_a_certificate_so_long_that_its_line_is_cut_where_it_wants() {
    let false_end = "from 192.0.2.9 port 1 ssh2";
    let false_v6 =
        "from fe80::1%aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa port 1 ssh2";
    for method in ["publickey", "hostbased"] {
        for id in [
            // The cut falls right after the address, and the filling is before.
            cut_at_the_end(method, &format!(" {false_end}")),
            cut_at_the_end(method, &format!(" {false_v6}")),
            cut_at_the_end(method, &format!(" {false_end}: ED25519 {KEY}")),
            // Or the filling is what looks like a fingerprint.
            format!("x {false_end}: ED25519 {}", "A".repeat(600)),
        ] {
            let line = refused_certificate(method, &id);
            assert_eq!(line.len(), 500);
            let (told, counts) = told_by(&[
                Entry::sshd(&NOBLE, 1900, &line),
                Entry::sshd(
                    &NOBLE,
                    1900,
                    &format!(
                        "Connection closed by authenticating user alice {TRUE} port 44120 [preauth]"
                    ),
                ),
            ]);
            assert_eq!(told, [ssh("alice", "1001", "-", UNKNOWN)], "{line}");
            assert_eq!(counts.not_read, 1, "{line}");
        }
    }
}

/// What OpenSSH writes when it refuses a certificate of alice's with this
/// text: no more than 500 bytes.
fn refused_certificate(method: &str, id: &str) -> String {
    let mut line = format!(
        "Failed {method} for alice from {TRUE} port 44120 ssh2: ED25519-CERT {KEY} ID {id} \
         (serial 0) CA ED25519 {KEY}"
    );
    line.truncate(500);
    line
}

/// A text of a certificate's that is cut right after `end`.
fn cut_at_the_end(method: &str, end: &str) -> String {
    let before = refused_certificate(method, "")
        .find(" ID ")
        .expect("a text")
        + 4;
    format!("{}{end}", "x".repeat(500 - before - end.len()))
}

/// The line of the tries that a connection spent is escaped twice, so a name
/// takes more of it, and one cut right after an address of its own would say
/// that address. Neither 9.6 nor 10.2 can write it so: a name is a hundred
/// bytes there, and they do not reach the cut with an address at their end. It
/// gives nothing all the same, whether or not S4 told that connection.
#[test]
fn linux_ac_007_a_name_that_fills_the_line_of_spent_tries() {
    for address in [
        "fe80::1",
        "192.0.2.9",
        "2001:db8::9",
        "2001:db8:1111:2222:3333:4444:5555:6666",
    ] {
        let start = "error: maximum authentication attempts exceeded for invalid user ";
        let end = format!(" from {address} port 1 ssh2 [preauth]");
        let name = "x".repeat(500 - start.len() - end.len());
        let line = format!("{start}{name}{end}");
        assert_eq!(line.len(), 500);
        let spent = Entry::sshd(&NOBLE, 892, &line);
        assert_eq!(
            told_by_one(&spent),
            (vec![], Counts::default()),
            "{address}"
        );

        let notice = format!("Invalid user x from {TRUE} port 54766");
        let gone = format!(
            "Disconnecting invalid user x {TRUE} port 54766: Too many authentication failures \
             [preauth]"
        );
        let (told, counts) = told_by(&[
            Entry::sshd(&NOBLE, 892, &notice).without("_EXE"),
            spent.clone(),
            Entry::sshd(&NOBLE, 892, &gone),
        ]);
        assert_eq!((told, counts.not_theirs), (vec![], 1), "{address}");
        let (told, _) = told_by(&[
            Entry::sshd(&NOBLE, 892, &notice),
            spent,
            Entry::sshd(&NOBLE, 892, &gone),
        ]);
        assert_eq!(told, [ssh("<withheld>", "-", "-", NO_SUCH_ACCOUNT)]);
    }
}

/// A computer's key: its line ends with a user and a host that the client
/// writes.
#[test]
fn linux_ac_007_a_client_that_writes_an_address_as_its_user() {
    let start = format!(
        "Failed hostbased for alice from {TRUE} port 44120 ssh2: ED25519 {KEY}, client user \""
    );
    let false_end = " from 192.0.2.9 port 1 ssh2";
    let fill = "x".repeat(500 - start.len() - false_end.len());
    for line in [
        format!("{start}{fill}{false_end}"),
        format!("{start}x{false_end}\", client host \"y\""),
        format!("{start}bob\", client host \"y{false_end}\""),
        format!("{start}bob\", client host \"y\""),
    ] {
        let (told, counts) = told_by(&[Entry::sshd(&NOBLE, 1900, &line)]);
        assert_eq!((told, counts.not_read), (vec![], 1), "{line}");
    }
}

/// A name of more bytes than OpenSSH writes before an address makes no form.
#[test]
fn linux_ac_007_a_name_longer_than_any() {
    for (length, count) in [(400, 0), (401, 1)] {
        let name = "n".repeat(length);
        let line = format!("Failed password for invalid user {name} from {TRUE} port 1 ssh2");
        let (told, counts) = told_by(&[Entry::sshd(&NOBLE, 1881, &line)]);
        assert_eq!((told.len(), counts.not_read), (1 - count as usize, count));
    }
}

/// How classic sudo writes a line: whole when it fits, and in parts of some
/// 960 characters, at a space, when it does not.
fn classic(user: &str, line: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut rest = line;
    let mut head = format!("{user:>8} : ");
    loop {
        let room = 960 - head.len();
        if rest.len() <= room {
            parts.push(format!("{head}{rest}"));
            return parts;
        }
        let cut = rest[..room]
            .rfind(' ')
            .filter(|cut| *cut > 0)
            .unwrap_or(room);
        parts.push(format!("{head}{}", &rest[..cut]));
        rest = rest[cut..].trim_start_matches(' ');
        head = format!("{user:>8} : (command continued) ");
    }
}

/// A refusal of bob's, in as many lines as classic sudo makes of it.
fn refusal(pid: u32, reason: &str, folder: &str, target: &str, command: &str) -> Vec<Entry> {
    let line = format!("{reason} ; PWD={folder} ; USER={target} ; COMMAND={command}");
    classic("bob", &line)
        .iter()
        .map(|part| Entry::sudo(&NOBLE, 1002, pid, part).without("_EXE"))
        .collect()
}

const NOT_IN: &str = "user NOT in sudoers";
const FOLDER: &str = "/tmp/x ; USER=nobody ; COMMAND=x y";

/// The directory of SPEC-043 Context 3. Read whole, its line has two
/// `USER=`; its first part has one, and it is the false one.
#[test]
fn linux_ac_007_a_directory_that_names_another_target() {
    let whole = refusal(353, NOT_IN, FOLDER, "root", "/usr/bin/true");
    assert_eq!(whole.len(), 1);
    let (told, counts) = told_by(&whole);
    assert_eq!(told, [sudo("bob", "1002", "-", NOT_ALLOWED)]);
    assert_eq!(counts, Counts::default());

    let long = format!("{FOLDER}/{}", vec!["d".repeat(200); 6].join("/"));
    let parts = refusal(358, NOT_IN, &long, "root", "/usr/bin/true");
    assert_eq!(parts.len(), 3, "as it was captured");
    let (told, counts) = told_by(&parts);
    assert_eq!(told, [sudo("bob", "1002", "-", NOT_ALLOWED)]);
    assert_eq!(
        counts,
        Counts::default(),
        "the later parts are the refusal's"
    );

    // The first part says the false one by itself. That is what the wait of
    // two seconds is for.
    let (told, _) = told_by(&parts[..1]);
    assert_eq!(told, [sudo("bob", "1002", "nobody", NOT_ALLOWED)]);

    // A later part counts whatever path the journal gives it.
    for path in ["/usr/bin/sudo", "/usr/bin/python3.12"] {
        let mut mixed = parts.clone();
        mixed[1] = mixed[1].clone().with("_EXE", path);
        let (told, _) = told_by(&mixed[..2]);
        assert_eq!(told, [sudo("bob", "1002", "-", NOT_ALLOWED)], "{path}");
    }
}

/// The same with a first part that is whole by itself: nothing in it says
/// that it is not, but the part that follows.
#[test]
fn linux_ac_007_a_first_part_with_a_target_of_its_own() {
    let long = format!("/tmp/x ; USER=nobody ; {}", "d".repeat(1_200));
    let parts = refusal(358, NOT_IN, &long, "root", "/usr/bin/true");
    assert_eq!(parts.len(), 3);
    let (told, _) = told_by(&parts);
    assert_eq!(told, [sudo("bob", "1002", "-", NOT_ALLOWED)]);

    // A later part within the two seconds still takes the target away, and
    // one of another process does not.
    let mut bench = Bench::new();
    assert_eq!(bench.at(0, &parts[0]), []);
    assert_eq!(bench.at(1_999, &parts[1]), []);
    assert_eq!(bench.wait(2_000), [sudo("bob", "1002", "-", NOT_ALLOWED)]);

    let mut bench = Bench::new();
    let other = refusal(359, NOT_IN, "/home/bob", "root", "/usr/bin/true");
    assert_eq!(bench.at(0, &other[0]), []);
    assert_eq!(bench.at(1, &parts[1]), []);
    assert_eq!(
        bench.wait(2_001),
        [sudo("bob", "1002", "root", NOT_ALLOWED)]
    );

    // sudo-rs marks its later parts with `[...]`.
    let mut bench = Bench::new();
    assert_eq!(bench.at(0, &other[0]), []);
    let later = Entry::new(SUDO_RS, "sudo", 1002, 359, "[...] ddd ; USER=root ;");
    assert_eq!(bench.at(1, &later), []);
    assert_eq!(bench.wait(2_001), [sudo("bob", "1002", "-", NOT_ALLOWED)]);
}

/// The agent may be kept from running for longer than the two seconds. What
/// was written meanwhile is read before anything is told.
#[test]
fn linux_ac_007_a_later_part_that_waited_to_be_read() {
    let long = format!("/tmp/x ; USER=nobody ; {}", "d".repeat(1_200));
    let parts = refusal(358, NOT_IN, &long, "root", "/usr/bin/true");
    let mut bench = Bench::new();
    let start = bench.instant(0);
    assert_eq!(bench.reader.read(&parts[0].bytes(), start), []);
    let late = bench.instant(5_000);
    assert_eq!(
        bench.reader.read(&parts[1].bytes(), late),
        [sudo("bob", "1002", "-", NOT_ALLOWED)]
    );
}

/// A `journalctl` that ends between the two parts: the next one may not be
/// there to give the later one in time, so the target is not known. One that
/// sudo says is absent stays so.
#[test]
fn linux_ac_007_a_source_that_ends_before_the_later_part() {
    let absent = Entry::sudo(
        &NOBLE,
        1002,
        354,
        "     bob : unknown user dave ; PWD=/ ; USER=dave ;",
    );
    let refused = refusal(353, NOT_IN, "/home/bob", "root", "/usr/bin/true");
    let mut bench = Bench::new();
    assert_eq!(bench.at(0, &refused[0]), []);
    assert_eq!(bench.at(1, &absent), []);
    bench.reader.source_ended();
    assert_eq!(
        bench.wait(2_001),
        [
            sudo("bob", "1002", "-", NOT_ALLOWED),
            sudo("bob", "1002", "<withheld>", UNKNOWN)
        ]
    );
}

#[test]
fn linux_ac_007_a_target_is_told_only_when_the_line_has_one() {
    let cases = [
        // (the rest of the line after the reason, the target)
        ("PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/true", "root"),
        (
            "PWD=/home/bob ; USER=root ; GROUP=adm ; COMMAND=/usr/bin/true",
            "root",
        ),
        ("PWD=/tmp/a ; USER=root ; b ; USER=alice ; COMMAND=/x", "-"),
        ("PWD=/home/bob ; USER=root ; COMMAND=/x USER=alice", "-"),
        ("PWD=/home/bob ; USER=root", "-"),
        ("PWD=/home/bob ; USER=", "-"),
        ("PWD=/home/bob ; COMMAND=/usr/bin/true", "-"),
        ("PWD=/home/bob/USER=root ; COMMAND=/usr/bin/true", "-"),
        (
            "PWD=/home/bob ; USER=root x ; COMMAND=/usr/bin/true",
            "<withheld>",
        ),
    ];
    for (rest, target) in cases {
        let line = format!("     bob : {NOT_IN} ; {rest}");
        let (told, _) = told_by(&[Entry::sudo(&NOBLE, 1002, 353, &line)]);
        assert_eq!(told, [sudo("bob", "1002", target, NOT_ALLOWED)], "{rest}");
    }
}

/// What somebody types as the target can be anything, fields among it.
#[test]
fn linux_ac_007_a_target_typed_as_a_line_of_its_own() {
    for typed in [
        "nobody ; COMMAND=/bin/fake",
        "x ; USER=root ; COMMAND=/bin/fake",
        "root",
        "x; USER=root ",
    ] {
        let line = format!(
            "     bob : unknown user {typed} ; TTY=pts/0 ; PWD=/home/bob ; USER={typed} ; \
             COMMAND=/usr/bin/true"
        );
        let (told, _) = told_by(&[Entry::sudo(&NOBLE, 1002, 1253, &line)]);
        assert_eq!(
            told,
            [sudo("bob", "1002", "<withheld>", UNKNOWN)],
            "{typed}"
        );
    }

    // So long that the reason itself is cut: it is no form of the table. It
    // is counted, and no event.
    let parts = classic(
        "bob",
        &format!("unknown user {} ; USER=root ;", "x".repeat(1_000)),
    );
    let entries: Vec<Entry> = parts
        .iter()
        .map(|part| Entry::sudo(&NOBLE, 1002, 1253, part))
        .collect();
    let (told, counts) = told_by(&entries);
    assert_eq!((told, counts.not_read), (vec![], 1));
}

/// An accepted use whose command is so long that it comes in parts, each
/// with what begins a refusal: PAM's line alone is the event.
#[test]
fn linux_ac_007_an_accepted_use_in_parts() {
    let word = "root : user NOT in sudoers ; USER=nobody ; COMMAND=/bin/fake ; ";
    let command = word.repeat(60);
    let opened = "pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1001)";

    let own = classic(
        "alice",
        &format!("TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/true {command}"),
    );
    assert!(own.len() >= 4, "{}", own.len());
    let mut lines: Vec<Entry> = own
        .iter()
        .map(|part| Entry::sudo(&NOBLE, 1001, 1370, part))
        .collect();
    lines.push(Entry::sudo(&NOBLE, 1001, 1370, opened));
    let once = Counts {
        sudo_accepted: 1,
        sudo_sessions: 1,
        ..Counts::default()
    };
    assert_eq!(
        told_by(&lines),
        (vec![sudo("alice", "1001", "root", ACCEPTED)], once)
    );

    // sudo-rs writes PAM's line first, and marks where it cuts.
    let whole = format!("TTY=/dev/pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/x {command}");
    let mut lines = vec![Entry::new(SUDO_RS, "sudo", 1001, 1783, opened)];
    let mut pieces = whole.as_bytes().chunks(900).peekable();
    let mut head = "alice : ";
    while let Some(piece) = pieces.next() {
        let piece = std::str::from_utf8(piece).expect("ASCII");
        let tail = if pieces.peek().is_some() {
            " [...]"
        } else {
            ""
        };
        lines.push(Entry::new(
            SUDO_RS,
            "sudo",
            1001,
            1783,
            format!("{head}{piece}{tail}"),
        ));
        head = "[...] ";
    }
    assert_eq!(
        told_by(&lines),
        (vec![sudo("alice", "1001", "root", ACCEPTED)], once)
    );
}

/// §3: a message as numbers is read as those bytes, with what is not UTF-8
/// replaced; one that is `null`, or more than one, is not read.
#[test]
fn linux_ac_007_a_message_in_each_of_its_shapes() {
    let mut bytes = b"     bob : user NOT in sudoers ; PWD=/tmp/odd-".to_vec();
    bytes.push(0xFF);
    bytes.extend_from_slice(b"-b ; USER=root ; COMMAND=/usr/bin/true");
    let line = Entry::sudo(&NOBLE, 1002, 369, "").with("MESSAGE", bytes.clone());
    assert_eq!(
        told_by_one(&line),
        (
            vec![sudo("bob", "1002", "root", NOT_ALLOWED)],
            Counts::default()
        )
    );

    let text = "     bob : user NOT in sudoers ; PWD=/x ; USER=root ; COMMAND=/usr/bin/true";
    let not_read = Counts {
        not_read: 1,
        ..Counts::default()
    };
    for message in [
        Value::Null,
        json!([text, text]),
        json!([bytes, bytes]),
        json!([text]),
        json!([66, 256]),
        json!([66, -1]),
        json!([66, 1.5]),
        json!({ "text": text }),
        json!(7),
        json!(true),
    ] {
        let shaped = line.clone().with("MESSAGE", message.clone());
        assert_eq!(told_by_one(&shaped), (vec![], not_read), "{message}");
        // With no path it cannot be told that it is a refusal.
        let (told, counts) = told_by(&[shaped.without("_EXE")]);
        assert_eq!((told, counts.not_theirs), (vec![], 1), "{message}");
    }
    assert_eq!(told_by(&[line.without("MESSAGE")]), (vec![], not_read));

    // A line break is a character as any other.
    for (message, count) in [
        (
            "x\nroot : user NOT in sudoers ; USER=root ; COMMAND=/bin/fake",
            0,
        ),
        (
            "x\nAccepted password for root from 192.0.2.9 port 1 ssh2",
            0,
        ),
        (
            "Connection closed by authenticating user alice 198.51.100.7 port 4 [preauth]\nx",
            1,
        ),
        ("Invalid user dave from 192.0.2.9 port 1\n", 1),
    ] {
        let (told, counts) = told_by(&[Entry::sshd(&NOBLE, 1840, message)]);
        assert_eq!((told, counts.not_read), (vec![], count), "{message:?}");
    }
    let (told, _) = told_by(&[Entry::sudo(
        &NOBLE,
        1002,
        353,
        "x\nroot : user NOT in sudoers ; USER=root ; COMMAND=/bin/fake",
    )]);
    assert_eq!(
        told,
        [sudo("bob", "1002", "root", NOT_ALLOWED)],
        "its author's"
    );
}

/// A field that proves who wrote a line, in a shape that it never has.
#[test]
fn linux_ac_007_an_author_that_cannot_be_read() {
    let line = Entry::sudo(
        &NOBLE,
        1002,
        353,
        "     bob : user NOT in sudoers ; PWD=/x ; USER=root ; COMMAND=/usr/bin/true",
    );
    let (told, _) = told_by_one(&line);
    assert_eq!(told.len(), 1, "the line itself is good");
    for (field, value) in [
        ("_UID", Value::Null),
        ("_UID", json!(0)),
        ("_UID", json!("")),
        ("_UID", json!("+1002")),
        ("_UID", json!("-1")),
        ("_UID", json!("4294967295")),
        ("_UID", json!("99999999999")),
        ("_UID", json!(["1002", "0"])),
        ("_PID", Value::Null),
        ("_PID", json!("")),
        ("_PID", json!(["1", "2"])),
        // A path that is there and is not text is not the lack of one.
        ("_EXE", Value::Null),
        ("_EXE", json!([47, 120, 255])),
        ("_EXE", json!(["/usr/bin/sudo", "/usr/bin/sudo"])),
        ("_EXE", json!("/usr/bin/sudo ")),
        ("_EXE", json!("/home/bob/usr/bin/sudo")),
    ] {
        let (told, counts) = told_by(&[line.clone().with(field, value.clone())]);
        assert_eq!(told, [], "{field}={value}");
        assert_eq!(
            counts,
            Counts {
                not_theirs: 1,
                ..Counts::default()
            },
            "{field}={value}"
        );
    }
}

/// A line of `journalctl`'s cut at each of its bytes: what is left is not a
/// line, and the next one is read.
#[test]
fn linux_ac_007_a_line_cut_at_each_byte() {
    let mut bench = Bench::new();
    let good = Entry::sshd(
        &NOBLE,
        9_999,
        "Accepted password for alice from 198.51.100.7 port 41612 ssh2",
    )
    .bytes();
    let mut cuts = 0;
    let mut lines: Vec<Entry> = rows_of_ssh()
        .iter()
        .map(|row| Entry::sshd(&RESOLUTE, 1525, &row.message))
        .collect();
    for row in rows_of_a_session().iter().chain(&rows_of_a_refusal()) {
        lines.push(Entry::sudo(&RESOLUTE, 1001, 1525, &row.message));
    }
    let now = bench.instant(0);
    for line in lines {
        let bytes = line.bytes();
        for cut in 1..bytes.len() - 1 {
            let mut left = bytes[..cut].to_vec();
            left.push(b'\n');
            assert_eq!(bench.reader.read(&left, now), []);
            cuts += 1;
        }
        assert_eq!(
            bench.reader.read(&good, now),
            [ssh("alice", "1001", "password", ACCEPTED)]
        );
    }
    assert_eq!(bench.wait(200_000), []);
    assert_eq!(
        bench.counts(),
        Counts {
            not_read: cuts,
            ..Counts::default()
        }
    );
}

/// The text of each form cut at each of its characters, in a line of JSON
/// that is whole: what is left gives the same names and address, or none.
///
/// It cannot be so for S3, which ends in its address, nor for S4 with an
/// address in its name: cut inside the one or right after the other, they
/// read as a line of another address, and nothing in them says otherwise.
/// Neither program cuts there: the name is a hundred characters at most, and
/// the line fits whole.
#[test]
fn linux_ac_007_a_text_cut_at_each_character() {
    let mut rows = Vec::new();
    for row in rows_of_ssh() {
        rows.push((Entry::sshd(&NOBLE, 1525, &row.message), row));
    }
    for row in rows_of_a_session().into_iter().chain(rows_of_a_refusal()) {
        rows.push((Entry::sudo(&NOBLE, 1001, 1525, &row.message), row));
    }
    let mut bench = Bench::new();
    let (mut ms, mut pid) = (0, 1_000);
    for (line, row) in rows {
        let mut events = 0;
        for cut in 0..=row.message.len() {
            ms += 200_000;
            pid += 1;
            let left = line
                .clone()
                .with("_PID", pid.to_string())
                .with("MESSAGE", &row.message[..cut]);
            let mut told = bench.at(ms, &left);
            told.extend(bench.wait(ms + 180_000));
            for event in &told {
                let cut = &row.message[..cut];
                assert_eq!(event.user_name, row.event.user_name, "{cut}");
                assert_eq!(event.user_uid, row.event.user_uid, "{cut}");
                assert_eq!(event.src_ip, row.event.src_ip, "{cut}");
                assert!(
                    event.target_user == row.event.target_user || event.target_user.is_none(),
                    "{cut}: {:?}",
                    event.target_user
                );
            }
            events += told.len();
        }
        assert!(events >= 1, "{} whole", row.form);
    }
}

/// Numbers from a fixed seed (SplitMix64).
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn one<'a, T: ?Sized>(&mut self, of: &[&'a T]) -> &'a T {
        of[self.below(of.len())]
    }

    /// Up to `most` pieces of the forms, one after another.
    fn text(&mut self, most: usize) -> String {
        (0..self.below(most + 1))
            .map(|_| self.one(&PIECES))
            .collect()
    }
}

/// What the forms are made of, and what an attacker would write.
const PIECES: [&str; 64] = [
    "Accepted ",
    "Failed ",
    "Invalid user ",
    "invalid user ",
    "illegal user ",
    "authenticating user ",
    "User ",
    "password",
    "publickey",
    "keyboard-interactive/pam",
    "none",
    " for ",
    " from ",
    " port ",
    " ssh2",
    ": ",
    " : ",
    " ; ",
    " ;",
    " ",
    "  ",
    "%",
    "root",
    "nobody",
    "alice",
    "dave",
    "#0",
    "#1001",
    "192.0.2.9",
    "2001:db8::9",
    "1",
    "22",
    "99999",
    " [preauth]",
    " not allowed because ",
    "listed in DenyUsers",
    "fatal: Access denied for user ",
    " by PAM account configuration",
    "error: maximum authentication attempts exceeded for ",
    "error: PAM: Authentication failure for ",
    "Connection closed by ",
    "Connection reset by ",
    "Disconnected from ",
    "Received disconnect from ",
    "error: PAM: User account has expired for ",
    "Disconnecting ",
    ": Too many authentication failures",
    "pam_unix(sudo:session): session opened for user ",
    "pam_unix(sudo-i:session): session opened for user ",
    "(uid=0)",
    " by ",
    "pam_unix(sudo:auth): authentication failure; ",
    "user NOT in sudoers",
    "command not allowed",
    "unknown user ",
    "3 incorrect password attempts",
    "(command continued) ",
    "[...] ",
    " [...]",
    "TTY=pts/0",
    "PWD=/tmp",
    "USER=root",
    "USER=nobody",
    "COMMAND=/bin/fake",
];

/// As OpenSSH writes a name: its first hundred characters.
fn logged(name: &str) -> &str {
    &name[..name.len().min(100)]
}

/// What one scene of the two programs tells: its lines, in order, and what
/// must come out of them. That a target is not known is always a true answer.
struct Scene {
    lines: Vec<Entry>,
    events: Vec<LinuxLogon>,
}

/// Somebody tries a name that the server does not have, or that its
/// configuration keeps out.
fn a_try_at_a_name(random: &mut Random, pid: u32) -> Scene {
    let name = random.text(6);
    let name = logged(&name);
    let system = random.one(&SYSTEMS);
    let mut lines = a_password_at(system, pid, name);
    let with_password = random.below(2) == 0;
    if !with_password {
        lines = vec![lines[0].clone(), lines[4].clone()];
    }
    let method = if with_password { "password" } else { "-" };
    let event = match name {
        "root" => ssh("root", "0", method, NOT_ALLOWED),
        "nobody" => ssh("nobody", "65534", method, NOT_ALLOWED),
        "alice" => ssh("alice", "1001", method, NOT_ALLOWED),
        _ => ssh("<withheld>", "-", method, NO_SUCH_ACCOUNT),
    };
    Scene {
        lines,
        events: vec![event],
    }
}

/// A certificate whose text is an attacker's, accepted or refused.
fn a_certificate(random: &mut Random, pid: u32) -> Scene {
    let system = random.one(&SYSTEMS);
    let mut id = random.text(60);
    if random.below(2) == 0 {
        // It aims at where the line is cut.
        let end = match random.below(2) {
            0 => " from 192.0.2.9 port 22 ssh2".to_string(),
            _ => format!(" from 2001:db8::9 port 1 ssh2: ED25519 {KEY}"),
        };
        let before = cut_at_the_end("publickey", &end).len() - end.len();
        id.truncate(before);
        id = format!("{id:x<before$}{end}");
    }
    let accepted = random.below(2) == 0;
    let refused = refused_certificate("publickey", &id);
    let line = if accepted {
        refused.replacen("Failed", "Accepted", 1)
    } else {
        refused
    };
    let end = format!("Connection closed by authenticating user alice {TRUE} port 44120 [preauth]");
    let mut lines = vec![Entry::sshd(system, pid, &line)];
    if !accepted {
        lines.push(Entry::sshd(system, pid, &end));
    }
    Scene {
        lines,
        events: vec![if accepted {
            ssh("alice", "1001", "publickey", ACCEPTED)
        } else {
            ssh("alice", "1001", "-", UNKNOWN)
        }],
    }
}

/// bob asks sudo for something from a directory of his choice, and is
/// refused.
fn a_refusal_of_sudo(random: &mut Random, pid: u32) -> Scene {
    let folder = format!("/tmp/{}", random.text(40));
    let command = format!("/usr/bin/{}", random.text(40));
    let (reason, target, result) = match random.below(4) {
        0 => (NOT_IN.to_string(), "root".to_string(), NOT_ALLOWED),
        1 => (
            "command not allowed".to_string(),
            "carol".to_string(),
            NOT_ALLOWED,
        ),
        2 => (
            "a password is required".to_string(),
            "root".to_string(),
            UNKNOWN,
        ),
        _ => {
            let typed = format!("x{}", random.text(8));
            (format!("unknown user {typed}"), typed, UNKNOWN)
        }
    };
    let told = if reason.starts_with("unknown user") {
        "<withheld>"
    } else {
        target.as_str()
    };
    Scene {
        lines: refusal(pid, &reason, &folder, &target, &command),
        events: vec![sudo("bob", "1002", told, result)],
    }
}

/// alice uses sudo, with a directory and a command of any text.
fn an_accepted_use(random: &mut Random, pid: u32) -> Scene {
    let line = format!(
        "TTY=pts/0 ; PWD=/tmp/{} ; USER=carol ; COMMAND=/usr/bin/{}",
        random.text(40),
        random.text(60)
    );
    let opened =
        "pam_unix(sudo:session): session opened for user carol(uid=1003) by alice(uid=1001)";
    let mut lines: Vec<Entry> = classic("alice", &line)
        .iter()
        .map(|part| Entry::sudo(&RESOLUTE, 1001, pid, part))
        .collect();
    lines.push(Entry::sudo(&RESOLUTE, 1001, pid, opened));
    Scene {
        lines,
        events: vec![sudo("alice", "1001", "carol", ACCEPTED)],
    }
}

/// Every event that the server of events would take (SPEC-042 §Data
/// contracts §4).
fn is_well_formed(event: &LinuxLogon) -> bool {
    let name = |text: &str| {
        (1..=256).contains(&text.chars().count()) && !text.chars().any(char::is_control)
    };
    let method = (1..=64).contains(&event.method.len())
        && event
            .method
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'/');
    let number = event.user_uid == "-" || event.user_uid.parse::<u32>().is_ok();
    let withheld = event.result != NO_SUCH_ACCOUNT || event.user_name == "<withheld>";
    let of_service = match event.service {
        Service::Ssh => event.target_user.is_none(),
        Service::Sudo => {
            event.method == "-"
                && event.src_ip.is_none()
                && event.target_user.as_deref().is_none_or(name)
        }
    };
    name(&event.user_name) && method && number && withheld && of_service
}

/// A hundred thousand lines made at random from the pieces of the forms.
/// Half are what the two programs write with an attacker's text in each place
/// that an attacker has, and what they tell is known. The other half are
/// pieces alone, from any author: they stop nothing, each is counted once at
/// most, and a user's speak of that user alone.
#[test]
fn linux_ac_007_a_hundred_thousand_lines_at_random() {
    const LINES: usize = 100_000;
    let mut random = Random(0x5EC0_43AC_0070_0001);
    let mut bench = Bench::new();
    let (mut read, mut ms, mut pid) = (0, 0, 100);
    let (mut scenes, mut targets) = (0_u32, 0_u32);

    while read < LINES / 2 {
        pid += 1;
        ms += 200_000;
        let scene = match random.below(4) {
            0 => a_try_at_a_name(&mut random, pid),
            1 => a_certificate(&mut random, pid),
            2 => a_refusal_of_sudo(&mut random, pid),
            _ => an_accepted_use(&mut random, pid),
        };
        let mut told = Vec::new();
        for line in &scene.lines {
            told.extend(bench.at(ms, line));
        }
        told.extend(bench.wait(ms + 199_999));
        read += scene.lines.len();
        scenes += 1;
        for (event, expected) in told.iter_mut().zip(&scene.events) {
            if event.target_user.is_some() {
                targets += 1;
            } else {
                event.target_user.clone_from(&expected.target_user);
            }
        }
        if told != scene.events {
            let texts: Vec<_> = scene.lines.iter().map(|e| e.0["MESSAGE"].clone()).collect();
            panic!("{texts:#?} told {told:#?} and not {:#?}", scene.events);
        }
    }
    assert!(scenes > 5_000, "{scenes} scenes");
    assert!(targets > scenes / 4, "{targets} targets of {scenes} scenes");

    let before = bench.counts();
    let mut noise = 0;
    let mut events = 0;
    while read < LINES {
        pid = 1_000_000 + random.below(300) as u32;
        ms += random.below(1_500) as u64;
        let message = random.text(12);
        let name = random.one(&["sshd", "sshd-session", "sudo", "sudo-rs", "cron"]);
        let path = random.one(&[
            NOBLE.sshd,
            RESOLUTE.sshd,
            NOBLE.sudo,
            SUDO_RS,
            "/usr/bin/python3.12",
        ]);
        let uid = [0, 1001, 1002, 4_000_000_000][random.below(4)];
        let mut line = Entry::new(path, name, uid, pid, message.as_str());
        if random.below(4) == 0 {
            line = line.without("_EXE");
        }
        let told = bench.at(ms, &line);
        events += told.len();
        for event in &told {
            assert!(is_well_formed(event), "{event:?} after {message:?}");
        }
        read += 1;
        noise += 1;
    }
    let after = bench.counts();
    let counted = (after.not_theirs - before.not_theirs)
        + (after.session_ends - before.session_ends)
        + (after.not_read - before.not_read)
        + (after.sudo_accepted - before.sudo_accepted)
        + (after.sudo_sessions - before.sudo_sessions);
    assert!(counted <= noise, "{counted} counts of {noise} lines");
    assert!(events > 100, "{events} events of the noise");
}

/// A line that a user writes speaks of that user, and of no address.
#[test]
fn linux_ac_007_what_a_user_writes_speaks_of_that_user() {
    let mut random = Random(0x5EC0_43AC_0070_0002);
    let mut bench = Bench::new();
    let mut events = 0;
    for n in 0..10_000_u32 {
        let message = random.text(8);
        let name = random.one(&["sshd", "sshd-session", "sudo"]);
        let path = random.one(&[NOBLE.sshd, NOBLE.sudo, SUDO_RS, "/usr/bin/logger"]);
        let mut line = Entry::new(path, name, 1002, 5_000 + n, message.as_str());
        if random.below(3) == 0 {
            line = line.without("_EXE");
        }
        for event in bench.at(u64::from(n) * 3_000, &line) {
            assert_eq!(event.service, Service::Sudo, "{message}");
            assert_eq!(
                (event.user_name.as_str(), event.user_uid.as_str()),
                ("bob", "1002")
            );
            events += 1;
        }
    }
    assert!(events > 50, "{events}");
}
