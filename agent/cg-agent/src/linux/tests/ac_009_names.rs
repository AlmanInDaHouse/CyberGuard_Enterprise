//! linux_ac_009 (the names): SPEC-043 §Data contracts §6, with accounts made
//! and deleted while it runs, and with a list that cannot be read.

use super::*;

fn failed(pid: u32, name: &str) -> Entry {
    let message = format!("Failed password for {name} from {TRUE} port 41624 ssh2");
    Entry::sshd(&NOBLE, pid, &message)
}

fn one(bench: &mut Bench, ms: u64, entry: &Entry) -> LinuxLogon {
    let mut told = bench.at(ms, entry);
    told.extend(bench.wait(ms + 180_000));
    assert_eq!(told.len(), 1, "{told:?}");
    told.remove(0)
}

fn refused_as(target: &str) -> Entry {
    let message = format!("   alice : command not allowed ; PWD=/ ; USER={target} ; COMMAND=/x");
    Entry::sudo(&NOBLE, 1001, 77, &message)
}

/// The four rows of the table, for each line of SSH that they speak of.
#[test]
fn linux_ac_009_the_four_rows() {
    let mut bench = Bench::new();
    // (the name as the line has it, the name, the number, the outcome)
    let rows = [
        ("invalid user bob", "bob", "1002", NOT_ALLOWED),
        ("invalid user dave", "<withheld>", "-", NO_SUCH_ACCOUNT),
        ("bob", "bob", "1002", WRONG),
        ("dave.of.a.directory", "dave.of.a.directory", "-", WRONG),
    ];
    for (n, (written, name, uid, result)) in rows.into_iter().enumerate() {
        let ms = n as u64 * 200_000;
        assert_eq!(
            one(&mut bench, ms, &failed(n as u32 + 1, written)),
            ssh(name, uid, "password", result),
            "{written}"
        );
    }
    for (pid, (written, name, uid, result)) in [
        (10, ("bob", "bob", "1002", NOT_ALLOWED)),
        (11, ("dave", "<withheld>", "-", NO_SUCH_ACCOUNT)),
    ] {
        let notice = format!("Invalid user {written} from {TRUE} port 49690");
        assert_eq!(
            one(
                &mut bench,
                u64::from(pid) * 200_000,
                &Entry::sshd(&NOBLE, pid, &notice)
            ),
            ssh(name, uid, "-", result),
            "{written}"
        );
    }
    let accepted = format!("Accepted password for dave from {TRUE} port 41612 ssh2");
    assert_eq!(
        one(&mut bench, 3_000_000, &Entry::sshd(&NOBLE, 20, &accepted)),
        ssh("dave", "-", "password", ACCEPTED),
        "a directory's"
    );
}

/// sudo's person is the number that the kernel gave; its target is told when
/// the list has it.
#[test]
fn linux_ac_009_the_two_of_sudo() {
    let mut bench = Bench::new();
    for (n, (target, told)) in [
        ("root", "root"),
        ("bob", "bob"),
        ("#1002", "bob"),
        ("#0", "root"),
        ("#4321", "<withheld>"),
        ("#", "<withheld>"),
        ("#+1002", "<withheld>"),
        ("dave", "<withheld>"),
        ("Root", "<withheld>"),
        ("root:x", "<withheld>"),
    ]
    .into_iter()
    .enumerate()
    {
        let event = one(&mut bench, n as u64 * 200_000, &refused_as(target));
        assert_eq!(event.target_user.as_deref(), Some(told), "{target}");
    }
    for (target, told) in [("bob(uid=1002)", "bob"), ("dave(uid=5000)", "<withheld>")] {
        let opened =
            format!("pam_unix(sudo:session): session opened for user {target} by alice(uid=1001)");
        let (events, _) = told_by(&[Entry::sudo(&NOBLE, 1001, 78, &opened)]);
        assert_eq!(events, [sudo("alice", "1001", told, ACCEPTED)]);
    }

    // The person is not in the list: the number alone. The text's own word
    // for it is not looked at.
    let (events, _) = told_by(&[refused_as("root").with("_UID", "5000")]);
    assert_eq!(events, [sudo("-", "5000", "root", NOT_ALLOWED)]);
    let (events, _) = told_by(&[refused_as("root").with("_UID", "4294967294")]);
    assert_eq!(events, [sudo("-", "4294967294", "root", NOT_ALLOWED)]);
}

/// An account that is made and one that is deleted while the agent runs.
#[test]
fn linux_ac_009_an_account_made_and_one_deleted() {
    let mut bench = Bench::new();
    assert_eq!(
        one(&mut bench, 0, &failed(1, "invalid user dave")).result,
        NO_SUCH_ACCOUNT
    );

    // As `useradd` does: a new file takes the name of the old one.
    let list = format!("{PASSWD}dave:x:1004:1004:Dave,,,:/home/dave:/bin/bash\n");
    let new = bench.passwd.with_extension("new");
    std::fs::write(&new, list).expect("the new list");
    std::fs::rename(&new, &bench.passwd).expect("in its place");
    assert_eq!(
        one(&mut bench, 200_000, &failed(2, "dave")),
        ssh("dave", "1004", "password", WRONG)
    );
    assert_eq!(
        one(&mut bench, 400_000, &refused_as("dave"))
            .target_user
            .as_deref(),
        Some("dave")
    );

    std::fs::write(&bench.passwd, PASSWD).expect("the old list");
    assert_eq!(
        one(&mut bench, 600_000, &failed(3, "invalid user dave")),
        ssh("<withheld>", "-", "password", NO_SUCH_ACCOUNT)
    );
    assert_eq!(
        one(&mut bench, 800_000, &refused_as("dave"))
            .target_user
            .as_deref(),
        Some("<withheld>")
    );
    assert!(bench.reader.accounts_read());
}

/// With no list, an event names nobody.
#[test]
fn linux_ac_009_a_list_that_cannot_be_read() {
    let mut bench = Bench::new();
    assert!(bench.reader.accounts_read());
    for (n, unreadable) in ["it is not there", "it is a folder", "it is empty"]
        .into_iter()
        .enumerate()
    {
        let _ = std::fs::remove_file(&bench.passwd);
        match n {
            0 => {}
            1 => std::fs::create_dir(&bench.passwd).expect("a folder"),
            _ => {
                std::fs::remove_dir(&bench.passwd).expect("no folder");
                std::fs::write(&bench.passwd, "").expect("an empty list");
            }
        }
        let ms = n as u64 * 10_000_000;
        let pid = n as u32 * 100;
        for (at, (written, result)) in [
            ("invalid user bob", UNKNOWN),
            ("invalid user dave", UNKNOWN),
            ("bob", WRONG),
        ]
        .into_iter()
        .enumerate()
        {
            let line = failed(pid + at as u32 + 1, written);
            assert_eq!(
                one(&mut bench, ms + at as u64 * 200_000, &line),
                ssh("-", "-", "password", result),
                "{unreadable}: {written}"
            );
        }
        assert!(!bench.reader.accounts_read(), "{unreadable}");
        let accepted = format!("Accepted password for bob from {TRUE} port 41612 ssh2");
        assert_eq!(
            one(
                &mut bench,
                ms + 800_000,
                &Entry::sshd(&NOBLE, pid + 9, &accepted)
            ),
            ssh("-", "-", "password", ACCEPTED),
            "{unreadable}"
        );
        // The person of sudo keeps the number, which is the kernel's.
        assert_eq!(
            one(&mut bench, ms + 1_000_000, &refused_as("root")),
            sudo("-", "1001", "-", NOT_ALLOWED),
            "{unreadable}"
        );
        let absent = "   alice : unknown user dave ; PWD=/ ; USER=dave ;";
        assert_eq!(
            one(
                &mut bench,
                ms + 1_200_000,
                &Entry::sudo(&NOBLE, 1001, 77, absent)
            ),
            sudo("-", "1001", "-", UNKNOWN),
            "{unreadable}"
        );
    }

    std::fs::write(&bench.passwd, PASSWD).expect("the list again");
    assert_eq!(
        one(&mut bench, 90_000_000, &failed(900, "bob")),
        ssh("bob", "1002", "password", WRONG)
    );
    assert!(bench.reader.accounts_read());
}

/// What the list itself can hold.
#[test]
fn linux_ac_009_a_list_with_odd_lines() {
    let mut list = b"# a comment\n\nbroken\nno-number:x::1:::\nhalf:x:12a:1:::\n".to_vec();
    list.extend_from_slice(b"first:x:1500:1500::/:/bin/sh\nsecond:x:1500:1500::/:/bin/sh\n");
    // A comment of 1999, in the letters of then.
    list.extend_from_slice(b"jose:x:1600:1600:Jos");
    list.push(0xE9);
    list.extend_from_slice(b",,,:/home/jose:/bin/sh\n");
    list.extend_from_slice(b"+::::::\nlast:x:1700:1700::/:/bin/sh");
    let mut bench = Bench::new();
    std::fs::write(&bench.passwd, list).expect("the list");
    for (n, (uid, name)) in [
        (1500, "first"),
        (1600, "jose"),
        (1700, "last"),
        (12, "-"),
        (1, "-"),
    ]
    .into_iter()
    .enumerate()
    {
        let line = refused_as("second").with("_UID", uid.to_string());
        assert_eq!(
            one(&mut bench, n as u64 * 200_000, &line),
            sudo(name, &uid.to_string(), "second", NOT_ALLOWED)
        );
    }
}

/// A name of more than 256 characters, or with a control character, goes as
/// `-` when it would be sent.
#[test]
fn linux_ac_009_a_name_that_is_not_sent() {
    let long = "n".repeat(257);
    let fits = "n".repeat(256);
    // Characters, and not the units that some languages count.
    let wide = char::from_u32(0x1F600).expect("a character").to_string();
    let (wide_fits, wide_long) = (wide.repeat(256), wide.repeat(257));
    for (written, name) in [
        (fits.as_str(), fits.as_str()),
        (long.as_str(), "-"),
        (wide_fits.as_str(), wide_fits.as_str()),
        (wide_long.as_str(), "-"),
        ("da\u{7}ve", "-"),
        ("da\nve", "-"),
        ("da\u{85}ve", "-"),
        ("", "-"),
    ] {
        let accepted = format!("Accepted password for {written} from {TRUE} port 41612 ssh2");
        let (told, _) = told_by(&[Entry::sshd(&NOBLE, 1600, &accepted)]);
        assert_eq!(told, [ssh(name, "-", "password", ACCEPTED)], "{written:?}");
    }

    // One of the list keeps its number.
    let mut bench = Bench::new();
    std::fs::write(
        &bench.passwd,
        format!("{PASSWD}{long}:x:1900:1900::/:/bin/sh\n"),
    )
    .expect("the list");
    assert_eq!(
        one(&mut bench, 0, &failed(1, &long)),
        ssh("-", "1900", "password", WRONG)
    );
    let event = one(&mut bench, 200_000, &refused_as(&long));
    assert_eq!(event.target_user, None);
    let event = one(
        &mut bench,
        400_000,
        &refused_as("root").with("_UID", "1900"),
    );
    assert_eq!(
        (event.user_name.as_str(), event.user_uid.as_str()),
        ("-", "1900")
    );
}

/// A password typed as the name of an account, and one typed as sudo's
/// target, are in no event.
#[test]
fn linux_ac_009_a_password_typed_where_a_name_goes() {
    let typed = "Correct-Horse-7";
    for system in SYSTEMS {
        let (told, _) = told_by(&[
            Entry::sshd(
                system,
                1,
                &format!("Invalid user {typed} from {TRUE} port 1"),
            ),
            Entry::sshd(
                system,
                1,
                &format!("Failed password for invalid user {typed} from {TRUE} port 1 ssh2"),
            ),
            Entry::sshd(
                system,
                1,
                &format!("Connection closed by invalid user {typed} {TRUE} port 1 [preauth]"),
            ),
            Entry::sshd(
                system,
                2,
                &format!("Invalid user {typed} from {TRUE} port 2"),
            ),
            Entry::sshd(
                system,
                3,
                &format!(
                    "error: maximum authentication attempts exceeded for invalid user {typed} \
                     from {TRUE} port 3 ssh2 [preauth]"
                ),
            ),
            Entry::sudo(
                system,
                1001,
                4,
                &format!("   alice : unknown user {typed} ; PWD=/ ; USER={typed} ;"),
            ),
            refused_as(typed),
            Entry::sudo(
                system,
                1001,
                5,
                &format!(
                    "pam_unix(sudo:session): session opened for user {typed}(uid=5000) by \
                     alice(uid=1001)"
                ),
            ),
        ]);
        assert_eq!(told.len(), 5, "{told:#?}");
        assert!(!format!("{told:?}").contains(typed), "{told:#?}");
    }
}
