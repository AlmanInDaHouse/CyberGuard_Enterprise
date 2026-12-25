//! SPEC-024 install_ac_021, its portable part (the second Amendment
//! 2026-12-25, points 1 and 3): what a command key given to the agent is; the
//! service's start argument that carries it, beside the adoption's and never a
//! purge's; and its write during `START_PENDING`, with the instance lock held
//! and after the start's own checks of the host, which changes neither the
//! identity nor `agent.toml`.
//!
//! The write runs unelevated over temporary roots, with the current user in
//! SYSTEM's place (`migration_fixtures`); the service that makes it, and the
//! adoption before it, are rust-ci's (`install_ac_021_command_key_service`).

#[cfg(windows)]
mod common;
#[cfg(windows)]
mod custody_fixtures;
#[cfg(windows)]
mod migration_fixtures;
mod response;

use cg_agent::service::command_key::{take, CommandKey};
use response::Signer;

const ARGUMENT_LINE: &str = "cg-agent: invalid command key argument: ";

fn arguments(list: &[&str]) -> Vec<String> {
    list.iter().map(|argument| argument.to_string()).collect()
}

fn key_of(signer: Signer) -> CommandKey {
    CommandKey::parse(&signer.text()).expect("a key")
}

fn none() -> CommandKey {
    CommandKey::parse("none").expect("none")
}

/// A value that is no key: each is refused by the setup (24) and by the
/// service (2) alike.
fn malformed() -> Vec<(&'static str, String)> {
    let key = Signer::known().text();
    vec![
        ("empty", String::new()),
        ("a character short", key[..42].to_string()),
        ("a character long", format!("{key}A")),
        ("padded", format!("{key}=")),
        ("a space after it", format!("{key} ")),
        ("a space before it", format!(" {key}")),
        ("two keys", format!("{key}{key}")),
        ("a character outside base64url", format!("{}+", &key[..42])),
        // Its last character holds two bits past the 32 bytes.
        ("bits past the key", format!("{}B", "A".repeat(42))),
        // y = 2 is on no point of the curve.
        ("no point of the curve", format!("Ag{}", "A".repeat(41))),
        // The identity, of small order: under it anything verifies.
        ("a point of small order", format!("AQ{}", "A".repeat(41))),
        ("none in capitals", "NONE".to_string()),
        ("none and a space", "none ".to_string()),
        ("the key's id", Signer::known().pin().id().to_string()),
        ("not ASCII", "é".repeat(43)),
    ]
}

/// Point 1: the key as `command-key.js` prints it, or `none`, and nothing
/// else.
#[test]
fn install_ac_021_a_command_key_is_the_printed_key_or_none() {
    let text = Signer::known().text();
    assert_eq!(text.len(), 43);
    let key = CommandKey::parse(&text).expect("the known answer's key");
    assert_eq!(key.pin(), Some(&Signer::known().pin()));
    assert_eq!(key.text(), text);
    let none = CommandKey::parse("none").expect("none");
    assert_eq!(none.pin(), None);
    assert_eq!(none.text(), "none");
    for (what, value) in malformed() {
        assert_eq!(CommandKey::parse(&value), None, "{what}");
    }
}

/// Point 3: `--command-key=` is taken out of the start's arguments, the rest
/// left in their order for the adoption's reading; given twice or of another
/// form it is code 2's line, which repeats no value.
#[test]
fn install_ac_021_the_argument_is_taken_once() {
    let text = Signer::known().text();
    let given = format!("--command-key={text}");
    let key = key_of(Signer::known());
    assert_eq!(key.argument(), given);
    assert_eq!(none().argument(), "--command-key=none");

    assert_eq!(take(&[]), Ok((None, vec![])));
    assert_eq!(
        take(&arguments(&["--adopt-staged-config"])),
        Ok((None, arguments(&["--adopt-staged-config"])))
    );
    assert_eq!(
        take(&arguments(&[given.as_str()])),
        Ok((Some(key.clone()), vec![]))
    );
    assert_eq!(
        take(&arguments(&["--command-key=none"])),
        Ok((Some(none()), vec![]))
    );
    for list in [
        ["a", "b", given.as_str()],
        [given.as_str(), "a", "b"],
        ["a", given.as_str(), "b"],
    ] {
        assert_eq!(
            take(&arguments(&list)),
            Ok((Some(key.clone()), arguments(&["a", "b"]))),
            "{list:?}"
        );
    }

    for list in [
        [given.as_str(), given.as_str()],
        [given.as_str(), "--command-key=none"],
        ["--command-key=none", "--command-key=none"],
    ] {
        let line = take(&arguments(&list)).expect_err("twice");
        assert!(line.starts_with(ARGUMENT_LINE), "{line}");
        assert!(line.contains("more than once"), "{line}");
        assert!(!line.contains(&text), "{line}");
    }
    for (what, value) in malformed() {
        let argument = format!("--command-key={value}");
        let line = take(&arguments(&[argument.as_str()])).expect_err(what);
        assert!(line.starts_with(ARGUMENT_LINE), "{what}: {line}");
        assert!(
            value.is_empty() || !line.contains(&value),
            "{what}: the line repeats the value: {line}"
        );
    }
    // Without its `=` it is no argument of the service's, which the reading
    // of the rest refuses.
    assert_eq!(
        take(&arguments(&["--command-key"])),
        Ok((None, arguments(&["--command-key"])))
    );
}

#[cfg(windows)]
mod in_custody {
    use super::*;

    use std::cell::Cell;
    use std::collections::BTreeSet;

    use cg_agent::custody;
    use cg_agent::response::state::{Opening, PinChange, State, StateFile};
    use cg_agent::service::command_key::{parse_start, prepare_start, Given};
    use cg_agent::service::migration::{Choice, Start, Stop, DEFAULT_REFUSAL};
    use custody_fixtures::{normalized, owner_and_dacl, sddl, user_only};
    use migration_fixtures::{assert_same_tree, test_custody, Console, Script, IDENTITY_LINE};
    use serde_json::{json, Value};

    /// The arguments as the setup gives them: the adoption's, then the key;
    /// the key alone; and no key, which reads as before.
    #[test]
    fn install_ac_021_the_argument_beside_the_adoptions() {
        let key = key_of(Signer::known());
        let given = key.argument();
        let fingerprint = format!("sha256:{}", "a".repeat(64));
        let anchor = format!("--trust-anchor-sha256={fingerprint}");
        let adoption = Start::Adopt(BTreeSet::from([fingerprint]));
        for list in [
            ["--adopt-staged-config", anchor.as_str(), given.as_str()],
            [given.as_str(), "--adopt-staged-config", anchor.as_str()],
        ] {
            assert_eq!(
                parse_start(&arguments(&list)),
                Ok((adoption.clone(), Some(key.clone()))),
                "{list:?}"
            );
        }
        assert_eq!(
            parse_start(&arguments(&[given.as_str()])),
            Ok((Start::Plain, Some(key.clone())))
        );
        assert_eq!(parse_start(&[]), Ok((Start::Plain, None)));
        assert_eq!(
            parse_start(&arguments(&["--purge"])),
            Ok((Start::Purge, None))
        );

        // What the adoption's own reading refuses stays refused beside a key.
        for list in [
            vec![given.as_str(), "--adopt-staged-config"],
            vec![given.as_str(), anchor.as_str()],
            vec![given.as_str(), "--other"],
            vec![given.as_str(), "--migrate-legacy=keep", anchor.as_str()],
            vec!["--command-key"],
        ] {
            let line = parse_start(&arguments(&list)).expect_err("refused");
            assert!(
                line.starts_with("cg-agent: invalid migration arguments: "),
                "{list:?}: {line}"
            );
        }
    }

    /// Point 3: with a purge's argument it is code 2, with the purge's line.
    #[test]
    fn install_ac_021_the_argument_beside_a_purges_is_refused() {
        let given = key_of(Signer::known()).argument();
        for list in [
            ["--purge", given.as_str()],
            [given.as_str(), "--purge"],
            ["--purge", "--command-key=none"],
            ["--purge", "--command-key=x"],
        ] {
            assert_eq!(
                parse_start(&arguments(&list)),
                Err(
                    "cg-agent: invalid purge arguments: --purge is given with another argument"
                        .to_string()
                ),
                "{list:?}"
            );
        }
    }

    // The write (point 3).

    fn state_file(console: &Console) -> StateFile {
        StateFile::in_custody(
            &console.paths.response(),
            &console.paths.response_temporary(),
            user_only(),
            &sddl(false, ""),
        )
    }

    /// The key's start on `console`, its lock free, taken once and before the
    /// host is read.
    fn give(console: &Console, key: &CommandKey) -> Result<Given, Stop> {
        let taken = Cell::new(0);
        let given = prepare_start(
            &console.environment(&Script::new()),
            state_file(console),
            key,
            &mut || {
                taken.set(taken.get() + 1);
                Ok(())
            },
        );
        assert_eq!(taken.get(), 1, "the lock is taken once");
        given
    }

    fn given(console: &Console, key: &CommandKey) -> PinChange {
        give(console, key).expect("the key is written").change
    }

    fn written(console: &Console) -> Value {
        serde_json::from_slice(&std::fs::read(console.paths.response()).expect("response.json"))
            .expect("JSON")
    }

    /// `response.json` with `last_sequence` set, as an agent that obeyed
    /// orders leaves it, spelled as no write of the agent's spells it.
    fn used(console: &Console, last_sequence: u64) -> Vec<u8> {
        let path = console.paths.response();
        let mut document = written(console);
        document["last_sequence"] = json!(last_sequence);
        let bytes = format!("  {document}").into_bytes();
        std::fs::remove_file(&path).expect("remove it");
        custody::create_new_file(&path, &sddl(false, ""), &bytes).expect("write it again");
        bytes
    }

    /// `<P>` and the data root with `agent.toml` and its anchor, and no
    /// identity.
    fn pending() -> Console {
        let console = Console::bare();
        let closed = test_custody().closed_directory_sddl;
        console.make_directories(&closed, &closed);
        for path in [&console.paths.config, &console.paths.trust_anchor] {
            custody::create_new_file(path, &console.custody.shared_file_sddl, b"x")
                .expect("a configuration file");
        }
        console
    }

    fn enrolled() -> Console {
        Console::service_host(&test_custody().closed_directory_sddl)
    }

    /// Whatever the key does, nothing but `response.json` changes.
    fn assert_only_the_state_changed(before: &migration_fixtures::Tree, console: &Console) {
        let mut after = console.whole();
        let state: Vec<_> = after
            .keys()
            .filter(|name| name.ends_with("response.json"))
            .cloned()
            .collect();
        assert_eq!(state.len(), 1, "{state:?}");
        after.remove(&state[0]);
        let mut before = before.clone();
        before.remove(&state[0]);
        assert_same_tree(&before, &after, "a key given");
    }

    /// On a pending and an enrolled endpoint: the key pinned; given again,
    /// nothing written; another, which takes the first one's sequence with
    /// it; and `none`, which keeps the sequence for the key it belongs to.
    #[test]
    fn install_ac_021_a_key_is_pinned_replaced_and_removed() {
        for (what, make) in [
            ("pending", pending as fn() -> Console),
            ("enrolled", enrolled),
        ] {
            let console = make();
            let before = console.whole();
            let known = key_of(Signer::known());
            let other = key_of(Signer::other());
            let id = |signer: Signer| Some(signer.pin().id().to_string());

            assert_eq!(
                given(&console, &known),
                PinChange::Changed {
                    from: None,
                    to: id(Signer::known())
                },
                "{what}"
            );
            assert_eq!(written(&console)["pin"], json!(known.text()), "{what}");
            assert_only_the_state_changed(&before, &console);
            assert_eq!(
                owner_and_dacl(&console.paths.response()),
                normalized(&format!(
                    "O:{}{}",
                    custody_fixtures::default_owner_sid(),
                    sddl(false, "")
                )),
                "{what}: the file's own access"
            );

            let spelled = used(&console, 7);
            assert_eq!(given(&console, &known), PinChange::Unchanged, "{what}");
            assert_eq!(
                std::fs::read(console.paths.response()).unwrap(),
                spelled,
                "{what}: the same key writes nothing"
            );

            // `none`, then the first key: the sequence it had.
            assert_eq!(
                given(&console, &none()),
                PinChange::Changed {
                    from: id(Signer::known()),
                    to: None
                },
                "{what}"
            );
            assert_eq!(written(&console)["pin"], Value::Null, "{what}");
            assert_eq!(given(&console, &none()), PinChange::Unchanged, "{what}");
            given(&console, &known);
            assert_eq!(written(&console)["last_sequence"], 7, "{what}");

            // Another key: the sequence was the first one's.
            assert_eq!(
                given(&console, &other),
                PinChange::Changed {
                    from: id(Signer::known()),
                    to: id(Signer::other())
                },
                "{what}"
            );
            assert_eq!(written(&console)["pin"], json!(other.text()), "{what}");
            assert_eq!(written(&console)["last_sequence"], 0, "{what}");
            assert_only_the_state_changed(&before, &console);
        }
    }

    /// The start goes on with the state it wrote.
    #[test]
    fn install_ac_021_the_start_goes_on_with_the_state_written() {
        let console = enrolled();
        let known = key_of(Signer::known());
        let given = give(&console, &known).expect("written");
        assert_eq!(
            given.state.document().pin().map(|pin| pin.id().to_string()),
            Some(Signer::known().pin().id().to_string())
        );
        assert_eq!(given.state.opening(), &Opening::Missing);
        drop(given);
        let state = State::open(state_file(&console));
        assert_eq!(state.opening(), &Opening::Read);
    }

    fn refusal(result: Result<Given, Stop>) -> (u8, String) {
        match result {
            Err(Stop::Refused { code, line }) => (code, line),
            other => panic!("a refusal was expected: {other:?}"),
        }
    }

    /// Code 10, or 1, before anything: the lock comes first.
    #[test]
    fn install_ac_021_a_refused_lock_changes_nothing() {
        let console = pending();
        let before = console.whole();
        let refused = Stop::Refused {
            code: 10,
            line: "held".to_string(),
        };
        let result = prepare_start(
            &console.environment(&Script::new()),
            state_file(&console),
            &key_of(Signer::known()),
            &mut || Err(refused.clone()),
        );
        assert_eq!(result.map(|_| ()), Err(refused.clone()));
        assert_same_tree(&before, &console.whole(), "a refused lock");
    }

    /// A host the start refuses is left as it is: directories others can
    /// change (13), a console installation (2) and a migration's directory
    /// (5).
    #[test]
    fn install_ac_021_a_host_the_start_refuses_is_left_as_it_is() {
        let key = key_of(Signer::known());
        let closed = test_custody().closed_directory_sddl;

        let console = Console::bare();
        let open = format!("{closed}(A;OICI;FR;;;WD)");
        console.make_directories(&closed, &open);
        let before = console.whole();
        let (code, line) = refusal(give(&console, &key));
        assert_eq!(code, 13, "{line}");
        assert_same_tree(&before, &console.whole(), "a directory others can change");

        let console = Console::closed();
        let before = console.whole();
        let (code, line) = refusal(give(&console, &key));
        assert_eq!(code, 2, "{line}");
        assert!(line.starts_with(ARGUMENT_LINE), "{line}");
        assert!(line.ends_with(DEFAULT_REFUSAL), "{line}");
        assert_same_tree(&before, &console.whole(), "a console installation");

        let console = enrolled();
        console.plant_record(&console.paths.data_root, Choice::Keep);
        console.counting_directory(&console.paths.legacy());
        let before = console.whole();
        let (code, line) = refusal(give(&console, &key));
        assert_eq!(code, 5, "{line}");
        assert!(
            line.contains(&console.paths.legacy().display().to_string()),
            "{line}"
        );
        assert_same_tree(&before, &console.whole(), "a migration's directory");
    }

    /// A write that fails is code 5, and the line names no directory, which
    /// can name an account.
    #[test]
    fn install_ac_021_a_write_that_fails_is_code_5() {
        let console = enrolled();
        std::fs::create_dir(console.paths.response()).expect("a directory at its name");
        std::fs::write(console.paths.response().join("inside"), b"x").expect("not empty");
        let (code, line) = refusal(give(&console, &key_of(Signer::known())));
        assert_eq!(code, 5, "{line}");
        assert!(line.starts_with(IDENTITY_LINE), "{line}");
        assert!(line.contains("the command key"), "{line}");
        assert!(line.contains("response.json"), "{line}");
        assert!(
            !line.contains(&console.dir.path().display().to_string()),
            "{line}"
        );
    }

    /// A state file another account can read is not read (SPEC-037 §Operational
    /// §7): an administrator's key replaces it, and `none` leaves an agent
    /// that has no key as it is.
    #[test]
    fn install_ac_021_a_key_replaces_a_state_file_that_is_not_the_services() {
        let console = enrolled();
        let path = console.paths.response();
        custody::create_new_file(&path, &sddl(false, "(A;;FR;;;WD)"), b"{}")
            .expect("readable by everyone");
        let given = give(&console, &none()).expect("no key");
        assert_eq!(given.change, PinChange::Unchanged);
        assert_eq!(given.state.opening(), &Opening::Refused);
        assert_eq!(std::fs::read(&path).unwrap(), b"{}", "left as it is");

        let known = key_of(Signer::known());
        let given = give(&console, &known).expect("replaced");
        assert_eq!(given.state.opening(), &Opening::Refused, "what it was");
        assert_eq!(written(&console)["pin"], json!(known.text()));
        assert_eq!(
            State::open(state_file(&console)).opening(),
            &Opening::Read,
            "the service's again"
        );
    }
}
