//! SPEC-037 response_ac_001 (a command's checks): a command signed by the
//! api's own construction, held as a known answer with an image outside
//! ASCII, is accepted; each step of §Operational §4 refuses its case, names
//! itself and acts on nothing; a ninth command of an answer is left.
//! The log's part is `response_ac_001_refusal_log.rs`.

mod response;

use std::time::Duration;

use cg_agent::response::command::{check, Action, Marks, Verdict};
use cg_agent::response::{KillTarget, Outcome, Pin, Step, COMMANDS_PER_ANSWER};
use chrono::{DateTime, Utc};
use response::{fixture, Call, Host, Signer, AGENT_ID};
use serde_json::{json, Value};

/// A minute after the known answer was issued.
fn now() -> DateTime<Utc> {
    time("2026-12-25T10:01:00.000Z")
}

fn time(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text).expect("a time").to_utc()
}

fn marks(last_sequence: u64) -> Marks {
    Marks {
        last_sequence,
        accepted: Vec::new(),
    }
}

/// The verdict on `command` with the known key pinned, nothing accepted.
fn verdict(command: &Value, now: DateTime<Utc>) -> Verdict {
    check(
        command,
        Some(&Signer::known().pin()),
        AGENT_ID,
        &marks(0),
        now,
    )
}

#[track_caller]
fn refused_at(verdict: Verdict, expected: Step, what: &str) {
    match verdict {
        Verdict::Refused { step, .. } => assert_eq!(step, expected, "{what}"),
        other => panic!("{what}: expected a refusal at {expected:?}, got {other:?}"),
    }
}

#[test]
fn response_ac_001_the_known_answer_is_accepted() {
    let known = fixture();
    let pin = Pin::parse(known["public_key"].as_str().unwrap()).expect("the key is valid");
    assert_eq!(pin.id(), known["key_id"], "the key's id (§1)");
    let Verdict::Accepted(order) = check(&known["command"], Some(&pin), AGENT_ID, &marks(6), now())
    else {
        panic!("the known answer is accepted");
    };
    assert_eq!(order.command_id, known["input"]["command_id"]);
    assert_eq!(order.sequence, 7);
    assert_eq!(order.expires_at, time("2026-12-25T10:15:00.000Z"));
    assert_eq!(
        order.action,
        Action::Kill(KillTarget {
            pid: 4312,
            created_time: 1_798_192_800_123_456_700,
            image_path: "C:\\Users\\\u{cd}\u{f1}igo Pe\u{f1}a\\\u{5b9f}\u{9a13}\\\u{f1}and\u{fa} \u{1f9a4}.exe"
                .to_string(),
        })
    );
    // The test's own signer gives the same bytes, so that the cases below,
    // signed by it, are the api's form.
    assert_eq!(
        Signer::known().sign(known["input"].clone()),
        known["command"]
    );
}

#[test]
fn response_ac_001_any_byte_changed_is_refused_at_the_signature() {
    let known = fixture()["command"].clone();
    let text = known.to_string();
    let mut changed = 0;
    for at in 0..text.len() {
        for flip in [0x01u8, 0x20] {
            let mut bytes = text.clone().into_bytes();
            bytes[at] ^= flip;
            let Ok(command) = serde_json::from_slice::<Value>(&bytes) else {
                continue;
            };
            // Another spelling of the same value signs the same bytes.
            if command == known {
                continue;
            }
            changed += 1;
            refused_at(
                verdict(&command, now()),
                Step::Signature,
                &format!("byte {at} ^ {flip:#x}"),
            );
        }
    }
    assert!(changed > 400, "{changed} changed commands were tried");
}

#[test]
fn response_ac_001_the_tampered_known_answers_are_refused_at_the_signature() {
    let known = fixture();
    let tampered = known["tampered"].as_array().expect("tampered");
    assert_eq!(tampered.len(), 7);
    for case in tampered {
        refused_at(
            verdict(&case["command"], now()),
            Step::Signature,
            case["change"].as_str().unwrap(),
        );
    }
}

/// The known answer's input with `change` made, signed anew by the known key.
fn resigned(change: impl FnOnce(&mut Value)) -> Value {
    let mut input = fixture()["input"].clone();
    change(&mut input);
    Signer::known().sign(input)
}

#[test]
fn response_ac_001_each_step_refuses_its_case_and_names_itself() {
    let known = fixture()["command"].clone();
    let pin = Signer::known().pin();
    let at = |command: &Value, now| check(command, Some(&pin), AGENT_ID, &marks(6), now);

    // 1. The signature.
    let other = Signer::other().pin();
    refused_at(
        check(&known, Some(&other), AGENT_ID, &marks(6), now()),
        Step::Signature,
        "another key pinned",
    );
    refused_at(
        check(&known, None, AGENT_ID, &marks(6), now()),
        Step::Signature,
        "no pin",
    );
    refused_at(at(&json!("a string"), now()), Step::Signature, "no object");

    // 2. The agent.
    refused_at(
        check(
            &known,
            Some(&pin),
            "01934abc-def0-7000-89ab-0000000000c2",
            &marks(6),
            now(),
        ),
        Step::Agent,
        "another agent's id",
    );
    let nobody = resigned(|c| drop(c.as_object_mut().unwrap().remove("agent_id")));
    refused_at(at(&nobody, now()), Step::Agent, "no agent");

    // 3. The time: each bound, and one step past it.
    let accepted = |verdict: Verdict, what: &str| {
        assert!(
            matches!(verdict, Verdict::Accepted(_)),
            "{what}: {verdict:?}"
        )
    };
    accepted(
        at(&known, time("2026-12-25T09:55:00.000Z")),
        "5 minutes ahead",
    );
    refused_at(
        at(&known, time("2026-12-25T09:54:59.000Z")),
        Step::Time,
        "5 minutes and 1 second ahead",
    );
    accepted(
        at(&known, time("2026-12-25T10:15:00.000Z")),
        "at its expiry",
    );
    refused_at(
        at(&known, time("2026-12-25T10:15:00.001Z")),
        Step::Time,
        "expired by 1 ms",
    );
    let long = resigned(|c| c["expires_at"] = json!("2026-12-25T10:15:00.001Z"));
    refused_at(
        at(&long, now()),
        Step::Time,
        "an expiry 15 minutes and 1 ms after the issue",
    );
    let when = resigned(|c| c["issued_at"] = json!(1_798_192_800));
    refused_at(at(&when, now()), Step::Time, "a time that is no text");

    // 4. The sequence.
    refused_at(
        check(&known, Some(&pin), AGENT_ID, &marks(7), now()),
        Step::Replay,
        "a sequence equal to the last",
    );
    refused_at(
        check(&known, Some(&pin), AGENT_ID, &marks(8), now()),
        Step::Replay,
        "a sequence below the last",
    );

    // 5. The form.
    for (what, command) in [
        ("an unknown member", resigned(|c| c["note"] = json!("x"))),
        (
            "an unknown action",
            resigned(|c| {
                c["action"] = json!("reboot");
                c["params"] = json!({});
            }),
        ),
        (
            "a kill without a param",
            resigned(|c| drop(c["params"].as_object_mut().unwrap().remove("created_time"))),
        ),
        (
            "a kill with one param more",
            resigned(|c| c["params"]["children"] = json!(true)),
        ),
        (
            "a pid past 32 bits",
            resigned(|c| c["params"]["pid"] = json!(4_294_967_296u64)),
        ),
        (
            "a creation time that is a number",
            resigned(|c| c["params"]["created_time"] = json!(1_798_192_800)),
        ),
        (
            "a creation time that is no decimal",
            resigned(|c| c["params"]["created_time"] = json!("+17")),
        ),
        (
            "an isolation with a param",
            resigned(|c| c["action"] = json!("isolate")),
        ),
        (
            "another version",
            resigned(|c| c["command_version"] = json!("2")),
        ),
        (
            "an id that is no UUIDv7",
            resigned(|c| c["command_id"] = json!("0199a3c4-5d6e-4f80-9a1b-2c3d4e5f6071")),
        ),
        (
            "no org",
            resigned(|c| drop(c.as_object_mut().unwrap().remove("org_id"))),
        ),
        (
            "a time without its milliseconds",
            resigned(|c| c["issued_at"] = json!("2026-12-25T10:00:00Z")),
        ),
        (
            "a sequence past 2^53 - 1",
            resigned(|c| c["sequence"] = json!(9_007_199_254_740_992u64)),
        ),
    ] {
        refused_at(at(&command, now()), Step::Form, what);
    }
}

/// The first failure is the one named: a command that fails them all is a
/// `signature`, then an `agent`, and so on (§4's order).
#[test]
fn response_ac_001_the_first_failure_is_the_one_named() {
    let pin = Signer::known().pin();
    let bad = |c: &mut Value| {
        c["note"] = json!("a member too many");
        c["sequence"] = json!(1);
        c["expires_at"] = json!("2026-12-25T10:00:30.000Z");
        c["agent_id"] = json!("01934abc-def0-7000-89ab-0000000000c2");
    };
    let mut command = resigned(bad);
    let valid = |command: &Value| check(command, Some(&pin), AGENT_ID, &marks(6), now());
    refused_at(valid(&command), Step::Agent, "all but the signature");
    command["org_id"] = json!("another");
    refused_at(valid(&command), Step::Signature, "all");
    let command = resigned(|c| {
        bad(c);
        c["agent_id"] = json!(AGENT_ID);
    });
    refused_at(valid(&command), Step::Time, "from the time on");
    let command = resigned(|c| {
        bad(c);
        c["agent_id"] = json!(AGENT_ID);
        c["expires_at"] = json!("2026-12-25T10:15:00.000Z");
    });
    refused_at(valid(&command), Step::Replay, "from the sequence on");
}

/// §4's known id: ignored once it passes steps 1 and 2, whatever the rest
/// would say, and refused when it does not pass them.
#[test]
fn response_ac_001_an_accepted_id_is_ignored_after_the_first_two_steps() {
    let known = fixture()["command"].clone();
    let pin = Signer::known().pin();
    let accepted = Marks {
        last_sequence: 7,
        accepted: vec![response::id(&known)],
    };
    let late = time("2026-12-25T10:40:00.000Z");
    let verdict = check(&known, Some(&pin), AGENT_ID, &accepted, late);
    assert_eq!(verdict, Verdict::Known(response::id(&known)));
    refused_at(
        check(&known, None, AGENT_ID, &accepted, late),
        Step::Signature,
        "with no pin",
    );
    refused_at(
        check(
            &known,
            Some(&pin),
            "01934abc-def0-7000-89ab-0000000000c2",
            &accepted,
            late,
        ),
        Step::Agent,
        "for another agent",
    );
}

/// Through the channel: each refusal is reported with its step and nothing
/// is asked of the host.
#[test]
fn response_ac_001_a_refusal_is_reported_and_acts_on_nothing() {
    let host = Host::new();
    let (channel, _guard) = response::start(response::setup(None, &host));
    let mut forged = response::kill(1, 100);
    forged["params"]["pid"] = json!(101);
    let mut other = response::unsigned(2, "isolate", json!({}));
    other["agent_id"] = json!("01934abc-def0-7000-89ab-0000000000c2");
    let other = Signer::known().sign(other);
    let old = Signer::known().sign(response::unsigned_at(
        Utc::now() - chrono::Duration::minutes(16),
        3,
        "release",
        json!({}),
    ));
    let form = Signer::known().sign(response::unsigned(4, "reboot", json!({})));
    let sequence = Signer::known().sign(response::unsigned(0, "isolate", json!({})));
    // One whose id is no UUID is logged and not reported (§Data contracts §2).
    let mut nameless = response::order(5, "isolate");
    nameless["command_id"] = json!("C:\\Users\\somebody");
    let commands = [&nameless, &forged, &other, &old, &sequence, &form].map(Value::clone);
    channel.offer(response::answer(&commands).as_bytes());

    let reported = response::wait_results(&channel, 5);
    let expected = [
        (response::id(&forged), Step::Signature),
        (response::id(&other), Step::Agent),
        (response::id(&old), Step::Time),
        (response::id(&sequence), Step::Replay),
        (response::id(&form), Step::Form),
    ];
    assert_eq!(reported.len(), expected.len(), "{reported:#?}");
    for (result, (id, step)) in reported.iter().zip(expected) {
        assert_eq!(result.command_id, id);
        assert_eq!(result.outcome, Outcome::Refused);
        assert_eq!(result.step, Some(step));
        assert_eq!(result.detail, None);
    }
    assert_eq!(host.calls(), [], "nothing is asked of the host");
    assert_eq!(
        channel.body().0.last_sequence,
        0,
        "and no sequence is taken"
    );
}

/// §Operational §4: refusals are kept in memory alone, the last 16.
#[test]
fn response_ac_001_the_last_sixteen_refusals_are_kept() {
    let host = Host::new();
    let (channel, _guard) = response::start(response::setup(None, &host));
    let forged: Vec<Value> = (1..=20)
        .map(|n| {
            let mut command = response::kill(n, n as u32);
            command["org_id"] = json!("another");
            command
        })
        .collect();
    let last = |channel: &cg_agent::response::Channel| {
        response::results(channel)
            .last()
            .map(|result| result.command_id.clone())
    };
    for few in forged.chunks(5) {
        channel.offer(response::answer(few).as_bytes());
        let expected = Some(response::id(few.last().unwrap()));
        assert!(response::eventually(Duration::from_secs(10), || {
            last(&channel) == expected
        }));
    }
    let kept: Vec<String> = response::results(&channel)
        .iter()
        .map(|result| result.command_id.clone())
        .collect();
    let expected: Vec<String> = forged[4..].iter().map(response::id).collect();
    assert_eq!(kept, expected);
}

#[test]
fn response_ac_001_a_ninth_command_of_an_answer_is_left() {
    let host = Host::new();
    let (channel, _guard) = response::start(response::setup(None, &host));
    let commands: Vec<Value> = (1..=9).map(|n| response::kill(n, 100 + n as u32)).collect();
    channel.offer(response::answer(&commands).as_bytes());
    assert!(host.wait_calls(COMMANDS_PER_ANSWER, Duration::from_secs(10)));
    response::wait_results(&channel, COMMANDS_PER_ANSWER);
    std::thread::sleep(Duration::from_millis(200));
    let pids: Vec<u32> = host
        .calls()
        .iter()
        .map(|call| match call {
            Call::Kill(target) => target.pid,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(pids, (101..=108).collect::<Vec<u32>>(), "eight, in order");
    assert_eq!(channel.body().0.last_sequence, 8);
}
