//! SPEC-037 response_ac_001, the log (§Operational §4 and §11): a refusal for
//! the signature is an `error` line, which no server can hide; no line of the
//! channel's names a path, an account or what a refused command says in place
//! of its id. The log takes a global subscriber, so this binary holds this
//! one test.

mod agent_log;
mod response;

use std::time::Duration;

use response::Host;
use serde_json::{json, Value};

#[test]
fn response_ac_001_a_bad_signature_is_an_error_line_and_no_line_names_a_path() {
    let log = agent_log::capture_agent_log();
    let host = Host::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("response.json");
    let (channel, _guard) = response::start(response::setup(Some(&path), &host));

    let mut forged = response::kill(1, 100);
    forged["params"]["pid"] = json!(101);
    let mut nameless = response::kill(2, 100);
    nameless["command_id"] = json!("C:\\Users\\somebody\\tool.exe");
    let good = response::kill(3, 100);
    let commands = [&forged, &nameless, &good].map(Value::clone);
    channel.offer(response::answer(&commands).as_bytes());
    response::wait_results(&channel, 2);

    let lines = || -> Vec<Value> {
        String::from_utf8_lossy(&log.0.lock().unwrap())
            .lines()
            .map(|line| serde_json::from_str(line).expect("a JSON line"))
            .collect()
    };
    assert!(
        response::eventually(Duration::from_secs(5), || lines()
            .iter()
            .any(|line| line["fields"]["outcome"] == "done")),
        "the obeyed order is a line: {:#?}",
        lines()
    );
    let lines = lines();
    let refusals: Vec<&Value> = lines
        .iter()
        .filter(|line| line["fields"]["step"] == "signature")
        .collect();
    assert_eq!(refusals.len(), 2, "{lines:#?}");
    for refusal in &refusals {
        assert_eq!(refusal["level"], "ERROR");
    }
    assert_eq!(
        refusals[0]["fields"]["command_id"],
        response::id(&forged),
        "the forged order's id"
    );
    assert!(
        refusals[1]["fields"].get("command_id").is_none(),
        "an id that is no UUID is not repeated: {}",
        refusals[1]
    );
    let text = String::from_utf8_lossy(&log.0.lock().unwrap()).into_owned();
    for word in ["tool.exe", "somebody", "response.json"] {
        assert!(!text.contains(word), "{word} in the log: {text}");
    }
}
