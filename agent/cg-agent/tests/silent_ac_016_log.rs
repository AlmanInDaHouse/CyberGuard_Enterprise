//! SPEC-036 silent_ac_016 (its Amendment 2026-12-25, §1): the log has one
//! `info` line when the computer goes to sleep and one when it is back, with
//! nothing else in them. The log takes a global subscriber, so this binary
//! holds this one test.

mod agent_log;

use std::sync::Arc;
use std::time::{Duration, Instant};

use cg_agent::power::Power;
use cg_agent::power::PowerEvent::{DisplayOff, DisplayOn, Resume, Suspend};
use serde_json::{json, Value};

const ASLEEP: &str = "the computer is going to sleep";
const AWAKE: &str = "the computer is awake";

fn lines(log: &agent_log::LogBuffer) -> Vec<Value> {
    String::from_utf8_lossy(&log.0.lock().unwrap())
        .lines()
        .map(|line| serde_json::from_str(line).expect("a JSON line"))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_ac_016_one_line_for_the_suspend_and_one_for_the_resume() {
    let log = agent_log::capture_agent_log();
    let power = Arc::new(Power::default());
    // Before the delivery loop runs, as during an enrollment, there is no one
    // to make a request, and the handler does not wait for one.
    let since = Instant::now();
    power.told(Suspend);
    assert!(since.elapsed() < Duration::from_millis(500));
    // Windows says a resume twice when a person woke the computer.
    power.told(Resume);
    power.told(Resume);
    // A display that turns off and on is not written down: that would say
    // when someone was at the computer. A suspend while it is off is, and the
    // display that ends it.
    power.told(DisplayOn);
    power.told(DisplayOff);
    power.told(DisplayOn);
    power.told(DisplayOff);
    power.told(Suspend);
    power.told(DisplayOn);

    let said = Arc::clone(&power);
    let task = tokio::spawn(async move { said.log_changes().await });
    let deadline = Instant::now() + Duration::from_secs(10);
    while lines(&log).len() < 4 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // One told while the task waits is logged too.
    power.told(Suspend);
    while lines(&log).len() < 5 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    task.abort();

    let lines = lines(&log);
    let messages: Vec<&Value> = lines
        .iter()
        .map(|line| &line["fields"]["message"])
        .collect();
    assert_eq!(messages, [ASLEEP, AWAKE, ASLEEP, AWAKE, ASLEEP]);
    for line in &lines {
        assert_eq!(line["level"], "INFO");
        assert_eq!(
            line["fields"],
            json!({ "message": line["fields"]["message"] }),
            "and no more data"
        );
    }
}
