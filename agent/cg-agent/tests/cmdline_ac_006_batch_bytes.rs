//! SPEC-021 cmdline_ac_006, the agent's part — a POST's events stay within
//! 3 MiB of JSON (§Data contracts §3). The server's part, that it takes the
//! largest such POST, is `services/ingest/test/`'s.
//!
//! Synthetic records through the two callbacks' own code, then the delivery
//! loop against the TLS mock. No ETW.

mod common;
mod kernel_join;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use cg_agent::delivery::{MAX_BATCH_BYTES, MAX_BATCH_EVENTS, MAX_BATCH_LATENCY};
use cg_agent::etw::Waits;
use cg_agent::Capture;
use kernel_join::{kernel_record, launch, Fed, FILETIME_BASE};
use serde_json::Value;

const LAUNCHES: u32 = MAX_BATCH_EVENTS as u32;

/// A UTF-16 unit that takes the most bytes in JSON, six.
const WIDEST: &str = "\u{1}";

/// The longest path Windows gives, its last segment the longest name.
fn longest_path() -> String {
    let name = WIDEST.repeat(255);
    format!("{}\\{name}", WIDEST.repeat(32_767 - 256))
}

fn json_bytes(event: &Value) -> usize {
    event.to_string().len()
}

/// 1024 Launches with the longest line, path and name are far more than one
/// POST takes. They go in order in several, each as long as the limit lets it
/// be, and none is dropped or cut.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cmdline_ac_006_a_post_takes_its_events_up_to_3_mib() {
    let path = longest_path();
    let line = WIDEST.repeat(1024);
    let fed = Fed::new(65536);
    for pid in 1..=LAUNCHES {
        let mut raw = launch(pid, FILETIME_BASE);
        raw.image_file_name.clone_from(&path);
        fed.dispatch(raw);
        fed.join
            .kernel_record(kernel_record(pid, FILETIME_BASE, &line, "S-1-5-18"));
    }
    assert_eq!(fed.ring.len(), MAX_BATCH_EVENTS);
    // Old enough to leave one POST after another, with no tick.
    fed.clock.advance(MAX_BATCH_LATENCY);

    let pki = common::generate_test_pki(common::TEST_AGENT_ID);
    // Accepted as they are: to check the signatures of 200 MiB of bodies takes
    // a debug build longer than the rest of the test, and is not its subject.
    let accepting: common::Responder = Arc::new(|_| Some(200));
    let mock = common::TlsMockServer::start_with_responder(&pki, accepting).await;
    let agent = common::start_secure_agent(
        &pki,
        &mock.base_url,
        3600,
        Capture::Ring(Arc::clone(&fed.ring)),
    );
    // The ring empties when its last events are taken; the stop then sends
    // their POST again if it was in flight, under the same number.
    let taken = || fed.ring.is_empty();
    assert!(
        common::wait_until(Duration::from_secs(300), taken).await,
        "{} events left",
        fed.ring.len()
    );
    agent.stop().await.expect("clean stop");

    assert_eq!(MAX_BATCH_BYTES, 3_145_728);
    let posts: BTreeMap<u64, Vec<Value>> = mock
        .attempts()
        .iter()
        .map(|post| &post.envelope)
        .map(|post| {
            (
                common::envelope_sequence(post),
                common::envelope_events(post),
            )
        })
        .filter(|(_, events)| !events.is_empty())
        .collect();
    let sizes: Vec<Vec<usize>> = posts
        .values()
        .map(|events| events.iter().map(json_bytes).collect())
        .collect();
    for (at, post) in sizes.iter().enumerate() {
        let size: usize = post.iter().sum();
        assert!(size <= MAX_BATCH_BYTES, "POST {at}: {size} bytes");
        if let Some(next) = sizes.get(at + 1) {
            assert!(
                size + next[0] > MAX_BATCH_BYTES,
                "POST {at} had room for the next event"
            );
        }
        assert!(post.iter().all(|event| *event < 256 * 1024), "{post:?}");
    }

    let sent: Vec<&Value> = posts.values().flatten().collect();
    let pids: Vec<u64> = sent
        .iter()
        .filter_map(|event| event.pointer("/process/pid").and_then(Value::as_u64))
        .collect();
    assert_eq!(pids, (1..=u64::from(LAUNCHES)).collect::<Vec<_>>());
    for event in sent {
        assert_eq!(event["process"]["image_file_name"], path.as_str());
        assert_eq!(event["process"]["command_line"], line.as_str());
    }
    assert_eq!(fed.ring.events_dropped_total(), 0);
}

/// The event that would pass the limit goes back to the head. In a ring that
/// filled meanwhile it is still the oldest, so it is the one dropped, and
/// counted.
#[test]
fn cmdline_ac_006_the_event_left_for_the_next_post_stays_the_oldest() {
    let pids = |fed: &Fed| -> Vec<u32> {
        fed.ring
            .snapshot_events()
            .iter()
            .filter_map(|event| event.as_process().map(|event| event.pid))
            .collect()
    };
    let fed = Fed::new(2);
    fed.launch(1);
    fed.launch(2);
    let (at, first) = fed.ring.take_ready(Waits::Over).expect("the oldest");
    fed.ring.put_back(at, first);
    assert_eq!(pids(&fed), [1, 2]);

    let (at, first) = fed.ring.take_ready(Waits::Over).expect("the oldest");
    fed.launch(3);
    fed.ring.put_back(at, first);
    assert_eq!(pids(&fed), [2, 3]);
    assert_eq!(fed.ring.events_dropped_total(), 1);
}
