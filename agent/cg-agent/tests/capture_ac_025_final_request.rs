//! SPEC-017 capture_ac_025 (its Amendment 2026-12-24): the agent's log says
//! what became of the final request of a stop. Five stops of the secure run
//! against the TLS mock: a final POST that gets no answer, one answered `401`
//! with a reason, one `400` without one, one `503`, and one delivered. The log
//! takes a global subscriber, so this binary holds this one test, which reads
//! each stop's lines apart.

mod agent_log;
mod common;

use std::sync::Arc;
use std::time::Duration;

use cg_agent::etw::EventRing;
use cg_agent::service::STOP_DEADLINE;
use cg_agent::{Capture, StopOutcome};
use serde_json::Value;

const AGENT_ID: &str = "01934abc-def0-7000-89ab-0000000000c1";
const FINAL: &str = "final request";
const NOT_DELIVERED: &str = "final request not delivered";
const LOST: &str = "events not delivered before shutdown are lost";
const STOPPING: &str = "agent stopping";

/// A secure run whose one heartbeat before the stop has been answered, with
/// no other due and a request timeout of one second.
struct Run {
    ring: Arc<EventRing>,
    stop: tokio::sync::oneshot::Sender<()>,
    join: tokio::task::JoinHandle<Result<StopOutcome, cg_agent::errors::AgentError>>,
    log: agent_log::LogBuffer,
    _anchor: tempfile::NamedTempFile,
}

impl Run {
    async fn start(
        log: &agent_log::LogBuffer,
        pki: &common::TlsTestPki,
        mock: &common::TlsMockServer,
    ) -> Self {
        log.0.lock().unwrap().clear();
        let mut fixture = common::secure_fixture(&mock.base_url, pki);
        fixture.config.heartbeat.interval_seconds = 3600;
        fixture.config.heartbeat.request_timeout_seconds = 1;
        let ring = Arc::new(EventRing::new(65536));
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let join = tokio::spawn(cg_agent::run_secure_within(
            fixture.config,
            fixture.identity,
            Capture::Ring(Arc::clone(&ring)),
            async move {
                let _ = stopped.await;
            },
            Some(STOP_DEADLINE),
            None,
        ));
        assert!(
            common::wait_until(Duration::from_secs(10), || {
                agent_log::heartbeat_answered(log, 1)
            })
            .await,
            "the first heartbeat's answer accepted"
        );
        Run {
            ring,
            stop,
            join,
            log: log.clone(),
            _anchor: fixture.trust_anchor,
        }
    }

    /// Stop the run; its outcome and its log's lines, in order.
    async fn stopped(self) -> (StopOutcome, Vec<Value>) {
        self.stop.send(()).expect("stop");
        let outcome = tokio::time::timeout(Duration::from_secs(20), self.join)
            .await
            .expect("the stop ends")
            .expect("join")
            .expect("a stop outcome");
        let text = String::from_utf8_lossy(&self.log.0.lock().unwrap()).into_owned();
        let lines = text
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect();
        (outcome, lines)
    }
}

/// Where the one line with `message` is, and the line.
fn the_line<'a>(lines: &'a [Value], message: &str) -> (usize, &'a Value) {
    let mut found = lines.iter().enumerate().filter(|(_, line)| {
        line.pointer("/fields/message").and_then(Value::as_str) == Some(message)
    });
    let first = found
        .next()
        .unwrap_or_else(|| panic!("no line {message:?} in {lines:#?}"));
    assert!(found.next().is_none(), "one line {message:?}: {lines:#?}");
    first
}

fn has(lines: &[Value], message: &str) -> bool {
    lines
        .iter()
        .any(|line| line.pointer("/fields/message").and_then(Value::as_str) == Some(message))
}

fn number(line: &Value, field: &str) -> Option<u64> {
    line["fields"][field].as_u64()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capture_ac_025_the_log_says_what_became_of_the_final_request() {
    let log = agent_log::capture_agent_log();
    let pki = common::generate_test_pki(AGENT_ID);

    // No answer: a batch in flight at the stop, and three events behind it.
    let responder: common::Responder =
        Arc::new(|envelope| (common::envelope_sequence(envelope) > 1).then_some(common::STALL));
    let mock = common::TlsMockServer::start_with_responder(&pki, responder).await;
    let run = Run::start(&log, &pki, &mock).await;
    common::enqueue_launches(&run.ring, 1..=4);
    assert!(
        common::wait_until(Duration::from_secs(15), || mock.attempts().len() >= 2).await,
        "the events' own request, which gets no answer"
    );
    common::enqueue_launches(&run.ring, 5..=7);
    let (outcome, lines) = run.stopped().await;
    assert_eq!(outcome, StopOutcome::Completed { undelivered: 7 });

    let (started, request) = the_line(&lines, FINAL);
    assert_eq!(request["level"], "INFO");
    assert_eq!(number(request, "sequence_number"), Some(2));
    assert_eq!(number(request, "events_count"), Some(4), "the batch's");
    assert_eq!(number(request, "events_left"), Some(3), "the ring's");
    assert_eq!(number(request, "timeout_ms"), Some(1000));

    let (failed, failure) = the_line(&lines, NOT_DELIVERED);
    assert_eq!(failure["level"], "WARN");
    assert_eq!(number(failure, "sequence_number"), Some(2));
    assert!(
        number(failure, "elapsed_ms").is_some_and(|elapsed| elapsed >= 1000),
        "at least the timeout: {failure}"
    );
    assert_eq!(failure["fields"]["error"], "request timed out");
    assert!(failure["fields"].get("response_status").is_none());

    let (lost, loss) = the_line(&lines, LOST);
    assert_eq!(number(loss, "events_undelivered"), Some(7));
    let (stopping, _) = the_line(&lines, STOPPING);
    assert!(
        started < failed && failed < lost && lost < stopping,
        "in this order: {lines:#?}"
    );

    // A 401 that names its reason.
    let responder: common::Responder =
        Arc::new(|envelope| (common::envelope_status(envelope) == "going_offline").then_some(401));
    let mock = common::TlsMockServer::start_with_responder(&pki, responder).await;
    mock.set_refusal_reason("unknown_agent");
    let run = Run::start(&log, &pki, &mock).await;
    common::enqueue_launches(&run.ring, 1..=4);
    let (outcome, lines) = run.stopped().await;
    assert_eq!(outcome, StopOutcome::Completed { undelivered: 4 });

    let (_, request) = the_line(&lines, FINAL);
    assert_eq!(number(request, "events_count"), Some(4));
    assert_eq!(number(request, "events_left"), Some(0));
    let (_, failure) = the_line(&lines, NOT_DELIVERED);
    assert_eq!(failure["level"], "WARN");
    assert_eq!(number(failure, "sequence_number"), Some(2));
    assert_eq!(number(failure, "response_status"), Some(401));
    assert_eq!(failure["fields"]["reason"], "unknown_agent");
    assert!(number(failure, "elapsed_ms").is_some());
    assert!(failure["fields"].get("error").is_none());

    // A 400 that names none, and a 503, which the agent takes as a failure
    // to try again.
    for (status, error) in [(400, None), (503, Some("server status 503"))] {
        let responder: common::Responder = Arc::new(move |envelope| {
            (common::envelope_status(envelope) == "going_offline").then_some(status)
        });
        let mock = common::TlsMockServer::start_with_responder(&pki, responder).await;
        let run = Run::start(&log, &pki, &mock).await;
        common::enqueue_launches(&run.ring, 1..=4);
        let (outcome, lines) = run.stopped().await;
        assert_eq!(outcome, StopOutcome::Completed { undelivered: 4 });

        let (_, failure) = the_line(&lines, NOT_DELIVERED);
        assert_eq!(failure["level"], "WARN");
        assert!(number(failure, "elapsed_ms").is_some());
        assert_eq!(
            failure["fields"].get("error").and_then(Value::as_str),
            error
        );
        let answered = error.is_none().then_some(u64::from(status));
        assert_eq!(number(failure, "response_status"), answered);
        assert!(failure["fields"].get("reason").is_none(), "{failure}");
    }

    // Delivered.
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    let run = Run::start(&log, &pki, &mock).await;
    common::enqueue_launches(&run.ring, 1..=4);
    let (outcome, lines) = run.stopped().await;
    assert_eq!(outcome, StopOutcome::Completed { undelivered: 0 });

    let (_, request) = the_line(&lines, FINAL);
    assert_eq!(number(request, "events_count"), Some(4));
    assert!(!has(&lines, NOT_DELIVERED), "{lines:#?}");
    assert!(!has(&lines, LOST), "{lines:#?}");
}
