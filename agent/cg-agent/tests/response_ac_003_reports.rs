//! SPEC-037 response_ac_003 (the reports), against the TLS mock: a report is
//! in every body until a `2xx`, and in none after; it makes a POST due at
//! once and leaves the heartbeat's timeline where it was; `commands` in a
//! `503` and in a `500` are obeyed; those that answer the final request are
//! not; `command_state` is in every body.

mod common;
mod response;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cg_agent::etw::EventRing;
use cg_agent::response::{Acts, Setup};
use cg_agent::{Capture, SecureOptions};
use response::{command_results, command_state, Host, AGENT_ID};
use serde_json::{json, Value};

const BOUND: Duration = Duration::from_secs(10);

/// The agent in process, its channel `setup`, against `url`.
struct Agent {
    stop: tokio::sync::oneshot::Sender<()>,
    run: tokio::task::JoinHandle<Result<cg_agent::StopOutcome, cg_agent::errors::AgentError>>,
    _anchor: tempfile::NamedTempFile,
}

impl Agent {
    async fn stop(self) {
        self.stop.send(()).expect("the agent runs");
        self.run.await.expect("join").expect("a clean stop");
    }
}

fn agent(
    pki: &common::TlsTestPki,
    url: &str,
    interval_seconds: u64,
    ring: &Arc<EventRing>,
    setup: Setup,
) -> Agent {
    let common::SecureFixture {
        mut config,
        identity,
        trust_anchor,
    } = common::secure_fixture(url, pki);
    config.heartbeat.interval_seconds = interval_seconds;
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let run = tokio::spawn(cg_agent::run_secure_with(
        config,
        identity,
        Capture::Ring(Arc::clone(ring)),
        async move {
            let _ = stopped.await;
            Some(Duration::from_secs(20)).into()
        },
        SecureOptions {
            sets: None,
            response: setup,
            power: Arc::default(),
        },
    ));
    Agent {
        stop,
        run,
        _anchor: trust_anchor,
    }
}

fn setup(host: &Arc<Host>) -> Setup {
    Setup::service(response::pinned(None), Arc::clone(host) as Arc<dyn Acts>)
}

fn ring() -> Arc<EventRing> {
    Arc::new(EventRing::new(65536))
}

/// Answer the first request with `commands`, the others without.
fn once(commands: Vec<Value>) -> common::AnswerBody {
    let asked = AtomicUsize::new(0);
    Arc::new(move |_, _| {
        (asked.fetch_add(1, Ordering::SeqCst) == 0).then(|| response::answer(&commands))
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_003_a_report_is_in_every_body_until_a_2xx_and_in_none_after() {
    let pki = common::generate_test_pki(AGENT_ID);
    // The first two bodies with a report are answered 503.
    let refused = Arc::new(AtomicUsize::new(0));
    let responder: common::Responder = {
        let refused = Arc::clone(&refused);
        Arc::new(move |envelope: &Value| {
            (!command_results(envelope).is_empty() && refused.fetch_add(1, Ordering::SeqCst) < 2)
                .then_some(503)
        })
    };
    let mock = common::TlsMockServer::start_with_responder(&pki, responder).await;
    let order = response::kill(1, 100);
    mock.set_answer_body(once(vec![order.clone()]));
    let host = Host::new();
    let agent = agent(&pki, &mock.base_url, 1, &ring(), setup(&host));
    assert!(
        common::wait_until(BOUND, || {
            let attempts = mock.attempts();
            let last = attempts
                .iter()
                .rposition(|a| !command_results(&a.envelope).is_empty());
            last.is_some_and(|last| attempts.len() >= last + 3)
        })
        .await,
        "two bodies after the report"
    );
    agent.stop().await;

    let attempts = mock.attempts();
    let carried: Vec<bool> = attempts
        .iter()
        .map(|a| !command_results(&a.envelope).is_empty())
        .collect();
    let first = carried.iter().position(|c| *c).expect("a report");
    assert_eq!(
        attempts[first..first + 3]
            .iter()
            .map(|a| a.status)
            .collect::<Vec<_>>(),
        [503, 503, 200],
        "the bodies of the report"
    );
    assert!(carried[first..first + 3].iter().all(|c| *c), "{carried:?}");
    assert!(
        carried[first + 3..].iter().all(|c| !*c),
        "in none after its 2xx: {carried:?}"
    );
    let result = &command_results(&attempts[first].envelope)[0];
    assert_eq!(result["command_id"], order["command_id"]);
    assert_eq!(result["outcome"], "done");
    assert_eq!(result["detail"], Value::Null, "present and null");
    assert!(result.as_object().unwrap().contains_key("step"));
    assert_eq!(result["at"].as_str().unwrap().len(), 24, "{result}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_003_a_report_makes_a_post_due_at_once_on_the_same_timeline() {
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    mock.set_answer_body(once(vec![response::kill(1, 100)]));
    let host = Host::new();
    let started = Instant::now();
    let agent = agent(&pki, &mock.base_url, 4, &ring(), setup(&host));
    assert!(common::wait_until(2 * BOUND, || mock.received_count() >= 4).await);
    agent.stop().await;
    let at: Vec<Duration> = mock
        .attempts()
        .iter()
        .map(|a| a.at.duration_since(started))
        .collect();
    let attempts = mock.attempts();
    assert_eq!(command_results(&attempts[1].envelope).len(), 1);
    assert!(
        at[1] < Duration::from_millis(3000),
        "the report does not wait for the 4 s tick: {at:?}"
    );
    // The ticks stay at 4 s and 8 s, each a heartbeat of its own.
    for (index, tick) in [(2, 4.0f64), (3, 8.0)] {
        let off = (at[index].as_secs_f64() - tick).abs();
        assert!(off < 1.5, "tick at {tick} s: {at:?}");
    }
}

/// An order reaches its host while the store is down (§Data contracts §3).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_003_commands_in_a_503_and_in_a_500_are_obeyed() {
    for status in [503u16, 500] {
        let pki = common::generate_test_pki(AGENT_ID);
        let mock =
            common::TlsMockServer::start_with_responder(&pki, Arc::new(move |_| Some(status)))
                .await;
        mock.set_answer_body(once(vec![response::kill(1, 100)]));
        let host = Host::new();
        let agent = agent(&pki, &mock.base_url, 1, &ring(), setup(&host));
        let obeyed = common::wait_until(BOUND, || host.calls().len() == 1).await;
        assert!(obeyed, "the order in a {status}");
        let reported = common::wait_until(BOUND, || {
            mock.attempts()
                .iter()
                .any(|a| !command_results(&a.envelope).is_empty())
        })
        .await;
        assert!(reported, "and its report");
        agent.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_003_commands_that_answer_the_final_request_are_not_obeyed() {
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    mock.set_answer_body(Arc::new(|envelope, _| {
        (common::envelope_status(envelope) == "going_offline")
            .then(|| response::answer(&[response::kill(1, 100)]))
    }));
    let host = Host::new();
    let agent = agent(&pki, &mock.base_url, 1, &ring(), setup(&host));
    assert!(common::wait_until(BOUND, || mock.received_count() >= 1).await);
    agent.stop().await;
    let last = mock.received().last().cloned().expect("a final request");
    assert_eq!(common::envelope_status(&last), "going_offline");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(host.calls(), []);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_003_the_state_is_in_every_body() {
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    mock.set_answer_body(once(vec![response::order(5, "isolate")]));
    let host = Host::new();
    let ring = ring();
    common::enqueue_launches(&ring, 1..=1500);
    let agent = agent(&pki, &mock.base_url, 1, &ring, setup(&host));
    assert!(common::wait_until(BOUND, || mock.received_count() >= 4).await);
    agent.stop().await;

    let received = mock.received();
    let key_id = response::Signer::known().pin().id().to_string();
    assert_eq!(
        command_state(&received[0]),
        json!({
            "key_id": key_id,
            "last_sequence": 0,
            "isolation": "none",
            "isolation_since": null,
        }),
        "the first body, before any order"
    );
    assert!(received
        .iter()
        .any(|envelope| !common::envelope_events(envelope).is_empty()));
    for envelope in &received {
        let state = command_state(envelope);
        assert_eq!(state["key_id"], key_id, "{state}");
        assert_eq!(state.as_object().expect("an object").len(), 4);
    }
    let last = received.last().unwrap();
    assert_eq!(common::envelope_status(last), "going_offline");
    let state = command_state(last);
    assert_eq!(state["last_sequence"], 5);
    assert_eq!(state["isolation"], "isolated");
    assert_eq!(state["isolation_since"].as_str().unwrap().len(), 24);
}

/// §Data contracts §2: at most 16 in a body, the earliest first, the rest in
/// the next one, which is due at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_003_a_body_carries_sixteen_reports_and_the_next_one_the_rest() {
    let pki = common::generate_test_pki(AGENT_ID);
    // Three answers carry eight orders each; no body is accepted before the
    // third, nor before one is full: the acts are not done all at once.
    let orders: Vec<Value> = (1..=24).map(|n| response::kill(n, n as u32)).collect();
    let batches: Vec<Vec<Value>> = orders.chunks(8).map(<[Value]>::to_vec).collect();
    let answers = Arc::new(Mutex::new(batches));
    let left = Arc::clone(&answers);
    let accepts = AtomicBool::new(false);
    let mock = common::TlsMockServer::start_with_responder(
        &pki,
        Arc::new(move |envelope| {
            if left.lock().unwrap().is_empty() && command_results(envelope).len() >= 16 {
                accepts.store(true, Ordering::SeqCst);
            }
            (!accepts.load(Ordering::SeqCst)).then_some(503)
        }),
    )
    .await;
    let left = Arc::clone(&answers);
    mock.set_answer_body(Arc::new(move |_, status| {
        let mut left = left.lock().unwrap();
        (status == 503 && !left.is_empty()).then(|| response::answer(&left.remove(0)))
    }));
    let host = Host::new();
    // The next tick is a minute away: the reports make their own POSTs due.
    let agent = agent(&pki, &mock.base_url, 60, &ring(), setup(&host));
    assert!(
        common::wait_until(Duration::from_secs(20), || {
            mock.received()
                .iter()
                .map(|e| command_results(e).len())
                .sum::<usize>()
                >= 24
        })
        .await,
        "{:?}",
        mock.received()
            .iter()
            .map(|e| command_results(e).len())
            .collect::<Vec<_>>()
    );
    agent.stop().await;
    let bodies: Vec<Vec<Value>> = mock
        .received()
        .iter()
        .map(command_results)
        .filter(|results| !results.is_empty())
        .collect();
    assert!(bodies.iter().all(|results| results.len() <= 16));
    assert_eq!(bodies[0].len(), 16, "a full body first");
    let ids = |of: &[Value]| -> Vec<String> { of.iter().map(response::id).collect() };
    assert_eq!(ids(&bodies.concat()), ids(&orders), "the earliest first");
}

/// Whoever answers the agent can send it bad orders without end: their
/// refusals do not make the agent and the server call each other in a loop,
/// which would bury the lines that say it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_003_refusals_without_end_do_not_hurry_the_agent() {
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    mock.set_answer_body(Arc::new(|_, _| {
        let mut forged = response::kill(1, 100);
        forged["params"]["pid"] = json!(101);
        Some(response::answer(&[forged]))
    }));
    let host = Host::new();
    let agent = agent(&pki, &mock.base_url, 1, &ring(), setup(&host));
    assert!(
        common::wait_until(BOUND, || mock
            .received()
            .iter()
            .any(|e| !command_results(e).is_empty()))
        .await
    );
    let (began, before) = (Instant::now(), mock.received_count());
    tokio::time::sleep(Duration::from_secs(3)).await;
    let ticks = began.elapsed().as_secs() as usize + 1;
    let sent = mock.received_count() - before;
    assert!(sent <= ticks + 1, "{sent} requests in {ticks} s");
    agent.stop().await;
    assert_eq!(host.calls(), []);
}

/// Nor does the acknowledgement of a report hurry the refusal that came
/// after it: it goes with the next regular POST.
#[test]
fn response_ac_003_an_acknowledgement_does_not_hurry_a_refusal() {
    let host = Host::new();
    let (channel, _guard) = response::start(setup(&host));
    let forge = |n: u64| {
        let mut forged = response::kill(n, 100);
        forged["params"]["pid"] = json!(101);
        channel.offer(response::answer(&[forged]).as_bytes());
    };
    forge(1);
    let sent = response::wait_results(&channel, 1);
    // Within 30 seconds of the first one, while its POST is in flight.
    forge(2);
    response::wait_results(&channel, 2);
    channel.acknowledged(&sent);
    assert!(!channel.report_due(), "the second waits for the next POST");
    assert_eq!(channel.body().1.len(), 1, "which carries it");

    // The report of an order the agent took is due at once.
    channel.offer(response::answer(&[response::kill(3, 100)]).as_bytes());
    assert!(response::eventually(BOUND, || channel.report_due()));
}

/// An answer the channel can make nothing of changes nothing: no body, one
/// that is not JSON, and members of another form.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_ac_003_an_answer_of_another_form_is_an_answer_without_commands() {
    let pki = common::generate_test_pki(AGENT_ID);
    let mock = common::TlsMockServer::start(&pki, common::TlsMockMode::Normal).await;
    let bodies = [
        "",
        "not JSON",
        "[1, 2]",
        "{\"status\":\"ok\"}",
        "{\"commands\":null}",
        "{\"commands\":{\"a\":1}}",
        "{\"commands\":[]}",
        "{\"commands\":[1,\"x\",null,[],{}]}",
    ];
    let asked = AtomicUsize::new(0);
    mock.set_answer_body(Arc::new(move |_, _| {
        let nth = asked.fetch_add(1, Ordering::SeqCst);
        bodies.get(nth).map(|body| body.to_string())
    }));
    let host = Host::new();
    let ring = ring();
    let agent = agent(&pki, &mock.base_url, 1, &ring, setup(&host));
    assert!(common::wait_until(Duration::from_secs(20), || mock.received_count() > 8).await);
    agent.stop().await;
    assert_eq!(host.calls(), []);
    for envelope in mock.received() {
        assert_eq!(command_results(&envelope), Vec::<Value>::new());
    }
}
