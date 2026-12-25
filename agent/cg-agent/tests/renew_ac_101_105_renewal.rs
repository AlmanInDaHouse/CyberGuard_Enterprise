//! SPEC-025's agent half, renew_ac_101 to renew_ac_105: the renewal
//! decision, the request, the swap and its refusals, against a test server
//! that keeps the agent's row as ingest does (`renew_server`). The agent
//! runs the console's secure path in-process, its identity on disk in a
//! temporary directory (SPEC-024 Amendment 2026-11-30, item 8), its
//! certificate ending a chosen number of days from today.
//!
//! Each test runs on one thread, so that a thread-local log subscriber sees
//! the agent's lines.
//!
//! The last one is SPEC-036's silent_ac_016, here for this file's server: a
//! suspend while a renewal is under way.

mod common;
mod renew_server;

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cg_agent::config::AgentConfig;
use cg_agent::crypto::AgentKeypair;
use cg_agent::enrollment::EnrolledIdentity;
use cg_agent::errors::AgentError;
use cg_agent::renewal::Schedule;
use chrono::{DateTime, Utc};
use renew_server::{der_of, Plan, RenewPki, RenewServer, Restore, Variant};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tracing_subscriber::fmt::MakeWriter;

const AGENT_ID: &str = "01934abc-def0-7000-89ab-0000000000c5";

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl io::Write for Logs {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Logs {
    type Writer = Logs;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

impl Logs {
    fn lines(&self) -> Vec<serde_json::Value> {
        String::from_utf8_lossy(&self.0.lock().unwrap())
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect()
    }

    /// A line at `level` whose message is `message`.
    fn has(&self, level: &str, message: &str) -> Option<serde_json::Value> {
        self.lines()
            .into_iter()
            .find(|line| line["level"] == level && line["fields"]["message"] == message)
    }
}

fn subscriber(logs: &Logs) -> tracing::subscriber::DefaultGuard {
    tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_max_level(tracing::Level::INFO)
            .json()
            .finish(),
    )
}

/// An enrolled console agent: its directory, configuration and first pair.
struct Endpoint {
    dir: tempfile::TempDir,
    config: AgentConfig,
    pubkey: [u8; 32],
    cert_pem: String,
}

impl Endpoint {
    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn next_files(&self) -> Vec<PathBuf> {
        ["cert.pem.next", "key.dat.next", "identity.json.next"]
            .into_iter()
            .map(|name| self.path(name))
            .filter(|path| path.exists())
            .collect()
    }

    fn cert_on_disk(&self) -> Vec<u8> {
        der_of(&std::fs::read_to_string(self.path("cert.pem")).expect("cert.pem"))
    }
}

/// An agent enrolled with a certificate that ends `days` from today, whose
/// `identity.json` says it ends in 2099.
fn endpoint(pki: &RenewPki, server_url: &str, days: i64) -> Endpoint {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("server-ca.pem"), &pki.trust_anchor_pem).expect("anchor");
    let text = common::enrollment_toml(
        server_url,
        "renew-ac-token",
        Some(&dir.path().join("server-ca.pem")),
        dir.path(),
    );
    let config = cg_agent::config::load_from_str(&text).expect("config");
    let keypair = AgentKeypair::generate().expect("key");
    let pubkey = keypair.public_key_bytes();
    let cert_pem = pki.agent_cert(pubkey, days);
    cg_agent::identity::persist_identity(
        &config,
        &EnrolledIdentity {
            agent_id: AGENT_ID.to_string(),
            client_certificate_pem: cert_pem.clone(),
            issued_at: "2026-10-01T00:00:00Z".to_string(),
            expires_at: "2099-01-01T00:00:00Z".to_string(),
            secret_seed: keypair.secret_seed(),
            public_key: pubkey,
        },
    )
    .expect("persisted");
    Endpoint {
        dir,
        config,
        pubkey,
        cert_pem,
    }
}

struct Running {
    join: JoinHandle<Result<(), AgentError>>,
    stop: oneshot::Sender<()>,
}

impl Running {
    async fn stop(self) -> Result<(), AgentError> {
        let _ = self.stop.send(());
        self.join.await.expect("no panic")
    }
}

/// The console's start: the identity step, then the secure path.
async fn start(endpoint: &Endpoint) -> Running {
    let identity = cg_agent::identity::ensure_identity_with(
        &endpoint.config,
        Path::new("unused-agent.toml"),
        true,
    )
    .await
    .expect("identity");
    let (stop, rx) = oneshot::channel::<()>();
    let config = endpoint.config.clone();
    let join = tokio::spawn(async move {
        cg_agent::run_secure(config, identity, cg_agent::Capture::Off, async move {
            let _ = rx.await;
        })
        .await
    });
    Running { join, stop }
}

async fn wait_until(seconds: u64, mut condition: impl FnMut() -> bool) -> bool {
    let end = tokio::time::Instant::now() + Duration::from_secs(seconds);
    while tokio::time::Instant::now() < end {
        if condition() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    condition()
}

fn renewals(server: &RenewServer) -> Vec<renew_server::Request> {
    server
        .requests()
        .into_iter()
        .filter(|r| r.path == "/v1/agents/renew")
        .collect()
}

fn heartbeats(server: &RenewServer) -> Vec<renew_server::Request> {
    server
        .requests()
        .into_iter()
        .filter(|r| r.path == "/v1/agents/heartbeat")
        .collect()
}

/// A server and an endpoint whose certificate ends `days` from today.
async fn setup(days: i64, plan: impl FnOnce(&mut Plan)) -> (Arc<RenewPki>, RenewServer, Endpoint) {
    let pki = Arc::new(RenewPki::new(AGENT_ID));
    let placeholder = AgentKeypair::generate().expect("key");
    let server = RenewServer::start(
        Arc::clone(&pki),
        &pki.agent_cert(placeholder.public_key_bytes(), 90),
        placeholder.public_key_bytes(),
    )
    .await;
    let endpoint = endpoint(&pki, &server.base_url, days);
    server.reset_row(&endpoint.cert_pem, endpoint.pubkey);
    server.plan(plan);
    (pki, server, endpoint)
}

// renew_ac_101: the decision.

fn at(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text)
        .expect("time")
        .with_timezone(&Utc)
}

#[test]
fn renew_ac_101_the_decision_with_the_time_injected() {
    let now = at("2026-12-01T12:00:00Z");
    let mut schedule = Schedule::default();
    assert!(
        !schedule.due(now + chrono::Duration::days(46), now),
        "46 days: nothing"
    );
    assert!(
        schedule.due(now + chrono::Duration::days(45), now),
        "45 days: asked"
    );
    schedule.attempted(now);
    let soon = now + chrono::Duration::minutes(59);
    assert!(
        !schedule.due(now + chrono::Duration::days(45), soon),
        "within the hour"
    );
    let later = now + chrono::Duration::minutes(61);
    assert!(
        schedule.due(now + chrono::Duration::days(45), later),
        "after an hour"
    );
}

/// The decision reads the certificate's `notAfter`, not `identity.json`'s
/// `expires_at`, which here says 2099.
#[tokio::test]
async fn renew_ac_101_the_decision_reads_the_certificate() {
    let (_pki, server, endpoint) = setup(40, |_| {}).await;
    let agent = start(&endpoint).await;
    assert!(
        wait_until(5, || !renewals(&server).is_empty()).await,
        "asked for once"
    );
    agent.stop().await.expect("ran");

    let (_pki, server, endpoint) = setup(50, |_| {}).await;
    let agent = start(&endpoint).await;
    assert!(
        wait_until(3, || heartbeats(&server).len() >= 2).await,
        "heartbeats"
    );
    agent.stop().await.expect("ran");
    assert!(renewals(&server).is_empty(), "50 days: nothing");
}

// renew_ac_102: the request.

#[test]
fn renew_ac_102_both_keys_sign_the_same_canonical_bytes() {
    let current = AgentKeypair::generate().expect("key");
    let new = AgentKeypair::generate().expect("key");
    let request =
        cg_agent::renewal::request(AGENT_ID, 7, &current, &new, at("2026-12-01T12:00:00Z"))
            .expect("signed");
    assert_eq!(request.body.renew_version, "1");
    let bytes = cg_agent::renewal::signed_bytes(&request).expect("bytes");
    let decode = |text: &str| {
        use base64::Engine as _;
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(text)
            .expect("b64");
        ed25519_dalek::Signature::from_bytes(&raw.try_into().expect("64"))
    };
    let new_key = {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&request.body.new_agent_pubkey)
            .expect("b64")
    };
    assert_eq!(new_key, new.public_key_bytes());
    current
        .signing_key()
        .verifying_key()
        .verify_strict(&bytes, &decode(&request.signature))
        .expect("signature under the current key");
    new.signing_key()
        .verifying_key()
        .verify_strict(&bytes, &decode(&request.new_key_signature))
        .expect("new_key_signature under the new key");
}

/// The request goes to `/v1/agents/renew` on the heartbeat target, under
/// the current certificate, and the server verifies both signatures.
#[tokio::test]
async fn renew_ac_102_the_request_goes_to_the_heartbeat_target_under_the_current_pair() {
    let (_pki, server, endpoint) = setup(40, |_| {}).await;
    let agent = start(&endpoint).await;
    assert!(
        wait_until(5, || !renewals(&server).is_empty()).await,
        "a renewal"
    );
    agent.stop().await.expect("ran");
    let renewal = &renewals(&server)[0];
    assert_eq!(
        renewal.presented,
        der_of(&endpoint.cert_pem),
        "under the current certificate"
    );
    assert_eq!(renewal.status, 200, "both signatures verified");
}

// renew_ac_103: the swap.

/// After a `200`, the next heartbeat presents the new certificate, on a new
/// session, signed by the new key; once it is accepted the old pair is gone.
#[tokio::test]
async fn renew_ac_103_the_swap() {
    let logs = Logs::default();
    let _guard = subscriber(&logs);
    let (_pki, server, endpoint) = setup(40, |_| {}).await;
    let agent = start(&endpoint).await;
    let old = der_of(&endpoint.cert_pem);
    assert!(
        wait_until(8, || heartbeats(&server)
            .iter()
            .any(|h| h.presented != old && h.status == 200))
        .await,
        "a heartbeat under the new certificate, accepted"
    );
    assert!(
        wait_until(3, || endpoint.next_files().is_empty()).await,
        "the next set renamed"
    );
    let under_new: Vec<_> = heartbeats(&server)
        .into_iter()
        .filter(|h| h.presented != old)
        .collect();
    assert!(
        under_new.iter().all(|h| !h.resumed),
        "no session of the old pair resumed"
    );
    assert_eq!(server.row().cert, under_new[0].presented, "promoted");
    assert!(server.row().pending.is_none());
    assert_eq!(
        endpoint.cert_on_disk(),
        under_new[0].presented,
        "the old pair replaced"
    );
    let after = heartbeats(&server).len();
    assert!(wait_until(3, || heartbeats(&server).len() > after + 1).await);
    assert!(
        heartbeats(&server)[after..]
            .iter()
            .all(|h| h.presented != old),
        "the old certificate is not presented again"
    );
    agent.stop().await.expect("ran");
    assert!(!server.row().copy_flag, "no copy signal");
    assert!(
        logs.has("INFO", "agent certificate renewed").is_some(),
        "{:?}",
        logs.lines()
    );
}

/// SPEC-003 Amendment 2026-12-06, AC-015 — after a renewal's swap, against a
/// server that keeps connections, the old pair's connection is closed before
/// the first request under the new pair, which goes over a new connection
/// that resumes no session of the old pair; the new pair's requests then
/// share that connection.
#[tokio::test]
async fn mtls_ac_015_the_swap_closes_the_old_pairs_connection() {
    let (_pki, server, endpoint) = setup(40, |plan| plan.keep = true).await;
    let agent = start(&endpoint).await;
    let old = der_of(&endpoint.cert_pem);
    assert!(
        wait_until(10, || heartbeats(&server)
            .iter()
            .filter(|h| h.presented != old && h.status == 200)
            .count()
            >= 3)
        .await,
        "three heartbeats under the new certificate, accepted"
    );
    let renewal = renewals(&server)
        .into_iter()
        .find(|r| r.status == 200)
        .expect("a renewal answered");
    assert_eq!(renewal.presented, old, "the renewal under the old pair");
    let under_new: Vec<_> = heartbeats(&server)
        .into_iter()
        .filter(|h| h.presented != old)
        .collect();
    let first = &under_new[0];
    assert_ne!(
        first.connection, renewal.connection,
        "the new pair's first request goes over a new connection"
    );
    assert!(!first.resumed, "no session of the old pair resumed");
    let closed = server
        .closed_at(renewal.connection)
        .expect("the old pair's connection is closed");
    assert!(
        closed < first.at,
        "closed before the new pair's first request arrived"
    );
    assert!(
        under_new.iter().all(|h| h.connection == first.connection),
        "the new pair's requests share its connection: {:?}",
        under_new.iter().map(|h| h.connection).collect::<Vec<_>>()
    );
    agent.stop().await.expect("ran");
}

/// A `503` under the new pair leaves both pairs.
#[tokio::test]
async fn renew_ac_103_a_503_under_the_new_pair_leaves_both() {
    let (_pki, server, endpoint) = setup(40, |plan| plan.heartbeat_status = Some(503)).await;
    let agent = start(&endpoint).await;
    let old = der_of(&endpoint.cert_pem);
    assert!(
        wait_until(8, || heartbeats(&server).iter().any(|h| h.presented != old)).await,
        "a heartbeat under the new certificate"
    );
    tokio::time::sleep(Duration::from_millis(1500)).await;
    agent.stop().await.expect("ran");
    assert_eq!(endpoint.next_files().len(), 3, "the next set kept");
    assert_eq!(endpoint.cert_on_disk(), old, "the current set kept");
}

/// An answer whose certificate names another `CN`, another key, another
/// issuer or an earlier `notAfter` is discarded, and the agent goes on with
/// the old pair.
#[tokio::test]
async fn renew_ac_103_an_answer_that_fails_the_checks_is_discarded() {
    for variant in [
        Variant::OtherName,
        Variant::OtherKey,
        Variant::OtherIssuer,
        Variant::Earlier,
    ] {
        let logs = Logs::default();
        let _guard = subscriber(&logs);
        let (_pki, server, endpoint) = setup(40, |plan| plan.renew_answer = Some(variant)).await;
        let agent = start(&endpoint).await;
        assert!(
            wait_until(5, || !renewals(&server).is_empty()).await,
            "{variant:?}"
        );
        let old = der_of(&endpoint.cert_pem);
        let after = heartbeats(&server).len();
        assert!(
            wait_until(4, || heartbeats(&server).len() > after + 1).await,
            "{variant:?}"
        );
        agent.stop().await.expect("ran");
        assert!(
            heartbeats(&server)[after..]
                .iter()
                .all(|h| h.presented == old && h.status == 200),
            "{variant:?}: the old pair"
        );
        assert!(
            endpoint.next_files().is_empty(),
            "{variant:?}: nothing written"
        );
        assert!(
            logs.has("WARN", "certificate renewal answer discarded")
                .is_some(),
            "{variant:?}: {:?}",
            logs.lines()
        );
    }
}

/// A new certificate the server refuses with a certificate alert leaves the
/// agent on the old pair, running.
#[tokio::test]
async fn renew_ac_103_a_certificate_alert_returns_to_the_old_pair() {
    let logs = Logs::default();
    let _guard = subscriber(&logs);
    let (_pki, server, endpoint) = setup(40, |plan| plan.refuse_renewed = true).await;
    let agent = start(&endpoint).await;
    let old = der_of(&endpoint.cert_pem);
    assert!(
        wait_until(5, || !renewals(&server).is_empty()).await,
        "a renewal"
    );
    assert!(
        wait_until(8, || logs
            .has(
                "WARN",
                "the renewed certificate was refused; going on with the older one"
            )
            .is_some())
        .await,
        "{:?}",
        logs.lines()
    );
    let after = heartbeats(&server).len();
    assert!(
        wait_until(4, || heartbeats(&server).len() > after + 1).await,
        "running"
    );
    agent.stop().await.expect("ran, no exit 7");
    assert!(heartbeats(&server)[after..]
        .iter()
        .all(|h| h.presented == old && h.status == 200));
    assert!(endpoint.next_files().is_empty(), "the next set withdrawn");
    assert_eq!(endpoint.cert_on_disk(), old);
}

/// A connection closed without an HTTP response after the server promoted
/// the new certificate leaves both pairs; the next request under the new
/// pair is accepted, with no `agent_superseded` and no copy signal.
#[tokio::test]
async fn renew_ac_103_a_close_after_the_promotion_is_retried_under_the_new_pair() {
    let (_pki, server, endpoint) = setup(40, |plan| plan.drop_promotions = 1).await;
    let agent = start(&endpoint).await;
    let old = der_of(&endpoint.cert_pem);
    assert!(
        wait_until(8, || heartbeats(&server)
            .iter()
            .any(|h| h.presented != old && h.status == 200))
        .await,
        "accepted under the new pair"
    );
    agent.stop().await.expect("ran, no exit 7");
    let under_new: Vec<_> = heartbeats(&server)
        .into_iter()
        .filter(|h| h.presented != old)
        .collect();
    assert_eq!(
        under_new[0].status, 0,
        "the first closed without a response"
    );
    assert!(
        heartbeats(&server).iter().all(|h| h.status != 403),
        "no agent_superseded"
    );
    assert!(!server.row().copy_flag, "no copy signal");
}

/// The `reason` of the line that goes back to the older pair.
fn fall_back_reason(logs: &Logs) -> String {
    let line = logs
        .has(
            "WARN",
            "the renewed certificate was refused; going on with the older one",
        )
        .unwrap_or_else(|| panic!("no line going back: {:?}", logs.lines()));
    line["fields"]["reason"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

/// SPEC-025 Amendment 2026-12-09, point 1: a new certificate the server
/// refuses with `403 agent_superseded`, its database restored to the row
/// before the renewal, leaves the agent on the old pair, running, with the
/// next set withdrawn and the batch delivered under the old pair, a transient
/// failure of the batch, not a rejection. The copy flag the refusal raised
/// stays, and no renewal is asked for again within the hour.
#[tokio::test]
async fn renew_ac_103_a_superseded_new_certificate_returns_to_the_old_pair() {
    let logs = Logs::default();
    let _guard = subscriber(&logs);
    let (_pki, server, endpoint) = setup(40, |plan| {
        plan.restore_after_renewal = Some(Restore::HoldingOlder);
    })
    .await;
    let agent = start(&endpoint).await;
    let old = der_of(&endpoint.cert_pem);
    assert!(
        wait_until(8, || heartbeats(&server)
            .iter()
            .any(|h| h.presented == old && h.status == 200))
        .await,
        "accepted under the old pair: {:?}",
        logs.lines()
    );
    let after = heartbeats(&server).len();
    assert!(
        wait_until(4, || heartbeats(&server).len() > after + 1).await,
        "running"
    );
    agent.stop().await.expect("ran, no exit");
    let all = heartbeats(&server);
    let under_new: Vec<_> = all
        .iter()
        .enumerate()
        .filter(|(_, h)| h.presented != old)
        .collect();
    assert_eq!(under_new.len(), 1, "the new pair presented once");
    let (at, refused) = under_new[0];
    assert_eq!(refused.status, 403, "refused as superseded");
    let retried = &all[at + 1];
    assert_eq!(retried.presented, old, "tried again under the old pair");
    assert_eq!(retried.status, 200);
    assert_eq!(
        retried.body["sequence_number"], refused.body["sequence_number"],
        "the same batch delivered"
    );
    assert!(endpoint.next_files().is_empty(), "the next set withdrawn");
    assert_eq!(endpoint.cert_on_disk(), old);
    assert!(server.row().copy_flag, "the copy signal stays");
    assert_eq!(
        renewals(&server).len(),
        1,
        "not asked again within the hour"
    );
    assert!(
        fall_back_reason(&logs).contains("agent_superseded"),
        "{:?}",
        logs.lines()
    );
    assert!(
        logs.has("WARN", "signed envelope rejected by server")
            .is_none(),
        "not a rejection: {:?}",
        logs.lines()
    );
    assert!(logs.has("WARN", "secure heartbeat retry").is_some());
}

/// SPEC-025 Amendment 2026-12-09, point 1: a `403 agent_revoked` under the
/// new pair is §11's; the agent does not go back, and keeps both pairs.
#[tokio::test]
async fn renew_ac_103_a_revoked_agent_under_the_new_pair_does_not_go_back() {
    let logs = Logs::default();
    let _guard = subscriber(&logs);
    let (_pki, server, endpoint) = setup(40, |plan| plan.heartbeat_status = Some(503)).await;
    let agent = start(&endpoint).await;
    let old = der_of(&endpoint.cert_pem);
    assert!(
        wait_until(8, || heartbeats(&server).iter().any(|h| h.presented != old)).await,
        "a heartbeat under the new certificate"
    );
    server.revoke();
    server.plan(|plan| plan.heartbeat_status = None);
    let before = heartbeats(&server).len();
    assert!(
        wait_until(6, || heartbeats(&server)[before..]
            .iter()
            .filter(|h| h.status == 403)
            .count()
            >= 3)
        .await,
        "refused as revoked, retried"
    );
    agent.stop().await.expect("ran, no exit");
    assert!(
        heartbeats(&server)[before..]
            .iter()
            .all(|h| h.presented != old),
        "the agent does not go back"
    );
    assert_eq!(endpoint.next_files().len(), 3, "the next set kept");
    assert_eq!(endpoint.cert_on_disk(), old, "the current set kept");
    assert!(logs
        .has(
            "WARN",
            "the renewed certificate was refused; going on with the older one"
        )
        .is_none());
    let line = logs
        .has("WARN", "signed envelope rejected by server")
        .unwrap_or_else(|| panic!("{:?}", logs.lines()));
    assert_eq!(line["fields"]["reason"], "agent_revoked", "{line}");
}

/// SPEC-025 Amendment 2026-12-09, point 1: the agent goes back once per swap.
/// Its database restored from a backup that predates the older certificate
/// too, the server refuses the new one, and the agent goes back to the older,
/// whose own refusal as superseded is §11's: retried, the batch dropped, and
/// no exit.
#[tokio::test]
async fn renew_ac_103_refused_under_both_pairs_goes_back_once() {
    let logs = Logs::default();
    let _guard = subscriber(&logs);
    let (_pki, server, endpoint) = setup(40, |plan| {
        plan.restore_after_renewal = Some(Restore::HoldingNeither);
    })
    .await;
    let agent = start(&endpoint).await;
    let old = der_of(&endpoint.cert_pem);
    assert!(
        wait_until(8, || logs
            .has("ERROR", "batch dropped after repeated rejections")
            .is_some())
        .await,
        "{:?}",
        logs.lines()
    );
    agent.stop().await.expect("ran, no exit 7");
    let all = heartbeats(&server);
    assert_eq!(
        all.iter().filter(|h| h.presented != old).count(),
        1,
        "the new pair presented once"
    );
    assert!(all.iter().all(|h| h.status == 403), "refused under both");
    assert!(endpoint.next_files().is_empty(), "the next set withdrawn");
    assert_eq!(endpoint.cert_on_disk(), old);
    assert!(fall_back_reason(&logs).contains("agent_superseded"));
    let line = logs
        .has("WARN", "signed envelope rejected by server")
        .unwrap_or_else(|| panic!("{:?}", logs.lines()));
    assert_eq!(line["fields"]["reason"], "agent_superseded", "{line}");
}

// renew_ac_104: an interrupted swap, read by the next start against the
// server (the storage half's states: renew_ac_104_identity_sets.rs).

#[tokio::test]
async fn renew_ac_104_a_start_holding_both_pairs_presents_the_newer() {
    let (_pki, server, endpoint) = setup(40, |plan| plan.heartbeat_status = Some(503)).await;
    let agent = start(&endpoint).await;
    assert!(
        wait_until(8, || endpoint.next_files().len() == 3).await,
        "both pairs on disk"
    );
    agent.stop().await.expect("ran");
    server.plan(|plan| plan.heartbeat_status = None);
    let old = der_of(&endpoint.cert_pem);
    let before = heartbeats(&server).len();
    let agent = start(&endpoint).await;
    assert!(
        wait_until(5, || heartbeats(&server)[before..]
            .iter()
            .any(|h| h.status == 200))
        .await,
        "accepted"
    );
    assert!(
        wait_until(3, || endpoint.next_files().is_empty()).await,
        "promoted on disk"
    );
    agent.stop().await.expect("ran");
    let first = &heartbeats(&server)[before];
    assert_ne!(first.presented, old, "the newer presented first");
    assert_eq!(server.row().cert, first.presented, "the server's");
    assert_eq!(endpoint.cert_on_disk(), first.presented);
}

// renew_ac_105: refusals.

#[tokio::test]
async fn renew_ac_105_a_revoked_or_superseded_agent_warns_and_runs() {
    for (refusal, reason) in [
        ("revoked", "agent_revoked"),
        ("superseded", "agent_superseded"),
    ] {
        let logs = Logs::default();
        let _guard = subscriber(&logs);
        let (_pki, server, endpoint) = setup(60, |_| {}).await;
        if refusal == "revoked" {
            server.revoke();
        } else {
            server.supersede();
        }
        let agent = start(&endpoint).await;
        assert!(
            wait_until(4, || heartbeats(&server).len() >= 3).await,
            "{refusal}: retried"
        );
        let line = logs.has("WARN", "signed envelope rejected by server");
        agent
            .stop()
            .await
            .unwrap_or_else(|e| panic!("{refusal}: no exit, got {e:?}"));
        let line = line.unwrap_or_else(|| panic!("{refusal}: {:?}", logs.lines()));
        assert_eq!(line["fields"]["reason"], reason, "{line}");
        assert_eq!(line["fields"]["response_status"], 403, "{line}");
    }
}

/// A `409` or `429` to a renewal is tried again after an hour, not before.
#[tokio::test]
async fn renew_ac_105_a_refused_renewal_waits_an_hour() {
    for (status, error) in [(409, "renewal_not_due"), (429, "rate_limited")] {
        let (_pki, server, endpoint) =
            setup(40, |plan| plan.renew_status = Some((status, error))).await;
        let agent = start(&endpoint).await;
        assert!(
            wait_until(5, || heartbeats(&server).len() >= 4).await,
            "{status}: running"
        );
        agent.stop().await.expect("ran");
        assert_eq!(renewals(&server).len(), 1, "{status}: once in the hour");
        assert!(endpoint.next_files().is_empty());
    }
}

/// A renewal whose connection closes without a response after the server
/// stored the pending certificate leaves the agent on its old pair, running.
#[tokio::test]
async fn renew_ac_105_a_renewal_closed_after_storing_leaves_the_old_pair() {
    let (_pki, server, endpoint) = setup(40, |plan| plan.drop_renewals = 1).await;
    let agent = start(&endpoint).await;
    assert!(
        wait_until(5, || heartbeats(&server).len() >= 3).await,
        "running"
    );
    agent.stop().await.expect("ran, no exit 7");
    let old = der_of(&endpoint.cert_pem);
    assert_eq!(renewals(&server).len(), 1, "tried again only after an hour");
    assert!(
        server.row().pending.is_some(),
        "the server stored a pending certificate"
    );
    assert!(heartbeats(&server)
        .iter()
        .all(|h| h.presented == old && h.status == 200));
    assert!(endpoint.next_files().is_empty());
}

/// SPEC-025 §10: a start that finds both pairs presents the newer and goes
/// back to the older only on a TLS alert that refuses it, withdrawing the
/// next set (SPEC-024 Amendment 2026-11-30, items 4 and 5).
#[tokio::test]
async fn renew_ac_104_a_start_holding_both_pairs_goes_back_on_an_alert() {
    let logs = Logs::default();
    let _guard = subscriber(&logs);
    let (_pki, server, endpoint) = setup(40, |plan| plan.heartbeat_status = Some(503)).await;
    let agent = start(&endpoint).await;
    assert!(
        wait_until(8, || endpoint.next_files().len() == 3).await,
        "both pairs on disk"
    );
    agent.stop().await.expect("ran");
    let next = std::fs::read_to_string(endpoint.path("cert.pem.next")).expect("cert.pem.next");
    server.refuse(&next);
    server.plan(|plan| {
        plan.heartbeat_status = None;
        plan.renew_status = Some((409, "renewal_not_due"));
    });
    let old = der_of(&endpoint.cert_pem);
    let before = heartbeats(&server).len();
    let agent = start(&endpoint).await;
    assert!(
        wait_until(6, || heartbeats(&server)[before..]
            .iter()
            .any(|h| h.presented == old && h.status == 200))
        .await,
        "the older pair accepted: {:?}",
        logs.lines()
    );
    agent.stop().await.expect("ran, no exit 7");
    assert!(endpoint.next_files().is_empty(), "the next set withdrawn");
    assert_eq!(endpoint.cert_on_disk(), old);
    assert!(logs
        .has(
            "WARN",
            "the renewed certificate was refused; going on with the older one"
        )
        .is_some());
}

/// SPEC-025 Amendment 2026-12-09, point 1: a start that holds both pairs,
/// whose newer certificate the server refuses with `403 agent_superseded`
/// (its database restored to the row before the renewal), goes on with the
/// older one, the next set withdrawn.
#[tokio::test]
async fn renew_ac_104_a_start_holding_both_pairs_goes_back_when_superseded() {
    let logs = Logs::default();
    let _guard = subscriber(&logs);
    let (_pki, server, endpoint) = setup(40, |plan| plan.heartbeat_status = Some(503)).await;
    let agent = start(&endpoint).await;
    assert!(
        wait_until(8, || endpoint.next_files().len() == 3).await,
        "both pairs on disk"
    );
    agent.stop().await.expect("ran");
    server.reset_row(&endpoint.cert_pem, endpoint.pubkey);
    server.plan(|plan| {
        plan.heartbeat_status = None;
        plan.renew_status = Some((409, "renewal_not_due"));
    });
    let old = der_of(&endpoint.cert_pem);
    let before = heartbeats(&server).len();
    let agent = start(&endpoint).await;
    assert!(
        wait_until(6, || heartbeats(&server)[before..]
            .iter()
            .any(|h| h.presented == old && h.status == 200))
        .await,
        "the older pair accepted: {:?}",
        logs.lines()
    );
    agent.stop().await.expect("ran, no exit");
    let first = &heartbeats(&server)[before];
    assert_ne!(first.presented, old, "the newer presented first");
    assert_eq!(first.status, 403, "refused as superseded");
    assert!(server.row().copy_flag, "flagged");
    assert!(endpoint.next_files().is_empty(), "the next set withdrawn");
    assert_eq!(endpoint.cert_on_disk(), old);
    assert!(fall_back_reason(&logs).contains("agent_superseded"));
}

/// renew_ac_102: the renewal goes to `server.heartbeat_url`, not `server.url`.
#[tokio::test]
async fn renew_ac_102_the_renewal_goes_to_heartbeat_url() {
    let (_pki, server, mut endpoint) = setup(40, |_| {}).await;
    endpoint.config.server.heartbeat_url = Some(server.base_url.clone());
    endpoint.config.server.url = "https://127.0.0.1:9".to_string();
    let agent = start(&endpoint).await;
    assert!(
        wait_until(5, || !renewals(&server).is_empty()).await,
        "on the heartbeat target"
    );
    agent.stop().await.expect("ran");
    assert_eq!(renewals(&server)[0].status, 200);
}

/// A `notAfter` that is not ASCII is refused, not a panic.
#[test]
fn the_validity_reader_refuses_a_time_that_is_not_ascii() {
    fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        assert!(value.len() < 128);
        let mut out = vec![tag, value.len() as u8];
        out.extend_from_slice(value);
        out
    }
    let mut not_after = "2é0101000000".as_bytes().to_vec();
    not_after.push(b'Z');
    assert_eq!(not_after.len(), 14);
    not_after.pop();
    assert_eq!(not_after.len(), 13);
    let validity = [tlv(0x17, b"260101000000Z"), tlv(0x17, &not_after)].concat();
    let tbs = [
        tlv(0x02, &[1]),
        tlv(0x30, &[]),
        tlv(0x30, &[]),
        tlv(0x30, &validity),
    ]
    .concat();
    let certificate = tlv(0x30, &tlv(0x30, &tbs));
    let refused = cg_agent::x509::certificate_validity_der(&certificate);
    assert!(refused.is_err(), "{refused:?}");
}

/// SPEC-025 §11: a revoked agent's renewal is refused too, and the agent's
/// line names the reason; it keeps running.
#[tokio::test]
async fn renew_ac_105_a_revoked_agent_s_renewal_names_the_reason() {
    let logs = Logs::default();
    let _guard = subscriber(&logs);
    let (_pki, server, endpoint) = setup(40, |_| {}).await;
    server.revoke();
    let agent = start(&endpoint).await;
    assert!(
        wait_until(4, || heartbeats(&server).len() >= 2).await,
        "running"
    );
    agent.stop().await.expect("no exit");
    let line = logs
        .has(
            "WARN",
            "certificate renewal refused; tried again in an hour",
        )
        .unwrap_or_else(|| panic!("{:?}", logs.lines()));
    assert_eq!(line["fields"]["reason"], "agent_revoked", "{line}");
    assert_eq!(line["fields"]["response_status"], 403, "{line}");
    assert!(endpoint.next_files().is_empty());
}

/// SPEC-025 §9: a handshake that refuses the current certificate with an
/// alert, the agent holding one pair, is SPEC-003 FR-012's exit 7, the
/// renewal's request included.
#[tokio::test]
async fn renew_ac_105_a_refused_certificate_with_one_pair_is_exit_7() {
    let (_pki, server, endpoint) = setup(40, |_| {}).await;
    server.refuse(&endpoint.cert_pem);
    let agent = start(&endpoint).await;
    let outcome = tokio::time::timeout(Duration::from_secs(10), agent.join)
        .await
        .expect("ends by itself")
        .expect("no panic");
    let error = outcome.expect_err("exit 7");
    assert_eq!(error.exit_code(), 7, "{error:?}");
    assert!(server.requests().is_empty(), "nothing accepted");
}

/// SPEC-036 silent_ac_016: a suspend waits for no renewal. One that the
/// server does not answer is let go for the suspend's request, whose answer
/// ends Windows' wait; it is a renewal that failed, not asked again within the
/// hour, and the pair goes on.
#[tokio::test]
async fn silent_ac_016_a_suspend_does_not_wait_for_a_renewal() {
    let logs = Logs::default();
    let _guard = subscriber(&logs);
    let (_pki, server, endpoint) = setup(40, |plan| plan.hold_renewals = true).await;
    let identity = cg_agent::identity::ensure_identity_with(
        &endpoint.config,
        Path::new("unused-agent.toml"),
        true,
    )
    .await
    .expect("identity");
    let power = Arc::new(cg_agent::power::Power::default());
    let options = cg_agent::SecureOptions {
        sets: cg_agent::identity::sets::IdentitySets::console(&endpoint.config),
        response: cg_agent::response::Setup::console(&endpoint.config),
        power: Arc::clone(&power),
    };
    let (stop, stopped) = oneshot::channel::<()>();
    let run = tokio::spawn(cg_agent::run_secure_with(
        endpoint.config.clone(),
        identity,
        cg_agent::Capture::Off,
        async move {
            let _ = stopped.await;
            None.into()
        },
        options,
    ));
    assert!(wait_until(5, || renewals(&server).len() == 1).await);
    assert!(heartbeats(&server).is_empty(), "it comes after the renewal");

    let held = tokio::task::spawn_blocking(move || {
        let since = std::time::Instant::now();
        power.told(cg_agent::power::PowerEvent::Suspend);
        since.elapsed()
    })
    .await
    .expect("the handler");
    assert!(held < Duration::from_millis(1200), "{held:?}");
    let sent = heartbeats(&server);
    assert_eq!(sent.len(), 1, "answered before Windows goes on");
    assert_eq!(sent[0].status, 200);
    #[cfg(windows)]
    assert_eq!(sent[0].body["body"]["host_state"]["leaving"], "suspend");
    let line = logs
        .has("WARN", "certificate renewal failed; tried again in an hour")
        .unwrap_or_else(|| panic!("{:?}", logs.lines()));
    assert_eq!(line["fields"]["error"], "the computer is going to sleep");

    assert!(wait_until(5, || heartbeats(&server).len() >= 3).await);
    let _ = stop.send(());
    run.await.expect("no panic").expect("ran");
    assert_eq!(renewals(&server).len(), 1, "not again within the hour");
    assert!(endpoint.next_files().is_empty());
}
