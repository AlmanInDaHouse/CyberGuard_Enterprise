//! Shared helpers for the SPEC-001, SPEC-002 and SPEC-003 integration harnesses.
//!
//! Per Cargo convention, `tests/common/mod.rs` is not treated as a
//! separate integration test; each test file includes it via
//! `mod common;`.

#![allow(dead_code)]

/// Whether this process's token controls ETW sessions outside ADR-0010's
/// model (install_ac_009, SPEC-024 §1): the agent's instance lock refuses
/// such a token with exit code 1 *before* enrollment, so a secure-path
/// binary launched from here never reaches enrollment, TLS or capture.
/// Tests of those paths that launch the real binary skip when it is true.
/// Read-only: it never takes the lock, so it does not block the binary it
/// gates.
#[cfg(windows)]
pub fn token_controls_etw() -> bool {
    use cg_agent::instance_lock::{classify_token, TokenClass};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: the current-process pseudo-handle needs no close; `token` is
    // closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    let class = classify_token(token);
    // SAFETY: opened just above.
    unsafe { CloseHandle(token) };
    class == TokenClass::ControlsEtw
}

/// `logman`'s exit code for "The GUID passed was not recognized as valid by
/// a WMI data provider" (4200): `HRESULT_FROM_WIN32(ERROR_WMI_GUID_NOT_FOUND)`.
/// rust-ci's Windows runner has answered a query so right after `logman
/// start` succeeded (`tests/etw_reclaim.rs`).
#[cfg(windows)]
pub const LOGMAN_WMI_GUID_NOT_FOUND: u32 = 0x8007_1068;

/// Whether the ETW session `name` runs, by `logman query <name> -ets`, with
/// `logman`'s last answer (its exit code and output) for a failed
/// assertion's message (debt #154). A query answered
/// [`LOGMAN_WMI_GUID_NOT_FOUND`] is asked again, up to 20 times 250 ms
/// apart, `etw_reclaim`'s bound; any other answer counts at once, a success
/// as running and a failure as not. Whether #154's one failure was that
/// answer is not known, since its answer was not recorded; a session that
/// was stopped answers another code, so the retry hides no stop.
#[cfg(windows)]
pub fn etw_session_query(name: &str) -> (bool, String) {
    let mut output = None;
    for attempt in 1..=20 {
        let answer = std::process::Command::new("logman")
            .args(["query", name, "-ets"])
            .output()
            .expect("run logman");
        let transient =
            answer.status.code().map(|code| code as u32) == Some(LOGMAN_WMI_GUID_NOT_FOUND);
        output = Some(answer);
        if !transient {
            break;
        }
        if attempt < 20 {
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
    }
    let output = output.expect("logman was asked at least once");
    let answer = format!(
        "logman query {name} -ets: {:?}; stdout: {}; stderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout).trim(),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    (output.status.success(), answer)
}

use axum::{extract::State, http::StatusCode, routing::post, Json, Router};
use base64::Engine as _;
use cg_agent::config::{
    load_from_path, AgentConfig, AgentIdentity, EnvelopeConfig, HeartbeatConfig, LogConfig,
    ServerConfig, TlsConfig,
};
use ed25519_dalek::pkcs8::DecodePrivateKey;
use rcgen::{CertificateParams, DnType, KeyPair, SanType, PKCS_ED25519};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tempfile::{NamedTempFile, TempDir};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

/// A valid self-signed Ed25519 X.509 certificate (PEM). Generated with
/// `openssl req -x509 -newkey ed25519` and `CN` set to a UUIDv7. Used as
/// the `client_certificate` the enroll mock returns, so the agent's
/// PEM-parse / DER-decode check (SPEC-002 §FR-006) sees a real cert.
pub const TEST_CLIENT_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBczCCASWgAwIBAgIUNlfPyx/olnE258BmFTYeksUn77QwBQYDK2VwMC8xLTAr\n\
BgNVBAMMJDAxOTM0YWJjLWRlZjAtNzAwMC04OWFiLTAwMDAwMDAwMDA5OTAeFw0y\n\
NjA1MjEyMDU1NDhaFw0yNjA4MTkyMDU1NDhaMC8xLTArBgNVBAMMJDAxOTM0YWJj\n\
LWRlZjAtNzAwMC04OWFiLTAwMDAwMDAwMDA5OTAqMAUGAytlcAMhANrgsIrWMwsR\n\
kcYT4HYASqsfedvgJT1cuN4yO+6EWuVgo1MwUTAdBgNVHQ4EFgQUJREbBfjbOZLD\n\
OZrxh0N6VmkEOZwwHwYDVR0jBBgwFoAUJREbBfjbOZLDOZrxh0N6VmkEOZwwDwYD\n\
VR0TAQH/BAUwAwEB/zAFBgMrZXADQQAKUSegAHf/tARa/pLzs/dhkHaN/B2nnUht\n\
XuDkz+eLU50kmGJUM68Sim/2RYfgeWxjPTGlJfjFOQTf9HXw0SMP\n\
-----END CERTIFICATE-----\n";

/// The version the agent must report, by SPEC-024 §Data contracts §1: the
/// exact `CG_RELEASE_VERSION` the build was given, else `<Cargo package
/// version>-dev`. Read at run time: the version matrix
/// (`.github/scripts/agent-version-matrix.mjs`) builds and runs the tests in
/// one cargo invocation, so the input it sets for the build is the test's
/// environment too, and an embedded value left stale by a rebuild differs.
pub fn expected_agent_version() -> String {
    match std::env::var("CG_RELEASE_VERSION") {
        Ok(v) => v,
        Err(_) => format!("{}-dev", env!("CARGO_PKG_VERSION")),
    }
}

/// The server-assigned `agent_id` (UUIDv7) the enroll mock returns. The
/// canonical identity from enrollment onward (SPEC-002 §Data contracts).
pub const TEST_AGENT_ID: &str = "01934abc-def0-7000-89ab-000000000099";

/// In-process axum mock for SPEC-001 heartbeats, in plain HTTP:
/// `POST /v1/agents/heartbeat` records every accepted (2xx) envelope;
/// callers may program a finite sequence of status codes. Enrollment runs
/// over TLS ([`TlsEnrollMock`], SPEC-023 §Operational §6).
pub struct MockServer {
    pub base_url: String,
    received: Arc<Mutex<Vec<Value>>>,
    response_plan: Arc<Mutex<Vec<u16>>>,
    _task: JoinHandle<()>,
}

#[derive(Clone)]
struct AppState {
    received: Arc<Mutex<Vec<Value>>>,
    response_plan: Arc<Mutex<Vec<u16>>>,
}

impl MockServer {
    pub async fn start() -> Self {
        let received: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let response_plan: Arc<Mutex<Vec<u16>>> = Arc::new(Mutex::new(Vec::new()));

        let state = AppState {
            received: received.clone(),
            response_plan: response_plan.clone(),
        };

        let app = Router::new()
            .route("/v1/agents/heartbeat", post(receive_heartbeat))
            .with_state(state);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("failed to bind mock server");
        let addr = listener.local_addr().expect("local_addr");
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Self {
            base_url: format!("http://{addr}"),
            received,
            response_plan,
            _task: task,
        }
    }

    // --- Heartbeat introspection (SPEC-001) ---

    pub fn received_count(&self) -> usize {
        self.received.lock().expect("received lock").len()
    }

    pub fn received(&self) -> Vec<Value> {
        self.received.lock().expect("received lock").clone()
    }

    /// Program the next N heartbeat HTTP responses. Empty plan ⇒ 200.
    pub fn set_response_plan(&self, codes: Vec<u16>) {
        let mut plan = self.response_plan.lock().expect("response_plan lock");
        plan.clear();
        plan.extend(codes);
    }
}

async fn receive_heartbeat(State(s): State<AppState>, Json(envelope): Json<Value>) -> StatusCode {
    let next_code = {
        let mut plan = s.response_plan.lock().expect("response_plan lock");
        if plan.is_empty() {
            200
        } else {
            plan.remove(0)
        }
    };
    // Only record envelopes accepted with 2xx, so AC-005/AC-006/AC-010 can
    // distinguish "received and accepted" from "received and rejected".
    if (200..300).contains(&next_code) {
        s.received.lock().expect("received lock").push(envelope);
    }
    StatusCode::from_u16(next_code).unwrap_or(StatusCode::OK)
}

/// The success body for `POST /v1/agents/enroll` (SPEC-002 §Data
/// contracts): a fresh `agent_id`, the client certificate issued for the
/// agent's key, and ISO 8601 stamps.
fn enroll_response(client_certificate: &str) -> Value {
    json!({
        "envelope_version": "0.1.0",
        "agent_id": TEST_AGENT_ID,
        "client_certificate": client_certificate,
        "issued_at": "2026-05-21T10:23:11.482Z",
        "expires_at": "2026-08-19T10:23:11.482Z"
    })
}

/// Write `body` to a temporary TOML file and return the handle. The
/// caller must keep the handle alive for the duration of the test.
pub fn write_temp_config(body: &str) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("tempfile");
    f.write_all(body.as_bytes()).expect("write");
    f.flush().expect("flush");
    f
}

/// Build a minimal valid AgentConfig pointing at the given mock URL,
/// with the heartbeat interval overridden to `interval_seconds`. Used
/// to bypass on-disk config for tests that exercise `run()`.
pub fn config_with_url(server_url: &str, interval_seconds: u64) -> AgentConfig {
    AgentConfig {
        server: ServerConfig {
            url: server_url.to_string(),
            trust_anchor_path: None,
            heartbeat_url: None,
        },
        agent: AgentIdentity {
            id: "01934abc-def0-7000-89ab-000000000001".to_string(),
            hostname: "FIN-PC-014".to_string(),
        },
        heartbeat: HeartbeatConfig {
            interval_seconds,
            request_timeout_seconds: 5,
            max_retries: 3,
            backoff_initial_ms: 50,
            backoff_factor: 2.0,
            backoff_max_ms: 1000,
        },
        log: LogConfig {
            level: "info".to_string(),
        },
        enrollment: None,
        tls: None,
        envelope: None,
        response: None,
    }
}

/// A first-run enrollment fixture: a temp dir holding a real `agent.toml`
/// (with the `[enrollment]` token + artifact paths) and the not-yet-created
/// `cert.pem` / `key.dat` / `identity.json` paths. The `AgentConfig` is
/// loaded through the real parser so the SPEC-002 `[enrollment]` serde
/// wiring is exercised end to end. Keep the fixture alive for the whole
/// test — dropping it deletes the temp dir.
pub struct EnrollmentFixture {
    pub config: AgentConfig,
    pub config_path: PathBuf,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub identity_path: PathBuf,
    _dir: TempDir,
}

impl EnrollmentFixture {
    /// True iff all three persisted identity artifacts exist on disk.
    pub fn all_artifacts_exist(&self) -> bool {
        self.cert_path.exists() && self.key_path.exists() && self.identity_path.exists()
    }

    /// True iff none of the three persisted artifacts exist (the
    /// expected state after a failed enrollment — FR-012 / NFR-005).
    pub fn no_artifacts_exist(&self) -> bool {
        !self.cert_path.exists() && !self.key_path.exists() && !self.identity_path.exists()
    }
}

/// Build an [`EnrollmentFixture`] whose `agent.toml` points enrollment at
/// `server_url`, carries `token`, and trusts `pki`'s CA as its trust anchor
/// (SPEC-023 §Operational §6). Backoff is set fast (10 ms initial) so the
/// retry-exhaustion ACs (AC-008 / AC-009) run quickly.
pub fn enrollment_fixture(server_url: &str, token: &str, pki: &TlsTestPki) -> EnrollmentFixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.dat");
    let identity_path = dir.path().join("identity.json");
    let config_path = dir.path().join("agent.toml");
    let anchor_path = dir.path().join("server-ca.pem");
    std::fs::write(&anchor_path, &pki.trust_anchor_pem).expect("write trust anchor");

    std::fs::write(
        &config_path,
        enrollment_toml(server_url, token, Some(&anchor_path), dir.path()),
    )
    .expect("write agent.toml");

    let config = load_from_path(&config_path).expect("enrollment fixture config must be valid");

    EnrollmentFixture {
        config,
        config_path,
        cert_path,
        key_path,
        identity_path,
        _dir: dir,
    }
}

/// An `agent.toml` with `[enrollment]`: `server_url`, `token`, the trust anchor at
/// `anchor` when given, and the identity artifacts under `dir`.
pub fn enrollment_toml(server_url: &str, token: &str, anchor: Option<&Path>, dir: &Path) -> String {
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.dat");
    let identity_path = dir.join("identity.json");
    // Paths go in TOML *literal* strings (single quotes) so Windows
    // backslashes are not treated as escape sequences.
    let anchor_line = anchor
        .map(|a| format!("trust_anchor_path = '{}'\n", a.display()))
        .unwrap_or_default();
    format!(
        "[server]\n\
         url = \"{server_url}\"\n\
         {anchor_line}\
         \n\
         [agent]\n\
         id = \"01934abc-def0-7000-89ab-000000000001\"\n\
         hostname = \"FIN-PC-014\"\n\
         \n\
         [heartbeat]\n\
         interval_seconds = 1\n\
         request_timeout_seconds = 5\n\
         max_retries = 3\n\
         backoff_initial_ms = 50\n\
         backoff_factor = 2.0\n\
         backoff_max_ms = 1000\n\
         \n\
         [enrollment]\n\
         token = \"{token}\"\n\
         cert_path = '{cert}'\n\
         key_path = '{key}'\n\
         identity_path = '{identity}'\n\
         timeout_seconds = 30\n\
         max_retries = 3\n\
         backoff_initial_ms = 10\n\
         backoff_factor = 2.0\n",
        server_url = server_url,
        token = token,
        anchor_line = anchor_line,
        cert = cert_path.display(),
        key = key_path.display(),
        identity = identity_path.display(),
    )
}

/// An `https://` `base_url` whose port is closed: a listener is bound to
/// obtain a free port, then dropped, so connection attempts are refused.
/// Drives the network-unreachable AC (AC-009).
pub async fn closed_port_url() -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind for closed port");
    let addr = listener.local_addr().expect("local_addr");
    drop(listener);
    format!("https://{addr}")
}

/// Decode a base64url-unpadded string (the `agent_pubkey` wire encoding,
/// SPEC-002 §Data contracts) back to raw bytes.
pub fn base64url_decode(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .expect("valid base64url-unpadded")
}

// =====================================================================
// SPEC-003 TLS harness (test-only). Trust material is generated fresh at
// setup with rcgen and never committed.
// =====================================================================

/// Test PKI: a CA the agent trusts for the server, a CA-signed server
/// cert (good) and a rogue-CA-signed one (for the untrusted-server case),
/// and an Ed25519 client cert (the agent identity) signed by the trusted
/// CA. `agent_seed` / `agent_pubkey` are the raw key bytes behind the
/// client cert, so the agent can sign and the mock can verify.
pub struct TlsTestPki {
    pub agent_id: String,
    pub trust_anchor_pem: String,
    pub agent_seed: [u8; 32],
    pub agent_pubkey: [u8; 32],
    pub client_cert_pem: String,
    good_server_cert: rustls::pki_types::CertificateDer<'static>,
    good_server_key_der: Vec<u8>,
    rogue_server_cert: rustls::pki_types::CertificateDer<'static>,
    rogue_server_key_der: Vec<u8>,
    trusted_client_root: rustls::pki_types::CertificateDer<'static>,
    rogue_client_root: rustls::pki_types::CertificateDer<'static>,
    issuer: Arc<Issuer>,
}

/// The test CA as the issuer of the client certificates enrollment returns.
struct Issuer {
    cert: rcgen::Certificate,
    key: KeyPair,
}

/// An agent's raw Ed25519 public key, as rcgen signs a certificate for it.
struct RawEd25519([u8; 32]);

impl rcgen::PublicKeyData for RawEd25519 {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }

    fn algorithm(&self) -> &rcgen::SignatureAlgorithm {
        &PKCS_ED25519
    }
}

impl Issuer {
    /// A client certificate for `agent_pubkey`, `CN=agent_id`, signed by the CA.
    fn client_cert_pem(&self, agent_id: &str, agent_pubkey: [u8; 32]) -> String {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("client params");
        params.distinguished_name.push(DnType::CommonName, agent_id);
        params
            .signed_by(&RawEd25519(agent_pubkey), &self.cert, &self.key)
            .expect("ca-signed client cert")
            .pem()
    }
}

fn make_ca(cn: &str) -> (rcgen::Certificate, KeyPair) {
    let key = KeyPair::generate().expect("ca key");
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    params.distinguished_name.push(DnType::CommonName, cn);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let cert = params.self_signed(&key).expect("self-signed ca");
    (cert, key)
}

fn make_server_cert(ca: &rcgen::Certificate, ca_key: &KeyPair) -> (rcgen::Certificate, KeyPair) {
    let key = KeyPair::generate().expect("server key");
    let mut params = CertificateParams::new(vec!["localhost".to_string()]).expect("server params");
    params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
    params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    let cert = params
        .signed_by(&key, ca, ca_key)
        .expect("ca-signed server cert");
    (cert, key)
}

/// A renewal's pair (SPEC-025): a new Ed25519 key and a certificate for it,
/// `CN=agent_id`, signed by the same test CA.
pub struct RenewedPair {
    pub seed: [u8; 32],
    pub pubkey: [u8; 32],
    pub cert_pem: String,
}

impl TlsTestPki {
    /// A new key for this agent and the CA's certificate for it.
    pub fn renewed_pair(&self) -> RenewedPair {
        let keypair = cg_agent::crypto::AgentKeypair::generate().expect("a new key");
        let pubkey = keypair.public_key_bytes();
        RenewedPair {
            seed: *keypair.secret_seed(),
            pubkey,
            cert_pem: self.issuer.client_cert_pem(&self.agent_id, pubkey),
        }
    }
}

/// Generate a fresh test PKI bound to `agent_id`.
pub fn generate_test_pki(agent_id: &str) -> TlsTestPki {
    let (ca, ca_key) = make_ca("CyberGuard Test CA");
    let (server, server_key) = make_server_cert(&ca, &ca_key);
    let (rogue_ca, rogue_ca_key) = make_ca("Rogue CA");
    let (rogue_server, rogue_server_key) = make_server_cert(&rogue_ca, &rogue_ca_key);

    let client_key = KeyPair::generate_for(&PKCS_ED25519).expect("client ed25519 key");
    let mut client_params = CertificateParams::new(Vec::<String>::new()).expect("client params");
    client_params
        .distinguished_name
        .push(DnType::CommonName, agent_id);
    let client_cert = client_params
        .signed_by(&client_key, &ca, &ca_key)
        .expect("ca-signed client cert");

    let signing = ed25519_dalek::SigningKey::from_pkcs8_der(&client_key.serialize_der())
        .expect("ed25519 from pkcs8");

    TlsTestPki {
        agent_id: agent_id.to_string(),
        trust_anchor_pem: ca.pem(),
        agent_seed: signing.to_bytes(),
        agent_pubkey: signing.verifying_key().to_bytes(),
        client_cert_pem: client_cert.pem(),
        good_server_cert: server.der().clone(),
        good_server_key_der: server_key.serialize_der(),
        rogue_server_cert: rogue_server.der().clone(),
        rogue_server_key_der: rogue_server_key.serialize_der(),
        trusted_client_root: ca.der().clone(),
        rogue_client_root: rogue_ca.der().clone(),
        issuer: Arc::new(Issuer {
            cert: ca,
            key: ca_key,
        }),
    }
}

/// Adversarial knob for the TLS mock.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TlsMockMode {
    /// Valid server cert chaining to the trust anchor; accepts the client.
    Normal,
    /// Server presents a cert NOT chaining to the agent's trust anchor.
    UntrustedServerCert,
    /// Client verifier uses a root the agent's cert does not chain to.
    RejectClientCert,
    /// Server offers only TLS 1.2.
    Tls12Only,
    /// Server offers TLS 1.3 with only `TLS_AES_128_GCM_SHA256`, the suite
    /// ADR-0004 leaves out.
    Aes128Only,
}

/// In-process TLS-terminating mock for the secure heartbeat path. Records
/// every accepted outer envelope, and every attempt with the status it
/// answered. Verifies the Ed25519 signature over the
/// JCS(outer-minus-signature), rejects replayed nonces, and (optionally)
/// rejects every envelope to exercise the agent's warn-and-continue path,
/// or lets a responder force the status of chosen envelopes.
pub struct TlsMockServer {
    pub base_url: String,
    received: Arc<Mutex<Vec<Value>>>,
    attempts: Arc<Mutex<Vec<MockAttempt>>>,
    connections: Arc<AtomicUsize>,
    dropped: Arc<Mutex<Vec<DroppedRequest>>>,
    refusal_reason: Arc<Mutex<Option<String>>>,
    answer_body: Arc<Mutex<Option<AnswerBody>>>,
    _task: JoinHandle<()>,
}

/// The body of the answer to an envelope answered with a status, as ingest
/// carries `commands` in one of any status (SPEC-037 §Data contracts §3);
/// `None` leaves the body the mock would send without it.
pub type AnswerBody = Arc<dyn Fn(&Value, u16) -> Option<String> + Send + Sync>;

/// How the mock answers a request (SPEC-003 Amendment 2026-12-06). Without
/// a plan it answers every request [`AnswerStyle::Close`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnswerStyle {
    /// `connection: keep-alive`, with `keep-alive: timeout=<s>` when given;
    /// the next request is read on the same connection.
    KeepAlive(Option<u64>),
    /// `connection: close`, then the connection closes.
    Close,
    /// No `content-length`: the answer runs to the close, which follows.
    NoContentLength,
    /// The connection closes without an answer; the request is recorded as
    /// dropped, not as an attempt.
    Drop,
}

/// The style of the request numbered `nth` across the mock and
/// `on_connection` on its connection, both from 1.
pub type AnswerPlan = Arc<dyn Fn(usize, usize) -> AnswerStyle + Send + Sync>;

/// A request the mock closed its connection on without answering.
#[derive(Clone)]
pub struct DroppedRequest {
    pub envelope: Value,
    pub at: std::time::Instant,
}

/// A status a [`Responder`] returns to hold the request open and never
/// answer it: the attempt is recorded with this status (SPEC-024
/// install_ac_007, a stalled final request).
pub const STALL: u16 = 0;

/// Sees each parsed envelope before verification; `Some(status)` answers
/// it with that status instead.
pub type Responder = Arc<dyn Fn(&Value) -> Option<u16> + Send + Sync>;

/// One envelope the mock answered, the status it answered with, and when.
#[derive(Clone)]
pub struct MockAttempt {
    pub status: u16,
    pub envelope: Value,
    pub at: std::time::Instant,
}

struct TlsMockState {
    received: Arc<Mutex<Vec<Value>>>,
    attempts: Arc<Mutex<Vec<MockAttempt>>>,
    seen_nonces: Mutex<HashSet<String>>,
    agent_pubkey: [u8; 32],
    /// When set, envelopes are verified under the key a [`TlsEnrollMock`] last certified,
    /// read at each request, instead of `agent_pubkey`.
    enrolled_key: Option<Arc<Mutex<Option<[u8; 32]>>>>,
    /// When set, every envelope is answered with this status (simulates a
    /// server-side rejection, e.g. timestamp skew — AC-005).
    reject_status: Option<u16>,
    responder: Option<Responder>,
    plan: Option<AnswerPlan>,
    requests_seen: AtomicUsize,
    dropped: Arc<Mutex<Vec<DroppedRequest>>>,
    /// When set, a 4xx answer's body names this reason, as ingest's does;
    /// otherwise the body is empty.
    refusal_reason: Arc<Mutex<Option<String>>>,
    answer_body: Arc<Mutex<Option<AnswerBody>>>,
}

fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// The server's provider: ring's, its cipher suites cut to `TLS_AES_128_GCM_SHA256` in
/// [`TlsMockMode::Aes128Only`].
fn server_provider(mode: TlsMockMode) -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    if mode == TlsMockMode::Aes128Only {
        provider
            .cipher_suites
            .retain(|cs| cs.suite() == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
    }
    Arc::new(provider)
}

static TLS12_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// The protocol versions the server offers in `mode`.
fn server_versions(mode: TlsMockMode) -> &'static [&'static rustls::SupportedProtocolVersion] {
    match mode {
        TlsMockMode::Tls12Only => TLS12_ONLY,
        _ => TLS13_ONLY,
    }
}

/// The server's certificate and key in `mode`: the rogue CA's, or the trusted CA's.
fn server_pair(
    pki: &TlsTestPki,
    mode: TlsMockMode,
) -> (
    rustls::pki_types::CertificateDer<'static>,
    rustls::pki_types::PrivateKeyDer<'static>,
) {
    let (cert, key_der) = match mode {
        TlsMockMode::UntrustedServerCert => (
            pki.rogue_server_cert.clone(),
            pki.rogue_server_key_der.clone(),
        ),
        _ => (
            pki.good_server_cert.clone(),
            pki.good_server_key_der.clone(),
        ),
    };
    let key = rustls::pki_types::PrivateKeyDer::try_from(key_der).expect("server key der");
    (cert, key)
}

fn build_server_config(pki: &TlsTestPki, mode: TlsMockMode) -> rustls::ServerConfig {
    let (cert, key) = server_pair(pki, mode);
    let client_root = match mode {
        TlsMockMode::RejectClientCert => pki.rogue_client_root.clone(),
        _ => pki.trusted_client_root.clone(),
    };

    let mut roots = rustls::RootCertStore::empty();
    roots.add(client_root).expect("add client root");
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        ring_provider(),
    )
    .build()
    .expect("client verifier");

    rustls::ServerConfig::builder_with_provider(server_provider(mode))
        .with_protocol_versions(server_versions(mode))
        .expect("protocol versions")
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![cert], key)
        .expect("server cert")
}

impl TlsMockServer {
    /// Start a TLS mock in the given `mode`, accepting valid signed
    /// envelopes.
    pub async fn start(pki: &TlsTestPki, mode: TlsMockMode) -> Self {
        Self::start_inner(pki, mode, None, None, 0).await
    }

    /// Start a TLS mock that completes the handshake but answers every
    /// signed envelope with `reject_status` (simulates a server-side
    /// rejection such as timestamp skew — AC-005). TLS itself is Normal.
    pub async fn start_rejecting(pki: &TlsTestPki, reject_status: u16) -> Self {
        Self::start_inner(pki, TlsMockMode::Normal, Some(reject_status), None, 0).await
    }

    /// Start a Normal TLS mock whose `responder` may force the status of
    /// any envelope; envelopes it passes on are verified as usual.
    pub async fn start_with_responder(pki: &TlsTestPki, responder: Responder) -> Self {
        Self::start_inner(pki, TlsMockMode::Normal, None, Some(responder), 0).await
    }

    /// Start a Normal TLS mock on a given local `port` (0 = any).
    pub async fn start_on_port(pki: &TlsTestPki, port: u16) -> Self {
        Self::start_inner(pki, TlsMockMode::Normal, None, None, port).await
    }

    /// Start a Normal TLS mock that verifies envelopes under `agent_pubkey`, the key of an
    /// agent that enrolled against a [`TlsEnrollMock`] of the same `pki`.
    pub async fn start_for_key(pki: &TlsTestPki, agent_pubkey: [u8; 32]) -> Self {
        Self::start_keyed(pki, TlsMockMode::Normal, None, None, 0, agent_pubkey).await
    }

    /// As [`Self::start_for_key`], on a given local `port`: a test that must name the
    /// heartbeat URL before the agent's key exists reserves the port first.
    pub async fn start_for_key_on_port(
        pki: &TlsTestPki,
        port: u16,
        agent_pubkey: [u8; 32],
    ) -> Self {
        Self::start_keyed(pki, TlsMockMode::Normal, None, None, port, agent_pubkey).await
    }

    /// Start a Normal TLS mock on `port` (0 = any) that verifies envelopes under the key
    /// `enroll` last certified, whenever that happens, and whose `responder` may force the
    /// status of any envelope: the heartbeat server of an agent that enrolls during the test.
    pub async fn start_for_enrolled(
        pki: &TlsTestPki,
        enroll: &TlsEnrollMock,
        port: u16,
        responder: Option<Responder>,
    ) -> Self {
        Self::start_with_key_source(
            pki,
            TlsMockMode::Normal,
            None,
            responder,
            (Ipv4Addr::LOCALHOST, port),
            pki.agent_pubkey,
            Some(enroll.last_key.clone()),
            None,
        )
        .await
    }

    /// A mock that answers each request in the style `plan` gives it
    /// (SPEC-003 Amendment 2026-12-06), and counts the connections it
    /// accepts.
    pub async fn start_with_plan(pki: &TlsTestPki, plan: AnswerPlan) -> Self {
        Self::start_with_key_source(
            pki,
            TlsMockMode::Normal,
            None,
            None,
            (Ipv4Addr::LOCALHOST, 0),
            pki.agent_pubkey,
            None,
            Some(plan),
        )
        .await
    }

    /// A Normal mock that keeps every connection open after its answer, and
    /// whose `responder` may force the status of any envelope (SPEC-037
    /// response_ac_007).
    pub async fn start_keeping(pki: &TlsTestPki, responder: Responder) -> Self {
        Self::start_with_key_source(
            pki,
            TlsMockMode::Normal,
            None,
            Some(responder),
            (Ipv4Addr::LOCALHOST, 0),
            pki.agent_pubkey,
            None,
            Some(Arc::new(|_, _| AnswerStyle::KeepAlive(Some(72)))),
        )
        .await
    }

    /// A mock on `address`, whose certificate names `localhost` and
    /// 127.0.0.1 alone, so that an agent that reaches another address there
    /// verified the server's name and not the address (SPEC-037
    /// response_ac_008).
    pub async fn start_at(pki: &TlsTestPki, mode: TlsMockMode, address: (Ipv4Addr, u16)) -> Self {
        Self::start_with_key_source(pki, mode, None, None, address, pki.agent_pubkey, None, None)
            .await
    }

    async fn start_inner(
        pki: &TlsTestPki,
        mode: TlsMockMode,
        reject_status: Option<u16>,
        responder: Option<Responder>,
        port: u16,
    ) -> Self {
        Self::start_keyed(pki, mode, reject_status, responder, port, pki.agent_pubkey).await
    }

    async fn start_keyed(
        pki: &TlsTestPki,
        mode: TlsMockMode,
        reject_status: Option<u16>,
        responder: Option<Responder>,
        port: u16,
        agent_pubkey: [u8; 32],
    ) -> Self {
        Self::start_with_key_source(
            pki,
            mode,
            reject_status,
            responder,
            (Ipv4Addr::LOCALHOST, port),
            agent_pubkey,
            None,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_with_key_source(
        pki: &TlsTestPki,
        mode: TlsMockMode,
        reject_status: Option<u16>,
        responder: Option<Responder>,
        address: (Ipv4Addr, u16),
        agent_pubkey: [u8; 32],
        enrolled_key: Option<Arc<Mutex<Option<[u8; 32]>>>>,
        plan: Option<AnswerPlan>,
    ) -> Self {
        let received: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let attempts: Arc<Mutex<Vec<MockAttempt>>> = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let dropped: Arc<Mutex<Vec<DroppedRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let refusal_reason: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let answer_body: Arc<Mutex<Option<AnswerBody>>> = Arc::new(Mutex::new(None));
        let acceptor = TlsAcceptor::from(Arc::new(build_server_config(pki, mode)));
        let listener = TcpListener::bind(address).await.expect("bind tls mock");
        let port = listener.local_addr().expect("local_addr").port();

        let state = Arc::new(TlsMockState {
            received: received.clone(),
            attempts: attempts.clone(),
            seen_nonces: Mutex::new(HashSet::new()),
            agent_pubkey,
            enrolled_key,
            reject_status,
            responder,
            plan,
            requests_seen: AtomicUsize::new(0),
            dropped: dropped.clone(),
            refusal_reason: refusal_reason.clone(),
            answer_body: answer_body.clone(),
        });

        let accepted = connections.clone();
        let task = tokio::spawn(async move {
            loop {
                let (tcp, _) = match listener.accept().await {
                    Ok(v) => v,
                    Err(_) => break,
                };
                let acceptor = acceptor.clone();
                let state = state.clone();
                let accepted = accepted.clone();
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        accepted.fetch_add(1, Ordering::SeqCst);
                        let _ = handle_tls_conn(tls, state).await;
                    }
                });
            }
        });

        Self {
            // The IP, not `localhost`: the mock listens on 127.0.0.1 only,
            // and on Windows `localhost` resolves to ::1 first, where a
            // refused connection costs ~2 s per POST. The server cert
            // carries a 127.0.0.1 IP SAN.
            base_url: format!("https://{}:{port}", address.0),
            received,
            attempts,
            connections,
            dropped,
            refusal_reason,
            answer_body,
            _task: task,
        }
    }

    /// From now on, name `reason` in the body of every 4xx answer.
    pub fn set_refusal_reason(&self, reason: &str) {
        *self.refusal_reason.lock().expect("refusal reason lock") = Some(reason.to_string());
    }

    /// Stop listening: the next connection is refused.
    pub fn stop(&self) {
        self._task.abort();
    }

    /// From now on, answer with the body `body` gives (SPEC-037).
    pub fn set_answer_body(&self, body: AnswerBody) {
        *self.answer_body.lock().expect("answer body lock") = Some(body);
    }

    /// The TLS connections whose handshake completed.
    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// The requests the mock closed its connection on without answering.
    pub fn dropped(&self) -> Vec<DroppedRequest> {
        self.dropped.lock().expect("dropped lock").clone()
    }

    pub fn received(&self) -> Vec<Value> {
        self.received.lock().expect("received lock").clone()
    }

    pub fn received_count(&self) -> usize {
        self.received.lock().expect("received lock").len()
    }

    /// Every envelope answered so far, in arrival order.
    pub fn attempts(&self) -> Vec<MockAttempt> {
        self.attempts.lock().expect("attempts lock").clone()
    }
}

async fn handle_tls_conn(
    mut tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    state: Arc<TlsMockState>,
) -> std::io::Result<()> {
    let mut buf = [0u8; 8192];
    let mut data: Vec<u8> = Vec::new();
    let mut on_connection = 0usize;

    loop {
        // One request: its head, then its body by `content-length`.
        let (body_start, body_end) = loop {
            if let Some(hdr_end) = find_subsequence(&data, b"\r\n\r\n") {
                let content_length = parse_content_length(&data[..hdr_end]);
                let body_start = hdr_end + 4;
                if data.len() >= body_start + content_length {
                    break (body_start, body_start + content_length);
                }
            }
            let n = tls.read(&mut buf).await?;
            if n == 0 {
                return Ok(());
            }
            data.extend_from_slice(&buf[..n]);
        };
        on_connection += 1;
        let nth = state.requests_seen.fetch_add(1, Ordering::SeqCst) + 1;
        let style = state
            .plan
            .as_ref()
            .map_or(AnswerStyle::Close, |plan| plan(nth, on_connection));
        if style == AnswerStyle::Drop {
            let envelope =
                serde_json::from_slice(&data[body_start..body_end]).unwrap_or(Value::Null);
            state
                .dropped
                .lock()
                .expect("dropped lock")
                .push(DroppedRequest {
                    envelope,
                    at: std::time::Instant::now(),
                });
            return Ok(());
        }
        let (status, envelope) = process_body(&data[body_start..body_end], &state);
        if status == STALL {
            std::future::pending::<()>().await;
        }
        let text = status_text(status);
        let given = state.answer_body.lock().expect("answer body lock").clone();
        let body = match given.and_then(|body| body(&envelope, status)) {
            Some(body) => body,
            None => match &*state.refusal_reason.lock().expect("refusal reason lock") {
                Some(reason) if (400..500).contains(&status) => {
                    json!({ "error": reason }).to_string()
                }
                _ => String::new(),
            },
        };
        let length = body.len();
        let resp = match style {
            AnswerStyle::KeepAlive(Some(timeout)) => format!(
                "HTTP/1.1 {status} {text}\r\ncontent-length: {length}\r\nconnection: keep-alive\r\nkeep-alive: timeout={timeout}\r\n\r\n{body}"
            ),
            AnswerStyle::KeepAlive(None) => format!(
                "HTTP/1.1 {status} {text}\r\ncontent-length: {length}\r\nconnection: keep-alive\r\n\r\n{body}"
            ),
            AnswerStyle::NoContentLength => {
                format!("HTTP/1.1 {status} {text}\r\nconnection: keep-alive\r\n\r\n{body}")
            }
            AnswerStyle::Close | AnswerStyle::Drop => format!(
                "HTTP/1.1 {status} {text}\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n{body}"
            ),
        };
        tls.write_all(resp.as_bytes()).await?;
        if !matches!(style, AnswerStyle::KeepAlive(_)) {
            let _ = tls.shutdown().await;
            return Ok(());
        }
        tls.flush().await?;
        data.drain(..body_end);
    }
}

/// SPEC-023 §Operational §6 — the enrollment listener over TLS: server
/// authentication only, TLS 1.3 with the server certificate `pki`'s CA
/// issued, unless the mode says otherwise. `POST /v1/agents/enroll` records
/// every request body and answers 200 with a client certificate the CA
/// issues for the agent's key (so an enrolled agent can heartbeat over
/// mTLS), or a programmed status. Counts every TCP connection it accepts,
/// whether its handshake completes or not.
pub struct TlsEnrollMock {
    pub base_url: String,
    enroll_received: Arc<Mutex<Vec<Value>>>,
    enroll_plan: Arc<Mutex<Vec<u16>>>,
    enroll_default_status: Arc<Mutex<u16>>,
    certificate_override: Arc<Mutex<Option<String>>>,
    certificate_suffix: Arc<Mutex<String>>,
    connections: Arc<AtomicUsize>,
    /// The agent key the last successful enrollment certified.
    last_key: Arc<Mutex<Option<[u8; 32]>>>,
    _task: JoinHandle<()>,
}

struct EnrollState {
    enroll_received: Arc<Mutex<Vec<Value>>>,
    enroll_plan: Arc<Mutex<Vec<u16>>>,
    enroll_default_status: Arc<Mutex<u16>>,
    certificate_override: Arc<Mutex<Option<String>>>,
    certificate_suffix: Arc<Mutex<String>>,
    issuer: Arc<Issuer>,
    last_key: Arc<Mutex<Option<[u8; 32]>>>,
}

impl TlsEnrollMock {
    pub async fn start(pki: &TlsTestPki, mode: TlsMockMode) -> Self {
        let (cert, key) = server_pair(pki, mode);
        let config = rustls::ServerConfig::builder_with_provider(server_provider(mode))
            .with_protocol_versions(server_versions(mode))
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("server cert");
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind tls enroll mock");
        let port = listener.local_addr().expect("local_addr").port();

        let enroll_received: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let enroll_plan: Arc<Mutex<Vec<u16>>> = Arc::new(Mutex::new(Vec::new()));
        let enroll_default_status: Arc<Mutex<u16>> = Arc::new(Mutex::new(200));
        let certificate_override: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let certificate_suffix: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let last_key: Arc<Mutex<Option<[u8; 32]>>> = Arc::new(Mutex::new(None));
        let state = Arc::new(EnrollState {
            enroll_received: enroll_received.clone(),
            enroll_plan: enroll_plan.clone(),
            enroll_default_status: enroll_default_status.clone(),
            certificate_override: certificate_override.clone(),
            certificate_suffix: certificate_suffix.clone(),
            issuer: pki.issuer.clone(),
            last_key: last_key.clone(),
        });

        let counted = connections.clone();
        let task = tokio::spawn(async move {
            loop {
                let (tcp, _) = match listener.accept().await {
                    Ok(v) => v,
                    Err(_) => break,
                };
                counted.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                let state = state.clone();
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        let _ = handle_enroll_conn(tls, state).await;
                    }
                });
            }
        });

        Self {
            // The IP, as the mTLS mock's: the server cert carries a 127.0.0.1 SAN.
            base_url: format!("https://127.0.0.1:{port}"),
            enroll_received,
            enroll_plan,
            enroll_default_status,
            certificate_override,
            certificate_suffix,
            connections,
            last_key,
            _task: task,
        }
    }

    pub fn enroll_received_count(&self) -> usize {
        self.enroll_received.lock().expect("enroll lock").len()
    }

    pub fn enroll_received(&self) -> Vec<Value> {
        self.enroll_received.lock().expect("enroll lock").clone()
    }

    /// Forget all recorded enrollment requests (used to assert a second
    /// run does not POST to `/v1/agents/enroll`).
    pub fn reset_enroll(&self) {
        self.enroll_received.lock().expect("enroll lock").clear();
    }

    /// Program a finite sequence of enrollment HTTP statuses (consumed
    /// one per request). After the sequence is exhausted, the default
    /// status applies.
    pub fn set_enroll_plan(&self, codes: Vec<u16>) {
        let mut plan = self.enroll_plan.lock().expect("enroll_plan lock");
        plan.clear();
        plan.extend(codes);
    }

    /// Set the status returned for every enrollment request once the
    /// finite plan is empty. Defaults to 200. Use 500 to make every
    /// retry fail (AC-008).
    pub fn set_enroll_default(&self, code: u16) {
        *self
            .enroll_default_status
            .lock()
            .expect("enroll_default lock") = code;
    }

    /// Answer every successful enrollment with `certificate_pem` instead of a
    /// certificate issued for the request's key: a server's answer whose
    /// certificate is not the agent's (SPEC-024 Amendment 2026-11-04, item 5).
    /// Off by default.
    pub fn set_certificate_override(&self, certificate_pem: &str) {
        *self
            .certificate_override
            .lock()
            .expect("certificate_override lock") = Some(certificate_pem.to_string());
    }

    /// Append `suffix` to the certificate issued for the request's key: an
    /// answer whose first block is the agent's own and whose document goes on
    /// (SPEC-024 Amendment 2026-11-07). An override answers with a certificate
    /// for another key, which this does not. Empty by default.
    pub fn set_certificate_suffix(&self, suffix: &str) {
        *self
            .certificate_suffix
            .lock()
            .expect("certificate_suffix lock") = suffix.to_string();
    }

    /// The TCP connections accepted so far, a failed handshake's included.
    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

async fn handle_enroll_conn(
    mut tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    state: Arc<EnrollState>,
) -> std::io::Result<()> {
    let mut buf = [0u8; 8192];
    let mut data: Vec<u8> = Vec::new();
    loop {
        let n = tls.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        data.extend_from_slice(&buf[..n]);
        let Some(hdr_end) = find_subsequence(&data, b"\r\n\r\n") else {
            continue;
        };
        let content_length = parse_content_length(&data[..hdr_end]);
        let body_start = hdr_end + 4;
        if data.len() < body_start + content_length {
            continue;
        }
        let request_line = String::from_utf8_lossy(&data[..hdr_end])
            .lines()
            .next()
            .unwrap_or_default()
            .to_string();
        let (status, body) = if request_line.starts_with("POST /v1/agents/enroll ") {
            answer_enroll(&data[body_start..body_start + content_length], &state)
        } else {
            (404, json!({ "error": "not found" }))
        };
        let body = body.to_string();
        let resp = format!(
            "HTTP/1.1 {status} {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            status_text(status),
            body.len()
        );
        tls.write_all(resp.as_bytes()).await?;
        let _ = tls.shutdown().await;
        return Ok(());
    }
}

/// Record the request and answer it: the programmed status, and on 2xx the
/// response with a client certificate for the request's `agent_pubkey`.
fn answer_enroll(body: &[u8], state: &EnrollState) -> (u16, Value) {
    let Ok(req) = serde_json::from_slice::<Value>(body) else {
        return (400, json!({ "error": "malformed request" }));
    };
    state
        .enroll_received
        .lock()
        .expect("enroll lock")
        .push(req.clone());
    let code = {
        let mut plan = state.enroll_plan.lock().expect("enroll_plan lock");
        if plan.is_empty() {
            *state
                .enroll_default_status
                .lock()
                .expect("enroll_default lock")
        } else {
            plan.remove(0)
        }
    };
    if !(200..300).contains(&code) {
        return (code, json!({ "error": "enrollment rejected by mock" }));
    }
    let pubkey: Option<[u8; 32]> = req["agent_pubkey"].as_str().and_then(|s| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s)
            .ok()
            .and_then(|b| b.try_into().ok())
    });
    let certificate_override = state
        .certificate_override
        .lock()
        .expect("certificate_override lock")
        .clone();
    match (pubkey, certificate_override) {
        (Some(_), Some(certificate)) => (code, enroll_response(&certificate)),
        (Some(key), None) => {
            *state.last_key.lock().expect("last_key lock") = Some(key);
            let suffix = state
                .certificate_suffix
                .lock()
                .expect("certificate_suffix lock")
                .clone();
            let certificate = state.issuer.client_cert_pem(TEST_AGENT_ID, key);
            (code, enroll_response(&format!("{certificate}{suffix}")))
        }
        (None, _) => (400, json!({ "error": "malformed agent_pubkey" })),
    }
}

fn process_body(body: &[u8], state: &TlsMockState) -> (u16, Value) {
    let envelope: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return (400, Value::Null),
    };
    let status = verify_and_accept(&envelope, state);
    state
        .attempts
        .lock()
        .expect("attempts lock")
        .push(MockAttempt {
            status,
            envelope: envelope.clone(),
            at: std::time::Instant::now(),
        });
    (status, envelope)
}

fn verify_and_accept(envelope: &Value, state: &TlsMockState) -> u16 {
    if let Some(status) = state.reject_status {
        return status;
    }
    if let Some(status) = state.responder.as_ref().and_then(|r| r(envelope)) {
        return status;
    }

    // Verify the Ed25519 signature over JCS(outer minus signature).
    let sig_b64 = match envelope.get("signature").and_then(Value::as_str) {
        Some(s) => s,
        None => return 400,
    };
    let sig_bytes = base64url_decode(sig_b64);
    let sig_arr: [u8; 64] = match sig_bytes.try_into() {
        Ok(a) => a,
        Err(_) => return 400,
    };
    let mut signed = envelope.clone();
    if let Some(obj) = signed.as_object_mut() {
        obj.remove("signature");
    }
    let canonical = match serde_jcs::to_vec(&signed) {
        Ok(c) => c,
        Err(_) => return 400,
    };
    let agent_pubkey = match &state.enrolled_key {
        Some(enrolled) => match *enrolled.lock().expect("enrolled key lock") {
            Some(key) => key,
            None => return 401,
        },
        None => state.agent_pubkey,
    };
    let verifying_key = match ed25519_dalek::VerifyingKey::from_bytes(&agent_pubkey) {
        Ok(k) => k,
        Err(_) => return 400,
    };
    let signature = ed25519_dalek::Signature::from_bytes(&sig_arr);
    if verifying_key.verify_strict(&canonical, &signature).is_err() {
        return 401;
    }

    // Replay defense: reject a nonce we have already seen.
    let nonce = envelope
        .get("nonce")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    {
        let mut seen = state.seen_nonces.lock().expect("nonce lock");
        if !seen.insert(nonce) {
            return 409;
        }
    }

    state
        .received
        .lock()
        .expect("received lock")
        .push(envelope.clone());
    200
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_content_length(headers: &[u8]) -> usize {
    let text = String::from_utf8_lossy(headers).to_lowercase();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("content-length:") {
            return rest.trim().parse().unwrap_or(0);
        }
    }
    0
}

fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

/// A secure-path fixture: an `AgentConfig` whose `trust_anchor_path`
/// points at a temp PEM of the test CA (activating the SPEC-003 secure
/// path), plus the matching agent `Identity`. Keep it alive for the test
/// (its temp file backs `trust_anchor_path`).
pub struct SecureFixture {
    pub config: AgentConfig,
    pub identity: cg_agent::identity::Identity,
    /// Backs `config.server.trust_anchor_path`; keep alive for the test.
    pub trust_anchor: NamedTempFile,
}

/// Build a [`SecureFixture`] pointing the secure path at `server_url`,
/// trusting `pki`'s CA, and carrying `pki`'s agent identity.
pub fn secure_fixture(server_url: &str, pki: &TlsTestPki) -> SecureFixture {
    let mut trust_anchor = NamedTempFile::new().expect("trust anchor tempfile");
    trust_anchor
        .write_all(pki.trust_anchor_pem.as_bytes())
        .expect("write trust anchor");
    trust_anchor.flush().expect("flush trust anchor");

    let config = AgentConfig {
        server: ServerConfig {
            url: server_url.to_string(),
            trust_anchor_path: Some(trust_anchor.path().display().to_string()),
            heartbeat_url: None,
        },
        agent: AgentIdentity {
            id: pki.agent_id.clone(),
            hostname: "FIN-PC-014".to_string(),
        },
        heartbeat: HeartbeatConfig {
            interval_seconds: 1,
            request_timeout_seconds: 5,
            max_retries: 3,
            backoff_initial_ms: 50,
            backoff_factor: 2.0,
            backoff_max_ms: 1000,
        },
        log: LogConfig {
            level: "info".to_string(),
        },
        enrollment: None,
        tls: Some(TlsConfig {
            minimum_version: "1.3".to_string(),
        }),
        envelope: Some(EnvelopeConfig {
            canonical_form: "JCS".to_string(),
        }),
        response: None,
    };

    let identity = cg_agent::identity::Identity {
        agent_id: pki.agent_id.clone(),
        keypair: cg_agent::crypto::AgentKeypair::from_secret_bytes(&pki.agent_seed),
        client_certificate_pem: pki.client_cert_pem.clone(),
    };

    SecureFixture {
        config,
        identity,
        trust_anchor,
    }
}

// SPEC-017 additions — the secure path run in-process with a capture
// source, synthetic captured events, and envelope accessors.

/// A `run_secure` running in-process against a TLS mock.
pub struct SecureAgent {
    join: JoinHandle<Result<(), cg_agent::errors::AgentError>>,
    shutdown_tx: tokio::sync::oneshot::Sender<()>,
    _trust_anchor: NamedTempFile,
}

impl SecureAgent {
    /// Signal shutdown and wait for `run_secure` to return.
    pub async fn stop(self) -> Result<(), cg_agent::errors::AgentError> {
        let _ = self.shutdown_tx.send(());
        self.join.await.expect("run_secure must not panic")
    }
}

/// Start `run_secure` with `capture` against `mock_url`, trusting `pki`,
/// with the heartbeat interval set to `interval_seconds`.
pub fn start_secure_agent(
    pki: &TlsTestPki,
    mock_url: &str,
    interval_seconds: u64,
    capture: cg_agent::Capture,
) -> SecureAgent {
    let SecureFixture {
        mut config,
        identity,
        trust_anchor,
    } = secure_fixture(mock_url, pki);
    config.heartbeat.interval_seconds = interval_seconds;
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let join = tokio::spawn(async move {
        cg_agent::run_secure(config, identity, capture, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });
    SecureAgent {
        join,
        shutdown_tx,
        _trust_anchor: trust_anchor,
    }
}

/// A synthetic captured Launch for `pid`, as the dispatch would produce it.
pub fn synthetic_launch(pid: u32) -> cg_agent::etw::CapturedEvent {
    let ts = 1_791_072_000_000_000_000 + u64::from(pid) * 1_000;
    cg_agent::etw::CapturedEvent {
        pid,
        event_id: uuid::Uuid::now_v7().to_string(),
        activity_id: cg_agent::etw::ActivityId::Launch,
        image_file_name: format!("\\Device\\HarddiskVolume3\\probe\\p{pid}.exe"),
        parent_pid: 4,
        command_line: String::new(),
        subject_user_sid: String::new(),
        etw_timestamp_nanos: ts,
        created_time_nanos: Some(ts),
        kernel_created_time_nanos: None,
        exit_status: None,
    }
}

/// Enqueue a synthetic Launch for each pid in `pids`.
pub fn enqueue_launches(ring: &cg_agent::etw::EventRing, pids: impl IntoIterator<Item = u32>) {
    for pid in pids {
        ring.enqueue_or_drop(synthetic_launch(pid));
    }
}

/// The `body.events` of an outer envelope (empty when omitted).
pub fn envelope_events(envelope: &Value) -> Vec<Value> {
    envelope
        .pointer("/body/events")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

/// The pids of an envelope's events, in order.
pub fn envelope_pids(envelope: &Value) -> Vec<u64> {
    envelope_events(envelope)
        .iter()
        .filter_map(|e| e.pointer("/process/pid").and_then(Value::as_u64))
        .collect()
}

/// The `body.sequence_number` of an outer envelope.
pub fn envelope_sequence(envelope: &Value) -> u64 {
    envelope
        .pointer("/body/sequence_number")
        .and_then(Value::as_u64)
        .expect("body.sequence_number")
}

/// The `body.status` of an outer envelope.
pub fn envelope_status(envelope: &Value) -> String {
    envelope
        .pointer("/body/status")
        .and_then(Value::as_str)
        .expect("body.status")
        .to_string()
}

/// Poll `cond` every 20 ms until it holds or `timeout` passes; returns
/// whether it held.
pub async fn wait_until(timeout: std::time::Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if cond() {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    cond()
}
