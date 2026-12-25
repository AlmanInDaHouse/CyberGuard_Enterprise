//! A test server for SPEC-025's agent half: the mTLS listener's heartbeat
//! and renewal routes as ingest keeps them (`services/ingest/src/routes/`),
//! over an agent row with its certificate and its pending one.
//!
//! - A heartbeat under the row's certificate is verified under its key; one
//!   under the pending certificate under that certificate's key, and its
//!   `2xx` makes the pending certificate the agent's (SPEC-025 §Operational
//!   §3); any other certificate is `403 agent_superseded` and sets the copy
//!   flag.
//! - A renewal verifies both signatures, issues a certificate for the new
//!   key and stores it as the pending one; under the pending certificate it
//!   promotes that one first (§4).
//! - A revoked row answers `403 agent_revoked`.
//! - Knobs: a certificate refused in the handshake with a TLS alert, a
//!   renewal's status or answer forced, a renewal or a promotion followed by
//!   a close without an HTTP response, a heartbeat's status forced, the row
//!   restored after a renewal's answer.
//!
//! Each request is recorded with the certificate it presented and whether
//! its TLS session was resumed.
#![allow(dead_code)]

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ED25519};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::WebPkiClientVerifier;
use rustls::{DistinguishedName, SignatureScheme};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;

/// The test CA, a rogue CA, the server's certificate, and the agent's id.
pub struct RenewPki {
    pub agent_id: String,
    pub trust_anchor_pem: String,
    ca: rcgen::Certificate,
    ca_key: KeyPair,
    rogue: rcgen::Certificate,
    rogue_key: KeyPair,
    server_cert: CertificateDer<'static>,
    server_key_der: Vec<u8>,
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

fn make_ca(cn: &str) -> (rcgen::Certificate, KeyPair) {
    let key = KeyPair::generate().expect("ca key");
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    params.distinguished_name.push(DnType::CommonName, cn);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    (params.self_signed(&key).expect("ca"), key)
}

/// The date `days` from today, as rcgen takes a validity bound.
fn ymd(days: i64) -> (i32, u8, u8) {
    use chrono::Datelike as _;
    let date = (chrono::Utc::now() + chrono::Duration::days(days)).date_naive();
    (date.year(), date.month() as u8, date.day() as u8)
}

impl RenewPki {
    pub fn new(agent_id: &str) -> Self {
        let (ca, ca_key) = make_ca("CyberGuard Test CA");
        let (rogue, rogue_key) = make_ca("CyberGuard Test CA Rogue");
        let server_key = KeyPair::generate().expect("server key");
        let mut params =
            CertificateParams::new(vec!["localhost".to_string()]).expect("server params");
        params
            .subject_alt_names
            .push(rcgen::SanType::IpAddress(std::net::IpAddr::V4(
                std::net::Ipv4Addr::LOCALHOST,
            )));
        params
            .distinguished_name
            .push(DnType::CommonName, "localhost");
        let server = params
            .signed_by(&server_key, &ca, &ca_key)
            .expect("server cert");
        RenewPki {
            agent_id: agent_id.to_string(),
            trust_anchor_pem: ca.pem(),
            server_cert: server.der().clone(),
            server_key_der: server_key.serialize_der(),
            ca,
            ca_key,
            rogue,
            rogue_key,
        }
    }

    /// A client certificate for `pubkey`, `CN=cn`, from yesterday to `days`
    /// from today, signed by the CA or the rogue CA.
    pub fn issue(&self, cn: &str, pubkey: [u8; 32], days: i64, rogue: bool) -> String {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("client params");
        params.distinguished_name.push(DnType::CommonName, cn);
        let (y, m, d) = ymd(-1);
        params.not_before = rcgen::date_time_ymd(y, m, d);
        let (y, m, d) = ymd(days);
        params.not_after = rcgen::date_time_ymd(y, m, d);
        let (issuer, key) = if rogue {
            (&self.rogue, &self.rogue_key)
        } else {
            (&self.ca, &self.ca_key)
        };
        params
            .signed_by(&RawEd25519(pubkey), issuer, key)
            .expect("client cert")
            .pem()
    }

    /// The agent's certificate for `pubkey`, ending `days` from today.
    pub fn agent_cert(&self, pubkey: [u8; 32], days: i64) -> String {
        self.issue(&self.agent_id, pubkey, days, false)
    }
}

/// The DER of a PEM document's first certificate.
pub fn der_of(pem: &str) -> Vec<u8> {
    CertificateDer::pem_slice_iter(pem.as_bytes())
        .next()
        .expect("a certificate")
        .expect("PEM")
        .as_ref()
        .to_vec()
}

/// One request the server answered (or closed without answering, status 0).
#[derive(Clone, Debug)]
pub struct Request {
    pub path: String,
    pub presented: Vec<u8>,
    pub status: u16,
    pub resumed: bool,
    pub body: Value,
    /// The connection it came on, numbered from 1 in the order accepted.
    pub connection: usize,
    /// When its request was read.
    pub at: std::time::Instant,
}

/// The agent's row.
#[derive(Clone, Debug)]
pub struct Row {
    pub cert: Vec<u8>,
    pub pubkey: [u8; 32],
    pub pending: Option<(Vec<u8>, [u8; 32])>,
    pub revoked: bool,
    pub copy_flag: bool,
}

/// A renewal's answer that the agent discards (SPEC-025 renew_ac_103).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    /// `CN` of another agent.
    OtherName,
    /// A key other than the new one.
    OtherKey,
    /// Signed by another CA.
    OtherIssuer,
    /// Ending before the current certificate.
    Earlier,
}

/// A database restored, right after a renewal's answer, from a backup taken
/// before the renewal (SPEC-025 Amendment 2026-12-09): the row holds no
/// pending certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Restore {
    /// The backup holds the certificate the renewal was made under.
    HoldingOlder,
    /// The backup predates that certificate too: the row holds another.
    HoldingNeither,
}

/// What the server does besides the routes' rules.
#[derive(Clone, Debug, Default)]
pub struct Plan {
    /// A renewal answered with this status and `{ "error": ... }`.
    pub renew_status: Option<(u16, &'static str)>,
    /// A renewal answered `200` with a certificate that SPEC-025 §10's checks
    /// discard, stored as pending.
    pub renew_answer: Option<Variant>,
    /// The certificate a renewal issues is refused in the handshake.
    pub refuse_renewed: bool,
    /// Renewals whose pending certificate is stored, then the connection
    /// closed without a response.
    pub drop_renewals: u32,
    /// A renewal is read, and neither answered nor closed.
    pub hold_renewals: bool,
    /// After each renewal's answer, the row restored as this says.
    pub restore_after_renewal: Option<Restore>,
    /// Heartbeats that promote the pending certificate, then close without
    /// a response.
    pub drop_promotions: u32,
    /// Heartbeats answered with this status, nothing promoted.
    pub heartbeat_status: Option<u16>,
    /// Days a renewal's certificate lasts (90 when 0).
    pub renewed_days: i64,
    /// Answers with `connection: keep-alive` and `keep-alive: timeout=72`,
    /// and reads the next request on the same connection (SPEC-003
    /// Amendment 2026-12-06).
    pub keep: bool,
}

struct State {
    pki: Arc<RenewPki>,
    row: Mutex<Row>,
    refused: Arc<Mutex<HashSet<Vec<u8>>>>,
    plan: Mutex<Plan>,
    requests: Mutex<Vec<Request>>,
    nonces: Mutex<HashSet<String>>,
    connections: std::sync::atomic::AtomicUsize,
    /// When each connection the client closed was seen closed.
    closed: Mutex<Vec<(usize, std::time::Instant)>>,
}

pub struct RenewServer {
    pub base_url: String,
    state: Arc<State>,
    _task: JoinHandle<()>,
}

/// The client verifier: the CA's, but a certificate in `refused` is
/// refused, which the server sends as a TLS alert.
#[derive(Debug)]
struct Refusing {
    inner: Arc<dyn ClientCertVerifier>,
    refused: Arc<Mutex<HashSet<Vec<u8>>>>,
}

impl ClientCertVerifier for Refusing {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if self.refused.lock().unwrap().contains(end_entity.as_ref()) {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Revoked,
            ));
        }
        self.inner
            .verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

impl RenewServer {
    /// Start with the agent's row holding `cert_pem` and `pubkey`.
    pub async fn start(pki: Arc<RenewPki>, cert_pem: &str, pubkey: [u8; 32]) -> Self {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(pki.ca.der().clone()).expect("ca root");
        let inner = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .expect("verifier");
        let refused = Arc::new(Mutex::new(HashSet::new()));
        let verifier = Arc::new(Refusing {
            inner,
            refused: Arc::clone(&refused),
        });
        let key = PrivateKeyDer::try_from(pki.server_key_der.clone()).expect("server key");
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls 1.3")
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![pki.server_cert.clone()], key)
            .expect("server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let state = Arc::new(State {
            pki,
            row: Mutex::new(Row {
                cert: der_of(cert_pem),
                pubkey,
                pending: None,
                revoked: false,
                copy_flag: false,
            }),
            refused,
            plan: Mutex::new(Plan::default()),
            requests: Mutex::new(Vec::new()),
            nonces: Mutex::new(HashSet::new()),
            connections: std::sync::atomic::AtomicUsize::new(0),
            closed: Mutex::new(Vec::new()),
        });
        let task_state = Arc::clone(&state);
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let state = Arc::clone(&task_state);
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        let _ = handle(tls, state).await;
                    }
                });
            }
        });
        RenewServer {
            base_url: format!("https://127.0.0.1:{port}"),
            state,
            _task: task,
        }
    }

    /// The row holds `cert_pem` and `pubkey`, with nothing pending.
    pub fn reset_row(&self, cert_pem: &str, pubkey: [u8; 32]) {
        let mut row = self.state.row.lock().unwrap();
        row.cert = der_of(cert_pem);
        row.pubkey = pubkey;
        row.pending = None;
    }

    pub fn requests(&self) -> Vec<Request> {
        self.state.requests.lock().unwrap().clone()
    }

    /// When the client closed `connection`, if it has.
    pub fn closed_at(&self, connection: usize) -> Option<std::time::Instant> {
        self.state
            .closed
            .lock()
            .unwrap()
            .iter()
            .find(|(c, _)| *c == connection)
            .map(|(_, at)| *at)
    }

    pub fn row(&self) -> Row {
        self.state.row.lock().unwrap().clone()
    }

    pub fn plan(&self, change: impl FnOnce(&mut Plan)) {
        change(&mut self.state.plan.lock().unwrap());
    }

    /// The row holds another certificate: the agent's is superseded.
    pub fn supersede(&self) {
        let other = cg_agent::crypto::AgentKeypair::generate().expect("key");
        let cert = self.state.pki.agent_cert(other.public_key_bytes(), 90);
        let mut row = self.state.row.lock().unwrap();
        row.cert = der_of(&cert);
        row.pubkey = other.public_key_bytes();
        row.pending = None;
    }

    pub fn revoke(&self) {
        self.state.row.lock().unwrap().revoked = true;
    }

    /// Refuse `cert_pem` in the handshake, with a TLS alert.
    pub fn refuse(&self, cert_pem: &str) {
        self.state.refused.lock().unwrap().insert(der_of(cert_pem));
    }
}

async fn handle(
    mut tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    state: Arc<State>,
) -> std::io::Result<()> {
    let (presented, resumed) = {
        let connection = tls.get_ref().1;
        let presented = connection
            .peer_certificates()
            .and_then(|chain| chain.first())
            .map(|der| der.as_ref().to_vec())
            .unwrap_or_default();
        let resumed = connection.handshake_kind() == Some(rustls::HandshakeKind::Resumed);
        (presented, resumed)
    };
    let connection = state
        .connections
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        + 1;
    let mut data = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let (path, body, consumed) = loop {
            if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&data[..end]).to_string();
                let length = head
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                    })
                    .unwrap_or(0);
                if data.len() >= end + 4 + length {
                    let path = head
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or_default()
                        .to_string();
                    let body: Value = serde_json::from_slice(&data[end + 4..end + 4 + length])
                        .unwrap_or(Value::Null);
                    break (path, body, end + 4 + length);
                }
            }
            // A read that fails ends the connection as a close does.
            let n = tls.read(&mut buf).await.unwrap_or_default();
            if n == 0 {
                state
                    .closed
                    .lock()
                    .unwrap()
                    .push((connection, std::time::Instant::now()));
                return Ok(());
            }
            data.extend_from_slice(&buf[..n]);
        };
        data.drain(..consumed);
        let at = std::time::Instant::now();
        let outcome = match path.as_str() {
            "/v1/agents/heartbeat" => heartbeat(&state, &presented, &body),
            "/v1/agents/renew" => renew(&state, &presented, &body),
            _ => Outcome::Answer(404, json!({ "error": "not_found" })),
        };
        let status = match &outcome {
            Outcome::Answer(status, _) => *status,
            Outcome::Close | Outcome::Hold => 0,
        };
        state.requests.lock().unwrap().push(Request {
            path,
            presented: presented.clone(),
            status,
            resumed,
            body,
            connection,
            at,
        });
        if matches!(outcome, Outcome::Hold) {
            std::future::pending::<()>().await;
        }
        let Outcome::Answer(status, answer) = outcome else {
            return Ok(());
        };
        let keep = state.plan.lock().unwrap().keep;
        let text = answer.to_string();
        let connection_header = if keep {
            "connection: keep-alive\r\nkeep-alive: timeout=72"
        } else {
            "connection: close"
        };
        let response = format!(
            "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\n{connection_header}\r\n\r\n{text}",
            text.len()
        );
        tls.write_all(response.as_bytes()).await?;
        if !keep {
            let _ = tls.shutdown().await;
            return Ok(());
        }
        tls.flush().await?;
    }
}

enum Outcome {
    Answer(u16, Value),
    /// Close the connection without an HTTP response.
    Close,
    /// Keep it open, without one.
    Hold,
}

/// Which of the row's certificates was presented, and its key.
enum Presented {
    Current([u8; 32]),
    Pending(Vec<u8>, [u8; 32]),
}

/// §Operational §2 and §3: revoked, superseded, or the key to verify under.
fn presented(state: &State, der: &[u8]) -> Result<Presented, Outcome> {
    let mut row = state.row.lock().unwrap();
    if row.revoked {
        return Err(Outcome::Answer(403, json!({ "error": "agent_revoked" })));
    }
    if row.cert == der {
        return Ok(Presented::Current(row.pubkey));
    }
    if let Some((pending, key)) = row.pending.clone() {
        if pending == der {
            return Ok(Presented::Pending(pending, key));
        }
    }
    row.copy_flag = true;
    Err(Outcome::Answer(403, json!({ "error": "agent_superseded" })))
}

fn b64(text: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .unwrap_or_default()
}

fn verifies(key: &[u8; 32], bytes: &[u8], signature: Option<&str>) -> bool {
    let Some(signature) = signature else {
        return false;
    };
    let Ok(signature) = <[u8; 64]>::try_from(b64(signature).as_slice()) else {
        return false;
    };
    ed25519_dalek::VerifyingKey::from_bytes(key)
        .map(|key| {
            key.verify_strict(bytes, &ed25519_dalek::Signature::from_bytes(&signature))
                .is_ok()
        })
        .unwrap_or(false)
}

/// The nonce is new.
fn fresh(state: &State, envelope: &Value) -> bool {
    let nonce = envelope["nonce"].as_str().unwrap_or_default().to_string();
    state.nonces.lock().unwrap().insert(nonce)
}

fn heartbeat(state: &State, der: &[u8], envelope: &Value) -> Outcome {
    let presented = match presented(state, der) {
        Ok(presented) => presented,
        Err(outcome) => return outcome,
    };
    let key = match &presented {
        Presented::Current(key) | Presented::Pending(_, key) => *key,
    };
    let mut signed = envelope.clone();
    let signature = signed
        .as_object_mut()
        .and_then(|o| o.remove("signature"))
        .and_then(|s| s.as_str().map(str::to_string));
    let canonical = serde_jcs::to_vec(&signed).expect("jcs");
    if !verifies(&key, &canonical, signature.as_deref()) {
        return Outcome::Answer(401, json!({ "error": "bad_signature" }));
    }
    if !fresh(state, envelope) {
        return Outcome::Answer(409, json!({ "error": "replay" }));
    }
    let mut plan = state.plan.lock().unwrap();
    if let Some(status) = plan.heartbeat_status {
        return Outcome::Answer(status, json!({ "error": "forced" }));
    }
    if let Presented::Pending(der, key) = presented {
        let mut row = state.row.lock().unwrap();
        row.cert = der;
        row.pubkey = key;
        row.pending = None;
        if plan.drop_promotions > 0 {
            plan.drop_promotions -= 1;
            return Outcome::Close;
        }
    }
    Outcome::Answer(200, json!({ "status": "ok" }))
}

fn renew(state: &State, der: &[u8], envelope: &Value) -> Outcome {
    let presented = match presented(state, der) {
        Ok(presented) => presented,
        Err(outcome) => return outcome,
    };
    let key = match &presented {
        Presented::Current(key) | Presented::Pending(_, key) => *key,
    };
    let mut signed = envelope.clone();
    let (signature, new_signature) = {
        let object = signed.as_object_mut().expect("object");
        (
            object
                .remove("signature")
                .and_then(|s| s.as_str().map(str::to_string)),
            object
                .remove("new_key_signature")
                .and_then(|s| s.as_str().map(str::to_string)),
        )
    };
    let canonical = serde_jcs::to_vec(&signed).expect("jcs");
    if !verifies(&key, &canonical, signature.as_deref()) {
        return Outcome::Answer(401, json!({ "error": "bad_signature" }));
    }
    let new_key = b64(envelope["body"]["new_agent_pubkey"]
        .as_str()
        .unwrap_or_default());
    let Ok(new_key) = <[u8; 32]>::try_from(new_key.as_slice()) else {
        return Outcome::Answer(400, json!({ "error": "invalid_request" }));
    };
    if !verifies(&new_key, &canonical, new_signature.as_deref()) {
        return Outcome::Answer(401, json!({ "error": "bad_new_key_signature" }));
    }
    if !fresh(state, envelope) {
        return Outcome::Answer(409, json!({ "error": "replay" }));
    }
    let mut plan = state.plan.lock().unwrap();
    if plan.hold_renewals {
        return Outcome::Hold;
    }
    if let Some((status, error)) = plan.renew_status {
        return Outcome::Answer(status, json!({ "error": error }));
    }
    let days = if plan.renewed_days == 0 {
        90
    } else {
        plan.renewed_days
    };
    let pki = &state.pki;
    let issued = match plan.renew_answer {
        None => pki.agent_cert(new_key, days),
        Some(Variant::OtherName) => {
            pki.issue("01934abc-def0-7000-89ab-0000000000ff", new_key, days, false)
        }
        Some(Variant::OtherKey) => {
            let other = cg_agent::crypto::AgentKeypair::generate().expect("key");
            pki.agent_cert(other.public_key_bytes(), days)
        }
        Some(Variant::OtherIssuer) => pki.issue(&pki.agent_id, new_key, days, true),
        Some(Variant::Earlier) => pki.agent_cert(new_key, 5),
    };
    if plan.refuse_renewed {
        state.refused.lock().unwrap().insert(der_of(&issued));
    }
    {
        let mut row = state.row.lock().unwrap();
        if let Presented::Pending(der, key) = presented {
            row.cert = der;
            row.pubkey = key;
        }
        row.pending = Some((der_of(&issued), new_key));
        if let Some(restore) = plan.restore_after_renewal {
            row.pending = None;
            if restore == Restore::HoldingNeither {
                let other = cg_agent::crypto::AgentKeypair::generate().expect("key");
                row.cert = der_of(&pki.agent_cert(other.public_key_bytes(), 90));
                row.pubkey = other.public_key_bytes();
            }
        }
    }
    if plan.drop_renewals > 0 {
        plan.drop_renewals -= 1;
        return Outcome::Close;
    }
    Outcome::Answer(
        200,
        json!({
            "envelope_version": "0.1.0",
            "agent_id": state.pki.agent_id,
            "client_certificate": issued,
            "issued_at": chrono::Utc::now().to_rfc3339(),
            "expires_at": (chrono::Utc::now() + chrono::Duration::days(days)).to_rfc3339(),
        }),
    )
}
