//! TLS 1.3 mutual-auth client transport (SPEC-003 §FR-003–006, §NFR-004).
//!
//! Builds a rustls `ClientConfig` pinned to TLS 1.3 and the ADR-0004
//! cipher suites (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`),
//! with a root store loaded from `server.trust_anchor_path` and client
//! authentication backed by the SPEC-002 identity (cert + Ed25519 key).
//! Enrollment's client takes the same versions, suites and roots, without
//! a client certificate (SPEC-023 §Operational §6).
//!
//! The transport speaks HTTP/1.1 directly over a `tokio-rustls` stream
//! rather than through reqwest. That is deliberate: a fatal handshake
//! error must be classified as a server-cert failure (exit 6) vs. a
//! server-side client-cert rejection (exit 7) vs. a transient failure,
//! and only the raw `rustls::Error` carries that distinction cleanly.
//! The `ring` crypto provider matches the rest of the tree.

use crate::errors::TlsError;
use crate::identity::Identity;
use crate::response::Channel;
use ed25519_dalek::pkcs8::EncodePrivateKey as _;
use rustls::pki_types::pem::PemObject as _;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Crypto provider restricted to the two ADR-0004 TLS 1.3 cipher suites.
/// `TLS_AES_128_GCM_SHA256` is excluded (SPEC-003 §FR-006).
fn restricted_provider() -> rustls::crypto::CryptoProvider {
    let base = rustls::crypto::ring::default_provider();
    let cipher_suites = base
        .cipher_suites
        .iter()
        .copied()
        .filter(|cs| {
            matches!(
                cs.suite(),
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                    | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
            )
        })
        .collect();
    rustls::crypto::CryptoProvider {
        cipher_suites,
        ..base
    }
}

/// The root store of the trust anchor: its certificates, at least one.
fn anchor_roots(trust_anchor_pem: &[u8]) -> Result<rustls::RootCertStore, TlsError> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in certificates_from_pem(trust_anchor_pem, "trust anchor")? {
        roots
            .add(cert)
            .map_err(|e| TlsError::ClientConfig(format!("add trust anchor: {e}")))?;
    }
    if roots.is_empty() {
        return Err(TlsError::ClientConfig(
            "trust anchor contains no certificates".to_string(),
        ));
    }
    Ok(roots)
}

/// Build the rustls `ClientConfig` for enrollment (SPEC-023 §Operational
/// §6): TLS 1.3 with the ADR-0004 cipher suites, as the heartbeat client,
/// trusting the roots of the trust anchor alone, and presenting no client
/// certificate (the agent has none before it enrolls).
pub fn build_enrollment_config(trust_anchor_pem: &[u8]) -> Result<rustls::ClientConfig, TlsError> {
    let roots = anchor_roots(trust_anchor_pem)?;
    Ok(
        rustls::ClientConfig::builder_with_provider(Arc::new(restricted_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| TlsError::ClientConfig(format!("tls versions: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// Build the rustls `ClientConfig` for the secure heartbeat path.
/// `trust_anchor_pem` is the PEM contents of `server.trust_anchor_path`;
/// `identity` supplies the client certificate chain and signing key.
pub fn build_client_config(
    trust_anchor_pem: &[u8],
    identity: &Identity,
) -> Result<rustls::ClientConfig, TlsError> {
    let roots = anchor_roots(trust_anchor_pem)?;

    let client_chain =
        certificates_from_pem(identity.client_certificate_pem.as_bytes(), "client cert")?;
    if client_chain.is_empty() {
        return Err(TlsError::ClientConfig(
            "client certificate PEM is empty".to_string(),
        ));
    }

    let pkcs8 = identity
        .keypair
        .signing_key()
        .to_pkcs8_der()
        .map_err(|e| TlsError::ClientConfig(format!("client key to pkcs8: {e}")))?;
    let key_der = rustls::pki_types::PrivateKeyDer::try_from(pkcs8.as_bytes().to_vec())
        .map_err(|e| TlsError::ClientConfig(format!("client key der: {e}")))?;

    rustls::ClientConfig::builder_with_provider(Arc::new(restricted_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TlsError::ClientConfig(format!("tls versions: {e}")))?
        .with_root_certificates(roots)
        .with_client_auth_cert(client_chain, key_der)
        .map_err(|e| TlsError::ClientConfig(format!("client auth: {e}")))
}

/// The certificates of a PEM document, in their order; sections of any
/// other kind are skipped. `what` names the document in the error.
fn certificates_from_pem(
    pem: &[u8],
    what: &str,
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, TlsError> {
    rustls::pki_types::CertificateDer::pem_slice_iter(pem)
        .collect::<Result<_, _>>()
        .map_err(|e| TlsError::ClientConfig(format!("{what} PEM: {}", pem_error_text(&e))))
}

/// A PEM error's text: a missing section end, an illegal section start and a
/// base64 failure as rustls-pemfile worded them, a marker as text rather than
/// the bytes the pki-types `Display` prints; any other kind as pki-types words
/// it (debt #111).
fn pem_error_text(e: &rustls::pki_types::pem::Error) -> String {
    use rustls::pki_types::pem::Error;
    match e {
        Error::MissingSectionEnd { end_marker } => {
            format!(
                "section end {:?} missing",
                String::from_utf8_lossy(end_marker)
            )
        }
        Error::IllegalSectionStart { line } => {
            format!("illegal section start: {:?}", String::from_utf8_lossy(line))
        }
        Error::Base64Decode(err) => err.clone(),
        other => other.to_string(),
    }
}

/// The connection a request went over (SPEC-003 Amendment 2026-12-06).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Connection {
    /// One kept from an earlier answer.
    Kept,
    /// One opened for the request.
    New,
}

impl Connection {
    /// As the agent's `signed heartbeat sent` line names it.
    pub fn as_str(self) -> &'static str {
        match self {
            Connection::Kept => "kept",
            Connection::New => "new",
        }
    }
}

/// Outcome of one secure send attempt.
pub enum SendResult {
    /// Got an HTTP response with this status (2xx accepted, else rejected)
    /// and its body, at most [`MAX_RESPONSE`] bytes, over this connection.
    Status(u16, Vec<u8>, Connection),
    /// Fatal: the server certificate did not validate (exit 6).
    ServerCertFatal(String),
    /// The server refused the client certificate with a TLS alert, in the
    /// handshake or as the session's first answer. With one pair, exit 7
    /// (SPEC-003 FR-012); under a renewed pair while an older one is kept,
    /// the agent goes back to the older (SPEC-025 §Operational §10).
    CertificateAlert(String),
    /// The authenticated connection closed or was reset with no HTTP
    /// response after the request was sent. With one pair, exit 7 (SPEC-003
    /// FR-012); a renewal's, or one under a renewed pair while an older one
    /// is kept, is a failure tried again (SPEC-025 §Operational §9, §10).
    NoResponse(String),
    /// Transient failure — retry per the backoff policy.
    Transient(String),
    /// A kept connection failed before any byte of the answer was read: the
    /// write failed, or the connection was closed or reset. Never a refusal
    /// of the certificate: the request is made again at once over a new
    /// connection, built anew (SPEC-003 Amendment 2026-12-06, item 2).
    KeptClosed(String),
}

/// The most bytes of a response kept: a renewal's answer is a certificate
/// and a few fields, and a heartbeat's carries at most 48 KiB of orders
/// (SPEC-037 §Data contracts §3).
pub const MAX_RESPONSE: usize = 64 * 1024;

/// How long a connection is kept after its handshake (SPEC-003 Amendment
/// 2026-12-06, item 1).
pub const KEEP_MAX_AGE: Duration = Duration::from_secs(600);

/// The longest a kept connection may sit idle, whatever the server says.
pub const KEEP_MAX_IDLE: Duration = Duration::from_secs(60);

/// The least time an address of several gets to connect in.
const MIN_SHARE: Duration = Duration::from_millis(500);

/// How far under the server's `Keep-Alive` `timeout` the keep limit stays.
pub const KEEP_MARGIN: Duration = Duration::from_secs(2);

/// The keep limit an answer sets: 60 s, or the lesser of 60 s and 2 s less
/// than the `timeout` its `Keep-Alive` carried.
pub fn keep_limit(keep_alive_timeout: Option<u64>) -> Duration {
    match keep_alive_timeout {
        Some(seconds) => Duration::from_secs(seconds)
            .saturating_sub(KEEP_MARGIN)
            .min(KEEP_MAX_IDLE),
        None => KEEP_MAX_IDLE,
    }
}

/// Whether the next request may go over a kept connection: its handshake
/// less than [`KEEP_MAX_AGE`] ago, idle less than its keep limit, and the
/// certificate it presented not past its `notAfter` by the agent's clock
/// (`None`, a `notAfter` that could not be read, is not known to have
/// passed).
pub fn may_reuse(
    age: Duration,
    idle: Duration,
    limit: Duration,
    not_after: Option<chrono::DateTime<chrono::Utc>>,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    age < KEEP_MAX_AGE && idle < limit && not_after.is_none_or(|end| now <= end)
}

/// An open connection to the server.
type Tls = tokio_rustls::client::TlsStream<TcpStream>;

/// A connection kept after an answer (SPEC-003 Amendment 2026-12-06, item 1).
struct Kept {
    open: Open,
    idle_since: Instant,
    limit: Duration,
}

/// A connection whose handshake completed: the server's certificate verified.
struct Open {
    tls: Tls,
    handshake_at: Instant,
    /// The address at its other end, when it could be read.
    address: Option<SocketAddr>,
    /// [`Connections::mark`] when it began to open.
    mark: u64,
}

/// A sender's kept connection, if it has one.
type KeptSlot = Mutex<Option<Kept>>;

fn taken(slot: &KeptSlot) -> Option<Kept> {
    slot.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
}

/// What an isolation needs of the agent's connections (SPEC-037 §Operational
/// §6): to close the kept ones, whatever pair keeps them, and to tell the
/// ones opened after it from the ones before. Each connection carries the
/// mark of the moment it began to open.
#[derive(Default)]
pub struct Connections {
    mark: AtomicU64,
    slots: Mutex<Vec<Weak<KeptSlot>>>,
}

impl Connections {
    /// The mark of a connection that begins to open now.
    pub fn mark(&self) -> u64 {
        self.mark.load(Ordering::SeqCst)
    }

    /// Move the mark on, and give it: what opens from here on carries it or a
    /// later one.
    pub fn advance(&self) -> u64 {
        self.mark.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Close every kept connection. One a request is using is not closed, and
    /// is not used again: its mark is of the past.
    pub fn close_kept(&self) {
        self.advance();
        let slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for slot in slots.iter().filter_map(Weak::upgrade) {
            drop(taken(&slot));
        }
    }

    fn register(&self, slot: &Arc<KeptSlot>) {
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slots.retain(|slot| slot.strong_count() > 0);
        slots.push(Arc::downgrade(slot));
    }
}

/// An answer read whole, and the keep limit it allows its connection, if any.
struct Answer {
    status: u16,
    body: Vec<u8>,
    keep: Option<Duration>,
}

/// Sends one outer envelope over TLS 1.3 mTLS to a fixed host/port, over the
/// connection it kept from the previous answer when item 1 allows.
pub struct SecureSender {
    connector: TlsConnector,
    server_name: rustls::pki_types::ServerName<'static>,
    host: String,
    port: u16,
    timeout: Duration,
    /// The presented certificate's `notAfter`; `None` when it cannot be read.
    not_after: Option<chrono::DateTime<chrono::Utc>>,
    kept: Arc<KeptSlot>,
    /// The response channel, which says where to connect while the host is
    /// isolated and hears of each answer (SPEC-037 §Operational §5 and §6).
    channel: Option<Arc<Channel>>,
}

/// The host and the port of an `https://host[:port]` URL; `None` for a URL
/// of another scheme. An IPv6 address is in brackets there, and without them
/// here, as the connection and the certificate's check take it.
pub(crate) fn host_and_port(server_url: &str) -> Option<(String, u16)> {
    let after = server_url.strip_prefix("https://")?;
    let authority = match after.find('/') {
        Some(i) => &after[..i],
        None => after,
    };
    if let Some((address, rest)) = authority
        .strip_prefix('[')
        .and_then(|bracketed| bracketed.split_once(']'))
    {
        let port = rest.strip_prefix(':').and_then(|port| port.parse().ok());
        return Some((address.to_string(), port.unwrap_or(443)));
    }
    Some(match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(443)),
        None => (authority.to_string(), 443),
    })
}

impl SecureSender {
    /// `server_url` must be `https://host[:port]`. The host is used for
    /// both the TCP connection and TLS server-name verification.
    pub fn new(
        config: rustls::ClientConfig,
        server_url: &str,
        timeout: Duration,
    ) -> Result<Self, TlsError> {
        let (host, port) = host_and_port(server_url).ok_or_else(|| {
            TlsError::ClientConfig(format!(
                "secure path requires an https:// URL, got {server_url}"
            ))
        })?;
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|e| TlsError::ClientConfig(format!("invalid server name {host}: {e}")))?;
        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
            server_name,
            host,
            port,
            timeout,
            not_after: None,
            kept: Arc::default(),
            channel: None,
        })
    }

    /// Connect where `channel` says, and tell it of each answer.
    pub fn over(mut self, channel: Arc<Channel>) -> Self {
        channel.connections().register(&self.kept);
        self.channel = Some(channel);
        self
    }

    /// The mark of a connection opened now.
    fn mark(&self) -> u64 {
        self.channel
            .as_ref()
            .map_or(0, |channel| channel.connections().mark())
    }

    /// The `notAfter` of the certificate this sender presents: a connection
    /// is not used past it (SPEC-003 Amendment 2026-12-06, item 1).
    pub fn presenting_until(mut self, not_after: Option<chrono::DateTime<chrono::Utc>>) -> Self {
        self.not_after = not_after;
        self
    }

    /// Close the kept connection, if there is one: its pair is no longer
    /// presented (item 1), or the agent is done with it (item 3).
    pub fn close_kept(&self) {
        drop(self.take_kept());
    }

    fn take_kept(&self) -> Option<Kept> {
        taken(&self.kept)
    }

    /// `open` gave `answer`: tell the channel, and keep the connection for the
    /// next request when the answer allows it.
    fn answered(&self, open: Open, answer: &Answer) {
        if let Some(channel) = &self.channel {
            channel.answered(open.address, open.mark);
        }
        let Some(limit) = answer.keep else {
            return;
        };
        *self
            .kept
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Kept {
            open,
            idle_since: Instant::now(),
            limit,
        });
    }

    /// One request: over the kept connection when item 1 allows it, else
    /// over a new one.
    pub async fn send(&self, path: &str, body: &[u8]) -> SendResult {
        let now = Instant::now();
        let reusable = self.take_kept().filter(|kept| {
            // An isolation closes what was opened before it.
            kept.open.mark == self.mark()
                && may_reuse(
                    now.duration_since(kept.open.handshake_at),
                    now.duration_since(kept.idle_since),
                    kept.limit,
                    self.not_after,
                    chrono::Utc::now(),
                )
        });
        if let Some(Kept { mut open, .. }) = reusable {
            // Item 2: before any byte of the answer, the connection's failure
            // is not the server's word on the certificate, which it accepted
            // at this connection's handshake.
            return match self.exchange(&mut open.tls, path, body).await {
                Ok(answer) => {
                    self.answered(open, &answer);
                    SendResult::Status(answer.status, answer.body, Connection::Kept)
                }
                Err(
                    ExchangeFail::Unsent(m) | ExchangeFail::Alert(m) | ExchangeFail::NoResponse(m),
                ) => SendResult::KeptClosed(m),
                Err(ExchangeFail::Transient(m)) => SendResult::Transient(m),
            };
        }

        let mut open = match self.open().await {
            Ok(open) => open,
            Err(failure) => return failure,
        };

        // The server cert was validated during the handshake above, so any
        // failure now is about *our* identity. In TLS 1.3 the client
        // finishes its half of the handshake before the server validates
        // the client certificate, so a client-cert rejection surfaces here
        // — as a cert alert, or (less cleanly) as the server tearing down
        // the connection with no HTTP response. Both mean the same thing.
        match self.exchange(&mut open.tls, path, body).await {
            Ok(answer) => {
                self.answered(open, &answer);
                SendResult::Status(answer.status, answer.body, Connection::New)
            }
            Err(ExchangeFail::Alert(m)) => SendResult::CertificateAlert(m),
            Err(ExchangeFail::NoResponse(m)) => SendResult::NoResponse(m),
            Err(ExchangeFail::Unsent(m) | ExchangeFail::Transient(m)) => SendResult::Transient(m),
        }
    }

    /// A new connection: by the server's name, or, while the host is
    /// isolated, to the addresses its filters permit (SPEC-037 §Operational
    /// §5). TLS verifies the server's name either way.
    ///
    /// Of several addresses each gets a share of the request's time, so that
    /// one that does not answer leaves time for the next. One whose
    /// certificate does not verify is passed over, and so is one that refuses
    /// the agent's in the handshake, before it proved to be the server: a
    /// resolver that lies must not end an agent whose server has not moved.
    /// Either is the answer only when every address gave one.
    async fn open(&self) -> Result<Open, SendResult> {
        let route = match &self.channel {
            Some(channel) => channel.route(self.timeout).await,
            None => None,
        };
        let Some(addresses) = route.filter(|addresses| !addresses.is_empty()) else {
            return self
                .open_to((self.host.as_str(), self.port), self.timeout)
                .await;
        };
        let share = (self.timeout / (addresses.len() as u32 + 1)).max(MIN_SHARE);
        let mut fatal = None;
        let mut failed = None;
        for address in addresses {
            let attempt = self.open_to(address, share);
            match tokio::time::timeout(share, attempt).await {
                Ok(Ok(open)) => return Ok(open),
                Ok(Err(SendResult::Transient(m))) => failed = Some(m),
                Ok(Err(refusal)) => fatal = Some(refusal),
                Err(_) => failed = Some("connect timed out".to_string()),
            }
        }
        Err(match (failed, fatal) {
            (None, Some(refusal)) => refusal,
            (failed, _) => SendResult::Transient(failed.unwrap_or_default()),
        })
    }

    /// One connection to `to`, its TCP part within `timeout`.
    async fn open_to(
        &self,
        to: impl tokio::net::ToSocketAddrs,
        timeout: Duration,
    ) -> Result<Open, SendResult> {
        let mark = self.mark();
        let tcp = match tokio::time::timeout(timeout, TcpStream::connect(to)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(SendResult::Transient(format!("connect: {e}"))),
            Err(_) => return Err(SendResult::Transient("connect timed out".to_string())),
        };
        let address = tcp.peer_addr().ok();
        let tls = match self.connector.connect(self.server_name.clone(), tcp).await {
            Ok(s) => s,
            Err(e) => return Err(classify_handshake_error(&e)),
        };
        Ok(Open {
            tls,
            handshake_at: Instant::now(),
            address,
            mark,
        })
    }

    async fn exchange(
        &self,
        tls: &mut Tls,
        path: &str,
        body: &[u8],
    ) -> Result<Answer, ExchangeFail> {
        // A header names an IPv6 address as a URL does.
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let request = format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        for chunk in [request.as_bytes(), body] {
            tls.write_all(chunk)
                .await
                .map_err(|e| ExchangeFail::Unsent(format!("write: {e}")))?;
        }
        tls.flush()
            .await
            .map_err(|e| ExchangeFail::Unsent(format!("flush: {e}")))?;

        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        let mut closed = false;
        loop {
            match tls.read(&mut chunk).await {
                Ok(0) => {
                    closed = true;
                    break;
                }
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if response_complete(&buf) || buf.len() >= MAX_RESPONSE {
                        break;
                    }
                }
                // Nothing received yet and the connection failed: in TLS 1.3
                // the server refuses the client certificate after the
                // handshake, as an alert; any other failure here is a
                // connection closed or reset with no response.
                Err(e) if buf.is_empty() => {
                    return Err(if certificate_alert(&e) {
                        ExchangeFail::Alert(format!("server refused the client certificate: {e}"))
                    } else {
                        ExchangeFail::NoResponse(format!(
                            "server refused the authenticated session: {e}"
                        ))
                    });
                }
                // A close after the headers ends the response, as before the
                // body was read: the status stands.
                Err(_) if header_end(&buf).is_some() => {
                    closed = true;
                    break;
                }
                Err(e) => return Err(ExchangeFail::Transient(format!("read: {e}"))),
            }
        }

        if buf.is_empty() {
            return Err(ExchangeFail::NoResponse(
                "server closed the authenticated connection without an HTTP response".to_string(),
            ));
        }
        match parse_status(&buf) {
            Some(status) => Ok(Answer {
                status,
                body: response_body(&buf),
                keep: (!closed).then(|| kept_for(&buf)).flatten(),
            }),
            None => Err(ExchangeFail::Transient(
                "incomplete HTTP response".to_string(),
            )),
        }
    }
}

/// The keep limit an answer read whole allows its open connection (SPEC-003
/// Amendment 2026-12-06, item 1): none when it had no `Content-Length`, was
/// not read exactly to its end, or carried `Connection: close`, nor when the
/// limit is zero.
fn kept_for(buf: &[u8]) -> Option<Duration> {
    let end = header_end(buf)?;
    let length = content_length(&buf[..end])?;
    let head = String::from_utf8_lossy(&buf[..end]);
    if buf.len() != end + 4 + length || header_has_token(&head, "connection", "close") {
        return None;
    }
    let limit = keep_limit(keep_alive_timeout(&head));
    (limit > Duration::ZERO).then_some(limit)
}

/// The value of each header named `name`, in order.
fn header_values<'a>(head: &'a str, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    head.lines().skip(1).filter_map(move |line| {
        let (field, value) = line.split_once(':')?;
        field
            .trim()
            .eq_ignore_ascii_case(name)
            .then_some(value.trim())
    })
}

/// Whether a header named `name` lists `token`, by its comma-separated items.
fn header_has_token(head: &str, name: &str, token: &str) -> bool {
    header_values(head, name)
        .flat_map(|value| value.split(','))
        .any(|item| item.trim().eq_ignore_ascii_case(token))
}

/// The `timeout` a `Keep-Alive` header gives, in seconds.
fn keep_alive_timeout(head: &str) -> Option<u64> {
    header_values(head, "keep-alive")
        .flat_map(|value| value.split(','))
        .find_map(|param| {
            let (key, value) = param.split_once('=')?;
            key.trim()
                .eq_ignore_ascii_case("timeout")
                .then(|| value.trim().parse().ok())
                .flatten()
        })
}

/// Why a post-handshake HTTP exchange failed.
enum ExchangeFail {
    /// The request could not be written: nothing of the answer was read.
    Unsent(String),
    /// The server refused the client certificate with a TLS alert.
    Alert(String),
    /// The connection closed or was reset with no HTTP response.
    NoResponse(String),
    /// A mid-exchange I/O failure — transient, retry.
    Transient(String),
}

/// Classify a `tokio-rustls` handshake `io::Error` (from `connect`) into
/// the SPEC-003 failure buckets. Only the underlying `rustls::Error`
/// distinguishes a server-cert validation failure (we reject the server)
/// from a server-sent client-cert rejection alert; a protocol-version or
/// plain I/O failure is transient.
fn classify_handshake_error(e: &std::io::Error) -> SendResult {
    let Some(rustls_err) = e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    else {
        return SendResult::Transient(e.to_string());
    };

    match rustls_err {
        rustls::Error::InvalidCertificate(_) => SendResult::ServerCertFatal(rustls_err.to_string()),
        rustls::Error::AlertReceived(alert) if refuses_certificate(*alert) => {
            SendResult::CertificateAlert(rustls_err.to_string())
        }
        other => SendResult::Transient(other.to_string()),
    }
}

/// The TLS alerts that refuse the client's certificate.
fn refuses_certificate(alert: rustls::AlertDescription) -> bool {
    use rustls::AlertDescription as Ad;
    matches!(
        alert,
        Ad::AccessDenied
            | Ad::BadCertificate
            | Ad::CertificateExpired
            | Ad::CertificateRevoked
            | Ad::CertificateUnknown
            | Ad::UnknownCA
            | Ad::CertificateRequired
            | Ad::UnsupportedCertificate
    )
}

/// A read error that is the server's alert refusing the certificate.
fn certificate_alert(e: &std::io::Error) -> bool {
    matches!(
        rustls_error_in(e),
        Some(rustls::Error::AlertReceived(alert)) if refuses_certificate(*alert)
    )
}

/// The response's headers have ended and its body, by `Content-Length`, is
/// all there; without the header, only the close ends it.
fn response_complete(buf: &[u8]) -> bool {
    let Some(end) = header_end(buf) else {
        return false;
    };
    content_length(&buf[..end]).is_some_and(|length| buf.len() >= end + 4 + length)
}

fn header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn content_length(head: &[u8]) -> Option<usize> {
    String::from_utf8_lossy(head).lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse().ok())
            .flatten()
    })
}

/// The body of a response, as much as was read.
fn response_body(buf: &[u8]) -> Vec<u8> {
    let Some(end) = header_end(buf) else {
        return Vec::new();
    };
    let body = &buf[end + 4..];
    let length = content_length(&buf[..end]).unwrap_or(body.len());
    body[..length.min(body.len())].to_vec()
}

/// The reason a failed request did not trust the server's certificate, when
/// that is why it failed: a `rustls::Error::InvalidCertificate` in the
/// error's source chain, directly or inside `io::Error`s, however nested
/// (reqwest's connector wraps tokio-rustls's `io::Error` in another, whose
/// `source` skips both): an untrusted chain, an expired certificate, a name
/// mismatch. `None` for any other failure (SPEC-023 §Operational §6).
pub fn untrusted_server_cert(err: &(dyn std::error::Error + 'static)) -> Option<String> {
    let mut current = Some(err);
    while let Some(e) = current {
        if let Some(r @ rustls::Error::InvalidCertificate(_)) = rustls_error_in(e) {
            return Some(r.to_string());
        }
        current = e.source();
    }
    None
}

/// The `rustls::Error` that `e` is, or that the `io::Error` `e` carries,
/// through any `io::Error`s it nests.
fn rustls_error_in<'a>(e: &'a (dyn std::error::Error + 'static)) -> Option<&'a rustls::Error> {
    if let Some(r) = e.downcast_ref::<rustls::Error>() {
        return Some(r);
    }
    let mut io = e.downcast_ref::<std::io::Error>()?;
    loop {
        let inner = io.get_ref()?;
        if let Some(r) = inner.downcast_ref::<rustls::Error>() {
            return Some(r);
        }
        io = inner.downcast_ref::<std::io::Error>()?;
    }
}

fn parse_status(buf: &[u8]) -> Option<u16> {
    let text = String::from_utf8_lossy(buf);
    let line = text.lines().next()?;
    let mut parts = line.split_whitespace();
    let _http = parts.next()?;
    parts.next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::{
        certificates_from_pem, host_and_port, keep_limit, may_reuse, untrusted_server_cert,
    };
    use crate::errors::TlsError;
    use std::time::Duration;

    #[test]
    fn the_host_and_the_port_of_a_servers_url() {
        for (url, host, port) in [
            ("https://cyberguard.test:8443", "cyberguard.test", 8443),
            ("https://cyberguard.test/", "cyberguard.test", 443),
            ("https://192.0.2.10:8443/v1", "192.0.2.10", 8443),
            ("https://[2001:db8::10]:8443", "2001:db8::10", 8443),
            ("https://[2001:db8::10]/", "2001:db8::10", 443),
        ] {
            let expected = Some((host.to_string(), port));
            assert_eq!(host_and_port(url), expected, "{url}");
            // What the certificate's check is given.
            assert!(rustls::pki_types::ServerName::try_from(host).is_ok());
        }
        // In its brackets an address is no name a certificate can have.
        assert!(rustls::pki_types::ServerName::try_from("[2001:db8::10]").is_err());
        assert_eq!(host_and_port("http://cyberguard.test"), None);
    }

    // SPEC-003 Amendment 2026-12-06, AC-014: item 1's decision.

    #[test]
    fn mtls_ac_014_the_keep_limit_comes_from_keep_alive_less_2_s_capped_at_60_s() {
        assert_eq!(keep_limit(None), Duration::from_secs(60));
        assert_eq!(keep_limit(Some(72)), Duration::from_secs(60));
        assert_eq!(keep_limit(Some(62)), Duration::from_secs(60));
        assert_eq!(keep_limit(Some(30)), Duration::from_secs(28));
        assert_eq!(keep_limit(Some(3)), Duration::from_secs(1));
        assert_eq!(keep_limit(Some(2)), Duration::ZERO);
        assert_eq!(keep_limit(Some(0)), Duration::ZERO);
    }

    #[test]
    fn mtls_ac_014_a_connection_is_reused_inside_every_bound_and_not_past_one() {
        let now = chrono::Utc::now();
        let later = Some(now + chrono::Duration::days(30));
        let limit = Duration::from_secs(60);
        let s = Duration::from_secs;
        assert!(
            may_reuse(s(599), s(59), limit, later, now),
            "inside every bound"
        );
        assert!(
            may_reuse(s(1), s(1), limit, None, now),
            "a notAfter not read"
        );
        assert!(
            !may_reuse(s(600), s(1), limit, later, now),
            "a handshake 10 minutes old"
        );
        assert!(!may_reuse(s(900), s(1), limit, later, now), "older still");
        assert!(
            !may_reuse(s(10), s(60), limit, later, now),
            "idle for the limit"
        );
        assert!(!may_reuse(s(10), s(61), limit, later, now), "idle past it");
        assert!(
            !may_reuse(s(10), s(1), Duration::ZERO, later, now),
            "a limit of zero keeps nothing"
        );
        let passed = Some(now - chrono::Duration::seconds(1));
        assert!(
            !may_reuse(s(10), s(1), limit, passed, now),
            "a notAfter passed"
        );
        assert!(
            may_reuse(s(10), s(1), limit, Some(now), now),
            "a notAfter reached, not passed: valid through it (RFC 5280)"
        );
    }

    /// An error as reqwest's connector returns a failed handshake: an
    /// `io::Error` of kind Other around tokio-rustls's, around `err`.
    fn wrapped(err: rustls::Error) -> std::io::Error {
        std::io::Error::other(std::io::Error::new(std::io::ErrorKind::InvalidData, err))
    }

    #[test]
    fn an_invalid_certificate_is_found_through_nested_io_errors() {
        let err = wrapped(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer,
        ));
        let reason = untrusted_server_cert(&err).expect("an untrusted server certificate");
        assert!(reason.contains("UnknownIssuer"), "{reason}");
    }

    #[test]
    fn other_handshake_failures_are_not_an_untrusted_certificate() {
        for err in [
            rustls::Error::AlertReceived(rustls::AlertDescription::ProtocolVersion),
            rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure),
            rustls::Error::PeerIncompatible(rustls::PeerIncompatible::Tls12NotOffered),
        ] {
            assert_eq!(untrusted_server_cert(&wrapped(err.clone())), None, "{err}");
        }
        let reset = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        assert_eq!(untrusted_server_cert(&reset), None);
    }

    fn self_signed(cn: &str) -> rcgen::Certificate {
        let key = rcgen::KeyPair::generate().expect("key");
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        params.self_signed(&key).expect("self-signed")
    }

    #[test]
    fn every_certificate_in_order() {
        let (a, b) = (self_signed("a"), self_signed("b"));
        let pem = format!("{}{}", a.pem(), b.pem());
        let certs = certificates_from_pem(pem.as_bytes(), "trust anchor").expect("parsed");
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0].as_ref(), a.der().as_ref());
        assert_eq!(certs[1].as_ref(), b.der().as_ref());
    }

    #[test]
    fn other_sections_and_text_are_skipped() {
        let a = self_signed("a");
        let key = rcgen::KeyPair::generate().expect("key");
        let pem = format!("issued for the test\n{}{}", key.serialize_pem(), a.pem());
        let certs = certificates_from_pem(pem.as_bytes(), "trust anchor").expect("parsed");
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].as_ref(), a.der().as_ref());
        let only_key = key.serialize_pem();
        let none = certificates_from_pem(only_key.as_bytes(), "trust anchor").expect("parsed");
        assert!(none.is_empty());
    }

    fn pem_error(pem: &str) -> String {
        match certificates_from_pem(pem.as_bytes(), "client cert") {
            Err(TlsError::ClientConfig(msg)) => msg,
            other => panic!("expected a PEM error for {pem:?}, got {other:?}"),
        }
    }

    #[test]
    fn a_malformed_certificate_is_an_error_naming_the_document() {
        assert_eq!(
            pem_error("-----BEGIN CERTIFICATE-----\nMIIB\n"),
            "client cert PEM: section end \"CERTIFICATE\" missing"
        );
        let base64 = pem_error("-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n");
        let detail = base64
            .strip_prefix("client cert PEM: ")
            .expect("the document named");
        assert!(!detail.is_empty(), "{base64}");
        assert!(!detail.starts_with("base64 decode error"), "{base64}");
        assert!(!detail.contains('['), "a marker printed as bytes: {base64}");
    }
}
