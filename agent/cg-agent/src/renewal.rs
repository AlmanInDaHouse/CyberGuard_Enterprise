//! The agent's certificate renewal (SPEC-025 §Operational §8 to §10).
//!
//! - **The decision** (§8): from the certificate the agent presents, not
//!   `identity.json`; a renewal is asked for when its `notAfter` is 45 days
//!   away or less and the last attempt was more than an hour ago, or there
//!   was none. The time is the caller's, so a test can move it.
//! - **The request** (§Data contracts §2): SPEC-003's outer envelope whose
//!   body names the new public key, signed over the same canonical bytes by
//!   the current key (`signature`) and the new key (`new_key_signature`).
//! - **The answer's checks** (§10): its certificate's `CN` is the agent's
//!   id, its key the new key, its issuer's name the current certificate's
//!   issuer's, and its `notAfter` later than the current one's; and the
//!   document is one TLS reads, consistent with the new key (SPEC-024
//!   Amendments 2026-11-04, item 5, 2026-11-07 and 2026-11-30, item 2).

use base64::Engine as _;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use ed25519_dalek::Signer as _;
use serde::{Deserialize, Serialize};

use crate::crypto::AgentKeypair;
use crate::enrollment::{EnrolledIdentity, EnrollmentResponse};
use crate::errors::SigningError;
use crate::signing::{NONCE_LEN, OUTER_ENVELOPE_VERSION};

/// The renewal route on the heartbeat target (§Data contracts §2).
pub const RENEW_PATH: &str = "/v1/agents/renew";
/// The body's version (§Data contracts §2).
pub const RENEW_VERSION: &str = "1";
/// A certificate is renewed from this many days before its end (§8).
pub const RENEWAL_WINDOW_DAYS: i64 = 45;
/// A failed attempt is tried again after this many minutes (§8, §9).
pub const RETRY_MINUTES: i64 = 60;

/// §8's decision state: when the last attempt was made.
#[derive(Debug, Clone, Default)]
pub struct Schedule {
    last_attempt: Option<DateTime<Utc>>,
}

impl Schedule {
    /// Whether to ask now, for a certificate ending at `not_after`.
    pub fn due(&self, not_after: DateTime<Utc>, now: DateTime<Utc>) -> bool {
        not_after - now <= Duration::days(RENEWAL_WINDOW_DAYS)
            && self
                .last_attempt
                .is_none_or(|last| now - last > Duration::minutes(RETRY_MINUTES))
    }

    /// An attempt is made at `now`.
    pub fn attempted(&mut self, now: DateTime<Utc>) {
        self.last_attempt = Some(now);
    }
}

/// The request's body (§Data contracts §2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenewBody {
    pub renew_version: String,
    pub new_agent_pubkey: String,
}

/// The renewal request as sent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenewRequest {
    pub outer_envelope_version: String,
    pub agent_id: String,
    pub sequence_number: u64,
    pub nonce: String,
    pub sent_at: String,
    pub body: RenewBody,
    pub signature: String,
    pub new_key_signature: String,
}

fn b64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Build and sign the request: both keys sign the JCS form of the envelope
/// without `signature` and `new_key_signature`.
pub fn request(
    agent_id: &str,
    sequence_number: u64,
    current: &AgentKeypair,
    new: &AgentKeypair,
    now: DateTime<Utc>,
) -> Result<RenewRequest, SigningError> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut nonce)
        .map_err(|e| SigningError::Sign(format!("nonce generation failed: {e}")))?;
    let mut request = RenewRequest {
        outer_envelope_version: OUTER_ENVELOPE_VERSION.to_string(),
        agent_id: agent_id.to_string(),
        sequence_number,
        nonce: b64url(&nonce),
        sent_at: now.to_rfc3339_opts(SecondsFormat::Millis, true),
        body: RenewBody {
            renew_version: RENEW_VERSION.to_string(),
            new_agent_pubkey: b64url(&new.public_key_bytes()),
        },
        signature: String::new(),
        new_key_signature: String::new(),
    };
    let canonical = signed_bytes(&request)?;
    request.signature = b64url(&current.signing_key().sign(&canonical).to_bytes());
    request.new_key_signature = b64url(&new.signing_key().sign(&canonical).to_bytes());
    Ok(request)
}

/// The bytes both signatures sign: the JCS form of the envelope without
/// `signature` and `new_key_signature`.
pub fn signed_bytes(request: &RenewRequest) -> Result<Vec<u8>, SigningError> {
    let mut value = serde_json::to_value(request)
        .map_err(|e| SigningError::Canonical(format!("serialize renewal: {e}")))?;
    if let Some(object) = value.as_object_mut() {
        object.remove("signature");
        object.remove("new_key_signature");
    }
    crate::canonical::canonical_bytes(&value)
}

/// The answer's certificate, checked, ready to write as the next set.
pub fn check_answer(
    answer: &[u8],
    agent_id: &str,
    new: &AgentKeypair,
    current_cert_pem: &str,
) -> Result<EnrolledIdentity, String> {
    let response: EnrollmentResponse =
        serde_json::from_slice(answer).map_err(|_| "the answer is not a renewal's".to_string())?;
    let pem = &response.client_certificate;
    let issued = crate::x509::certificate_validity(pem)
        .map_err(|e| format!("the new certificate cannot be read: {e}"))?;
    let current = crate::x509::certificate_validity(current_cert_pem)
        .map_err(|e| format!("the current certificate cannot be read: {e}"))?;
    let identity = crate::x509::certificate_identity(pem)
        .map_err(|e| format!("the new certificate cannot be read: {e}"))?;
    if identity.common_name != agent_id {
        return Err("the new certificate's common name is not the agent's id".to_string());
    }
    let public_key = new.public_key_bytes();
    if identity.ed25519_public_key != public_key {
        return Err("the new certificate's key is not the new key".to_string());
    }
    if issued.issuer != current.issuer {
        return Err("the new certificate's issuer is not the current one's".to_string());
    }
    if issued.not_after <= current.not_after {
        return Err("the new certificate does not end after the current one".to_string());
    }
    // The document as TLS reads it (SPEC-024 Amendment 2026-11-07).
    crate::x509::certificates_in(pem)?;
    Ok(EnrolledIdentity {
        agent_id: agent_id.to_string(),
        client_certificate_pem: pem.clone(),
        issued_at: response.issued_at,
        expires_at: response.expires_at,
        secret_seed: new.secret_seed(),
        public_key,
    })
}

/// The `error` an answer's body names, when it names one (§Data contracts
/// §3: a refusal's body names its `error` alone).
pub fn error_of(body: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let error = value.get("error")?.as_str()?;
    // A reason is a short code; anything else is not quoted.
    (error.len() <= 64
        && error
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_'))
    .then(|| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(days: i64) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z")
            .expect("time")
            .with_timezone(&Utc)
            + Duration::days(days)
    }

    #[test]
    fn error_of_names_a_reason_code_alone() {
        assert_eq!(
            error_of(br#"{"error":"agent_revoked"}"#).as_deref(),
            Some("agent_revoked")
        );
        assert_eq!(error_of(br#"{"error":"a b"}"#), None);
        assert_eq!(error_of(b"<html>"), None);
        let _ = at(0);
    }
}
