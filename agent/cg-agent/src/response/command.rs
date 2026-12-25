//! An order's form (SPEC-037 §Data contracts §1) and the five checks the
//! agent makes of it, in their order (§Operational §4).
//!
//! [`check`] is a pure function of the order as received, the pinned key, the
//! agent's id, what it already accepted and the time. The signature is
//! verified over the JCS form of the received object without `signature`, so
//! that nothing the agent does not understand is left out of what it
//! verifies; the form is checked last. A check whose member is absent, or not
//! of the type it reads, fails there: the first check that cannot pass is the
//! one named.

use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use serde_json::{Map, Value};

use super::Step;
use crate::crypto::{pubkey_fingerprint, KEY_LEN};

/// `command_version`.
const VERSION: &str = "1";
/// The greatest `sequence`: 2^53 − 1.
pub const MAX_SEQUENCE: u64 = (1 << 53) - 1;
/// How far ahead of the agent's clock `issued_at` may be (§Operational §1).
const MAX_AHEAD: Duration = Duration::minutes(5);
/// An order's life (§Operational §1).
const MAX_LIFE: Duration = Duration::minutes(15);
/// Every member of a command, and no other.
const MEMBERS: [&str; 11] = [
    "command_version",
    "command_id",
    "org_id",
    "agent_id",
    "sequence",
    "action",
    "params",
    "issued_at",
    "expires_at",
    "key_id",
    "signature",
];

/// The command key the agent pinned: its public half, as `command-key.js`
/// prints it, and its id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    key: ed25519_dalek::VerifyingKey,
    text: String,
    id: String,
}

impl Pin {
    /// The key of `text`, 43 characters of unpadded base64url that decode to
    /// a point of the curve that is not of small order, under which strict
    /// verification accepts nothing. `None` for anything else.
    pub fn parse(text: &str) -> Option<Self> {
        let bytes: [u8; KEY_LEN] = decode(text)?;
        let key = ed25519_dalek::VerifyingKey::from_bytes(&bytes).ok()?;
        (!key.is_weak()).then(|| Pin {
            key,
            text: text.to_string(),
            id: format!("sha256:{}", pubkey_fingerprint(&bytes)),
        })
    }

    /// `sha256:` and the SHA-256 of the 32 public bytes.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The key as given.
    pub fn text(&self) -> &str {
        &self.text
    }
}

/// `N` bytes of unpadded base64url.
fn decode<const N: usize>(text: &str) -> Option<[u8; N]> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .ok()?
        .try_into()
        .ok()
}

/// The process a kill names, by the three values of its Launch.
#[derive(Clone, PartialEq, Eq)]
pub struct KillTarget {
    pub pid: u32,
    /// The process's creation time as the kernel records it, in Unix
    /// nanoseconds.
    pub created_time: u64,
    /// The Launch's `image_file_name`.
    pub image_path: String,
}

/// Without the path, which can hold a person's name (§Operational §11).
impl std::fmt::Debug for KillTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KillTarget")
            .field("pid", &self.pid)
            .field("created_time", &self.created_time)
            .finish_non_exhaustive()
    }
}

/// What an order asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Isolate,
    Release,
    Kill(KillTarget),
}

impl Action {
    /// `action`'s word.
    pub fn word(&self) -> &'static str {
        match self {
            Action::Isolate => "isolate",
            Action::Release => "release",
            Action::Kill(_) => "kill",
        }
    }
}

/// An order that passed the five checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Order {
    pub command_id: String,
    pub sequence: u64,
    pub action: Action,
    pub expires_at: DateTime<Utc>,
}

/// What the agent already accepted of the pinned key's.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Marks {
    /// The last sequence accepted; 0 for none.
    pub last_sequence: u64,
    /// The ids kept (§Operational §4: until 5 minutes after their expiry).
    pub accepted: Vec<String>,
}

/// What [`check`] says of an order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Accepted(Order),
    /// It passed the first two checks and its id was accepted before: the
    /// server has not seen its report yet. It is ignored, not refused.
    Known(String),
    /// The check it failed, and its id when that is a canonical UUID: one
    /// that is not is logged and not reported (§Data contracts §2).
    Refused {
        step: Step,
        command_id: Option<String>,
    },
}

/// §Operational §4's checks of `command`, as received, at `now`.
pub fn check(
    command: &Value,
    pin: Option<&Pin>,
    agent_id: &str,
    marks: &Marks,
    now: DateTime<Utc>,
) -> Verdict {
    let refused = |step| Verdict::Refused {
        step,
        command_id: text(command, "command_id")
            .filter(|id| is_canonical_uuid(id))
            .map(str::to_string),
    };
    let Some(object) = command.as_object() else {
        return refused(Step::Signature);
    };
    if !pin.is_some_and(|pin| signed_by(object, pin)) {
        return refused(Step::Signature);
    }
    if text(command, "agent_id") != Some(agent_id) {
        return refused(Step::Agent);
    }
    if let Some(id) = text(command, "command_id") {
        if marks.accepted.iter().any(|accepted| accepted == id) {
            return Verdict::Known(id.to_string());
        }
    }
    if !in_time(command, now) {
        return refused(Step::Time);
    }
    let sequence = command.get("sequence").and_then(Value::as_u64);
    if sequence.is_none_or(|sequence| sequence <= marks.last_sequence) {
        return refused(Step::Replay);
    }
    match order(object) {
        Some(order) => Verdict::Accepted(order),
        None => refused(Step::Form),
    }
}

fn text<'a>(command: &'a Value, member: &str) -> Option<&'a str> {
    command.get(member).and_then(Value::as_str)
}

/// Step 1: `key_id` is the pin's and the signature verifies under its key,
/// strictly, over the object as received without `signature`.
fn signed_by(object: &Map<String, Value>, pin: &Pin) -> bool {
    if object.get("key_id").and_then(Value::as_str) != Some(pin.id()) {
        return false;
    }
    let Some(signature) = object
        .get("signature")
        .and_then(Value::as_str)
        .and_then(decode::<{ ed25519_dalek::SIGNATURE_LENGTH }>)
    else {
        return false;
    };
    let mut signed = object.clone();
    signed.remove("signature");
    let Ok(bytes) = crate::canonical::canonical_bytes(&Value::Object(signed)) else {
        return false;
    };
    pin.key
        .verify_strict(&bytes, &ed25519_dalek::Signature::from_bytes(&signature))
        .is_ok()
}

/// Step 3: issued no more than 5 minutes ahead of `now`, expiring at most 15
/// minutes after its issue, and not expired. The times' exact form is step
/// 5's.
fn in_time(command: &Value, now: DateTime<Utc>) -> bool {
    let time = |member| {
        text(command, member)
            .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
            .map(|time| time.to_utc())
    };
    let (Some(issued), Some(expires)) = (time("issued_at"), time("expires_at")) else {
        return false;
    };
    issued - now <= MAX_AHEAD && expires - issued <= MAX_LIFE && now <= expires
}

/// Step 5: exactly §Data contracts §1's members and types.
fn order(object: &Map<String, Value>) -> Option<Order> {
    if object.len() != MEMBERS.len() || !MEMBERS.iter().all(|member| object.contains_key(*member)) {
        return None;
    }
    let text = |member: &str| object[member].as_str();
    if text("command_version")? != VERSION {
        return None;
    }
    text("org_id")?;
    let command_id = text("command_id").filter(|id| crate::config::is_uuidv7(id))?;
    let sequence = object["sequence"]
        .as_u64()
        .filter(|sequence| (1..=MAX_SEQUENCE).contains(sequence))?;
    exact_time(text("issued_at")?)?;
    let expires_at = exact_time(text("expires_at")?)?;
    let params = object["params"].as_object()?;
    let action = match text("action")? {
        "isolate" if params.is_empty() => Action::Isolate,
        "release" if params.is_empty() => Action::Release,
        "kill" => Action::Kill(kill_target(params)?),
        _ => return None,
    };
    Some(Order {
        command_id: command_id.to_string(),
        sequence,
        action,
        expires_at,
    })
}

/// A kill's `params`: exactly its three.
fn kill_target(params: &Map<String, Value>) -> Option<KillTarget> {
    if params.len() != 3 {
        return None;
    }
    let created_time = params.get("created_time")?.as_str()?;
    if !created_time.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(KillTarget {
        pid: params.get("pid")?.as_u64()?.try_into().ok()?,
        created_time: created_time.parse().ok()?,
        image_path: params.get("image_path")?.as_str()?.to_string(),
    })
}

/// The time of `text` when it has exactly the form [`super::stamp`] writes.
pub(super) fn exact_time(text: &str) -> Option<DateTime<Utc>> {
    let time = DateTime::parse_from_rfc3339(text).ok()?.to_utc();
    (super::stamp(time) == text).then_some(time)
}

/// Whether `text` is a UUID, of any version, in canonical lowercase form.
fn is_canonical_uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(at, byte)| match at {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => matches!(byte, b'0'..=b'9' | b'a'..=b'f'),
        })
}
