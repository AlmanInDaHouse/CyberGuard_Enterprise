//! JSON Canonicalization Scheme (RFC 8785, JCS) for the signed region of
//! the outer envelope. See SPEC-003 §Data contracts and §Security
//! considerations.
//!
//! The bytes the agent signs and the bytes the server verifies must be
//! byte-identical, so both sides run the same canonicalization. The envelope
//! holds no float and no integer past 2^53, times being strings, so the JCS
//! number-formatting corners never arise. Its strings may hold any character,
//! as an image's path does, and JCS writes them as UTF-8.
//!
//! The other signed region the agent canonicalizes is an order's (SPEC-037
//! §Data contracts §1), to verify it: response_ac_001's known answer, whose
//! image is outside ASCII, holds it against the api's form.

use crate::errors::SigningError;

/// Canonicalize a JSON value to its RFC 8785 (JCS) byte form.
pub fn canonical_bytes(value: &serde_json::Value) -> Result<Vec<u8>, SigningError> {
    serde_jcs::to_vec(value).map_err(|e| SigningError::Canonical(e.to_string()))
}
