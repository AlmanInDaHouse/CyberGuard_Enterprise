//! A dry run's plan (SPEC-024 Amendment 2026-11-19, point 5): the first 128
//! bits of the SHA-256 of a fixed prefix, which names the verb's version and
//! the mode, and the lines the dry run printed before it, each ended by a
//! line feed.

use sha2::{Digest, Sha256};

use super::{Mode, Plan};
use crate::version::SETUP_VERSION;

/// The plan of `lines`, printed by a dry run of `mode`.
pub fn digest(mode: Mode, lines: &[String]) -> Plan {
    let mut hash = Sha256::new();
    hash.update(format!("cg-setup custody {SETUP_VERSION} --mode={}\n", mode.word()).as_bytes());
    for line in lines {
        hash.update(line.as_bytes());
        hash.update(b"\n");
    }
    let mut plan = [0u8; 16];
    plan.copy_from_slice(&hash.finalize()[..16]);
    Plan(plan)
}
