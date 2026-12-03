//! `cg-setup custody` (SPEC-024 Amendment 2026-11-19): the verb that repairs
//! the agent's directories by handle. `nt` holds its primitives.

pub mod escape;
pub mod model;
pub mod nt;
pub mod read;
pub mod security;
pub mod show;
pub mod trust;

use std::fmt;

use crate::codes::{Refusal, CUSTODY_REFUSED};

/// Run the verb on this host (the Amendment 2026-12-03, A): show prints its
/// lines. A mode's dry run and act are refused (48) until their code lands.
pub fn run(request: &Request) -> Result<(), Refusal> {
    if request.mode.is_some() {
        return Err(Refusal::new(
            CUSTODY_REFUSED,
            "custody: --mode= is not available in this build; run cg-setup custody alone",
        ));
    }
    let host = trust::host()?;
    let privileges = trust::privileges()?;
    for line in show::show(&host, &privileges)? {
        println!("{line}");
    }
    Ok(())
}

/// A mode of the verb (the Amendment 2026-12-03, A).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    InPlace,
    Aside,
}

/// A plan, the first 128 bits of a SHA-256 (point 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan(pub [u8; 16]);

impl Plan {
    /// A plan as the operator types it: 32 lowercase hexadecimal digits.
    pub fn parse(text: &str) -> Option<Self> {
        let digits = text.as_bytes();
        if digits.len() != 32 {
            return None;
        }
        let digit = |byte: u8| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        };
        let mut plan = [0u8; 16];
        for (index, pair) in digits.chunks(2).enumerate() {
            plan[index] = (digit(pair[0])? << 4) | digit(pair[1])?;
        }
        Some(Plan(plan))
    }
}

impl fmt::Display for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

/// What the command line asks of the verb.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Request {
    pub mode: Option<Mode>,
    pub plan: Option<Plan>,
}
