//! `cg-setup custody` (SPEC-024 Amendment 2026-11-19): the verb that repairs
//! the agent's directories by handle. `nt` holds its primitives, `show` and
//! `dry_run` what it reads and prints, `plan` the digest a dry run prints.

pub mod act;
pub mod dry_run;
pub mod escape;
pub mod installed;
pub mod model;
pub mod nt;
pub mod output;
pub mod plan;
pub mod read;
pub mod security;
pub mod show;
pub mod trust;

use std::fmt;

use crate::codes::Refusal;

/// Run the verb on this host (the Amendment 2026-12-03, A): show, a mode's
/// dry run, or its act on the plan the dry run printed, the lines written
/// through a checked writer.
pub fn run(request: &Request) -> Result<(), Refusal> {
    let host = trust::host()?;
    let privileges = trust::privileges()?;
    trust::check_privileges(&privileges)?;
    let mut out = std::io::stdout().lock();
    let lines = match (request.mode, request.plan) {
        (None, _) => show::show(&host, &privileges)?,
        (Some(mode), Some(plan)) => {
            // PROBE, not to land: aside's act withheld from the executable.
            if mode == Mode::Aside {
                return Err(Refusal::new(
                    crate::codes::CUSTODY_REFUSED,
                    "custody: aside's act is withheld in this probe",
                ));
            }
            let machine = act::System::new(&host);
            return act::act(
                &host,
                &privileges,
                mode,
                plan,
                &machine,
                &mut out,
                &mut |_| Ok(()),
            );
        }
        (Some(mode), None) => {
            let service = dry_run::product_service(&host)?;
            dry_run::dry_run(&host, &privileges, mode, service)?
        }
    };
    output::write_lines(&mut out, &lines)
}

/// A mode of the verb (the Amendment 2026-12-03, A).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    InPlace,
    Aside,
}

impl Mode {
    /// As the command line names it.
    pub fn word(self) -> &'static str {
        match self {
            Mode::InPlace => "in-place",
            Mode::Aside => "aside",
        }
    }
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
