//! What the agent would send of command lines that somebody else recorded
//! (SPEC-021 §Data contracts §1; SPEC-039 Amendment 2026-12-29, point 2).
//!
//! `services/ai/evaluate/from-recordings.ts` runs it, first over the vectors of
//! `tests/fixtures/redaction_vectors.json` and then over the lines it takes. It
//! is no part of the agent.
//!
//! Each line of the input is a command line and gives one of the output. Both
//! are written in hexadecimal, of their UTF-8, since a command line can hold a
//! line break: `1` when something was hidden or `0`, a blank, and the line.

use std::error::Error;
use std::fmt::Write as _;
use std::io::{self, BufRead, BufWriter, Write as _};

use cg_agent::cges::redact::render_command_line;

/// The text that `hex` holds. An error says nothing of it.
fn read(hex: &str) -> Result<String, Box<dyn Error>> {
    if !hex.is_ascii() || !hex.len().is_multiple_of(2) {
        return Err("a line of the input is not hexadecimal".into());
    }
    let bytes = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
        .collect::<Result<Vec<u8>, _>>()
        .map_err(|_| "a line of the input is not hexadecimal")?;
    String::from_utf8(bytes).map_err(|_| "a line of the input is not UTF-8".into())
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut out = BufWriter::new(io::stdout().lock());
    for hex in io::stdin().lock().lines() {
        let line = render_command_line(&read(&hex?)?);
        let mut answer = String::from(if line.redacted { "1 " } else { "0 " });
        for byte in line.text.bytes() {
            write!(answer, "{byte:02x}")?;
        }
        writeln!(out, "{answer}")?;
    }
    out.flush()?;
    Ok(())
}
