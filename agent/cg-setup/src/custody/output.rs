//! The custody verb's lines on standard output (SPEC-024 Amendment
//! 2026-11-19, point 10), written through a checked writer: a standard
//! output that cannot be written is a refusal with its Win32 number, not a
//! panic.

use std::io::Write;

use crate::codes::{Refusal, CUSTODY_REFUSED};

/// Write each of `lines`, then flush; 48 when the output cannot be written,
/// which a run that has made no act is.
pub fn write_lines(out: &mut dyn Write, lines: &[String]) -> Result<(), Refusal> {
    let refused = |error: std::io::Error| {
        let reason = match error.raw_os_error() {
            Some(code) => format!("Win32 error {code}"),
            None => "an I/O error with no Win32 number".to_string(),
        };
        Refusal::new(
            CUSTODY_REFUSED,
            format!("custody: the standard output cannot be written: {reason}"),
        )
    };
    for line in lines {
        out.write_all(line.as_bytes()).map_err(refused)?;
        out.write_all(b"\n").map_err(refused)?;
    }
    out.flush().map_err(refused)
}
