//! The custody verb's escaping (SPEC-024 Amendment 2026-11-19, point 10):
//! every name, path and DACL it prints, on either stream, is printable ASCII,
//! so that no character another account chose moves the cursor or rewrites
//! a line. A UTF-16 unit outside `!` to `~`, and `[`, `]` and `\`, is written
//! `\u` and four lowercase hexadecimal digits, unit by unit, so that an
//! unpaired surrogate prints as what the directory stores; a name and a DACL
//! go between brackets, which no escaped text holds.

use std::fmt::Write as _;

/// `units` as printed.
pub fn escape(units: &[u16]) -> String {
    let mut printed = String::with_capacity(units.len());
    for &unit in units {
        match u8::try_from(unit) {
            Ok(byte @ b'!'..=b'~') if !matches!(byte, b'[' | b']' | b'\\') => {
                printed.push(char::from(byte));
            }
            _ => {
                // Writing to a String cannot fail.
                let _ = write!(printed, "\\u{unit:04x}");
            }
        }
    }
    printed
}

/// `escape` between brackets, as a name or a DACL is printed.
pub fn bracketed(units: &[u16]) -> String {
    format!("[{}]", escape(units))
}
