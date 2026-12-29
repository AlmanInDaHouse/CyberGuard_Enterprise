//! What is hidden in a command line before it leaves the host (SPEC-021
//! §Data contracts §1).
//!
//! The rules look for secrets in every reading of a line: the line itself, and
//! the scripts, quoted texts and lists in it. What they find is replaced by
//! `<redacted>`, and the rest stays as it was delivered.
//!
//!   - `units`   — UTF-16 code units and the classes of characters.
//!   - `names`   — which names are a secret's.
//!   - `shapes`  — what the text of a word is: a switch, an address, a port.
//!   - `words`   — how a line is read: its words, scripts and commands; the
//!     words are made in `reading`, `breaks` says where a shell ends one of the
//!     lines of its script and PowerShell a command, and `passed` the same of a
//!     script that PowerShell's own command line holds word by word.
//!   - `parts`   — the parts of a line that are read again.
//!   - `pass`    — one pass of the rules over a line; the rules are R1 in
//!     `rule_names`, R2 and R3 in `rule_urls`, R4 in `rule_programs` (its
//!     tables in `programs`) and `rule_pipes`, and R5 in `rule_users`.
//!
//! Whoever starts a process writes its command line. So nothing here panics on
//! what a line holds, each unit is read a bounded number of times, and nothing
//! of a line goes to a log or an error: no type that holds one derives `Debug`.

mod breaks;
mod names;
mod parts;
mod pass;
mod passed;
mod programs;
mod reading;
mod rule_names;
mod rule_pipes;
mod rule_programs;
mod rule_urls;
mod rule_users;
mod shapes;
mod units;
mod values;
mod words;

use self::pass::Pass;
use self::units::{find, starts_at, MARK};
use self::words::Place;

/// Units that the source delivers of a line, and that are read of one, a mark
/// counted as one.
const LIMIT: usize = 1024;

/// Marks of a rendered line at most. With 256 of them in 1024 units, what goes
/// between two that are joined is two units at most: 256 gaps share 767.
const MARKS: usize = 256;

/// Passes of the rules over their own result at most.
const PASSES: usize = 8;

/// A command line as the agent sends it, with the two markers that say what
/// was done to it (SPEC-021 §Data contracts §2).
pub struct RenderedCommandLine {
    /// The line with each secret the rules know replaced by `<redacted>`.
    pub text: String,
    /// Whether a rule replaced something: `cg_cmd_line_redacted`.
    pub redacted: bool,
    /// Whether the line as delivered has 1024 UTF-16 code units or more, the
    /// source's limit: `cg_cmd_line_possibly_truncated`.
    pub possibly_truncated: bool,
}

/// Apply the closed list of SPEC-021 §Data contracts §1 to `line`, as the
/// kernel's record delivered it.
pub fn render_command_line(line: &str) -> RenderedCommandLine {
    render_counted(line).0
}

/// What reading a line took. The tests hold it to the bounds of SPEC-021
/// §Data contracts §1; the agent does not read it.
#[doc(hidden)]
pub struct Effort {
    /// Passes made, the one that changed nothing among them.
    pub passes: usize,
    /// Whether a pass changed nothing.
    pub settled: bool,
    /// Units read at every depth of every pass, a mark counted as one.
    pub units_read: usize,
    /// Units of the line that are read at all, a mark counted as one.
    pub units: usize,
}

/// [`render_command_line`], and what it took.
#[doc(hidden)]
pub fn render_counted(line: &str) -> (RenderedCommandLine, Effort) {
    let delivered: Vec<u16> = line.encode_utf16().collect();
    let (first, units) = limited(&delivered);
    let is_cut = units >= LIMIT;
    let mut effort = Effort {
        passes: 0,
        settled: false,
        units_read: 0,
        units,
    };
    let mut text = first.to_vec();
    let mut redacted = false;
    while !effort.settled && effort.passes < PASSES {
        let pass = Pass::over(&text, is_cut);
        redacted |= !pass.spans.is_empty();
        effort.passes += 1;
        effort.units_read += pass.units_read;
        match replaced(&text, pass.spans) {
            Some(changed) => {
                redacted = true;
                text = changed;
            }
            None => effort.settled = true,
        }
    }
    let line = RenderedCommandLine {
        text: String::from_utf16_lossy(&text),
        redacted,
        possibly_truncated: delivered.len() >= LIMIT,
    };
    (line, effort)
}

/// The first [`LIMIT`] units, a mark counted as one, without half of a pair at
/// their end; and how many they are.
fn limited(line: &[u16]) -> (&[u16], usize) {
    let mut end = 0;
    for count in 0..LIMIT {
        if end >= line.len() {
            return (line, count);
        }
        end += if starts_at(line, end, MARK) {
            MARK.len()
        } else {
            1
        };
    }
    let is_half = |x: &u16| (0xd800..0xdc00).contains(x);
    let kept = &line[..end];
    match kept.split_last() {
        Some((last, rest)) if end < line.len() && is_half(last) => (rest, LIMIT),
        _ => (kept, LIMIT),
    }
}

/// The line with a mark in place of each span, or `None` when each was a mark
/// already.
fn replaced(line: &[u16], mut spans: Vec<Place>) -> Option<Vec<u16>> {
    // A mark that is there already is a span too.
    let mut from = 0;
    while let Some(at) = find(line, from, MARK) {
        from = at + MARK.len();
        spans.push(Place { from: at, to: from });
    }
    let spans = joined(merged(spans));
    let is_mark =
        |span: &Place| span.to - span.from == MARK.len() && starts_at(line, span.from, MARK);
    if spans.iter().all(is_mark) {
        return None;
    }
    let mut out = Vec::with_capacity(line.len());
    let mut at = 0;
    for span in &spans {
        out.extend_from_slice(&line[at..span.from]);
        out.extend(MARK.encode_utf16());
        at = span.to;
    }
    out.extend_from_slice(&line[at..]);
    Some(out)
}

/// The spans in their order, each two that overlap or touch as one.
fn merged(mut spans: Vec<Place>) -> Vec<Place> {
    spans.retain(|span| span.from < span.to);
    spans.sort_by_key(|span| (span.from, span.to));
    let mut out: Vec<Place> = Vec::with_capacity(spans.len());
    for span in spans {
        match out.last_mut() {
            Some(last) if span.from <= last.to => last.to = last.to.max(span.to),
            _ => out.push(span),
        }
    }
    out
}

/// At most [`MARKS`] of the spans: the nearest ones become one, with what
/// stands between them.
fn joined(spans: Vec<Place>) -> Vec<Place> {
    let excess = spans.len().saturating_sub(MARKS);
    if excess == 0 {
        return spans;
    }
    // The units before each span but the first, and which span it is.
    let mut gaps: Vec<(usize, usize)> = spans
        .windows(2)
        .enumerate()
        .map(|(i, pair)| (pair[1].from - pair[0].to, i + 1))
        .collect();
    gaps.sort_unstable();
    let mut is_joined = vec![false; spans.len()];
    for &(_, i) in &gaps[..excess] {
        is_joined[i] = true;
    }
    let mut out: Vec<Place> = Vec::with_capacity(MARKS);
    for (span, joins) in spans.into_iter().zip(is_joined) {
        match out.last_mut() {
            Some(last) if joins => last.to = span.to,
            _ => out.push(span),
        }
    }
    out
}
