//! A script of PowerShell that stands in the words of its own command line:
//! `powershell -c tool "a;b"` (SPEC-021 §Data contracts §1, *How the line is
//! read*, 2).
//!
//! PowerShell gets those words without the `"` around them, which the C runtime
//! takes away, and joins them. So the `;` of `"a;b"` ends a command, whatever
//! quotes the line has. The words are read as the line has them, and where that
//! happens the script is read as PowerShell gets it too.

use super::breaks::{Break, Script, Sign, Source};
use super::units::{every, is, is_backslash, is_blank, one_of, skip};
use super::words::{Known, Place, Shell, Text};

/// The script as PowerShell gets it.
pub(super) struct Passed {
    u: Vec<u16>,
    /// Where each unit stands in the text, and its place in the line, with the
    /// backslash that is taken away before it.
    at: Vec<usize>,
    places: Vec<Place>,
    /// What PowerShell says of each.
    known: Vec<Known>,
}

impl Passed {
    /// The words from `from` to `to`. In a script of cmd, that shell takes its
    /// `^` away first.
    pub fn new(t: Text<'_>, from: usize, to: usize) -> Passed {
        let u = t.u;
        let by_cmd = t.shell == Shell::Cmd;
        let mut passed = Passed {
            u: Vec::with_capacity(to - from),
            at: Vec::with_capacity(to - from),
            places: Vec::with_capacity(to - from),
            known: Vec::new(),
        };
        // Where each text in such quotes begins and ends.
        let mut texts = Vec::new();
        let mut begins = 0;
        let mut in_quotes = false;
        // cmd knows no `\"`.
        let mut in_cmd_quotes = false;
        let mut i = from;
        while i < to {
            let quote = skip(&u[..to], i, is_backslash);
            let slashes = quote - i;
            if quote < to && is(u, quote, b'"') {
                // Two backslashes are one, and an odd one makes the quote a character.
                (0..slashes / 2).for_each(|n| passed.put(t, i + 2 * n, 2));
                in_cmd_quotes = !in_cmd_quotes;
                i = quote + 1;
                if slashes % 2 == 1 {
                    passed.put(t, quote - 1, 2);
                } else if in_quotes && i < to && is(u, i, b'"') {
                    // Two of them in quotes are one.
                    passed.put(t, i - 1, 2);
                    in_cmd_quotes = !in_cmd_quotes;
                    i += 1;
                } else {
                    in_quotes = !in_quotes;
                    if in_quotes {
                        begins = passed.u.len();
                    } else {
                        texts.push((begins, passed.u.len()));
                    }
                }
            } else if slashes > 0 {
                (i..quote).for_each(|i| passed.put(t, i, 1));
                i = quote;
            } else {
                let is_caret = by_cmd && !in_cmd_quotes && is(u, i, b'^') && i + 1 < to;
                let n = if is_caret { 2 } else { 1 };
                passed.put(t, i, n);
                i += n;
            }
        }
        if in_quotes {
            texts.push((begins, passed.u.len()));
        }
        passed.read(&texts);
        passed
    }

    /// Ask PowerShell's reading of the script. When a bracket has none to pair with,
    /// those of a text without blanks in the quotes that are taken away count for
    /// none: `"Hun(ter2"`.
    fn read(&mut self, texts: &[(usize, usize)]) {
        let of = |u: &[u16]| {
            let source = Source {
                u,
                shell: Shell::Pwsh,
                is_own: true,
            };
            Script::read(source, 0)
        };
        let mut script = of(&self.u);
        if !script.is_whole {
            let mut u = self.u.clone();
            for &(from, to) in texts {
                let text = &mut u[from..to];
                if every(text, |x| !is_blank(x)) {
                    let brackets = (0..text.len()).filter(|&i| one_of(&self.u, from + i, b"(){}"));
                    brackets.for_each(|i| text[i] = u16::from(b'x'));
                }
            }
            script = of(&u);
        }
        self.known = script.signs.into_iter().zip(script.breaks).collect();
    }

    /// The next `n` units are one of the script, the last of them.
    fn put(&mut self, t: Text<'_>, i: usize, n: usize) {
        let last = i + n - 1;
        self.u.push(t.u[last]);
        self.at.push(last);
        self.places.push(Place {
            from: t.places[i].from,
            to: t.places[last].to,
        });
    }

    pub fn text(&self) -> Text<'_> {
        Text {
            known: &self.known,
            ..Text::new(&self.u, &self.places, Shell::Pwsh)
        }
    }

    /// What PowerShell says of the script, each sign where it stands in the text,
    /// which has `len` units.
    pub fn script(&self, len: usize) -> Script {
        let mut script = Script {
            breaks: vec![Break::None; len],
            signs: vec![Sign::None; len],
            is_whole: true,
        };
        for (i, (&at, &(sign, what))) in self.at.iter().zip(&self.known).enumerate() {
            script.signs[at] = match sign {
                Sign::Operator => Sign::Passed,
                sign => sign,
            };
            script.breaks[at] = match what {
                // Not when a quote stands between the two.
                Break::Joins(n) | Break::Blank(n) if self.at[i + n - 1] != at + n - 1 => {
                    Break::None
                }
                what => what,
            };
        }
        script
    }
}
