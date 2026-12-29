//! R4, *A pipe*: what a command writes into a program that reads a secret, as
//! `echo X | docker login --password-stdin` does (SPEC-021 §Data contracts §1).

use super::names::{secret_kind, Kind};
use super::pass::Pass;
use super::programs::{CMDLETS, READ_A_SECRET, READ_A_TEXT, WRITERS};
use super::rule_names::is_sign;
use super::shapes::{is_address, is_harmless, switch_name};
use super::units::{
    before, every, find, first, holds, is, is_backslash, is_dash, is_quote, lower, one_of, part,
    skip, starts_at,
};
use super::words::{next_word, Shell, Word};

/// How a program takes what another one writes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Takes {
    /// As a text.
    Text,
    /// As a secret when it is one word: any program but the shells, the tools
    /// that work on text and PowerShell's own commands.
    OneWord,
    /// As a secret, whatever it is.
    Secret,
}

/// A word that is written, or a part of it.
type Written<'w> = (&'w Word, usize, usize);

impl Pass<'_> {
    pub fn pipes(&mut self, words: &[Word]) {
        // The word that holds the last bar, and the first word of this command.
        let mut last_bar = 0;
        let mut start = 0;
        // How this command takes a text after a `<<<`, which is asked once.
        let mut here = None;
        for (k, w) in words.iter().enumerate() {
            if k > 0 && w.command != words[k - 1].command {
                start = k;
                here = None;
            }
            let is_here_text = starts_at(&w.u, 0, "<<<") && !w.held(0);
            let takes = || self.takes(&words[start..], w.command);
            if is_here_text && *here.get_or_insert_with(takes) != Takes::Text {
                if w.len() > 3 {
                    self.hide_part(w, 3, w.core().1);
                } else {
                    self.hide_word(words, next_word(words, k));
                }
            }
            for i in (0..w.len()).filter(|&i| is_bar(w, i)) {
                // The command that reads is what follows the bar, up to its end.
                let in_word = i + 1 < w.len();
                let reader = if in_word { k } else { k + 1 };
                let Some(first) = words.get(reader) else {
                    continue;
                };
                let command = if in_word {
                    w.next_command
                } else {
                    first.command
                };
                let takes = self.takes(&words[reader..], command);
                if takes != Takes::Text {
                    let bar = if i > 0 {
                        Some((k, i))
                    } else {
                        k.checked_sub(1).map(|m| (m, words[m].len()))
                    };
                    if let Some(end) = bar {
                        self.written(words, last_bar, end, takes);
                    }
                }
                last_bar = k;
            }
        }
    }

    /// How the program at the first of these words, or at the next ones of
    /// `command`, takes what is written.
    fn takes(&self, words: &[Word], command: usize) -> Takes {
        let mut program = "";
        for (m, w) in words.iter().enumerate() {
            if m > 0 && w.command != command {
                break;
            }
            // (echo X | docker login --password-stdin)
            let u = part(&w.u, 0, w.plain_switch_end());
            let flag = lower(switch_name(u));
            if (!flag.is_empty() && lower(u).ends_with("-stdin")) || is_secret_switch(u) {
                return Takes::Secret;
            }
            if READ_A_SECRET.contains(&w.program.as_str()) {
                return Takes::Secret;
            }
            if program.is_empty() {
                program = &w.program;
            }
            if program == "base64" && matches!(flag.as_str(), "d" | "decode") {
                return Takes::Text;
            }
            // The cut may have taken the end of the name, or the switch that would tell.
            if self.is_last_of_cut(w) {
                return Takes::Secret;
            }
        }
        let is_text = program.is_empty()
            || READ_A_TEXT.contains(&program)
            || CMDLETS.iter().any(|x| program.starts_with(x));
        if is_text {
            Takes::Text
        } else {
            Takes::OneWord
        }
    }

    /// Hide what the command writes that ends at `end`, a word and a place in
    /// it, and does not reach the bar before it, in word `last_bar`.
    fn written(&mut self, words: &[Word], last_bar: usize, end: (usize, usize), takes: Takes) {
        let (last, to) = end;
        let first = first_of_writer(words, last_bar, end);
        let is_all = takes == Takes::Secret;
        let echoes = echoes(words, first, end);
        for echo in echoes.iter().filter(|echo| is_all || echo.len() == 1) {
            for &(w, from, to) in echo {
                if is_all || !w.has_blank() {
                    self.hide_written(w, from, to);
                }
            }
        }
        // 'X' |, $p = 'X' |, ('X' |: a text alone, which cmd and sh would run.
        let w = &words[last];
        let is_run = matches!(w.shell, Shell::Cmd | Shell::Sh);
        if !echoes.is_empty() || is_run || (!is_all && w.has_blank()) {
            return;
        }
        let quote = (0..to).find(|&i| w.held(i) || holds(&w.u, i, is_quote));
        let Some(quote) = quote else {
            return;
        };
        let opens = !every(&w.u[..quote], is_backslash);
        let is_alone = first == last || opens || {
            let previous = &words[last - 1];
            is_sign(previous) || one_of(&previous.u, before(previous.len()), b"=({")
        };
        if is_alone {
            self.hide_written(w, quote, to);
        }
    }

    /// Hide a word that is written, or what follows the `echo.` in it.
    fn hide_written(&mut self, w: &Word, from: usize, to: usize) {
        let (core_from, core_to) = w.core();
        let mut to = to.min(core_to);
        while to > from && !w.held(to - 1) && (is(&w.u, to - 1, b')') || w.has_operator(to - 1)) {
            to -= 1;
        }
        let from = if from > 0 { from } else { core_from.min(to) };
        let value = part(&w.u, from, to);
        if !value.is_empty() && !is_harmless(value) && !is_address(value) {
            self.hide_part(w, from, to);
        }
    }
}

/// Whether a `|` stands at `i` that joins two commands. cmd's `^|` counts when
/// it stands alone: a second cmd reads it so.
fn is_bar(w: &Word, i: usize) -> bool {
    let is_double = || is(&w.u, i + 1, b'|') || is(&w.u, before(i), b'|');
    let is_character = || w.held(i) && (w.has_quotes || w.len() > 1);
    is(&w.u, i, b'|') && !is_double() && !is_character()
}

/// A whole switch with two dashes and a secret's name.
fn is_secret_switch(u: &[u16]) -> bool {
    let name = switch_name(u);
    let has_two = holds(u, 0, is_dash) && holds(u, 1, is_dash);
    has_two && name.len() + 2 == u.len() && secret_kind(name) == Some(Kind::Name)
}

/// The first word of the command that ends at `end`; or, when a bracket closes
/// there, of the commands inside the brackets.
fn first_of_writer(words: &[Word], last_bar: usize, end: (usize, usize)) -> usize {
    let (last, to) = end;
    let command = words[last].command;
    let is_same = |m: usize| words[m].next_command == command && words[m].command == command;
    let mut first = last;
    while first > last_bar && is_same(first - 1) {
        first -= 1;
    }
    let is_closed = to > 0 && is(&words[last].u, to - 1, b')') && !words[last].held(to - 1);
    if !is_closed {
        return first;
    }
    let mut open = 0_isize;
    for m in (last_bar..=last).rev() {
        let w = &words[m];
        let to = if m == last { to } else { w.len() };
        for i in (0..to).rev().filter(|&i| !w.held(i)) {
            if is(&w.u, i, b')') {
                open += 1;
            } else if is(&w.u, i, b'(') {
                open -= 1;
                if open == 0 {
                    first = first.min(m);
                }
            }
        }
        if open == 0 {
            break;
        }
    }
    first
}

/// What each `echo` writes between word `first` and the place `end`.
fn echoes<'w>(words: &'w [Word], first_word: usize, end: (usize, usize)) -> Vec<Vec<Written<'w>>> {
    let (last, last_end) = end;
    let mut echoes: Vec<Vec<Written<'w>>> = Vec::new();
    let mut is_echo = false;
    for m in first_word..=last {
        let w = &words[m];
        let end_of = |m: usize| if m == last { last_end } else { words[m].len() };
        if m > first_word && (w.command != words[m - 1].command || words[m - 1].closes()) {
            is_echo = false;
        }
        if is_echo {
            let is_format = find(&w.u, 0, "%s").is_some();
            if !w.is_plain_switch() && w.redirection() == 0 && !is_format {
                if let Some(echo) = echoes.last_mut() {
                    echo.push((w, 0, end_of(m)));
                }
            }
        } else if WRITERS.contains(&w.program.as_str()) {
            echoes.push(Vec::new());
            is_echo = true;
        } else if let Some(from) = joined_echo(w) {
            echoes.push(vec![(w, from, end_of(m))]);
            is_echo = true;
        } else if w.program == "set" && m + 2 <= last && words[m + 1].lower() == "/p" {
            // <nul set /p =X|
            let text = &words[m + 2];
            if let Some(sign) = first(&text.u, 0, b'=') {
                echoes.push(vec![(text, sign + 1, end_of(m + 2))]);
            }
        }
    }
    echoes
}

/// `echo.X` and `echo(X`, which cmd reads as `echo X`: where X starts.
fn joined_echo(w: &Word) -> Option<usize> {
    let from = skip(&w.u, 0, |x| super::units::within(x, b"(@"));
    let end = from + "echo".len();
    let is_joined = lower(part(&w.u, from, end)) == "echo" && one_of(&w.u, end, b".(:,;=/\\+[");
    (is_joined && w.len() > end + 1).then_some(end + 1)
}
