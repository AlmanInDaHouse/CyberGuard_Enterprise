//! R4 but for its pipes: the programs that take a secret by its position or by
//! a short switch (SPEC-021 §Data contracts §1), as the tables of `programs`
//! list them.

use std::collections::HashMap;

use super::names::is_secret;
use super::pass::Pass;
use super::programs::{
    part_of, sets_a_property, After, Listed, Part, Short, AFTER, CALLS, LISTED, NUMBERS, SHORT,
    WMIC_CHANGE,
};
use super::shapes::{
    is_address, is_harmless, is_number, is_short_of, is_switch, last_name, lone_switch, switch_end,
    switch_name,
};
use super::units::{
    before, every, find_any_case, first, holds, is, is_dash, is_letter_or_digit, is_name_character,
    last, lower, one_of, part, starts_at, within,
};
use super::words::{arguments_stop, command_end, next_word, previous_word, Word};

/// A table's row, which counts once for the words it covers.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Row {
    Listed(usize),
    Short(usize),
    After(usize),
    Part(Part),
    Setx,
    Sql,
}

/// Where each row ends that was applied last.
#[derive(Default)]
struct Covered(HashMap<Row, usize>);

impl Covered {
    /// Whether the row is to be applied at word `k`, to the words up to `stop`.
    fn is_new(&mut self, k: usize, stop: usize, row: Row) -> bool {
        let is_new = self.0.get(&row).is_none_or(|&end| k >= end);
        if is_new {
            self.0.insert(row, stop);
        }
        is_new
    }
}

impl Pass<'_> {
    pub fn programs(&mut self, words: &[Word]) {
        let mut covered = Covered::default();
        for (k, w) in words.iter().enumerate() {
            let program = w.program.as_str();
            let stop = arguments_stop(words, k);
            let arguments = &words[k + 1..stop];
            self.calls(words, k);
            if !program.starts_with(|c: char| c.is_ascii_alphanumeric()) {
                // No program of the tables begins otherwise.
                continue;
            }
            for (r, row) in LISTED.iter().enumerate() {
                let is_named = row.programs.contains(&program);
                let Some(from) = is_named.then(|| after_first(row, arguments)).flatten() else {
                    continue;
                };
                if covered.is_new(k, stop, Row::Listed(r)) {
                    let end = self.listed(row, words, k + 1 + from, stop);
                    covered.0.insert(Row::Listed(r), end);
                }
            }
            for (r, row) in SHORT.iter().enumerate() {
                if is_named_by(row, program)
                    && has_word(row, arguments)
                    && covered.is_new(k, stop, Row::Short(r))
                {
                    self.short(row, words, k + 1, stop);
                }
            }
            for (r, row) in AFTER.iter().enumerate() {
                if row.programs.contains(&program) && covered.is_new(k, stop, Row::After(r)) {
                    self.after(row, words, k + 1, stop);
                }
            }
            if let Some(part) =
                part_of(program).filter(|&part| covered.is_new(k, stop, Row::Part(part)))
            {
                self.part_of_words(part, words, k + 1, stop);
            }
            if program == "setx" && covered.is_new(k, stop, Row::Setx) {
                self.setx(words, k + 1, stop);
            }
            if program == "identified" && covered.is_new(k, stop, Row::Sql) {
                // SQL: IDENTIFIED BY 'X'.
                let arguments = if w.is_data {
                    &words[k + 1..]
                } else {
                    arguments
                };
                if let Some(by) = arguments.iter().take(4).position(|w| w.lower() == "by") {
                    self.hide_word(words, next_word(words, k + 1 + by));
                }
            }
        }
    }

    /// Keep what the row lists, and hide the rest of the words from `from` to
    /// `stop`. Returns where the rule ended.
    fn listed(&mut self, row: &Listed, words: &[Word], from: usize, stop: usize) -> usize {
        let mut kept = 0;
        let mut k = from;
        while k < stop {
            let w = &words[k];
            let redirected = w.redirection();
            if redirected > 0 {
                k += redirected;
                continue;
            }
            let last = before(w.len());
            let closes = row.in_brackets && is(&w.u, last, b')') && !w.held(last);
            let argument = Argument::of(w, row.in_brackets);
            let end = argument.switch_end;
            let u = argument.u;
            if end > 0 && one_of(u, end, b":=") {
                let value = &u[end + 1..];
                if !argument.is_in(row.values) && !is_harmless(value) && !is_address(value) {
                    self.hide_part(w, argument.from + end + 1, argument.to);
                }
            } else if end > 0 {
                let next = words[..stop].get(k + 1).filter(|next| !is_switch(&next.u));
                if let Some(next) = next {
                    if w.operator().is_none() && argument.is_in(row.next_words) {
                        if next.operator().is_some() {
                            return k + 1;
                        }
                        k += 2;
                        continue;
                    }
                }
            } else if !argument.is_nothing() {
                let has_shape = row.shapes.iter().any(|shape| shape(u));
                let is_first = kept < row.words || is_address(u);
                if w.is_open || !(has_shape || is_first) {
                    if !is_harmless(u) && !w.begins_call() {
                        self.hide(w.text(), argument.from, argument.to);
                    }
                } else if !has_shape {
                    kept += 1;
                }
            }
            if closes || w.ends_rule() {
                return k + 1;
            }
            k += 1;
        }
        stop
    }

    fn short(&mut self, row: &Short, words: &[Word], from: usize, stop: usize) {
        let mut k = from;
        while k < stop {
            let w = &words[k];
            let u = &w.u[..];
            k += 1;
            if !holds(u, 0, is_dash) && !is(u, 0, b'/') {
                if row.leading {
                    return;
                }
                continue;
            }
            // Those with two dashes are R1's.
            if holds(u, 0, is_dash) && holds(u, 1, is_dash) {
                continue;
            }
            for switch in row.switches {
                let is_named = if row.any_case {
                    lower(part(u, 1, 1 + switch.len())) == *switch
                } else {
                    starts_at(u, 1, switch)
                };
                let end = 1 + switch.len();
                let has_sign = one_of(u, end, b":=");
                if is_named && end == u.len() {
                    if k < stop && !row.asks {
                        self.hide_word_by_place(words, k);
                    }
                    k += usize::from(row.leading);
                    break;
                }
                if is_named && (has_sign || row.attached) {
                    self.hide_value(w, end + usize::from(has_sign));
                    break;
                }
            }
        }
    }

    /// Hide the value that a switch holds from `from` on, which is no address.
    pub fn hide_value(&mut self, w: &Word, from: usize) {
        let to = w.core().1;
        let value = part(&w.u, from, to);
        if !is_address(value) && !is_harmless(value) {
            self.hide_part(w, from, to);
        }
    }

    /// The words after another one, but for those that stay.
    fn after(&mut self, row: &After, words: &[Word], from: usize, stop: usize) {
        let is_it = |w: &Word| {
            let is_word = !row.is_switch && w.lower() == row.word;
            is_word || (row.is_switch && lone_switch(&w.u) == row.word)
        };
        let Some(at) = words[from..stop].iter().position(is_it) else {
            return;
        };
        let after = from + at + 1;
        for (n, w) in words[after..stop].iter().enumerate() {
            if is_switch(&w.u) {
                return;
            }
            if n >= row.kept {
                self.hide_word_by_place(words, after + n);
            }
            if w.ends_rule() {
                return;
            }
        }
    }

    // --- A part of a word ------------------------------------------------------------------

    fn part_of_words(&mut self, part: Part, words: &[Word], from: usize, stop: usize) {
        for pair in words[from - 1..stop].windows(2) {
            let (previous, w) = (&pair[0], &pair[1]);
            let u = &w.u[..];
            let to = w.core().1;
            let (sign, to) = match part {
                Part::Percent => (first(u, 0, b'%').filter(|&at| at > 0), to),
                Part::Comma => {
                    let is_user = is_word(previous, "-u");
                    (first(u, 0, b',').filter(|&at| at > 0 && is_user), to)
                }
                Part::Slash => {
                    let host = last(u, u.len(), b'@');
                    let slash = user_slash(u);
                    (slash, host.filter(|&host| Some(host) > slash).unwrap_or(to))
                }
                Part::Pair | Part::Literal => {
                    let is_literal = is_word(previous, FROM_LITERAL) || matches!(part, Part::Pair);
                    (pair_sign(w, is_literal), to)
                }
            };
            if let Some(sign) = sign {
                self.hide_part(w, sign + 1, to);
            }
        }
    }

    // --- An argument by its number ---------------------------------------------------------

    fn calls(&mut self, words: &[Word], k: usize) {
        let w = &words[k];
        for (name, number) in CALLS {
            let Some(at) = find_any_case(&w.u, 0, name) else {
                continue;
            };
            if !w.held(at) && !holds(&w.u, before(at), is_letter_or_digit) {
                self.argument(words, (k, at + name.len()), *number);
            }
        }
        let is_wmic = || previous_word(words, k).is_some_and(|w| w.lower() == "call");
        if w.lower() == "change" && is_wmic() {
            self.argument(words, (next_word(words, k), 0), WMIC_CHANGE);
        }
    }

    /// Hide the argument with that number, counted from the place `at`.
    fn argument(&mut self, words: &[Word], at: (usize, usize), number: usize) {
        let mut n = 1;
        let mut open = 0_usize;
        for (m, w) in words.iter().enumerate().skip(at.0) {
            let start = if m == at.0 { at.1 } else { 0 };
            let mut from = start;
            for i in start..=w.len() {
                let stands = |c: u8| is(&w.u, i, c) && !w.held(i);
                let is_comma = open == 0 && stands(b',');
                let closes = open == 0 && stands(b')');
                if stands(b'(') {
                    open += 1;
                } else if stands(b')') {
                    open = open.saturating_sub(1);
                }
                if !is_comma && !closes && i < w.len() {
                    continue;
                }
                if n == number && i > from && !is_harmless(&w.u[from..i]) {
                    self.hide_part(w, from, i);
                }
                n += usize::from(is_comma);
                if closes || n > number {
                    return;
                }
                from = i + 1;
            }
            if w.ends_command() {
                return;
            }
        }
    }

    // --- A name in one place and its value in another --------------------------------------

    /// reg's `/v` and `/d`; `-Name`, `-Key` or `-Path` and `-Value` of any
    /// program, and their short forms with PowerShell's own commands. The data
    /// of a DWORD is no secret.
    pub fn names_apart(&mut self, words: &[Word]) {
        let mut a = 0;
        while a < words.len() {
            let b = command_end(words, a);
            self.names_apart_in(words, a, b);
            a = b;
        }
    }

    fn names_apart_in(&mut self, words: &[Word], a: usize, b: usize) {
        let command = &words[a..b];
        let is_reg = command.iter().any(|w| w.program == "reg");
        let is_short = command.iter().any(|w| sets_a_property(&w.program));
        let is_flag =
            |flag: &str, full: &str| flag == full || (is_short && is_short_of(flag, full));
        // Each switch of the command, and the word after it.
        let pairs: Vec<(String, usize)> = (a..b - 1)
            .map(|k| (lone_switch(&words[k].u), k + 1))
            .collect();
        let has = |is_it: &dyn Fn(&str, &Word) -> bool| {
            pairs.iter().any(|(flag, next)| is_it(flag, &words[*next]))
        };
        let names_a_secret = has(&|flag, next| {
            let is_name = if is_reg {
                flag == "v"
            } else {
                is_flag(flag, "name") || flag == "key" || flag == "path"
            };
            is_name && is_secret(last_name(&next.u))
        });
        if !names_a_secret {
            return;
        }
        let is_dword = has(&|flag, next| {
            let is_type = if is_reg {
                flag == "t"
            } else {
                matches!(flag, "type" | "propertytype")
            };
            is_type && NUMBERS.contains(&next.lower().as_str())
        });
        for (flag, next) in &pairs {
            let is_value = if is_reg {
                flag == "d"
            } else {
                is_flag(flag, "value")
            };
            if is_value && !(is_dword && is_number(&words[*next].u)) {
                self.hide_word(words, *next);
            }
        }
    }

    /// `setx NAME X`, and the password of `setx /p`.
    fn setx(&mut self, words: &[Word], from: usize, stop: usize) {
        let mut plain = Vec::new();
        let mut k = from;
        while k < stop {
            let flag = lower(switch_name(&words[k].u));
            if matches!(flag.as_str(), "s" | "u" | "p") {
                if flag == "p" {
                    self.hide_word(words, next_word(words, k));
                }
                k += 1;
            } else if flag.is_empty() {
                plain.push(k);
            }
            k += 1;
        }
        if plain.first().is_some_and(|&name| is_secret(&words[name].u)) {
            for &k in &plain[1..] {
                self.hide_word(words, k);
            }
        }
    }
}

/// Where the words begin that a row of [`LISTED`] is about: after the word that
/// must come first, if one must.
fn after_first(row: &Listed, arguments: &[Word]) -> Option<usize> {
    let Some(name) = row.first else {
        return Some(0);
    };
    let at = arguments.iter().position(|w| !is_switch(&w.u))?;
    (arguments[at].lower() == name).then_some(at + 1)
}

fn is_named_by(row: &Short, program: &str) -> bool {
    let begins = || row.beginnings.iter().any(|x| program.starts_with(x));
    let is_name = || program.encode_utf16().all(is_name_character);
    row.programs.contains(&program) || (begins() && is_name())
}

fn has_word(row: &Short, arguments: &[Word]) -> bool {
    row.with.is_empty()
        || arguments
            .iter()
            .any(|w| row.with.contains(&w.lower().as_str()))
}

fn is_word(w: &Word, text: &str) -> bool {
    w.len() == text.len() && starts_at(&w.u, 0, text)
}

const FROM_LITERAL: &str = "--from-literal";

/// Where the `=` of `key=X` or `--from-literal=key=X` stands; none in
/// `key=@file`, nor in a pair that is no literal.
fn pair_sign(w: &Word, is_literal: bool) -> Option<usize> {
    let u = &w.u[..];
    let from = if starts_at(u, 0, FROM_LITERAL) && is(u, FROM_LITERAL.len(), b'=') {
        FROM_LITERAL.len() + 1
    } else if is_literal && !holds(u, 0, is_dash) {
        w.core().0
    } else {
        return None;
    };
    first(u, from, b'=').filter(|&at| at > 0 && !is(u, at + 1, b'@'))
}

/// Where the `/` of `user/X@db` stands: not that of a path, of a switch or of
/// `@script`.
fn user_slash(u: &[u16]) -> Option<usize> {
    let at = first(u, 0, b'/').filter(|&at| at > 0)?;
    let is_other = is(u, 0, b'@') || holds(u, 0, is_dash) || is(u, at - 1, b':');
    (!is_other && first(&u[..at], 0, b'\\').is_none()).then_some(at)
}

/// A word of a program of which only what is listed stays, up to its first
/// operator.
struct Argument<'w> {
    u: &'w [u16],
    from: usize,
    to: usize,
    /// Where the name of the switch ends that it is, or 0.
    switch_end: usize,
}

impl<'w> Argument<'w> {
    fn of(w: &'w Word, in_brackets: bool) -> Argument<'w> {
        let (from, mut to) = w.core();
        // A bracket that closes one of the word's own is a part of it: $().
        let count = |to: usize, c: u8| {
            let is_bracket = |&i: &usize| is(&w.u, i, c) && !w.held(i);
            (from..to).filter(is_bracket).count()
        };
        while in_brackets
            && to > from
            && is(&w.u, to - 1, b')')
            && !w.held(to - 1)
            && count(to, b')') > count(to, b'(')
        {
            to -= 1;
        }
        let u = part(&w.u, from, w.operator().unwrap_or(to));
        let closed = w.plain_switch_end();
        let switch_end = if closed > 0 { closed } else { switch_end(u) };
        Argument {
            u,
            from,
            to,
            switch_end,
        }
    }

    /// Whether it is one of these switches.
    fn is_in(&self, switches: &[&str]) -> bool {
        let name = lower(switch_name(part(self.u, 0, self.switch_end)));
        switches.contains(&name.as_str())
    }

    /// Brackets and commas alone, or a wildcard.
    fn is_nothing(&self) -> bool {
        let is_star = self.u.len() == 1 && is(self.u, 0, b'*');
        is_star || every(self.u, |x| within(x, b"(){}[],"))
    }
}
