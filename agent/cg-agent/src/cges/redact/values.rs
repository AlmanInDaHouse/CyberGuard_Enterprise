//! The value of a secret's name: where it ends, in a word and in brackets
//! (SPEC-021 §Data contracts §1, *R1. Where the value ends* and *R1. Headers*).

use super::pass::Pass;
use super::shapes::{is_connection_key_at, is_harmless, is_name_and_sign_at, is_switch};
use super::units::{
    before, first, holds, is, is_backslash, is_blank, is_curly_double, is_curly_single,
    is_name_character, is_pair, is_quote, lower, one_of, part, skip, starts_at, value_lines_end,
    within, MARK,
};
use super::words::{command_end, Word};

const SCHEMES: &[&str] = &[
    "basic",
    "bearer",
    "digest",
    "ntlm",
    "negotiate",
    "token",
    "apikey",
    "sharedkey",
    "sharedaccesssignature",
    "aws4-hmac-sha256",
];

pub(super) fn is_scheme(u: &[u16]) -> bool {
    SCHEMES.contains(&lower(u).as_str())
}

// --- Quotes ----------------------------------------------------------------------------------

/// The quotes that are open before each unit of a text: one bit for `"`, for
/// `\"`, for each other kind.
pub(super) struct OpenQuotes(Vec<u8>);

impl OpenQuotes {
    pub fn of(u: &[u16]) -> OpenQuotes {
        let mut open = vec![0];
        for i in 0..u.len() {
            open.push(open[i] ^ quote_bit(u, i));
        }
        OpenQuotes(open)
    }

    /// Whether the quote at `i` closes one that was open before `at`.
    pub fn closes(&self, u: &[u16], i: usize, at: usize) -> bool {
        self.0
            .get(at)
            .is_some_and(|open| quote_bit(u, i) & open != 0)
    }
}

fn quote_bit(u: &[u16], i: usize) -> u8 {
    match u.get(i) {
        Some(_) if is(u, i, b'"') && is(u, before(i), b'\\') => 2,
        Some(_) if is(u, i, b'"') => 1,
        Some(_) if is(u, i, b'\'') => 4,
        Some(_) if is(u, i, b'`') => 8,
        Some(&x) if is_curly_double(x) => 16,
        Some(&x) if is_curly_single(x) => 32,
        _ => 0,
    }
}

// --- A value ---------------------------------------------------------------------------------

/// The value of a name, wherever it stands in the word.
pub(super) struct Value<'w> {
    pub w: &'w Word,
    pub quotes: &'w OpenQuotes,
    /// Where the name starts, and where its sign stands.
    pub name: usize,
    pub sign: usize,
    /// The name came after a `?` or a `&`, so another one ends its value.
    pub in_query: bool,
}

impl<'w> Value<'w> {
    /// A value at `p` of a word that does not hold its name.
    pub fn alone(w: &'w Word, quotes: &'w OpenQuotes, p: usize) -> Value<'w> {
        Value {
            w,
            quotes,
            name: p,
            sign: before(p),
            in_query: false,
        }
    }

    /// Where the value ends that stands without quotes from `p` on, or joined
    /// to the quote that closed it.
    fn end(&self, p: usize, after_quote: bool) -> usize {
        let u = &self.w.u[..];
        if after_quote && self.ends_at_quote(p) {
            return p;
        }
        let lines = value_lines_end(u, p);
        for i in p..lines {
            if self.quotes.closes(u, i, self.name) {
                let slashes = u[p..i].iter().rev().take_while(|&&x| is_backslash(x));
                return i - slashes.count();
            }
            if self.ends_at(i, after_quote) {
                return i;
            }
        }
        lines.max(p)
    }

    /// Whether a quote before `i` closed the whole value: `"a","b"` and `"a", b`,
    /// but not `"a",b`.
    fn ends_at_quote(&self, i: usize) -> bool {
        let u = &self.w.u[..];
        let next = i + 1;
        let is_apart = next >= u.len()
            || holds(u, next, is_blank)
            || holds(u, next, is_quote)
            || one_of(u, next, b"\\{[(@$")
            || self.w.held(next);
        one_of(u, i, b")}]>") || starts_at(u, i, "/>") || (is(u, i, b',') && is_apart)
    }

    fn ends_at(&self, i: usize, after_quote: bool) -> bool {
        let u = &self.w.u[..];
        let next = i + 1;
        let is_last = next >= u.len() || holds(u, next, is_blank);
        let word = skip(u, next, is_blank);
        if is(u, i, b';') {
            return is_last || is_connection_key_at(u, word);
        }
        if is(u, i, b'&') {
            let is_name = self.in_query && is_name_and_sign_at(u, next);
            return is_last || is(u, next, b'&') || is_name;
        }
        if is(u, i, b'|') {
            return is_last || is(u, next, b'|');
        }
        if is(u, i, b',') {
            let around = |x| is_quote(x) || is_backslash(x);
            let name = skip(u, next, |x| is_blank(x) || around(x));
            let end = skip(u, name, is_name_character);
            return end > name && one_of(u, skip(u, end, around), b"=:");
        }
        holds(u, i, is_blank) && (after_quote || self.ends_at_blank(word))
    }

    /// Whether the word at `i` ends the value before it. A blank belongs to the
    /// value of `"Password=a b"` and `"Server=x;Password=a b"`.
    fn ends_at_blank(&self, i: usize) -> bool {
        let u = &self.w.u[..];
        let end = skip(u, i, |x| !is_blank(x));
        // The last line of a long base64: abcd=
        let is_padding = is(u, before(i), b'\n') && is(u, before(end), b'=');
        i >= u.len()
            || one_of(u, i, b"|&>;")
            || (is(u, i, b'<') && !starts_at(u, i, MARK))
            || (is_name_and_sign_at(u, i) && !is_padding)
            || is_connection_key_at(u, i)
            || is_switch(&u[i..end])
    }
}

impl Pass<'_> {
    /// Hide the value that starts at `p`. Returns its end.
    pub fn value(&mut self, value: &Value<'_>, p: usize) -> usize {
        let w = value.w;
        let u = &w.u[..];
        if w.held(p) && !w.held(value.sign) {
            // Quotes the reading took away: password="a b".
            let end = value.end(w.held_end(p), true);
            if !is_harmless(part(u, p, end)) {
                self.hide(w.text(), p, end);
            }
            return end;
        }
        let mut quote = skip(u, p, |x| within(x, b"(@$"));
        if is(u, quote, b'N') && holds(u, quote + 1, is_quote) {
            quote += 1;
        }
        let slashes = skip(u, quote, is_backslash) - quote;
        if holds(u, quote + slashes, is_quote) {
            return self.quoted_value(value, quote + slashes, slashes > 0);
        }
        let end = value.end(p, false);
        let blank = skip(part(u, 0, end), p, |x| !is_blank(x));
        if is_harmless(part(u, p, blank)) {
            return blank;
        }
        self.hide(w.text(), p, end);
        end
    }

    /// A value whose quotes the text still has, as `\"a b\"` inside a script,
    /// from the quote at `open` on.
    fn quoted_value(&mut self, value: &Value<'_>, open: usize, is_escaped: bool) -> usize {
        let w = value.w;
        let u = &w.u[..];
        let from = open + 1;
        let close = closing_quote(u, open, is_escaped);
        let slashes = u[from..close]
            .iter()
            .rev()
            .take_while(|&&x| is_backslash(x));
        let end = close - if is_escaped { slashes.count() } else { 0 };
        self.hide(w.text(), from, end);
        let after = close + 1;
        if after >= u.len() {
            return u.len();
        }
        let joined = value.end(after, true);
        self.hide(w.text(), after, joined);
        joined
    }

    /// `Authorization: Bearer X`: the scheme stays, and the rest goes.
    ///
    /// `next` is the place of the word after it, where the value stands when the
    /// scheme ends the word.
    pub fn header(&mut self, value: &Value<'_>, p: usize, words: &[Word], next: usize) -> usize {
        let w = value.w;
        let u = &w.u[..];
        let is_held = w.held(p) && !w.held(value.sign);
        let end = if is_held { w.held_end(p) } else { u.len() };
        let end = end.min(value_lines_end(u, p));
        let quote = skip(u, p, is_backslash);
        let quote = holds(u, quote, is_quote).then_some(quote);
        let from = quote.map_or(p, |i| i + 1);
        let closes = |i: &usize| match quote {
            Some(quote) => u[*i] == u[quote],
            None => value.quotes.closes(u, *i, value.name),
        };
        let mut to = (from..end).find(closes).unwrap_or(end);
        while to > from && to < end && is(u, to - 1, b'\\') {
            to -= 1;
        }
        let blank = skip(&u[..to], from, |x| !is_blank(x));
        let has_scheme = is_scheme(part(u, from, blank));
        let start = if has_scheme {
            skip(&u[..to], blank, is_blank)
        } else {
            from
        };
        if has_scheme && start >= to {
            if to == u.len() && !w.ends_command() {
                self.hide_word(words, next);
            }
            return to;
        }
        let is_whole = value.name == 0 || (value.name == 1 && holds(u, 0, is_quote));
        if to == u.len() && quote.is_none() && !is_whole {
            // Inside a script and outside quotes: the credential alone.
            to = skip(u, start, |x| !is_blank(x));
        }
        if to == u.len() {
            // The operators that end its command stay.
            while to > start && w.has_operator(to - 1) {
                to -= 1;
            }
        }
        self.hide(w.text(), start, to);
        to
    }
}

/// Where the quote stands that closes the one at `open`, or the end of the text.
/// Two of them, or a `\` before one, do not.
fn closing_quote(u: &[u16], open: usize, is_escaped: bool) -> usize {
    let mut i = open + 1;
    while let Some(&x) = u.get(i) {
        let is_slash = is(u, i, b'\\') && is(u, open, b'"');
        let is_doubled = x == u[open] && u.get(i + 1) == Some(&x);
        if !is_escaped && (is_slash || is_doubled) {
            i += 2;
        } else if is_pair(x, u[open]) {
            break;
        } else {
            i += 1;
        }
    }
    i.min(u.len())
}

// --- Brackets --------------------------------------------------------------------------------

/// How far the brackets of a reading were hidden: a word and a place in it.
pub(super) type Walked = Option<(usize, usize)>;

impl Pass<'_> {
    /// `NAME(…)`: what the brackets hold that open before `at`, each argument
    /// on its own, but the first of several when it is a user. Brackets that
    /// nothing closes in their command hold the rest of the word, or the next
    /// word when nothing is left of it.
    pub fn brackets(
        &mut self,
        words: &[Word],
        at: (usize, usize),
        has_user: bool,
        walked: &mut Walked,
    ) -> usize {
        let (k, p) = at;
        if walked.is_some_and(|end| at <= end) {
            return p;
        }
        let close = closing_bracket(words, at);
        let (last, end) = close.unwrap_or_else(|| self.unclosed(words, at));
        let mut skips_user = has_user && first(&words[k].u, p, b',').is_some();
        for (m, w) in words.iter().enumerate().take(last + 1).skip(k) {
            let from = if m == k { p } else { 0 };
            let to = if m == last { end } else { w.len() };
            let is_whole_switch = from == 0 && w.is_plain_switch();
            for (from, to, by_comma) in arguments(w, from, to) {
                if skips_user {
                    skips_user = !by_comma;
                } else if !is_whole_switch {
                    self.argument_of(w, from, to);
                }
            }
        }
        // Only where they close, so that a cut line is read as the same line whole.
        if close.is_some() {
            *walked = close;
        }
        if close.is_some() && last == k {
            end
        } else {
            p
        }
    }

    fn argument_of(&mut self, w: &Word, from: usize, to: usize) {
        let mut to = to;
        while to > from && w.has_operator(to - 1) {
            to -= 1;
        }
        if to > from && !is_harmless(&w.u[from..to]) {
            self.hide_part(w, from, to);
        }
    }

    /// Where brackets end that nothing closes; past the cut of a line, at its
    /// end.
    fn unclosed(&self, words: &[Word], (k, p): (usize, usize)) -> (usize, usize) {
        let last = command_end(words, k) - 1;
        if self.is_last_of_cut(&words[last]) {
            return (last, words[last].len());
        }
        let m = if p < words[k].len() || last == k {
            k
        } else {
            k + 1
        };
        (m, words[m].len())
    }
}

/// The arguments of a word between `from` and `to`, and whether a comma ends
/// each.
fn arguments(w: &Word, from: usize, to: usize) -> Vec<(usize, usize, bool)> {
    let mut out = Vec::new();
    let mut start = from;
    for i in from..=to {
        let ends = i < to && !w.held(i) && one_of(&w.u, i, b"(),");
        if i == to || ends {
            out.push((start, i, ends && is(&w.u, i, b',')));
            start = i + 1;
        }
    }
    out
}

/// Where the bracket is that closes the one before `p` of word `k`, in the same
/// command.
fn closing_bracket(words: &[Word], (k, p): (usize, usize)) -> Option<(usize, usize)> {
    let mut open = 1_usize;
    for (m, w) in words.iter().enumerate().skip(k) {
        let from = if m == k { p } else { 0 };
        for i in from..w.len() {
            if w.held(i) {
                continue;
            }
            if is(&w.u, i, b'(') {
                open += 1;
            } else if is(&w.u, i, b')') {
                open -= 1;
                if open == 0 {
                    return Some((m, i));
                }
            }
        }
        if w.ends_command() {
            break;
        }
    }
    None
}
