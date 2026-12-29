//! R1: the value after a secret's name (SPEC-021 §Data contracts §1): which name
//! of a line is a secret's, and where its value stands. `values` finds where it
//! ends.

use super::names::{
    is_asking, is_bare, is_key, is_verb, plain, secret_kind, tail_of, takes_user, Kind,
};
use super::parts::is_bracket;
use super::parts::quoted_parts;
use super::pass::{is_whole_address, Pass};
use super::shapes::{is_harmless, is_key_place, is_path, switch_name};
use super::units::{
    before, every, first, holds, is, is_any_blank, is_backslash, is_blank, is_dash, is_letter,
    is_name_character, is_operator, is_quote, is_slash, is_wide_blank, one_of, part, skip,
    starts_at, value_lines_end, within, MARK,
};
use super::values::{is_scheme, OpenQuotes, Value, Walked};
use super::words::{
    arguments_stop, is_script, is_value_below, next_word, previous_word, Place, Word,
};

/// A `=` or a `:` that stands alone as a word, and what counts as one.
const SIGNS: &[&str] = &["=", ":", ":=", "=>", "==", "+=", "??="];

/// Whether the word is one of [`SIGNS`].
pub(super) fn is_sign(w: &Word) -> bool {
    SIGNS.contains(&w.lower().as_str())
}

// --- A name ----------------------------------------------------------------------------------

/// A secret's name in word `k`.
struct Name<'w> {
    words: &'w [Word],
    k: usize,
    w: &'w Word,
    /// Where it starts, with its dashes and without them, and where it ends.
    from: usize,
    letters: usize,
    to: usize,
    kind: Kind,
    /// It is a whole switch, or the one that a `=` gives:
    /// `REDIS_ARGS=--requirepass X`.
    is_switch: bool,
    quotes: &'w OpenQuotes,
}

/// What stands between a name and its sign.
struct Gap {
    /// Where the sign would stand.
    end: usize,
    has_quote: bool,
    has_wide_blank: bool,
}

impl Name<'_> {
    fn u(&self) -> &[u16] {
        &self.w.u
    }

    /// The name, without the dashes of its switch.
    fn run(&self) -> &[u16] {
        part(self.u(), self.letters, self.to)
    }

    /// The name begins its word, or stands after a quote, a `:` or a `/` in it:
    /// `//registry.example/:_authToken`.
    fn is_alone(&self) -> bool {
        let (u, from) = (self.u(), self.from);
        let after = holds(u, before(from), is_quote) || is(u, before(from), b':');
        let after_slash = from > 1 && is(u, before(from), b'/');
        self.letters == from && (from == 0 || after || after_slash)
    }

    /// The name stands behind a blank in quotes, or in a script: what is quoted
    /// is read again, and the name in it.
    fn is_read_again(&self) -> bool {
        let (w, u) = (self.w, self.u());
        if !w.held(self.from) || quoted_parts(self.words, self.k).is_empty() {
            return false;
        }
        let is_semicolon = |i: usize| is(u, before(i), b';');
        let mut at = self.from;
        while w.held(before(at)) && !holds(u, before(at), is_blank) && !is_semicolon(at) {
            at -= 1;
        }
        while w.held(before(at)) && holds(u, before(at), is_blank) {
            at -= 1;
        }
        (w.held(before(at)) && !is_semicolon(at)) || is_script(self.words, self.k)
    }

    /// Between the name and its sign: quotes, backslashes, `]`, `)`, `}` and
    /// blanks; and the first characters of `+=` and `??=`.
    fn gap(&self) -> Gap {
        let (w, u) = (self.w, self.u());
        let is_between =
            |i| one_of(u, i, b"\\])}") || holds(u, i, is_quote) || holds(u, i, is_any_blank);
        let mut end = self.to;
        while is_between(end) {
            end += 1;
        }
        let between = part(u, self.to, end);
        let closes = w.held(before(self.to)) && !w.held(self.to);
        while one_of(u, end, b"+?") && one_of(u, end + 1, b"=?") {
            end += 1;
        }
        Gap {
            end,
            has_quote: closes || !every(between, |x| !is_quote(x)),
            has_wide_blank: !every(between, |x| !is_wide_blank(x)),
        }
    }

    /// Whether the name is a variable's of PowerShell: `$name`, `${name}`,
    /// `$env:name`, `$x.name`.
    fn is_variable(&self) -> bool {
        let u = self.u();
        let mut at = self.from;
        if is(u, before(at), b':') {
            at -= 1;
            while at > 0 && holds(u, before(at), is_letter) {
                at -= 1;
            }
        }
        if is(u, before(at), b'{') {
            at -= 1;
        }
        is(u, before(at), b'$')
    }

    /// The value of this name, by the character before it and the sign after
    /// it.
    fn value(&self, sign: usize, is_told_by_query: bool) -> Value<'_> {
        Value {
            w: self.w,
            quotes: self.quotes,
            name: self.from,
            sign,
            in_query: is_told_by_query && one_of(self.u(), before(self.from), b"?&"),
        }
    }
}

/// Whether the `=` or `:` at `i` gives a value: not the `:` of `::` or `://`.
fn is_sign_at(u: &[u16], i: usize) -> bool {
    is(u, i, b'=') || (is(u, i, b':') && !is(u, i + 1, b':') && !starts_at(u, i + 1, "//"))
}

/// A word after which any secret's name takes the next one: `npm config set
/// _auth X`.
fn is_setter(w: &Word) -> bool {
    matches!(w.lower().as_str(), "set" | "sv" | "set-variable")
}

impl Pass<'_> {
    /// The secret's names of a reading and their values, from word `own` on.
    pub fn names(&mut self, words: &[Word], own: usize) {
        // Inside brackets that another name opened, all is hidden already.
        let mut walked = None;
        for (k, w) in words.iter().enumerate().skip(own) {
            let mut open = None;
            let mut i = 0;
            while i < w.len() {
                if starts_at(&w.u, i, MARK) {
                    i += MARK.len();
                    continue;
                }
                let to = skip(&w.u, i, is_name_character);
                let kind = if to > i {
                    secret_kind(&w.u[i..to])
                } else {
                    None
                };
                let Some(kind) = kind else {
                    i = to.max(i + 1);
                    continue;
                };
                let after_sign = is(&w.u, before(i), b'=') && !w.held(before(i));
                let starts = i == 0 || after_sign;
                let dashes = if starts {
                    skip(&w.u[..to], i, is_dash) - i
                } else {
                    0
                };
                let name = Name {
                    words,
                    k,
                    w,
                    from: i,
                    letters: i + dashes,
                    to,
                    kind,
                    is_switch: matches!(dashes, 1 | 2) || (i == 1 && is(&w.u, 0, b'/')),
                    quotes: open.get_or_insert_with(|| OpenQuotes::of(&w.u)),
                };
                i = self.value_of(&name, &mut walked).max(to);
            }
        }
    }

    /// Hide the value of a name. Returns where to go on in the word.
    fn value_of(&mut self, name: &Name<'_>, walked: &mut Walked) -> usize {
        let (w, u) = (name.w, name.u());
        let gap = name.gap();
        let end = gap.end;
        let is_url_user = is(u, end, b':') && starts_at(u, name.from.wrapping_sub(3), "://");
        if name.is_read_again() || is_url_user {
            return name.to;
        }
        if is_sign_at(u, end) {
            return self.after_sign(name, end);
        }
        if gap.has_wide_blank && name.is_switch {
            return self.value(&name.value(name.to, false), end);
        }
        if end == name.to && is(u, end, b'>') && is(u, before(name.from), b'<') {
            // <password>X</password>
            let to = value_lines_end(u, end);
            let close = first(&u[..to], end, b'<').unwrap_or(to);
            self.hide(w.text(), end + 1, close);
            return close;
        }
        if name.kind != Kind::Sign {
            let mut brackets =
                |at, has_user| self.brackets(name.words, (name.k, at), has_user, walked);
            if starts_at(u, end, "::new(") && !w.held(end) {
                return brackets(end + "::new(".len(), true);
            }
            if is(u, name.to, b'(') && !w.held(name.to) {
                return brackets(name.to + 1, takes_user(&plain(name.run())));
            }
            if gap.has_quote && is(u, end, b',') {
                return self.after_comma(name, end);
            }
        }
        if end >= u.len() {
            self.in_next_word(name, walked);
        }
        name.to
    }

    /// The value after the `=` or `:` at `sign`.
    fn after_sign(&mut self, name: &Name<'_>, sign: usize) -> usize {
        let (w, u, words, k) = (name.w, name.u(), name.words, name.k);
        let is_equal = is(u, sign, b'=');
        let mut p = sign + 1;
        while one_of(u, p, b"=>") || (is_equal && is(u, p, b':')) {
            p += 1;
        }
        p = skip(u, p, is_any_blank);
        if p > value_lines_end(u, sign) {
            return p;
        }
        if p >= u.len() {
            // `password= X`, but not `"password=" X`, whose value is empty.
            if !(w.held(before(u.len())) && w.is_closed) {
                self.assigned(words, next_word(words, k), name.kind, name.is_variable());
            }
            return u.len();
        }
        if name.kind == Kind::Header {
            return self.header(&name.value(sign, false), p, words, k + 1);
        }
        if name.kind == Kind::Sign && is_key_place(part(u, p, w.core().1)) {
            return p;
        }
        // docker run -v c:\secrets:/run/secrets: the name is a path's, and another path follows.
        let in_path = name.from > 1 && holds(u, before(name.from), is_slash);
        let before_path = is(u, p, b'/') || is_path(&u[p..]);
        if !is_equal && sign == name.to && in_path && before_path {
            return p;
        }
        // {"auth":{"password":"X"}}: an object is no value.
        let quote = p + 1 + usize::from(is(u, p + 1, b'\\'));
        let is_quoted = holds(u, quote, is_quote) || (w.held(p + 1) && !w.held(p));
        if is(u, p, b'{') && is_quoted {
            return p + 1;
        }
        if name.is_variable() {
            match literal_from(words, k, p) {
                Some(at) => p = at,
                None => return sign + 1,
            }
        }
        let end = self.value(&name.value(sign, true), p);
        let is_set = previous_word(words, k).is_some_and(|x| x.lower() == "set");
        if end >= u.len() && is_set {
            self.rest_of_set(words, k, p);
        }
        end
    }

    /// `'DB_PASSWORD','X'`, from the comma on.
    fn after_comma(&mut self, name: &Name<'_>, comma: usize) -> usize {
        let (w, u) = (name.w, name.u());
        let p = skip(u, comma + 1, is_blank);
        if p >= u.len() {
            self.word_of(name.words, next_word(name.words, name.k), name.kind);
        } else if holds(u, p, is_quote) || is(u, p, b'\\') {
            if name.kind == Kind::Header {
                return self.header(&name.value(comma, false), p, name.words, name.k + 1);
            }
            return self.value(&name.value(comma, false), p);
        } else if w.held(comma + 1) && !w.held(comma) {
            let end = w.held_end(comma + 1);
            self.hide(w.text(), comma + 1, end);
            return end;
        }
        comma
    }

    /// The name ends its word: the value may stand in the words after it.
    fn in_next_word(&mut self, name: &Name<'_>, walked: &mut Walked) {
        let (words, k, kind) = (name.words, name.k, name.kind);
        let goes_on = !name.w.is_last() || is_value_below(words, k);
        let Some(next) = words.get(k + 1).filter(|_| goes_on) else {
            return;
        };
        let is_sign_name = kind == Kind::Sign;
        if name.gap().has_quote && !is_sign_name && is(&next.u, 0, b',') && !next.held(0) {
            // ('API_TOKEN' , 'X')
            if next.len() > 1 {
                let quotes = OpenQuotes::of(&next.u);
                self.value(&Value::alone(next, &quotes, 1), 1);
            } else {
                self.word_of(words, next_word(words, k + 1), kind);
            }
            return;
        }
        if !next.has_quotes && is_sign(next) {
            let value = next_word(words, k + 1);
            let is_place = words.get(value).is_some_and(|w| is_key_place(&w.u));
            if !(is_sign_name && is_place) {
                self.assigned(words, value, kind, name.is_variable());
            }
            return;
        }
        if is(&next.u, 0, b'=') && !next.held(0) {
            let is_place = is_sign_name && is_key_place(&next.u[1..]);
            let p = if name.is_variable() {
                literal_from(words, k + 1, 1)
            } else {
                Some(1)
            };
            if let Some(p) = p.filter(|_| !is_place) {
                let quotes = OpenQuotes::of(&next.u);
                self.value(&Value::alone(next, &quotes, 1), p);
            }
            return;
        }
        let run = name.run();
        if !is_sign_name && is(&next.u, 0, b'(') && !next.held(0) && !name.is_switch {
            self.brackets(words, (k + 1, 1), takes_user(&plain(run)), walked);
            return;
        }
        if is_asking(run) {
            return;
        }
        // npm config set _auth X: after the word set, whatever the name. change_password bob X: a
        // command that sets a secret takes all but the first of the words after it.
        let is_set = previous_word(words, k).is_some_and(is_setter);
        let is_command = kind == Kind::Name && is_verb(run);
        if name.from == 0 && !name.is_switch && (is_set || is_command) {
            self.words_after(name, usize::from(!is_set));
            return;
        }
        if is_sign_name {
            // --key X, which is no file and no secret's name.
            let is_value = !is_key_place(&next.u) && secret_kind(&next.u).is_none();
            if name.is_switch && is_key(&plain(run)) && is_value {
                self.hide_word(words, k + 1);
            }
            return;
        }
        if name.is_switch {
            // -Credential takes a user.
            if plain(run) != "credential" {
                self.word_of(words, k + 1, kind);
            }
        } else if kind == Kind::Name && k > 0 && name.is_alone() && is_bare(run) {
            // findstr password C:\a\*.config: without a dash, its place alone tells the value. Not
            // after the first word: "Password Operators" is a group.
            self.hide_word_by_place(words, k + 1);
        }
    }

    /// The plain words after a name, up to a switch: all but the first `kept`,
    /// or all when there are no more. A lone one stays when a later switch
    /// names a secret: `set-password root --password=X`.
    fn words_after(&mut self, name: &Name<'_>, kept: usize) {
        let words = name.words;
        let stop = arguments_stop(words, name.k);
        let mut plain_words = Vec::new();
        let mut is_named = false;
        let mut after_switch = false;
        let mut m = name.k + 1;
        while let Some(w) = words[..stop].get(m) {
            if w.is_plain_switch() {
                after_switch = true;
                is_named |= tail_of(&plain(switch_name(&w.u))).is_some();
            }
            m += 1;
            if after_switch {
                continue;
            }
            let redirected = w.redirection();
            if redirected > 0 {
                m += redirected - 1;
            } else if !is_punctuation(w) && !is_harmless(&w.u) {
                plain_words.push(m - 1);
            }
            if words.get(m - 1).is_some_and(Word::ends_rule) {
                break;
            }
        }
        if m > name.k + 1 && is_value_below(words, m - 1) {
            // SET PASSWORD FOR bob =, and the text in the next line.
            plain_words.push(m);
        }
        if plain_words.len() <= kept && is_named {
            return;
        }
        let from = if plain_words.len() > kept { kept } else { 0 };
        for &m in &plain_words[from..] {
            if !is_whole_address(&words[m]) {
                self.word_of(words, m, name.kind);
            }
        }
    }

    /// What `name = ` gives, in word `m`.
    fn assigned(&mut self, words: &[Word], mut m: usize, kind: Kind, is_variable: bool) {
        // $password = ( 'X' )
        while words.get(m).is_some_and(|w| is_bracket(w, b'(')) {
            m = next_word(words, m);
        }
        let from = if is_variable {
            literal_from(words, m, 0)
        } else {
            Some(0)
        };
        match (words.get(m), from) {
            (Some(_), Some(0)) => self.word_of(words, m, kind),
            (Some(w), Some(p)) => {
                let quotes = OpenQuotes::of(&w.u);
                self.value(&Value::alone(w, &quotes, p), p);
            }
            _ => {}
        }
    }

    /// The whole of word `m`, or for a header what stands in it after a scheme:
    /// the word after it, when nothing does.
    fn word_of(&mut self, words: &[Word], m: usize, kind: Kind) {
        let Some(w) = words.get(m).filter(|_| kind == Kind::Header) else {
            return self.hide_word(words, m);
        };
        let (from, to) = w.core();
        let blank = skip(&w.u[..to], from, |x| !is_blank(x));
        if !is_scheme(part(&w.u, from, blank)) || w.redirection() > 0 {
            return self.hide_word(words, m);
        }
        let value = skip(&w.u[..to], blank, is_blank);
        if value < to {
            self.hide(w.text(), value, to);
        } else if !w.is_last() {
            self.hide_word(words, m + 1);
        }
    }

    /// cmd's `set NAME=a value`, which runs to the end of the command.
    fn rest_of_set(&mut self, words: &[Word], k: usize, p: usize) {
        // Nothing of a word is one when PowerShell ends the command where it begins.
        let is_value = |w: &Word| w.stop(0, w.core().1) > 0 && !w.is_plain_switch();
        let mut last = k;
        while !words[last].is_last() && words.get(last + 1).is_some_and(is_value) {
            last += 1;
        }
        let end = words[last].stop(0, words[last].core().1);
        let places = (words[k].places.get(p), words[last].places.get(before(end)));
        let (Some(first), Some(end)) = places else {
            return;
        };
        let (from, to) = (first.from, end.to);
        if last == k || starts_at(self.line, from, MARK) {
            return;
        }
        // One mark for all of them, or one for each where quotes stand between.
        if from < to && every(part(self.line, from, to), |x| !is_quote(x)) {
            self.spans.push(Place { from, to });
            return;
        }
        for w in &words[k + 1..=last] {
            let (from, to) = w.core();
            self.hide(w.text(), from, to);
        }
    }
}

/// An operator or a bracket alone is no word of its command:
/// `add-authtoken X & second.exe` and `{ add-authtoken X }`.
fn is_punctuation(w: &Word) -> bool {
    let (from, to) = w.core();
    every(part(&w.u, from, to), |x| within(x, b"(){}[],"))
}

/// Where the text starts that a variable is given at `p` of word `m`: past
/// brackets and types, at a quote or at a word that stands alone. `None` for
/// what a script computes: `(irm …)`, `[X]::Y()`, `irm …`.
fn literal_from(words: &[Word], m: usize, p: usize) -> Option<usize> {
    let w = words.get(m)?;
    let u = &w.u[..];
    let mut i = p;
    while i < u.len() && !w.held(i) {
        let type_end = if is(u, i, b'[') {
            first(u, i, b']')
        } else {
            None
        };
        if one_of(u, i, b"(@&") || holds(u, i, is_blank) {
            i += 1;
        } else if starts_at(u, i, "$(") {
            i += 2;
        } else if let Some(end) = type_end {
            i = end + 1;
        } else {
            break;
        }
    }
    if i >= u.len() {
        return (w.has_quotes && i == p).then_some(i);
    }
    if w.held(i) || holds(u, skip(u, i, is_backslash), is_quote) {
        return Some(i);
    }
    // A word with others after it is a command.
    let next = words.get(m + 1);
    let is_command = !w.ends_command()
        && next.is_some_and(|x| x.command == w.command && !holds(&x.u, 0, is_operator))
        && !w.has_mark();
    (i == p && !is_command).then_some(p)
}
