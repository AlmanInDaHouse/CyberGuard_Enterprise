//! One pass of the rules over a line: every reading of it goes through the five
//! (SPEC-021 §Data contracts §1). Each rule is an `impl Pass` in a file of its
//! own.

use super::parts::{decode, launches, quoted_parts, Started};
use super::reading::split;
use super::shapes::{is_address, is_encoded_switch, is_harmless, is_plain_path, is_whole_path};
use super::units::{
    before, count, holds, is, is_backslash, is_blank, is_quote, skip, starts_at, MARK,
};
use super::words::{is_program_text, is_script, Place, Shell, Text, Word};

/// Times a part of the line is read again, one inside another.
const DEPTH: usize = 6;

pub(super) struct Pass<'a> {
    pub line: &'a [u16],
    /// The line has the source's 1024 units, so its last value may have lost
    /// its end.
    is_cut: bool,
    /// Where the last word of the line ends, its closing quotes apart.
    end: usize,
    /// What the rules found, in no order.
    pub spans: Vec<Place>,
    pub units_read: usize,
}

impl<'a> Pass<'a> {
    /// Read the whole line, and find what to hide in it.
    pub fn over(line: &'a [u16], is_cut: bool) -> Pass<'a> {
        let is_after = |x| is_blank(x) || is_quote(x) || is_backslash(x);
        let after = line.iter().rev().take_while(|&&x| is_after(x)).count();
        let mut pass = Pass {
            line,
            is_cut,
            end: line.len() - after,
            spans: Vec::new(),
            units_read: 0,
        };
        let places: Vec<Place> = (0..line.len())
            .map(|i| Place { from: i, to: i + 1 })
            .collect();
        let text = Text::new(line, &places, Shell::None);
        pass.private_keys(text);
        pass.read(text, 0);
        pass
    }

    // --- What the rules hide ---------------------------------------------------------------

    /// Hide characters `from` to `to` of a text. The quotes that the reading
    /// took away between them stay in the line, and what begins with a mark was
    /// hidden before: so the next pass reads the line in the same way and finds
    /// no more. A bracket that parts two commands has no place, and stays too.
    pub fn hide(&mut self, t: Text<'_>, from: usize, to: usize) {
        if starts_at(t.u, from, MARK) {
            return;
        }
        let mut to = to;
        if let Some(&stop) = t.stops.iter().find(|&&stop| stop >= from && stop < to) {
            let blanks = t.u[from..stop].iter().rev().take_while(|&&x| is_blank(x));
            to = stop - blanks.count();
        }
        let mut places = t.places.get(from..to).unwrap_or_default().iter().copied();
        let Some(mut span) = places.next() else {
            return;
        };
        for place in places {
            if place.from > span.to {
                self.push(span);
                span = place;
            } else {
                span.to = span.to.max(place.to);
            }
        }
        self.push(span);
    }

    fn push(&mut self, span: Place) {
        if span.from < span.to {
            self.spans.push(span);
        }
    }

    /// Hide a word from `from` to `to`, but for the quote that the text still
    /// has before it.
    pub fn hide_part(&mut self, w: &Word, from: usize, to: usize) {
        let quote = skip(&w.u, from, is_backslash);
        let is_quoted = quote + 1 < to && holds(&w.u, quote, is_quote);
        self.hide(w.text(), if is_quoted { quote + 1 } else { from }, to);
    }

    /// Hide the whole of word `m`, a secret's value.
    pub fn hide_word(&mut self, words: &[Word], m: usize) {
        let Some(w) = words.get(m) else {
            return;
        };
        let (from, to) = w.core();
        if to > from && !w.is_plain_switch() && w.redirection() == 0 {
            // -Password (Get-X y): what a script computes.
            let is_computed =
                w.shell == Shell::Pwsh && from == 0 && is(&w.u, 0, b'(') && !w.has_quotes;
            if !is_computed && !w.begins_call() && !is_harmless(&w.u[from..to]) {
                self.hide(w.text(), from, to);
            }
        }
    }

    /// The same, where its place alone tells that it is a secret: then a whole
    /// address stays.
    pub fn hide_word_by_place(&mut self, words: &[Word], m: usize) {
        if !words.get(m).is_some_and(is_whole_address) {
            self.hide_word(words, m);
        }
    }

    // --- Where the line was cut ------------------------------------------------------------

    /// The text, up to `to`, reaches the end of a line that may have been cut.
    pub fn is_cut_at(&self, t: Text<'_>, to: usize) -> bool {
        let last = t.places.get(before(to));
        self.is_cut && last.is_some_and(|place| place.reaches(self.line.len()))
    }

    /// The word is the last of such a line, but for quotes.
    pub fn is_last_of_cut(&self, w: &Word) -> bool {
        let last = w.places.last();
        self.is_cut && last.is_some_and(|place| place.reaches(self.end))
    }

    // --- The readings ----------------------------------------------------------------------

    /// Read a text as a line of its own. What follows a cmd's `/c` is no deeper
    /// than the cmd.
    fn read(&mut self, text: Text<'_>, depth: usize) {
        let mut next = Some(text);
        while let Some(mut text) = next {
            text.is_cut = self.is_cut_at(text, text.u.len());
            let reading = split(text);
            // A script that is read twice takes one of the depths, so that no unit is read more
            // often for it.
            let is_twice = depth < DEPTH && !reading.passed.is_empty();
            for passed in reading.passed.iter().filter(|_| is_twice) {
                let mut text = passed.text();
                text.is_cut = self.is_cut_at(text, text.u.len());
                self.read_words(&split(text).words, DEPTH);
            }
            self.read_words(&reading.words, depth + usize::from(is_twice));
            next = reading.script;
        }
    }

    fn read_words(&mut self, words: &[Word], depth: usize) {
        self.units_read += words.iter().map(|w| count(&w.u)).sum::<usize>();
        // The first word of a reading may be its program's own path.
        let own = usize::from(words.first().is_some_and(is_own_path));
        for w in &words[own..] {
            self.shapes(w.text());
            self.urls(w);
        }
        self.names(words, own);
        self.schemes(words, own);
        self.programs(words);
        self.names_apart(words);
        self.pipes(words);
        self.users(words);
        // What is deeper stays as it is, so that nobody hides a command by quoting it.
        if depth < DEPTH {
            self.read_parts(words, depth + 1);
        }
    }

    /// The parts that are lines of their own.
    fn read_parts(&mut self, words: &[Word], depth: usize) {
        let mut used = vec![false; words.len()];
        for launch in launches(words) {
            for k in launch.used {
                // What stands past a stop is no argument, and is read below.
                used[k] = words[k].stops.is_empty();
            }
            match launch.line {
                Started::Line(line) => self.read(line.text(), depth),
                Started::Words(line) => self.read_words(&line, depth),
            }
        }
        for (k, w) in words.iter().enumerate().filter(|(k, _)| !used[*k]) {
            let switch = words.get(before(k));
            let script = switch
                .filter(|switch| is_encoded_switch(&switch.u))
                .and_then(|_| decode(w));
            if let Some(script) = script {
                self.private_keys(script.text());
                self.read(script.text(), depth);
                continue;
            }
            // What is quoted inside a script is no script itself: an operator in it runs nothing.
            let shell = if is_script(words, k) {
                w.shell
            } else {
                Shell::None
            };
            for (from, to) in quoted_parts(words, k) {
                let mut text = w.text().part(from, to, shell);
                text.is_data |= is_program_text(words, k);
                self.read(text, depth);
            }
        }
    }
}

fn is_own_path(w: &Word) -> bool {
    w.is_path || is_whole_path(&w.u) || is_plain_path(&w.u)
}

/// Whether the word is a whole address, but for the operators that end its
/// command.
pub(super) fn is_whole_address(w: &Word) -> bool {
    let (from, to) = w.core();
    !w.is_open && to > from && is_address(&w.u[from..to])
}
