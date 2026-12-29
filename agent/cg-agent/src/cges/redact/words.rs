//! What a line is made of once it is read: texts, words, the program that a word
//! names, and commands (SPEC-021 §Data contracts §1, *How the line is read*, 1
//! and 3). `reading` makes the words.
//!
//! Nothing here derives `Debug`: a word holds the line.

use super::breaks::{Break, Sign};
use super::shapes::{is_address, is_redirected, is_script_switch, redirection, switch_end};
use super::units::{
    ascii, before, every, find, holds, is, is_backslash, is_blank, is_letter, is_name_character,
    is_operator, is_pair, is_quote, is_slash, lower, one_of, part, skip, within, MARK,
};

/// The shell that reads a text.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Shell {
    /// None that is known: the program gets the text as it is.
    None,
    Cmd,
    Pwsh,
    /// bash and its kin, and what `ssh`, `plink` and `wsl` pass on.
    Sh,
}

/// Where a character of a reading stands in the line as delivered.
#[derive(Clone, Copy)]
pub(super) struct Place {
    pub from: usize,
    pub to: usize,
}

impl Place {
    /// Whether the character ends at `end` of the line or past it. One that
    /// nothing hides has no width.
    pub fn reaches(self, end: usize) -> bool {
        self.to.max(self.from + 1) >= end
    }
}

/// What a shell's own reading of its script says of a unit.
pub(super) type Known = (Sign, Break);

/// A text to read: its units, the place of each, and whose script it is.
#[derive(Clone, Copy)]
pub(super) struct Text<'a> {
    pub u: &'a [u16],
    pub places: &'a [Place],
    pub shell: Shell,
    /// It stood in quotes and is no shell's script: SQL, JSON, a program of
    /// Python.
    pub is_data: bool,
    /// What PowerShell says of each unit, when the text is a part of a script that
    /// was read whole ([`Word::known`]).
    pub known: &'a [Known],
    /// It reaches the end of a line that may have been cut.
    pub is_cut: bool,
    /// Where a command ends in it that the quotes around it do not keep
    /// ([`Word::stops`]): nothing is hidden past one.
    pub stops: &'a [usize],
}

impl<'a> Text<'a> {
    pub fn new(u: &'a [u16], places: &'a [Place], shell: Shell) -> Text<'a> {
        Text {
            u,
            places,
            shell,
            is_data: false,
            known: &[],
            is_cut: false,
            stops: &[],
        }
    }

    pub fn part(self, from: usize, to: usize, shell: Shell) -> Text<'a> {
        let to = to.min(self.u.len());
        let u = self.u.get(from..to).unwrap_or_default();
        let places = self.places.get(from..to).unwrap_or_default();
        let known = if shell == Shell::Pwsh {
            self.known.get(from..to).unwrap_or_default()
        } else {
            &[]
        };
        Text {
            is_data: shell == Shell::None,
            known,
            ..Text::new(u, places, shell)
        }
    }
}

/// A word, without the quotes and the backslashes that the reading takes away.
#[derive(Clone)]
pub(super) struct Word {
    pub u: Vec<u16>,
    pub places: Vec<Place>,
    /// Whether quotes hold each unit. [`Word::held`] reads it.
    pub quoted: Vec<bool>,
    pub has_quotes: bool,
    /// Its last character is the quote that closes it.
    pub is_closed: bool,
    /// A quote that nothing closes runs to its end.
    pub is_open: bool,
    /// It begins with a text in quotes, but for `(` and `@`.
    pub is_item: bool,
    /// A comma stands between two texts in quotes: `'a','b'`.
    pub is_list: bool,
    /// The program's path, with blanks and without quotes.
    pub is_path: bool,
    /// Where it is in quotes, it is a script of `shell`.
    pub is_script: bool,
    pub shell: Shell,
    /// The number of its command, and that of the words after it: they differ
    /// when the word ends its command. After a line break no word has the
    /// second, since what an operator ends may go on in the same word.
    pub command: usize,
    pub next_command: usize,
    /// No shell reads the text it is of ([`Text::is_data`]).
    pub is_data: bool,
    pub brackets: Brackets,
    /// Where PowerShell ends a command in the word: at an operator, a line break
    /// or a bracket in quotes that its command line takes away. The word stays
    /// whole, since what it holds in quotes is read again.
    pub stops: Vec<usize>,
    /// PowerShell ends a command in it, or a secret with that sign goes on.
    pub may_end: bool,
    /// It is of a script that PowerShell's command line holds, and this is what
    /// PowerShell says of each of its units.
    pub is_passed: bool,
    pub known: Vec<Known>,
    /// The program that it names, if it is one.
    pub program: String,
}

/// How many brackets of PowerShell are open around a word. The command that
/// begins inside one ends where it closes.
#[derive(Clone, Copy, Default)]
pub(super) struct Brackets {
    /// Before the word.
    pub before: usize,
    /// Where the name of its program begins, after the last one that opens.
    pub at_name: usize,
    /// The fewest from there on, and in the whole word.
    pub after_name: usize,
    pub fewest: usize,
}

impl Brackets {
    /// The same number all along the word.
    pub fn level(open: usize) -> Brackets {
        Brackets {
            before: open,
            at_name: open,
            after_name: open,
            fewest: open,
        }
    }
}

impl Word {
    pub fn new(command: usize, shell: Shell, is_script: bool) -> Word {
        Word {
            u: Vec::new(),
            places: Vec::new(),
            quoted: Vec::new(),
            has_quotes: false,
            is_closed: false,
            is_open: false,
            is_item: false,
            is_list: false,
            is_path: false,
            is_script,
            shell,
            command,
            next_command: command,
            is_data: false,
            brackets: Brackets::default(),
            stops: Vec::new(),
            may_end: false,
            is_passed: false,
            known: Vec::new(),
            program: String::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.u.len()
    }

    /// Whether quotes hold the unit at `i`.
    pub fn held(&self, i: usize) -> bool {
        self.quoted.get(i) == Some(&true)
    }

    /// Where the quotes end that hold the unit at `i`.
    pub fn held_end(&self, i: usize) -> usize {
        let rest = self.quoted.get(i..).unwrap_or_default();
        i + rest.iter().take_while(|&&held| held).count()
    }

    /// Whether an operator stands at `i` outside quotes.
    pub fn has_operator(&self, i: usize) -> bool {
        holds(&self.u, i, is_operator) && !self.held(i)
    }

    pub fn ends_command(&self) -> bool {
        self.next_command != self.command
    }

    /// No word after it is of its command: an operator or a line break ends that,
    /// or the bracket closes in which it began.
    pub fn is_last(&self) -> bool {
        self.ends_command() || self.closes()
    }

    /// It closes a bracket that an earlier word opened, and ends with it.
    pub fn closes(&self) -> bool {
        self.brackets.fewest < self.brackets.before
    }

    pub fn text(&self) -> Text<'_> {
        Text {
            stops: &self.stops,
            known: &self.known,
            ..Text::new(&self.u, &self.places, self.shell)
        }
    }

    /// Nothing hides the character at `i`: its place has no width.
    pub fn leave_out(&mut self, i: usize) {
        if let Some(place) = self.places.get_mut(i) {
            place.to = place.from;
        }
    }

    fn is_left_out(&self, i: usize) -> bool {
        self.places.get(i).is_some_and(|x| x.from == x.to)
    }

    /// The first place from `from` on at which PowerShell ends a command in
    /// quotes, or `to`.
    pub fn stop(&self, from: usize, to: usize) -> usize {
        let stop = self.stops.iter().find(|&&stop| stop >= from);
        stop.map_or(to, |&stop| stop.min(to))
    }

    /// `(name` or `$(name` in PowerShell, with words after it in the brackets: a
    /// command that gives a value, whose name is no secret.
    pub fn begins_call(&self) -> bool {
        let open = skip(&self.u, 0, |x| within(x, b"$@&("));
        let is_open = self.brackets.at_name > self.brackets.before
            && self.brackets.after_name == self.brackets.at_name;
        self.shell == Shell::Pwsh
            && !self.has_quotes
            && is_open
            && is(&self.u, before(open), b'(')
            && holds(&self.u, open, is_letter)
            && every(&self.u[open..], |x| {
                is_name_character(x) || within(x, b":/\\")
            })
    }

    pub fn has_mark(&self) -> bool {
        find(&self.u, 0, MARK).is_some()
    }

    pub fn has_blank(&self) -> bool {
        !every(&self.u, |x| !is_blank(x))
    }

    /// The word in small letters.
    pub fn lower(&self) -> String {
        lower(&self.u)
    }

    /// Whether the word is a switch, but for the brackets of a script that
    /// close after it: `-Force))`.
    pub fn is_plain_switch(&self) -> bool {
        self.plain_switch_end() > 0
    }

    pub fn plain_switch_end(&self) -> usize {
        let mut to = self.len();
        while to > 0 && one_of(&self.u, to - 1, b")}],;\"'") {
            to -= 1;
        }
        if self.held(0) {
            0
        } else {
            switch_end(&self.u[..to])
        }
    }

    /// The words that a redirection takes, or 0.
    pub fn redirection(&self) -> usize {
        if self.held(0) {
            0
        } else {
            redirection(&self.u)
        }
    }

    /// Where the first operator outside quotes stands, but for the `&` of
    /// `2>&1` and those of an address.
    pub fn operator(&self) -> Option<usize> {
        if is_address(&self.u) {
            return None;
        }
        (0..self.len()).find(|&i| self.has_operator(i) && !is_redirected(&self.u, i))
    }

    /// A rule that hides words by their position ends after this one: past an
    /// operator, or a mark that may stand for one.
    pub fn ends_rule(&self) -> bool {
        self.operator().is_some() || self.has_mark() || self.may_end
    }

    /// Characters `from` to `to` as a word of their own; one with a blank
    /// counts as quoted.
    pub fn plain_part(&self, from: usize, to: usize) -> Word {
        let text = self.text().part(from, to, self.shell);
        let has_blank = !every(text.u, |x| !is_blank(x));
        let mut word = Word {
            u: text.u.to_vec(),
            places: text.places.to_vec(),
            quoted: vec![has_blank; text.u.len()],
            has_quotes: has_blank,
            is_closed: has_blank,
            stops: self.stops_from(from),
            ..Word::new(0, self.shell, false)
        };
        word.program = program_of(&word);
        word
    }

    /// The word from `from` on, its quotes as they were.
    pub fn tail(&self, from: usize) -> Word {
        let from = from.min(self.len());
        let mut word = Word {
            u: self.u[from..].to_vec(),
            places: self.places[from..].to_vec(),
            quoted: self.quoted[from..].to_vec(),
            stops: self.stops_from(from),
            known: self.known.get(from..).unwrap_or_default().to_vec(),
            ..self.clone()
        };
        word.is_item = word.begins_quoted();
        word
    }

    fn stops_from(&self, from: usize) -> Vec<usize> {
        let stops = self.stops.iter();
        stops.filter_map(|stop| stop.checked_sub(from)).collect()
    }

    pub fn begins_quoted(&self) -> bool {
        let start = (0..self.len()).find(|&i| self.held(i) || !one_of(&self.u, i, b"(@"));
        start.is_some_and(|i| self.held(i))
    }

    /// The word without the operators that end its command, without what
    /// closes a script around a quoted word, and without the quotes that the
    /// text still has at either end: from where to where.
    pub fn core(&self) -> (usize, usize) {
        let u = &self.u[..];
        let to = self.core_end();
        // What stands before a quoted word: ( @ $ N.
        let mut from = 0;
        while from < to && !self.held(from) && one_of(u, from, b"(@$N") {
            from += 1;
        }
        if from >= to || (!self.held(from) && !holds(u, from, is_quote)) {
            from = 0;
        }
        // \"X\", or one quote of a pair whose words were split.
        let quote = skip(part(u, 0, to), from, is_backslash);
        if quote + 1 < to && holds(u, quote, is_quote) {
            from = quote + 1;
        }
        let mut to = to;
        if to > from + 1 && holds(u, to - 1, is_quote) && !self.closes_inside(from, to - 1) {
            to -= 1;
            while to > from + 1 && is(u, to - 1, b'\\') {
                to -= 1;
            }
        }
        (from, to)
    }

    /// Whether the quote at `i` closes one that stands in the middle of a word of
    /// PowerShell, as in `a'b'`. The two go together.
    fn closes_inside(&self, from: usize, i: usize) -> bool {
        let is_same = |&&x: &&u16| is_pair(x, self.u[i]);
        let before = self.u[from..i].iter().filter(is_same).count();
        self.shell == Shell::Pwsh && from == 0 && before % 2 == 1
    }

    fn core_end(&self) -> usize {
        let u = &self.u[..];
        let mut to = u.len();
        for i in 0..u.len().saturating_sub(1) {
            if self.has_double_operator(i) {
                to = i;
                break;
            }
            // X" https://…": a quote that opens on a blank closed another one, as cmd reads it.
            if !self.held(i) && self.held(i + 1) && holds(u, i + 1, is_blank) {
                to = i + 1;
                break;
            }
        }
        while to > 0 && self.has_operator(to - 1) {
            to -= 1;
        }
        // What parts two commands is no part of the word: \"X\"}.
        while to > 0 && one_of(u, to - 1, b")}") && self.is_left_out(to - 1) {
            to -= 1;
        }
        while self.has_quotes && to > 0 && !self.held(to - 1) && one_of(u, to - 1, b")}],") {
            to -= 1;
        }
        to
    }

    /// Whether `&&` or `||` begins at `i`, outside quotes.
    pub fn has_double_operator(&self, i: usize) -> bool {
        one_of(&self.u, i, b"&|")
            && self.u.get(i) == self.u.get(i + 1)
            && !self.held(i)
            && !self.held(i + 1)
    }
}

// --- Programs ------------------------------------------------------------------------------

/// The program that a word names: its last path segment, after its last
/// operator, `(` or `{` and after the `=` of `$x=`, without quotes, closing
/// brackets and `.exe`, `.com`, `.cmd` or `.bat`.
pub(super) fn program_of(w: &Word) -> String {
    let u = &w.u[..];
    let sign = if one_of(u, 0, b"$[") {
        (0..u.len()).find(|&i| is(u, i, b'=') && !w.held(i))
    } else {
        None
    };
    let mut from = 0;
    for (i, &x) in u.iter().enumerate() {
        let begins = is_operator(x) || matches!(ascii(x), b'(' | b'{') || sign == Some(i);
        let is_around = i == from && (is_quote(x) || within(x, b"(&{@$"));
        if (begins && !w.held(i)) || is_around {
            from = i + 1;
        }
    }
    let mut to = u.len();
    while to > from && (holds(u, to - 1, is_quote) || one_of(u, to - 1, b"),;")) {
        to -= 1;
    }
    let slash = (from..to).rev().find(|&i| holds(u, i, is_slash));
    let name = lower(part(u, slash.map_or(from, |i| i + 1), to));
    let mut name = name.as_str();
    for ending in [".exe", ".com", ".cmd", ".bat"] {
        name = name.strip_suffix(ending).unwrap_or(name);
    }
    name.to_string()
}

// --- Commands and their words --------------------------------------------------------------

/// Where the command that starts at word `a` ends. An operator at the end of a
/// word ends it there; what a word holds after one begins the next.
pub(super) fn command_end(words: &[Word], a: usize) -> usize {
    let goes_on = |pair: &[Word]| {
        let last = pair[0].len().wrapping_sub(1);
        pair[1].command == pair[0].next_command && !pair[0].has_operator(last)
    };
    let rest = words.get(a..).unwrap_or_default();
    a + 1 + rest.windows(2).take_while(|pair| goes_on(pair)).count()
}

/// The word after word `k`, or none when the line breaks between them. In a
/// text that no shell reads a line break ends no command, so a word in quotes,
/// or a sign alone, is still the next one: it is no second command.
pub(super) fn next_word(words: &[Word], k: usize) -> usize {
    let is_same = |next: &Word| next.command == words[k].next_command && !words[k].closes();
    let goes_on = |next: &Word| is_same(next) || is_value_below(words, k);
    if words.get(k + 1).is_some_and(goes_on) {
        k + 1
    } else {
        words.len()
    }
}

/// Whether a line break stands after word `k` of a text that no shell reads,
/// and a word in quotes, or a sign alone, after it.
pub(super) fn is_value_below(words: &[Word], k: usize) -> bool {
    let is_value = |w: &Word| w.is_item || (w.len() == 1 && one_of(&w.u, 0, b"=:"));
    let is_below = |w: &Word| w.is_data && is_value(w) && w.command > words[k].next_command;
    words.get(k + 1).is_some_and(is_below)
}

/// The word before word `k` in its command.
pub(super) fn previous_word(words: &[Word], k: usize) -> Option<&Word> {
    words.get(before(k)).filter(|w| !w.is_last())
}

/// Where the words end that follow word `k` in its command: with it, or with
/// the bracket that closes the ones in which the command began.
pub(super) fn arguments_stop(words: &[Word], k: usize) -> usize {
    let Brackets {
        at_name,
        after_name,
        ..
    } = words[k].brackets;
    let mut stop = k + 1;
    let mut fewest = after_name;
    while let Some(next) = words.get(stop) {
        if fewest < at_name || next.command != words[k].next_command {
            break;
        }
        fewest = next.brackets.fewest;
        stop += 1;
    }
    stop
}

/// Whether word `k` is what `python -c` or `psql -c` runs, whose switch is as
/// a shell's.
pub(super) fn is_program_text(words: &[Word], k: usize) -> bool {
    let runs = |w: &Word| w.program.starts_with("py") || w.program == "psql";
    let before = words[..k].iter().rev();
    let mut same = before.take_while(|w| w.command == words[k].command && !w.ends_command());
    same.any(runs)
}

/// Whether word `k` is a shell's script: after cmd's `/c`, a `-c` or a
/// `-Command`, or right after PowerShell.
pub(super) fn is_script(words: &[Word], k: usize) -> bool {
    let w = &words[k];
    let after_switch = || {
        let switch = words.get(before(k));
        switch.is_some_and(|x| is_script_switch(&x.u))
    };
    w.is_script || (w.shell != Shell::None && after_switch())
}
