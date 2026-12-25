//! What a shell does at each line break of its script: whether the command ends
//! there or goes on in the next line (SPEC-021 §Data contracts §1, *How the line
//! is read*, 2 and 3).
//!
//! It is for the shell to say, by its own quotes, comments and brackets, and
//! not for the program that the line starts. So nobody hides the lines after
//! one behind a quote or a bracket that the shell does not see.

use super::units::{
    before, every, find, holds, is, is_backslash, is_blank, is_curly_double, is_curly_single,
    is_dash, is_letter, is_name_character, is_operator, is_quote, one_of, part, skip, starts_at,
    within, MARK,
};
use super::words::{Shell, Text};

/// What a shell does at a unit of its script.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Break {
    /// No line break, or one that is in quotes for the shell.
    None,
    /// The command ends, whatever quotes a program would still read.
    Ends,
    /// The command goes on: PowerShell reads on after a comma or the `=` of a
    /// variable, and inside brackets.
    GoesOn,
    /// This unit and the ones after it, so many together, are cmd's `^`, sh's
    /// `\` or PowerShell's `` ` `` and the line break that it takes away: the word
    /// goes on in the next line.
    Joins(usize),
    /// The same between two words of PowerShell, where it is a blank.
    Blank(usize),
}

/// The same for every unit of the text, where the script of `shell` begins at
/// `from`. Empty when no line breaks.
pub(super) fn line_breaks(t: Text<'_>, from: usize, shell: Shell) -> Vec<Break> {
    let u = t.u;
    if from >= u.len() || every(&u[from..], |x| !within(x, b"\n\r")) {
        return Vec::new();
    }
    let mut script = Script {
        u,
        shell,
        is_own: t.shell != Shell::None || shell == Shell::Cmd,
        breaks: vec![Break::None; u.len()],
        quote: None,
        open: Vec::new(),
        word: from,
        statement: from,
        last: None,
        here: None,
        has_mark: false,
    };
    let mut i = from;
    while i < u.len() {
        i = script.step(i);
    }
    script.breaks
}

/// A bracket of PowerShell that is open.
#[derive(Clone, Copy)]
enum Bracket {
    /// `(`: one command or the arguments of a call.
    Group,
    /// `@(`, whose lines may be the items of a list.
    List,
    /// `$(`, `{` and `@{`: each line is a command of its own.
    Block,
}

struct Script<'a> {
    u: &'a [u16],
    shell: Shell,
    /// The shell reads the text as it is. Another one that starts it takes away
    /// the `"` of its words, and only a `\"` is a quote for the shell.
    is_own: bool,
    breaks: Vec<Break>,
    /// The quote that is open, and its place.
    quote: Option<(u16, usize)>,
    open: Vec<Bracket>,
    /// Where the word begins, and the statement.
    word: usize,
    statement: usize,
    /// Its last character that is no blank and in no comment.
    last: Option<usize>,
    /// The word that ends the here-document which begins in the next line.
    here: Option<&'a [u16]>,
    /// A mark stands in the line outside quotes. It may be there for the `#` of
    /// a comment or for a bracket, so the line ends whatever is open.
    has_mark: bool,
}

impl Script<'_> {
    /// Read what stands at `i`. Returns where to go on.
    fn step(&mut self, i: usize) -> usize {
        let (u, x) = (self.u, self.u[i]);
        if starts_at(u, i, MARK) {
            self.has_mark |= self.quote.is_none() && self.shell != Shell::Cmd;
            self.last = Some(i);
            return i + MARK.len();
        }
        if self.has_mark && self.breaks_line(i) {
            self.quote = None;
            self.open.clear();
            self.last = None;
        }
        if self.escapes(i) {
            return self.escaped(i);
        }
        if let Some((quote, place)) = self.quote {
            if closes(x, quote) && self.is_quote(i) {
                self.quote = None;
                self.last = Some(i);
                if self.shell == Shell::Pwsh && place == self.word {
                    self.word = i + 1;
                }
            }
            return i + 1;
        }
        if let Some(end) = self.literal_end(i) {
            // A comment says nothing of what goes on, but one that may be none does not leave a
            // bracket open.
            if is(u, i, b'#') && self.word != i {
                self.open.clear();
                self.last = None;
            } else if !one_of(u, i, b"#<") {
                self.last = Some(i);
            }
            self.word = end;
            return end;
        }
        if let Some(word) = self.here.take_if(|_| is(u, i, b'\n')) {
            return self.here_document(i, word);
        }
        if let Some(end) = self.here_word(i) {
            return end;
        }
        if self.breaks_line(i) {
            let goes_on = self.goes_on(i);
            self.breaks[i] = if goes_on { Break::GoesOn } else { Break::Ends };
            self.has_mark = false;
            if !goes_on {
                self.statement = i + 1;
            }
        } else if !is_blank(x) {
            if self.is_quote(i) {
                self.quote = Some((x, i));
            }
            self.bracket(i);
            self.last = Some(i);
        }
        let ends_word = is_blank(x) || is_operator(x) || within(x, b"()");
        if ends_word || (self.shell == Shell::Pwsh && within(x, b"{},")) {
            self.word = i + 1;
        }
        i + 1
    }

    /// Whether the line breaks at `i`: PowerShell takes a CR alone for one too.
    fn breaks_line(&self, i: usize) -> bool {
        let is_return = self.shell == Shell::Pwsh && is(self.u, i, b'\r');
        is(self.u, i, b'\n') || (is_return && !is(self.u, i + 1, b'\n'))
    }

    /// Whether a quote stands at `i` that this shell knows: cmd the `"` alone.
    fn is_quote(&self, i: usize) -> bool {
        let slashes = self.u[..i].iter().rev().take_while(|&&x| is_backslash(x));
        if is(self.u, i, b'"') {
            return self.is_own || slashes.count() % 2 == 1;
        }
        match self.shell {
            Shell::Pwsh => holds(self.u, i, is_quote) && !is(self.u, i, b'`'),
            Shell::Sh => is(self.u, i, b'\''),
            _ => false,
        }
    }

    // --- The character that takes a line break away ----------------------------------------

    fn escapes(&self, i: usize) -> bool {
        let in_single = self.quote.is_some_and(|(x, _)| closes(x, u16::from(b'\'')));
        // After -x, PowerShell's ` is a part of the switch.
        let in_switch = || self.quote.is_none() && is_parameter(part(self.u, self.word, i));
        match self.shell {
            Shell::Cmd => is(self.u, i, b'^') && self.quote.is_none(),
            Shell::Pwsh => is(self.u, i, b'`') && !in_single && !in_switch(),
            Shell::Sh => {
                is(self.u, i, b'\\') && !in_single && (self.is_own || !is(self.u, i + 1, b'"'))
            }
            Shell::None => false,
        }
    }

    fn escaped(&mut self, i: usize) -> usize {
        let is_pair = is(self.u, i + 1, b'\r') && is(self.u, i + 2, b'\n');
        if !is_pair && !self.breaks_line(i + 1) {
            self.last = Some(i);
            return i + 2;
        }
        let n = if is_pair { 3 } else { 2 };
        if self.shell != Shell::Pwsh {
            self.breaks[i] = Break::Joins(n);
            // cmd's ^ takes away the meaning of the next line's first character too.
            return i + n + usize::from(self.shell == Shell::Cmd);
        }
        if self.word == i {
            self.word = i + n;
            self.breaks[i] = Break::Blank(n);
        } else if is_pair {
            // After a word the ` goes with the CR alone.
            return i + 2;
        } else {
            self.breaks[i] = Break::Joins(n);
        }
        i + n
    }

    // --- Where the shell sees no quote and no bracket --------------------------------------

    /// Where the comment ends that begins at `i`, or PowerShell's here-string,
    /// or what follows its `--%`.
    fn literal_end(&self, i: usize) -> Option<usize> {
        let u = self.u;
        let is_pwsh = self.shell == Shell::Pwsh;
        let begins = self.word == i;
        let line = || skip_while(u, i, |i| !self.breaks_line(i));
        if is(u, i, b'#') && self.shell != Shell::Cmd {
            // PowerShell's may come right after a variable or a sign: $x#c
            let previous = before(i);
            let in_name = holds(u, previous, is_name_character) || is(u, previous, b'<');
            let in_name = in_name && !is(u, self.word, b'$');
            return (begins || (is_pwsh && !in_name)).then(line);
        }
        let after_sign = is(u, i, b'@') && is(u, before(i), b'=');
        if !is_pwsh || !(begins || after_sign) {
            return None;
        }
        if starts_at(u, i, "<#") {
            return Some(find(u, i + 2, "#>").map_or(u.len(), |end| end + 2));
        }
        if stops_parsing(u, i) {
            return Some(verbatim_end(u, i));
        }
        let quote = *u.get(i + 1)?;
        if !is(u, i, b'@') || !self.is_quote(i + 1) {
            return None;
        }
        let is_last = |&i: &usize| {
            let closes = u.get(i + 1).is_some_and(|&x| closes(x, quote));
            self.breaks_line(i) && closes && is(u, i + 2, b'@')
        };
        Some(
            (i + 2..u.len())
                .find(is_last)
                .map_or(u.len(), |end| end + 3),
        )
    }

    /// sh's `<<WORD` at `i`, its quotes or not: where it ends.
    fn here_word(&mut self, i: usize) -> Option<usize> {
        let u = self.u;
        // <<< gives a text.
        let is_text = is(u, i + 2, b'<') || is(u, before(i), b'<');
        if self.shell != Shell::Sh || !starts_at(u, i, "<<") || is_text {
            return None;
        }
        let from = skip(u, i + 2, |x| within(x, b"- \t'\"\\"));
        let end = skip(u, from, is_name_character);
        self.here = Some(&u[from..end]);
        Some(end + usize::from(one_of(u, end, b"'\"")))
    }

    /// Each line of a here-document stands alone, up to its word: a quote in it
    /// is none.
    fn here_document(&mut self, i: usize, word: &[u16]) -> usize {
        let mut at = i;
        loop {
            self.breaks[at] = Break::Ends;
            let end = skip(self.u, at + 1, |x| x != u16::from(b'\n'));
            let line = &self.u[at + 1..end];
            let from = skip(line, 0, is_blank);
            let to = from + word.len();
            if end == self.u.len() || (part(line, from, to) == word && every(&line[to..], is_blank))
            {
                return end;
            }
            at = end;
        }
    }

    // --- PowerShell reads on ---------------------------------------------------------------

    fn bracket(&mut self, i: usize) {
        let u = self.u;
        if is(u, i, b'(') {
            self.open.push(match u.get(before(i)) {
                Some(&x) if within(x, b"@") => Bracket::List,
                Some(&x) if within(x, b"$") => Bracket::Block,
                _ => Bracket::Group,
            });
        } else if is(u, i, b'{') {
            self.open.push(Bracket::Block);
        } else if one_of(u, i, b")}") {
            self.open.pop();
        }
        if one_of(u, i, b"({;") {
            self.statement = i + 1;
        }
    }

    /// Whether PowerShell reads on in the line after `i`.
    fn goes_on(&self, i: usize) -> bool {
        if self.shell != Shell::Pwsh {
            return false;
        }
        let ends_in = |c: u8| self.last.is_some_and(|at| is(self.u, at, c));
        let is_open = match self.open.last() {
            Some(Bracket::Group) => true,
            Some(Bracket::List) => self.is_item(skip(self.u, i, is_blank)),
            _ => false,
        };
        is_open || ends_in(b',') || (ends_in(b'=') && self.is_assignment())
    }

    /// A text in quotes, a variable alone or the bracket that closes: a line of
    /// a list that runs nothing.
    fn is_item(&self, i: usize) -> bool {
        let u = self.u;
        let end = skip(u, i + 1, is_name_character);
        let end = skip(u, end, |x| within(x, b" \t"));
        let is_variable = is(u, i, b'$') && (end >= u.len() || one_of(u, end, b"\r\n,)"));
        self.is_quote(i) || is(u, i, b')') || is_variable
    }

    /// `$name =`, `$x.y =`, `[X]::Y +=`: up to the last character, the sign.
    fn is_assignment(&self) -> bool {
        let sign = self.last.unwrap_or(self.statement);
        let name = skip(self.u, self.statement, is_blank);
        let end = skip(self.u, name, |x| !is_blank(x) && !within(x, b"=+)}"));
        let rest = skip(self.u, end, |x| is_blank(x) || within(x, b"+"));
        one_of(self.u, name, b"$[") && rest == sign
    }
}

/// `-x`, which PowerShell reads as the name of a parameter, up to a blank or
/// one of these signs.
fn is_parameter(word: &[u16]) -> bool {
    let is_dashed = holds(word, 0, is_dash) && holds(word, 1, is_letter);
    is_dashed && every(word, |x| !within(x, b":.[") && !is_quote(x))
}

/// PowerShell's `--%`, after which it reads no more of the line.
pub(super) fn stops_parsing(u: &[u16], i: usize) -> bool {
    starts_at(u, i, "--%")
        && (i + 3 >= u.len() || holds(u, i + 3, |x| is_blank(x) || within(x, b",(")))
}

/// Where the text ends that `--%` at `i` leaves as it is: at the line's end,
/// or at a `|` or a `&&` outside `"`.
pub(super) fn verbatim_end(u: &[u16], i: usize) -> usize {
    let mut in_quotes = false;
    skip_while(u, i, |i| {
        in_quotes ^= is(u, i, b'"');
        !one_of(u, i, b"\n\r") && (in_quotes || !is(u, i, b'|') && !starts_at(u, i, "&&"))
    })
}

/// Whether one quote closes the other: to PowerShell a curly one is the same as
/// the straight one of its kind.
pub(super) fn closes(x: u16, quote: u16) -> bool {
    let straight = |x: u16| match x {
        _ if is_curly_single(x) => u16::from(b'\''),
        _ if is_curly_double(x) => u16::from(b'"'),
        _ => x,
    };
    straight(x) == straight(quote)
}

/// The first index from `from` on that `is_in` does not hold for.
fn skip_while(u: &[u16], from: usize, mut is_in: impl FnMut(usize) -> bool) -> usize {
    (from..u.len()).find(|&i| !is_in(i)).unwrap_or(u.len())
}
