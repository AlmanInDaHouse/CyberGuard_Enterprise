//! What a shell does at each line break of its script: whether the command ends
//! there or goes on in the next line (SPEC-021 §Data contracts §1, *How the line
//! is read*, 2 and 3); and what else ends a command in one of PowerShell, its
//! operators and the brackets that close.
//!
//! It is for the shell to say, by its own quotes, comments and brackets, and
//! not for the program that the line starts. So nobody hides what comes after
//! a command behind a quote or a bracket that the shell does not see.

use super::shapes::is_redirected;
use super::units::{
    before, ends_at, every, find, holds, is, is_backslash, is_blank, is_curly_double,
    is_curly_single, is_dash, is_digit, is_letter, is_name_character, is_operator, is_quote, lower,
    one_of, part, skip, starts_at, within, MARK,
};
use super::words::Shell;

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

/// What a unit of a script of PowerShell is to where a command ends.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Sign {
    None,
    /// An operator that ends a command.
    Operator,
    /// The same in a script that the words of PowerShell's command line hold,
    /// some of them in quotes that it does not get.
    Passed,
    /// cmd's `)` before an `else` or a `do`, which ends a command too.
    Branch,
    /// A `(` or a `{`: a command may begin after it.
    Opens,
    /// The bracket that closes the last one that is open, and ends the commands
    /// that began after it.
    Closes,
    /// Where the name of a function begins: it starts nothing.
    Name,
    /// A character of the `$( )` in a text, or of a `<# #>`: a quote there is none
    /// for what stands around it.
    Plain,
    /// Where a comment, a here-string or what follows `--%` begins or ends.
    /// Nothing hides it, so that the next pass reads the line in the same way.
    Kept,
    /// Where a text in quotes does. A reading of the words of a command line
    /// does not see such a quote, and keeps it.
    Quote,
}

/// The text of a script, and how it came.
#[derive(Clone, Copy)]
pub(super) struct Source<'a> {
    pub u: &'a [u16],
    pub shell: Shell,
    /// The shell reads the text as it is. Another one that starts it takes away
    /// the `"` of its words, and only a `\"` is a quote for the shell.
    pub is_own: bool,
}

/// What a shell says of its script, for each unit of the text. A list is empty
/// when it says nothing.
#[derive(Default)]
pub(super) struct Script {
    pub breaks: Vec<Break>,
    pub signs: Vec<Sign>,
    /// Each bracket of a script of PowerShell has another one to pair with.
    pub is_whole: bool,
}

impl Script {
    /// Read the script that begins at `from` of the text. A `$(` in a text in
    /// quotes that nothing closes is a part of the text: PowerShell runs nothing
    /// of such a script, and a password may hold one.
    pub fn read(source: Source<'_>, from: usize) -> Script {
        Script::read_as(source, from, true)
            .or_else(|| Script::read_as(source, from, false))
            .unwrap_or_default()
    }

    /// The same, where a text in quotes has `$( )` or not. None when one of these
    /// stays open.
    fn read_as(source: Source<'_>, from: usize, has_texts: bool) -> Option<Script> {
        let Source { u, shell, .. } = source;
        let is_pwsh = shell == Shell::Pwsh;
        let has_breaks = !every(part(u, from, u.len()), |x| !within(x, b"\n\r"));
        if !has_breaks && !is_pwsh {
            return Some(Script::default());
        }
        let mut reader = Reader {
            source,
            has_texts,
            u,
            shell,
            script: Script {
                breaks: vec![Break::None; u.len()],
                signs: vec![Sign::None; if is_pwsh { u.len() } else { 0 }],
                is_whole: true,
            },
            quote: None,
            open: Vec::new(),
            texts: 0,
            brackets: Vec::new(),
            is_paired: true,
            is_command: false,
            starts: Some(from),
            outer: Vec::new(),
            is_statement: true,
            name: None,
            word: from,
            statement: from,
            last: None,
            here: None,
            has_mark: false,
        };
        let mut i = from;
        while i < u.len() {
            i = reader.step(i);
        }
        if reader.texts > 0 {
            return None;
        }
        reader.script.is_whole = reader.is_paired && reader.brackets.is_empty();
        let signs = &mut reader.script.signs;
        if !reader.is_paired {
            // PowerShell runs nothing of it, so no command stands after a bracket.
            let is_bracket = |x: &&mut Sign| matches!(x, Sign::Opens | Sign::Closes);
            signs
                .iter_mut()
                .filter(is_bracket)
                .for_each(|x| *x = Sign::None);
        }
        // One that stays open ends no command. A cut line has some, and is read as any other: so
        // a second time the line is read in the same way.
        for &open in reader.brackets.iter().filter(|_| is_pwsh) {
            signs[open] = Sign::None;
        }
        Some(reader.script)
    }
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
    /// The `$(` of a text in quotes, which goes on after it: the quote and its
    /// place.
    Text(u16, usize),
}

/// Words with which a statement of PowerShell begins: those after which the name
/// of a function stands, or something else that is no command, and those after
/// which a command may. Anywhere else they are words like any other.
const FUNCTIONS: &[&str] = &["function", "filter", "workflow"];
const NAMED: &[&str] = &["class", "enum", "param", "catch", "trap", "data"];
const BEFORE_A_COMMAND: &[&str] = &[
    "if", "elseif", "else", "foreach", "for", "while", "do", "until", "switch", "default",
    "return", "throw", "exit", "try", "finally", "begin", "process", "end",
];

struct Reader<'a> {
    source: Source<'a>,
    /// A `$(` in a text in quotes is one.
    has_texts: bool,
    u: &'a [u16],
    shell: Shell,
    script: Script,
    /// The quote that is open, and its place.
    quote: Option<(u16, usize)>,
    open: Vec<Bracket>,
    /// How many of them are a [`Bracket::Text`].
    texts: usize,
    /// Where the brackets stand that are open outside quotes. No mark and no
    /// line break takes them away.
    brackets: Vec<usize>,
    /// Each one that closed had one of its kind to close.
    is_paired: bool,
    /// A command of PowerShell stands here and its arguments, or an expression;
    /// the place from which on the next character says it anew; and what stood
    /// around each open bracket.
    is_command: bool,
    starts: Option<usize>,
    outer: Vec<bool>,
    /// What begins there is a statement, and not the next command of a pipe or
    /// what brackets hold; and the place after a `function`.
    is_statement: bool,
    name: Option<usize>,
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

impl Reader<'_> {
    /// Read what stands at `i`. Returns where to go on.
    fn step(&mut self, i: usize) -> usize {
        let (u, x) = (self.u, self.u[i]);
        if self.is_in_text() {
            if let Some(sign) = self.script.signs.get_mut(i) {
                *sign = Sign::Plain;
            }
        }
        if starts_at(u, i, MARK) {
            self.has_mark |= self.quote.is_none() && self.shell != Shell::Cmd;
            self.last = Some(i);
            return i + MARK.len();
        }
        if self.has_mark && self.breaks_line(i) {
            self.quote = None;
            self.open.clear();
            self.texts = 0;
            self.last = None;
        }
        if self.escapes(i) {
            return self.escaped(i);
        }
        if let Some((quote, place)) = self.quote {
            if closes(x, quote) && self.is_quote(i) {
                let is_doubled = u.get(i + 1).is_some_and(|&next| closes(next, quote));
                if is_doubled && self.shell == Shell::Pwsh {
                    return i + 2;
                }
                self.quote = None;
                self.last = Some(i);
                self.quote_sign(i);
                if self.shell == Shell::Pwsh && place == self.word {
                    self.word = i + 1;
                }
            } else if self.shell == Shell::Pwsh && is_double(quote) && is(u, i, b'$') {
                return self.dollar_in_text(i, (quote, place));
            }
            return i + 1;
        }
        // A comment begins nothing: what comes after it still does.
        let is_comment = one_of(u, i, b"#<") && self.literal_end(i).is_some();
        if self.shell == Shell::Pwsh && !is_blank(x) && !is_comment {
            self.read_mode(i);
        }
        if let Some(end) = self.literal_end(i) {
            // A comment says nothing of what goes on, but one that may be none does not leave a
            // bracket open.
            if is(u, i, b'#') && self.word != i {
                self.open.clear();
                self.texts = 0;
                self.last = None;
            } else if !one_of(u, i, b"#<") {
                self.last = Some(i);
            }
            self.literal(i, end);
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
            self.script.breaks[i] = match goes_on {
                _ if self.is_in_text() => Break::None,
                true => Break::GoesOn,
                false => Break::Ends,
            };
            self.has_mark = false;
            if !goes_on {
                self.statement = i + 1;
                // After a | the next line has its next command.
                let at = self.last.unwrap_or(u.len());
                let is_pipe = is(u, at, b'|') || (is(u, at, b'&') && is(u, before(at), b'&'));
                self.begin(i + 1, !is_pipe);
            }
        } else if !is_blank(x) {
            if self.is_quote(i) {
                self.quote = Some((x, i));
                self.quote_sign(i);
            }
            self.operator(i);
            self.bracket(i);
            self.last = Some(i);
        }
        let ends_word = is_blank(x) || is_operator(x) || within(x, b"()");
        if ends_word || (self.shell == Shell::Pwsh && within(x, b"{},")) {
            self.word = i + 1;
        }
        i + 1
    }

    /// What a `$` in a text in quotes takes: a variable, whose name may be one
    /// sign or hold any, or a `$( )`, which has quotes of its own.
    fn dollar_in_text(&mut self, i: usize, (quote, place): (u16, usize)) -> usize {
        let u = self.u;
        if one_of(u, i + 1, b"$?^") {
            return i + 2;
        }
        if is(u, i + 1, b'{') {
            let end = find(u, i + 2, "}").map_or(i + 1, |end| end + 1);
            if let Some(signs) = self.script.signs.get_mut(i..end) {
                signs.fill(Sign::Plain);
            }
            return end;
        }
        if !is(u, i + 1, b'(') || !self.has_texts {
            return i + 1;
        }
        self.open.push(Bracket::Text(quote, place));
        self.texts += 1;
        self.outer.push(self.is_command);
        self.begin(i + 2, true);
        self.quote = None;
        self.word = i + 2;
        i + 2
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
            return self.source.is_own || slashes.count() % 2 == 1;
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
                let is_own = self.source.is_own;
                is(self.u, i, b'\\') && !in_single && (is_own || !is(self.u, i + 1, b'"'))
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
            self.script.breaks[i] = Break::Joins(n);
            // cmd's ^ takes away the meaning of the next line's first character too.
            return i + n + usize::from(self.shell == Shell::Cmd);
        }
        if self.word == i {
            self.word = i + n;
            self.script.breaks[i] = Break::Blank(n);
        } else if is_pair {
            // After a word the ` goes with the CR alone.
            return i + 2;
        } else {
            self.script.breaks[i] = Break::Joins(n);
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
            let in_name = in_name && self.is_argument(part(u, self.word, i));
            let in_name = in_name && !self.is_after_redirection(i);
            return (begins || (is_pwsh && !in_name)).then(line);
        }
        if is_pwsh && starts_at(u, i, "${") {
            // A variable, whose name may hold any sign.
            return find(u, i + 2, "}").map(|end| end + 1);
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
            // A mark may stand for the last line and its break.
            let is_line = self.breaks_line(i) || ends_at(u, i + 1, MARK);
            is_line && closes && is(u, i + 2, b'@')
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
            self.script.breaks[at] = Break::Ends;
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

    // --- Where a command of PowerShell begins ----------------------------------------------

    /// The next character from `from` on begins a command or an expression, or a
    /// statement of either.
    fn begin(&mut self, from: usize, is_statement: bool) {
        self.starts = Some(from);
        self.is_statement = is_statement;
    }

    /// What begins at `i`, outside quotes: a command, by its name or its `&`, or
    /// an expression.
    fn read_mode(&mut self, i: usize) {
        let u = self.u;
        if self.name.is_some_and(|from| i >= from) {
            self.name = None;
            // Its line may be another one, where a statement would begin.
            self.starts = None;
            self.script.signs[i] = Sign::Name;
        }
        // A ; or a | begins nothing, and a & does.
        let begins = self.starts.is_some_and(|from| i >= from) && !one_of(u, i, b";|");
        if begins {
            let end = skip(u, i, is_name_character);
            let word = lower(part(u, i, end));
            let is_one_of = |words: &[&str]| self.is_statement && words.contains(&word.as_str());
            let is_key = self.is_in_table() && is(u, skip(u, end, is_blank), b'=');
            let is_function = is_one_of(FUNCTIONS) && holds(u, end, is_blank);
            let goes_before = !is_key && is_one_of(BEFORE_A_COMMAND);
            let is_other = is_key || is_function || goes_before || is_one_of(NAMED);
            let is_name = holds(u, i, is_letter) || one_of(u, i, b"&.%?\\/~*_");
            let is_name = is_name || (holds(u, i, is_digit) && !is_numeric(&word));
            self.is_command = is_name && !is_other;
            self.name = (is_function && !is_key).then_some(end);
            self.starts = None;
            if goes_before {
                self.begin(end, false);
            }
        }
        if one_of(u, i, b"({") {
            self.outer.push(self.is_command);
            self.begin(i + 1, is(u, i, b'{') || is_subexpression(u, i));
        } else if one_of(u, i, b")}") {
            self.is_command = self.outer.pop().unwrap_or(false);
            self.starts = None;
            if is(u, i, b'}') && !self.is_command {
                // Another statement may follow the block of one.
                self.begin(i + 1, true);
            }
        } else if !begins {
            let is_operator = holds(u, i, is_operator) && !is_redirected(u, i);
            let is_in = starts_at(u, i, "in") && holds(u, before(i), is_blank);
            let is_in = is_in && holds(u, i + 2, is_blank);
            if is_operator || (!self.is_command && is(u, i, b'=')) {
                self.begin(i + 1, one_of(u, i, b";="));
            } else if !self.is_command && is_in {
                self.begin(i + 2, false);
            }
        }
    }

    /// Between `@{` and its `}`, outside other brackets.
    fn is_in_table(&self) -> bool {
        let open = self.brackets.last();
        open.is_some_and(|&at| is(self.u, at, b'{') && is(self.u, before(at), b'@'))
    }

    /// Whether a `#` right after this text goes on in it, as in `a#b`: in an
    /// argument of a command, but for `$x.y` and `$x[0]`.
    fn is_argument(&self, word: &[u16]) -> bool {
        let is_member = is(word, 0, b'$') && !every(word, |x| !within(x, b".["));
        self.is_command && !is_member
    }

    // --- Where a command of PowerShell ends ------------------------------------------------

    /// Right after `2>&1`, whose `&` began the word.
    fn is_after_redirection(&self, i: usize) -> bool {
        let is_digit = before(i) == self.word && holds(self.u, self.word, is_digit);
        is_digit && is_redirected(self.u, before(self.word))
    }

    /// The signs of what [`Self::literal_end`] found from `i` to `end`, but for
    /// a variable: where it begins and ends. A # in the middle of a word may be
    /// one of a secret, as in `Hun#ter2`, and has none.
    fn literal(&mut self, i: usize, end: usize) {
        let u = self.u;
        let begins = match u[i] {
            _ if is(u, i, b'$') || self.script.signs.is_empty() => return,
            _ if is(u, i, b'#') => usize::from(self.word == i || self.is_after_redirection(i)),
            _ if is(u, i, b'-') => 3,
            _ => 2,
        };
        let signs = &mut self.script.signs;
        if is(u, i, b'<') {
            signs[i..end].fill(Sign::Plain);
        }
        signs[i..end.min(i + begins)].fill(Sign::Kept);
        if begins == 2 && end >= i + 4 && (ends_at(u, end, "#>") || is(u, end - 1, b'@')) {
            signs[end - 2..end].fill(Sign::Kept);
        }
        if !is(u, i, b'#') {
            return;
        }
        // What follows a # may be no comment, and then an operator in it ends the command.
        let mut quote = None;
        for (at, &x) in u.iter().enumerate().take(end).skip(i) {
            match quote {
                Some(open) if closes(x, open) => quote = None,
                Some(_) => {}
                None if self.is_quote(at) => quote = Some(x),
                None => self.operator(at),
            }
        }
    }

    /// Inside the `$( )` of a text in quotes.
    fn is_in_text(&self) -> bool {
        self.texts > 0
    }

    /// A quote that opens or closes a text.
    fn quote_sign(&mut self, i: usize) {
        if let Some(sign) = self.script.signs.get_mut(i).filter(|x| **x == Sign::None) {
            *sign = Sign::Quote;
        }
    }

    fn operator(&mut self, i: usize) {
        let is_sign = holds(self.u, i, is_operator) && !is_redirected(self.u, i);
        let is_sign = is_sign && !self.is_in_text();
        if let Some(sign) = self.script.signs.get_mut(i).filter(|_| is_sign) {
            *sign = Sign::Operator;
        }
    }

    /// The bracket at `i`, outside quotes, and the one that it closes.
    fn pair(&mut self, i: usize) {
        if self.script.signs.is_empty() {
            return;
        }
        if one_of(self.u, i, b"({") {
            self.brackets.push(i);
            self.script.signs[i] = Sign::Opens;
        } else if one_of(self.u, i, b")}") {
            let kind = if is(self.u, i, b')') { b'(' } else { b'{' };
            match self.brackets.pop() {
                Some(open) if is(self.u, open, kind) => {
                    self.script.signs[i] = Sign::Closes;
                }
                _ => self.is_paired = false,
            }
        }
    }

    // --- PowerShell reads on ---------------------------------------------------------------

    fn bracket(&mut self, i: usize) {
        let u = self.u;
        if is(u, i, b')') {
            if let Some(&Bracket::Text(quote, place)) = self.open.last() {
                self.open.pop();
                self.texts -= 1;
                self.quote = Some((quote, place));
                return;
            }
        }
        if !self.is_in_text() {
            self.pair(i);
        }
        if is(u, i, b'(') {
            self.open.push(match u.get(before(i)) {
                Some(&x) if within(x, b"@") => Bracket::List,
                _ if is_subexpression(u, i) => Bracket::Block,
                _ => Bracket::Group,
            });
        } else if is(u, i, b'{') {
            self.open.push(Bracket::Block);
        } else if one_of(u, i, b")}") && !matches!(self.open.last(), Some(Bracket::Text(..))) {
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

/// Whether the `(` at `i` is that of `$(` or `@(`, which hold statements. Two
/// `$` are a variable: `$$(`.
fn is_subexpression(u: &[u16], i: usize) -> bool {
    let dollars = u[..i].iter().rev().take_while(|&&x| within(x, b"$"));
    is(u, before(i), b'@') || dollars.count() % 2 == 1
}

/// Whether PowerShell reads a number in a word that begins with a digit, and not
/// the name of a program such as `7z`: `12`, `1.5e3`, `0x1f`, `1gb`, `1..5`.
fn is_numeric(word: &str) -> bool {
    let units = ["kb", "mb", "gb", "tb", "pb"];
    let text = units.iter().find_map(|unit| word.strip_suffix(unit));
    let text = text.unwrap_or(word);
    let digits = text.strip_suffix(['l', 'd']).unwrap_or(text);
    let is_hex = |text: &str| {
        let digits = text.strip_prefix("0x").unwrap_or_default();
        !digits.is_empty() && digits.bytes().all(|x| x.is_ascii_hexdigit())
    };
    word.contains("..") || is_hex(text) || is_hex(digits) || digits.parse::<f64>().is_ok()
}

fn is_double(quote: u16) -> bool {
    closes(quote, u16::from(b'"'))
}

/// PowerShell's `--%`, after which it reads no more of the line.
fn stops_parsing(u: &[u16], i: usize) -> bool {
    starts_at(u, i, "--%")
        && (i + 3 >= u.len() || holds(u, i + 3, |x| is_blank(x) || within(x, b",(")))
}

/// Where the text ends that `--%` at `i` leaves as it is: at the line's end,
/// or at a `|` or a `&&` outside `"`.
fn verbatim_end(u: &[u16], i: usize) -> usize {
    let mut in_quotes = false;
    skip_while(u, i, |i| {
        in_quotes ^= is(u, i, b'"');
        !one_of(u, i, b"\n\r") && (in_quotes || !is(u, i, b'|') && !starts_at(u, i, "&&"))
    })
}

/// Whether one quote closes the other: to PowerShell a curly one is the same as
/// the straight one of its kind.
fn closes(x: u16, quote: u16) -> bool {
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
