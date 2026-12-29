//! How the words of a line are read, as the C runtime of a Windows program and
//! the shells do (SPEC-021 §Data contracts §1, *How the line is read*, 1 to 3).

use super::breaks::{Break, Script, Sign, Source};
use super::passed::Passed;
use super::shapes::{
    is_redirected, is_script_switch, is_short_of, is_switch, lone_switch, program_path_end,
    switch_end, switch_name,
};
use super::units::{
    before, every, first, holds, is, is_backslash, is_blank, is_curly_double, is_curly_single,
    is_dash, is_digit, is_letter, is_letter_or_digit, is_operator, is_pair, is_quote,
    is_wide_blank, lower, one_of, part, skip, starts_at, within, MARK,
};
use super::words::{program_of, Brackets, Known, Place, Shell, Text, Word};

/// A text as it is read.
pub(super) struct Reading<'a> {
    /// They end at the `/c`, `/k` or `/r` of a cmd that nothing else reads first.
    pub words: Vec<Word>,
    /// The script of that cmd: the rest of the line as cmd takes it.
    pub script: Option<Text<'a>>,
    /// The scripts of PowerShell that the words hold, when their quotes hide a sign
    /// of one.
    pub passed: Vec<Passed>,
}

pub(super) fn split(t: Text<'_>) -> Reading<'_> {
    let script = own_script(t);
    let (breaks, signs) = script.map_or((None, Vec::new()), |script| {
        (Some(script.breaks), script.signs)
    });
    let mut reader = Reader {
        t,
        signs,
        breaks,
        passed_to: 0,
        passed_breaks: Vec::new(),
        shells: Shells::new(t.shell),
        i: 0,
        command: 0,
        // More of them than can close in a part of a script.
        open: t.known.len(),
        begins_script: false,
        words: Vec::new(),
        passed: Vec::new(),
        has_sign_in_quotes: false,
        has_blank_in_quotes: false,
        has_bracket: false,
    };
    let script = reader.run();
    if !(reader.has_sign_in_quotes || (reader.has_blank_in_quotes && reader.has_bracket)) {
        reader.passed.clear();
    }
    Reading {
        words: reader.words,
        script,
        passed: reader.passed,
    }
}

/// What the shell whose script the text is says of it.
fn own_script(t: Text<'_>) -> Option<Script> {
    if t.shell == Shell::None {
        return None;
    }
    if !t.known.is_empty() {
        let of_own = |&(sign, _): &Known| match sign {
            Sign::Passed => Sign::Operator,
            sign => sign,
        };
        return Some(Script {
            breaks: t.known.iter().map(|known| known.1).collect(),
            signs: t.known.iter().map(of_own).collect(),
            is_whole: true,
        });
    }
    let source = Source {
        u: t.u,
        shell: t.shell,
        is_own: true,
    };
    let mut script = Script::read(source, 0);
    if t.shell == Shell::Cmd {
        script.signs = cmd_signs(t.u, &script.breaks);
    }
    Some(script)
}

struct Reader<'a> {
    t: Text<'a>,
    /// Where a command ends, for the shell whose script this is, when it is cmd
    /// or PowerShell, and for a PowerShell that the text starts.
    signs: Vec<Sign>,
    /// Where the last script ends that the words of a PowerShell hold.
    passed_to: usize,
    /// What that PowerShell does at its line breaks.
    passed_breaks: Vec<Break>,
    /// What the first shell that reads the text does at its line breaks.
    breaks: Option<Vec<Break>>,
    shells: Shells,
    i: usize,
    command: usize,
    /// The brackets of PowerShell that are open here.
    open: usize,
    /// The next word is the first of a script of PowerShell in this line.
    begins_script: bool,
    words: Vec<Word>,
    passed: Vec<Passed>,
    /// One of them has an operator, a bracket or a line break of its own in quotes
    /// that PowerShell does not get, or a blank; and a bracket that closes, which
    /// ends a command.
    has_sign_in_quotes: bool,
    has_blank_in_quotes: bool,
    has_bracket: bool,
}

/// The word that is being read.
struct Draft {
    word: Word,
    in_double: bool,
    /// The quote that opened, when it is no `"`.
    single: Option<u16>,
    /// Where the last mark ended: its `>` redirects nothing.
    after_mark: Option<usize>,
    /// Where the word's second character ended, after which the script of a
    /// `/c` begins.
    second: usize,
    /// It is a script of PowerShell whole, and is read again as one.
    is_script: bool,
    /// Its brackets that are open, each by its place in the word.
    open: Vec<usize>,
    /// Where the name of a function begins in it.
    name: Option<usize>,
    /// A bracket closed that an earlier word opened: the word ends.
    is_over: bool,
    /// A command ends in it, or right after it, though no operator ends the word.
    ends: bool,
    /// The quotes of PowerShell, and the signs of its comments, in quotes that it
    /// does not get. They stay when there is more of its script in these; else
    /// they may be a secret's: `"it's"`.
    kept: Vec<usize>,
    has_sign: bool,
}

impl Draft {
    fn is_free(&self) -> bool {
        !self.in_double && self.single.is_none()
    }

    /// Whether a `'` or a curly quote opens one after what the word holds.
    fn opens_here(&self) -> bool {
        let (w, u) = (&self.word, &self.word.u[..]);
        let end = before(u.len());
        let after_sign = one_of(u, end, b"=:(,{[<") || holds(u, end, is_wide_blank);
        let after_first = u.len() == 1 && one_of(u, 0, b"N@$");
        // -p'a b'
        let name = switch_name(u);
        let after_switch = switch_end(u) == u.len() && name.len() <= 2 && every(name, is_letter);
        u.is_empty() || (after_sign && !w.held(end)) || after_first || after_switch
    }
}

impl<'a> Reader<'a> {
    fn run(&mut self) -> Option<Text<'a>> {
        while self.skip_blanks() {
            let is_script = self.shells.before(self.t.u, self.i);
            self.find_script();
            let begins_script = std::mem::take(&mut self.begins_script);
            let is_first = self.words.last().is_none_or(Word::ends_command);
            let mut draft = Draft {
                word: Word {
                    is_data: self.t.is_data
                        && (self.t.shell != Shell::None || self.breaks.is_none()),
                    brackets: Brackets::level(self.open),
                    is_passed: self.i < self.passed_to,
                    ..Word::new(self.command, self.shells.last, is_script)
                },
                in_double: false,
                single: None,
                after_mark: None,
                second: 0,
                is_script: begins_script && is(self.t.u, self.i, b'"'),
                open: Vec::new(),
                name: None,
                is_over: false,
                ends: false,
                kept: Vec::new(),
                has_sign: false,
            };
            let path_end = program_path_end(self.t.u, self.i).filter(|_| self.words.is_empty());
            if let Some(end) = path_end {
                self.path(&mut draft, end);
            } else {
                while self.i < self.t.u.len() && self.step(&mut draft) {}
                self.finish(&mut draft);
            }
            let Draft { word, second, .. } = draft;
            if word.len() == 0 && !word.has_quotes {
                continue;
            }
            self.shells.after(&word, is_first);
            self.words.push(word);
            let is_raw = std::mem::take(&mut self.shells.is_raw);
            if is_raw && !is_escaped_script(self.t.u, second) {
                return self.script(second);
            }
            self.find_script();
        }
        None
    }

    /// Whether the character ends a word: a blank, and to PowerShell a wide one.
    fn is_end(&self, x: u16) -> bool {
        is_blank(x) || (self.shells.powershell && is_wide_blank(x))
    }

    /// What the shell says of its script, when one begins here: the first one that
    /// the line starts, and each PowerShell that it or a cmd does. Of a shell that
    /// PowerShell or sh starts, the line of its own tells.
    fn find_script(&mut self) {
        let (u, by_cmd) = (self.t.u, self.t.shell == Shell::Cmd);
        let is_new = std::mem::take(&mut self.shells.is_new_powershell);
        // One inside a script that another holds is a program of it: each unit is read once more
        // at most.
        let is_inside = self.i < self.passed_to;
        if is_new && !is_inside && (by_cmd || self.breaks.is_none()) {
            let to = if by_cmd { self.command_end() } else { u.len() };
            let passed = Passed::new(self.t, self.i.min(to), to);
            let script = passed.script(u.len());
            self.passed.push(passed);
            self.passed_to = to;
            self.begins_script = true;
            self.open = 0;
            if by_cmd {
                let own = self.signs.iter_mut().zip(script.signs);
                own.filter(|(own, _)| **own == Sign::None)
                    .for_each(|(own, sign)| *own = sign);
            } else {
                self.signs = script.signs;
                self.breaks = Some(script.breaks.clone());
            }
            self.passed_breaks = script.breaks;
        } else if self.breaks.is_none() && self.shells.last != Shell::None {
            let source = Source {
                u,
                shell: self.shells.last,
                is_own: self.shells.last == Shell::Cmd,
            };
            self.breaks = Some(Script::read(source, self.i).breaks);
        }
    }

    /// Where cmd ends the command that stands here.
    fn command_end(&self) -> usize {
        let ends = |&i: &usize| {
            let by_sign = matches!(self.sign_at(i), Sign::Operator | Sign::Branch);
            by_sign || self.break_at(i) == Break::Ends
        };
        let end = (self.i..self.t.u.len()).find(ends);
        end.unwrap_or(self.t.u.len())
    }

    fn sign_at(&self, i: usize) -> Sign {
        self.signs.get(i).copied().unwrap_or(Sign::None)
    }

    fn known_at(&self, i: usize) -> Known {
        let what = self.passed_breaks.get(i).copied();
        (self.sign_at(i), what.unwrap_or(Break::None))
    }

    fn break_at(&self, i: usize) -> Break {
        let at = self.breaks.as_ref().and_then(|breaks| breaks.get(i));
        at.copied().unwrap_or(Break::None)
    }

    /// Go to the next word, if there is one. A line break ends the command of
    /// the word before it, unless the shell reads on.
    fn skip_blanks(&mut self) -> bool {
        let mut ends = false;
        while let Some(&x) = self.t.u.get(self.i) {
            let is_caret = is(self.t.u, self.i, b'^');
            let mut n = 1;
            match self.break_at(self.i) {
                Break::Joins(m) if !is_caret || self.is_apart(self.i + m) => n = m,
                Break::Blank(m) => n = m,
                _ if !self.is_end(x) => break,
                Break::GoesOn => {}
                Break::Ends => ends = true,
                _ => ends |= x == u16::from(b'\n'),
            }
            self.i += n;
        }
        if let Some(last) = self.words.last_mut().filter(|_| ends) {
            last.next_command = self.command + 1;
            self.command += 2;
        }
        self.i < self.t.u.len()
    }

    /// The first word, a program's path with blanks and no quotes.
    fn path(&mut self, d: &mut Draft, end: usize) {
        self.put_run(d, end, false);
        d.word.is_path = true;
        d.word.program = program_of(&d.word);
        if is(self.t.u, self.i, b'"') {
            self.i += 1;
        }
    }

    /// The next `n` units are one character of the word, the last of them.
    fn put(&mut self, d: &mut Draft, n: usize, quoted: bool) {
        let end = before(self.i + n);
        let places = (self.t.places.get(self.i), self.t.places.get(end));
        if let (Some(&x), (Some(first), Some(last))) = (self.t.u.get(end), places) {
            d.word.u.push(x);
            d.word.places.push(Place {
                from: first.from,
                to: last.to,
            });
            d.word.quoted.push(quoted);
            d.word.is_closed = false;
            if d.word.is_passed {
                d.word.known.push(self.known_at(end));
            }
            self.bracket(d, end);
        }
        self.i += n;
        if d.word.len() == 2 {
            d.second = self.i;
        }
    }

    /// Count the bracket of PowerShell that stands at `i`, the word's last
    /// character, if one does. One that closes what an earlier word opened parts
    /// two commands, and nothing hides it.
    fn bracket(&mut self, d: &mut Draft, i: usize) {
        let last = before(d.word.len());
        let brackets = &mut d.word.brackets;
        match self.sign_at(i) {
            Sign::Opens => {
                self.open += 1;
                brackets.at_name = self.open;
                brackets.after_name = self.open;
                d.open.push(last);
            }
            Sign::Closes => {
                self.open = self.open.saturating_sub(1);
                brackets.after_name = brackets.after_name.min(self.open);
                brackets.fewest = brackets.fewest.min(self.open);
                if d.open.pop().is_some() {
                    return;
                }
                if self.is_taken_away(d) && !d.is_script && self.is_piece_at(i + 1) {
                    d.word.may_end = true;
                    return;
                }
                d.word.leave_out(last);
                if !self.is_taken_away(d) {
                    d.is_over = true;
                } else if !d.is_script {
                    d.word.stops.push(last);
                }
            }
            Sign::Name => d.name = Some(last),
            Sign::Kept if !self.is_taken_away(d) => d.word.leave_out(last),
            Sign::Kept | Sign::Quote if self.is_taken_away(d) && !d.is_script => {
                d.kept.push(last);
            }
            _ => {}
        }
    }

    /// Whether the word is in quotes here that a PowerShell which the line starts
    /// does not get.
    fn is_taken_away(&self, d: &Draft) -> bool {
        d.in_double && self.t.shell != Shell::Pwsh
    }

    /// Whether what stands from `from` to the end of such quotes may be the rest of
    /// a secret, as in `"Hun;ter2"`: one word with a digit in it and no sign that a
    /// command needs. PowerShell has none of its own with such a name that does
    /// anything, and a program that is started so has a line of its own. So the
    /// word is hidden whole, and what comes after it stays. A cut may have taken
    /// the digit.
    fn is_piece_at(&self, from: usize) -> bool {
        let u = self.t.u;
        let to = skip(u, from, |x| {
            is_letter_or_digit(x) || within(x, b"!#*+?@_~^\"")
        });
        if to >= u.len() && self.t.is_cut {
            return true;
        }
        let piece = &u[from..to];
        // The quotes have closed, and the word ends with them or with what is joined to them.
        let is_closed = piece.iter().filter(|&&x| within(x, b"\"")).count() % 2 == 1;
        let is_end = to >= u.len() || holds(u, to, is_blank) || one_of(u, to, b"),;}|&<>");
        is_closed && is_end && !every(piece, |x| !is_digit(x))
    }

    /// PowerShell ends a command at the next character, which is in such quotes.
    fn ends_in_quotes(&mut self, d: &mut Draft) {
        if d.is_script {
            return;
        }
        let from = skip(self.t.u, self.i, |x| is_operator(x) || within(x, b"\r\n"));
        if self.is_piece_at(from) {
            d.word.may_end = true;
        } else {
            d.word.stops.push(d.word.len());
            d.ends = true;
            d.has_sign = true;
            self.has_sign_in_quotes = true;
        }
    }

    /// The units from here to `end` are characters of the word, each as it is.
    fn put_run(&mut self, d: &mut Draft, end: usize, quoted: bool) {
        let run = self.t.part(self.i, end, self.t.shell);
        let before = d.word.len();
        d.word.u.extend_from_slice(run.u);
        d.word.places.extend_from_slice(run.places);
        d.word.quoted.resize(d.word.u.len(), quoted);
        if d.word.is_passed {
            d.word.known.extend((self.i..end).map(|i| self.known_at(i)));
        }
        let name = (self.i..end).position(|i| self.sign_at(i) == Sign::Name);
        d.name = name.map(|at| before + at).or(d.name);
        d.word.is_closed = false;
        if before < 2 && d.word.len() >= 2 {
            d.second = self.i + 2 - before;
        }
        self.i = end;
    }

    /// Read on in the word; false where it ends.
    fn step(&mut self, d: &mut Draft) -> bool {
        let is_free = d.is_free();
        let sign = self.sign_at(self.i);
        let ends_too = matches!(sign, Sign::Closes | Sign::Operator | Sign::Passed);
        if d.is_over && !ends_too {
            d.in_double = false;
            d.single = None;
            return false;
        }
        let letters = skip(self.t.u, self.i, is_letter_or_digit);
        if letters > self.i {
            self.put_run(d, letters, !is_free);
            return true;
        }
        if starts_at(self.t.u, self.i, MARK) {
            self.put_run(d, self.i + MARK.len(), !is_free);
            d.after_mark = Some(self.i);
            return true;
        }
        let is_taken_away = self.is_taken_away(d);
        if d.word.is_passed && !d.is_script {
            let is_bracket = matches!(sign, Sign::Opens | Sign::Closes);
            d.has_sign |= is_taken_away && is_bracket;
            self.has_bracket |= sign == Sign::Closes;
            self.has_sign_in_quotes |= d.has_sign;
            self.has_blank_in_quotes |= is_taken_away && holds(self.t.u, self.i, is_blank);
        }
        match sign {
            Sign::Passed if is_taken_away => {
                // To Windows PowerShell a & there is an error, and it runs nothing.
                if !is(self.t.u, self.i, b'&') || !self.shells.by_position {
                    self.ends_in_quotes(d);
                }
            }
            Sign::Operator | Sign::Passed | Sign::Branch => {
                // The shell ends the command here, whatever quotes a program would still read.
                if sign == Sign::Branch {
                    self.put(d, 1, false);
                    d.word.leave_out(before(d.word.len()));
                    d.ends = true;
                } else {
                    self.operators(d);
                }
                d.in_double = false;
                d.single = None;
                return false;
            }
            _ => {}
        }
        // What the program that starts the shell reads as one word is read again.
        let is_passed_on = d.in_double && self.t.shell == Shell::None;
        match self.break_at(self.i) {
            Break::Ends if is_passed_on && !self.signs.is_empty() => self.ends_in_quotes(d),
            _ if is_passed_on => {}
            Break::Ends | Break::GoesOn if !is_free => {
                // The shell has no quote open here.
                d.in_double = false;
                d.single = None;
                return false;
            }
            Break::Joins(n) => {
                let is_caret = is(self.t.u, self.i, b'^');
                self.i += n;
                d.word.is_closed = false;
                if is_caret && !self.is_apart(self.i) && !starts_at(self.t.u, self.i, MARK) {
                    // It takes away the meaning of the next line's first character too.
                    self.literal(d, 1);
                }
                return true;
            }
            Break::Blank(n) => {
                self.i += n;
                return !is_free;
            }
            _ => {}
        }
        if is_free && self.is_escape() {
            self.escaped(d);
            return true;
        }
        if sign == Sign::Plain && holds(self.t.u, self.i, is_quote) {
            self.put(d, 1, !d.is_free());
            return true;
        }
        let is_escaped_quote = is(self.t.u, self.i, b'`') && is(self.t.u, self.i + 1, b'"');
        if self.t.shell == Shell::Pwsh && d.in_double && is_escaped_quote {
            // But for the last one, after which nothing closes the text: a password may end so.
            if first(self.t.u, self.i + 2, b'"').is_some() {
                self.put(d, 2, true);
                return true;
            }
        }
        if d.single.is_none() && self.backslashes(d) {
            return true;
        }
        if let Some(goes_on) = self.quote(d) {
            return goes_on;
        }
        if d.is_free() && self.is_word_end(d) {
            return false;
        }
        if d.is_free() && self.ends_command(d) {
            self.operators(d);
            return false;
        }
        let quoted = !d.is_free();
        self.put(d, 1, quoted);
        true
    }

    /// The operators that stand here together, which end the word.
    fn operators(&mut self, d: &mut Draft) {
        self.put_run(d, skip(self.t.u, self.i, is_operator), false);
    }

    /// Whether the character takes away the meaning of the next one: `^` in cmd
    /// and `` ` `` in PowerShell. Of a line break, [`Break`] says so.
    fn is_escape(&self) -> bool {
        let (u, i) = (self.t.u, self.i);
        let by_powershell = self.shells.powershell && !one_of(u, i + 1, b"\n\r");
        let escapes = (is(u, i, b'^') && self.shells.cmd) || (is(u, i, b'`') && by_powershell);
        escapes && i + 1 < u.len()
    }

    fn escaped(&mut self, d: &mut Draft) {
        if is(self.t.u, self.i, b'^') && self.is_apart(self.i + 1) {
            self.i += 1;
            d.word.is_closed = false;
        } else {
            self.literal(d, 2);
        }
    }

    /// The last of the next `n` units, a character without its meaning.
    fn literal(&mut self, d: &mut Draft, n: usize) {
        let (u, i) = (self.t.u, self.i + n - 1);
        let quoted = self.is_apart(i) || holds(u, i, is_operator) || one_of(u, i, b"<>^");
        self.put(d, n, quoted);
    }

    /// A blank, a quote or nothing stands at `i`: cmd's `^` before it leaves it
    /// to the program.
    fn is_apart(&self, i: usize) -> bool {
        i >= self.t.u.len() || holds(self.t.u, i, is_blank) || holds(self.t.u, i, is_quote)
    }

    /// Backslashes: before a `"`, two are one, and an odd one makes the quote a
    /// character. False when a quote that counts comes next, or none stands here.
    fn backslashes(&mut self, d: &mut Draft) -> bool {
        let end = skip(self.t.u, self.i, is_backslash);
        let count = end - self.i;
        if count == 0 {
            return false;
        }
        let in_double = d.in_double;
        if self.break_at(end - 1) != Break::None && count > 1 {
            // The last one takes a line break away.
            self.put_run(d, end - 1, in_double);
            return true;
        }
        if !is(self.t.u, end, b'"') {
            self.put_run(d, end, in_double);
            return true;
        }
        for _ in 0..count / 2 {
            self.put(d, 2, in_double);
        }
        if count % 2 == 1 {
            self.put(d, 2, in_double);
            return true;
        }
        false
    }

    /// A quote that opens, closes or stands for itself; `None` for any other
    /// character.
    fn quote(&mut self, d: &mut Draft) -> Option<bool> {
        let x = *self.t.u.get(self.i)?;
        let is_double = is(self.t.u, self.i, b'"') && d.single.is_none();
        let closes = d.single.is_some_and(|quote| is_pair(x, quote));
        let doubled = self.t.u.get(self.i + 1) == Some(&x);
        if is_double || closes {
            // Two inside quotes are a character, but for the curly ones.
            let is_character = d.in_double || is(self.t.u, self.i, b'\'');
            if is_character && doubled {
                self.put(d, 2, true);
                return Some(true);
            }
            d.single = None;
            d.in_double = is_double && !d.in_double;
            d.word.is_closed = !d.in_double;
        } else {
            let may_open = is(self.t.u, self.i, b'\'') || is_curly_double(x) || is_curly_single(x);
            if !may_open || !d.is_free() || !d.opens_here() {
                return None;
            }
            d.single = Some(x);
            d.word.is_closed = false;
        }
        d.word.has_quotes = true;
        self.i += 1;
        Some(true)
    }

    /// Outside quotes, a blank ends the word, and in a script a `<` or a `>`
    /// begins another one, but for the digit of `2>`.
    fn is_word_end(&self, d: &Draft) -> bool {
        let (u, i, w) = (self.t.u, self.i, &d.word);
        if u.get(i).is_some_and(|&x| self.is_end(x)) {
            return true;
        }
        let is_descriptor = w.len() == 1 && holds(&w.u, 0, is_digit);
        let follows = d.after_mark != Some(i) && one_of(u, before(i), b"<>&=-");
        one_of(u, i, b"<>") && self.shells.any() && w.len() > 0 && !is_descriptor && !follows
    }

    /// Whether an operator ends the command here in a script of which no
    /// [`Sign`] is known.
    fn ends_command(&self, d: &Draft) -> bool {
        let (u, i) = (self.t.u, self.i);
        let ends = if is(u, i, b';') {
            self.shells.powershell || self.shells.sh
        } else {
            holds(u, i, is_operator) && self.shells.any()
        };
        let redirects = is(u, i, b'&')
            && d.after_mark != Some(i)
            && one_of(u, before(i), b"<>")
            && d.word.len() > 0;
        self.signs.is_empty() && ends && !redirects
    }

    /// What is known of a word once it is read, and whether its command ends
    /// with it.
    fn finish(&mut self, d: &mut Draft) {
        let w = &mut d.word;
        w.is_open = d.in_double || d.single.is_some();
        w.is_item = w.begins_quoted();
        let is_between = |i: usize| is(&w.u, i, b',') && !w.held(i) && w.held(before(i));
        w.is_list = w.is_item && (0..w.len()).any(|i| is_between(i) && w.held(i + 1));
        let ends =
            w.has_operator(before(w.len())) || (0..w.len()).any(|i| w.has_double_operator(i));
        self.command += usize::from(ends);
        w.next_command = self.command;
        if d.ends && !ends {
            // As after a line break.
            w.next_command = self.command + 1;
            self.command += 2;
        }
        // A bracket that stays open here closes in another word, and stays too.
        let kept = d.kept.iter().filter(|_| d.has_sign);
        for &at in d.open.iter().chain(kept) {
            w.leave_out(at);
        }
        // The name of a function starts nothing, but what its block holds in the same word may.
        let has_block = |at: usize| (at..w.len()).any(|i| !w.held(i) && one_of(&w.u, i, b"({"));
        if d.name.is_none_or(has_block) {
            w.program = program_of(w);
        }
    }

    /// The script after a `/c`, from `from` on. The word keeps the switch alone.
    fn script(&mut self, from: usize) -> Option<Text<'a>> {
        let word = self.words.last_mut()?;
        word.u.truncate(2);
        word.places.truncate(2);
        word.quoted.truncate(2);
        word.known.truncate(2);
        word.next_command = word.command;
        word.program = program_of(word);
        // "/c tool a b": the quote that opened before the switch closes after the script.
        let closes = word.held(1) && is(self.t.u, from, b'"');
        cmd_script(self.t, from + usize::from(closes))
    }
}

/// Where a script of cmd ends a command, by its own quotes: it knows the `"`
/// alone, whatever stands before it, and its `^`. A quote that is open where a
/// line break ends a command was none for the shell.
fn cmd_signs(u: &[u16], breaks: &[Break]) -> Vec<Sign> {
    let mut signs = vec![Sign::None; u.len()];
    let mut in_quotes = false;
    let mut has_bracket = false;
    let mut i = 0;
    while let Some(&x) = u.get(i) {
        let escapes = is(u, i, b'^') && !in_quotes;
        match breaks.get(i) {
            Some(Break::Ends | Break::GoesOn) => in_quotes = false,
            Some(Break::Joins(n) | Break::Blank(n)) => {
                i += n + 1;
                continue;
            }
            _ => {}
        }
        if starts_at(u, i, MARK) {
            i += MARK.len();
            continue;
        }
        if escapes {
            i += 2;
            continue;
        }
        in_quotes ^= is(u, i, b'"');
        has_bracket |= is(u, i, b'(') && !in_quotes;
        if !in_quotes && is_operator(x) && !is(u, i, b';') && !is_redirected(u, i) {
            signs[i] = Sign::Operator;
        } else if !in_quotes && has_bracket && is(u, i, b')') && is_before_branch(u, i + 1) {
            signs[i] = Sign::Branch;
        }
        i += 1;
    }
    signs
}

/// Whether `else` or `do` comes next, as in `if 1==1 (tool a) else tool b`.
fn is_before_branch(u: &[u16], i: usize) -> bool {
    let from = skip(u, i, is_blank);
    let to = skip(u, from, is_letter);
    let is_end = to >= u.len() || holds(u, to, is_blank) || is(u, to, b'(');
    is_end && matches!(lower(part(u, from, to)).as_str(), "else" | "do")
}

/// `cmd /c "tool \"a b\""`: quoted for a program and not for cmd, so it is a
/// word like any other.
fn is_escaped_script(u: &[u16], from: usize) -> bool {
    let from = skip(u, from, is_blank);
    let Some(quote) = first(u, from + 1, b'"').filter(|_| is(u, from, b'"')) else {
        return false;
    };
    let slashes = u[..quote].iter().rev();
    slashes.take_while(|&&x| is_backslash(x)).count() % 2 == 1
}

/// The script that follows cmd's `/c`: without the quote it opens with and the
/// one that ends the line, unless the first one closes before a blank:
/// `"C:\a b\c.exe" d`.
fn cmd_script(t: Text<'_>, from: usize) -> Option<Text<'_>> {
    let u = t.u;
    let from = skip(u, from, |x| is_blank(x) || within(x, b"=,;"));
    let end = u.iter().rposition(|&x| !is_blank(x))?;
    if from >= u.len() {
        return None;
    }
    let next = first(u, from + 1, b'"');
    let closes_early = next.is_some_and(|i| i < end && holds(u, i + 1, is_blank));
    if !is(u, from, b'"') || closes_early {
        return Some(t.part(from, u.len(), Shell::Cmd));
    }
    let is_closed = end > from && is(u, end, b'"');
    let to = if is_closed { end } else { u.len() };
    Some(t.part(from + 1, to, Shell::Cmd))
}

// --- The shells ----------------------------------------------------------------------------

/// Which shells read the words that come next: cmd's script starts after its
/// `/c`, one of sh after its `-c`, and PowerShell's after its `-Command` or at
/// its first word that is no switch and no switch's value.
struct Shells {
    cmd: bool,
    powershell: bool,
    sh: bool,
    /// The one that reads the next word.
    last: Shell,
    /// The one whose script has not begun yet.
    awaited: Shell,
    /// The next word is the value of a switch of PowerShell.
    is_value: bool,
    /// Its first word that is no switch begins the script: `powershell`'s, not
    /// `pwsh`'s.
    by_position: bool,
    /// cmd takes the rest of the line as it is.
    is_raw: bool,
    /// The next word, in quotes, is a script; or every word from here on, which
    /// PowerShell joins.
    is_script: bool,
    joins: bool,
    /// A script of PowerShell has begun since this was last read.
    is_new_powershell: bool,
}

/// PowerShell's own switches that take no value.
const POWERSHELL_ALONE: &[&str] = &[
    "noprofile",
    "noninteractive",
    "noexit",
    "nologo",
    "sta",
    "mta",
    "login",
];

impl Shells {
    fn new(shell: Shell) -> Shells {
        Shells {
            cmd: shell == Shell::Cmd,
            powershell: shell == Shell::Pwsh,
            sh: shell == Shell::Sh,
            last: shell,
            awaited: Shell::None,
            is_value: false,
            by_position: false,
            is_raw: false,
            is_script: false,
            joins: false,
            is_new_powershell: false,
        }
    }

    fn any(&self) -> bool {
        self.cmd || self.powershell || self.sh
    }

    fn enter(&mut self, shell: Shell) {
        self.cmd |= shell == Shell::Cmd;
        self.powershell |= shell == Shell::Pwsh;
        self.sh |= shell == Shell::Sh;
        self.last = shell;
        self.awaited = Shell::None;
        self.is_script = true;
        self.joins = shell == Shell::Pwsh;
        self.is_new_powershell = shell == Shell::Pwsh;
    }

    /// Before the word that starts at `i`: whether it is a script when it is in
    /// quotes. The first one after a `-c` is, every one after a `-Command`, and
    /// those that `ssh`, `plink` and `wsl` pass on.
    fn before(&mut self, u: &[u16], i: usize) -> bool {
        let is_argument = self.awaited == Shell::Pwsh && self.by_position && !self.is_value;
        if is_argument && !holds(u, i, is_dash) && !is(u, i, b'/') {
            self.enter(Shell::Pwsh);
        }
        let passed_on = self.last == Shell::Sh && !self.sh;
        std::mem::take(&mut self.is_script) || self.joins || passed_on
    }

    /// After a word, which may be the first of its command.
    fn after(&mut self, w: &Word, is_first: bool) {
        let u = &w.u[..];
        match w.program.as_str() {
            "cmd" | "%comspec%" => self.awaited = Shell::Cmd,
            "bash" | "sh" | "zsh" | "dash" | "ksh" | "ash" => self.awaited = Shell::Sh,
            "powershell" | "pwsh" => {
                self.awaited = Shell::Pwsh;
                self.is_value = false;
                self.by_position = w.program == "powershell";
            }
            "ssh" | "plink" | "wsl" if is_first => self.last = Shell::Sh,
            _ => match self.awaited {
                Shell::Cmd if is(u, 0, b'/') && one_of(u, 1, b"cCkKrR") => {
                    // In a script of PowerShell or sh, those read it first.
                    self.is_raw = !self.powershell && !self.sh;
                    self.enter(Shell::Cmd);
                }
                Shell::Sh if is_script_switch(u) => self.enter(Shell::Sh),
                Shell::Pwsh => self.after_powershell(u),
                _ if !is_switch(u) => self.awaited = Shell::None,
                _ => {}
            },
        }
    }

    fn after_powershell(&mut self, u: &[u16]) {
        let flag = lone_switch(u);
        if is_script_switch(u) {
            self.enter(Shell::Pwsh);
        } else if holds(u, 0, is_dash) && is_short_of(&flag, "file") {
            self.awaited = Shell::None;
        } else {
            let is_short = |x: &&str| flag.len() > 2 && x.starts_with(&flag);
            self.is_value = !flag.is_empty() && !POWERSHELL_ALONE.iter().any(is_short);
        }
    }
}
