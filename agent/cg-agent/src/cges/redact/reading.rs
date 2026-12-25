//! How the words of a line are read, as the C runtime of a Windows program and
//! the shells do (SPEC-021 §Data contracts §1, *How the line is read*, 1 to 3).

use super::breaks::{closes, line_breaks, stops_parsing, verbatim_end, Break};
use super::shapes::{
    is_redirected, is_script_switch, is_short_of, is_switch, lone_switch, program_path_end,
    switch_end, switch_name,
};
use super::units::{
    before, every, find, first, holds, is, is_backslash, is_blank, is_curly_double,
    is_curly_single, is_dash, is_digit, is_letter, is_letter_or_digit, is_operator, is_pair,
    is_quote, is_wide_blank, one_of, skip, starts_at, within, MARK,
};
use super::words::{program_of, Place, Shell, Text, Word};

/// The words of a text. They end at the `/c`, `/k` or `/r` of a cmd that
/// nothing else reads first: the second value is its script, the rest of the
/// line as cmd takes it.
pub(super) fn split(t: Text<'_>) -> (Vec<Word>, Option<Text<'_>>) {
    let by_shell = matches!(t.shell, Shell::Cmd | Shell::Pwsh);
    let breaks = (t.shell != Shell::None).then(|| line_breaks(t, 0, t.shell));
    let mut reader = Reader {
        t,
        ends: by_shell.then(|| shell_operators(t, breaks.as_deref().unwrap_or_default())),
        breaks,
        shells: Shells::new(t.shell),
        i: 0,
        command: 0,
        words: Vec::new(),
    };
    let script = reader.run();
    (reader.words, script)
}

struct Reader<'a> {
    t: Text<'a>,
    /// Where the shell whose script this is ends a command, when it is cmd or
    /// PowerShell.
    ends: Option<Vec<bool>>,
    /// What the first shell that reads the text does at its line breaks.
    breaks: Option<Vec<Break>>,
    shells: Shells,
    i: usize,
    command: usize,
    words: Vec<Word>,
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
            self.find_breaks();
            let is_first = self.words.last().is_none_or(Word::ends_command);
            let mut draft = Draft {
                word: Word {
                    is_data: self.t.is_data
                        && (self.t.shell != Shell::None || self.breaks.is_none()),
                    ..Word::new(self.command, self.shells.last, is_script)
                },
                in_double: false,
                single: None,
                after_mark: None,
                second: 0,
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
            self.find_breaks();
        }
        None
    }

    /// Whether the character ends a word: a blank, and to PowerShell a wide one.
    fn is_end(&self, x: u16) -> bool {
        is_blank(x) || (self.shells.powershell && is_wide_blank(x))
    }

    fn find_breaks(&mut self) {
        if self.breaks.is_none() && self.shells.last != Shell::None {
            self.breaks = Some(line_breaks(self.t, self.i, self.shells.last));
        }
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
        }
        self.i += n;
        if d.word.len() == 2 {
            d.second = self.i;
        }
    }

    /// The units from here to `end` are characters of the word, each as it is.
    fn put_run(&mut self, d: &mut Draft, end: usize, quoted: bool) {
        let run = self.t.part(self.i, end, self.t.shell);
        let before = d.word.len();
        d.word.u.extend_from_slice(run.u);
        d.word.places.extend_from_slice(run.places);
        d.word.quoted.resize(d.word.u.len(), quoted);
        d.word.is_closed = false;
        if before < 2 && d.word.len() >= 2 {
            d.second = self.i + 2 - before;
        }
        self.i = end;
    }

    /// Read on in the word; false where it ends.
    fn step(&mut self, d: &mut Draft) -> bool {
        let is_free = d.is_free();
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
        if self
            .ends
            .as_ref()
            .is_some_and(|x| x.get(self.i) == Some(&true))
        {
            // The shell ends the command here, whatever quotes a program would still read.
            self.operators(d);
            d.in_double = false;
            d.single = None;
            return false;
        }
        // What the program that starts the shell reads as one word is read again.
        let is_passed_on = d.in_double && self.t.shell == Shell::None;
        match self.break_at(self.i) {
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

    /// Whether an operator ends the command here in a script whose operators
    /// [`shell_operators`] did not find.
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
        self.ends.is_none() && ends && !redirects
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
        w.program = program_of(w);
    }

    /// The script after a `/c`, from `from` on. The word keeps the switch alone.
    fn script(&mut self, from: usize) -> Option<Text<'a>> {
        let word = self.words.last_mut()?;
        word.u.truncate(2);
        word.places.truncate(2);
        word.quoted.truncate(2);
        word.next_command = word.command;
        word.program = program_of(word);
        // "/c tool a b": the quote that opened before the switch closes after the script.
        let closes = word.held(1) && is(self.t.u, from, b'"');
        cmd_script(self.t, from + usize::from(closes))
    }
}

/// Where a script of cmd or PowerShell ends a command, by that shell's own
/// quotes: cmd knows the `"` alone, whatever stands before it, and its `^`;
/// PowerShell the `"`, the `'`, the curly ones, which close the straight ones of
/// their kind, its `` ` `` and its `<# #>`. A quote that is open where a line
/// break ends a command was none for the shell.
fn shell_operators(t: Text<'_>, breaks: &[Break]) -> Vec<bool> {
    let u = t.u;
    let is_cmd = t.shell == Shell::Cmd;
    let mut ends = vec![false; u.len()];
    let ends_comment = |&i: &usize| !is_cmd && starts_at(u, i, "#>");
    let last_comment = (0..u.len()).rev().find(ends_comment);
    let mut quote: Option<u16> = None;
    let mut i = 0;
    while let Some(&x) = u.get(i) {
        if is_letter_or_digit(x) {
            i += 1;
            continue;
        }
        let escapes = if is_cmd {
            is(u, i, b'^') && quote.is_none()
        } else {
            is(u, i, b'`') && !quote.is_some_and(|open| closes(open, u16::from(b'\'')))
        };
        match breaks.get(i) {
            Some(Break::Ends | Break::GoesOn) => quote = None,
            Some(Break::Joins(n) | Break::Blank(n)) => {
                i += n + usize::from(is_cmd);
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
        match quote {
            Some(open) if closes(x, open) => {
                let is_doubled = u.get(i + 1).is_some_and(|&next| closes(next, open));
                if !is_cmd && is_doubled {
                    i += 1;
                } else {
                    quote = None;
                }
            }
            Some(_) => {}
            None if begins_comment(u, i) && last_comment >= Some(i + 2) => {
                // What stands in it is no quote and no operator.
                i = find(u, i + 2, "#>").map_or(u.len(), |end| end + 2);
                continue;
            }
            None if !is_cmd && stops_parsing(u, i) && (i == 0 || holds(u, i - 1, is_blank)) => {
                i = verbatim_end(u, i);
                continue;
            }
            None if is(u, i, b'"') || (!is_cmd && is_quote(x)) => quote = Some(x),
            None => {
                let ends_command = is_operator(x) && !(is_cmd && is(u, i, b';'));
                ends[i] = ends_command && !is_redirected(u, i);
            }
        }
        i += 1;
    }
    ends
}

/// PowerShell's `<#` at a word's start.
fn begins_comment(u: &[u16], i: usize) -> bool {
    let is_start = |x: u16| is_blank(x) || is_operator(x) || within(x, b"(){},");
    starts_at(u, i, "<#") && (i == 0 || holds(u, i - 1, is_start))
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
