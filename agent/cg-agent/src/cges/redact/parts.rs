//! The parts of a line that are lines of their own (SPEC-021 §Data contracts
//! §1, *How the line is read*, 4): what a word holds in quotes, a program that
//! another one starts, a list and the script of an `-EncodedCommand`.

use super::shapes::{
    is_arguments_switch, is_short_of, is_switch, is_whole_path, lone_switch, switch_end,
};
use super::units::{
    before, every, is, is_blank, is_letter_or_digit, is_quote, is_slash, one_of, part, skip, within,
};
use super::words::{arguments_stop, command_end, is_script, Brackets, Place, Shell, Text, Word};

/// What a word holds in quotes, from where to where, when a blank or a quote is
/// left in it; but for a path that is whole, unless it is a script.
pub(super) fn quoted_parts(words: &[Word], k: usize) -> Vec<(usize, usize)> {
    let w = &words[k];
    let mut parts = Vec::new();
    let mut from = 0;
    while w.has_quotes && from < w.len() {
        let to = w.held_end(from);
        let run = part(&w.u, from, to);
        let is_line = !every(run, |x| !is_blank(x) && !is_quote(x)) || w.stop(from, to) < to;
        if is_line && (!is_whole_path(run) || is_script(words, k)) {
            parts.push((from, to));
        }
        from = to + 1;
    }
    parts
}

// --- The script of an -EncodedCommand ------------------------------------------------------

/// A text of its own, whose characters stand for some of the line's.
pub(super) struct Line {
    u: Vec<u16>,
    places: Vec<Place>,
    shell: Shell,
}

impl Line {
    pub fn text(&self) -> Text<'_> {
        Text::new(&self.u, &self.places, self.shell)
    }
}

/// The least characters of base64 that are read.
const LEAST_BASE64: usize = 8;

fn base64_value(x: u16) -> u32 {
    let from = |first: u8, value: u32| u32::from(x) - u32::from(first) + value;
    match u8::try_from(x).unwrap_or(0) {
        b'A'..=b'Z' => from(b'A', 0),
        b'a'..=b'z' => from(b'a', 26),
        b'0'..=b'9' => from(b'0', 52),
        b'+' => 62,
        _ => 63,
    }
}

/// The script that a word's base64 holds as UTF-16 text. Each character stands
/// on the base64 characters that hold its bits.
pub(super) fn decode(w: &Word) -> Option<Line> {
    let n = skip(&w.u, 0, |x| is_letter_or_digit(x) || within(x, b"+/"));
    if n < LEAST_BASE64 {
        return None;
    }
    let mut script = Line {
        u: Vec::new(),
        places: Vec::new(),
        shell: Shell::Pwsh,
    };
    let mut bits = 0;
    let mut held = 0;
    let mut low = None;
    for &x in &w.u[..n] {
        held = ((held << 6) | base64_value(x)) & 0xffff;
        bits += 6;
        if bits < 8 {
            continue;
        }
        bits -= 8;
        let byte = u8::try_from((held >> bits) & 0xff).unwrap_or(0);
        let Some(first) = low.take() else {
            low = Some(byte);
            continue;
        };
        let bit = script.u.len() * 16;
        let last = (bit + 16).div_ceil(6).min(n) - 1;
        script.u.push(u16::from_le_bytes([first, byte]));
        script.places.push(Place {
            from: w.places[bit / 6].from,
            to: w.places[last].to,
        });
    }
    // A cut line ends inside a character: its bits go with the last one.
    script.places.last_mut()?.to = w.places[n - 1].to;
    Some(script)
}

// --- Programs that another starts, and lists -----------------------------------------------

/// The line that a command starts through another, or through a list.
pub(super) enum Started {
    Line(Line),
    Words(Vec<Word>),
}

pub(super) struct Launch {
    pub line: Started,
    /// The words of the command that the line uses up.
    pub used: Vec<usize>,
}

/// What the commands start through `Start-Process P -ArgumentList A`,
/// `Start-Process P A` and `P 'a','b'`, each as the line it would be.
pub(super) fn launches(words: &[Word]) -> Vec<Launch> {
    let mut out = Vec::new();
    let mut a = 0;
    while a < words.len() {
        let b = command_end(words, a);
        out.extend(launch_of(words, a, b));
        a = b;
    }
    out
}

fn launch_of(words: &[Word], a: usize, b: usize) -> Option<Launch> {
    let mut from = a;
    let mut starts = false;
    for (k, w) in words.iter().enumerate().take(b).skip(a) {
        let is_start = w.shell == Shell::Pwsh && w.lower() == "start";
        if is_start || matches!(w.program.as_str(), "start-process" | "saps") {
            from = k + 1;
            starts = true;
        } else if w.program == "new-object" {
            from = k + 1;
        }
    }
    let b = if from > a {
        b.min(arguments_stop(words, from - 1))
    } else {
        b
    };
    let has_arguments = words[a..b].iter().any(|w| is_arguments_switch(&w.u));
    if !starts && !has_arguments {
        return lists(words, a, b);
    }
    let started = Command::read(words, from, b, starts);
    let program = &words[started.program?];
    let (k, given) = started.arguments?;
    if started.program == Some(k) || program.program.is_empty() {
        return None;
    }
    let used = |last: usize| started.program.into_iter().chain(k..last).collect();
    let arguments = given.as_ref().unwrap_or(&words[k]);
    let name = last_segment(program);
    let end = list_end(words, k, b);
    let has_items = has_comma(arguments) || words[k + 1..end].iter().any(has_comma);
    if has_items || (is(&arguments.u, 0, b'@') && (arguments.is_item || end > k + 1)) {
        let rest = words[k + 1..end].iter().flat_map(items);
        let line = std::iter::once(name).chain(items(arguments)).chain(rest);
        return Some(Launch {
            line: Started::Words(line.collect()),
            used: used(end),
        });
    }
    Some(Launch {
        line: Started::Line(joined(&name, arguments)?),
        used: used(k + 1),
    })
}

/// Switches of Start-Process and New-Object that take no value.
const NO_VALUE: &[&str] = &[
    "wait",
    "nonewwindow",
    "passthru",
    "loaduserprofile",
    "usenewenvironment",
    "strict",
];

/// The program that a command starts and its arguments.
#[derive(Default)]
struct Command {
    program: Option<usize>,
    /// The word that holds the arguments, and the part of it that does when a
    /// switch stands before them in it: `-ArgumentList:'a b'`.
    arguments: Option<(usize, Option<Word>)>,
}

impl Command {
    fn read(words: &[Word], from: usize, stop: usize, starts: bool) -> Command {
        let mut found = Command::default();
        let mut by_switch = None;
        let mut has_list = false;
        let mut k = from;
        while k < stop {
            let w = &words[k];
            let end = switch_end(&w.u);
            let flag = lone_switch(&w.u);
            let has_next = k + 1 < stop;
            let is_whole = end == w.len();
            if end == 0 {
                if found.program.is_none() {
                    found.program = Some(k);
                } else if starts && found.arguments.is_none() {
                    found.arguments = Some((k, None));
                }
            } else if is_arguments_switch(&w.u) && (has_next || !is_whole) {
                k += usize::from(is_whole);
                found.arguments = Some((k, (!is_whole).then(|| w.tail(end + 1))));
                has_list = true;
                k = list_end(words, k, stop) - 1;
            } else if is_whole && has_next && is_any_short(&flag, &["filepath", "typename"]) {
                k += 1;
                by_switch = Some(k);
            } else if is_whole && has_next && !is_any_short(&flag, NO_VALUE) {
                k += usize::from(!is_switch(&words[k + 1].u));
            }
            k += 1;
        }
        if by_switch.is_some() {
            // Then the first word that is no switch holds the arguments.
            if let (false, Some(first)) = (has_list, found.program) {
                found.arguments = Some((first, None));
            }
            found.program = by_switch;
        }
        found
    }
}

fn is_any_short(flag: &str, names: &[&str]) -> bool {
    names.iter().any(|name| is_short_of(flag, name))
}

/// The program's name: its last path segment, a word of its own.
fn last_segment(program: &Word) -> Word {
    let slash = program.u.iter().rposition(|&x| is_slash(x));
    program.plain_part(slash.map_or(0, |i| i + 1), program.len())
}

/// The name, a blank and the arguments, as one text.
fn joined(name: &Word, arguments: &Word) -> Option<Line> {
    let (from, to) = arguments.core();
    let to = arguments.stop(from, to);
    let blank = arguments.places.get(from).filter(|_| to > from)?.from;
    let blank = Place {
        from: blank,
        to: blank,
    };
    Some(Line {
        u: [&name.u[..], &[u16::from(b' ')], &arguments.u[from..to]].concat(),
        places: [&name.places[..], &[blank], &arguments.places[from..to]].concat(),
        shell: Shell::None,
    })
}

fn has_comma(w: &Word) -> bool {
    (0..w.len()).any(|i| is(&w.u, i, b',') && !w.held(i))
}

fn ends_in_comma(w: &Word) -> bool {
    let end = before(w.len());
    is(&w.u, end, b',') && !w.held(end)
}

fn begins_with_comma(w: &Word) -> bool {
    is(&w.u, 0, b',') && !w.held(0)
}

/// Where the arguments end that start at word `k`: `'user', 'bob', X`,
/// `user,bob,X` and `@( 'user' , 'bob' )`.
fn list_end(words: &[Word], k: usize, stop: usize) -> usize {
    let from = switch_end(&words[k].u);
    let from = from + usize::from(from > 0);
    let mut end = brackets_end(words, (k, from), stop);
    while end < stop && (ends_in_comma(&words[end - 1]) || begins_with_comma(&words[end])) {
        end += 1;
    }
    end
}

/// After the word that closes the brackets which `@(` or `(` opens at place
/// `at.1` of word `at.0`, or after this one when none does.
fn brackets_end(words: &[Word], at: (usize, usize), stop: usize) -> usize {
    let (k, from) = at;
    let bracket = from + usize::from(is(&words[k].u, from, b'@'));
    let count = |w: &Word, from: usize, c: u8| {
        let is_bracket = |i: &usize| is(&w.u, *i, c) && !w.held(*i);
        (from..w.len()).filter(is_bracket).count()
    };
    let mut open = 0;
    if is(&words[k].u, bracket, b'(') && !words[k].held(bracket) {
        for (m, w) in words.iter().enumerate().take(stop).skip(k) {
            let from = if m == k { from } else { 0 };
            open += count(w, from, b'(');
            open = open.saturating_sub(count(w, from, b')'));
            if open == 0 {
                return m + 1;
            }
        }
        return stop;
    }
    k + 1
}

/// Where a list of texts in quotes ends that starts at word `k`, or `k` when
/// none does.
fn quoted_list_end(words: &[Word], k: usize, stop: usize) -> usize {
    let mut end = if words[k].is_item && words[k].is_list {
        k + 1
    } else {
        k
    };
    let mut m = k;
    while words[m].is_item && ends_in_comma(&words[m]) && m + 1 < stop && words[m + 1].is_item {
        m += 1;
        end = m + 1;
    }
    // @( 'a' , 'b' ), with blanks beside its brackets and commas.
    let mut n = k + 1;
    let mut has_comma = false;
    // Between the brackets of @( ) a line break parts the items too.
    let in_brackets = is(&words[k].u, 0, b'@') && !words[k].held(0);
    let bracket = if in_brackets {
        brackets_end(words, (k, 0), stop)
    } else {
        k
    };
    while n < stop && is_list_part(&words[n - 1]) && is_list_part(&words[n]) {
        let is_joined = ends_in_comma(&words[n - 1]) || begins_with_comma(&words[n]) || n < bracket;
        let is_edge = is_bracket(&words[n - 1], b'(') || is_bracket(&words[n], b')');
        if !is_joined && !is_edge {
            break;
        }
        has_comma |= is_joined;
        n += 1;
    }
    if has_comma {
        end.max(n)
    } else {
        end
    }
}

/// Nothing but texts in quotes, commas and brackets.
fn is_list_part(w: &Word) -> bool {
    (0..w.len()).all(|i| w.held(i) || one_of(&w.u, i, b",@()"))
}

/// Brackets alone, `(` and `@(` or `)`.
pub(super) fn is_bracket(w: &Word, c: u8) -> bool {
    w.len() > 0
        && (0..w.len()).all(|i| !w.held(i) && (is(&w.u, i, c) || (c == b'(' && is(&w.u, i, b'@'))))
}

/// Every list of the command at once, each item a word.
fn lists(words: &[Word], a: usize, b: usize) -> Option<Launch> {
    if !(a..b).any(|k| quoted_list_end(words, k, b) > k) {
        return None;
    }
    let mut line = Vec::new();
    let mut used = Vec::new();
    let mut k = a;
    while k < b {
        let end = quoted_list_end(words, k, b);
        if end == k {
            if !quoted_parts(words, k).is_empty() {
                used.push(k);
            }
            line.push(Word {
                command: 0,
                next_command: 0,
                ..words[k].clone()
            });
            k += 1;
        } else {
            used.extend(k..end);
            line.extend(words[k..end].iter().flat_map(items));
            k = end;
        }
    }
    Some(Launch {
        line: Started::Words(line),
        used,
    })
}

/// What stands between the commas and brackets outside quotes of `@('a','b')`,
/// each a word.
fn items(w: &Word) -> Vec<Word> {
    let is_between = |i: usize| one_of(&w.u, i, b",(@)") && !w.held(i);
    let mut out: Vec<Word> = Vec::new();
    let mut from = 0;
    for i in 0..=w.len() {
        if i == w.len() || is_between(i) {
            if i > from {
                out.push(Word {
                    brackets: Brackets::level(w.brackets.before),
                    ..w.plain_part(from, i)
                });
            }
            from = i + 1;
        }
    }
    if let Some(last) = out.last_mut() {
        last.brackets.fewest = w.brackets.fewest;
    }
    out
}
