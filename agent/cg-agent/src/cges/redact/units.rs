//! UTF-16 code units, in which Windows and the text of SPEC-021 §Data
//! contracts §1 count, and the classes of characters that its *Terms* name.
//!
//! Every function takes any index: no unit stands past the end of a text, and
//! no class holds what is not there.

/// What stands in the place of a secret.
pub(super) const MARK: &str = "<redacted>";

/// The index before `i`; before the first unit, one at which nothing stands.
pub(super) fn before(i: usize) -> usize {
    i.wrapping_sub(1)
}

/// The unit as an ASCII character; NUL stands for every other one.
pub(super) fn ascii(x: u16) -> u8 {
    if x < 0x80 {
        x as u8
    } else {
        0
    }
}

/// Whether `c`, an ASCII character, stands at `i`.
pub(super) fn is(u: &[u16], i: usize, c: u8) -> bool {
    u.get(i) == Some(&u16::from(c))
}

/// Whether one of `set`, ASCII characters, stands at `i`.
pub(super) fn one_of(u: &[u16], i: usize, set: &[u8]) -> bool {
    u.get(i).is_some_and(|&x| within(x, set))
}

/// Whether a character of the class stands at `i`.
pub(super) fn holds(u: &[u16], i: usize, class: fn(u16) -> bool) -> bool {
    u.get(i).is_some_and(|&x| class(x))
}

pub(super) fn within(x: u16, set: &[u8]) -> bool {
    set.iter().any(|&b| u16::from(b) == x)
}

/// The units from `from` to `to`, or as many of them as there are.
pub(super) fn part(u: &[u16], from: usize, to: usize) -> &[u16] {
    u.get(from..to.min(u.len())).unwrap_or_default()
}

/// Whether `text`, ASCII characters, stands at `i` as written.
pub(super) fn starts_at(u: &[u16], i: usize, text: &str) -> bool {
    let text = text.as_bytes();
    // Most places have another first character, and end the search here.
    if text.first().is_some_and(|&c| !is(u, i, c)) {
        return false;
    }
    let rest = u.get(i..).unwrap_or_default();
    rest.len() >= text.len() && rest.iter().zip(text).all(|(&x, &c)| x == u16::from(c))
}

/// Whether `text` ends right before `i`, as written.
pub(super) fn ends_at(u: &[u16], i: usize, text: &str) -> bool {
    i.checked_sub(text.len())
        .is_some_and(|from| starts_at(u, from, text))
}

/// Where `text` first stands from `from` on, as written.
pub(super) fn find(u: &[u16], from: usize, text: &str) -> Option<usize> {
    (from..u.len()).find(|&i| starts_at(u, i, text))
}

/// Where `text`, small ASCII letters, first stands from `from` on in any case.
pub(super) fn find_any_case(u: &[u16], from: usize, text: &str) -> Option<usize> {
    let text = text.as_bytes();
    let is_same = |i: usize, c: u8| u.get(i).is_some_and(|&x| lower_unit(x) == u16::from(c));
    let stands_at = |&i: &usize| text.iter().zip(i..).all(|(&c, i)| is_same(i, c));
    let first = *text.first()?;
    (from..u.len()).find(|i| is_same(*i, first) && stands_at(i))
}

/// Where `c` first stands from `from` on.
pub(super) fn first(u: &[u16], from: usize, c: u8) -> Option<usize> {
    (from..u.len()).find(|&i| is(u, i, c))
}

/// Where `c` last stands before `to`.
pub(super) fn last(u: &[u16], to: usize, c: u8) -> Option<usize> {
    (0..to.min(u.len())).rev().find(|&i| is(u, i, c))
}

/// Where the lines end that can be one value from `from` on: at the first line
/// break after which more than a word stands, since that may be a command. A
/// long base64 has breaks in it.
pub(super) fn value_lines_end(u: &[u16], from: usize) -> usize {
    let has_more = |i: usize| !is_lone_word(part(u, i, first(u, i, b'\n').unwrap_or(u.len())));
    let mut at = from;
    while let Some(end) = first(u, at, b'\n') {
        if has_more(end + 1) {
            return end - usize::from(end > from && is(u, end - 1, b'\r'));
        }
        at = end + 1;
    }
    u.len()
}

/// Whether the text holds one word at most, with blanks around it or not.
pub(super) fn is_lone_word(u: &[u16]) -> bool {
    let word = skip(u, 0, is_blank);
    let end = skip(u, word, |x| !is_blank(x));
    skip(u, end, is_blank) == u.len()
}

/// The first index from `from` on at which no character of the class stands.
pub(super) fn skip(u: &[u16], from: usize, class: impl Fn(u16) -> bool) -> usize {
    let rest = u.get(from..).unwrap_or_default();
    from + rest.iter().take_while(|&&x| class(x)).count()
}

pub(super) fn every(u: &[u16], class: impl Fn(u16) -> bool) -> bool {
    u.iter().all(|&x| class(x))
}

/// The text in small letters, as names, programs and switches are compared.
pub(super) fn lower(u: &[u16]) -> String {
    String::from_utf16_lossy(u).to_lowercase()
}

fn lower_unit(x: u16) -> u16 {
    if x < 0x80 {
        return u16::from(ascii(x).to_ascii_lowercase());
    }
    let mut small = char::from_u32(u32::from(x))
        .into_iter()
        .flat_map(char::to_lowercase);
    match (small.next(), small.next()) {
        (Some(c), None) => u16::try_from(u32::from(c)).unwrap_or(x),
        _ => x,
    }
}

/// The units of a text, a mark counted as one.
pub(super) fn count(u: &[u16]) -> usize {
    let mut count = u.len();
    let mut from = 0;
    while let Some(mark) = find(u, from, MARK) {
        from = mark + MARK.len();
        count -= MARK.len() - 1;
    }
    count
}

/// The text without its marks.
pub(super) fn without_marks(u: &[u16]) -> Vec<u16> {
    let mut out = Vec::with_capacity(u.len());
    let mut i = 0;
    while let Some(&x) = u.get(i) {
        if starts_at(u, i, MARK) {
            i += MARK.len();
        } else {
            out.push(x);
            i += 1;
        }
    }
    out
}

// --- The classes ---------------------------------------------------------------------------

pub(super) fn is_blank(x: u16) -> bool {
    x <= 0x20
}

/// A blank that ends no word but in a script of PowerShell: no-break, en, em,
/// ideographic and the like.
pub(super) fn is_wide_blank(x: u16) -> bool {
    matches!(
        x,
        0xa0 | 0x1680 | 0x2000..=0x200b | 0x202f | 0x205f | 0x3000 | 0xfeff
    )
}

pub(super) fn is_any_blank(x: u16) -> bool {
    is_blank(x) || is_wide_blank(x)
}

pub(super) fn is_digit(x: u16) -> bool {
    ascii(x).is_ascii_digit()
}

pub(super) fn is_hex_digit(x: u16) -> bool {
    ascii(x).is_ascii_hexdigit()
}

pub(super) fn is_letter(x: u16) -> bool {
    ascii(x).is_ascii_alphabetic()
}

pub(super) fn is_small(x: u16) -> bool {
    ascii(x).is_ascii_lowercase()
}

pub(super) fn is_capital(x: u16) -> bool {
    ascii(x).is_ascii_uppercase()
}

pub(super) fn is_letter_or_digit(x: u16) -> bool {
    ascii(x).is_ascii_alphanumeric()
}

pub(super) fn is_curly_double(x: u16) -> bool {
    matches!(x, 0x201c..=0x201e)
}

pub(super) fn is_curly_single(x: u16) -> bool {
    matches!(x, 0x2018..=0x201b)
}

pub(super) fn is_quote(x: u16) -> bool {
    matches!(ascii(x), b'"' | b'\'' | b'`') || is_curly_double(x) || is_curly_single(x)
}

/// Whether one of the two quotes closes the other: a curly one goes with any
/// of its kind.
pub(super) fn is_pair(a: u16, b: u16) -> bool {
    a == b
        || (is_curly_double(a) && is_curly_double(b))
        || (is_curly_single(a) && is_curly_single(b))
}

/// `-` and the three longer ones that PowerShell reads as it.
pub(super) fn is_dash(x: u16) -> bool {
    ascii(x) == b'-' || matches!(x, 0x2013..=0x2015)
}

pub(super) fn is_operator(x: u16) -> bool {
    matches!(ascii(x), b';' | b'&' | b'|')
}

pub(super) fn is_slash(x: u16) -> bool {
    matches!(ascii(x), b'\\' | b'/')
}

pub(super) fn is_backslash(x: u16) -> bool {
    ascii(x) == b'\\'
}

pub(super) fn is_name_character(x: u16) -> bool {
    is_letter_or_digit(x)
        || matches!(ascii(x), b'_' | b'-' | b'.')
        || (x >= 0x80 && !is_wide_blank(x) && !is_quote(x))
}
