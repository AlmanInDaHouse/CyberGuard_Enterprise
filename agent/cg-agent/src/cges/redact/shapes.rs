//! What the text of a word is: a switch, an address, a harmless value, a port
//! (SPEC-021 §Data contracts §1, *Terms* and *What no rule hides*).

use super::names::secret_kind;
use super::units::{
    before, ends_at, every, find, first, holds, is, is_blank, is_dash, is_digit, is_hex_digit,
    is_letter, is_letter_or_digit, is_name_character, is_quote, is_slash, last, lower, one_of,
    part, skip, starts_at, within, without_marks, MARK,
};

// --- Switches ------------------------------------------------------------------------------

/// Letters and hyphens of a switch's name at most.
const SWITCH_LETTERS: usize = 40;

fn dashes(u: &[u16]) -> usize {
    if is(u, 0, b'/') {
        return 1;
    }
    (0..2).take_while(|&i| holds(u, i, is_dash)).count()
}

/// Where the name of a switch ends, at the end of the word or at its first `:`
/// or `=`; 0 when the word is no switch.
pub(super) fn switch_end(u: &[u16]) -> usize {
    let from = dashes(u);
    if from == 0 || from >= u.len() {
        return 0;
    }
    if u.len() == from + 1 && (holds(u, from, is_digit) || is(u, from, b'?')) {
        return u.len();
    }
    if !holds(u, from, is_letter) {
        return 0;
    }
    let to = skip(u, from, |x| is_letter(x) || x == u16::from(b'-'));
    let is_name = to - from <= SWITCH_LETTERS && (to == u.len() || one_of(u, to, b":="));
    if is_name {
        to
    } else {
        0
    }
}

pub(super) fn is_switch(u: &[u16]) -> bool {
    switch_end(u) > 0
}

/// The name of a switch without its dashes, as written; nothing for a word
/// that is no switch.
pub(super) fn switch_name(u: &[u16]) -> &[u16] {
    let from = skip(u, 0, |x| x == u16::from(b'/') || is_dash(x));
    part(u, from, switch_end(u))
}

/// The name, in small letters, of a word that is a switch whole; nothing for
/// any other word.
pub(super) fn lone_switch(u: &[u16]) -> String {
    if switch_end(u) == u.len() {
        lower(switch_name(u))
    } else {
        String::new()
    }
}

/// Whether `full` begins with a name that is not empty: how PowerShell reads a
/// short form.
pub(super) fn is_short_of(name: &str, full: &str) -> bool {
    !name.is_empty() && full.starts_with(name)
}

/// A switch whose argument is a script, in which blanks separate words: `/c`,
/// `/k`, `/r`, `/tr`; `-c`, `-lc`, `-ic`; `-Command` and its short forms.
pub(super) fn is_script_switch(u: &[u16]) -> bool {
    let name = lone_switch(u);
    let name = name.as_str();
    if name == "c" {
        return true;
    }
    if is(u, 0, b'/') {
        return matches!(name, "k" | "r" | "tr");
    }
    matches!(name, "lc" | "ic") || (name.len() > 1 && is_short_of(name, "command"))
}

/// `-EncodedCommand` or a short form of it.
pub(super) fn is_encoded_switch(u: &[u16]) -> bool {
    let name = lone_switch(u);
    name == "ec" || is_short_of(&name, "encodedcommand")
}

/// `-ArgumentList`, a short form of it or its alias `-Args`, a value joined to
/// it or not.
pub(super) fn is_arguments_switch(u: &[u16]) -> bool {
    let name = lower(switch_name(u));
    let is_short = name.len() > 1 && is_short_of(&name, "argumentlist");
    holds(u, 0, is_dash) && (name == "args" || is_short)
}

/// The words that a redirection takes: 1 (`>nul`, `2>&1`), 2 (`> file`), or 0
/// for a word that is none.
pub(super) fn redirection(u: &[u16]) -> usize {
    let from = usize::from(holds(u, 0, is_digit));
    if starts_at(u, 0, MARK) || !one_of(u, from, b"<>") {
        return 0;
    }
    let to = skip(u, from, |x| within(x, b"<>"));
    if to == u.len() {
        2
    } else {
        1
    }
}

// --- Addresses -----------------------------------------------------------------------------

const PROGRAM_ENDINGS: &[&str] = &["exe", "com", "cmd", "bat", "ps1", "vbs"];
const REGISTRY_ROOTS: &[&str] = &["hklm\\", "hklm:", "hkcu\\", "hkcu:", "hkey_"];

/// It begins as a file's path does: `C:\k`, `\\srv\k`, `.\k`, `..\k`, `~/k`,
/// `%TEMP%\k`.
pub(super) fn is_file_path(u: &[u16]) -> bool {
    if holds(u, 0, is_letter) && is(u, 1, b':') && holds(u, 2, is_slash) {
        return true;
    }
    if starts_at(u, 0, "\\\\") || (one_of(u, 0, b".~") && holds(u, 1, is_slash)) {
        return true;
    }
    if starts_at(u, 0, "..") && holds(u, 2, is_slash) {
        return true;
    }
    if !is(u, 0, b'%') {
        return false;
    }
    let is_variable =
        |end| end > 1 && holds(u, end + 1, is_slash) && every(&u[1..end], is_name_character);
    first(u, 1, b'%').is_some_and(is_variable)
}

/// It begins as a file's path does, or one of the registry.
pub(super) fn is_path(u: &[u16]) -> bool {
    REGISTRY_ROOTS.contains(&lower(part(u, 0, 5)).as_str()) || is_file_path(u)
}

/// A whole web address or path, marks and wildcards in it or not.
pub(super) fn is_address(word: &[u16]) -> bool {
    let u = &without_marks(word)[..];
    match find(u, 0, "://") {
        Some(at) if at > 0 => {
            every(&u[..at], |x| is_letter_or_digit(x) || within(x, b"+-"))
                && every(u, |x| !is_blank(x) && !is_quote(x))
        }
        _ => is_path(u) && u.len() > 2 && every(u, |x| !within(x, b"\"<>|;")),
    }
}

/// What a user's switch takes: no address, but `.\bob`, a user of the
/// computer, is one.
pub(super) fn is_user(u: &[u16]) -> bool {
    let name = part(u, 2, first(u, 0, b':').unwrap_or(u.len()));
    !is_address(u) || (starts_at(u, 0, ".\\") && every(name, |x| !is_slash(x)))
}

/// Where the program ends that begins at `i` of a line without quotes, when a
/// path with blanks may name it, as Windows finds it.
pub(super) fn program_path_end(u: &[u16], i: usize) -> Option<usize> {
    let from_drive = holds(u, i, is_letter) && is(u, i + 1, b':') && holds(u, i + 2, is_slash);
    if !from_drive && !starts_at(u, i, "\\\\") {
        return None;
    }
    for j in i + 2..u.len() {
        let before_switch =
            holds(u, j, is_blank) && (holds(u, j + 1, is_dash) || is(u, j + 1, b'/'));
        if one_of(u, j, b"\"<>|*?:\n") || before_switch {
            return None;
        }
        let end = j + 4;
        if is(u, j, b'.') && is_program_ending(part(u, j + 1, end)) {
            let is_end = end >= u.len() || holds(u, end, is_blank) || is(u, end, b'"');
            if is_end {
                return Some(end);
            }
        }
    }
    None
}

fn is_program_ending(u: &[u16]) -> bool {
    PROGRAM_ENDINGS.contains(&lower(u).as_str())
}

/// A file's path that is the whole word, blanks and all, and starts nothing.
pub(super) fn is_whole_path(u: &[u16]) -> bool {
    let is_part_of_path = |i: usize| {
        if !holds(u, i, is_blank) {
            return !one_of(u, i, b"\"<>|*?=:");
        }
        let after_program = i >= 4 && is(u, i - 4, b'.') && is_program_ending(part(u, i - 3, i));
        !holds(u, i + 1, is_dash) && !is(u, i + 1, b'/') && !after_program
    };
    is_file_path(u) && (2..u.len()).all(is_part_of_path)
}

/// A file's path with nothing in it that ends a word.
pub(super) fn is_plain_path(u: &[u16]) -> bool {
    is_file_path(u) && every(u, |x| !is_blank(x) && !is_quote(x) && !within(x, b"<>"))
}

const KEY_FILES: &[&str] = &[
    "pem", "key", "pfx", "p12", "ppk", "crt", "cer", "der", "jks", "pub", "json", "txt",
];

/// What names a key and holds none: an address, or a key's file by its ending.
pub(super) fn is_key_place(u: &[u16]) -> bool {
    let is_file = last(u, u.len(), b'.')
        .is_some_and(|at| at > 0 && KEY_FILES.contains(&lower(&u[at + 1..]).as_str()));
    is_file || is_path(u) || is_address(u)
}

pub(super) fn is_drive(u: &[u16]) -> bool {
    u.len() == 2 && holds(u, 0, is_letter) && is(u, 1, b':')
}

/// `LPT1` or `COM1`, with its `:` or without it.
pub(super) fn is_device(u: &[u16]) -> bool {
    let ends = u.len() == 4 || (u.len() == 5 && is(u, 4, b':'));
    ends && matches!(lower(part(u, 0, 3)).as_str(), "lpt" | "com") && holds(u, 3, is_digit)
}

/// `\\host\share` and below it.
pub(super) fn is_network_share(u: &[u16]) -> bool {
    let rest = without_marks(u);
    starts_at(u, 0, "\\\\")
        && u.len() > 2
        && every(part(&rest, 2, rest.len()), |x| !within(x, b"\"/:*?<>|;"))
}

/// `//host/share`, as smbclient writes it.
pub(super) fn is_slashed_share(u: &[u16]) -> bool {
    starts_at(u, 0, "//") && every(u, |x| !is_blank(x) && !is_quote(x))
}

pub(super) fn is_web_share(u: &[u16]) -> bool {
    let text = lower(u);
    (text.starts_with("http://") || text.starts_with("https://"))
        && every(u, |x| !is_blank(x) && !is_quote(x) && x != u16::from(b'@'))
}

// --- Values --------------------------------------------------------------------------------

const HARMLESS: &[&str] = &[
    "*",
    "-",
    "true",
    "false",
    "yes",
    "no",
    "y",
    "n",
    "none",
    "null",
    "clear",
    "$true",
    "$false",
    "$null",
    "basic",
    "digest",
    "kerberos",
    "negotiate",
    "ntlm",
    "convertto-securestring",
    "get-credential",
    "read-host",
    "get-content",
    "import-clixml",
    "new-object",
];

/// A value that is no secret, brackets apart.
pub(super) fn is_harmless(value: &[u16]) -> bool {
    let mut from = 0;
    while from + 1 < value.len() && one_of(value, from, b"($@&{") {
        if is(value, from, b'$') && !is(value, from + 1, b'(') {
            break;
        }
        from += 1;
    }
    let mut to = value.len();
    while to > from && one_of(value, to - 1, b")};,") {
        to -= 1;
    }
    let text = lower(&value[from..to]);
    // 0 and 1, however long: 0x1, 00000001.
    let number = text.strip_prefix("0x").unwrap_or(&text);
    let is_bit = matches!(number.trim_start_matches('0'), "" | "1") && !number.is_empty();
    // *.xml, after `findstr password`.
    let is_wildcard = text.strip_prefix("*.").is_some_and(|ending| {
        (1..=5).contains(&ending.len()) && ending.bytes().all(|b| b.is_ascii_alphanumeric())
    });
    // docker build --secret id=x,env=Y
    HARMLESS.contains(&text.as_str()) || is_bit || is_wildcard || text.starts_with("id=")
}

/// A port, or a list of hosts with theirs: up to five digits before the end or
/// a comma.
pub(super) fn is_port(u: &[u16]) -> bool {
    let digits = skip(u, 0, is_digit);
    u.is_empty()
        || (u.len() == 1 && is(u, 0, b'*'))
        || ((1..=5).contains(&digits) && (digits == u.len() || is(u, digits, b',')))
}

/// What `-p` takes when it is no password: `8080`, `8080:80`,
/// `127.0.0.1:80:80/tcp`, `20-25`.
pub(super) fn is_port_map(u: &[u16]) -> bool {
    let text = lower(u);
    let ports = text
        .strip_suffix("/tcp")
        .or_else(|| text.strip_suffix("/udp"))
        .unwrap_or(&text);
    let is_number = ports.bytes().all(|b| b.is_ascii_digit());
    ports.starts_with(|c: char| c.is_ascii_digit())
        && ports
            .bytes()
            .all(|b| b.is_ascii_digit() || b":.,-".contains(&b))
        && (!is_number || ports.len() <= 5)
}

/// The data of a DWORD or a QWORD.
pub(super) fn is_number(u: &[u16]) -> bool {
    let from = if starts_at(u, 0, "0x") { 2 } else { 0 };
    !u.is_empty() && every(&u[from..], is_hex_digit)
}

/// Keys that may follow a password in a connection string, without blanks, `_`
/// and `-`.
const CONNECTION_KEYS: &[&str] = &[
    "server",
    "datasource",
    "address",
    "addr",
    "networkaddress",
    "database",
    "initialcatalog",
    "dbname",
    "userid",
    "uid",
    "user",
    "username",
    "trustedconnection",
    "integratedsecurity",
    "encrypt",
    "trustservercertificate",
    "port",
    "host",
    "hostname",
    "driver",
    "dsn",
    "provider",
    "connectiontimeout",
    "connecttimeout",
    "timeout",
    "commandtimeout",
    "pooling",
    "maxpoolsize",
    "minpoolsize",
    "applicationname",
    "app",
    "multipleactiveresultsets",
    "persistsecurityinfo",
    "sslmode",
    "charset",
    "endpoint",
    "endpointsuffix",
    "accountname",
    "defaultendpointsprotocol",
    "blobendpoint",
    "sharedaccesskeyname",
    "entitypath",
    "deviceid",
    "role",
    "schema",
    "warehouse",
    "account",
    "domain",
];

/// Whether a connection string's key, or a secret's name, and its `=` start at
/// `i`.
pub(super) fn is_connection_key_at(u: &[u16], i: usize) -> bool {
    let blank = u16::from(b' ');
    let to = skip(part(u, i, i + 41), 0, |x| {
        is_name_character(x) || x == blank
    }) + i;
    if !is(u, to, b'=') {
        return false;
    }
    let without = |apart: &[u8]| -> Vec<u16> {
        let units = part(u, i, to).iter().copied();
        units.filter(|&x| !within(x, apart)).collect()
    };
    CONNECTION_KEYS.contains(&lower(&without(b" _-")).as_str())
        || secret_kind(&without(b" ")).is_some()
}

/// Whether a name and its `=` start at `i`, with no blank between.
pub(super) fn is_name_and_sign_at(u: &[u16], i: usize) -> bool {
    let to = skip(part(u, i, i + 65), 0, is_name_character) + i;
    to > i && is(u, to, b'=')
}

/// The last run of a name's characters: `password` of `/db/password`.
pub(super) fn last_name(u: &[u16]) -> &[u16] {
    let kept = u.iter().rev().take_while(|&&x| is_name_character(x));
    &u[u.len() - kept.count()..]
}

/// Whether the `&` at `i` belongs to a redirection, as in `2>&1`. A mark's `>`
/// redirects nothing.
pub(super) fn is_redirected(u: &[u16], i: usize) -> bool {
    is(u, i, b'&') && one_of(u, before(i), b"<>") && !ends_at(u, i, MARK)
}
