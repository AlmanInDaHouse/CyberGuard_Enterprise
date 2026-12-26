//! Which names are a secret's (SPEC-021 §Data contracts §1, *R1. Names*).
//!
//! A name is compared in small letters and without its `_`, `-` and `.`; that
//! form of it is called plain here.

use super::units::{ascii, before, holds, is, is_capital, is_dash, is_small, lower};

/// A name that holds one of these is a secret's, unless what follows the last
/// of them is a [`TAILS`]. The first nine are the names of a password.
const PARTS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "passwort",
    "kennwort",
    "contrasena",
    "contraseña",
    "motdepasse",
    "secret",
    "token",
    "credential",
    "apikey",
    "accesskey",
    "privatekey",
    "accountkey",
    "sharedkey",
    "masterkey",
    "encryptionkey",
    "signingkey",
    "authkey",
    "sessionkey",
    "productkey",
    "licensekey",
    "keymaterial",
    "pskvalue",
];
const PASSWORD_PARTS: usize = 9;

/// What follows the last part when the name speaks of a secret and holds none.
const TAILS: &[&str] = &[
    "file",
    "filename",
    "path",
    "dir",
    "directory",
    "folder",
    "location",
    "stdin",
    "fromstdin",
    "fd",
    "env",
    "envvar",
    "prompt",
    "policy",
    "type",
    "name",
    "url",
    "uri",
    "endpoint",
    "neverexpires",
    "required",
    "req",
    "chg",
    "expired",
    "expires",
    "expiry",
    "expiration",
    "age",
    "maxage",
    "minage",
    "length",
    "minlength",
    "history",
    "ttl",
    "lifetime",
    "helper",
    "provider",
    "store",
    "manager",
    "broker",
    "audience",
    "issuer",
    "scope",
    "format",
    "version",
    "handle",
    "binding",
    "count",
    "limit",
    "size",
    "arn",
    "command",
    "less",
];
const TAIL_ENDINGS: &[&str] = &["stdin", "file", "path", "env"];

/// A name that ends in one of these, digits apart, but for [`NOT_ENDINGS`].
const ENDINGS: &[&str] = &["pass", "pwd", "pw", "psk"];
const NOT_ENDINGS: &[&str] = &[
    "bypass",
    "compass",
    "trespass",
    "overpass",
    "underpass",
    "surpass",
];

/// A name whose last component, digits apart, is one of these.
const COMPONENTS: &[&str] = &[
    "sig",
    "signature",
    "sas",
    "pin",
    "tpmandpin",
    "otp",
    "clave",
    "bearer",
    "auth",
    "passw",
    "passwo",
    "passwor",
];

/// Before a `=` or `:` alone, a name that ends in one of these, or in `key`
/// but for [`NOT_KEYS`].
const SIGN_ENDINGS: &[&str] = &[
    "community",
    "cookie",
    "authconfig",
    "deploycode",
    "dcode",
    "ntlm",
    "nthash",
    "rc4",
    "aes128",
    "aes256",
];
const NOT_KEYS: &[&str] = &[
    "hotkey",
    "monkey",
    "donkey",
    "turkey",
    "publickey",
    "primarykey",
    "foreignkey",
    "partitionkey",
    "sortkey",
    "newkey",
];

const HEADERS: &[&str] = &["authorization", "proxyauthorization", "cookie", "setcookie"];

/// Programs and a switch whose own name reads like a secret's.
const NOT_NAMES: &[&str] = &[
    "pspasswd",
    "pspasswd64",
    "htpasswd",
    "chpasswd",
    "setcredentials",
];

/// First components of a name that asks for a secret or speaks of it.
const ASKING: &[&str] = &[
    "no", "ask", "prompt", "skip", "without", "disable", "enable", "show", "hide", "get", "print",
    "list",
];
const ASKING_STARTS: &[&str] = &["nopass", "askpass"];

/// First components of a command that sets a secret: `change_password bob X`.
const VERBS: &[&str] = &["set", "change", "reset", "add", "update"];

/// What a secret's name asks before its value counts.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// An HTTP header, whose value may begin with a scheme.
    Header,
    /// A secret's name wherever it stands.
    Name,
    /// A secret's name before a `=` or `:` alone.
    Sign,
}

fn is_separator(x: u16) -> bool {
    matches!(ascii(x), b'_' | b'.') || is_dash(x)
}

fn ends_in(name: &str, endings: &[&str]) -> bool {
    endings.iter().any(|x| name.ends_with(x))
}

fn without_digits(name: &str) -> &str {
    name.trim_end_matches(|c: char| c.is_ascii_digit())
}

/// The name in its plain form.
pub(super) fn plain(run: &[u16]) -> String {
    let mut units = run.to_vec();
    units.retain(|&x| !is_separator(x));
    lower(&units)
}

/// The last component, in small letters. A component starts after a `_`, `-`
/// or `.`, or where a capital follows a small letter.
fn last_component(run: &[u16]) -> String {
    let mut i = run.len();
    while i > 0 && !holds(run, i - 1, is_separator) {
        if holds(run, i, is_capital) && holds(run, i - 1, is_small) {
            break;
        }
        i -= 1;
    }
    lower(&run[i..])
}

fn first_component(run: &[u16]) -> String {
    let from = run
        .iter()
        .take_while(|&&x| x == u16::from(b'_') || is_dash(x))
        .count();
    let mut to = from;
    while to < run.len() && !holds(run, to, is_separator) {
        if to > from && holds(run, to, is_capital) && holds(run, before(to), is_small) {
            break;
        }
        to += 1;
    }
    lower(&run[from..to])
}

/// What a plain name says after the last of [`PARTS`] that it holds, if any.
pub(super) fn tail_of(name: &str) -> Option<&str> {
    let end = PARTS
        .iter()
        .filter_map(|part| name.rfind(part).map(|at| at + part.len()))
        .max()?;
    name.get(end..)
}

/// Whether the name is a secret's, and where; `None` for any other.
pub(super) fn secret_kind(run: &[u16]) -> Option<Kind> {
    let name = plain(run);
    let name = name.as_str();
    if name.is_empty() || NOT_NAMES.contains(&name) {
        return None;
    }
    if HEADERS.contains(&name) {
        return Some(Kind::Header);
    }
    if name == "hashes" {
        return Some(Kind::Name);
    }
    if let Some(tail) = tail_of(name) {
        let is_secret = !TAILS.contains(&tail) && !ends_in(tail, TAIL_ENDINGS);
        return is_secret.then_some(Kind::Name);
    }
    let bare = without_digits(name);
    if ends_in(bare, ENDINGS) && !ends_in(bare, NOT_ENDINGS) {
        return Some(Kind::Name);
    }
    let last = last_component(run);
    let last = without_digits(&last);
    if COMPONENTS.contains(&last) {
        return Some(Kind::Name);
    }
    let is_sign = is_key(name) || last == "pat" || ends_in(name, SIGN_ENDINGS);
    is_sign.then_some(Kind::Sign)
}

/// Whether the name is a secret's wherever it stands or before a sign, and no
/// header's.
pub(super) fn is_secret(run: &[u16]) -> bool {
    matches!(secret_kind(run), Some(Kind::Name | Kind::Sign))
}

/// Whether a plain name ends in `key`, digits apart.
pub(super) fn is_key(name: &str) -> bool {
    let bare = without_digits(name);
    bare.ends_with("key") && !ends_in(bare, NOT_KEYS)
}

/// Whether the name asks for a secret or speaks of it, and takes none.
pub(super) fn is_asking(run: &[u16]) -> bool {
    let name = plain(run);
    ASKING.contains(&first_component(run).as_str())
        || ASKING_STARTS.iter().any(|x| name.starts_with(x))
}

/// A command that sets a secret: `change_password`, `reset-admin-password`,
/// `add-authtoken`, `setapikey`.
pub(super) fn is_verb(run: &[u16]) -> bool {
    let name = plain(run);
    if holds(run, 0, is_dash) || tail_of(&name) != Some("") {
        return false;
    }
    let first = first_component(run);
    VERBS.iter().any(|verb| {
        let rest = name.strip_prefix(verb);
        first == *verb || rest.is_some_and(|rest| PARTS.contains(&rest))
    })
}

/// A name that takes the next word without a dash: `password X`,
/// `aws_secret_access_key X`.
pub(super) fn is_bare(run: &[u16]) -> bool {
    let name = plain(run);
    if name == "pass" || name.ends_with("authtoken") {
        return true;
    }
    let has = |c| (0..run.len()).any(|i| is(run, i, c));
    let ends = |parts: &[&str]| parts.iter().any(|x| name.ends_with(x));
    !has(b'-') && (ends(&PARTS[..PASSWORD_PARTS]) || (has(b'_') && tail_of(&name) == Some("")))
}

/// The brackets after these hold a user first.
pub(super) fn takes_user(name: &str) -> bool {
    name.ends_with("credential") || name.ends_with("auth")
}
