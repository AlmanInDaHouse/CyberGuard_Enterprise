//! The texts that are events (SPEC-043 §Data contracts §5), and the lines
//! that are not.
//!
//! Each text is hostile: the account that somebody tries by SSH, the one that
//! somebody asks sudo for, a certificate's own words, and the directory and
//! the command of a use of sudo are an attacker's to choose. So a form is
//! matched whole. A line of SSH is read from its end, where the address is,
//! when the name in it is one that the server does not have, which is anybody's
//! to write. That of an account that exists is read from its start: what
//! follows its address may be a text of whoever made the certificate, and
//! OpenSSH cuts a line at 500 bytes (by its source, 9.6 and 10.2), so whoever
//! writes that text chooses how the line ends.
//!
//! What comes out is a name as the line has it. Whether it is sent is
//! `accounts`'s to say.

use std::net::IpAddr;

use super::line::digits;
use super::logon::{LogonResult, Outcome};
use crate::logon::NO_VALUE;

/// What a text turned out to be.
pub enum Reading<T> {
    /// A form of the table, whole.
    Form(T),
    /// It begins as one and is not: counted as not read.
    Broken,
    /// Any other line.
    Other,
}

impl<T> Reading<T> {
    fn whole(form: Option<T>) -> Self {
        form.map_or(Self::Broken, Self::Form)
    }
}

/// The rows S1 to S8 of the table, and S9 of Amendment 2027-01-01.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SshForm {
    /// S1
    Accepted,
    /// S2
    Failed,
    /// S3
    PamFailure,
    /// S4
    InvalidUser,
    /// S5
    NotAllowed,
    /// S6
    AccessDenied,
    /// S7
    TooManyTries,
    /// S8
    Left,
    /// S9: PAM's line of the right password of an expired account.
    AccountExpired,
}

impl SshForm {
    /// What the row gives, before §6 looks the account up.
    pub fn result(self) -> LogonResult {
        LogonResult::Refused(match self {
            Self::Accepted => return LogonResult::Accepted,
            Self::Failed | Self::PamFailure | Self::TooManyTries => Outcome::WrongCredential,
            Self::InvalidUser => Outcome::NoSuchAccount,
            Self::NotAllowed | Self::AccessDenied | Self::AccountExpired => Outcome::NotAllowed,
            Self::Left => Outcome::Unknown,
        })
    }
}

/// A line of SSH that is an event.
pub struct SshLine<'a> {
    pub form: SshForm,
    /// `-` when the line names none.
    pub method: &'a str,
    pub name: &'a str,
    /// The line calls the account *invalid*: it is not there, or the
    /// configuration keeps it out.
    pub invalid: bool,
    pub address: Option<IpAddr>,
}

/// The method of S3 and S9. Their line does not name it, and nothing else
/// writes that line.
const QUESTIONS: &str = "keyboard-interactive/pam";

/// The longest name before an address that makes a form: OpenSSH writes a
/// hundred bytes of it, each as four at most (by its source, 9.6 and 10.2).
const LONGEST_NAME: usize = 400;

/// What stands between a name and an address.
const FROM: &str = " from ";

/// How a line that ends a connection begins (§Operational §4), S6 apart.
const ENDS: [&str; 4] = [
    "Connection closed by ",
    "Connection reset by ",
    "Disconnected from ",
    "Disconnecting ",
];

const ACCESS_DENIED: &str = "fatal: Access denied for user ";
const INVALID: &str = "invalid user ";
const AUTHENTICATING: &str = "authenticating user ";

/// Read a line of OpenSSH's server.
pub fn ssh(message: &str) -> Reading<SshLine<'_>> {
    use SshForm::*;

    if let Some((method, rest)) = by_a_method(message, "Accepted ") {
        let line = is_method(method).then(|| accepted(method, rest)).flatten();
        return Reading::whole(line);
    }
    if let Some((method, rest)) = by_a_method(message, "Failed ") {
        if method == "none" {
            return Reading::Other;
        }
        let line = is_method(method).then(|| failed(method, rest)).flatten();
        return Reading::whole(line);
    }
    if let Some(rest) = message.strip_prefix("error: PAM: ") {
        return by_pam(rest);
    }
    if let Some(rest) = message.strip_prefix("Invalid user ") {
        return Reading::whole(with_an_address(InvalidUser, NO_VALUE, rest, endpoint));
    }
    if let Some(rest) = message.strip_prefix("User ") {
        return if rest.contains(" not allowed") {
            Reading::whole(not_allowed(rest))
        } else {
            Reading::Other
        };
    }
    if let Some(rest) = message.strip_prefix(ACCESS_DENIED) {
        let name = rest.strip_suffix(" by PAM account configuration [preauth]");
        return Reading::whole(name.map(|name| SshLine {
            form: AccessDenied,
            method: NO_VALUE,
            name,
            invalid: false,
            address: None,
        }));
    }
    if let Some(rest) = message.strip_prefix("error: maximum authentication attempts exceeded for ")
    {
        // This line is escaped twice, so such a name takes more of it. S4 has
        // told that connection.
        if rest.starts_with(INVALID) {
            return Reading::Other;
        }
        let rest = rest.strip_suffix(" ssh2 [preauth]");
        let line = rest.and_then(|rest| with_an_address(TooManyTries, NO_VALUE, rest, endpoint));
        return Reading::whole(line);
    }
    // *Disconnecting* ends a connection, and is no row of the table.
    for end in &ENDS[..3] {
        let rest = message.strip_prefix(end);
        if let Some(rest) = rest.and_then(|rest| rest.strip_prefix(AUTHENTICATING)) {
            return Reading::whole(left(rest));
        }
    }
    Reading::Other
}

/// `<word><m> for `, and what follows.
fn by_a_method<'a>(message: &'a str, word: &str) -> Option<(&'a str, &'a str)> {
    let (method, rest) = message.strip_prefix(word)?.split_once(' ')?;
    Some((method, rest.strip_prefix("for ")?))
}

/// A method as the server of events takes it (SPEC-042 §Data contracts §4).
fn is_method(text: &str) -> bool {
    let of_a_method = |byte: u8| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'/'
    };
    (1..=64).contains(&text.len()) && text.bytes().all(of_a_method)
}

/// S1's `<n> from <a> port <p> ssh2`, and anything after. Its address is at
/// the first ` from `: one further on is of a certificate's own text.
fn accepted<'a>(method: &'a str, rest: &'a str) -> Option<SshLine<'a>> {
    let (name, tail) = rest.split_once(FROM)?;
    let (from, tail) = tail.split_once(' ')?;
    let (number, tail) = tail.strip_prefix("port ")?.split_once(' ')?;
    let whole = is_port(number) && tail.starts_with("ssh2");
    Some(SshLine {
        form: SshForm::Accepted,
        method,
        name,
        invalid: false,
        address: Some(address(from).filter(|_| whole)?),
    })
}

/// S2's `[invalid user ]<n> from <a> port <p> ssh2`, alone or with a colon
/// and a key's type and fingerprint.
fn failed<'a>(method: &'a str, rest: &'a str) -> Option<SshLine<'a>> {
    with_an_address(SshForm::Failed, method, rest, |tail| {
        let (from, key) = tail.split_once(" ssh2")?;
        let whole = match key.strip_prefix(": ") {
            Some(key) => key
                .split_once(' ')
                .is_some_and(|(kind, print)| !kind.is_empty() && is_word(print)),
            None => key.is_empty(),
        };
        endpoint(from).filter(|_| whole)
    })
}

/// S3 and S9: `<reason> for <n> from <a>`, with the reason that PAM gives.
fn by_pam(rest: &str) -> Reading<SshLine<'_>> {
    for (reason, form) in [
        ("Authentication failure for ", SshForm::PamFailure),
        ("User account has expired for ", SshForm::AccountExpired),
    ] {
        let Some(rest) = rest.strip_prefix(reason) else {
            continue;
        };
        // The try of an account that is not there has a *Failed* of its own.
        if rest.starts_with("illegal user ") {
            return Reading::Other;
        }
        return Reading::whole(with_an_address(form, QUESTIONS, rest, address));
    }
    let another_reason = rest
        .split_once(" for ")
        .is_some_and(|(_, who)| who.contains(FROM));
    if another_reason {
        Reading::Broken
    } else {
        Reading::Other
    }
}

/// S5's `<n> [from <a> ]not allowed because ...`.
fn not_allowed(rest: &str) -> Option<SshLine<'_>> {
    let (who, _) = rest.split_once(" not allowed because ")?;
    let (name, address) = match who.split_once(FROM) {
        Some((name, from)) => (name, Some(address(from)?)),
        None => (who, None),
    };
    Some(SshLine {
        form: SshForm::NotAllowed,
        method: NO_VALUE,
        name,
        invalid: false,
        address,
    })
}

/// S8's `<n> <a> port <p> [preauth]`.
fn left(rest: &str) -> Option<SshLine<'_>> {
    let (who, number) = rest.strip_suffix(" [preauth]")?.rsplit_once(" port ")?;
    let (name, from) = who.rsplit_once(' ')?;
    Some(SshLine {
        form: SshForm::Left,
        method: NO_VALUE,
        name,
        invalid: false,
        address: Some(address(from).filter(|_| is_port(number))?),
    })
}

/// A refusal's `[invalid user ]<n> from `, and a tail that has to be whole
/// with its address.
fn with_an_address<'a>(
    form: SshForm,
    method: &'a str,
    rest: &'a str,
    address: impl FnOnce(&str) -> Option<IpAddr>,
) -> Option<SshLine<'a>> {
    // S4 says it of every name, so there the same words are the name's.
    let (rest, invalid) = match rest.strip_prefix(INVALID) {
        Some(rest) if form == SshForm::Failed => (rest, true),
        _ => (rest, form == SshForm::InvalidUser),
    };
    // The last ` from ` is the address's where the name is anybody's to write.
    // An account that exists has none in its name, so there it is the first
    // one; and so it is with a key, whose own text follows the address.
    let (name, tail) = if invalid && !has_a_key(method) {
        rest.rsplit_once(FROM)?
    } else {
        rest.split_once(FROM)?
    };
    let address = address(tail)?;
    (name.len() <= LONGEST_NAME).then_some(SshLine {
        form,
        method,
        name,
        invalid,
        address: Some(address),
    })
}

/// Whether a line by this method may go on after the address with a text of
/// the key's or of the client's: any but these.
fn has_a_key(method: &str) -> bool {
    !(method == NO_VALUE || method == "password" || method.starts_with("keyboard-interactive"))
}

/// `<a> port <p>`, and nothing else.
fn endpoint(text: &str) -> Option<IpAddr> {
    let (from, number) = text.split_once(" port ")?;
    address(from).filter(|_| is_port(number))
}

/// An address, without the zone that a local one of IPv6 has; an IPv4 one
/// inside IPv6 is itself.
fn address(text: &str) -> Option<IpAddr> {
    match text.split_once('%') {
        Some((text, zone)) if is_word(zone) => text.parse().ok().map(IpAddr::V6),
        Some(_) => None,
        None => text.parse().ok().map(|from: IpAddr| from.to_canonical()),
    }
}

fn is_port(text: &str) -> bool {
    digits::<u16>(text).is_some()
}

fn is_word(text: &str) -> bool {
    !text.is_empty() && !text.contains(char::is_whitespace)
}

/// Whether a line of root's ends its connection (§Operational §4).
pub fn ends_a_connection(message: &str) -> bool {
    ENDS.iter().any(|end| message.starts_with(end)) || message.starts_with(ACCESS_DENIED)
}

/// Whether it is one of the two lines that OpenSSH writes at the end of every
/// session, when it is no longer root (Amendment 2027-01-01, item 2).
pub fn ends_a_session(message: &str) -> bool {
    ["Received disconnect from ", "Disconnected from user "]
        .iter()
        .any(|end| message.starts_with(end))
}

/// The address of a line that ends the connection of `name`. The name is an
/// account's, known from another line: it is read up to it, since a reason
/// that the one who tries writes may follow the address.
pub fn address_of_an_end(message: &str, name: &str) -> Option<IpAddr> {
    let rest = ENDS.iter().find_map(|end| message.strip_prefix(end))?;
    let rest = rest
        .strip_prefix(INVALID)
        .or_else(|| rest.strip_prefix(AUTHENTICATING))?;
    let (from, _) = rest
        .strip_prefix(name)?
        .strip_prefix(' ')?
        .split_once(" port ")?;
    address(from)
}

/// The account that a use of sudo turns into, as its line has it.
#[derive(Clone, Copy)]
pub enum Target<'a> {
    Named(&'a str),
    /// The line has none, or can be read in two ways.
    NotKnown,
    /// sudo says that it is not there.
    Absent,
}

/// A line of sudo's that says something.
pub enum SudoLine<'a> {
    /// U1: an accepted use, by PAM's line.
    Session { target: &'a str },
    /// U2: a wrong password, by PAM's line.
    WrongPassword,
    /// U3: classic sudo's own line of a refusal.
    Refusal {
        outcome: Outcome,
        target: Target<'a>,
    },
    /// Classic sudo's own line of a wrong password, which U2 has told.
    AlreadyTold,
    /// sudo's own line of an accepted use, which U1 tells.
    OwnAccepted,
    /// The later part of a long line.
    LaterPart,
}

/// Read a line of sudo's.
pub fn sudo(message: &str) -> Reading<SudoLine<'_>> {
    if is_a_later_part(message) {
        return Reading::Form(SudoLine::LaterPart);
    }
    if let Some(rest) = message.strip_prefix("pam_unix(sudo") {
        let rest = rest.strip_prefix("-i").unwrap_or(rest);
        if let Some(rest) = rest.strip_prefix(":session): session opened") {
            return Reading::whole(session(rest));
        }
        if let Some(rest) = rest.strip_prefix(":auth): authentication failure") {
            return Reading::whole(rest.starts_with(';').then_some(SudoLine::WrongPassword));
        }
    }
    // Nothing that PAM's modules write is a line of sudo's own. They begin it
    // with their name and a parenthesis, where sudo has a space after the
    // user's, which may be one like theirs.
    let module = message
        .strip_prefix("pam_")
        .and_then(|rest| rest.split_once('('));
    if module.is_some_and(|(module, _)| !module.contains(' ')) {
        return Reading::Other;
    }
    let Some(rest) = after_the_user(message) else {
        return Reading::Other;
    };
    if begins_with_a_field(rest) {
        return Reading::Form(SudoLine::OwnAccepted);
    }
    Reading::whole(refusal(message, rest))
}

/// Whether it is the later part of a long line: classic sudo's, or sudo-rs's.
pub fn is_a_later_part(message: &str) -> bool {
    message.starts_with("[...]")
        || after_the_user(message).is_some_and(|rest| rest.starts_with("(command continued)"))
}

/// What sudo's own line has after `<n> : `. The name is not looked at: the
/// person is the one that the kernel gave.
fn after_the_user(message: &str) -> Option<&str> {
    let (name, rest) = message.trim_start_matches(' ').split_once(" : ")?;
    (!name.is_empty()).then(|| rest.trim_start_matches(' '))
}

/// Whether a field (`TTY=`, `PWD=`) stands in the reason's place.
fn begins_with_a_field(rest: &str) -> bool {
    rest.split_once('=').is_some_and(|(field, _)| {
        !field.is_empty() && field.bytes().all(|byte| byte.is_ascii_uppercase())
    })
}

/// U1's ` for user <n>(uid=<number>) by ...`.
fn session(rest: &str) -> Option<SudoLine<'_>> {
    const NUMBER: &str = "(uid=";
    let rest = rest.strip_prefix(" for user ")?;
    rest.match_indices(NUMBER).find_map(|(at, _)| {
        let (number, _) = rest[at + NUMBER.len()..].split_once(") by ")?;
        digits::<u32>(number)?;
        Some(SudoLine::Session {
            target: &rest[..at],
        })
    })
}

/// U3's `<reason> ;` and the rest.
fn refusal<'a>(message: &'a str, rest: &'a str) -> Option<SudoLine<'a>> {
    let (reason, _) = rest
        .split_once(" ; ")
        .or_else(|| Some((rest.strip_suffix(" ;")?, "")))?;
    let tries = reason.split_once(" incorrect password attempt");
    if tries.is_some_and(|(tries, _)| digits::<u32>(tries).is_some()) {
        return Some(SudoLine::AlreadyTold);
    }
    let (outcome, target) = match reason {
        "user NOT in sudoers" | "user NOT authorized on host" | "command not allowed" => {
            (Outcome::NotAllowed, target(message))
        }
        _ if reason.starts_with("unknown user ") => (Outcome::Unknown, Target::Absent),
        _ => (Outcome::Unknown, target(message)),
    };
    Some(SudoLine::Refusal { outcome, target })
}

/// The `USER=` of a line that has exactly one, when it is a field of it,
/// whole: between `; ` and ` ;`.
fn target(message: &str) -> Target<'_> {
    const USER: &str = "USER=";
    let (before, after) = match message.split_once(USER) {
        Some((before, after)) if !after.contains(USER) => (before, after),
        _ => return Target::NotKnown,
    };
    let name = after
        .split_once(" ; ")
        .map(|(name, _)| name)
        .or_else(|| after.strip_suffix(" ;"));
    match name {
        Some(name) if !name.is_empty() && before.ends_with(" ; ") => Target::Named(name),
        _ => Target::NotKnown,
    }
}
