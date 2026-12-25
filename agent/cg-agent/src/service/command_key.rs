//! The server's command key as the setup gives it to the agent (SPEC-024's
//! second Amendment 2026-12-25, points 1 and 3): the value, which the setup
//! and the service check with this one rule; the start argument that carries
//! it, `--command-key=<value>`; and its write to `response.json` during
//! `START_PENDING`, after which the start goes on as any other.
//!
//! Only a holder of the service's start right, SYSTEM or an administrator, can
//! pass the argument, and the SCM keeps none: a restart by the failure actions
//! gives no key and changes nothing. The key is public. No line repeats a
//! value all the same: one in the wrong place could be a token.

use crate::errors::EnrollmentError;
use crate::response::state::{PinChange, State, StateFile};
use crate::response::Pin;

#[cfg(windows)]
use super::migration::{self, Environment, Prepared, Start, Stop, DEFAULT_REFUSAL};

/// The start argument, its `=` included.
const ARGUMENT: &str = "--command-key=";
/// The value that removes the pin.
const REMOVED: &str = "none";

/// What an administrator gives in place of the key the agent has: the
/// server's public key, or `none`, with which the agent has no key from here
/// on and takes no order.
#[derive(Clone, PartialEq, Eq)]
pub struct CommandKey(Option<Box<Pin>>);

/// Its text, which says it all: the key's own form is its curve's numbers.
impl std::fmt::Debug for CommandKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("CommandKey").field(&self.text()).finish()
    }
}

impl CommandKey {
    /// The key of `text`: a public key as `command-key.js` prints it, or
    /// `none`; `None` for anything else.
    pub fn parse(text: &str) -> Option<Self> {
        if text == REMOVED {
            return Some(CommandKey(None));
        }
        Pin::parse(text).map(|pin| CommandKey(Some(Box::new(pin))))
    }

    /// The value, as given.
    pub fn text(&self) -> &str {
        self.pin().map_or(REMOVED, Pin::text)
    }

    /// The start argument that gives it.
    pub fn argument(&self) -> String {
        format!("{ARGUMENT}{}", self.text())
    }

    /// The key to pin; `None` for `none`.
    pub fn pin(&self) -> Option<&Pin> {
        self.0.as_deref()
    }
}

fn invalid_argument(reason: &str) -> String {
    format!("cg-agent: invalid command key argument: {reason}")
}

/// The key of a start's arguments, and the rest of them in their order. The
/// error is code 2's whole line.
pub fn take(arguments: &[String]) -> Result<(Option<CommandKey>, Vec<String>), String> {
    let mut given = None;
    let mut rest = Vec::with_capacity(arguments.len());
    for argument in arguments {
        let Some(value) = argument.strip_prefix(ARGUMENT) else {
            rest.push(argument.clone());
            continue;
        };
        let key = CommandKey::parse(value).ok_or_else(|| {
            invalid_argument(
                "--command-key is neither a public key as command-key.js prints it nor none",
            )
        })?;
        if given.replace(key).is_some() {
            return Err(invalid_argument("--command-key is given more than once"));
        }
    }
    Ok((given, rest))
}

/// What a start was asked for by its arguments, and the key given with it. A
/// purge takes no other argument, this one included, and refuses it with its
/// own line. The error is code 2's.
#[cfg(windows)]
pub fn parse_start(arguments: &[String]) -> Result<(Start, Option<CommandKey>), String> {
    if arguments
        .iter()
        .any(|argument| argument == migration::PURGE)
    {
        return Ok((migration::parse_start(arguments)?, None));
    }
    let (key, rest) = take(arguments)?;
    Ok((migration::parse_start(&rest)?, key))
}

/// The state with the key in it, which the start goes on with.
#[derive(Debug)]
pub struct Given {
    pub state: State,
    pub change: PinChange,
}

impl Given {
    /// A change is a `warn` line with the keys' ids.
    pub fn log(&self) {
        if let PinChange::Changed { from, to } = &self.change {
            tracing::warn!(
                from = from.as_deref().unwrap_or(REMOVED),
                to = to.as_deref().unwrap_or(REMOVED),
                "the command key changed"
            );
        }
    }
}

/// Write `key` to the state in `file`; the key already there writes nothing.
/// The error is code 5's line, which names no directory.
pub fn give(file: StateFile, key: &CommandKey) -> Result<Given, String> {
    let mut state = State::open(file);
    match state.set_pin(key.pin()) {
        Ok(change) => Ok(Given { state, change }),
        Err(reason) => Err(EnrollmentError::Persistence(format!(
            "the command key could not be written: {reason}"
        ))
        .stderr_line()),
    }
}

/// What a start given a key does before it reads its configuration, once any
/// adoption is done: `lock` first, so that no other instance or purge has the
/// state; then the checks of the host that every start makes; then the key.
/// A console installation, whose start is refused further on, is refused here
/// with code 2, so that the key changes nothing of it.
#[cfg(windows)]
pub fn prepare_start(
    environment: &Environment<'_>,
    file: StateFile,
    key: &CommandKey,
    lock: &mut dyn FnMut() -> Result<(), Stop>,
) -> Result<Given, Stop> {
    lock()?;
    if migration::prepare_start(environment)? == Prepared::ConsoleLayout {
        return Err(migration::refused(2, invalid_argument(DEFAULT_REFUSAL)));
    }
    give(file, key).map_err(|line| migration::refused(5, line))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SPEC-024 install_ac_021, point 3: a change is one `warn` line with the
    /// two ids, `none` for no key; the key the agent has leaves no line.
    #[test]
    fn install_ac_021_a_change_of_key_is_a_warning_with_the_two_ids() {
        let id = |id: &str| Some(id.to_string());
        for (from, to, expected) in [
            (None, id("sha256:b"), ("none", "sha256:b")),
            (id("sha256:a"), id("sha256:b"), ("sha256:a", "sha256:b")),
            (id("sha256:a"), None, ("sha256:a", "none")),
        ] {
            let given = Given {
                state: State::open(StateFile::memory()),
                change: PinChange::Changed { from, to },
            };
            let ((), lines) = crate::test_log::capture(|| given.log());
            assert_eq!(lines.len(), 1, "one line: {lines:#?}");
            assert_eq!(lines[0]["level"], "WARN");
            let fields = &lines[0]["fields"];
            assert_eq!(fields["message"], "the command key changed");
            assert_eq!(fields["from"], expected.0);
            assert_eq!(fields["to"], expected.1);
        }
        let given = Given {
            state: State::open(StateFile::memory()),
            change: PinChange::Unchanged,
        };
        let ((), lines) = crate::test_log::capture(|| given.log());
        assert!(lines.is_empty(), "{lines:#?}");
    }
}
