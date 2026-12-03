//! `cg-setup`'s command line (SPEC-024 Amendment 2026-11-10, item 9): Burn
//! runs it with one verb, `preflight`, `configure`, `reverse` or `purge`, and the
//! bundle variables of the Amendment 2026-11-09, item 2, as options of the
//! form `--name=value`, each at most once, an empty value as not given.
//! `--version` answers the setup's version. Preflight takes `--ui` too, the
//! setup's `WixBundleUILevel` (the Amendment 2026-11-13, point 1), which
//! configure and reverse do not. `purge` takes `--confirm=`, empty or `yes`
//! (the Amendment 2026-11-15, point 3), and `--action=`, the setup's
//! `WixBundleAction`, of digits, with which `yes` confirms only Burn's
//! uninstallation (the Amendment 2026-11-16, item 2). `custody` is the
//! operator's (the Amendment 2026-11-19, point 1, and the Amendment
//! 2026-12-03, A): `--mode=`, `in-place` or `aside`, and `--plan=`, 32
//! lowercase hexadecimal digits, only with a mode; `legacy` and `executable`
//! are no modes. Any other command line is 40.
//!
//! A refusal names the verb and an option's name, never a value: a value is
//! a bundle variable, which carries no secret, but a misplaced one could.

use std::ffi::OsString;

use crate::codes::{Refusal, OWN_STATE};
use crate::custody::{Mode, Plan, Request as CustodyRequest};
use crate::preflight::Request;

/// What the command line asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `cg-setup --version`.
    Version,
    /// `cg-setup preflight [--bootstrap=] [--migrate-legacy=] [--trust-anchors=] [--ui=]`.
    Preflight(Request),
    /// `cg-setup configure [--migrate-legacy=] [--trust-anchors=]`.
    Configure(Request),
    /// `cg-setup reverse`.
    Reverse,
    /// `cg-setup purge [--confirm=] [--action=]` (SPEC-024 Amendment
    /// 2026-11-15, point 3, and Amendment 2026-11-16, item 2): whether
    /// `--confirm=yes` was given with no action, or with Burn's uninstallation.
    Purge { confirmed: bool },
    /// `cg-setup custody [--mode=] [--plan=]` (SPEC-024 Amendment 2026-11-19,
    /// point 1, and Amendment 2026-12-03, A): the operator's, not Burn's.
    Custody(CustodyRequest),
}

const BOOTSTRAP: &str = "--bootstrap";
const MIGRATE_LEGACY: &str = "--migrate-legacy";
const TRUST_ANCHORS: &str = "--trust-anchors";
const UI: &str = "--ui";
const CONFIRM: &str = "--confirm";
const ACTION: &str = "--action";
const MODE: &str = "--mode";
const PLAN: &str = "--plan";

/// Burn's uninstallation, as `v7.0.1` numbers `WixBundleAction` (read on
/// probe #139: 4 on an uninstallation, 6 on an installation, 8 on a repair).
const BURN_UNINSTALL: u64 = 4;

fn refused(reason: impl std::fmt::Display) -> Refusal {
    Refusal::new(
        OWN_STATE,
        format!("the command line is not one the setup's bundle forms: {reason}"),
    )
}

/// The command of `arguments`, those after the program's name.
pub fn parse(arguments: &[OsString]) -> Result<Command, Refusal> {
    let arguments = arguments
        .iter()
        .enumerate()
        .map(|(index, argument)| {
            argument
                .to_str()
                .ok_or_else(|| refused(format!("argument {} is not Unicode", index + 1)))
        })
        .collect::<Result<Vec<&str>, Refusal>>()?;
    let Some((&verb, options)) = arguments.split_first() else {
        return Err(refused("no verb"));
    };
    match verb {
        "--version" if options.is_empty() => Ok(Command::Version),
        "--version" => Err(refused("--version takes nothing")),
        "reverse" if options.is_empty() => Ok(Command::Reverse),
        "reverse" => Err(refused("reverse takes nothing")),
        "purge" => {
            let [confirm, action] = take(verb, options, [CONFIRM, ACTION])?;
            let yes = match confirm.filter(|value| !value.is_empty()) {
                None => false,
                Some("yes") => true,
                Some(_) => return Err(refused("--confirm= is neither empty nor yes")),
            };
            // An action other than the uninstallation, an installation's
            // rollback of the step included, makes yes not given.
            let uninstallation = match action.filter(|value| !value.is_empty()) {
                None => true,
                Some(value) if value.bytes().all(|b| b.is_ascii_digit()) => {
                    value.parse::<u64>() == Ok(BURN_UNINSTALL)
                }
                Some(_) => return Err(refused("--action= is not of digits")),
            };
            Ok(Command::Purge {
                confirmed: yes && uninstallation,
            })
        }
        "preflight" => {
            let [bootstrap, migrate_legacy, trust_anchors, ui] = take(
                verb,
                options,
                [BOOTSTRAP, MIGRATE_LEGACY, TRUST_ANCHORS, UI],
            )?;
            Ok(Command::Preflight(
                Request::new(bootstrap, migrate_legacy, trust_anchors).with_ui(ui),
            ))
        }
        "configure" => {
            let [migrate_legacy, trust_anchors] =
                take(verb, options, [MIGRATE_LEGACY, TRUST_ANCHORS])?;
            Ok(Command::Configure(Request::new(
                None,
                migrate_legacy,
                trust_anchors,
            )))
        }
        "custody" => {
            let [mode, plan] = take(verb, options, [MODE, PLAN])?;
            let mode = match mode.filter(|value| !value.is_empty()) {
                None => None,
                Some("in-place") => Some(Mode::InPlace),
                Some("aside") => Some(Mode::Aside),
                Some(_) => return Err(refused("--mode= is neither in-place nor aside")),
            };
            let plan = match plan.filter(|value| !value.is_empty()) {
                None => None,
                Some(_) if mode.is_none() => {
                    return Err(refused("--plan= is given without --mode="))
                }
                Some(value) => Some(
                    Plan::parse(value)
                        .ok_or_else(|| refused("--plan= is not 32 lowercase hexadecimal digits"))?,
                ),
            };
            Ok(Command::Custody(CustodyRequest { mode, plan }))
        }
        _ => Err(refused(
            "the first argument is not preflight, configure, reverse, purge, custody or --version",
        )),
    }
}

/// The value of each option `names` admits, from `options`, each given at
/// most once; any other argument is refused.
fn take<'a, const N: usize>(
    verb: &str,
    options: &[&'a str],
    names: [&str; N],
) -> Result<[Option<&'a str>; N], Refusal> {
    let mut values = [None; N];
    for (index, option) in options.iter().enumerate() {
        let position = index + 2;
        let Some((name, value)) = option.split_once('=') else {
            return Err(refused(format!(
                "argument {position} is not an option of the form --name=value {verb} takes"
            )));
        };
        let Some(slot) = names.iter().position(|known| *known == name) else {
            return Err(refused(format!(
                "argument {position} is not an option {verb} takes"
            )));
        };
        if values[slot].replace(value).is_some() {
            return Err(refused(format!("{name}= is given more than once")));
        }
    }
    Ok(values)
}
