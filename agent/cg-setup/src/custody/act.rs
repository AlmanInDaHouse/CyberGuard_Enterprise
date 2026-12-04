//! A mode's act (SPEC-024 Amendment 2026-11-19, points 2, 3, 5 and 10, as
//! its Amendment 2026-12-03, B and G, leave them): `cg-setup custody
//! --mode=<mode> --plan=<plan>` holds the per-host instance lock for the
//! whole run, acts only with the product service stopped or absent, reads
//! the host with the dry run's code and refuses (48) a plan that differs,
//! changing nothing and printing no plan. Every refusal before an act is 48;
//! a failure after one is 49, the lines already written naming what was
//! made.
//!
//! `aside` (G): the holds on `<P>` and its data root released, since a held
//! directory is not renamed, it opens `<P>` by its name in the held
//! `ProgramData` for `DELETE` and `FILE_READ_ATTRIBUTES` alone, as the link it may be, and checks its
//! file ID is the one read; it creates a directory of its own in the inputs'
//! directory, `custody-<n>`, owned by Administrators with the closed DACL
//! given at its creation; it moves `<P>` into it whole as `CyberGuard`,
//! writing nothing of its security and opening nothing it holds; and it
//! creates `<P>` new, with the same security given at its creation, failing
//! when the name exists. `in-place`'s act is not in this build.
//!
//! The lock and the service are the machine's (`System`), which a test
//! replaces; `watch` is called after each act, and a failure it returns
//! stops the run there, as a failure of the next step would.

use std::any::Any;
use std::io::Write;

use cg_agent::instance_lock::{self, LockOutcome};
use cg_agent::service::names::PRODUCT_ROOT;
use windows_sys::Win32::Foundation::STATUS_OBJECT_NAME_COLLISION;

use super::dry_run::{self, Prepared, Service};
use super::escape::escape;
use super::model::Accounts;
use super::nt::{self, Failure, Object, ACT, SHARE_ALL};
use super::output::write_lines;
use super::read::{child_units, path_units, refuse, Host};
use super::security::sid_text;
use super::trust::{self, State};
use super::{plan, Mode, Plan};
use crate::codes::{Refusal, CUSTODY_REFUSED, CUSTODY_STOPPED};

/// `SERVICE_STOPPED`.
const SERVICE_STOPPED: u32 = 1;
/// The most directories of its own the verb looks for a free name among.
const OWN_DIRECTORIES: u32 = 999;

/// What the verb asks of the machine before it reads the host.
pub trait Machine {
    /// The per-host instance lock, held until the value is dropped; 48 when
    /// another process holds it or the verb cannot take it.
    fn lock(&self) -> Result<Box<dyn Any>, Refusal>;
    /// The product service, read once the lock is held.
    fn service(&self) -> Result<Service, Refusal>;
}

/// The host's machine: the instance lock (install_ac_009) and the service
/// control manager.
pub struct System {
    host: Host,
}

impl System {
    pub fn new(host: &Host) -> Self {
        System { host: host.clone() }
    }
}

impl Machine for System {
    fn lock(&self) -> Result<Box<dyn Any>, Refusal> {
        match instance_lock::acquire() {
            LockOutcome::Acquired(lock) => Ok(Box::new(lock)),
            LockOutcome::Held => Err(Refusal::new(
                CUSTODY_REFUSED,
                "custody: the per-host instance lock is held by another process; stop it and run the verb again",
            )),
            LockOutcome::Unprivileged => Err(Refusal::new(
                CUSTODY_REFUSED,
                "custody: the per-host instance lock cannot be taken with this token; run the verb elevated",
            )),
            other => Err(Refusal::new(
                CUSTODY_REFUSED,
                format!(
                    "custody: the per-host instance lock cannot be taken: {}",
                    other.stderr_line().unwrap_or_default()
                ),
            )),
        }
    }

    fn service(&self) -> Result<Service, Refusal> {
        dry_run::product_service(&self.host)
    }
}

/// The points after which `watch` is called: each act made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Point {
    /// The directory of its own created in the inputs' directory.
    Directory,
    /// `<P>` moved into it.
    Moved,
    /// `<P>` created new.
    Created,
}

/// The security the verb gives what it creates (point 2, G): owned by
/// Administrators, a protected DACL that allows SYSTEM and Administrators.
pub fn created_sddl(accounts: &Accounts) -> String {
    let administrators = sid_text(&accounts.administrators);
    format!(
        "O:{administrators}D:P(A;OICI;FA;;;{})(A;OICI;FA;;;{administrators})",
        sid_text(&accounts.system)
    )
}

/// Act on `host` as `mode`'s plan `plan` says, writing a line for each act
/// made to `out`, and the privileges last.
pub fn act(
    host: &Host,
    privileges: &[State; 4],
    mode: Mode,
    plan: Plan,
    machine: &dyn Machine,
    out: &mut dyn Write,
    watch: &mut dyn FnMut(Point) -> Result<(), ()>,
) -> Result<(), Refusal> {
    if mode == Mode::InPlace {
        return Err(Refusal::new(
            CUSTODY_REFUSED,
            "custody: in-place's act is not available in this build; run its dry run alone",
        ));
    }
    trust::check_privileges(privileges)?;
    let _lock = machine.lock()?;
    match machine.service()? {
        Service::Absent | Service::State(SERVICE_STOPPED) => {}
        Service::State(state) => {
            return Err(Refusal::new(
                CUSTODY_REFUSED,
                format!(
                    "custody: the product service is in state {state}, not STOPPED; stop it and run the verb again"
                ),
            ))
        }
    }
    let prepared = dry_run::prepare(host, privileges, mode)?;
    if plan::digest(mode, &dry_run::bound_lines(mode, &prepared, host)) != plan {
        return Err(Refusal::new(
            CUSTODY_REFUSED,
            "custody: the plan differs from what this host is now; run the dry run again",
        ));
    }
    aside(host, privileges, prepared, out, watch)
}

/// 48 for a failure before any act.
fn before(path: &[u16], failure: Failure) -> Refusal {
    if failure.in_use() {
        refuse(path, format!("is in use: {failure}"))
    } else {
        refuse(path, format!("cannot be opened: {failure}"))
    }
}

/// 49: something changed and the verb stopped.
fn stopped(path: &[u16], condition: impl std::fmt::Display) -> Refusal {
    Refusal::new(
        CUSTODY_STOPPED,
        format!("custody: {} {condition}", escape(path)),
    )
}

/// The lines of the acts made. A line that cannot be written does not stop
/// the acts after it: the verb goes on, and its last line, 49, says what it
/// made, so that a standard output that fails after the move does not leave
/// `<P>` absent unsaid.
struct Report<'a> {
    out: &'a mut dyn Write,
    made: Vec<String>,
    unwritten: Option<String>,
}

impl<'a> Report<'a> {
    fn new(out: &'a mut dyn Write) -> Self {
        Report {
            out,
            made: Vec::new(),
            unwritten: None,
        }
    }

    /// Write `line` for an act, `what` naming it in a refusal.
    fn made(&mut self, line: String, what: String) {
        self.made.push(what);
        self.write(line);
    }

    fn write(&mut self, line: String) {
        if let Err(refusal) = write_lines(self.out, &[line]) {
            self.unwritten.get_or_insert(refusal.line);
        }
    }

    /// `refusal`, 49, with what was made.
    fn stopped(&self, refusal: Refusal) -> Refusal {
        Refusal {
            code: CUSTODY_STOPPED,
            line: format!("{}; made: {}", refusal.line, self.made.join(", ")),
        }
    }

    /// The end of a run whose acts were all made: 49 when a line could not
    /// be written.
    fn end(self) -> Result<(), Refusal> {
        match self.unwritten {
            None => Ok(()),
            Some(line) => Err(Refusal {
                code: CUSTODY_STOPPED,
                line: format!("{line}; every act was made: {}", self.made.join(", ")),
            }),
        }
    }
}

fn after(watch: &mut dyn FnMut(Point) -> Result<(), ()>, point: Point) -> Result<(), Refusal> {
    watch(point).map_err(|()| {
        Refusal::new(
            CUSTODY_STOPPED,
            format!("custody: stopped after {point:?} by an injected failure"),
        )
    })
}

fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

/// Create the directory of its own, `custody-<n>` in the held inputs'
/// directory, the first `n` whose name is free.
fn own_directory(
    inputs: &Object,
    inputs_path: &[u16],
    sddl: &str,
) -> Result<(Object, Vec<u16>), Refusal> {
    for number in 1..=OWN_DIRECTORIES {
        let name = units(&format!("custody-{number}"));
        let path = child_units(inputs_path, &name);
        match nt::create_directory(inputs, &name, sddl) {
            Ok(object) => return Ok((object, path)),
            Err(Failure::Status(STATUS_OBJECT_NAME_COLLISION)) => continue,
            Err(Failure::Unfinished) => {
                return Err(stopped(
                    &path,
                    "may have been created: the call did not finish",
                ))
            }
            Err(failure) => return Err(refuse(&path, format!("cannot be created: {failure}"))),
        }
    }
    Err(refuse(
        inputs_path,
        "holds no free name for a directory of the verb's own",
    ))
}

/// `aside` (G), after its plan matched.
fn aside(
    host: &Host,
    privileges: &[State; 4],
    mut prepared: Prepared,
    out: &mut dyn Write,
    watch: &mut dyn FnMut(Point) -> Result<(), ()>,
) -> Result<(), Refusal> {
    let product_path = path_units(&host.product_root());
    let Some(id) = prepared.tree.product_root.as_ref().map(|root| root.id) else {
        return Err(refuse(&product_path, "does not exist: no mode acts on it"));
    };
    // A held directory is not renamed: the holds on <P> and its data root
    // go, and <P> is opened again by its name, its file ID checked.
    prepared.held.data_root = None;
    prepared.held.product_root = None;
    let name = units(PRODUCT_ROOT);
    let root = nt::open_child(&prepared.held.program_data, &name, ACT, SHARE_ALL, 0)
        .map_err(|failure| before(&product_path, failure))?;
    let info = nt::info(&root).map_err(|failure| before(&product_path, failure))?;
    if info.id != id {
        return Err(refuse(&product_path, "changed since it was read"));
    }
    let sddl = created_sddl(&host.accounts);
    let mut report = Report::new(out);

    let (own, own_path) = own_directory(&prepared.inputs, &path_units(&host.inputs), &sddl)?;
    report.made(
        format!("made directory path={}", escape(&own_path)),
        format!("the directory {}", escape(&own_path)),
    );
    after(watch, Point::Directory).map_err(|refusal| report.stopped(refusal))?;

    let moved_path = child_units(&own_path, &name);
    if let Err(failure) = nt::move_into(&root, &own, &name) {
        let condition = if failure == Failure::Unfinished {
            format!(
                "may have been moved to {}: {failure}; read it before running the verb again",
                escape(&moved_path)
            )
        } else {
            format!("cannot be moved: {failure}")
        };
        return Err(report.stopped(stopped(&product_path, condition)));
    }
    drop(root);
    report.made(
        format!(
            "made move product-root path={} to={}",
            escape(&product_path),
            escape(&moved_path)
        ),
        format!(
            "the move of {} to {}",
            escape(&product_path),
            escape(&moved_path)
        ),
    );
    after(watch, Point::Moved).map_err(|refusal| report.stopped(refusal))?;

    match nt::create_directory(&prepared.held.program_data, &name, &sddl) {
        Ok(created) => drop(created),
        Err(failure) => {
            return Err(report.stopped(stopped(
                &product_path,
                format!(
                "cannot be created: {failure}; it is absent, or another account's: run aside again"
            ),
            )))
        }
    }
    report.made(
        format!("made create product-root path={}", escape(&product_path)),
        format!("{} created", escape(&product_path)),
    );
    after(watch, Point::Created).map_err(|refusal| report.stopped(refusal))?;
    report.write(trust::privileges_line(privileges));
    report.end()
}
