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
//! when the name exists.
//!
//! `in-place` (F, with C): the installed agent read again under the lock (29,
//! and 48 for an install directory that is a reparse point), then the acts
//! its plan names, in their order. Its first plan closes `<P>`, then the data
//! root, each not closed, writing the closed DACL alone through a handle on
//! that directory whose file ID is the one held, and turns case-sensitive
//! lookup off on each where it is on. Its second moves each foreign entry,
//! opened by its listed name relative to its held directory for `DELETE` and
//! `FILE_READ_ATTRIBUTES` alone, its file ID checked, into a directory of its
//! own under a number; deletes the other names of a file of the agent's; and
//! deletes a refused temporary's name, or moves it when the deletion fails.
//! It writes no owner, and no DACL but those of the two directories; it
//! prints the plan's not-repaired lines after its acts.
//!
//! The lock and the service are the machine's (`System`), which a test
//! replaces; `watch` is called after each act, and a failure it returns
//! stops the run there, as a failure of the next step would.

use std::any::Any;
use std::io::Write;

use cg_agent::instance_lock::{self, LockOutcome};
use cg_agent::service::names::PRODUCT_ROOT;
use windows_sys::Wdk::Storage::FileSystem::FILE_DIRECTORY_FILE;
use windows_sys::Win32::Foundation::STATUS_OBJECT_NAME_COLLISION;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_READ_ATTRIBUTES, FILE_WRITE_ATTRIBUTES, WRITE_DAC,
};

use super::dry_run::{self, Act, Prepared, Role, Service};
use super::escape::{bracketed, escape};
use super::model::Accounts;
use super::nt::{self, Failure, Object, ACT, SHARE_ALL};
use super::output::write_lines;
use super::read::{child_units, path_units, refuse, Host};
use super::security::sid_text;
use super::show;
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
    /// `in-place`: a directory closed.
    Closed,
    /// `in-place`: a directory's case-sensitive lookup turned off.
    CaseInsensitive,
    /// `in-place`: a foreign entry moved into the directory of its own.
    EntryMoved,
    /// `in-place`: another name of a file of the agent's deleted.
    NameDeleted,
    /// `in-place`: a refused temporary's name deleted.
    Deleted,
}

/// The DACL of a closed directory (F): protected, allowing SYSTEM and
/// Administrators full access, inherited by what it holds, as the service
/// gives each (`D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`).
pub fn closed_dacl(accounts: &Accounts) -> String {
    format!(
        "D:P(A;OICI;FA;;;{})(A;OICI;FA;;;{})",
        sid_text(&accounts.system),
        sid_text(&accounts.administrators)
    )
}

/// The security the verb gives what it creates (point 2, G): owned by
/// Administrators, the closed DACL.
pub fn created_sddl(accounts: &Accounts) -> String {
    format!(
        "O:{}{}",
        sid_text(&accounts.administrators),
        closed_dacl(accounts)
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
    let differs = || {
        Refusal::new(
            CUSTODY_REFUSED,
            "custody: the plan differs from what this host is now; run the dry run again",
        )
    };
    match mode {
        Mode::Aside => {
            if plan::digest(mode, &dry_run::bound_lines(mode, &prepared, host)) != plan {
                return Err(differs());
            }
            aside(host, privileges, prepared, out, watch)
        }
        Mode::InPlace => {
            dry_run::installed_agent(host, &prepared)?;
            let (lines, acts) = dry_run::in_place_plan(&prepared, host);
            if plan::digest(mode, &lines) != plan {
                return Err(differs());
            }
            let not_repaired = lines
                .into_iter()
                .filter(|line| line.starts_with("not-repaired "))
                .collect();
            in_place(host, privileges, &prepared, acts, not_repaired, out, watch)
        }
    }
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

    /// `refusal` for an act not made: as it is, 48, while no act was made,
    /// nothing having changed; 49 after one, with what was made.
    fn fail(&self, refusal: Refusal) -> Refusal {
        if self.made.is_empty() {
            refusal
        } else {
            self.stopped(refusal)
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

/// A failure as an act's line prints it, with no space.
fn compact(failure: Failure) -> String {
    match failure {
        Failure::Status(status) => format!("ntstatus-0x{:08X}", status as u32),
        Failure::Win32(error) => format!("win32-{error}"),
        Failure::Oplocked => "oplocked".to_string(),
        Failure::Unfinished => "unfinished".to_string(),
        Failure::Internal => "internal".to_string(),
    }
}

/// A directory `in-place` acts in: its hold and path, and the directory
/// above it, with its name there and its file ID, through which a close
/// opens it again.
struct Place {
    held: Object,
    path: Vec<u16>,
    parent: Object,
    name: Vec<u16>,
    id: u64,
}

impl Place {
    fn of(prepared: &Prepared, host: &Host, role: Role) -> Result<Place, Refusal> {
        let product_path = path_units(&host.product_root());
        let unheld = |path: &[u16]| refuse(path, "is not held");
        let tree = &prepared.tree;
        let root = tree
            .product_root
            .as_ref()
            .ok_or_else(|| refuse(&product_path, "does not exist: no mode acts on it"))?;
        let product_hold = prepared.held.product_root.clone();
        match role {
            Role::ProductRoot => Ok(Place {
                held: product_hold.ok_or_else(|| unheld(&product_path))?,
                parent: prepared.held.program_data.clone(),
                name: units(PRODUCT_ROOT),
                id: root.id,
                path: product_path,
            }),
            Role::DataRoot => {
                let path = show::data_root_path(tree, &product_path)
                    .ok_or_else(|| unheld(&product_path))?;
                let data = tree.data_root.as_ref().ok_or_else(|| unheld(&path))?;
                let name = root
                    .entries
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .find(|entry| entry.id == data.id)
                    .map(|entry| entry.name.clone())
                    .ok_or_else(|| unheld(&path))?;
                Ok(Place {
                    held: prepared
                        .held
                        .data_root
                        .clone()
                        .ok_or_else(|| unheld(&path))?,
                    parent: product_hold.ok_or_else(|| unheld(&product_path))?,
                    name,
                    id: data.id,
                    path,
                })
            }
        }
    }

    /// The directory opened again by its name in the directory above it for
    /// `access`, as the link it may be, its file ID the one held.
    fn reopen(&self, access: u32) -> Result<Object, Refusal> {
        let object = nt::open_child(
            &self.parent,
            &self.name,
            access,
            SHARE_ALL,
            FILE_DIRECTORY_FILE,
        )
        .map_err(|failure| before(&self.path, failure))?;
        let info = nt::info(&object).map_err(|failure| before(&self.path, failure))?;
        if info.id != self.id || !info.directory || info.attributes & 0x400 != 0 {
            return Err(refuse(&self.path, "changed since it was read"));
        }
        Ok(object)
    }

    /// Its entry `name`, opened by that name relative to the hold for
    /// `DELETE` and `FILE_READ_ATTRIBUTES` alone, as the link it may be, its
    /// file ID `id`; and the entry's path.
    fn entry(&self, id: u64, name: &[u16]) -> Result<(Object, Vec<u16>), Refusal> {
        let path = child_units(&self.path, name);
        let object = nt::open_child(&self.held, name, ACT, SHARE_ALL, 0)
            .map_err(|failure| before(&path, failure))?;
        let info = nt::info(&object).map_err(|failure| before(&path, failure))?;
        if info.id != id {
            return Err(refuse(&path, "changed since it was read"));
        }
        Ok((object, path))
    }
}

/// The directory of the verb's own, once made, and the number its next
/// move takes.
struct Own {
    object: Object,
    path: Vec<u16>,
    next: u32,
}

/// `in-place`'s run, after its plan matched.
struct InPlace<'a> {
    host: &'a Host,
    prepared: &'a Prepared,
    report: Report<'a>,
    own: Option<Own>,
    watch: &'a mut dyn FnMut(Point) -> Result<(), ()>,
}

impl InPlace<'_> {
    fn after(&mut self, point: Point) -> Result<(), Refusal> {
        after(&mut *self.watch, point).map_err(|refusal| self.report.stopped(refusal))
    }

    fn place(&self, role: Role) -> Result<Place, Refusal> {
        Place::of(self.prepared, self.host, role).map_err(|refusal| self.report.fail(refusal))
    }

    /// Make the directory of its own, once (point 2).
    fn own(&mut self) -> Result<(), Refusal> {
        if self.own.is_some() {
            return Ok(());
        }
        let sddl = created_sddl(&self.host.accounts);
        let (object, path) =
            own_directory(&self.prepared.inputs, &path_units(&self.host.inputs), &sddl)
                .map_err(|refusal| self.report.fail(refusal))?;
        self.report.made(
            format!("made directory path={}", escape(&path)),
            format!("the directory {}", escape(&path)),
        );
        self.own = Some(Own {
            object,
            path,
            next: 1,
        });
        self.after(Point::Directory)
    }

    /// Move `object`, the entry `name` of `role` at `path`, into the
    /// directory of its own under the next number, writing nothing of its
    /// security (point 3).
    fn move_entry(
        &mut self,
        role: Role,
        id: u64,
        name: &[u16],
        object: Object,
        path: &[u16],
    ) -> Result<(), Refusal> {
        self.own()?;
        let Some(own) = self.own.as_mut() else {
            return Err(self
                .report
                .stopped(stopped(path, "has no directory to go to")));
        };
        let number = units(&own.next.to_string());
        own.next += 1;
        let to = child_units(&own.path, &number);
        if let Err(failure) = nt::move_into(&object, &own.object, &number) {
            let condition = if failure == Failure::Unfinished {
                format!(
                    "may have been moved to {}: {failure}; read it before running the verb again",
                    escape(&to)
                )
            } else {
                format!("cannot be moved: {failure}")
            };
            return Err(self.report.stopped(stopped(path, condition)));
        }
        drop(object);
        self.report.made(
            format!(
                "made move {} id={id:016x} name={} to={}",
                role.word(),
                bracketed(name),
                escape(&to)
            ),
            format!("the move of {} to {}", escape(path), escape(&to)),
        );
        self.after(Point::EntryMoved)
    }

    /// Write the closed DACL alone, or turn case-sensitive lookup off, on
    /// `role`'s directory through a handle on it (C, F).
    fn directory_act(&mut self, role: Role, close: bool) -> Result<(), Refusal> {
        let place = self.place(role)?;
        let (access, word, what) = if close {
            (WRITE_DAC | FILE_READ_ATTRIBUTES, "close", "closed")
        } else {
            (
                FILE_WRITE_ATTRIBUTES | FILE_READ_ATTRIBUTES,
                "case-insensitive",
                "turned case-insensitive",
            )
        };
        let object = place
            .reopen(access)
            .map_err(|refusal| self.report.fail(refusal))?;
        let result = if close {
            nt::set_dacl(&object, &closed_dacl(&self.host.accounts))
        } else {
            nt::case_insensitive(&object)
        };
        match result {
            Ok(()) => {}
            Err(Failure::Unfinished) => {
                return Err(self.report.stopped(stopped(
                    &place.path,
                    format!("may have been {what}: {}", Failure::Unfinished),
                )))
            }
            Err(failure) => {
                return Err(self
                    .report
                    .fail(refuse(&place.path, format!("cannot be {what}: {failure}"))))
            }
        }
        self.report.made(
            format!("made {word} {} path={}", role.word(), escape(&place.path)),
            format!("{} {what}", escape(&place.path)),
        );
        self.after(if close {
            Point::Closed
        } else {
            Point::CaseInsensitive
        })
    }

    /// Delete the name `name` of `role`, a file of the agent's other name or
    /// a refused temporary's own: through a handle on it, the name going when
    /// that handle closes. A temporary whose deletion fails is moved (F).
    fn delete(
        &mut self,
        role: Role,
        id: u64,
        name: &[u16],
        temporary: bool,
    ) -> Result<(), Refusal> {
        let place = self.place(role)?;
        let (object, path) = place
            .entry(id, name)
            .map_err(|refusal| self.report.fail(refusal))?;
        match nt::dispose(&object) {
            Ok(()) => drop(object),
            Err(Failure::Unfinished) => {
                return Err(self.report.stopped(stopped(
                    &path,
                    format!("may have been deleted: {}", Failure::Unfinished),
                )))
            }
            Err(failure) if temporary => {
                self.report.write(format!(
                    "not-deleted {} id={id:016x} name={} failure={}",
                    role.word(),
                    bracketed(name),
                    compact(failure)
                ));
                return self.move_entry(role, id, name, object, &path);
            }
            Err(failure) => {
                return Err(self
                    .report
                    .fail(refuse(&path, format!("cannot be deleted: {failure}"))))
            }
        }
        let keyword = if temporary { "delete" } else { "delete-name" };
        self.report.made(
            format!(
                "made {keyword} {} id={id:016x} name={}",
                role.word(),
                bracketed(name)
            ),
            format!("the deletion of {}", escape(&path)),
        );
        self.after(if temporary {
            Point::Deleted
        } else {
            Point::NameDeleted
        })
    }

    fn act(&mut self, planned: Act) -> Result<(), Refusal> {
        match planned {
            Act::Close(role) => self.directory_act(role, true),
            Act::CaseInsensitive(role) => self.directory_act(role, false),
            Act::Move { role, id, name } => {
                let place = self.place(role)?;
                let (object, path) = place
                    .entry(id, &name)
                    .map_err(|refusal| self.report.fail(refusal))?;
                self.move_entry(role, id, &name, object, &path)
            }
            Act::DeleteName { role, id, name } => self.delete(role, id, &name, false),
            Act::Delete { role, id, name } => self.delete(role, id, &name, true),
        }
    }
}

/// `in-place` (F), after its plan matched: each act in its order, then the
/// plan's not-repaired lines and the privileges.
fn in_place(
    host: &Host,
    privileges: &[State; 4],
    prepared: &Prepared,
    acts: Vec<Act>,
    not_repaired: Vec<String>,
    out: &mut dyn Write,
    watch: &mut dyn FnMut(Point) -> Result<(), ()>,
) -> Result<(), Refusal> {
    let mut run = InPlace {
        host,
        prepared,
        report: Report::new(out),
        own: None,
        watch,
    };
    for planned in acts {
        run.act(planned)?;
    }
    for line in not_repaired {
        run.report.write(line);
    }
    run.report.write(trust::privileges_line(privileges));
    run.report.end()
}
