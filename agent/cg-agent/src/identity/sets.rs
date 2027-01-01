//! The identity's current and next sets (SPEC-024 Amendment 2026-11-30).
//!
//! A renewal (SPEC-025 §Operational §9 and §10) writes its pair as the
//! *next set* beside the *current set*: each current file's name with
//! `.next` appended (item 1). `write_next` deletes any next file left there,
//! then writes `key.dat.next`, `cert.pem.next` and `identity.json.next`, each
//! created new with its final security and flushed, and undoes a write that
//! fails (item 2). Once a request under the next set is answered with a
//! `2xx`, `promote` renames it onto the current set, `identity.json` last,
//! stopping at a rename that fails (item 3). `withdraw` deletes it,
//! `identity.json.next` first, stopping at a deletion that fails (item 4).
//! `read` is a start's reading of what these steps leave (item 5).
//!
//! The service writes with its custody (`custody`): files created with their
//! final security, renames and deletions of objects opened without following
//! a reparse point and checked first. So does the one of Linux, with its own
//! (`linux::custody`). The console, a development layout,
//! writes and restricts as its enrollment does (item 8).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::config::AgentConfig;
use crate::crypto::pubkey_fingerprint;
use crate::enrollment::EnrolledIdentity;
use crate::errors::EnrollmentError;
use crate::identity::{Identity, PersistedIdentity};
use crate::secure_storage::default_store;

/// The suffix of a next file's name (item 1).
pub const NEXT_SUFFIX: &str = crate::service::names::NEXT_SUFFIX;

/// A step of items 2 to 4, where a test injects a fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    WriteKey,
    WriteCert,
    WriteIdentity,
    RenameKey,
    RenameCert,
    RenameIdentity,
    DeleteIdentity,
    DeleteCert,
    DeleteKey,
}

/// A fault injected before a step: it fails, and is handled as a failure
/// of that step, or the process stops there, leaving what was done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    Fail,
    Crash,
}

/// Why a step did not complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetError {
    /// The step failed; the reason names the path, never a file's content.
    Failed(String),
    /// A test stopped the process before the step.
    Crashed,
}

impl std::fmt::Display for SetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SetError::Failed(reason) => f.write_str(reason),
            SetError::Crashed => f.write_str("stopped by a test"),
        }
    }
}

/// The three files of one set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetPaths {
    pub cert: PathBuf,
    pub key: PathBuf,
    pub identity: PathBuf,
}

/// `path` with `.next` appended (item 1).
pub fn next_path(path: &Path) -> PathBuf {
    let mut name = OsString::from(path.as_os_str());
    name.push(NEXT_SUFFIX);
    PathBuf::from(name)
}

impl SetPaths {
    fn from_config(config: &AgentConfig) -> Option<Self> {
        let enr = config.enrollment.as_ref()?;
        Some(SetPaths {
            cert: PathBuf::from(&enr.cert_path),
            key: PathBuf::from(&enr.key_path),
            identity: PathBuf::from(&enr.identity_path),
        })
    }

    fn next(&self) -> Self {
        SetPaths {
            cert: next_path(&self.cert),
            key: next_path(&self.key),
            identity: next_path(&self.identity),
        }
    }
}

/// How a layout writes, renames and deletes.
#[derive(Clone)]
enum Custody {
    /// The console: written then restricted (SPEC-002 FR-007).
    Console,
    /// The service (the Amendment 2026-11-04, items 3 and 4).
    #[cfg(windows)]
    Installed {
        policy: crate::custody::Policy,
        file_sddl: String,
    },
    /// The agent of Linux: owner and mode for SYSTEM's security, and a link
    /// for a reparse point (SPEC-043 §Data contracts §1).
    #[cfg(target_os = "linux")]
    Linux(crate::linux::custody::Guard),
}

type Hook = Arc<dyn Fn(Step) -> Option<Fault> + Send + Sync>;

/// The current and next sets of one identity, and how they are written.
#[derive(Clone)]
pub struct IdentitySets {
    pub current: SetPaths,
    pub next: SetPaths,
    custody: Custody,
    fault: Option<Hook>,
}

/// A start's reading (item 5).
#[derive(Debug)]
pub struct Reading {
    /// The identity the agent presents: the current set, or the assembled
    /// set when `identity.json.next` parses.
    pub identity: Identity,
    /// The current set, kept as the older pair while the next set is
    /// presented, when it is a consistent set of the same agent with
    /// another key.
    pub older: Option<Identity>,
    /// `identity.json.next` is there: renames of item 3 remain.
    pub next_on_disk: bool,
}

impl IdentitySets {
    /// The console's sets: its configured paths and the same with `.next`
    /// (item 8). `None` without `[enrollment]`.
    pub fn console(config: &AgentConfig) -> Option<Self> {
        let current = SetPaths::from_config(config)?;
        Some(IdentitySets {
            next: current.next(),
            current,
            custody: Custody::Console,
            fault: None,
        })
    }

    /// The sets in `identity`, the directory of the agent of Linux, which are
    /// its user's alone (SPEC-043 §Data contracts §1).
    #[cfg(target_os = "linux")]
    pub fn on_linux(identity: &Path, user: u32) -> Self {
        use crate::service::names;
        let current = SetPaths {
            cert: identity.join(names::CERT),
            key: identity.join(names::KEY),
            identity: identity.join(names::IDENTITY),
        };
        IdentitySets {
            next: current.next(),
            current,
            custody: Custody::Linux(crate::linux::custody::Guard::Private(user)),
            fault: None,
        }
    }

    /// The service's sets in `identity\`, with its custody (item 1).
    #[cfg(windows)]
    pub fn installed(
        config: &AgentConfig,
        custody: &crate::identity::installed::InstalledCustody,
    ) -> Option<Self> {
        let current = SetPaths::from_config(config)?;
        Some(IdentitySets {
            next: current.next(),
            current,
            custody: Custody::Installed {
                policy: custody.policy.clone(),
                file_sddl: custody.file_sddl.clone(),
            },
            fault: None,
        })
    }

    /// A fault hook, called before each step of items 2 to 4 (tests).
    pub fn with_fault(
        mut self,
        hook: impl Fn(Step) -> Option<Fault> + Send + Sync + 'static,
    ) -> Self {
        self.fault = Some(Arc::new(hook));
        self
    }

    fn at(&self, step: Step) -> Result<(), SetError> {
        match self.fault.as_ref().and_then(|hook| hook(step)) {
            None => Ok(()),
            Some(Fault::Crash) => Err(SetError::Crashed),
            Some(Fault::Fail) => Err(SetError::Failed(format!("{step:?} failed (injected)"))),
        }
    }

    /// Item 2: delete any next file there, then write the next set,
    /// `identity.json.next` last, each created new with its final security
    /// and flushed. A step that fails undoes what was written.
    pub fn write_next(&self, next: &EnrolledIdentity) -> Result<(), SetError> {
        self.delete_next().map_err(SetError::Failed)?;
        let sealed = default_store()
            .seal(&next.secret_seed[..])
            .map_err(|e| SetError::Failed(format!("cannot seal the new key: {e}")))?;
        let persisted = PersistedIdentity {
            agent_id: next.agent_id.clone(),
            agent_pubkey_fingerprint: pubkey_fingerprint(&next.public_key),
            issued_at: next.issued_at.clone(),
            expires_at: next.expires_at.clone(),
        };
        let identity_json = serde_json::to_string_pretty(&persisted)
            .map_err(|e| SetError::Failed(format!("cannot serialize identity.json.next: {e}")))?;
        for (step, path, bytes) in [
            (Step::WriteKey, &self.next.key, sealed.as_slice()),
            (
                Step::WriteCert,
                &self.next.cert,
                next.client_certificate_pem.as_bytes(),
            ),
            (
                Step::WriteIdentity,
                &self.next.identity,
                identity_json.as_bytes(),
            ),
        ] {
            let written = self
                .at(step)
                .and_then(|()| self.create(path, bytes).map_err(SetError::Failed));
            match written {
                Ok(()) => {}
                Err(SetError::Crashed) => return Err(SetError::Crashed),
                Err(failed) => {
                    if let Err(e) = self.delete_next() {
                        tracing::warn!(error = %e, "a renewal's next files could not be deleted");
                    }
                    return Err(failed);
                }
            }
        }
        Ok(())
    }

    /// Item 3: rename the next files that remain onto the current ones,
    /// `key.dat`, `cert.pem`, then `identity.json`; nothing without
    /// `identity.json.next`. A rename that fails stops it there.
    pub fn promote(&self) -> Result<(), SetError> {
        if !exists(&self.next.identity).map_err(SetError::Failed)? {
            return Ok(());
        }
        for (step, from, to) in [
            (Step::RenameKey, &self.next.key, &self.current.key),
            (Step::RenameCert, &self.next.cert, &self.current.cert),
            (
                Step::RenameIdentity,
                &self.next.identity,
                &self.current.identity,
            ),
        ] {
            if !exists(from).map_err(SetError::Failed)? {
                continue;
            }
            self.at(step)?;
            self.rename(from, to).map_err(SetError::Failed)?;
        }
        Ok(())
    }

    /// Item 4: delete the next files, `identity.json.next` first; a deletion
    /// that fails stops it there.
    pub fn withdraw(&self) -> Result<(), SetError> {
        for (step, path) in self.next_in_deletion_order() {
            if !exists(path).map_err(SetError::Failed)? {
                continue;
            }
            self.at(step)?;
            self.delete(path).map_err(SetError::Failed)?;
        }
        Ok(())
    }

    /// Item 4's deletion without the fault hook: before item 2's writes,
    /// undoing one, and at a start.
    fn delete_next(&self) -> Result<(), String> {
        for (_, path) in self.next_in_deletion_order() {
            self.delete(path)?;
        }
        Ok(())
    }

    fn next_in_deletion_order(&self) -> [(Step, &PathBuf); 3] {
        [
            (Step::DeleteIdentity, &self.next.identity),
            (Step::DeleteCert, &self.next.cert),
            (Step::DeleteKey, &self.next.key),
        ]
    }

    /// Item 5: a start's reading. Without an `identity.json.next` that
    /// parses, the next files are a stopped write, deleted when
    /// `delete_stopped`, and the identity is the current set; with one, the
    /// identity is the assembled set, and the current set is the older pair
    /// when it is a consistent set of the same agent with another key.
    pub fn read(&self, delete_stopped: bool) -> Result<Reading, EnrollmentError> {
        let next_identity = self.parsed_next_identity()?;
        if next_identity.is_none() {
            if delete_stopped && self.any_next()? {
                if let Err(e) = self.delete_next() {
                    tracing::warn!(error = %e, "a renewal's stopped write could not be deleted");
                }
            }
            return Ok(Reading {
                identity: self.load(&self.current)?,
                older: None,
                next_on_disk: false,
            });
        }
        let assembled = SetPaths {
            cert: self.either(&self.next.cert, &self.current.cert)?,
            key: self.either(&self.next.key, &self.current.key)?,
            identity: self.next.identity.clone(),
        };
        let identity = self.load(&assembled)?;
        let older = if self.all_current()? {
            self.load(&self.current).ok().filter(|older| {
                older.agent_id == identity.agent_id
                    && older.keypair.public_key_bytes() != identity.keypair.public_key_bytes()
            })
        } else {
            None
        };
        Ok(Reading {
            identity,
            older,
            next_on_disk: true,
        })
    }

    /// `identity.json.next` when it is there and parses.
    fn parsed_next_identity(&self) -> Result<Option<PersistedIdentity>, EnrollmentError> {
        if !exists(&self.next.identity).map_err(EnrollmentError::Persistence)? {
            return Ok(None);
        }
        let parsed = std::fs::read(&self.next.identity)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<PersistedIdentity>(&bytes).ok());
        Ok(parsed)
    }

    fn either(&self, next: &Path, current: &Path) -> Result<PathBuf, EnrollmentError> {
        Ok(if exists(next).map_err(EnrollmentError::Persistence)? {
            next.to_path_buf()
        } else {
            current.to_path_buf()
        })
    }

    fn any_next(&self) -> Result<bool, EnrollmentError> {
        for path in [&self.next.cert, &self.next.key, &self.next.identity] {
            if exists(path).map_err(EnrollmentError::Persistence)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn all_current(&self) -> Result<bool, EnrollmentError> {
        for path in [
            &self.current.cert,
            &self.current.key,
            &self.current.identity,
        ] {
            if !exists(path).map_err(EnrollmentError::Persistence)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn load(&self, set: &SetPaths) -> Result<Identity, EnrollmentError> {
        match &self.custody {
            Custody::Console => crate::identity::load_set(&set.cert, &set.key, &set.identity),
            #[cfg(windows)]
            Custody::Installed { .. } => {
                crate::identity::installed::load_set(&set.cert, &set.key, &set.identity)
            }
            #[cfg(target_os = "linux")]
            Custody::Linux(_) => crate::linux::state::load_set(&set.cert, &set.key, &set.identity),
        }
    }

    fn create(&self, path: &Path, bytes: &[u8]) -> Result<(), String> {
        match &self.custody {
            Custody::Console => {
                use std::io::Write as _;
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(path)
                    .map_err(|e| format!("create {}: {e}", path.display()))?;
                file.write_all(bytes)
                    .and_then(|()| file.sync_all())
                    .map_err(|e| format!("write {}: {e}", path.display()))?;
                super::harden(path).map_err(|e| e.to_string())
            }
            #[cfg(windows)]
            Custody::Installed { file_sddl, .. } => {
                crate::custody::create_new_file(path, file_sddl, bytes)
            }
            #[cfg(target_os = "linux")]
            Custody::Linux(_) => crate::linux::custody::create(path, bytes),
        }
    }

    fn rename(&self, from: &Path, to: &Path) -> Result<(), String> {
        match &self.custody {
            Custody::Console => std::fs::rename(from, to)
                .map_err(|e| format!("replace {} with {}: {e}", to.display(), from.display())),
            #[cfg(windows)]
            Custody::Installed { policy, .. } => crate::custody::replace_checked(from, to, policy),
            #[cfg(target_os = "linux")]
            Custody::Linux(guard) => crate::linux::custody::replace(from, to, *guard),
        }
    }

    fn delete(&self, path: &Path) -> Result<(), String> {
        match &self.custody {
            Custody::Console => match std::fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!("delete {}: {e}", path.display())),
            },
            #[cfg(windows)]
            Custody::Installed { policy, .. } => {
                crate::custody::delete_checked(path, policy).map(|_| ())
            }
            #[cfg(target_os = "linux")]
            Custody::Linux(guard) => crate::linux::custody::delete(path, *guard),
        }
    }
}

/// Whether a name is there, without following it.
fn exists(path: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("cannot inspect {}: {e}", path.display())),
    }
}
