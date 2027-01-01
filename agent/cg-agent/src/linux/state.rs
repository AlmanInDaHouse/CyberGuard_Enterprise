//! The agent's own directory: its custody and its lock (SPEC-043 §Operational
//! §1, check 3), and the identity in it (check 4), which an enrollment writes
//! once and a renewal replaces (`crate::identity::sets`).

use std::fs::{File, OpenOptions, TryLockError};
use std::io::ErrorKind;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use super::custody::{self, Guard, Kind};
use super::{Environment, Refusal};
use crate::crypto::pubkey_fingerprint;
use crate::enrollment::EnrolledIdentity;
use crate::errors::EnrollmentError;
use crate::identity::sets::IdentitySets;
use crate::identity::{check_consistency, Identity, PersistedIdentity};
use crate::instance_lock::STDERR_ANOTHER_INSTANCE;
use crate::secure_storage::default_store;
use crate::service::names;

/// The file whose lock a running agent holds.
const LOCK: &str = "lock";
/// Another agent holds it, as on Windows (SPEC-024 §1).
const EXIT_ANOTHER_INSTANCE: u8 = 10;

const NOT_ENROLLED: &str = "this server is not enrolled: run cg-agent --enroll, as its account";
/// What to do with an identity that is no good.
const REPAIR: &str = "remove the identity directory and enroll with a new token";

fn broken(reason: String) -> EnrollmentError {
    EnrollmentError::Persistence(reason)
}

/// The lock of a running agent. The system lets it go with the process.
#[derive(Debug)]
pub struct Lock(#[allow(dead_code)] File);

/// Check 3, for the agent's user `uid`: the directory, `identity/` when it is
/// there, and each file in them are that user's alone (code 5); then the lock,
/// which no other agent holds (code 10).
pub fn take(environment: &Environment, uid: u32) -> Result<Lock, Refusal> {
    let guard = Guard::Private(uid);
    let (state, identity) = (&environment.state, environment.identity());
    custody::require(state, Kind::Directory, guard).map_err(broken)?;
    if custody::check(&identity, Kind::Directory, guard).map_err(broken)? {
        check_files(&identity, None, guard)?;
    }
    check_files(state, Some(&identity), guard)?;

    let path = state.join(LOCK);
    let cannot = |e| broken(format!("cannot lock {}: {e}", path.display()));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
        .map_err(cannot)?;
    match file.try_lock() {
        Ok(()) => Ok(Lock(file)),
        Err(TryLockError::WouldBlock) => Err(Refusal {
            code: EXIT_ANOTHER_INSTANCE,
            line: STDERR_ANOTHER_INSTANCE.to_string(),
        }),
        Err(TryLockError::Error(e)) => Err(cannot(e).into()),
    }
}

/// Everything in `directory` but `besides` is a file under `guard`. One that
/// goes away meanwhile is a running agent's, whose lock says so.
fn check_files(
    directory: &Path,
    besides: Option<&Path>,
    guard: Guard,
) -> Result<(), EnrollmentError> {
    let cannot = |e| broken(format!("cannot list {}: {e}", directory.display()));
    for entry in std::fs::read_dir(directory).map_err(cannot)? {
        let path = entry.map_err(cannot)?.path();
        if besides != Some(&path) {
            custody::check(&path, Kind::File, guard).map_err(broken)?;
        }
    }
    Ok(())
}

/// Whether any file of an identity is there, a renewal's next ones among
/// them.
pub fn is_enrolled(environment: &Environment) -> Result<bool, Refusal> {
    let missing = missing(environment, &names::IDENTITY_SETS)?;
    Ok(missing.len() < names::IDENTITY_SETS.len())
}

/// Those of `files` that the identity does not have.
fn missing(
    environment: &Environment,
    files: &[&'static str],
) -> Result<Vec<&'static str>, EnrollmentError> {
    let mut missing = Vec::new();
    for name in files {
        let path = environment.identity().join(name);
        match std::fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => missing.push(*name),
            Err(e) => return Err(broken(format!("cannot inspect {}: {e}", path.display()))),
        }
    }
    Ok(missing)
}

/// Check 4, after [`take`]: the identity a start presents, which `sets` reads
/// as SPEC-024 Amendment 2026-11-30, item 5, says. Code 2 when there is none,
/// and 5 when it is not whole or its parts do not match.
pub fn load(environment: &Environment, sets: &IdentitySets) -> Result<Identity, Refusal> {
    if !is_enrolled(environment)? {
        return Err(Refusal::new(2, NOT_ENROLLED));
    }
    let missing = missing(environment, &names::IDENTITY_FILES)?;
    if !missing.is_empty() {
        let missing = missing.join(" and ");
        return Err(broken(format!("incomplete identity: {missing} missing; {REPAIR}")).into());
    }
    Ok(sets.read(true)?.identity)
}

/// One set's three files, whose parts match (SPEC-024 Amendment 2026-11-04,
/// item 5).
pub(crate) fn load_set(
    cert: &Path,
    key: &Path,
    identity: &Path,
) -> Result<Identity, EnrollmentError> {
    let identity = crate::identity::load_set(cert, key, identity).map_err(|e| match e {
        EnrollmentError::Persistence(reason) => broken(format!("{reason}; {REPAIR}")),
        other => other,
    })?;
    check_consistency(
        &identity.client_certificate_pem,
        &identity.keypair.public_key_bytes(),
        &identity.agent_id,
    )
    .map_err(|e| broken(format!("inconsistent identity: {e}; {REPAIR}")))?;
    Ok(identity)
}

/// Write the identity of an enrollment, `identity.json` last: a write that
/// stops leaves one that the next start finds incomplete.
pub(super) fn write(
    environment: &Environment,
    enrolled: &EnrolledIdentity,
) -> Result<(), EnrollmentError> {
    let directory = environment.identity();
    let key = default_store()
        .seal(&enrolled.secret_seed[..])
        .map_err(|e| broken(format!("cannot seal private key: {e}")))?;
    let identity = PersistedIdentity {
        agent_id: enrolled.agent_id.clone(),
        agent_pubkey_fingerprint: pubkey_fingerprint(&enrolled.public_key),
        issued_at: enrolled.issued_at.clone(),
        expires_at: enrolled.expires_at.clone(),
    };
    let identity = serde_json::to_vec_pretty(&identity)
        .map_err(|e| broken(format!("cannot serialize identity.json: {e}")))?;
    // `take` checked one that is there.
    if !directory.exists() {
        custody::create_directory(&directory).map_err(broken)?;
    }
    for (name, bytes) in [
        (names::CERT, enrolled.client_certificate_pem.as_bytes()),
        (names::KEY, key.as_slice()),
        (names::IDENTITY, identity.as_slice()),
    ] {
        custody::create(&directory.join(name), bytes).map_err(broken)?;
    }
    Ok(())
}
