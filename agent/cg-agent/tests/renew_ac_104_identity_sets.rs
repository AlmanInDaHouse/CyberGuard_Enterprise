//! SPEC-024 Amendment 2026-11-30 (the renewal's writes of the identity) and
//! SPEC-025 renew_ac_104 (an interrupted swap), unelevated: a renewal's next
//! set is written beside the current one, `key.dat.next`, `cert.pem.next`
//! and `identity.json.next` last, each with its final security and never
//! over a file; a write that fails is undone; the promotion renames the
//! next set onto the current one, `identity.json` last; the withdrawal
//! deletes `identity.json.next` first and stops at a deletion that fails;
//! and every state these steps leave, after each of them, is read by a
//! start as item 5 states: the current set, both pairs, or the assembled
//! set, which is the new pair. The console's next files are its configured
//! paths with `.next` appended (item 8).
//!
//! The custody names the current user where the service's names SYSTEM
//! (`custody_fixtures`), as install_ac_005's tests do.
#![cfg(windows)]

mod common;
mod custody_fixtures;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cg_agent::config::AgentConfig;
use cg_agent::custody;
use cg_agent::enrollment::EnrolledIdentity;
use cg_agent::identity::installed::{self, InstalledCustody};
use cg_agent::identity::sets::{Fault, IdentitySets, SetError, Step};
use custody_fixtures::{default_owner_sid, normalized, owner_and_dacl, sddl, user_only, user_sid};

/// A root with `agent.toml` whose identity paths are in `identity\`, and
/// the custody that names the current user.
struct Root {
    _dir: tempfile::TempDir,
    config: AgentConfig,
    custody: InstalledCustody,
}

fn root() -> Root {
    let dir = tempfile::tempdir().expect("tempdir");
    let identity_dir = dir.path().join("identity");
    let anchor = dir.path().join("server-ca.pem");
    let text = common::enrollment_toml(
        "https://127.0.0.1:9",
        "renew-ac-104",
        Some(&anchor),
        &identity_dir,
    );
    let config = cg_agent::config::load_from_str(&text).expect("config");
    let custody = InstalledCustody {
        identity_dir,
        hygiene_temporary: dir.path().join("agent.toml.hygiene-tmp"),
        policy: user_only(),
        config_policy: custody::Policy {
            allowed: vec![custody_fixtures::user(), custody::Principal::System],
            ..user_only()
        },
        directory_sddl: sddl(true, ""),
        file_sddl: sddl(false, ""),
    };
    Root {
        _dir: dir,
        config,
        custody,
    }
}

fn enrolled(agent_id: &str, seed: [u8; 32], pubkey: [u8; 32], cert_pem: &str) -> EnrolledIdentity {
    EnrolledIdentity {
        agent_id: agent_id.to_string(),
        client_certificate_pem: cert_pem.to_string(),
        issued_at: "2026-11-30T00:00:00Z".to_string(),
        expires_at: "2027-02-28T00:00:00Z".to_string(),
        secret_seed: zeroize::Zeroizing::new(seed),
        public_key: pubkey,
    }
}

/// An enrolled root and the pair a renewal brings.
struct Enrolled {
    root: Root,
    old: [u8; 32],
    new: common::RenewedPair,
    agent_id: String,
}

fn enrolled_root() -> Enrolled {
    let root = root();
    let pki = common::generate_test_pki(common::TEST_AGENT_ID);
    installed::persist(
        &root.config,
        &enrolled(
            &pki.agent_id,
            pki.agent_seed,
            pki.agent_pubkey,
            &pki.client_cert_pem,
        ),
        &root.custody,
    )
    .expect("the current set");
    Enrolled {
        root,
        old: pki.agent_pubkey,
        new: pki.renewed_pair(),
        agent_id: pki.agent_id.clone(),
    }
}

impl Enrolled {
    fn sets(&self) -> IdentitySets {
        IdentitySets::installed(&self.root.config, &self.root.custody).expect("[enrollment]")
    }

    fn next(&self) -> EnrolledIdentity {
        enrolled(
            &self.agent_id,
            self.new.seed,
            self.new.pubkey,
            &self.new.cert_pem,
        )
    }
}

/// A fault hook that records each step and acts at `at`.
fn hook(
    at: Option<(Step, Fault)>,
) -> (
    Arc<Mutex<Vec<Step>>>,
    impl Fn(Step) -> Option<Fault> + Send + Sync + 'static,
) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    let act = move |step: Step| {
        record.lock().unwrap().push(step);
        match at {
            Some((wanted, fault)) if wanted == step => Some(fault),
            _ => None,
        }
    };
    (seen, act)
}

fn next_files(sets: &IdentitySets) -> [PathBuf; 3] {
    [
        sets.next.cert.clone(),
        sets.next.key.clone(),
        sets.next.identity.clone(),
    ]
}

fn present(path: &Path) -> bool {
    path.try_exists().expect("inspect")
}

/// A start's reading: the key it presents and the older pair's key.
fn keys(sets: &IdentitySets, delete_stopped: bool) -> ([u8; 32], Option<[u8; 32]>) {
    let reading = sets.read(delete_stopped).expect("a matching pair");
    (
        reading.identity.keypair.public_key_bytes(),
        reading.older.map(|older| older.keypair.public_key_bytes()),
    )
}

fn code_5(error: cg_agent::errors::EnrollmentError, reason: &str) {
    assert_eq!(error.exit_code(), 5, "{error}");
    let line = error.stderr_line();
    assert!(line.contains(reason), "{line}");
    assert!(!line.contains("BEGIN"), "no PEM: {line}");
}

/// Item 1: a next name is its current one with `.next`.
#[test]
fn renew_ac_104_the_next_names_are_the_current_ones_with_next() {
    let e = enrolled_root();
    let sets = e.sets();
    let dir = &e.root.custody.identity_dir;
    assert_eq!(sets.current.cert, dir.join("cert.pem"));
    assert_eq!(sets.current.key, dir.join("key.dat"));
    assert_eq!(sets.current.identity, dir.join("identity.json"));
    assert_eq!(sets.next.cert, dir.join("cert.pem.next"));
    assert_eq!(sets.next.key, dir.join("key.dat.next"));
    assert_eq!(sets.next.identity, dir.join("identity.json.next"));
}

/// Item 2: `key.dat.next`, `cert.pem.next`, then `identity.json.next`, each
/// with its final security; a start then holds both pairs, the next set
/// presented and the current one kept as the older pair (item 5).
#[test]
fn renew_ac_104_the_next_set_is_written_in_order_with_its_final_security() {
    let e = enrolled_root();
    let (seen, act) = hook(None);
    let sets = e.sets().with_fault(act);
    sets.write_next(&e.next()).expect("written");
    assert_eq!(
        *seen.lock().unwrap(),
        vec![Step::WriteKey, Step::WriteCert, Step::WriteIdentity]
    );
    let (user, owner) = (user_sid(), default_owner_sid());
    for path in next_files(&sets) {
        assert_eq!(
            owner_and_dacl(&path),
            normalized(&format!("O:{owner}D:P(A;;FA;;;{user})")),
            "{}",
            path.display()
        );
    }
    installed::check(&e.root.config, &e.root.custody).expect("six files in custody");
    let (presented, older) = keys(&sets, true);
    assert_eq!(presented, e.new.pubkey, "the next set is presented");
    assert_eq!(older, Some(e.old), "the current set is the older pair");
    let identity: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&sets.next.identity).expect("read")).expect("json");
    assert_eq!(identity["agent_id"], e.agent_id.as_str());
    assert_eq!(
        identity["agent_pubkey_fingerprint"],
        cg_agent::crypto::pubkey_fingerprint(&e.new.pubkey).as_str()
    );
}

/// Item 2: a next file already there is deleted before the writes.
#[test]
fn renew_ac_104_a_leftover_next_file_is_deleted_first() {
    let e = enrolled_root();
    let sets = e.sets();
    custody::create_new_file(&sets.next.key, &sddl(false, ""), b"left by a stopped write")
        .expect("leftover");
    custody::create_new_file(&sets.next.identity, &sddl(false, ""), b"{").expect("leftover");
    sets.write_next(&e.next()).expect("written over nothing");
    assert_eq!(keys(&sets, true).0, e.new.pubkey);
}

/// Item 2: a write that fails is undone, the current set untouched, with no
/// exit; a start reads the current set.
#[test]
fn renew_ac_104_a_write_that_fails_is_undone() {
    for step in [Step::WriteKey, Step::WriteCert, Step::WriteIdentity] {
        let e = enrolled_root();
        let (_, act) = hook(Some((step, Fault::Fail)));
        let sets = e.sets().with_fault(act);
        assert!(
            matches!(sets.write_next(&e.next()), Err(SetError::Failed(_))),
            "{step:?}"
        );
        for path in next_files(&sets) {
            assert!(!present(&path), "{step:?}: {} is undone", path.display());
        }
        assert_eq!(keys(&sets, true), (e.old, None), "{step:?}");
    }
}

/// Item 5: a write stopped before `identity.json.next` is flushed leaves the
/// current set, the start deleting the next files; once it is flushed, both
/// pairs.
#[test]
fn renew_ac_104_a_write_interrupted_at_each_step_reads_as_the_current_set() {
    for step in [Step::WriteKey, Step::WriteCert, Step::WriteIdentity] {
        let e = enrolled_root();
        let (_, act) = hook(Some((step, Fault::Crash)));
        let sets = e.sets().with_fault(act);
        assert_eq!(
            sets.write_next(&e.next()),
            Err(SetError::Crashed),
            "{step:?}"
        );
        let start = e.sets();
        assert_eq!(keys(&start, true), (e.old, None), "{step:?}");
        for path in next_files(&start) {
            assert!(
                !present(&path),
                "{step:?}: {} deleted by the start",
                path.display()
            );
        }
    }
}

/// Item 5: an `identity.json.next` that does not parse is a write that
/// stopped: deleted with its set.
#[test]
fn renew_ac_104_an_identity_json_next_cut_short_is_deleted_with_its_set() {
    let e = enrolled_root();
    let (_, act) = hook(Some((Step::WriteIdentity, Fault::Crash)));
    let sets = e.sets().with_fault(act);
    assert_eq!(sets.write_next(&e.next()), Err(SetError::Crashed));
    custody::create_new_file(
        &sets.next.identity,
        &sddl(false, ""),
        b"{\n  \"agent_id\": \"01934",
    )
    .expect("cut short");
    assert_eq!(keys(&e.sets(), true), (e.old, None));
    for path in next_files(&sets) {
        assert!(!present(&path), "{} deleted", path.display());
    }
}

/// Item 6: a start that may not delete (a console without the lock) leaves a
/// stopped write's files and reads the current set.
#[test]
fn renew_ac_104_a_start_that_may_not_delete_leaves_them() {
    let e = enrolled_root();
    let (_, act) = hook(Some((Step::WriteIdentity, Fault::Crash)));
    let sets = e.sets().with_fault(act);
    assert_eq!(sets.write_next(&e.next()), Err(SetError::Crashed));
    assert_eq!(keys(&e.sets(), false), (e.old, None));
    assert!(present(&sets.next.key) && present(&sets.next.cert), "left");
}

/// Item 3: the renames in order, `identity.json` last, each file keeping the
/// security it was created with; then the current set is the new pair.
#[test]
fn renew_ac_104_the_promotion_renames_in_order() {
    let e = enrolled_root();
    e.sets().write_next(&e.next()).expect("written");
    let (seen, act) = hook(None);
    let sets = e.sets().with_fault(act);
    sets.promote().expect("promoted");
    assert_eq!(
        *seen.lock().unwrap(),
        vec![Step::RenameKey, Step::RenameCert, Step::RenameIdentity]
    );
    for path in next_files(&sets) {
        assert!(!present(&path), "{} renamed", path.display());
    }
    let (user, owner) = (user_sid(), default_owner_sid());
    for path in [
        &sets.current.cert,
        &sets.current.key,
        &sets.current.identity,
    ] {
        assert_eq!(
            owner_and_dacl(path),
            normalized(&format!("O:{owner}D:P(A;;FA;;;{user})")),
            "{}",
            path.display()
        );
    }
    assert_eq!(keys(&sets, true), (e.new.pubkey, None));
    let identity = installed::load(&e.root.config).expect("the current set is consistent");
    assert_eq!(identity.keypair.public_key_bytes(), e.new.pubkey);
}

/// Item 3: without `identity.json.next` there is nothing to promote.
#[test]
fn renew_ac_104_no_promotion_without_identity_json_next() {
    let e = enrolled_root();
    let (_, act) = hook(Some((Step::WriteIdentity, Fault::Crash)));
    let sets = e.sets().with_fault(act);
    assert_eq!(sets.write_next(&e.next()), Err(SetError::Crashed));
    e.sets().promote().expect("nothing to do");
    assert!(
        present(&sets.next.key),
        "a stopped write's key is not renamed"
    );
    assert_eq!(keys(&e.sets(), false), (e.old, None));
}

/// Item 5: a promotion interrupted after each rename reads as the new pair
/// with no older one, and the renames that remain follow.
#[test]
fn renew_ac_104_a_promotion_interrupted_at_each_rename_reads_as_the_new_pair() {
    for step in [Step::RenameKey, Step::RenameCert, Step::RenameIdentity] {
        let e = enrolled_root();
        e.sets().write_next(&e.next()).expect("written");
        let (_, act) = hook(Some((step, Fault::Crash)));
        assert_eq!(
            e.sets().with_fault(act).promote(),
            Err(SetError::Crashed),
            "{step:?}"
        );
        let expected_older = if step == Step::RenameKey {
            Some(e.old)
        } else {
            None
        };
        assert_eq!(
            keys(&e.sets(), true),
            (e.new.pubkey, expected_older),
            "{step:?}"
        );
        e.sets().promote().expect("the renames that remain");
        assert_eq!(keys(&e.sets(), true), (e.new.pubkey, None), "{step:?}");
        for path in next_files(&e.sets()) {
            assert!(!present(&path), "{step:?}: {}", path.display());
        }
    }
}

/// Item 3: a rename that fails stops the promotion there.
#[test]
fn renew_ac_104_a_rename_that_fails_stops_the_promotion() {
    let e = enrolled_root();
    e.sets().write_next(&e.next()).expect("written");
    let (seen, act) = hook(Some((Step::RenameCert, Fault::Fail)));
    let sets = e.sets().with_fault(act);
    assert!(matches!(sets.promote(), Err(SetError::Failed(_))));
    assert_eq!(
        *seen.lock().unwrap(),
        vec![Step::RenameKey, Step::RenameCert]
    );
    assert!(!present(&sets.next.key) && present(&sets.next.cert) && present(&sets.next.identity));
    assert_eq!(keys(&e.sets(), true), (e.new.pubkey, None));
}

/// Item 4: the withdrawal deletes `identity.json.next` first; a start then
/// reads the current set.
#[test]
fn renew_ac_104_the_withdrawal_deletes_identity_json_next_first() {
    let e = enrolled_root();
    e.sets().write_next(&e.next()).expect("written");
    let (seen, act) = hook(None);
    let sets = e.sets().with_fault(act);
    sets.withdraw().expect("withdrawn");
    assert_eq!(
        *seen.lock().unwrap(),
        vec![Step::DeleteIdentity, Step::DeleteCert, Step::DeleteKey]
    );
    for path in next_files(&sets) {
        assert!(!present(&path), "{}", path.display());
    }
    assert_eq!(keys(&sets, true), (e.old, None));
}

/// Item 4: a deletion that fails stops the withdrawal, so that no next file
/// is deleted while `identity.json.next` remains: both pairs again.
#[test]
fn renew_ac_104_a_withdrawal_whose_first_deletion_fails_deletes_nothing_else() {
    let e = enrolled_root();
    e.sets().write_next(&e.next()).expect("written");
    let (seen, act) = hook(Some((Step::DeleteIdentity, Fault::Fail)));
    let sets = e.sets().with_fault(act);
    assert!(matches!(sets.withdraw(), Err(SetError::Failed(_))));
    assert_eq!(*seen.lock().unwrap(), vec![Step::DeleteIdentity]);
    for path in next_files(&sets) {
        assert!(present(&path), "{} kept", path.display());
    }
    assert_eq!(keys(&e.sets(), true), (e.new.pubkey, Some(e.old)));
}

/// Item 5: a withdrawal interrupted after each deletion reads as the current
/// set once `identity.json.next` is gone.
#[test]
fn renew_ac_104_a_withdrawal_interrupted_at_each_deletion_reads_as_the_current_set() {
    for step in [Step::DeleteIdentity, Step::DeleteCert, Step::DeleteKey] {
        let e = enrolled_root();
        e.sets().write_next(&e.next()).expect("written");
        let (_, act) = hook(Some((step, Fault::Crash)));
        assert_eq!(
            e.sets().with_fault(act).withdraw(),
            Err(SetError::Crashed),
            "{step:?}"
        );
        let expected = if step == Step::DeleteIdentity {
            (e.new.pubkey, Some(e.old))
        } else {
            (e.old, None)
        };
        assert_eq!(keys(&e.sets(), true), expected, "{step:?}");
    }
}

/// Item 5: the identity step's custody check covers the next files.
#[test]
fn renew_ac_104_a_next_file_of_another_security_is_code_5() {
    for name in ["key.dat.next", "cert.pem.next", "identity.json.next"] {
        let e = enrolled_root();
        let path = e.root.custody.identity_dir.join(name);
        custody::create_new_file(&path, &sddl(false, "(A;;FR;;;WD)"), b"x").expect("planted");
        let error = installed::check(&e.root.config, &e.root.custody).expect_err("refused");
        code_5(error, name);
    }
}

/// Item 4: a deletion that fails after `identity.json.next` stops the
/// withdrawal there; a start reads the current set and deletes the rest.
#[test]
fn renew_ac_104_a_later_deletion_that_fails_stops_the_withdrawal() {
    for (step, seen) in [
        (
            Step::DeleteCert,
            vec![Step::DeleteIdentity, Step::DeleteCert],
        ),
        (
            Step::DeleteKey,
            vec![Step::DeleteIdentity, Step::DeleteCert, Step::DeleteKey],
        ),
    ] {
        let e = enrolled_root();
        e.sets().write_next(&e.next()).expect("written");
        let (recorded, act) = hook(Some((step, Fault::Fail)));
        let sets = e.sets().with_fault(act);
        assert!(
            matches!(sets.withdraw(), Err(SetError::Failed(_))),
            "{step:?}"
        );
        assert_eq!(*recorded.lock().unwrap(), seen, "{step:?}");
        assert!(present(&sets.next.key), "{step:?}: key.dat.next kept");
        assert_eq!(keys(&e.sets(), true), (e.old, None), "{step:?}");
        for path in next_files(&sets) {
            assert!(
                !present(&path),
                "{step:?}: {} deleted by the start",
                path.display()
            );
        }
    }
}

/// Item 5: a next certificate for another key is an assembled set that does
/// not match, code 5.
#[test]
fn renew_ac_104_a_next_certificate_for_another_key_is_code_5() {
    let e = enrolled_root();
    e.sets().write_next(&e.next()).expect("written");
    let sets = e.sets();
    std::fs::remove_file(&sets.next.cert).expect("cert.pem.next");
    let other = common::generate_test_pki(common::TEST_AGENT_ID).renewed_pair();
    custody::create_new_file(&sets.next.cert, &sddl(false, ""), other.cert_pem.as_bytes())
        .expect("another key's certificate");
    let error = sets.read(true).expect_err("refused");
    code_5(error, "inconsistent identity");
}

/// Item 5: a current set of another agent is no older pair.
#[test]
fn renew_ac_104_a_current_set_of_another_agent_is_no_older_pair() {
    let root = root();
    let other = common::generate_test_pki("01934abc-def0-7000-89ab-000000000042");
    installed::persist(
        &root.config,
        &enrolled(
            &other.agent_id,
            other.agent_seed,
            other.agent_pubkey,
            &other.client_cert_pem,
        ),
        &root.custody,
    )
    .expect("another agent's set");
    let pki = common::generate_test_pki(common::TEST_AGENT_ID);
    let new = pki.renewed_pair();
    let sets = IdentitySets::installed(&root.config, &root.custody).expect("sets");
    sets.write_next(&enrolled(
        &pki.agent_id,
        new.seed,
        new.pubkey,
        &new.cert_pem,
    ))
    .expect("written");
    assert_eq!(keys(&sets, true), (new.pubkey, None));
}

/// Item 5: an assembled set that does not match is code 5, with neither
/// enrollment nor the current set.
#[test]
fn renew_ac_104_an_assembled_set_that_does_not_match_is_code_5() {
    let e = enrolled_root();
    e.sets().write_next(&e.next()).expect("written");
    std::fs::remove_file(&e.sets().next.key).expect("no key.dat.next");
    let error = e
        .sets()
        .read(true)
        .expect_err("identity.json.next beside the old key");
    code_5(error, "fingerprint mismatch");
}

// The console (item 8): its configured paths with `.next`, its own custody.

fn console_root() -> (tempfile::TempDir, AgentConfig, common::TlsTestPki) {
    let dir = tempfile::tempdir().expect("tempdir");
    let anchor = dir.path().join("server-ca.pem");
    let text = common::enrollment_toml(
        "https://127.0.0.1:9",
        "renew-ac-104",
        Some(&anchor),
        dir.path(),
    );
    let config = cg_agent::config::load_from_str(&text).expect("config");
    let pki = common::generate_test_pki(common::TEST_AGENT_ID);
    cg_agent::identity::persist_identity(
        &config,
        &enrolled(
            &pki.agent_id,
            pki.agent_seed,
            pki.agent_pubkey,
            &pki.client_cert_pem,
        ),
    )
    .expect("the current set");
    (dir, config, pki)
}

#[test]
fn renew_ac_104_the_console_renews_beside_its_configured_paths() {
    let (_dir, config, pki) = console_root();
    let enr = config.enrollment.as_ref().expect("[enrollment]");
    let sets = IdentitySets::console(&config).expect("[enrollment]");
    assert_eq!(
        sets.next.cert,
        PathBuf::from(format!("{}.next", enr.cert_path))
    );
    assert_eq!(
        sets.next.key,
        PathBuf::from(format!("{}.next", enr.key_path))
    );
    assert_eq!(
        sets.next.identity,
        PathBuf::from(format!("{}.next", enr.identity_path))
    );

    let new = pki.renewed_pair();
    sets.write_next(&enrolled(
        &pki.agent_id,
        new.seed,
        new.pubkey,
        &new.cert_pem,
    ))
    .expect("written");
    assert_eq!(keys(&sets, true), (new.pubkey, Some(pki.agent_pubkey)));
    sets.promote().expect("promoted");
    assert_eq!(keys(&sets, true), (new.pubkey, None));
    let identity = cg_agent::identity::load_identity(&config).expect("FR-008 holds");
    assert_eq!(identity.keypair.public_key_bytes(), new.pubkey);
}

#[test]
fn renew_ac_104_the_console_reads_each_interrupted_step() {
    let steps = [
        Step::WriteKey,
        Step::WriteCert,
        Step::WriteIdentity,
        Step::RenameKey,
        Step::RenameCert,
        Step::RenameIdentity,
    ];
    for step in steps {
        let (_dir, config, pki) = console_root();
        let new = pki.renewed_pair();
        let next = enrolled(&pki.agent_id, new.seed, new.pubkey, &new.cert_pem);
        let (_, act) = hook(Some((step, Fault::Crash)));
        let sets = IdentitySets::console(&config)
            .expect("sets")
            .with_fault(act);
        let written = sets.write_next(&next);
        if matches!(step, Step::WriteKey | Step::WriteCert | Step::WriteIdentity) {
            assert_eq!(written, Err(SetError::Crashed), "{step:?}");
            assert_eq!(keys(&sets, true), (pki.agent_pubkey, None), "{step:?}");
            continue;
        }
        written.expect("written");
        assert_eq!(sets.promote(), Err(SetError::Crashed), "{step:?}");
        let expected_older = (step == Step::RenameKey).then_some(pki.agent_pubkey);
        assert_eq!(keys(&sets, true), (new.pubkey, expected_older), "{step:?}");
    }
}

/// Item 6: the console's start deletes a stopped write only when it may
/// (`ensure_identity_with`), and reads the current set either way.
#[tokio::test]
async fn renew_ac_104_the_console_start_deletes_a_stopped_write_only_when_it_may() {
    let (dir, config, pki) = console_root();
    let config_path = dir.path().join("agent.toml");
    let new = pki.renewed_pair();
    let next = enrolled(&pki.agent_id, new.seed, new.pubkey, &new.cert_pem);
    let (_, act) = hook(Some((Step::WriteIdentity, Fault::Crash)));
    let sets = IdentitySets::console(&config)
        .expect("sets")
        .with_fault(act);
    assert_eq!(sets.write_next(&next), Err(SetError::Crashed));
    let kept = cg_agent::identity::ensure_identity_with(&config, &config_path, false)
        .await
        .expect("the current set");
    assert_eq!(kept.keypair.public_key_bytes(), pki.agent_pubkey);
    assert!(present(&sets.next.key), "left without the lock");
    let read = cg_agent::identity::ensure_identity_with(&config, &config_path, true)
        .await
        .expect("the current set");
    assert_eq!(read.keypair.public_key_bytes(), pki.agent_pubkey);
    assert!(!present(&sets.next.key), "deleted with the lock");
}
