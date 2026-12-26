//! SPEC-037 response_ac_014 (the former value): an isolation and its end
//! leave WSL's policy as it was, whatever it was, two isolations in a row
//! with a release between them that could not give it back too; a value that
//! someone changed meanwhile stays, and so does a 0 that no record explains.
//!
//! Each case is run on values and, on Windows, on the registry: on keys of
//! the test's own in the hive of the user that runs it, under a random name,
//! removed at the end. The computer's policy is not one of them.

mod response;
mod test_registry;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use cg_agent::response::wsl::{Policy, Record, Setting, Value};
use cg_agent::response::{Acts as _, Detail, Filters, Outcome, Refusal};
use response::{before_a_post, no_policy, obeyed, off, order, policy, Host};

/// The policies a host can have before an isolation.
fn formers() -> Vec<Setting> {
    let text = |text: &str| -> Vec<u8> {
        text.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    };
    let (string, expandable, binary, wide_number) = (1, 2, 3, 11);
    let mut formers = vec![
        no_policy(),
        // The key without the value.
        Setting {
            key: true,
            value: None,
        },
        off(),
        policy(Value::number(1)),
        policy(Value::number(7)),
    ];
    for (kind, data) in [
        (string, text("0")),
        (expandable, text("%SystemRoot%")),
        (binary, vec![0; 300]),
        (binary, Vec::new()),
        (wide_number, vec![0; 8]),
    ] {
        formers.push(policy(Value { kind, data }));
    }
    formers
}

/// A policy whose value Windows does not let be given back while `refuses`.
struct Refusing {
    policy: Arc<dyn Policy>,
    refuses: AtomicBool,
}

impl Policy for Refusing {
    fn read(&self) -> Result<Setting, Refusal> {
        self.policy.read()
    }

    fn write(&self, value: Option<&Value>) -> Result<(), Refusal> {
        if self.refuses.load(Ordering::SeqCst) {
            return Err(Refusal {
                step: "do what a test refuses",
                code: response::DENIED,
            });
        }
        self.policy.write(value)
    }

    fn remove_empty_key(&self) -> Result<(), Refusal> {
        self.policy.remove_empty_key()
    }

    fn record(&self) -> Result<Record, Refusal> {
        self.policy.record()
    }

    fn keep(&self, former: &Setting) -> Result<(), Refusal> {
        self.policy.keep(former)
    }

    fn forget(&self) -> Result<(), Refusal> {
        self.policy.forget()
    }

    /// Not this computer's: the tests are of the value.
    fn machine_runs(&self) -> Result<bool, Refusal> {
        Ok(false)
    }
}

/// Run `case` on a policy that is values and, on Windows, on one in the
/// registry, each with the policy `former`.
fn on_each(former: &Setting, case: impl Fn(&str, Arc<Refusing>)) {
    let refusing = |policy: Arc<dyn Policy>| {
        Arc::new(Refusing {
            policy,
            refuses: AtomicBool::new(false),
        })
    };
    let values = Host::new();
    values.wsl.set(former.clone());
    case("values", refusing(values.wsl.clone()));
    #[cfg(windows)]
    {
        let own = test_registry::Own::new();
        own.set(former);
        case("the registry", refusing(Arc::new(own.registry())));
    }
}

#[test]
fn response_ac_014_an_isolation_and_its_end_leave_what_was_there() {
    for former in formers() {
        on_each(&former, |on, wsl| {
            let what = format!("{former:?} on {on}");
            assert_eq!(wsl.read(), Ok(former.clone()), "before, {what}");
            let host = Host::on(wsl.clone());
            let (channel, _guard) = response::start(response::setup(None, &host));
            assert_eq!(obeyed(&channel, order(1, "isolate")).outcome, Outcome::Done);
            assert_eq!(wsl.read(), Ok(off()), "{what}");
            assert_eq!(wsl.record(), Ok(Record::Of(former.clone())), "{what}");
            assert_eq!(obeyed(&channel, order(2, "release")).outcome, Outcome::Done);
            assert_eq!(wsl.read(), Ok(former.clone()), "after, {what}");
            assert_eq!(wsl.record(), Ok(Record::None), "{what}");
        });
    }
}

/// The record is written once per isolation, so that the agent's own 0 is
/// never taken for what was there before.
#[test]
fn response_ac_014_two_isolations_in_a_row_leave_what_was_there() {
    for former in formers() {
        on_each(&former, |on, wsl| {
            let what = format!("{former:?} on {on}");
            let host = Host::on(wsl.clone());
            let (channel, _guard) = response::start(response::setup(None, &host));
            obeyed(&channel, order(1, "isolate"));
            obeyed(&channel, order(2, "isolate"));
            assert_eq!(wsl.record(), Ok(Record::Of(former.clone())), "{what}");

            // A 0 that was there before asks for no write: nothing to refuse.
            wsl.refuses.store(true, Ordering::SeqCst);
            let released = obeyed(&channel, order(3, "release"));
            if former != off() {
                assert_eq!(released.outcome, Outcome::Failed, "{what}");
                assert_eq!(released.detail, Some(Detail::WindowsError), "{what}");
                assert_eq!(wsl.record(), Ok(Record::Of(former.clone())), "{what}");
            }
            assert_eq!(host.filters(), Filters::None);
            wsl.refuses.store(false, Ordering::SeqCst);

            obeyed(&channel, order(4, "isolate"));
            assert_eq!(wsl.read(), Ok(off()), "{what}");
            assert_eq!(wsl.record(), Ok(Record::Of(former.clone())), "{what}");
            obeyed(&channel, order(5, "release"));
            assert_eq!(wsl.read(), Ok(former.clone()), "after, {what}");
            assert_eq!(wsl.record(), Ok(Record::None), "{what}");
        });
    }
}

/// Only the agent's 0 is undone: what someone wrote over it stays, and its
/// record goes.
#[test]
fn response_ac_014_a_value_changed_meanwhile_stays() {
    for changed in [
        policy(Value::number(1)),
        policy(Value::number(2)),
        policy(Value {
            kind: 1,
            data: vec![b'0', 0, 0, 0],
        }),
        Setting {
            key: true,
            value: None,
        },
    ] {
        on_each(&policy(Value::number(3)), |on, wsl| {
            let what = format!("{changed:?} on {on}");
            let host = Host::on(wsl.clone());
            let (channel, _guard) = response::start(response::setup(None, &host));
            obeyed(&channel, order(1, "isolate"));
            assert_eq!(wsl.read(), Ok(off()), "{what}");
            wsl.write(changed.value.as_ref()).expect("change it");
            assert_eq!(obeyed(&channel, order(2, "release")).outcome, Outcome::Done);
            assert_eq!(wsl.read(), Ok(changed.clone()), "{what}");
            assert_eq!(wsl.record(), Ok(Record::None), "{what}");
        });
    }
}

/// A key the agent made, in which someone else wrote, is not removed.
#[test]
fn response_ac_014_a_key_that_is_not_empty_stays() {
    on_each(&no_policy(), |on, wsl| {
        let host = Host::on(wsl.clone());
        let (channel, _guard) = response::start(response::setup(None, &host));
        obeyed(&channel, order(1, "isolate"));
        assert_eq!(wsl.record(), Ok(Record::Of(no_policy())), "{on}");
        wsl.write(Some(&Value::number(1))).expect("change it");
        obeyed(&channel, order(2, "release"));
        assert_eq!(wsl.read(), Ok(policy(Value::number(1))), "{on}");
    });
}

#[test]
fn response_ac_014_a_0_with_no_record_stays() {
    on_each(&policy(Value::number(1)), |on, wsl| {
        let host = Host::on(wsl.clone());
        let (channel, _guard) = response::start(response::setup(None, &host));
        obeyed(&channel, order(1, "isolate"));
        wsl.forget().expect("lose the record");
        assert_eq!(obeyed(&channel, order(2, "release")).outcome, Outcome::Done);
        assert_eq!(wsl.read(), Ok(off()), "{on}");
        before_a_post(&channel);
        assert_eq!(wsl.read(), Ok(off()), "{on}");
    });
}

#[test]
fn response_ac_014_a_0_with_a_record_that_is_damaged_stays() {
    for damaged in [Record::Damaged, Record::Unfinished] {
        let host = Host::new();
        let (channel, _guard) = response::start(response::setup(None, &host));
        obeyed(&channel, order(1, "isolate"));
        host.wsl.set_record(damaged);
        assert_eq!(obeyed(&channel, order(2, "release")).outcome, Outcome::Done);
        assert_eq!(host.wsl.setting(), off());
        assert_eq!(host.wsl.kept(), Record::None);
    }
}

/// A record the agent was stopped in the middle of had no 0 after it: the
/// next isolation writes it. One that cannot be understood keeps nothing, and
/// without a record no 0 is written: it is written again too, unless a 0 is
/// there, which can be the agent's own.
#[test]
fn response_ac_014_a_record_that_keeps_nothing_is_written_again() {
    let isolated_over = |record: Record, now: Setting| {
        let host = Host::new();
        host.wsl.set(now);
        // Under filters, as a stop leaves it: with none it would be over.
        host.set_filters(Filters::Partial);
        host.wsl.set_record(record);
        let (channel, _guard) = response::start(response::setup(None, &host));
        obeyed(&channel, order(1, "isolate"));
        assert_eq!(host.wsl.setting(), off());
        host.wsl.kept()
    };
    for now in [policy(Value::number(1)), no_policy()] {
        for record in [Record::Unfinished, Record::Damaged] {
            let kept = isolated_over(record.clone(), now.clone());
            assert_eq!(kept, Record::Of(now.clone()), "{record:?}");
        }
    }
    assert_eq!(isolated_over(Record::Damaged, off()), Record::Damaged);
}

/// Where Windows does not let it be written again, no 0 is.
#[test]
fn response_ac_014_a_damaged_record_that_stays_so_leaves_the_value() {
    let host = Host::new();
    let now = policy(Value::number(1));
    host.wsl.set(now.clone());
    host.set_filters(Filters::Partial);
    host.wsl.set_record(Record::Damaged);
    host.wsl.fail(&[response::Touch::Keep]);
    let (channel, _guard) = response::start(response::setup(None, &host));
    assert_eq!(obeyed(&channel, order(1, "isolate")).outcome, Outcome::Done);
    assert_eq!(host.wsl.setting(), now);
}

#[cfg(windows)]
mod registry {
    //! The record as Windows holds it, in keys of the test's own.

    use super::test_registry::Own;
    use super::*;

    #[test]
    fn response_ac_014_a_record_someone_changed_is_damaged() {
        let own = Own::new();
        let registry = own.registry();
        let former = policy(Value::number(1));
        let (yes, no, other) = (Value::number(1), Value::number(0), Value::number(2));
        for (name, value, read) in [
            ("AllowWSLExisted", None, Record::Unfinished),
            ("AllowWSLExisted", Some(&other), Record::Damaged),
            ("AllowWSLExisted", Some(&no), Record::Damaged),
            ("PolicyKeyExisted", None, Record::Damaged),
            ("PolicyKeyExisted", Some(&no), Record::Damaged),
            ("AllowWSL", None, Record::Damaged),
            // What it says is then another value, which it is understood to be.
            ("AllowWSL", Some(&other), Record::Of(policy(other.clone()))),
            ("PolicyKeyExisted", Some(&yes), Record::Of(former.clone())),
        ] {
            registry.keep(&former).expect("keep the record");
            assert_eq!(registry.record(), Ok(Record::Of(former.clone())));
            own.damage(name, value);
            assert_eq!(registry.record(), Ok(read), "{name} {value:?}");
        }
    }

    /// The writing starts anew: what an unfinished record, or a damaged one,
    /// left is not read with the next.
    #[test]
    fn response_ac_014_a_record_replaces_what_was_left_of_one() {
        for left in [None, Some(Value::number(2))] {
            let own = Own::new();
            let registry = own.registry();
            registry
                .keep(&policy(Value::number(1)))
                .expect("keep a record");
            own.damage("AllowWSLExisted", left.as_ref());
            registry.keep(&no_policy()).expect("keep another");
            assert_eq!(registry.record(), Ok(Record::Of(no_policy())));
        }
    }

    /// What is not there needs no removal: the local release and the service
    /// can both give WSL back.
    #[test]
    fn response_ac_014_a_removal_of_what_is_not_there_is_none() {
        let own = Own::new();
        let registry = own.registry();
        assert_eq!(registry.write(None), Ok(()));
        assert_eq!(registry.remove_empty_key(), Ok(()));
        assert_eq!(registry.forget(), Ok(()));
        assert_eq!(registry.read(), Ok(no_policy()));
        assert_eq!(registry.record(), Ok(Record::None));
    }
}
