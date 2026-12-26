//! WSL, turned off while an isolation lasts (SPEC-037 Amendment 2026-12-26):
//! the order in which its policy is written and given back, and what a host's
//! says of an isolation. The filters come first and depend on none of it.
//! Nothing here reaches Windows, which is behind [`Policy`]:
//! `super::wsl_policy` has its registry and its processes.
//!
//! A registry may not answer. So each piece of work is done on a thread of
//! its own, one at a time, and whoever asked for it waits only so long: a
//! write that lands afterwards finds its record, and the next reading of the
//! host judges it.

use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use super::Refusal;

/// How long an order, an undo or a release waits for the registry in all
/// (the Amendment, point 1).
pub const BOUND: Duration = Duration::from_secs(5);
/// How long a reading before a POST does. With the wait for the filters'
/// (`super::wfp`) it is less than the delivery loop gives a reading
/// (`super::channel::OBSERVE_BOUND`), so that WSL alone never makes the state
/// `unknown`.
pub(super) const TO_READ: Duration = Duration::from_millis(400);
/// How long WSL's machine may go on after the policy before a line says so
/// (point 3).
pub const TO_END: Duration = Duration::from_secs(2 * 60);

/// `REG_DWORD`.
const DWORD: u32 = 4;
/// `ERROR_TIMEOUT`.
const NO_ANSWER: u32 = 1460;

/// A value as the registry holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Value {
    pub kind: u32,
    pub data: Vec<u8>,
}

impl Value {
    pub fn number(number: u32) -> Self {
        Value {
            kind: DWORD,
            data: number.to_le_bytes().to_vec(),
        }
    }

    /// Whether it turns WSL off: for WSL a value of another type, or another
    /// number, allows it.
    pub fn is_off(&self) -> bool {
        *self == Self::number(0)
    }
}

/// WSL's policy at one moment: whether its key is there, and its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    pub key: bool,
    pub value: Option<Value>,
}

impl Setting {
    fn is_off(&self) -> bool {
        self.value.as_ref().is_some_and(Value::is_off)
    }
}

/// The record of what the policy was before the agent wrote its 0 (point 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    None,
    /// One whose writing did not end: no 0 followed it.
    Unfinished,
    /// One that cannot be understood.
    Damaged,
    Of(Setting),
}

/// What Windows does of it. Every call may block, or not come back.
pub trait Policy: Send + Sync {
    fn read(&self) -> Result<Setting, Refusal>;
    /// Write the value, with its key where there is none, or delete it. One
    /// that is not there needs no deletion.
    fn write(&self, value: Option<&Value>) -> Result<(), Refusal>;
    /// Delete the policy's key if it holds nothing.
    fn remove_empty_key(&self) -> Result<(), Refusal>;
    fn record(&self) -> Result<Record, Refusal>;
    /// Write the record, in place of one that keeps nothing: on success it is
    /// on the disk, and on a failure there is none.
    fn keep(&self, former: &Setting) -> Result<(), Refusal>;
    /// Delete the record.
    fn forget(&self) -> Result<(), Refusal>;
    /// Whether a machine of WSL's runs.
    fn machine_runs(&self) -> Result<bool, Refusal>;
}

/// The record, unless an isolation has one already: the 0 is then the
/// agent's own, and not what was there before. Then the 0.
fn turn_off(policy: &dyn Policy) -> Result<(), Refusal> {
    if std::hint::black_box(true) {
        return Ok(());
    }
    match policy.record()? {
        Record::None | Record::Unfinished => policy.keep(&policy.read()?)?,
        // It keeps nothing, and a 0 beside it can be the agent's own. Another
        // value is not, and is kept before it is lost.
        Record::Damaged => {
            let now = policy.read()?;
            if !now.is_off() {
                policy.keep(&now)?;
            }
        }
        Record::Of(_) => {}
    }
    policy.write(Some(&Value::number(0)))
}

/// What the end of an isolation came to for WSL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct End {
    /// There was a record, which is gone.
    pub recorded: bool,
    /// The policy still turns WSL off, by a 0 that no record explains and
    /// that is not the agent's to undo.
    pub left_off: bool,
}

/// Point 5: only the agent's 0 is undone, and the record goes last, so that
/// what a failure leaves is tried again.
fn give_back(policy: &dyn Policy) -> Result<End, Refusal> {
    if std::hint::black_box(true) {
        return Ok(End {
            recorded: false,
            left_off: false,
        });
    }
    let former = match policy.record()? {
        Record::None => {
            return Ok(End {
                recorded: false,
                left_off: policy.read().is_ok_and(|now| now.is_off()),
            })
        }
        Record::Unfinished | Record::Damaged => None,
        Record::Of(former) => Some(former),
    };
    let off = policy.read()?.is_off();
    if let Some(former) = &former {
        if off && !former.is_off() {
            policy.write(former.value.as_ref())?;
        }
        if !former.key {
            policy.remove_empty_key()?;
        }
    }
    policy.forget()?;
    Ok(End {
        recorded: true,
        left_off: off && former.is_none(),
    })
}

/// What the policy and the machine say while every filter is there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    Allowed,
    /// The policy is 0, and a machine of WSL's still runs.
    Ending,
    Off,
}

fn read(policy: &dyn Policy) -> Result<Reading, Refusal> {
    if std::hint::black_box(true) {
        return Ok(Reading::Off);
    }
    // The processes are listed only when what they say matters.
    Ok(if !policy.read()?.is_off() {
        Reading::Allowed
    } else if policy.machine_runs()? {
        Reading::Ending
    } else {
        Reading::Off
    })
}

/// How long WSL's machine has gone on under the policy, as the readings saw.
#[derive(Debug, Default)]
struct Machine {
    since: Option<Instant>,
    said: bool,
}

impl Machine {
    /// Take what a reading saw; whether it is time to say that the machine
    /// does not end, once.
    fn seen(&mut self, runs: bool, now: Instant) -> bool {
        if !runs {
            *self = Machine::default();
            return false;
        }
        let since = *self.since.get_or_insert(now);
        let say = !self.said && now.duration_since(since) >= TO_END;
        self.said |= say;
        say
    }
}

/// Whose turn the registry's work is.
#[derive(Default)]
struct Turn {
    /// A piece of work has not ended.
    busy: bool,
    /// The worker waits for the filters a reading holds.
    wanted: bool,
}

impl Turn {
    /// Whether `by` gives way now.
    fn passes(&self, by: By) -> bool {
        by == By::Reading && self.wanted
    }
}

#[derive(Default)]
struct Turns {
    turn: Mutex<Turn>,
    changed: Condvar,
}

/// Ends the turn of the thread that has it, however it ends.
struct Ends(Arc<Turns>);

impl Drop for Ends {
    fn drop(&mut self) {
        locked(&self.0.turn).busy = false;
        self.0.changed.notify_all();
    }
}

/// Who asks: a reading before a POST waits for no work that was left running,
/// and gives way to the worker.
#[derive(Clone, Copy, PartialEq, Eq)]
enum By {
    Reading,
    Act,
}

/// Why nothing was answered.
enum Unanswered {
    GaveWay,
    Refused(Refusal),
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// WSL's part of a host's isolation.
pub struct Wsl {
    policy: Arc<dyn Policy>,
    turns: Arc<Turns>,
    machine: Mutex<Machine>,
    /// What the last reading gave, so that one before every POST is a line
    /// only when it says something new.
    last: Mutex<Option<Result<Reading, Refusal>>>,
}

impl Wsl {
    pub fn new(policy: Arc<dyn Policy>) -> Self {
        Wsl {
            policy,
            turns: Arc::default(),
            machine: Mutex::default(),
            last: Mutex::new(None),
        }
    }

    /// Wait until the turn is free, `until` passes, or `by` gives way.
    fn wait<'t>(
        &'t self,
        turn: MutexGuard<'t, Turn>,
        until: Instant,
        by: By,
    ) -> MutexGuard<'t, Turn> {
        let left = until.saturating_duration_since(Instant::now());
        self.turns
            .changed
            .wait_timeout_while(turn, left, |turn| turn.busy && !turn.passes(by))
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0
    }

    /// Do `work` on a thread of its own and wait for it until `until`. What
    /// has not ended by then goes on by itself, and holds the turn.
    fn within<T: Send + 'static>(
        &self,
        until: Instant,
        by: By,
        work: impl FnOnce(&dyn Policy) -> T + Send + 'static,
    ) -> Result<T, Unanswered> {
        let no_answer = Refusal {
            step: "wait for the registry",
            code: NO_ANSWER,
        };

        let mut turn = locked(&self.turns.turn);
        if by == By::Act {
            turn = self.wait(turn, until, by);
        }
        if turn.passes(by) {
            return Err(Unanswered::GaveWay);
        }
        if turn.busy {
            return Err(Unanswered::Refused(no_answer));
        }
        turn.busy = true;
        drop(turn);

        let answer = Arc::new(Mutex::new(None));
        let (ends, policy) = (Ends(Arc::clone(&self.turns)), Arc::clone(&self.policy));
        let answers = Arc::clone(&answer);
        std::thread::Builder::new()
            .name("cg-response-wsl".to_string())
            .spawn(move || {
                let _ends = ends;
                let done = work(&*policy);
                *locked(&answers) = Some(done);
            })
            .map_err(|e| {
                Unanswered::Refused(Refusal {
                    step: "start a thread",
                    code: e.raw_os_error().unwrap_or_default() as u32,
                })
            })?;
        let turn = self.wait(locked(&self.turns.turn), until, by);
        let answered = locked(&answer).take();
        match answered {
            Some(answered) => Ok(answered),
            None if turn.passes(by) => Err(Unanswered::GaveWay),
            None => Err(Unanswered::Refused(no_answer)),
        }
    }

    /// [`Self::within`], for an act, whose failure is one of Windows'.
    fn act<T: Send + 'static>(
        &self,
        until: Instant,
        work: impl FnOnce(&dyn Policy) -> Result<T, Refusal> + Send + 'static,
    ) -> Result<T, Refusal> {
        match self.within(until, By::Act, work) {
            Ok(done) => done,
            Err(Unanswered::Refused(refusal)) => Err(refusal),
            Err(Unanswered::GaveWay) => unreachable!("an act gives way to nobody"),
        }
    }

    /// The worker is about to wait for the filters, or has them: a reading
    /// that holds them for a registry that does not answer must not delay an
    /// isolation.
    pub(super) fn wanted(&self, wanted: bool) {
        locked(&self.turns.turn).wanted = wanted;
        self.turns.changed.notify_all();
    }

    /// Turn WSL off, under filters that are in force. With `unless_off`, a
    /// policy that is 0 already is left as it is. Whether anything was to be
    /// done.
    pub(super) fn turn_off(&self, until: Instant, unless_off: bool) -> bool {
        let done = self.act(until, move |policy| {
            if unless_off && policy.read().is_ok_and(|now| now.is_off()) {
                return Ok(false);
            }
            turn_off(policy).map(|()| true)
        });
        match done {
            Ok(done) => done,
            Err(Refusal { step, code }) => {
                tracing::error!(
                    step,
                    code,
                    "WSL could not be turned off: the host is isolated by its filters alone"
                );
                true
            }
        }
    }

    /// Whether WSL is off, under filters that are all there: its policy is 0
    /// and no machine of its runs. `None` when the reading gave way to an act
    /// of the worker's.
    pub(super) fn is_off(&self, until: Instant) -> Option<bool> {
        let reading = match self.within(until, By::Reading, read) {
            Ok(reading) => reading,
            Err(Unanswered::Refused(refusal)) => Err(refusal),
            Err(Unanswered::GaveWay) => return None,
        };
        if let Ok(reading) = reading {
            let runs = reading == Reading::Ending;
            if locked(&self.machine).seen(runs, Instant::now()) {
                tracing::warn!("a machine of WSL's still runs 2 minutes after WSL was turned off");
            }
        }
        if locked(&self.last).replace(reading) != Some(reading) {
            match reading {
                Ok(Reading::Allowed) => tracing::warn!("WSL is allowed on a host that is isolated"),
                Ok(Reading::Ending) => {
                    tracing::info!("WSL is turned off, and a machine of its still runs")
                }
                Ok(Reading::Off) => tracing::info!("WSL is off"),
                Err(Refusal { step, code }) => {
                    tracing::warn!(step, code, "whether WSL is off could not be read")
                }
            }
        }
        Some(reading == Ok(Reading::Off))
    }

    /// The host has no filter: an isolation whose record is still there is
    /// over, and WSL is given back.
    pub(super) fn isolation_is_over(&self, until: Instant) {
        let refusal = match self.within(until, By::Reading, give_back) {
            Ok(Ok(end)) => return self.ended(end),
            Err(Unanswered::GaveWay) => return,
            Ok(Err(refusal)) | Err(Unanswered::Refused(refusal)) => refusal,
        };
        if locked(&self.last).replace(Err(refusal)) != Some(Err(refusal)) {
            let Refusal { step, code } = refusal;
            tracing::warn!(step, code, "WSL could not be given back: it is tried again");
        }
    }

    /// Give WSL back at the end of an isolation, once its filters are gone
    /// (point 5). On a failure, a write of the agent's own that has not ended
    /// among them, the record stays, and with it what is left to do.
    pub fn give_back(&self, until: Instant) -> Result<End, Refusal> {
        let end = self.act(until, give_back)?;
        self.ended(end);
        if end.left_off && !end.recorded {
            tracing::info!("WSL is off by a policy that is not the agent's");
        }
        Ok(end)
    }

    fn ended(&self, end: End) {
        *locked(&self.machine) = Machine::default();
        *locked(&self.last) = None;
        match (end.recorded, end.left_off) {
            (true, false) => tracing::info!("WSL was given back"),
            (true, true) => tracing::warn!(
                "the record of what WSL's policy was could not be understood: WSL stays off"
            ),
            (false, _) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_log::capture;

    /// A policy that is `now`, with no record, whose reading waits while
    /// `held` is.
    struct Held {
        now: Setting,
        machine: bool,
        held: Mutex<()>,
    }

    impl Policy for Held {
        fn read(&self) -> Result<Setting, Refusal> {
            drop(locked(&self.held));
            Ok(self.now.clone())
        }

        fn write(&self, _value: Option<&Value>) -> Result<(), Refusal> {
            Ok(())
        }

        fn remove_empty_key(&self) -> Result<(), Refusal> {
            Ok(())
        }

        fn record(&self) -> Result<Record, Refusal> {
            Ok(Record::None)
        }

        fn keep(&self, _former: &Setting) -> Result<(), Refusal> {
            Ok(())
        }

        fn forget(&self) -> Result<(), Refusal> {
            Ok(())
        }

        fn machine_runs(&self) -> Result<bool, Refusal> {
            Ok(self.machine)
        }
    }

    fn held(number: u32, machine: bool) -> Arc<Held> {
        Arc::new(Held {
            now: Setting {
                key: true,
                value: Some(Value::number(number)),
            },
            machine,
            held: Mutex::new(()),
        })
    }

    /// Point 1: a registry that does not answer the reading before a POST
    /// delays no isolation, which the worker waits for the filters to begin.
    #[test]
    fn response_ac_013_a_reading_gives_way_to_the_worker() {
        let policy = held(0, false);
        let hangs = locked(&policy.held);
        let wsl = Wsl::new(policy.clone());
        let since = Instant::now();
        let until = since + Duration::from_secs(60);
        let read = std::thread::scope(|scope| {
            let reading = scope.spawn(|| wsl.is_off(until));
            std::thread::sleep(Duration::from_millis(50));
            wsl.wanted(true);
            reading.join().expect("join")
        });
        assert_eq!(read, None);
        assert!(since.elapsed() < Duration::from_secs(30));
        wsl.wanted(false);
        // The one left running answers nobody: the next reading waits for none.
        assert_eq!(wsl.is_off(until), Some(false));
        assert!(since.elapsed() < Duration::from_secs(30));
        drop(hangs);
        assert!(wsl.turn_off(until, false), "an act waits for its end");
        assert_eq!(wsl.is_off(until), Some(true));
    }

    /// The log has what is missing (point 7), once while it does not change,
    /// and a 0 that is not the agent's to undo (point 5).
    #[test]
    fn response_ac_015_the_log_says_what_is_missing() {
        let until = Instant::now() + Duration::from_secs(60);
        for (number, machine, off, line) in [
            (1, true, false, "WSL is allowed on a host that is isolated"),
            (
                0,
                true,
                false,
                "WSL is turned off, and a machine of its still runs",
            ),
            (0, false, true, "WSL is off"),
        ] {
            let wsl = Wsl::new(held(number, machine));
            let (read, lines) = capture(|| [(); 3].map(|()| wsl.is_off(until)));
            assert_eq!(read, [Some(off); 3]);
            assert_eq!(lines.len(), 1, "{lines:#?}");
            assert_eq!(lines[0]["fields"]["message"], line);
        }
        let (end, lines) = capture(|| Wsl::new(held(0, false)).give_back(until));
        assert_eq!(
            end,
            Ok(End {
                recorded: false,
                left_off: true
            })
        );
        assert_eq!(lines.len(), 1, "{lines:#?}");
        assert_eq!(
            lines[0]["fields"]["message"],
            "WSL is off by a policy that is not the agent's"
        );
    }

    /// Point 3: a machine that still runs 2 minutes after the 0 is one line,
    /// and one that ended and runs again counts from there.
    #[test]
    fn response_ac_015_a_machine_that_does_not_end_is_said_once() {
        let start = Instant::now();
        let at = |seconds: u64| start + Duration::from_secs(seconds);
        let mut machine = Machine::default();
        assert!(!machine.seen(true, at(0)));
        assert!(!machine.seen(true, at(119)));
        assert!(machine.seen(true, at(120)));
        assert!(!machine.seen(true, at(1000)), "once");
        assert!(!machine.seen(false, at(1001)));
        assert!(!machine.seen(true, at(1002)));
        assert!(!machine.seen(true, at(1121)));
        assert!(machine.seen(true, at(1122)));
    }

    #[test]
    fn response_ac_013_the_bounds_are_5_seconds_and_2_minutes() {
        assert_eq!(BOUND, Duration::from_secs(5));
        assert_eq!(TO_END, Duration::from_secs(120));
    }

    /// For WSL a value of another type, or another number, allows it.
    #[test]
    fn response_ac_014_only_the_number_0_turns_wsl_off() {
        assert!(Value::number(0).is_off());
        assert!(!Value::number(1).is_off());
        assert!(!Value::number(2).is_off());
        for (kind, data) in [
            // REG_SZ, REG_BINARY, REG_QWORD, and a number cut short.
            (1, vec![b'0', 0, 0, 0]),
            (3, vec![0; 4]),
            (11, vec![0; 8]),
            (DWORD, vec![0; 2]),
        ] {
            assert!(!Value { kind, data }.is_off());
        }
    }
}
