//! The computer's sleep, as Windows tells the service of it and the delivery
//! loop says it (SPEC-036 Amendment 2026-12-25, §1).
//!
//! The control handler, on its own thread, hands each event to
//! [`Power::told`]. The loop asks for the state at each body it makes, and
//! makes one request at once when an event asks for one: a suspend, for which
//! the handler waits, or on a computer with Modern Standby, which announces
//! none, the display turned off, for which it does not. A console is told of
//! nothing, and its state never changes.
//!
//! The state has two sources, each with an end of its own: a suspend ends
//! when Windows resumes, and a display that turned off when it turns on, which
//! ends a suspend too. A computer that wakes by itself with its display off,
//! for its maintenance, may go back to sleep without a word, so its requests
//! go on saying that they can be the last.
//!
//! Windows waits for a suspend's request and for nothing else, so a suspend
//! alone lets go of what the loop has under way: a request that was made
//! before it came, a retry's wait or a renewal. A display lets go of nothing,
//! and its request comes after. The log has the suspends and the resumes, and
//! not the display, which would write down when someone was at the computer.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

use crate::host_state::Leaving;

/// How long a suspend's request holds Windows back: inside the contract's 1.5
/// seconds, as the run's budget is inside its stop's deadline, so that a
/// thread that wakes late still returns before them.
const SUSPEND_WAIT: Duration = Duration::from_millis(1400);

/// What Windows told the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerEvent {
    /// `PBT_APMSUSPEND`.
    Suspend,
    /// `PBT_APMRESUMEAUTOMATIC`, `PBT_APMRESUMESUSPEND` or
    /// `PBT_APMRESUMECRITICAL`.
    Resume,
    /// The console's display is off. The first of the two display events is
    /// Windows' answer to the registration, and says how the display was.
    DisplayOff,
    /// The console's display is on, or dimmed.
    DisplayOn,
}

/// The state, between the control handler and the delivery loop.
#[derive(Default)]
pub struct Power {
    inner: Mutex<Inner>,
    /// Wakes a handler that waits for its request.
    settled: Condvar,
    /// Wakes the loop: a request was asked for.
    asked: Notify,
    /// Wakes [`Power::log_changes`].
    changed: Notify,
}

#[derive(Default)]
struct Inner {
    suspended: bool,
    /// Whether the display is off; `None` until Windows first says.
    display_off: Option<bool>,
    /// The loop runs, so a request asked for is made.
    attended: bool,
    /// The requests asked for; how many of them the last body made answers;
    /// and how many an attempt that ended did. Each is at most the one before.
    asked: u64,
    /// The last of them that a suspend asked for.
    suspend: u64,
    carried: u64,
    ended: u64,
    /// How many requests under way were let go for one asked for.
    let_go: u64,
    /// The lines not logged yet.
    lines: VecDeque<&'static str>,
}

impl Inner {
    fn leaving(&self) -> bool {
        self.suspended || self.display_off == Some(true)
    }
}

impl Power {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take one event of Windows'. A suspend returns when its request was
    /// answered or failed, when Windows resumed, when the loop ended, or when
    /// its time passed, whichever is first; any other event at once. It never
    /// logs: a log that does not answer would hold Windows back.
    pub fn told(&self, event: PowerEvent) {
        let since = Instant::now();
        let mut inner = self.lock();
        let before = inner.leaving();
        let slept = inner.suspended;
        let asks = match event {
            PowerEvent::Suspend => {
                inner.suspended = true;
                true
            }
            PowerEvent::Resume => {
                inner.suspended = false;
                false
            }
            // A display already off when Windows first says how it is did not
            // turn off now: it sets the state and asks for nothing. Nor does
            // one that turns off once a suspend's request was asked for.
            PowerEvent::DisplayOff => inner.display_off.replace(true) == Some(false) && !before,
            PowerEvent::DisplayOn => {
                inner.suspended = false;
                inner.display_off = Some(false);
                false
            }
        };
        let after = inner.leaving();
        if inner.suspended != slept {
            let line = if inner.suspended {
                "the computer is going to sleep"
            } else {
                "the computer is awake"
            };
            inner.lines.push_back(line);
            self.changed.notify_one();
        }
        if !after {
            // What was asked for and not made yet has nothing left to say.
            inner.carried = inner.asked;
        }
        // A suspend that waits may be over, whatever the display says.
        self.settled.notify_all();
        if !asks || !inner.attended {
            return;
        }
        inner.asked += 1;
        let mine = inner.asked;
        if event == PowerEvent::Suspend {
            inner.suspend = mine;
        }
        self.asked.notify_one();
        if event != PowerEvent::Suspend {
            return;
        }
        while inner.ended < mine && inner.suspended && inner.attended {
            let Some(left) = SUSPEND_WAIT
                .checked_sub(since.elapsed())
                .filter(|left| !left.is_zero())
            else {
                return;
            };
            inner = self
                .settled
                .wait_timeout(inner, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// The delivery loop begins: until the guard drops, what is asked for is
    /// made.
    pub(crate) fn attend(self: &Arc<Self>) -> Attending {
        self.lock().attended = true;
        Attending(Arc::clone(self))
    }

    /// Whether a request was asked for that no body answers yet.
    pub(crate) fn is_asked(&self) -> bool {
        let inner = self.lock();
        inner.asked > inner.carried
    }

    /// Resolves once [`Self::is_asked`].
    pub(crate) async fn asked(&self) {
        while !self.is_asked() {
            self.asked.notified().await;
        }
    }

    /// How many requests were asked for until now: one begun now answers them.
    pub(crate) fn mark(&self) -> u64 {
        self.lock().asked
    }

    /// Resolves once a suspend has asked for a request, after `mark`, that no
    /// body answers yet: Windows waits, and what is under way since `mark` is
    /// to be let go. What began after the suspend is its own request, which
    /// takes a while to have a body and is not.
    pub(crate) async fn suspending(&self, mark: u64) {
        loop {
            {
                let inner = self.lock();
                if inner.suspend > inner.carried.max(mark) {
                    return;
                }
            }
            self.asked.notified().await;
        }
    }

    /// The state for a body made now, which answers every request asked for
    /// until now.
    pub(crate) fn leaving(&self) -> Option<Leaving> {
        let mut inner = self.lock();
        inner.carried = inner.asked;
        inner.leaving().then_some(Leaving::Suspend)
    }

    /// A request under way was let go.
    pub(crate) fn lets_go(&self) {
        self.lock().let_go += 1;
    }

    /// How many were, for the tests: a loop that lets its own go shows it here
    /// and nowhere else.
    pub fn let_go(&self) -> u64 {
        self.lock().let_go
    }

    /// The last body's attempt was answered, or failed.
    pub(crate) fn attempt_ended(&self) {
        let mut inner = self.lock();
        inner.ended = inner.carried;
        self.settled.notify_all();
    }

    /// Log each change of the state, one line at `info`, for as long as the
    /// service polls it: a task of its own, since the handler only signals
    /// (SPEC-024 Amendment 2026-12-24, point 1) and the loop may be waiting
    /// for an enrollment.
    pub async fn log_changes(&self) -> Infallible {
        loop {
            // The lock is not held over the log's write.
            let line = self.lock().lines.pop_front();
            match line {
                Some(line) => tracing::info!("{line}"),
                None => self.changed.notified().await,
            }
        }
    }
}

/// The delivery loop runs. Dropped however it ends, it lets a handler go that
/// waits for a request nobody will make.
pub(crate) struct Attending(Arc<Power>);

impl Drop for Attending {
    fn drop(&mut self) {
        let mut inner = self.0.lock();
        inner.attended = false;
        inner.carried = inner.asked;
        self.0.settled.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use std::thread::JoinHandle;

    use super::PowerEvent::{DisplayOff, DisplayOn, Resume, Suspend};
    use super::*;

    /// `event` told on a thread of its own, and how long that took.
    fn telling(power: &Arc<Power>, event: PowerEvent) -> JoinHandle<Duration> {
        let power = Arc::clone(power);
        std::thread::spawn(move || {
            let since = Instant::now();
            power.told(event);
            since.elapsed()
        })
    }

    fn until(condition: impl Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(10);
        while !condition() {
            assert!(Instant::now() < end, "in time");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Less than a suspend's wait: something else ended it.
    const EARLY: Duration = Duration::from_millis(1200);

    /// silent_ac_016: what ends a suspend's wait before its time: the end of
    /// the attempt that carries it, and not of one whose body came before it;
    /// a resume, also with the display off; the display turned on; and the
    /// end of the loop.
    #[test]
    fn silent_ac_016_what_ends_a_suspends_wait() {
        let power = Arc::new(Power::default());
        let attending = power.attend();
        assert_eq!(power.leaving(), None, "a body made before");
        let handler = telling(&power, Suspend);
        until(|| power.is_asked());
        power.attempt_ended();
        std::thread::sleep(Duration::from_millis(100));
        assert!(!handler.is_finished(), "that one did not say it");
        assert_eq!(power.leaving(), Some(Leaving::Suspend));
        assert!(!power.is_asked(), "one request answers it");
        power.attempt_ended();
        assert!(handler.join().expect("the handler") < EARLY);

        power.told(Resume);
        assert_eq!(power.leaving(), None);
        power.told(DisplayOn);
        power.told(DisplayOff);
        for end in [Resume, DisplayOn] {
            let handler = telling(&power, Suspend);
            until(|| power.lock().suspended);
            power.told(end);
            assert!(handler.join().expect("the handler") < EARLY, "{end:?}");
        }

        let handler = telling(&power, Suspend);
        until(|| power.is_asked());
        drop(attending);
        assert!(handler.join().expect("the handler") < EARLY);
        assert!(!power.is_asked(), "no one is left to make it");
    }

    /// silent_ac_016: with a request that never ends, the wait does, inside
    /// the contract's 1.5 seconds.
    #[test]
    fn silent_ac_016_a_suspend_waits_no_longer_than_its_time() {
        let power = Arc::new(Power::default());
        let _attending = power.attend();
        let held = telling(&power, Suspend).join().expect("the handler");
        assert!(
            held >= SUSPEND_WAIT && held < Duration::from_millis(1500),
            "{held:?}"
        );
    }

    /// silent_ac_016: which events ask for a request, and what a body made
    /// after each says.
    #[test]
    fn silent_ac_016_what_each_event_asks_for() {
        let power = Arc::new(Power::default());
        let _attending = power.attend();
        let suspend = Some(Leaving::Suspend);
        for (event, asks, says) in [
            // Windows' answer to the registration, the display off already.
            (DisplayOff, false, suspend),
            (DisplayOn, false, None),
            (DisplayOff, true, suspend),
            // Told again, and Windows awake on its own with the display off.
            (DisplayOff, false, suspend),
            (Resume, false, suspend),
            (DisplayOn, false, None),
            (Resume, false, None),
        ] {
            power.told(event);
            assert_eq!(power.is_asked(), asks, "{event:?}");
            assert_eq!(power.leaving(), says, "{event:?}");
        }
    }

    /// silent_ac_016: a request asked for and not made yet is not made for a
    /// computer that is back.
    #[test]
    fn silent_ac_016_a_computer_that_is_back_asks_for_nothing() {
        let power = Arc::new(Power::default());
        let _attending = power.attend();
        power.told(DisplayOn);
        power.told(DisplayOff);
        assert!(power.is_asked());
        power.told(DisplayOn);
        assert!(!power.is_asked());
    }
}
