//! The worker: it obeys the orders the answers carried, one at a time, and
//! undoes an isolation nothing answered under (SPEC-037 §Operational §4 to
//! §8, and WSL's part of an isolation, its Amendment 2026-12-26).
//!
//! It is a thread of its own and not a task: everything it does blocks, a
//! transaction of the filtering platform, a wait of up to 5 seconds for a
//! process to end, a file flushed to the disk, a name that does not resolve.
//! On the runtime each of those would take a thread of the pool the TLS
//! connections and the timers share, and a task's stop would have to wait for
//! it. The thread is not joined: a stop waits for no act, and an act cut
//! short by the process's end is `interrupted` at the next start.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;

use super::channel::{word, Channel, Fault, Moment};
use super::command::{check, Action, Order, Verdict};
use super::state::{Isolation, Lift, Phase, Standing};
use super::wsl;
use super::{Detail, Ending, Filters, IsolationState, Outcome, Plan, Refusal, Step};

/// How long a lift that Windows refused waits to be tried again.
const LIFT_AGAIN: Duration = Duration::from_secs(30);

/// The agent is stopping, or a test stopped it: the worker ends where it is,
/// and the next start calls the order it had `interrupted`.
struct Halted;

/// How an act ended, or [`Halted`].
type Acted = Result<(Outcome, Option<Detail>), Halted>;

fn failed(detail: Detail) -> Acted {
    Ok((Outcome::Failed, Some(detail)))
}

/// What the worker does next.
enum Next {
    Obey(Value),
    Undo,
    Stop,
}

/// Until the channel stops.
pub(super) fn run(channel: &Arc<Channel>) {
    loop {
        let done = match next(channel) {
            Next::Stop => return,
            Next::Obey(command) => {
                let done = guarded(channel, || obey(channel, &command));
                channel.lock().put_down();
                done
            }
            Next::Undo => guarded(channel, || undo(channel)),
        };
        if done.is_err() {
            return;
        }
    }
}

/// Wait for an order, for the bound of the first answer, or for a stop.
fn next(channel: &Channel) -> Next {
    let mut inner = channel.lock();
    loop {
        if inner.stopping {
            return Next::Stop;
        }
        let now = Instant::now();
        if inner.first_answer.expired(now) {
            return Next::Undo;
        }
        if let Some(command) = inner.take() {
            return Next::Obey(command);
        }
        inner = match inner.first_answer.deadline() {
            Some(until) => {
                channel
                    .work
                    .wait_timeout(inner, until.saturating_duration_since(now))
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .0
            }
            None => channel
                .work
                .wait(inner)
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        };
    }
}

/// A panic in an act ends that act, not the channel: its order is `failed`.
fn guarded(channel: &Channel, act: impl FnOnce() -> Result<(), Halted>) -> Result<(), Halted> {
    let Ok(done) = catch_unwind(AssertUnwindSafe(act)) else {
        tracing::error!("an act of the response channel ended abnormally");
        let left: Vec<String> = channel
            .lock()
            .document
            .orders
            .iter()
            .filter(|order| order.report.is_none())
            .map(|order| order.command_id.clone())
            .collect();
        for command_id in left {
            let detail = Some(Detail::WindowsError);
            finish(channel, &command_id, None, Outcome::Failed, detail)?;
        }
        return Ok(());
    };
    done
}

/// Whether the step at `moment` goes on: `false` when a test fails it.
fn goes_on(channel: &Channel, moment: Moment) -> Result<bool, Halted> {
    match channel.fault(moment) {
        None => Ok(true),
        Some(Fault::Fail) => Ok(false),
        Some(Fault::Crash) => {
            channel.halt();
            Err(Halted)
        }
    }
}

/// An act begun after the stop could be cut short at any point: none begins.
fn begins(channel: &Channel) -> Result<(), Halted> {
    if channel.lock().stopping {
        return Err(Halted);
    }
    Ok(())
}

/// Write the state at `moment`; whether it was written.
fn write(channel: &Channel, moment: Moment) -> Result<bool, Halted> {
    if !goes_on(channel, moment)? {
        return Ok(false);
    }
    match channel.persist() {
        Ok(()) => Ok(true),
        Err(reason) => {
            tracing::warn!(reason, "the response channel's state was not written");
            Ok(false)
        }
    }
}

/// §Operational §4: the checks, the record, and only then the act.
fn obey(channel: &Channel, command: &Value) -> Result<(), Halted> {
    let (pin, marks) = {
        let inner = channel.lock();
        (inner.document.pin().cloned(), inner.document.marks())
    };
    let now = channel.now();
    let order = match check(command, pin.as_ref(), &channel.agent_id, &marks, now) {
        Verdict::Accepted(order) => order,
        Verdict::Known(command_id) => {
            tracing::debug!(command_id, "an order accepted before was received again");
            return Ok(());
        }
        Verdict::Refused { step, command_id } => {
            refuse(channel, step, command_id);
            return Ok(());
        }
    };
    let (command_id, action) = (order.command_id.as_str(), Some(order.action.word()));
    channel.lock().document.accept(&order);
    if !write(channel, Moment::WriteAccepted)? {
        let detail = Some(Detail::StateNotWritten);
        return finish(channel, command_id, action, Outcome::Failed, detail);
    }
    goes_on(channel, Moment::Act)?;
    begins(channel)?;
    tracing::info!(command_id, action, "an order was accepted");
    let (outcome, detail) = act(channel, &order)?;
    finish(channel, command_id, action, outcome, detail)
}

/// A refusal's line, an `error` for the signature, which points to a forged
/// order; and its report, when its id is a UUID (§Data contracts §2).
fn refuse(channel: &Channel, step: Step, command_id: Option<String>) {
    let id = command_id.as_deref();
    if step == Step::Signature {
        tracing::error!(
            command_id = id,
            step = word(&step),
            "an order the pinned key did not sign was refused"
        );
    } else {
        tracing::warn!(command_id = id, step = word(&step), "an order was refused");
    }
    if let Some(command_id) = command_id {
        channel.keep_refusal(command_id, step);
    }
}

/// Report the order's outcome: to the next body at once, and to the file.
fn finish(
    channel: &Channel,
    command_id: &str,
    action: Option<&str>,
    outcome: Outcome,
    detail: Option<Detail>,
) -> Result<(), Halted> {
    let now = channel.now();
    {
        let mut inner = channel.lock();
        inner.document.report(command_id, outcome, detail, now);
        // The isolation a release ended is over once this can be told too.
        let over = std::mem::take(&mut inner.released);
        inner.isolations_over += u64::from(over);
    }
    channel.hurry();
    let (outcome, detail) = (word(&outcome), detail.map(|detail| word(&detail)));
    tracing::info!(command_id, action, outcome, detail, "an order ended");
    write(channel, Moment::WriteOutcome)?;
    Ok(())
}

fn act(channel: &Channel, order: &Order) -> Acted {
    match &order.action {
        // §Operational §7: a console obeys `kill` alone, whatever its
        // platform can do.
        Action::Isolate | Action::Release if !channel.installed => failed(Detail::NotInstalled),
        Action::Isolate => isolate(channel, order),
        Action::Release => release(channel),
        Action::Kill(target) => Ok(match channel.acts.kill(target) {
            Ending::Done => (Outcome::Done, None),
            Ending::NotFound => (Outcome::NotFound, None),
            Ending::Protected => (Outcome::Protected, None),
            Ending::Denied => (Outcome::Denied, None),
            Ending::Failed(detail) => (Outcome::Failed, Some(detail)),
        }),
    }
}

/// Read the filters, and nothing of WSL's, and take what they say; the caller
/// holds them.
fn read_filters(channel: &Channel) -> Filters {
    let filters = channel.acts.filters();
    channel.settle(filters, None);
    filters
}

/// §Operational §5 and §6: the plan written, the kept connections closed, the
/// filters, the mark; and the wait for the first answer begins. Then WSL's
/// part, which changes nothing of that, whatever becomes of it: it is all
/// there is to do under filters that are whole.
fn isolate(channel: &Channel, order: &Order) -> Acted {
    {
        let _held = channel.hold_filters();
        if read_filters(channel) == Filters::Whole {
            let outcome = match turn_wsl_off(channel, true) {
                true => Outcome::Done,
                false => Outcome::Already,
            };
            return Ok((outcome, None));
        }
    }
    let server = channel.server_addresses();
    if server.is_empty() {
        return failed(Detail::NoAddress);
    }
    let resolvers = if channel.by_name {
        channel.acts.resolvers()
    } else {
        Vec::new()
    };
    let plan = Plan { server, resolvers };

    // Resolving may have taken a while.
    begins(channel)?;
    let _held = channel.hold_filters();
    let last_address = channel.last_address();
    let now = channel.now();
    let (before, standing) = {
        let document = &mut channel.lock().document;
        let before = document.isolation.replace(Isolation {
            command_id: Some(order.command_id.clone()),
            phase: Phase::Planned,
            since: now,
            server: plan.server.clone(),
            last_address,
            resolvers: plan.resolvers.clone(),
            lifting: None,
        });
        (before, document.standing)
    };
    if !write(channel, Moment::WritePlanned)? {
        channel.lock().document.isolation = before;
        return failed(Detail::StateNotWritten);
    }
    goes_on(channel, Moment::Filters)?;
    channel.connections().close_kept();
    if let Err(detail) = channel.acts.isolate(&plan) {
        {
            let document = &mut channel.lock().document;
            // What an earlier isolation came to is not what this one left.
            document.standing = if before.is_some() {
                standing
            } else {
                Standing::NONE
            };
            document.isolation = before;
        }
        channel.persist_or_warn();
        return failed(detail);
    }
    // Only a connection opened from here on is under the filters.
    let from = channel.connections().advance();
    let now = channel.now();
    {
        let mut inner = channel.lock();
        if let Some(isolation) = &mut inner.document.isolation {
            isolation.phase = Phase::Applied;
            isolation.since = now;
        }
        // Until WSL is off too.
        inner.document.standing = Standing::new(IsolationState::Partial, now);
        inner.unknown = false;
        inner.first_answer.begin(Instant::now(), from);
    }
    // Unwritten, the file says `planned`, and the next start finds the
    // filters.
    write(channel, Moment::WriteApplied)?;
    turn_wsl_off(channel, false);
    Ok((Outcome::Done, None))
}

/// WSL's part of an isolation, under filters that are whole and that the
/// caller holds; and the state, by what there is then. With `unless_off`, a
/// policy that is 0 already is left as it is. Whether there was anything to
/// do.
///
/// Where the server is on this host, or on a machine behind it, WSL is left
/// alone, since its end could be the server's (point 6). What is asked about
/// is the address that last answered as the server, over verified TLS, and
/// none that a name resolves to.
fn turn_wsl_off(channel: &Channel, unless_off: bool) -> bool {
    let Some(wsl) = &channel.wsl else {
        return false;
    };
    let until = Instant::now() + wsl::BOUND;
    let elsewhere = channel
        .last_address()
        .is_some_and(|server| channel.acts.is_behind(server) == Some(false));
    let done = if elsewhere {
        wsl.turn_off(until, unless_off)
    } else {
        tracing::warn!(
            "WSL is left alone: the server is on this host or on a machine behind it, \
             or Windows does not say"
        );
        false
    };
    channel.settle(Filters::Whole, wsl.is_off(until));
    done
}

/// Remove the filters because of `why`, which the file says first, so that a
/// stop in between is not a local release. The caller holds them, and takes
/// the isolation out of the state on success.
fn lift(channel: &Channel, why: Lift) -> Result<Result<(), Detail>, Halted> {
    let set = |lifting| {
        if let Some(isolation) = &mut channel.lock().document.isolation {
            isolation.lifting = lifting;
        }
        channel.persist_or_warn();
    };
    set(Some(why));
    let released = channel.acts.release();
    match released {
        Ok(()) => drop(goes_on(channel, Moment::WriteLifted)?),
        Err(_) => set(None),
    }
    Ok(released)
}

/// An order's release: everything of the product's, the filters first, and
/// WSL once they are gone. With no filter there and WSL given back before it is
/// `already`, and still ends what the state told of an isolation someone
/// lifted on the host or the agent undid: whoever ordered it has seen it.
fn release(channel: &Channel) -> Acted {
    let _held = channel.hold_filters();
    let isolated = read_filters(channel) != Filters::None;
    if isolated {
        if let Err(detail) = lift(channel, Lift::Release)? {
            return failed(detail);
        }
    }
    {
        let mut inner = channel.lock();
        inner.released = inner.document.isolation.take().is_some();
        inner.document.standing = Standing::NONE;
        inner.unknown = false;
        inner.first_answer.end();
    }
    match give_wsl_back(channel) {
        // The host has its network: the word is not the filters'.
        Err(()) => failed(Detail::WindowsError),
        Ok(gave) if isolated || gave => Ok((Outcome::Done, None)),
        Ok(_) => Ok((Outcome::Already, None)),
    }
}

/// Give WSL back once no filter is left: whether there was a record of it. A
/// failure is logged, and the readings of the host try again. The registry has
/// its time from here on, however long the filters took to go.
fn give_wsl_back(channel: &Channel) -> Result<bool, ()> {
    let Some(wsl) = &channel.wsl else {
        return Ok(false);
    };
    match wsl.give_back(Instant::now() + wsl::BOUND) {
        Ok(end) => Ok(end.recorded),
        Err(Refusal { step, code }) => {
            tracing::error!(
                step,
                code,
                "the host has its network, and WSL could not be given back"
            );
            Err(())
        }
    }
}

/// §Operational §6: nothing answered under the isolation in its bound.
fn undo(channel: &Channel) -> Result<(), Halted> {
    let _held = channel.hold_filters();
    read_filters(channel);
    {
        // An answer, or whoever removed the filters, may have come first;
        // from here on an answer confirms nothing.
        let mut inner = channel.lock();
        if !inner.first_answer.expired(Instant::now()) {
            return Ok(());
        }
        if let Some(isolation) = &mut inner.document.isolation {
            isolation.lifting = Some(Lift::Undo);
        }
    }
    match lift(channel, Lift::Undo)? {
        Ok(()) => {
            let now = channel.now();
            {
                let mut inner = channel.lock();
                inner.document.undo(now);
                inner.unknown = false;
                inner.first_answer.end();
                inner.isolations_over += 1;
            }
            tracing::warn!(
                isolation = word(&IsolationState::Undone),
                "the server did not answer under the isolation: it was undone"
            );
            channel.hurry();
            channel.persist_or_warn();
            // It is undone whatever becomes of this.
            let _ = give_wsl_back(channel);
        }
        Err(detail) => {
            channel
                .lock()
                .first_answer
                .postpone(Instant::now() + LIFT_AGAIN);
            tracing::error!(
                detail = word(&detail),
                "the server did not answer under the isolation, and it could not be undone"
            );
        }
    }
    Ok(())
}
