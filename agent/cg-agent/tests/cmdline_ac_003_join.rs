//! SPEC-021 cmdline_ac_003 — the join of a kernel record to its Launch
//! (§Operational §2).
//!
//! Synthetic records through the two callbacks' own code, on a clock the test
//! moves. No ETW.

mod kernel_join;

use std::sync::Arc;
use std::time::{Duration, Instant};

use cg_agent::etw::{JoinTable, LaunchSlot, JOIN_BOUND, JOIN_CAPACITY};
use kernel_join::{joined, kernel_record, launch, Fed, FILETIME_BASE, MILLISECOND};

const SID: &str = "S-1-5-21-1-2-3-1001";

fn line(text: &str) -> Option<String> {
    Some(text.to_string())
}

/// Whichever of the two arrives first, the Launch gets its line and its SID,
/// and nothing stays in the table.
#[test]
fn cmdline_ac_003_either_can_arrive_first() {
    let fed = Fed::new(16);
    fed.record(1, "kernel-first", SID);
    assert_eq!(fed.join.len(), 1);
    fed.launch(1);
    fed.launch(2);
    assert_eq!(fed.join.len(), 1);
    fed.record(2, "launch-first", SID);

    assert_eq!(
        joined(&fed.ring),
        [line("kernel-first"), line("launch-first")]
    );
    for event in fed.ring.drain_events() {
        let event = event.into_process().expect("a process event");
        let slot = event.slot.expect("a Launch has a slot");
        assert_eq!(slot.record().expect("a record").user_sid, SID);
    }
    assert!(fed.join.is_empty());
    assert_eq!(fed.join.records_dropped(), 0);
}

/// 1 ms between the two timestamps joins, on either side; 1.1 ms does not,
/// nor does another PID at the same time.
#[test]
fn cmdline_ac_003_one_millisecond_apart_joins_and_more_does_not() {
    for apart in [MILLISECOND, -MILLISECOND] {
        let fed = Fed::new(16);
        fed.launch(1);
        fed.join
            .kernel_record(kernel_record(1, FILETIME_BASE + apart, "near", SID));
        assert_eq!(joined(&fed.ring), [line("near")], "{apart}");
    }
    for (pid, apart) in [(1, 11_000), (1, -11_000), (2, 0)] {
        let fed = Fed::new(16);
        fed.launch(1);
        fed.join
            .kernel_record(kernel_record(pid, FILETIME_BASE + apart, "far", SID));
        assert_eq!(joined(&fed.ring), [None], "{pid} {apart}");
        assert_eq!(fed.join.len(), 2, "both wait: {pid} {apart}");
    }
}

/// Two starts of one PID join their own Launches, in whatever order they
/// arrive, and of two records inside the tolerance the nearest is taken.
#[test]
fn cmdline_ac_003_two_starts_of_one_pid_join_their_own_launches() {
    let later = FILETIME_BASE + 50 * MILLISECOND;
    let fed = Fed::new(16);
    fed.join
        .kernel_record(kernel_record(7, later, "second", SID));
    fed.join
        .kernel_record(kernel_record(7, FILETIME_BASE, "first", SID));
    fed.dispatch(launch(7, FILETIME_BASE));
    fed.dispatch(launch(7, later));
    assert_eq!(joined(&fed.ring), [line("first"), line("second")]);

    let fed = Fed::new(16);
    for (ticks, text) in [(0, "farther"), (8_000, "nearest"), (-2_000, "farthest")] {
        fed.join
            .kernel_record(kernel_record(7, FILETIME_BASE + ticks, text, SID));
    }
    fed.dispatch(launch(7, FILETIME_BASE + 6_000));
    assert_eq!(joined(&fed.ring), [line("nearest")]);
    assert_eq!(fed.join.len(), 2);
}

/// The 1025th entry takes the oldest's place, on the terms of one whose time
/// ended: a Launch's slot is closed, a kernel record is counted.
#[test]
fn cmdline_ac_003_a_full_table_evicts_its_oldest_entry() {
    let table = JoinTable::new();
    let slots: Vec<Arc<LaunchSlot>> = (0..JOIN_CAPACITY)
        .map(|_| Arc::new(LaunchSlot::default()))
        .collect();
    for (pid, slot) in slots.iter().enumerate() {
        table.launch(pid as u32, FILETIME_BASE, Arc::clone(slot));
    }
    assert_eq!(JOIN_CAPACITY, 1024);
    assert_eq!(table.len(), 1024);
    assert!(slots.iter().all(|slot| !slot.is_settled()));

    table.kernel_record(kernel_record(9_999, FILETIME_BASE, "one more", SID));
    assert_eq!(table.len(), 1024);
    assert!(slots[0].is_settled() && slots[0].record().is_none());
    assert!(slots[1..].iter().all(|slot| !slot.is_settled()));

    // The Launches before it leave first, then the record.
    for pid in 0..JOIN_CAPACITY as u32 {
        assert_eq!(table.records_dropped(), 0, "{pid}");
        table.launch(20_000 + pid, FILETIME_BASE, Arc::default());
    }
    assert_eq!(table.records_dropped(), 1);
    assert_eq!(table.len(), 1024);
}

/// The purge's own thread takes an entry out by 2250 ms after its arrival,
/// with no batch formed, and not before 2000.
#[test]
fn cmdline_ac_003_an_entry_leaves_by_its_bound_with_no_batch_formed() {
    let fed = Fed::new(16);
    let purge = fed.join.keep_bound().expect("the purge's thread");
    fed.launch(1);
    fed.record(2, "without a launch", SID);

    fed.clock.advance(JOIN_BOUND - Duration::from_millis(1));
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(fed.join.len(), 2, "1999 ms: both still wait");

    fed.clock.advance(Duration::from_millis(1));
    let since = Instant::now();
    while !fed.join.is_empty() {
        assert!(
            since.elapsed() < Duration::from_millis(250),
            "an entry was still there 2250 ms after it arrived"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    let event = fed.ring.drain_events().remove(0);
    let slot = event.into_process().and_then(|event| event.slot);
    let slot = slot.expect("a Launch has a slot");
    assert!(slot.is_settled() && slot.record().is_none(), "closed");
    assert_eq!(fed.join.records_dropped(), 1);
    purge.stop();
}

/// A clock that jumps an hour ahead, as over a sleep, ends every wait at the
/// next purge.
#[test]
fn cmdline_ac_003_the_first_purge_after_a_jump_of_the_clock_ends_the_waits() {
    let fed = Fed::new(16);
    fed.launch(1);
    fed.record(2, "without a launch", SID);
    fed.join.purge();
    assert_eq!(fed.join.len(), 2);
    fed.clock.advance(Duration::from_secs(3600));
    fed.join.purge();
    assert!(fed.join.is_empty());
    assert_eq!(fed.join.records_dropped(), 1);
}

/// A record whose Launch no longer waits is lost and counted: at once while
/// the Launch's entry is in the table, and at its own bound once it left.
#[test]
fn cmdline_ac_003_a_record_after_its_launchs_wait_is_dropped_and_counted() {
    let fed = Fed::new(16);
    fed.launch(1);
    let slot = |at: usize| {
        let events = fed.ring.snapshot_events();
        events[at].as_process().and_then(|e| e.slot.clone())
    };
    slot(0).expect("a slot").close();
    fed.record(1, "after the drain closed the slot", SID);
    assert!(fed.join.is_empty());
    assert_eq!(fed.join.records_dropped(), 1);
    assert_eq!(joined(&fed.ring), [None]);

    fed.launch(2);
    fed.clock.advance(JOIN_BOUND);
    fed.join.purge();
    assert!(slot(1).expect("a slot").is_settled());
    fed.record(2, "after its Launch's entry left", SID);
    assert_eq!((fed.join.len(), fed.join.records_dropped()), (1, 1));
    fed.clock.advance(JOIN_BOUND);
    fed.join.purge();
    assert_eq!((fed.join.len(), fed.join.records_dropped()), (0, 2));
    assert_eq!(joined(&fed.ring), [None, None]);
}

/// A Launch the ring refuses leaves nothing in the table, and one the ring
/// drops for want of room leaves nothing past the bound.
#[test]
fn cmdline_ac_003_a_launch_outside_the_ring_leaves_nothing_in_the_table() {
    let fed = Fed::new(1);
    let mut nameless = launch(1, FILETIME_BASE);
    nameless.image_file_name.clear();
    fed.dispatch(nameless);
    fed.dispatch(launch(1, 0));
    assert!(fed.ring.is_empty() && fed.join.is_empty());

    fed.launch(2);
    fed.launch(3);
    assert_eq!(fed.ring.len(), 1, "the first was dropped");
    assert_eq!(fed.join.len(), 2);
    fed.clock.advance(JOIN_BOUND);
    fed.join.purge();
    assert!(fed.join.is_empty());
}

/// The end of a process waits for no record.
#[test]
fn cmdline_ac_003_a_terminate_never_enters_the_table() {
    let fed = Fed::new(4);
    fed.dispatch(kernel_join::terminate(1, FILETIME_BASE));
    let event = fed.ring.drain_events().remove(0);
    assert!(event.into_process().expect("a process").slot.is_none());
    assert!(fed.join.is_empty());
}
