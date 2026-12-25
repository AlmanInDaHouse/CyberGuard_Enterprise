//! What SPEC-021's tests share: the capture's two callbacks fed with synthetic
//! records, over a ring and a join table whose clock stands still until the
//! test moves it.
#![allow(dead_code)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cg_agent::etw::{
    dispatch_record, ActivityId, Clock, CreatedTimeCache, EventRing, JoinTable, KernelRecord,
    RawProcessRecord, RingEvent,
};

/// 2026-12-25T00:00:00Z as FILETIME (100 ns ticks since 1601).
pub const FILETIME_BASE: i64 = 116_444_736_000_000_000 + 17_981_568_000_000_000;

/// One millisecond, in FILETIME's ticks.
pub const MILLISECOND: i64 = 10_000;

/// A clock that stands still until the test moves it, and counts how often it
/// is read.
#[derive(Clone)]
pub struct ManualClock {
    now: Arc<Mutex<Instant>>,
    reads: Arc<AtomicUsize>,
}

impl ManualClock {
    pub fn new() -> Self {
        ManualClock {
            now: Arc::new(Mutex::new(Instant::now())),
            reads: Arc::default(),
        }
    }

    pub fn advance(&self, by: Duration) {
        *self.now.lock().unwrap() += by;
    }

    pub fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    /// This clock, as the capture takes one.
    pub fn clock(&self) -> Clock {
        let clock = self.clone();
        Arc::new(move || {
            clock.reads.fetch_add(1, Ordering::SeqCst);
            *clock.now.lock().unwrap()
        })
    }
}

/// The capture without ETW.
pub struct Fed {
    pub clock: ManualClock,
    pub ring: Arc<EventRing>,
    pub join: Arc<JoinTable>,
    pub cache: CreatedTimeCache,
}

impl Fed {
    pub fn new(capacity: usize) -> Self {
        let clock = ManualClock::new();
        Fed {
            ring: Arc::new(EventRing::with_clock(capacity, clock.clock())),
            join: Arc::new(JoinTable::with_clock(clock.clock())),
            cache: CreatedTimeCache::new(),
            clock,
        }
    }

    /// What Kernel-Process's callback does with one record.
    pub fn dispatch(&self, raw: RawProcessRecord) {
        dispatch_record(raw, &self.cache, &self.join, &self.ring);
    }

    /// The Launch of `pid`, at [`FILETIME_BASE`].
    pub fn launch(&self, pid: u32) {
        self.dispatch(launch(pid, FILETIME_BASE));
    }

    /// The kernel's record of the same start.
    pub fn record(&self, pid: u32, command_line: &str, user_sid: &str) {
        self.join
            .kernel_record(kernel_record(pid, FILETIME_BASE, command_line, user_sid));
    }
}

/// A Launch of Kernel-Process, with the kernel's creation time 100 µs before.
pub fn launch(pid: u32, filetime_100ns: i64) -> RawProcessRecord {
    RawProcessRecord {
        activity_id: ActivityId::Launch,
        pid,
        parent_pid: 4,
        image_file_name: format!("\\Device\\HarddiskVolume3\\probe\\p{pid}.exe"),
        filetime_100ns,
        create_time_100ns: Some(filetime_100ns - 1_000),
        exit_status: None,
    }
}

/// The end of the same process.
pub fn terminate(pid: u32, filetime_100ns: i64) -> RawProcessRecord {
    RawProcessRecord {
        activity_id: ActivityId::Terminate,
        create_time_100ns: None,
        exit_status: Some(0),
        image_file_name: format!("p{pid}.exe"),
        ..launch(pid, filetime_100ns)
    }
}

pub fn kernel_record(
    pid: u32,
    filetime_100ns: i64,
    command_line: &str,
    user_sid: &str,
) -> KernelRecord {
    KernelRecord {
        pid,
        filetime_100ns,
        command_line: command_line.to_string(),
        user_sid: user_sid.to_string(),
    }
}

/// The command lines the ring's process events were joined with, in order:
/// `None` for one that has no record, yet or for good.
pub fn joined(ring: &EventRing) -> Vec<Option<String>> {
    ring.snapshot_events()
        .iter()
        .filter_map(RingEvent::as_process)
        .map(|event| {
            let record = event.slot.as_ref()?.record()?;
            Some(record.command_line.clone())
        })
        .collect()
}
