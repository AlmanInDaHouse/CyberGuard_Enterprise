//! The join of the kernel's process starts to the Launches (SPEC-021
//! §Operational §2, ADR-0020 §1).
//!
//! A process start reaches the agent twice: as a Launch of Kernel-Process,
//! and as a record of the kernel's own process events, which alone has the
//! command line and the user's SID. Each comes on its session's thread, and
//! either can be the first. [`JoinTable`] keeps the first of the two for at
//! most [`JOIN_BOUND`]; the second takes it out and fills the Launch's
//! [`LaunchSlot`], which the Launch carries into the ring.
//!
//! The callbacks take the table's lock for one step and hold no other with
//! it. What an entry leaves when its time ends is done after the lock is let
//! go. The bound is kept by a thread of its own ([`JoinTable::keep_bound`]),
//! whether or not a batch is formed or delivered.
//!
//! These types hold a command line before its secrets are replaced. None of
//! their `Debug` shows it, or the SID.

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use super::periodic::PeriodicThread;

/// The most entries that wait at once; one more evicts the oldest.
pub const JOIN_CAPACITY: usize = 1024;

/// How long an entry waits for its pair, and a Launch in the ring for its
/// kernel record (SPEC-021 §Operational §2 and §3).
pub const JOIN_BOUND: Duration = Duration::from_millis(2000);

/// How often the purge runs: twice in the 250 ms the contract gives it, so
/// that a thread that wakes late still keeps them.
const PURGE_INTERVAL: Duration = Duration::from_millis(125);

/// The farthest apart that the timestamps of a pair can be: 1 ms, in the
/// 100 ns units of a FILETIME.
const TOLERANCE_100NS: u64 = 10_000;

/// Where the capture reads the time its bounds are measured on: the
/// monotonic clock, or a test's.
pub type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// The monotonic clock, which on Windows counts the time asleep.
pub(super) fn monotonic() -> Clock {
    Arc::new(Instant::now)
}

/// A process start as the kernel's process events give it (SPEC-021
/// §Context 2).
#[derive(Clone, PartialEq, Eq)]
pub struct KernelRecord {
    pub pid: u32,
    /// `EVENT_HEADER.TimeStamp`: FILETIME, 100 ns intervals since 1601 UTC.
    pub filetime_100ns: i64,
    /// As the source delivers it: cut at 1024 UTF-16 code units, its secrets
    /// not replaced.
    pub command_line: String,
    /// The SID of the process's own user, in string form; empty when the
    /// record has none.
    pub user_sid: String,
}

impl fmt::Debug for KernelRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KernelRecord")
            .field("pid", &self.pid)
            .field("filetime_100ns", &self.filetime_100ns)
            .finish_non_exhaustive()
    }
}

/// Where a Launch's kernel record goes: empty, then set once, to the record
/// or to none. The table and the ring's event share it.
#[derive(Default, PartialEq, Eq)]
pub struct LaunchSlot(OnceLock<Option<KernelRecord>>);

impl LaunchSlot {
    /// Put `record` in. False when the slot is closed, and the record is lost.
    pub fn fill(&self, record: KernelRecord) -> bool {
        self.0.set(Some(record)).is_ok()
    }

    /// End the wait without a record; nothing if it already ended.
    pub fn close(&self) {
        let _ = self.0.set(None);
    }

    /// Whether the slot is filled or closed.
    pub fn is_settled(&self) -> bool {
        self.0.get().is_some()
    }

    /// The record of a filled slot.
    pub fn record(&self) -> Option<&KernelRecord> {
        self.0.get()?.as_ref()
    }
}

impl fmt::Debug for LaunchSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0.get() {
            None => "LaunchSlot(empty)",
            Some(Some(_)) => "LaunchSlot(filled)",
            Some(None) => "LaunchSlot(closed)",
        })
    }
}

/// The first of a pair to arrive.
enum Half {
    Kernel(KernelRecord),
    Launch(Arc<LaunchSlot>),
}

struct Entry {
    pid: u32,
    filetime_100ns: i64,
    arrived: Instant,
    half: Half,
}

/// The records and the Launches that wait for each other, oldest first.
pub struct JoinTable {
    entries: Mutex<VecDeque<Entry>>,
    clock: Clock,
    records_dropped: AtomicU64,
}

impl JoinTable {
    pub fn new() -> Self {
        Self::with_clock(monotonic())
    }

    /// A table that measures its bound on `clock`.
    pub fn with_clock(clock: Clock) -> Self {
        Self {
            entries: Mutex::new(VecDeque::with_capacity(JOIN_CAPACITY)),
            clock,
            records_dropped: AtomicU64::new(0),
        }
    }

    /// A Launch that entered the ring with `slot`.
    pub fn launch(&self, pid: u32, filetime_100ns: i64, slot: Arc<LaunchSlot>) {
        self.arrive(pid, filetime_100ns, Half::Launch(slot));
    }

    /// A process start of the kernel's session.
    pub fn kernel_record(&self, record: KernelRecord) {
        self.arrive(record.pid, record.filetime_100ns, Half::Kernel(record));
    }

    /// Complete the pair with the nearest entry of the other kind, or keep
    /// this one, in the oldest's place when the table is full.
    fn arrive(&self, pid: u32, filetime_100ns: i64, half: Half) {
        let evicted = {
            let mut entries = self.lock();
            let nearest = nearest(&entries, pid, filetime_100ns, &half);
            if let Some(other) = nearest.and_then(|at| entries.remove(at)) {
                drop(entries);
                self.complete(other.half, half);
                return;
            }
            let evicted = if entries.len() >= JOIN_CAPACITY {
                entries.pop_front()
            } else {
                None
            };
            entries.push_back(Entry {
                pid,
                filetime_100ns,
                arrived: (self.clock)(),
                half,
            });
            evicted
        };
        if let Some(evicted) = evicted {
            self.expire(evicted);
        }
    }

    fn complete(&self, first: Half, second: Half) {
        if let (Half::Kernel(record), Half::Launch(slot))
        | (Half::Launch(slot), Half::Kernel(record)) = (first, second)
        {
            if !slot.fill(record) {
                self.count_dropped();
            }
        }
    }

    /// An entry left without its pair: its Launch goes as unknown, or its
    /// record is lost.
    fn expire(&self, entry: Entry) {
        match entry.half {
            Half::Kernel(_) => self.count_dropped(),
            Half::Launch(slot) => slot.close(),
        }
    }

    /// Take out every entry that has waited [`JOIN_BOUND`].
    pub fn purge(&self) {
        let now = (self.clock)();
        let expired: Vec<Entry> = {
            let mut entries = self.lock();
            let count = entries
                .iter()
                .take_while(|entry| now.saturating_duration_since(entry.arrived) >= JOIN_BOUND)
                .count();
            entries.drain(..count).collect()
        };
        expired.into_iter().for_each(|entry| self.expire(entry));
    }

    /// Take out every entry: no session is left to complete one.
    pub fn clear(&self) {
        let left = std::mem::take(&mut *self.lock());
        left.into_iter().for_each(|entry| self.expire(entry));
    }

    /// Start the thread that keeps the bound.
    pub fn keep_bound(self: &Arc<Self>) -> std::io::Result<PeriodicThread> {
        let table = Arc::clone(self);
        PeriodicThread::spawn("cg-etw-join", PURGE_INTERVAL, move || table.purge())
    }

    /// Count a kernel record that fills no slot.
    pub(super) fn count_dropped(&self) {
        self.records_dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// The kernel records that filled no slot so far.
    pub fn records_dropped(&self) -> u64 {
        self.records_dropped.load(Ordering::Relaxed)
    }

    /// The entries that wait now.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Whether nothing waits.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> MutexGuard<'_, VecDeque<Entry>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Default for JoinTable {
    fn default() -> Self {
        Self::new()
    }
}

/// The entry of the other kind that is nearest in time to a start of `pid`,
/// within the tolerance; the oldest of two as near.
fn nearest(entries: &VecDeque<Entry>, pid: u32, filetime_100ns: i64, half: &Half) -> Option<usize> {
    let kernel = matches!(half, Half::Kernel(_));
    entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.pid == pid && matches!(entry.half, Half::Kernel(_)) != kernel)
        .map(|(at, entry)| (entry.filetime_100ns.abs_diff(filetime_100ns), at))
        .filter(|(apart, _)| *apart <= TOLERANCE_100NS)
        .min()
        .map(|(_, at)| at)
}
