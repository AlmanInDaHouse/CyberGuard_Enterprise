//! SPEC-017 capture_ac_010 — capture hygiene — and capture_ac_026 (its
//! Amendment 2026-12-24).
//!
//! `event_id` is a UUIDv7 generated at dispatch; a ring overflow produces
//! one `warn` with the dropped total, at most once per 60 s; the cache
//! sweep evicts the entries of processes that are gone (SPEC-005
//! NFR-005-006), at the second sweep that finds them so (its Amendment
//! 2026-12-24); an `events_lost` increase produces its `warn`, a
//! decrease an `error`. The overflow's `warn` counts the events of the
//! batches dropped for their rejections apart (capture_ac_026). SPEC-005
//! AC-004's Terminate that arrives after a sweep is here too, with the
//! sweep's own tests, and SPEC-021 §Operational §1's counts of what the join
//! missed.

use cg_agent::cges::emit_process_activity;
use cg_agent::etw::{
    dispatch_record, ActivityId, CreatedTimeCache, EventRing, EventsLostMonitor, JoinMonitor,
    JoinTable, KernelRecord, LostObservation, OverflowWarning, RawProcessRecord, RingEvent,
    HYGIENE_INTERVAL,
};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::subscriber::with_default;
use tracing_subscriber::fmt::MakeWriter;

#[derive(Clone)]
struct BufferWriter {
    buf: Arc<Mutex<Vec<u8>>>,
}

impl io::Write for BufferWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for BufferWriter {
    type Writer = BufferWriter;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Run `f` with a JSON subscriber at `WARN` capturing into a buffer;
/// return the captured log lines.
fn capture_warn_logs(f: impl FnOnce()) -> Vec<String> {
    let buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_writer(BufferWriter {
            buf: Arc::clone(&buf),
        })
        .with_max_level(tracing::Level::WARN)
        .json()
        .finish();
    with_default(subscriber, f);
    let bytes = buf.lock().unwrap().clone();
    String::from_utf8_lossy(&bytes)
        .lines()
        .map(str::to_string)
        .collect()
}

fn launch(pid: u32) -> RawProcessRecord {
    RawProcessRecord {
        activity_id: ActivityId::Launch,
        pid,
        parent_pid: 4,
        image_file_name: format!("\\Device\\HarddiskVolume3\\probe_{pid}.exe"),
        // 2026-10-04T00:00:00Z as FILETIME.
        filetime_100ns: 116_444_736_000_000_000 + 17_910_720_000_000_000,
        create_time_100ns: None,
        exit_status: None,
    }
}

#[test]
fn capture_ac_010_event_id_is_a_uuidv7() {
    let ring = EventRing::new(16);
    let cache = CreatedTimeCache::new();
    dispatch_record(launch(10), &cache, &JoinTable::new(), &ring);
    dispatch_record(launch(11), &cache, &JoinTable::new(), &ring);

    let events: Vec<_> = ring
        .drain_events()
        .into_iter()
        .filter_map(RingEvent::into_process)
        .collect();
    for event in &events {
        let id = uuid::Uuid::parse_str(&event.event_id).expect("event_id is a UUID");
        assert_eq!(
            id.get_version_num(),
            7,
            "event_id {} is not v7",
            event.event_id
        );
    }
    assert_ne!(events[0].event_id, events[1].event_id);
}

#[test]
fn capture_ac_010_ring_overflow_warns_with_a_60_s_throttle() {
    let ring = EventRing::new_for_test(2);
    let cache = CreatedTimeCache::new();
    let mut warning = OverflowWarning::new();
    let t0 = Instant::now();

    let lines = capture_warn_logs(|| {
        // Nothing dropped yet: no warning.
        assert!(!warning.check(&ring, t0));

        for pid in 0..3 {
            dispatch_record(launch(100 + pid), &cache, &JoinTable::new(), &ring);
        }
        assert_eq!(ring.events_dropped_total(), 1);
        assert!(warning.check(&ring, t0), "the first drop warns");

        dispatch_record(launch(200), &cache, &JoinTable::new(), &ring);
        assert_eq!(ring.events_dropped_total(), 2);
        assert!(
            !warning.check(&ring, t0 + Duration::from_secs(10)),
            "a second drop within 60 s does not warn"
        );
        assert!(
            warning.check(&ring, t0 + Duration::from_secs(61)),
            "after 60 s the new drops warn"
        );
        assert!(
            !warning.check(&ring, t0 + Duration::from_secs(200)),
            "no new drop, no warning"
        );
    });

    assert_eq!(lines.len(), 2, "exactly two warnings: {lines:?}");
    assert!(
        lines[0].contains("\"events_dropped_total\":1"),
        "{}",
        lines[0]
    );
    assert!(
        lines[1].contains("\"events_dropped_total\":2"),
        "{}",
        lines[1]
    );
    assert!(lines.iter().all(|l| l.contains("\"level\":\"WARN\"")));
}

/// A batch dropped for its rejections, then two events for want of room: the
/// `warn` has the batch's events apart, and the sum of both as its total.
#[test]
fn capture_ac_026_the_overflow_line_counts_the_rejected_events_apart() {
    let ring = EventRing::new_for_test(2);
    let cache = CreatedTimeCache::new();
    let mut warning = OverflowWarning::new();
    let t0 = Instant::now();

    let lines = capture_warn_logs(|| {
        ring.add_dropped(3);
        for pid in 0..4 {
            dispatch_record(launch(100 + pid), &cache, &JoinTable::new(), &ring);
        }
        assert!(warning.check(&ring, t0));
    });

    assert_eq!(lines.len(), 1, "{lines:?}");
    let line: serde_json::Value = serde_json::from_str(&lines[0]).expect("a JSON line");
    assert_eq!(line["fields"]["events_dropped_total"], 5, "{line}");
    assert_eq!(line["fields"]["events_rejected_total"], 3, "{line}");
}

#[test]
fn capture_ac_010_hygiene_runs_every_60_s() {
    assert_eq!(HYGIENE_INTERVAL, Duration::from_secs(60));
}

#[test]
fn capture_ac_010_the_second_sweep_evicts_an_entry_whose_process_is_gone() {
    let cache = CreatedTimeCache::new();
    cache.insert(1, 100, "a.exe");
    cache.insert(2, 200, "a.exe");
    cache.insert(3, 300, "a.exe");

    assert_eq!(cache.sweep(|pid| pid != 2), 0, "the first only finds it");
    assert_eq!(cache.len(), 3);
    assert_eq!(cache.sweep(|pid| pid != 2), 1);

    assert_eq!(cache.len(), 2);
    assert_eq!(cache.consult_and_purge(2), None, "pid 2 was evicted");
    let launch = cache.consult_and_purge(1).expect("pid 1 is still held");
    assert_eq!(launch.created_time_nanos, 100);
    assert_eq!(launch.image_name, "a.exe");
}

/// SPEC-005 AC-004, as its Amendment 2026-12-24 extends it: ETW delivers the
/// Terminate after a sweep that already found the process gone.
#[test]
fn ac_004_a_terminate_dispatched_after_a_sweep_keeps_its_launchs_identity() {
    let ring = EventRing::new(16);
    let cache = CreatedTimeCache::new();
    let started = launch(4242);
    let ended = RawProcessRecord {
        activity_id: ActivityId::Terminate,
        filetime_100ns: started.filetime_100ns + 10_000_000,
        exit_status: Some(0),
        ..started.clone()
    };

    dispatch_record(started, &cache, &JoinTable::new(), &ring);
    cache.sweep(|_| false);
    dispatch_record(ended, &cache, &JoinTable::new(), &ring);

    let rendered: Vec<_> = ring
        .drain_events()
        .into_iter()
        .filter_map(RingEvent::into_process)
        .map(|event| emit_process_activity(&event, "agent"))
        .collect();
    assert_eq!(rendered.len(), 2);
    assert!(rendered[0].process.created_time.is_some());
    assert_eq!(
        rendered[1].process.created_time,
        rendered[0].process.created_time
    );
    assert_eq!(rendered[1].process.uid, rendered[0].process.uid);
    assert!(cache.is_empty(), "the Terminate purged the entry");
}

#[test]
fn capture_ac_010_a_sweep_that_finds_the_process_again_starts_over() {
    let cache = CreatedTimeCache::new();
    cache.insert(7, 700, "a.exe");

    assert_eq!(cache.sweep(|_| false), 0);
    assert_eq!(cache.sweep(|_| true), 0);
    assert_eq!(cache.sweep(|_| false), 0, "gone once since it was found");
    assert_eq!(cache.sweep(|_| false), 1);
}

#[test]
fn capture_ac_010_a_new_launch_between_two_sweeps_starts_over() {
    let cache = CreatedTimeCache::new();
    cache.insert(8, 800, "a.exe");
    assert_eq!(cache.sweep(|_| false), 0);

    cache.insert(8, 900, "a.exe");

    assert_eq!(cache.sweep(|_| false), 0, "the first for the new process");
    assert_eq!(cache.created_time(8), Some(900));
    assert_eq!(cache.sweep(|_| false), 1);
}

#[test]
fn capture_ac_010_sweep_keeps_an_entry_replaced_during_the_sweep() {
    let cache = CreatedTimeCache::new();
    cache.insert(5, 500, "a.exe");
    assert_eq!(cache.sweep(|_| false), 0);

    // The process is still gone, but a new Launch reuses its PID meanwhile.
    let evicted = cache.sweep(|pid| {
        cache.insert(pid, 900, "a.exe");
        false
    });

    assert_eq!(evicted, 0);
    assert_eq!(cache.created_time(5), Some(900));
    assert_eq!(cache.sweep(|_| false), 0, "the first for the new process");
    assert_eq!(cache.sweep(|_| false), 1);
}

#[test]
fn capture_ac_010_events_lost_increase_warns_and_decrease_errors() {
    let mut monitor = EventsLostMonitor::new();
    let mut observations = Vec::new();
    let lines = capture_warn_logs(|| {
        observations.push(monitor.observe(0, "CGAgent-KernelProcess"));
        observations.push(monitor.observe(7, "CGAgent-KernelProcess"));
        observations.push(monitor.observe(7, "CGAgent-KernelProcess"));
        observations.push(monitor.observe(3, "CGAgent-KernelProcess"));
    });

    assert_eq!(
        observations,
        vec![
            LostObservation::Unchanged,
            LostObservation::Increased { total: 7, delta: 7 },
            LostObservation::Unchanged,
            LostObservation::Decreased {
                current: 3,
                previous: 7
            },
        ]
    );
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].contains("\"level\":\"WARN\""), "{}", lines[0]);
    assert!(lines[0].contains("\"events_lost\":7"), "{}", lines[0]);
    assert!(lines[1].contains("\"level\":\"ERROR\""), "{}", lines[1]);
}

/// An increase of the kernel records dropped, or of the Launches sent without
/// theirs, is one `warn` with the counts and nothing else of the event.
#[test]
fn capture_ac_010_what_the_join_missed_is_counted_at_warn() {
    let (join, ring) = (JoinTable::new(), EventRing::new(4));
    let mut monitor = JoinMonitor::new();
    let lost = |pid| {
        join.kernel_record(KernelRecord {
            pid,
            filetime_100ns: 1,
            command_line: "zz-line".to_string(),
            user_sid: "S-1-5-18".to_string(),
        });
        join.clear();
    };
    let lines = capture_warn_logs(|| {
        assert!(!monitor.observe(&join, &ring), "nothing missed");
        lost(1);
        lost(2);
        assert!(monitor.observe(&join, &ring));
        assert!(!monitor.observe(&join, &ring), "no increase");
        ring.count_unjoined();
        assert!(monitor.observe(&join, &ring));
    });
    let counts: Vec<[u64; 4]> = lines
        .iter()
        .map(|line| {
            let line: serde_json::Value = serde_json::from_str(line).expect("a JSON line");
            assert_eq!(line["level"], "WARN");
            [
                "kernel_records_dropped",
                "kernel_records_dropped_since_last_pass",
                "launches_without_record",
                "launches_without_record_since_last_pass",
            ]
            .map(|name| line["fields"][name].as_u64().expect("a count"))
        })
        .collect();
    assert_eq!(counts, [[2, 2, 0, 0], [2, 0, 1, 1]]);
    assert!(lines
        .iter()
        .all(|line| !line.contains("zz-line") && !line.contains("S-1-5-18")));
}

#[cfg(windows)]
#[test]
fn capture_ac_010_process_liveness_probe() {
    use cg_agent::etw::process_is_alive;

    assert!(
        process_is_alive(std::process::id()),
        "this process is alive"
    );
    // PID 4 is the System process: access is denied, yet it exists.
    assert!(process_is_alive(4));
    // No process has this PID (PIDs are multiples of 4, far below this).
    assert!(!process_is_alive(0xFFFF_FFF0));
}
