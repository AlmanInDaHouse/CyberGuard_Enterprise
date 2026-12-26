//! The agent's own log, captured for the tests that wait on it (debt #148).
//!
//! Not in `tests/common/`: `cg-setup`'s host tests include that module by path,
//! and its dev-dependencies hold neither `tracing` nor `tracing-subscriber`
//! (SPEC-024 Amendment 2026-11-12 (second), *Tests*).

use serde_json::Value;

/// The agent's log, written as JSON lines into a shared buffer.
#[derive(Clone)]
pub struct LogBuffer(pub std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogBuffer {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuffer {
    type Writer = LogBuffer;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Capture the agent's log for the rest of the test binary: a global
/// subscriber, so the binary holds one test.
#[allow(dead_code)] // Not every test of the log reads it whole.
pub fn capture_agent_log() -> LogBuffer {
    let log = LogBuffer(std::sync::Arc::new(std::sync::Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::INFO)
        .with_writer(log.clone())
        .finish();
    tracing::subscriber::set_global_default(subscriber).expect("one subscriber per test binary");
    log
}

/// Whether the captured log holds the agent's `signed heartbeat sent` line
/// for request `sequence`: the line it writes once that request's answer is
/// accepted (`src/delivery.rs`), so the request is no longer in flight.
#[allow(dead_code)] // Not every test that captures the log waits on a heartbeat.
pub fn heartbeat_answered(log: &LogBuffer, sequence: u64) -> bool {
    let text = String::from_utf8_lossy(&log.0.lock().unwrap()).into_owned();
    text.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .any(|v| {
            v.pointer("/fields/message").and_then(Value::as_str) == Some("signed heartbeat sent")
                && v.pointer("/fields/sequence_number").and_then(Value::as_u64) == Some(sequence)
        })
}
