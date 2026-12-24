//! What a unit test's thread logs. One subscriber serves the whole test
//! binary: a subscriber per test loses lines when tests run in parallel,
//! since a thread without one caches a callsite as disabled while another
//! thread installs its own.

use std::cell::RefCell;
use std::sync::Once;

use serde_json::Value;

thread_local! {
    static CAPTURED: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
}

struct ThreadLines;

impl std::io::Write for ThreadLines {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        CAPTURED.with_borrow_mut(|lines| {
            if let Some(lines) = lines {
                lines.extend_from_slice(data);
            }
        });
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `f`'s value and the lines `f` logged on this thread, at every level.
pub(crate) fn capture<T>(f: impl FnOnce() -> T) -> (T, Vec<Value>) {
    static INSTALLED: Once = Once::new();
    INSTALLED.call_once(|| {
        let subscriber = tracing_subscriber::fmt()
            .with_writer(|| ThreadLines)
            .with_max_level(tracing::Level::TRACE)
            .json()
            .finish();
        tracing::subscriber::set_global_default(subscriber).expect("one subscriber per binary");
    });
    CAPTURED.set(Some(Vec::new()));
    let value = f();
    let bytes = CAPTURED.take().expect("this thread's capture");
    let lines = String::from_utf8_lossy(&bytes)
        .lines()
        .map(|line| serde_json::from_str(line).expect("a JSON line"))
        .collect();
    (value, lines)
}
