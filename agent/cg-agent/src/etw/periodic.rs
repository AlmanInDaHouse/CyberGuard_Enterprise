//! A thread that does one step at an interval until it is stopped: the 60 s
//! hygiene (`hygiene.rs`) and the join table's purge (`join.rs`).

use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::Duration;

/// Runs until [`stop`](Self::stop), or until it is dropped.
pub struct PeriodicThread {
    stop: Sender<()>,
    thread: JoinHandle<()>,
}

impl PeriodicThread {
    /// Start a thread that does `step` every `interval`, the first time one
    /// interval from now.
    pub fn spawn(
        name: &str,
        interval: Duration,
        mut step: impl FnMut() + Send + 'static,
    ) -> std::io::Result<Self> {
        let (stop, stopped) = channel::<()>();
        let thread = std::thread::Builder::new()
            .name(name.to_string())
            .spawn(move || {
                while let Err(RecvTimeoutError::Timeout) = stopped.recv_timeout(interval) {
                    step();
                }
            })?;
        Ok(Self { stop, thread })
    }

    /// Wake the thread to stop, and wait for the step it is in.
    pub fn stop(self) {
        let _ = self.stop.send(());
        let _ = self.thread.join();
    }
}
