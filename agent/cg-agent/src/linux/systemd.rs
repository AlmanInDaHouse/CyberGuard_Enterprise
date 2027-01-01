//! What the service says to systemd and asks of it (SPEC-043 §Operational §1
//! and §5), with no library: an environment variable, a datagram and a
//! program.

use std::ffi::OsStr;
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use tokio::process::Command;

/// How long the system has to say whether it is stopping (§5).
const ANSWER_BOUND: Duration = Duration::from_secs(3);

/// Whether systemd started this process, and not a child of one it started:
/// it gives each program it starts that program's own number (systemd.exec,
/// `$SYSTEMD_EXEC_PID`).
pub(super) fn started_this_process() -> bool {
    std::env::var("SYSTEMD_EXEC_PID").is_ok_and(|pid| pid == std::process::id().to_string())
}

/// Tell systemd that the service is ready (`Type=notify`). Without a socket
/// to tell it to, its unit does not ask.
pub(super) fn ready() -> std::io::Result<()> {
    match std::env::var_os("NOTIFY_SOCKET") {
        Some(socket) => notify(&socket, b"READY=1"),
        None => Ok(()),
    }
}

/// Send `state` to `socket`, a path or, after an `@`, an abstract name
/// (sd_notify(3)).
fn notify(socket: &OsStr, state: &[u8]) -> std::io::Result<()> {
    let address = match socket.as_bytes().strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name)?,
        None => SocketAddr::from_pathname(socket)?,
    };
    UnixDatagram::unbound()?
        .send_to_addr(state, &address)
        .map(drop)
}

/// Whether the system is shutting down or restarting, by the word that
/// `systemctl is-system-running` answers. Its exit code says nothing: it is
/// not 0 for a system that is `degraded`. Another word, a failure or no answer
/// in time is a no.
pub(super) async fn is_stopping(systemctl: &Path) -> bool {
    let answer = Command::new(systemctl)
        .arg("is-system-running")
        .env_clear()
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    let reason = match tokio::time::timeout(ANSWER_BOUND, answer).await {
        Ok(Ok(output)) => return output.stdout.trim_ascii() == b"stopping",
        Ok(Err(e)) => e.to_string(),
        Err(_) => "no answer in time".to_string(),
    };
    tracing::warn!(
        reason,
        "the system did not say whether it is shutting down; taken for a stop of the service"
    );
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// linux_ac_002: systemd's socket can be an abstract name too. The one
    /// with a path is in the tests of the service.
    #[test]
    fn linux_ac_002_ready_is_told_to_an_abstract_socket() {
        let name = format!("cg-agent-test-{}", std::process::id());
        let address = SocketAddr::from_abstract_name(&name).expect("a name");
        let socket = UnixDatagram::bind_addr(&address).expect("a socket");
        notify(OsStr::new(&format!("@{name}")), b"READY=1").expect("sent");
        let mut text = [0; 64];
        let read = socket.recv(&mut text).expect("received");
        assert_eq!(&text[..read], b"READY=1");
    }
}
