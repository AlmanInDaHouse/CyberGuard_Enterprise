//! A second system that starts from this one's files and can be turned off, which a runner cannot
//! (SPEC-043, Harness): a container with a systemd, a journal and a bus of its own. What it writes
//! is its own, in memory. It has this one's network, so the test server is where it was.

use std::path::Path;
use std::time::Duration;

use super::{add, run, wait_until, UNIT};

const ROOT: &str = "/run/cg-second-machine";
const CONTAINER: &str = "cg-second-machine.service";
/// What a start or an end of a whole system may take.
const BOUND: Duration = Duration::from_secs(90);
/// What waits for a network to be set up. The other system has this one's, which is, and sets up
/// none.
const WAITERS: [&str; 2] = [
    "systemd-networkd-wait-online.service",
    "NetworkManager-wait-online.service",
];

pub struct Second;

impl Second {
    /// Start it, with the agent's unit and what that one asks for, and nothing else of the system.
    #[track_caller]
    pub fn start() -> Self {
        add(&["systemd-container"]);
        let second = Second;
        second.remove();
        std::fs::create_dir(ROOT).expect("its folder");
        run(&["mount", "-t", "tmpfs", "-o", "size=512m", "tmpfs", ROOT]).ok();
        for folder in ["upper", "work", "root"] {
            std::fs::create_dir(Path::new(ROOT).join(folder)).expect("its folders");
        }
        let layers = format!("lowerdir=/,upperdir={ROOT}/upper,workdir={ROOT}/work");
        let root = format!("{ROOT}/root");
        run(&["mount", "-t", "overlay", "-o", &layers, "overlay", &root]).ok();
        let target = format!(
            "[Unit]\nRequires=sysinit.target dbus.socket {UNIT}\n\
             After=sysinit.target dbus.socket {UNIT}\n"
        );
        std::fs::write(
            format!("{root}/etc/systemd/system/cg-second.target"),
            target,
        )
        .expect("its target");
        for waiter in WAITERS {
            let unit = format!("{root}/etc/systemd/system/{waiter}");
            let _ = std::fs::remove_file(&unit);
            std::os::unix::fs::symlink("/dev/null", unit).expect("nothing in its place");
        }
        run(&[
            "systemd-run",
            "--quiet",
            &format!("--unit={CONTAINER}"),
            "--property=Delegate=yes",
            "--property=KillMode=mixed",
            "systemd-nspawn",
            "--quiet",
            "--register=no",
            "--keep-unit",
            &format!("--directory={root}"),
            "--boot",
            "--",
            "--unit=cg-second.target",
        ])
        .ok();
        let runs = || {
            let asked = ["systemctl", "is-active", "--quiet", UNIT];
            second.leader().is_some() && second.run(&asked).code == Some(0)
        };
        assert!(wait_until(BOUND, runs), "it does not run: {}", second.log());
        second
    }

    /// The number, on this system, of the first process of the other one.
    fn leader(&self) -> Option<String> {
        let property = "--property=MainPID";
        let main = run(&["systemctl", "show", CONTAINER, "--value", property]).ok();
        // None is running: nothing of this system may be taken for it.
        if main == "0" {
            return None;
        }
        let children = run(&["pgrep", "--parent", &main, "--exact", "systemd"]);
        let mut children = children.out.lines();
        let leader = children.next().filter(|leader| *leader != "1")?.to_string();
        children.next().is_none().then_some(leader)
    }

    /// Run a program in it.
    #[track_caller]
    pub fn run(&self, words: &[&str]) -> super::Said {
        let leader = self.leader().expect("the second system runs");
        let inside = ["nsenter", "--all", "--target", &leader, "--"];
        run(&[&inside[..], words].concat())
    }

    /// Turn it off, as somebody who types `poweroff` does, and wait until it is.
    #[track_caller]
    pub fn turn_off(&self) {
        self.run(&["systemctl", "poweroff", "--no-block"]).ok();
        let off = wait_until(BOUND, || {
            run(&["systemctl", "is-active", "--quiet", CONTAINER]).code != Some(0)
        });
        assert!(off, "it did not turn off: {}", self.log());
    }

    /// What it said as it started and ended.
    pub fn log(&self) -> String {
        run(&["journalctl", "--no-pager", "-o", "cat", "-u", CONTAINER]).out
    }

    fn remove(&self) {
        let _ = run(&["systemctl", "stop", CONTAINER]);
        let _ = run(&["systemctl", "reset-failed", CONTAINER]);
        let _ = run(&["umount", "--recursive", "--quiet", ROOT]);
        let _ = std::fs::remove_dir(ROOT);
    }
}

impl Drop for Second {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("the second system said: {}", self.log());
        }
        self.remove();
    }
}
