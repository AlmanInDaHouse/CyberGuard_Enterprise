//! The people of a machine: accounts that are made up, the system's own OpenSSH server on this
//! system's loopback, and its sudos. Each thing that one of them does is done for real, beside what
//! the agent has to tell of it.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde_json::Value;

use super::{add, run, run_with, shell, system, wait_until, Said};

/// Who there is. Carol is kept out by the server's configuration, Eva's account has expired, Bob is
/// not in sudo's rules, Fay may run one program with it, and Gil may use it on another computer.
/// Nobody is called Dave.
const PEOPLE: [&str; 6] = ["alice", "bob", "carol", "eva", "fay", "gil"];
const RULES: &str = "/etc/sudoers.d/cg-machine";
const SERVER: &str = "cg-machine-sshd.service";
const PORT: &str = "2222";

pub fn password_of(who: &str) -> String {
    format!("right-{who}-1")
}

/// A sudo of the system, and whether it writes its refusals.
#[derive(Clone, Copy)]
pub struct Sudo {
    pub path: &'static str,
    pub classic: bool,
}

/// Those of the system that runs this.
pub fn sudos() -> Vec<Sudo> {
    let (classic, rust) = (
        |path| Sudo {
            path,
            classic: true,
        },
        Sudo {
            path: "/usr/lib/cargo/bin/sudo",
            classic: false,
        },
    );
    match system().as_str() {
        "24.04" => vec![classic("/usr/bin/sudo")],
        "26.04" => vec![classic("/usr/bin/sudo.ws"), rust],
        other => panic!("nobody knows the sudos of {other}"),
    }
}

/// How somebody says who they are to the SSH server.
pub enum By<'a> {
    Password(&'a [&'a str]),
    Questions(&'a [&'a str]),
    /// The key that Alice, Carol and Eva have put in their accounts.
    Key,
    /// As many keys that nobody has put anywhere.
    OtherKeys(usize),
}

pub struct People {
    folder: PathBuf,
}

/// Where a folder that has a name of its own is made.
const FOLDERS: &str = "/var/tmp/cg-machine-folders";

impl People {
    /// Make them, and start a server of SSH.
    #[track_caller]
    pub fn arrive(folder: &Path) -> Self {
        let sudo: &[&str] = match system().as_str() {
            "26.04" => &["sudo", "sudo-rs"],
            _ => &["sudo"],
        };
        // The one that its package starts is not needed, and would listen on every address.
        run(&["systemctl", "mask", "ssh.service", "ssh.socket"]).ok();
        let _ = run(&["systemctl", "stop", "ssh.service", "ssh.socket"]);
        let others = ["openssh-server", "openssh-client", "libpam-modules"];
        add(&[&others[..], sudo].concat());
        for sudo in sudos() {
            assert!(Path::new(sudo.path).is_file(), "{} is not here", sudo.path);
        }

        let people = People {
            folder: folder.join("people"),
        };
        std::fs::create_dir(&people.folder).expect("a folder");
        people.leave();
        for who in PEOPLE {
            run(&["useradd", "--create-home", "--shell", "/bin/bash", who]).ok();
            let line = format!("{who}:{}\n", password_of(who));
            run_with(&mut Command::new("chpasswd"), &line).ok();
        }
        run(&["chage", "--expiredate", "2020-01-01", "eva"]).ok();
        std::fs::write(
            RULES,
            "alice ALL=(ALL:ALL) ALL\nfay ALL=(root) /usr/bin/id\ngil elsewhere=(ALL:ALL) ALL\n",
        )
        .expect("sudo's rules");
        std::fs::set_permissions(RULES, std::fs::Permissions::from_mode(0o440)).expect("its mode");

        for key in [
            "host", "own", "other0", "other1", "other2", "other3", "other4", "other5",
        ] {
            let path = people.path(key);
            run(&["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", &path]).ok();
        }
        let own = people.path("own.pub");
        for who in ["alice", "carol", "eva"] {
            let home = format!("/home/{who}/.ssh");
            run(&["install", "-d", "-m", "0700", "-o", who, "-g", who, &home]).ok();
            let keys = format!("{home}/authorized_keys");
            run(&["install", "-m", "0600", "-o", who, "-g", who, &own, &keys]).ok();
        }
        people.serve();
        people
    }

    fn path(&self, name: &str) -> String {
        self.folder.join(name).display().to_string()
    }

    /// The system's own program and its own PAM, with a configuration of the test's.
    fn serve(&self) {
        let configuration = self.path("sshd_config");
        let mut lines = format!(
            "Port {PORT}\nListenAddress 127.0.0.1\nHostKey {}\nPidFile none\nUsePAM yes\n\
             PasswordAuthentication yes\nKbdInteractiveAuthentication yes\n\
             PermitRootLogin prohibit-password\nDenyUsers carol\nUseDNS no\n",
            self.path("host")
        );
        std::fs::write(&configuration, &lines).expect("sshd_config");
        std::fs::create_dir_all("/run/sshd").expect("sshd's folder");
        // Since 9.8 it stops listening for a while to an address that fails often: these tests'.
        let knows = run(&["/usr/sbin/sshd", "-T", "-f", &configuration]).ok();
        if knows.contains("persourcepenalties") {
            lines.push_str("PerSourcePenalties no\n");
            std::fs::write(&configuration, &lines).expect("sshd_config");
        }
        let unit = format!("--unit={SERVER}");
        let server = ["/usr/sbin/sshd", "-D", "-f", &configuration];
        run(&[&["systemd-run", "--quiet", &unit][..], &server].concat()).ok();
        let listens = || std::net::TcpStream::connect(format!("127.0.0.1:{PORT}")).is_ok();
        assert!(wait_until(Duration::from_secs(10), listens), "no sshd");
    }

    /// Try to enter as `who`, from `address`.
    pub fn enter(&self, who: &str, address: &str, by: By<'_>) -> Said {
        let mut ssh = Command::new("ssh");
        ssh.args(["-F", "none", "-p", PORT, "-b", address]);
        for option in [
            "StrictHostKeyChecking=no",
            "UserKnownHostsFile=/dev/null",
            "LogLevel=ERROR",
            "IdentitiesOnly=yes",
            "IdentityAgent=none",
        ] {
            ssh.args(["-o", option]);
        }
        let (method, answers) = match by {
            By::Password(answers) => ("password", answers),
            By::Questions(answers) => ("keyboard-interactive", answers),
            By::Key | By::OtherKeys(_) => ("publickey", &[][..]),
        };
        ssh.arg("-o")
            .arg(format!("PreferredAuthentications={method}"));
        let prompts = answers.len().max(1);
        ssh.arg("-o")
            .arg(format!("NumberOfPasswordPrompts={prompts}"));
        match by {
            By::Key => {
                ssh.args(["-i", &self.path("own")]);
            }
            By::OtherKeys(count) => {
                for number in 0..count {
                    ssh.args(["-i", &self.path(&format!("other{number}"))]);
                }
            }
            _ => {
                ssh.args(["-o", "PubkeyAuthentication=no"]);
            }
        }
        // What gives ssh each answer, one at a time.
        let waiting = self.path("answers");
        std::fs::write(&waiting, answers.join("\n") + "\n").expect("the answers");
        let asked = self.path("asked");
        let program = format!("#!/bin/sh\nhead -n 1 '{waiting}'\nsed -i 1d '{waiting}'\n");
        shell(&format!(
            "cat > '{asked}' <<'EOF'\n{program}EOF\nchmod 755 '{asked}'"
        ))
        .ok();
        ssh.env("SSH_ASKPASS", &asked)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("DISPLAY", "none");
        ssh.arg(format!("{who}@127.0.0.1")).arg("true");
        run_with(&mut ssh, "")
    }

    /// `who` uses `sudo` with those words, from `folder`, and types `password`.
    pub fn sudo(
        &self,
        sudo: Sudo,
        who: &str,
        password: &str,
        folder: &Path,
        words: &[&str],
    ) -> Said {
        // `-k`: what was typed before is not remembered.
        let mut command = Command::new("runuser");
        command
            .args(["-u", who, "--", sudo.path, "-k", "-S", "-p", ""])
            .args(words)
            .current_dir(folder);
        run_with(&mut command, &format!("{password}\n"))
    }

    /// A folder with a name, where everybody may be.
    pub fn folder(&self, name: &str) -> PathBuf {
        let path = Path::new(FOLDERS).join(name);
        std::fs::create_dir_all(&path).expect("a folder");
        path
    }

    /// `who` writes each of `lines` in the journal, as a program called `name`.
    #[track_caller]
    pub fn write(&self, who: &str, name: &str, lines: &[&str]) {
        for line in lines {
            run(&["runuser", "-u", who, "--", "logger", "-t", name, "--", line]).ok();
        }
    }

    fn leave(&self) {
        let _ = run(&["systemctl", "stop", SERVER]);
        let _ = run(&["systemctl", "reset-failed", SERVER]);
        let _ = std::fs::remove_file(RULES);
        let _ = std::fs::remove_dir_all(FOLDERS);
        for who in PEOPLE {
            let _ = run(&["userdel", "--remove", "--force", who]);
        }
    }
}

impl Drop for People {
    fn drop(&mut self) {
        self.leave();
    }
}

/// A logon as the tests write it: the service, the outcome, the method when it is SSH's, who, and
/// from where or as whom.
pub fn in_words(event: &Value) -> String {
    let text = |pointer: &str| {
        let value = event.pointer(pointer).and_then(Value::as_str);
        value.unwrap_or("?").to_string()
    };
    let outcome = match event["status_id"].as_u64() {
        Some(1) if event.get("cg_logon_outcome").is_none() => "accepted".to_string(),
        Some(2) => text("/cg_logon_outcome"),
        _ => format!("{event}"),
    };
    let (service, who) = (text("/service/name"), text("/user/name"));
    match service.as_str() {
        "ssh" => {
            let (method, from) = (text("/auth_protocol"), text("/src_endpoint/ip"));
            format!("ssh {outcome} {method} {who} {from}")
        }
        _ => {
            let target = text("/cg_target_user/name");
            format!("{service} {outcome} {who} {target}")
        }
    }
}
