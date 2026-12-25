//! SPEC-037 response_ac_010 (ending a process), §Operational §8. On processes
//! the test starts, on Windows alone: `done`, and its child goes on;
//! `not_found` for a creation time 100 ns off, another image, and a process
//! already ended; `done` for one whose file was renamed after it started;
//! `protected` for pid 0, 4 and the agent's own; `denied` for one whose access
//! list refuses its end. What a critical process, `lsass.exe` and a refusal
//! come to is asserted, over a table, on the function that decides, which ends
//! nothing.

#[cfg(windows)]
mod common;
#[cfg(windows)]
mod response;

use cg_agent::response::kill::{decide, Decision, Opening, Seen};
use cg_agent::response::{Detail, Ending, KillTarget};

const OWN: u32 = 4242;
const PID: u32 = 1000;
const CREATED: u64 = 1_798_192_800_123_456_700;
const SYSTEM_DIRECTORY: &str = "C:\\WINDOWS\\system32";

fn target(pid: u32) -> KillTarget {
    KillTarget {
        pid,
        created_time: CREATED,
        image_path: "C:\\Users\\somebody\\tool.exe".to_string(),
    }
}

/// The process `target` names, running, and Windows grants its end.
fn seen() -> Seen {
    Seen {
        refused: false,
        ended: false,
        created_time: CREATED,
        image: Some("C:\\Users\\somebody\\tool.exe".to_string()),
        critical: Some(false),
    }
}

fn answer(ending: Ending) -> Decision {
    Decision::Answer(ending)
}

#[test]
fn response_ac_010_what_is_decided_of_each_process() {
    let failed = Ending::Failed(Detail::WindowsError);
    let cases: Vec<(&str, u32, Opening, Decision)> = vec![
        ("the one", PID, Opening::Seen(seen()), Decision::End),
        (
            "its image in another ASCII case",
            PID,
            Opening::Seen(Seen {
                image: Some("c:\\USERS\\Somebody\\TOOL.EXE".to_string()),
                ..seen()
            }),
            Decision::End,
        ),
        // 1.
        ("pid 0", 0, Opening::Seen(seen()), answer(Ending::Protected)),
        ("pid 4", 4, Opening::Seen(seen()), answer(Ending::Protected)),
        (
            "the agent",
            OWN,
            Opening::Seen(seen()),
            answer(Ending::Protected),
        ),
        // 2.
        (
            "no such pid",
            PID,
            Opening::Absent,
            answer(Ending::NotFound),
        ),
        // 3, whatever Windows grants.
        (
            "ended",
            PID,
            Opening::Seen(Seen {
                ended: true,
                ..seen()
            }),
            answer(Ending::NotFound),
        ),
        (
            "100 ns later",
            PID,
            Opening::Seen(Seen {
                created_time: CREATED + 100,
                ..seen()
            }),
            answer(Ending::NotFound),
        ),
        (
            "100 ns earlier",
            PID,
            Opening::Seen(Seen {
                created_time: CREATED - 100,
                ..seen()
            }),
            answer(Ending::NotFound),
        ),
        (
            "another image",
            PID,
            Opening::Seen(Seen {
                image: Some("C:\\Users\\somebody\\tool.exe.old".to_string()),
                ..seen()
            }),
            answer(Ending::NotFound),
        ),
        (
            "another process, refused",
            PID,
            Opening::Seen(Seen {
                refused: true,
                created_time: CREATED + 100,
                ..seen()
            }),
            answer(Ending::NotFound),
        ),
        (
            "another process, critical",
            PID,
            Opening::Seen(Seen {
                critical: Some(true),
                created_time: CREATED + 100,
                ..seen()
            }),
            answer(Ending::NotFound),
        ),
        // 4.
        (
            "critical",
            PID,
            Opening::Seen(Seen {
                critical: Some(true),
                ..seen()
            }),
            answer(Ending::Protected),
        ),
        (
            "critical and refused",
            PID,
            Opening::Seen(Seen {
                critical: Some(true),
                refused: true,
                ..seen()
            }),
            answer(Ending::Protected),
        ),
        // 5.
        (
            "refused",
            PID,
            Opening::Seen(Seen {
                refused: true,
                ..seen()
            }),
            answer(Ending::Denied),
        ),
        (
            "refused, even to read",
            PID,
            Opening::Refused,
            answer(Ending::Denied),
        ),
        // What cannot be checked is not ended.
        (
            "an image Windows does not give",
            PID,
            Opening::Seen(Seen {
                image: None,
                ..seen()
            }),
            answer(failed),
        ),
        (
            "critical or not, Windows does not say",
            PID,
            Opening::Seen(Seen {
                critical: None,
                ..seen()
            }),
            answer(failed),
        ),
        (
            "an error that is no refusal",
            PID,
            Opening::Failed,
            answer(failed),
        ),
    ];
    for (name, pid, opening, expected) in cases {
        let decided = decide(&target(pid), OWN, &opening, Some(SYSTEM_DIRECTORY));
        assert_eq!(decided, expected, "{name}");
    }
}

#[test]
fn response_ac_010_lsass_in_the_system_directory_is_protected() {
    let decided = |image: &str, system_directory: Option<&str>| {
        let target = KillTarget {
            image_path: image.to_string(),
            ..target(PID)
        };
        let opening = Opening::Seen(Seen {
            image: Some(image.to_string()),
            ..seen()
        });
        decide(&target, OWN, &opening, system_directory)
    };
    let system = Some(SYSTEM_DIRECTORY);
    let protected = answer(Ending::Protected);
    assert_eq!(
        decided("C:\\Windows\\System32\\lsass.exe", system),
        protected
    );
    assert_eq!(
        decided("c:\\windows\\system32\\LSASS.EXE", system),
        protected
    );
    // Only there: a program that takes its name is ended.
    for image in [
        "C:\\Users\\somebody\\lsass.exe",
        "C:\\Windows\\System32\\other\\lsass.exe",
        "C:\\Windows\\System32\\lsass.exe.exe",
        "C:\\Windows\\System32\\notlsass.exe",
    ] {
        assert_eq!(decided(image, system), Decision::End, "{image}");
    }
    // Where Windows does not say which directory it is, its name is enough.
    assert_eq!(decided("D:\\W\\System32\\lsass.exe", None), protected);
    assert_eq!(decided("D:\\W\\System32\\tool.exe", None), Decision::End);
}

#[cfg(windows)]
mod processes {
    use std::io::{BufRead as _, BufReader};
    use std::os::windows::io::AsRawHandle as _;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use cg_agent::config::ResponseConfig;
    use cg_agent::paths::DevicePathMap;
    use cg_agent::response::acts::ConsoleActs;
    use cg_agent::response::kill::kill;
    use cg_agent::response::{
        Acts as _, Channel, Detail, Ending, Filters, KillTarget, Outcome, Plan, Setup,
    };
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, FILETIME, HANDLE, LUID};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, SetKernelObjectSecurity,
        DACL_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES, PSECURITY_DESCRIPTOR, SE_DEBUG_NAME,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetProcessTimes, OpenProcessToken,
    };

    use crate::{common, response};

    /// Between 1601-01-01, a FILETIME's, and 1970-01-01, in units of 100 ns.
    const EPOCHS_APART: u64 = 116_444_736_000_000_000;

    /// A process of this test's, ended with it.
    struct Own(Child);

    impl Drop for Own {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    impl Own {
        fn alive(&mut self) -> bool {
            self.0.try_wait().expect("its state").is_none()
        }

        /// Its creation time, read here and not by the code under test.
        fn created_time(&self) -> u64 {
            let zero = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let (mut created, mut rest) = (zero, [zero; 3]);
            let [exit, kernel, user] = &mut rest;
            // SAFETY: the child's own handle, and four FILETIMEs of ours.
            let read = unsafe {
                GetProcessTimes(
                    self.0.as_raw_handle() as HANDLE,
                    &mut created,
                    exit,
                    kernel,
                    user,
                )
            };
            assert_ne!(read, 0, "GetProcessTimes");
            let ticks =
                (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
            (ticks - EPOCHS_APART) * 100
        }

        fn target(&self, image: &Path) -> KillTarget {
            KillTarget {
                pid: self.0.id(),
                created_time: self.created_time(),
                image_path: image.to_str().expect("text").to_string(),
            }
        }
    }

    fn system_directory() -> PathBuf {
        PathBuf::from(std::env::var("SystemRoot").expect("SystemRoot")).join("System32")
    }

    fn cmd() -> PathBuf {
        system_directory().join("cmd.exe")
    }

    /// `image`, a command interpreter that waits for a line of its input.
    fn waiting(image: &Path) -> Own {
        let child = Command::new(image)
            .arg("/k")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start a process");
        Own(child)
    }

    fn end(target: &KillTarget) -> Ending {
        kill(target, &DevicePathMap::from_system())
    }

    #[test]
    fn response_ac_010_the_process_ends_and_its_child_goes_on() {
        // The child writes a line a second to this test's pipe, and ends by
        // itself.
        let mut child = Command::new(cmd())
            .args(["/c", "ping -n 12 127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start a process");
        let output = child.stdout.take().expect("its output");
        let mut parent = Own(child);
        let (sender, lines) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(output).split(b'\n') {
                if line.is_err() || sender.send(Instant::now()).is_err() {
                    return;
                }
            }
        });
        let wait = Duration::from_secs(10);
        for _ in 0..3 {
            lines.recv_timeout(wait).expect("the child runs");
        }

        assert_eq!(end(&parent.target(&cmd())), Ending::Done);
        let ended = Instant::now();
        assert!(!parent.alive(), "`done` is said once it has ended");
        let after = ended + Duration::from_millis(1500);
        let goes_on = std::iter::from_fn(|| lines.recv_timeout(wait).ok()).any(|at| at > after);
        assert!(goes_on, "the child writes after its parent ended");
    }

    #[test]
    fn response_ac_010_another_process_is_not_found() {
        let mut process = waiting(&cmd());
        let right = process.target(&cmd());
        for wrong in [
            KillTarget {
                created_time: right.created_time + 100,
                ..right.clone()
            },
            KillTarget {
                created_time: right.created_time - 100,
                ..right.clone()
            },
            KillTarget {
                image_path: system_directory().join("ping.exe").display().to_string(),
                ..right.clone()
            },
            // Windows opens the pid below for one that is no multiple of 4.
            KillTarget {
                pid: right.pid + 1,
                ..right.clone()
            },
        ] {
            assert_eq!(end(&wrong), Ending::NotFound, "{wrong:?}");
            assert!(process.alive(), "{wrong:?}");
        }
        assert_eq!(end(&right), Ending::Done);
        assert!(!process.alive());
    }

    #[test]
    fn response_ac_010_an_ended_process_is_not_found() {
        let mut process = waiting(&cmd());
        let target = process.target(&cmd());
        process.0.kill().expect("end it");
        process.0.wait().expect("ended");
        // Its handle is still open, so its pid is still its own.
        assert_eq!(end(&target), Ending::NotFound);
        drop(process);
        assert_eq!(end(&target), Ending::NotFound);
    }

    #[test]
    fn response_ac_010_a_process_whose_file_was_renamed_ends() {
        let directory = tempfile::tempdir().expect("tempdir");
        // As Windows spells it, without a short name.
        let long = std::fs::canonicalize(directory.path()).expect("its long name");
        let long = PathBuf::from(
            long.to_str()
                .expect("text")
                .trim_start_matches("\\\\?\\")
                .to_string(),
        );
        let (before, after) = (long.join("before.exe"), long.join("after.exe"));
        std::fs::copy(cmd(), &before).expect("copy an image");
        let mut process = waiting(&before);
        std::fs::rename(&before, &after).expect("rename a running image");

        let renamed = process.target(&after);
        assert_eq!(end(&renamed), Ending::NotFound, "its name is the first");
        assert!(process.alive());
        assert_eq!(end(&process.target(&before)), Ending::Done);
        assert!(!process.alive());
    }

    #[test]
    fn response_ac_010_the_system_and_the_agent_are_protected() {
        for pid in [0, 4, std::process::id()] {
            let target = KillTarget {
                pid,
                created_time: 0,
                image_path: String::new(),
            };
            assert_eq!(end(&target), Ending::Protected, "pid {pid}");
        }
    }

    /// The whole way of an order: signed, taken from an answer by a console's
    /// channel, on the acts a console has, and reported.
    #[test]
    fn response_ac_010_a_signed_order_ends_the_process() {
        let mut process = waiting(&cmd());
        let target = process.target(&cmd());
        let order = response::Signer::known().sign(response::unsigned(
            1,
            "kill",
            serde_json::json!({
                "pid": target.pid,
                "created_time": target.created_time.to_string(),
                "image_path": target.image_path,
            }),
        ));
        let directory = tempfile::tempdir().expect("tempdir");
        let pki = common::generate_test_pki(response::AGENT_ID);
        let mut config = common::secure_fixture(response::SERVER, &pki).config;
        config.response = Some(ResponseConfig {
            command_key: response::Signer::known().text(),
            state_path: directory.path().join("response.json").display().to_string(),
        });
        let setup = Setup::console(&config);
        let (channel, _guard) = Channel::start(setup, response::AGENT_ID, response::SERVER);
        channel.offer(response::answer(std::slice::from_ref(&order)).as_bytes());
        let results = response::wait_results(&channel, 1);
        assert_eq!(results[0].command_id, response::id(&order));
        assert_eq!(results[0].outcome, Outcome::Done, "{results:#?}");
        assert!(!process.alive());
    }

    /// A console's acts end a process and reach no filter of the host.
    #[test]
    fn response_ac_010_a_consoles_acts_are_a_kill_alone() {
        let acts = ConsoleActs::new();
        let plan = Plan {
            server: vec![std::net::SocketAddr::from(([192, 0, 2, 10], 443))],
            resolvers: Vec::new(),
        };
        assert_eq!(acts.filters(), Filters::None);
        assert!(acts.resolvers().is_empty());
        assert_eq!(acts.isolate(&plan), Err(Detail::NotInstalled));
        assert_eq!(acts.replace_server(&plan.server), Err(Detail::NotInstalled));
        assert_eq!(acts.release(), Err(Detail::NotInstalled));
        let process = waiting(&cmd());
        assert_eq!(acts.kill(&process.target(&cmd())), Ending::Done);
    }

    /// Give `process` the access list `sddl` alone.
    fn protect(process: &Own, sddl: &str) {
        let sddl: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: a NUL-terminated string, and a pointer Windows allocates and
        // this function frees.
        let set = unsafe {
            let converted = ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            );
            assert_ne!(converted, 0, "the access list");
            let handle = process.0.as_raw_handle() as HANDLE;
            let set = SetKernelObjectSecurity(handle, DACL_SECURITY_INFORMATION, descriptor);
            LocalFree(descriptor);
            set
        };
        assert_ne!(set, 0, "set the access list");
    }

    /// Turn off this process's debug privilege, which an elevated parent, a
    /// PowerShell among them, may have left on: with it no access list refuses
    /// anything.
    fn without_the_debug_privilege() {
        let mut token: HANDLE = std::ptr::null_mut();
        let mut privileges = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: LUID {
                    LowPart: 0,
                    HighPart: 0,
                },
                Attributes: 0,
            }],
        };
        // SAFETY: this process's own token, closed once, and structures of
        // this function's.
        unsafe {
            let access = TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY;
            assert_ne!(OpenProcessToken(GetCurrentProcess(), access, &mut token), 0);
            let luid = &mut privileges.Privileges[0].Luid;
            assert_ne!(
                LookupPrivilegeValueW(std::ptr::null(), SE_DEBUG_NAME, luid),
                0
            );
            let (none, no_length) = (std::ptr::null_mut(), std::ptr::null_mut());
            let adjusted = AdjustTokenPrivileges(token, 0, &privileges, 0, none, no_length);
            CloseHandle(token);
            assert_ne!(adjusted, 0, "turn the debug privilege off");
        }
    }

    /// A process's own access list refuses this test's token. It would not
    /// refuse LocalSystem's, which holds the debug privilege enabled.
    #[test]
    fn response_ac_010_a_refusal_is_denied_and_told_from_another_process() {
        without_the_debug_privilege();
        let mut process = waiting(&cmd());
        let target = process.target(&cmd());
        // PROCESS_QUERY_LIMITED_INFORMATION and SYNCHRONIZE, to everyone.
        protect(&process, "D:P(A;;0x101000;;;WD)");
        assert_eq!(end(&target), Ending::Denied);
        let other = KillTarget {
            created_time: target.created_time + 100,
            ..target.clone()
        };
        assert_eq!(end(&other), Ending::NotFound);
        // Not even to read.
        protect(&process, "D:P");
        assert_eq!(end(&target), Ending::Denied);
        assert!(process.alive());
    }
}
