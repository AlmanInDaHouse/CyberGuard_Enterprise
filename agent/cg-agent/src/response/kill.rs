//! Ending the one process an order names (SPEC-037 §Operational §8).
//!
//! Everything is read from one handle and the process is ended through it: a
//! handle keeps the process object, and with it the pid, from being reused
//! between the check and the act. What is read is a value, [`Opening`], and
//! what it comes to is [`decide`]'s, which ends nothing.
//!
//! The image is the name Windows keeps from the process's start, which a
//! rename of the file does not change, translated as a Launch's is. The agent
//! enables no privilege for this and starts nothing.

use super::{Detail, Ending, KillTarget};

/// The process the kernel calls idle, and the system's.
const IDLE: u32 = 0;
const SYSTEM: u32 = 4;
/// Windows does not mark it critical, and restarts when it ends.
const LSASS: &str = "lsass.exe";

/// A process, as one handle reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// Windows gave the handle without the right to end the process.
    pub refused: bool,
    pub ended: bool,
    /// Unix nanoseconds.
    pub created_time: u64,
    /// Its image from its start, in a Launch's form; `None` when Windows does
    /// not give it.
    pub image: Option<String>,
    /// Whether its end stops the host; `None` when Windows does not say.
    pub critical: Option<bool>,
}

/// What opening a pid gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opening {
    /// No process has the pid.
    Absent,
    /// Windows refused it, even to read.
    Refused,
    /// An error that is no refusal.
    Failed,
    Seen(Seen),
}

/// What an order for a process comes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// It is the one, and may be ended.
    End,
    Answer(Ending),
}

/// Whether `pid` is one the agent does not even open.
fn never_ended(pid: u32, own: u32) -> bool {
    pid == IDLE || pid == SYSTEM || pid == own
}

/// §Operational §8, in its order, for the agent whose pid is `own`. What
/// cannot be checked is not ended.
pub fn decide(
    target: &KillTarget,
    own: u32,
    opening: &Opening,
    system_directory: Option<&str>,
) -> Decision {
    let failed = Decision::Answer(Ending::Failed(Detail::WindowsError));
    if never_ended(target.pid, own) {
        return Decision::Answer(Ending::Protected);
    }
    let seen = match opening {
        Opening::Absent => return Decision::Answer(Ending::NotFound),
        Opening::Refused => return Decision::Answer(Ending::Denied),
        Opening::Failed => return failed,
        Opening::Seen(seen) => seen,
    };
    if seen.ended || seen.created_time != target.created_time {
        return Decision::Answer(Ending::NotFound);
    }
    let Some(image) = &seen.image else {
        return failed;
    };
    if !image.eq_ignore_ascii_case(&target.image_path) {
        return Decision::Answer(Ending::NotFound);
    }
    if seen.critical == Some(true) || is_lsass(image, system_directory) {
        return Decision::Answer(Ending::Protected);
    }
    if seen.refused {
        return Decision::Answer(Ending::Denied);
    }
    match seen.critical {
        Some(_) => Decision::End,
        None => failed,
    }
}

/// Whether `image` is the system's `lsass.exe`; by its name alone when the
/// system directory is not known.
fn is_lsass(image: &str, system_directory: Option<&str>) -> bool {
    match system_directory {
        Some(directory) => image.eq_ignore_ascii_case(&format!("{directory}\\{LSASS}")),
        None => crate::paths::base_name(image).eq_ignore_ascii_case(LSASS),
    }
}

/// End the one process `target` names, its image translated by `paths`, and
/// wait for it.
#[cfg(windows)]
pub fn kill(target: &KillTarget, paths: &crate::paths::DevicePathMap) -> Ending {
    let own = std::process::id();
    if never_ended(target.pid, own) {
        return Ending::Protected;
    }
    let (opening, process) = imp::open(target.pid, paths);
    let system_directory = imp::system_directory();
    match (
        decide(target, own, &opening, system_directory.as_deref()),
        process,
    ) {
        (Decision::Answer(ending), _) => ending,
        (Decision::End, Some(process)) => process.end(),
        (Decision::End, None) => Ending::Failed(Detail::WindowsError),
    }
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, FILETIME, HANDLE, WAIT_OBJECT_0,
        WAIT_TIMEOUT,
    };
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    use windows_sys::Win32::System::Threading::{
        GetProcessId, GetProcessTimes, IsProcessCritical, OpenProcess, QueryFullProcessImageNameW,
        TerminateProcess, WaitForSingleObject, PROCESS_NAME_NATIVE,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };

    use super::{Opening, Seen};
    use crate::custody::last_error;
    use crate::paths::DevicePathMap;
    use crate::response::{Detail, Ending};

    /// How long the end of a process is waited for (§Operational §1).
    const WAIT_MS: u32 = 5_000;
    /// The exit code an ended process is left with.
    const EXIT_CODE: u32 = 1;
    /// Between 1601-01-01, a `FILETIME`'s, and 1970-01-01, in units of 100 ns.
    const EPOCHS_APART: u64 = 116_444_736_000_000_000;
    /// The longest path Windows gives, in UTF-16 units, with its NUL.
    const LONGEST_PATH: usize = 32_768;

    const TO_READ: u32 = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;

    /// A handle to a process, closed on drop.
    pub(super) struct Process(HANDLE);

    impl Drop for Process {
        fn drop(&mut self) {
            // SAFETY: a handle OpenProcess returned, closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    /// A Windows error's line: the step and the code, and no more of the
    /// process.
    fn refused(step: &'static str, code: u32) {
        tracing::warn!(step, code, "Windows did not do a step of a kill");
    }

    fn open_with(pid: u32, access: u32) -> Result<Process, u32> {
        // SAFETY: takes no pointer; a handle it returns is ours to close.
        let handle = unsafe { OpenProcess(access, 0, pid) };
        if handle.is_null() {
            return Err(last_error());
        }
        Ok(Process(handle))
    }

    /// Open `pid` to end it or, when Windows refuses, to read it alone.
    pub(super) fn open(pid: u32, paths: &DevicePathMap) -> (Opening, Option<Process>) {
        let no_process = |code: u32, refusal: Opening| match code {
            ERROR_INVALID_PARAMETER => (Opening::Absent, None),
            ERROR_ACCESS_DENIED => (refusal, None),
            code => {
                refused("open", code);
                (Opening::Failed, None)
            }
        };
        let (process, denied) = match open_with(pid, PROCESS_TERMINATE | TO_READ) {
            Ok(process) => (process, false),
            Err(ERROR_ACCESS_DENIED) => match open_with(pid, TO_READ) {
                Ok(process) => (process, true),
                Err(code) => return no_process(code, Opening::Refused),
            },
            Err(code) => return no_process(code, Opening::Failed),
        };
        // SAFETY: a handle with the right to query.
        if unsafe { GetProcessId(process.0) } != pid {
            // Windows opens the multiple of 4 below a pid that is none.
            return (Opening::Absent, None);
        }
        let Some(created_time) = process.created_time() else {
            return (Opening::Failed, None);
        };
        let ended = process.ended();
        let seen = Seen {
            refused: denied,
            ended,
            created_time,
            // An ended process has no image to give.
            image: if ended { None } else { process.image() }.map(|image| paths.translate(&image)),
            critical: if ended { None } else { process.critical() },
        };
        (Opening::Seen(seen), Some(process))
    }

    impl Process {
        fn ended(&self) -> bool {
            // SAFETY: a handle with SYNCHRONIZE; no wait.
            unsafe { WaitForSingleObject(self.0, 0) == WAIT_OBJECT_0 }
        }

        /// Its creation time in Unix nanoseconds, exact.
        fn created_time(&self) -> Option<u64> {
            let zero = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let (mut created, mut exit, mut kernel, mut user) = (zero, zero, zero, zero);
            // SAFETY: a handle with the right to query, and four FILETIMEs of
            // this function's.
            let read =
                unsafe { GetProcessTimes(self.0, &mut created, &mut exit, &mut kernel, &mut user) };
            if read == 0 {
                refused("creation time", last_error());
                return None;
            }
            let ticks =
                (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
            ticks.checked_sub(EPOCHS_APART)?.checked_mul(100)
        }

        /// The native name of its image, from its start.
        fn image(&self) -> Option<String> {
            let mut name = vec![0u16; LONGEST_PATH];
            let mut length = name.len() as u32;
            // SAFETY: a handle with the right to query, and a buffer of the
            // `length` units passed.
            let read = unsafe {
                QueryFullProcessImageNameW(
                    self.0,
                    PROCESS_NAME_NATIVE,
                    name.as_mut_ptr(),
                    &mut length,
                )
            };
            if read == 0 {
                refused("image", last_error());
                return None;
            }
            String::from_utf16(&name[..length as usize]).ok()
        }

        fn critical(&self) -> Option<bool> {
            let mut critical = 0;
            // SAFETY: a handle with the right to query, and a BOOL of this
            // function's.
            if unsafe { IsProcessCritical(self.0, &mut critical) } == 0 {
                refused("critical", last_error());
                return None;
            }
            Some(critical != 0)
        }

        /// End it and wait.
        pub(super) fn end(&self) -> Ending {
            // SAFETY: a handle with PROCESS_TERMINATE.
            if unsafe { TerminateProcess(self.0, EXIT_CODE) } == 0 {
                let code = last_error();
                // It ended by itself since it was read.
                if self.ended() {
                    return Ending::NotFound;
                }
                refused("end", code);
                return match code {
                    ERROR_ACCESS_DENIED => Ending::Denied,
                    _ => Ending::Failed(Detail::WindowsError),
                };
            }
            // SAFETY: a handle with SYNCHRONIZE.
            match unsafe { WaitForSingleObject(self.0, WAIT_MS) } {
                WAIT_OBJECT_0 => Ending::Done,
                WAIT_TIMEOUT => Ending::Failed(Detail::StillEnding),
                _ => {
                    refused("wait", last_error());
                    Ending::Failed(Detail::WindowsError)
                }
            }
        }
    }

    /// The system directory, `C:\Windows\System32`.
    pub(super) fn system_directory() -> Option<String> {
        let mut path = vec![0u16; LONGEST_PATH];
        // SAFETY: a buffer of the length passed.
        let length = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) } as usize;
        if length == 0 || length >= path.len() {
            return None;
        }
        String::from_utf16(&path[..length]).ok()
    }
}
