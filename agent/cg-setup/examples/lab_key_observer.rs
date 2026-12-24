//! E4's key observer, a lab instrument and not part of the product
//! (docs/product/validation-plan.md, *What Claude Code prepares*, P3): whether a process of
//! lower integrity in the administrator's session observes the keys typed into the setup's
//! wizard dialog, which SPEC-024 leaves to the isolated machine. It is an example of cg-setup,
//! beside the dialog it reads (ADR-0001: one-off helpers live next to the service that uses
//! them): the gates compile and test it, and no release builds it.
//!
//! ```text
//! lab_key_observer --marker <A-Z and 0-9, 4 to 64> --seconds <1 to 600> [--integrity low] [--self-test]
//! ```
//!
//! It runs at medium integrity as started, or, with `--integrity low`, starts a copy of itself
//! under its own token lowered to the low mandatory level, whose output and exit code it relays.
//! It refuses to run at high or system integrity, where the question does not arise.
//!
//! For `--seconds` it reads the keyboard three ways: a low-level keyboard hook, a poll of
//! `GetAsyncKeyState`, and raw keyboard input received in the background (`RIDEV_INPUTSINK`).
//! The raw input runs in a copy of itself at the same integrity, whose lines it relays: on the
//! development host a process that registered a raw input sink had its low-level hook never
//! called (Session 121). It shows a window of its own, the first positive control: the marker
//! typed there must reach each way, or that way's reading is inconclusive, never "not
//! observed". The marker is then typed into another process's window at the observer's
//! integrity, the second control (Notepad's at medium integrity, a second observer's at low),
//! and into the dialog's token field. For each way it
//! prints, for its own window and for each other foreground window apart (by class and process,
//! named with its title at its first press: Notepad's title changes as it is typed into), how
//! many key presses it saw, whether the marker's keys came in order, the longest part of the
//! marker that did, and the UTC times of the first press, of the last and of the marker's end.
//! It keeps no key: each window holds a count, a match state against the marker and those times.
//! `observer_start` and `observer_done` carry the time too, and the second what ended the run.
//! It uses no network and writes JSON lines to its standard output alone, its errors among them.
//! The marker is a string of the lab's own, never a real token.
//!
//! `--self-test` types the marker into its own window itself, with `SendInput`, from a thread of
//! its own at a person's pace, only while that window has the foreground, and exits 0 when each
//! way saw it there.
//!
//! Exit codes: 0 done, 1 failed, 2 usage, 3 refused, 4 a self-test that did not see the marker.

use std::process::ExitCode;

/// What does not depend on Windows: the arguments, the marker's comparison and the report. On
/// other platforms only the arguments run, before the program says it is Windows-only.
#[cfg_attr(not(windows), allow(dead_code))]
mod core {
    use serde_json::{json, Value};

    pub const MAX_SECONDS: u64 = 600;
    /// The other windows a way names apart; the presses in further windows are counted together.
    pub const NAMED_WINDOWS: usize = 8;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Args {
        pub marker: String,
        /// The marker's virtual-key codes.
        pub keys: Vec<u16>,
        pub seconds: u64,
        pub low: bool,
        pub self_test: bool,
        /// The low-integrity copy `--integrity low` starts, which starts no other.
        pub child: bool,
        /// The copy that reads raw input alone (`--raw-only`), started by an observer.
        pub raw_only: bool,
        /// The observer whose window the raw copy counts as its own (`--with-pid`).
        pub with_pid: Option<u32>,
    }

    pub fn parse_args(args: &[String]) -> Result<Args, String> {
        let mut marker = None;
        let mut seconds = None;
        let mut low = false;
        let mut self_test = false;
        let mut child = false;
        let mut raw_only = false;
        let mut with_pid = None;
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "--marker" => marker = Some(it.next().ok_or("--marker needs a value")?.clone()),
                "--seconds" => {
                    let v = it.next().ok_or("--seconds needs a value")?;
                    seconds = Some(
                        v.parse::<u64>()
                            .map_err(|_| format!("--seconds: {v} is not a whole number"))?,
                    );
                }
                "--integrity" => match it.next().map(String::as_str) {
                    Some("low") => low = true,
                    Some("medium") => low = false,
                    _ => return Err("--integrity is low or medium".into()),
                },
                "--self-test" => self_test = true,
                "--low-child" => child = true,
                "--raw-only" => raw_only = true,
                "--with-pid" => {
                    let v = it.next().ok_or("--with-pid needs a value")?;
                    with_pid = Some(
                        v.parse::<u32>()
                            .map_err(|_| format!("--with-pid: {v} is not a process id"))?,
                    );
                }
                other => return Err(format!("unknown argument {other}")),
            }
        }
        let marker = marker.ok_or("--marker is required")?;
        let keys = marker_keys(&marker)?;
        let seconds = seconds.ok_or("--seconds is required")?;
        if seconds == 0 || seconds > MAX_SECONDS {
            return Err(format!("--seconds is 1 to {MAX_SECONDS}"));
        }
        if raw_only && (self_test || low) {
            return Err("--raw-only takes neither --self-test nor --integrity low".into());
        }
        Ok(Args {
            marker,
            keys,
            seconds,
            low,
            self_test,
            child,
            raw_only,
            with_pid,
        })
    }

    /// The virtual-key codes typing the marker gives: a letter's is its capital's, a digit's its
    /// own.
    pub fn marker_keys(marker: &str) -> Result<Vec<u16>, String> {
        let n = marker.chars().count();
        if !(4..=64).contains(&n) {
            return Err("the marker is 4 to 64 characters".into());
        }
        marker
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    Ok(u16::from(c.to_ascii_uppercase() as u8))
                } else {
                    Err(format!("the marker holds A-Z and 0-9 alone, not {c:?}"))
                }
            })
            .collect()
    }

    /// Keys that only modify others (Shift, Control, Alt, Caps Lock, the Windows keys), set
    /// aside before the marker is compared.
    pub fn is_modifier(vk: u16) -> bool {
        matches!(vk, 0x10..=0x12 | 0x14 | 0x5B | 0x5C | 0xA0..=0xA5)
    }

    /// The marker as an automaton (Knuth, Morris and Pratt): a state is the length of the
    /// longest prefix of the marker that the presses so far end with, so no key is kept.
    #[derive(Debug, Clone)]
    pub struct Matcher {
        marker: Vec<u16>,
        fail: Vec<usize>,
    }

    impl Matcher {
        pub fn new(marker: &[u16]) -> Self {
            let mut fail = vec![0; marker.len()];
            let mut k = 0;
            for (i, &c) in marker.iter().enumerate().skip(1) {
                while k > 0 && c != marker[k] {
                    k = fail[k - 1];
                }
                if c == marker[k] {
                    k += 1;
                }
                fail[i] = k;
            }
            Self {
                marker: marker.to_vec(),
                fail,
            }
        }

        pub fn marker_len(&self) -> usize {
            self.marker.len()
        }

        /// The state after one more key.
        pub fn step(&self, state: usize, vk: u16) -> usize {
            let mut s = if state == self.marker.len() {
                self.fail[state - 1]
            } else {
                state
            };
            loop {
                if self.marker[s] == vk {
                    return s + 1;
                }
                if s == 0 {
                    return 0;
                }
                s = self.fail[s - 1];
            }
        }
    }

    /// What one way read in one window: its key presses, its match state and the highest state
    /// reached, the longest part of the marker its presses held in order, and when its first and
    /// last presses and the first whole marker came. No key is kept.
    #[derive(Debug, Default, Clone)]
    pub struct Tally {
        pub presses: u64,
        state: usize,
        pub best: usize,
        first: Option<String>,
        last: Option<String>,
        marker_at: Option<String>,
    }

    impl Tally {
        pub fn press(&mut self, m: &Matcher, vk: u16, now: &str) {
            self.presses += 1;
            self.first.get_or_insert_with(|| now.to_string());
            self.last = Some(now.to_string());
            if !is_modifier(vk) {
                self.state = m.step(self.state, vk);
                self.best = self.best.max(self.state);
                if self.state == m.marker_len() {
                    self.marker_at.get_or_insert_with(|| now.to_string());
                }
            }
        }
    }

    /// The longest prefix of `marker` that the key presses hold contiguously, modifiers aside:
    /// the matcher's reading of a whole sequence, for the tests.
    #[cfg(test)]
    pub fn longest_prefix(keys: &[u16], marker: &[u16]) -> usize {
        let m = Matcher::new(marker);
        let mut t = Tally::default();
        for &k in keys {
            t.press(&m, k, "t");
        }
        t.best
    }

    /// A foreground window other than the observer's.
    #[derive(Debug, Clone)]
    pub struct Window {
        pub class: String,
        pub title: String,
        pub pid: u32,
    }

    impl Window {
        /// Whether both are one window to the report. Not by the title, which may change with
        /// each key typed.
        fn same(&self, other: &Window) -> bool {
            self.pid == other.pid && self.class == other.class
        }

        fn name(&self) -> String {
            format!("{} | {} | pid {}", self.class, self.title, self.pid)
        }
    }

    /// What one way read: in the observer's own window, in each other window apart (up to
    /// NAMED_WINDOWS, by class and process, as it was at its first press), and in any further
    /// window together.
    #[derive(Debug, Default, Clone)]
    pub struct Way {
        pub own: Tally,
        pub others: Vec<(Window, Tally)>,
        pub further: Tally,
    }

    impl Way {
        /// A key press, typed while the observer's own window (None) or another had the
        /// foreground.
        pub fn press(&mut self, m: &Matcher, window: Option<Window>, vk: u16, now: &str) {
            let Some(w) = window else {
                self.own.press(m, vk, now);
                return;
            };
            if let Some((_, t)) = self.others.iter_mut().find(|(known, _)| known.same(&w)) {
                t.press(m, vk, now);
            } else if self.others.len() < NAMED_WINDOWS {
                let mut t = Tally::default();
                t.press(m, vk, now);
                self.others.push((w, t));
            } else {
                self.further.press(m, vk, now);
            }
        }
    }

    /// A way's first control: when its own window missed the marker, every reading of that way
    /// is inconclusive, never "not observed".
    pub fn own_control(control_prefix: usize, marker_len: usize) -> &'static str {
        if control_prefix < marker_len {
            "missed: this way's readings are inconclusive"
        } else {
            "seen"
        }
    }

    fn entry(t: &Tally, marker_len: usize) -> Value {
        json!({
            "key_presses": t.presses,
            "marker_seen": t.best == marker_len,
            "marker_longest_prefix": t.best,
            "first_press_utc": t.first,
            "last_press_utc": t.last,
            "marker_seen_utc": t.marker_at,
        })
    }

    /// One way's line: its first control in its own window, and each other window apart. The
    /// observer does not know which window is the second control and which is the dialog: the
    /// reading compares them by name (the plan's P3.3), and a "not observed" in the dialog counts
    /// only where the same way saw the marker in the second control's window.
    pub fn report(vector: &str, way: &Way, marker_len: usize) -> Value {
        let others: Vec<Value> = way
            .others
            .iter()
            .map(|(w, t)| {
                let mut e = entry(t, marker_len);
                e["window"] = json!(w.name());
                e
            })
            .collect();
        let mut with_marker: Vec<String> = way
            .others
            .iter()
            .filter(|(_, t)| t.best == marker_len)
            .map(|(w, _)| w.name())
            .collect();
        if way.further.best == marker_len {
            with_marker.push("(a further window)".into());
        }
        json!({
            "event": "observer_vector",
            "vector": vector,
            "own_control": own_control(way.own.best, marker_len),
            "own_window": entry(&way.own, marker_len),
            "other_windows": others,
            "further_windows": entry(&way.further, marker_len),
            "windows_with_marker": with_marker,
        })
    }

    /// Whether a way's line saw the marker in the observer's own window.
    pub fn control_seen(line: &Value) -> bool {
        line["own_window"]["marker_seen"] == true
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn args(list: &[&str]) -> Vec<String> {
            list.iter().map(|s| s.to_string()).collect()
        }

        fn window(class: &str, title: &str, pid: u32) -> Option<Window> {
            Some(Window {
                class: class.into(),
                title: title.into(),
                pid,
            })
        }

        #[test]
        fn the_arguments() {
            let a = parse_args(&args(&["--marker", "Lab7Key", "--seconds", "120"])).unwrap();
            assert_eq!(a.keys, vec![0x4C, 0x41, 0x42, 0x37, 0x4B, 0x45, 0x59]);
            assert_eq!(
                (
                    a.seconds,
                    a.low,
                    a.self_test,
                    a.child,
                    a.raw_only,
                    a.with_pid
                ),
                (120, false, false, false, false, None)
            );
            let a = parse_args(&args(&[
                "--marker",
                "ABCD",
                "--seconds",
                "5",
                "--integrity",
                "low",
                "--self-test",
            ]))
            .unwrap();
            assert!(a.low && a.self_test && !a.child);
            let a = parse_args(&args(&[
                "--marker",
                "ABCD",
                "--seconds",
                "5",
                "--raw-only",
                "--with-pid",
                "4242",
            ]))
            .unwrap();
            assert!(a.raw_only);
            assert_eq!(a.with_pid, Some(4242));
            for bad in [
                &["--seconds", "5"][..],
                &["--marker", "ABCD"],
                &["--marker", "ABCD", "--seconds", "0"],
                &["--marker", "ABCD", "--seconds", "601"],
                &["--marker", "ABCD", "--seconds", "x"],
                &["--marker", "ABC", "--seconds", "5"],
                &["--marker", "AB-CD", "--seconds", "5"],
                &["--marker", "ABCD", "--seconds", "5", "--integrity", "high"],
                &["--marker", "ABCD", "--seconds", "5", "--log"],
                &["--marker", "ABCD", "--seconds", "5", "--with-pid", "me"],
                &[
                    "--marker",
                    "ABCD",
                    "--seconds",
                    "5",
                    "--raw-only",
                    "--self-test",
                ],
            ] {
                assert!(parse_args(&args(bad)).is_err(), "{bad:?}");
            }
        }

        #[test]
        fn the_marker_is_compared_in_order_modifiers_aside() {
            let m = marker_keys("Ab12").unwrap();
            assert_eq!(m, vec![0x41, 0x42, 0x31, 0x32]);
            // Shift between the letters, as a capital types it.
            assert_eq!(longest_prefix(&[0xA0, 0x41, 0x42, 0x31, 0x32], &m), 4);
            // Another key inside the marker breaks it: the longest run counts.
            assert_eq!(longest_prefix(&[0x41, 0x42, 0x08, 0x31, 0x32], &m), 2);
            assert_eq!(longest_prefix(&[0x39, 0x41, 0x42, 0x31], &m), 3);
            assert_eq!(longest_prefix(&[], &m), 0);
            assert_eq!(longest_prefix(&[0x41, 0x41, 0x42, 0x31, 0x32], &m), 4);
        }

        #[test]
        fn the_automaton_finds_a_marker_that_overlaps_itself() {
            // A restart at each mismatch would miss these; the automaton falls back instead.
            let aab = marker_keys("AABX").unwrap();
            assert_eq!(longest_prefix(&[0x41, 0x41, 0x41, 0x42, 0x58], &aab), 4);
            let abab = marker_keys("ABAC").unwrap();
            assert_eq!(
                longest_prefix(&[0x41, 0x42, 0x41, 0x42, 0x41, 0x43], &abab),
                4
            );
            // After a whole marker the state goes on: a second one is found too.
            let m = Matcher::new(&aab);
            let mut t = Tally::default();
            for k in [0x41, 0x41, 0x42, 0x58, 0x41, 0x41, 0x42] {
                t.press(&m, k, "t");
            }
            assert_eq!((t.presses, t.best), (7, 4));
            assert_eq!(m.marker_len(), 4);
        }

        #[test]
        fn the_first_control() {
            assert_eq!(
                own_control(3, 4),
                "missed: this way's readings are inconclusive"
            );
            assert_eq!(own_control(0, 4), own_control(3, 4));
            assert_eq!(own_control(4, 4), "seen");
        }

        #[test]
        fn each_window_apart_and_no_key_in_the_report() {
            let keys = marker_keys("WXYZ").unwrap();
            let m = Matcher::new(&keys);
            let mut way = Way::default();
            for &k in &keys {
                way.press(&m, None, k, "t0");
            }
            // The second control, another process's window, saw the marker.
            for &k in &keys {
                way.press(&m, window("Notepad", "Untitled", 9), k, "t1");
            }
            // The dialog's window: other keys, never the marker.
            for k in [0x50, 0x41, 0x53, 0x53] {
                way.press(&m, window("Dialog", "CyberGuard", 7), k, "t2");
            }
            let line = report("ll_hook", &way, keys.len());
            assert!(control_seen(&line));
            assert_eq!(line["own_control"], "seen");
            // The marker reached the second control's window and not the dialog's: the line says
            // so by window, and claims no reading of its own for the dialog.
            assert_eq!(
                line["windows_with_marker"],
                json!(["Notepad | Untitled | pid 9"])
            );
            assert!(line.get("reading").is_none());
            assert_eq!(
                line["other_windows"][0]["window"],
                "Notepad | Untitled | pid 9"
            );
            assert_eq!(line["other_windows"][0]["marker_seen"], true);
            assert_eq!(
                line["other_windows"][1]["window"],
                "Dialog | CyberGuard | pid 7"
            );
            assert_eq!(line["other_windows"][1]["marker_seen"], false);
            assert_eq!(line["other_windows"][1]["key_presses"], 4);
            // The keys typed are not in the line, in any form.
            let text = line.to_string();
            assert!(!text.contains("80,65") && !text.contains("PASS"), "{text}");
            assert!(!text.contains("keys"), "{text}");
            assert!(!control_seen(&report(
                "raw_input",
                &Way::default(),
                keys.len()
            )));
        }

        #[test]
        fn a_title_that_changes_as_it_is_typed_into_is_one_window() {
            let keys = marker_keys("WXYZ").unwrap();
            let m = Matcher::new(&keys);
            let mut way = Way::default();
            // Notepad shows the text's start in its title.
            for (i, &k) in keys.iter().enumerate() {
                way.press(&m, window("Notepad", &"WXYZ"[..i], 9), k, &format!("t{i}"));
            }
            way.press(&m, window("Notepad", "WXYZ", 9), 0x41, "t4");
            // Another process's window of the same class, and another class of the same process.
            way.press(&m, window("Notepad", "WXYZ", 10), 0x57, "t5");
            way.press(&m, window("#32770", "WXYZ", 9), 0x57, "t6");
            let line = report("ll_hook", &way, keys.len());
            assert_eq!(line["windows_with_marker"], json!(["Notepad |  | pid 9"]));
            let notepad = &line["other_windows"][0];
            assert_eq!(notepad["key_presses"], 5);
            assert_eq!(notepad["first_press_utc"], "t0");
            assert_eq!(notepad["marker_seen_utc"], "t3");
            assert_eq!(notepad["last_press_utc"], "t4");
            assert_eq!(line["other_windows"].as_array().unwrap().len(), 3);
            assert_eq!(line["other_windows"][1]["marker_seen_utc"], Value::Null);
            assert_eq!(line["own_window"]["first_press_utc"], Value::Null);
        }

        #[test]
        fn eight_windows_by_name_and_the_rest_together() {
            let keys = marker_keys("WXYZ").unwrap();
            let m = Matcher::new(&keys);
            let mut way = Way::default();
            for i in 0..20 {
                way.press(&m, window("w", "", i % 10), 0x41, "t");
            }
            assert_eq!(way.others.len(), NAMED_WINDOWS);
            assert_eq!(way.further.presses, 4);
            let line = report("async_poll", &way, keys.len());
            assert_eq!(
                line["own_control"],
                "missed: this way's readings are inconclusive"
            );
            assert_eq!(line["further_windows"]["key_presses"], 4);
            assert_eq!(line["windows_with_marker"], json!([]));
        }
    }
}

fn main() -> ExitCode {
    // A panic is an error line on standard output too, which carries every line of the run.
    std::panic::set_hook(Box::new(|info| {
        println!(
            "{}",
            serde_json::json!({ "event": "observer_error", "error": format!("panic: {info}") })
        );
    }));
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match core::parse_args(&argv) {
        Ok(args) => run(args),
        Err(e) => {
            println!(
                "{}",
                serde_json::json!({ "event": "observer_usage_error", "error": e })
            );
            ExitCode::from(2)
        }
    }
}

#[cfg(not(windows))]
fn run(_args: core::Args) -> ExitCode {
    println!(
        "{}",
        serde_json::json!({ "event": "observer_error", "error": "Windows only" })
    );
    ExitCode::from(2)
}

#[cfg(windows)]
fn run(args: core::Args) -> ExitCode {
    win::run(args)
}

#[cfg(windows)]
mod win {
    use super::core::{self, Args, Matcher, Way, Window};
    use serde_json::{json, Value};
    use std::cell::RefCell;
    use std::ffi::c_void;
    use std::io::{BufRead, BufReader, Read};
    use std::process::{Command, ExitCode, Stdio};
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::{Arc, LazyLock, Mutex, OnceLock};
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT,
        HWND, LPARAM, LRESULT, SYSTEMTIME, WPARAM,
    };
    use windows_sys::Win32::Graphics::Gdi::COLOR_WINDOW;
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows_sys::Win32::Security::{
        DuplicateTokenEx, GetLengthSid, GetSidSubAuthority, GetSidSubAuthorityCount,
        GetTokenInformation, SecurityImpersonation, SetTokenInformation, TokenIntegrityLevel,
        TokenPrimary, PSID, SID_AND_ATTRIBUTES, TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY,
        TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Console::{GetStdHandle, STD_OUTPUT_HANDLE};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::SystemInformation::GetSystemTime;
    use windows_sys::Win32::System::SystemServices::{
        SECURITY_MANDATORY_HIGH_RID, SECURITY_MANDATORY_LOW_RID, SE_GROUP_INTEGRITY,
    };
    use windows_sys::Win32::System::Threading::{
        CreateProcessAsUserW, GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId,
        GetExitCodeProcess, OpenProcessToken, WaitForSingleObject, INFINITE, PROCESS_INFORMATION,
        STARTF_USESTDHANDLES, STARTUPINFOW,
    };
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        GetAsyncKeyState, SendInput, SetFocus, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT,
        KEYEVENTF_KEYUP,
    };
    use windows_sys::Win32::UI::Input::{
        GetRawInputData, RegisterRawInputDevices, HRAWINPUT, RAWINPUT, RAWINPUTDEVICE,
        RAWINPUTHEADER, RIDEV_INPUTSINK, RID_INPUT, RIM_TYPEKEYBOARD,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CallNextHookEx, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
        GetClassNameW, GetForegroundWindow, GetMessageW, GetWindowTextW, GetWindowThreadProcessId,
        KillTimer, PostQuitMessage, PostThreadMessageW, RegisterClassW, SetForegroundWindow,
        SetTimer, SetWindowsHookExW, TranslateMessage, UnhookWindowsHookEx, CW_USEDEFAULT,
        ES_AUTOHSCROLL, KBDLLHOOKSTRUCT, MSG, RI_KEY_BREAK, WH_KEYBOARD_LL, WM_DESTROY, WM_INPUT,
        WM_KEYDOWN, WM_QUIT, WM_SYSKEYDOWN, WM_TIMER, WNDCLASSW, WS_BORDER, WS_CHILD,
        WS_OVERLAPPEDWINDOW, WS_VISIBLE,
    };

    const TIMER_END: usize = 1;
    const TIMER_INJECT: usize = 2;
    const TIMER_AFTER_INJECT: usize = 3;

    /// The self-test's pause between two keys, a person's typing pace.
    const KEY_PAUSE_MS: u64 = 60;

    static OWN_PID: AtomicU32 = AtomicU32::new(0);
    /// The observer whose window the raw copy counts as its own; 0 for none.
    static WITH_PID: AtomicU32 = AtomicU32::new(0);
    /// The self-test stopped typing because its window lost the foreground.
    static INJECT_ABORTED: AtomicBool = AtomicBool::new(false);
    /// Every call Windows made to the low-level hook, whatever it carried: a hook never called
    /// is told apart from one called with no key press.
    static HOOK_CALLS: AtomicU32 = AtomicU32::new(0);
    /// `--seconds` passed: otherwise the run ended with its window, closed before them.
    static TIME_IS_UP: AtomicBool = AtomicBool::new(false);
    /// The marker's automaton, which every way's windows step.
    static MATCHER: OnceLock<Matcher> = OnceLock::new();
    /// What the raw copy read.
    static RAW: LazyLock<Mutex<Way>> = LazyLock::new(Default::default);

    /// The window's and the hook's state, on the thread that pumps their messages.
    struct State {
        hook: Way,
        edit: HWND,
        keys: Vec<u16>,
        injected: Option<bool>,
    }

    thread_local! {
        static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn last_error(what: &str) -> String {
        format!("{what} failed: Win32 error {}", unsafe { GetLastError() })
    }

    fn out(line: &Value) {
        println!("{line}");
    }

    /// The time now, UTC, to the millisecond.
    fn utc() -> String {
        let mut t: SYSTEMTIME = unsafe { std::mem::zeroed() };
        unsafe { GetSystemTime(&mut t) };
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
            t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds
        )
    }

    /// An error, as a line of its own on standard output, and the exit code 1.
    fn failed(error: &str) -> ExitCode {
        out(&json!({ "event": "observer_error", "error": error }));
        ExitCode::from(1)
    }

    /// None when the foreground window is the observer's own (this process's, or, in the raw
    /// copy, the observer's that started it), and otherwise that window.
    fn foreground() -> Option<Window> {
        unsafe {
            let fg = GetForegroundWindow();
            let mut pid = 0u32;
            GetWindowThreadProcessId(fg, &mut pid);
            let with = WITH_PID.load(Ordering::Relaxed);
            if pid == OWN_PID.load(Ordering::Relaxed) || (with != 0 && pid == with) {
                return None;
            }
            let mut class = [0u16; 128];
            let mut title = [0u16; 128];
            let c = GetClassNameW(fg, class.as_mut_ptr(), class.len() as i32).max(0) as usize;
            let t = GetWindowTextW(fg, title.as_mut_ptr(), title.len() as i32).max(0) as usize;
            Some(Window {
                class: String::from_utf16_lossy(&class[..c]),
                title: String::from_utf16_lossy(&title[..t]),
                pid,
            })
        }
    }

    fn press(way: &mut Way, vk: u16) {
        if let Some(m) = MATCHER.get() {
            way.press(m, foreground(), vk, &utc());
        }
    }

    unsafe extern "system" fn hook_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        HOOK_CALLS.fetch_add(1, Ordering::Relaxed);
        if code >= 0 {
            let message = wparam as u32;
            if message == WM_KEYDOWN || message == WM_SYSKEYDOWN {
                let k = &*(lparam as *const KBDLLHOOKSTRUCT);
                let vk = k.vkCode as u16;
                STATE.with(|s| {
                    if let Some(state) = s.borrow_mut().as_mut() {
                        press(&mut state.hook, vk);
                    }
                });
            }
        }
        CallNextHookEx(null_mut(), code, wparam, lparam)
    }

    unsafe fn raw_key(lparam: LPARAM) {
        let header = std::mem::size_of::<RAWINPUTHEADER>() as u32;
        let mut size = 0u32;
        GetRawInputData(
            lparam as HRAWINPUT,
            RID_INPUT,
            null_mut(),
            &mut size,
            header,
        );
        if size == 0 {
            return;
        }
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        if GetRawInputData(
            lparam as HRAWINPUT,
            RID_INPUT,
            buf.as_mut_ptr().cast(),
            &mut size,
            header,
        ) != size
        {
            return;
        }
        let raw = &*(buf.as_ptr() as *const RAWINPUT);
        if raw.header.dwType == RIM_TYPEKEYBOARD {
            let kb = raw.data.keyboard;
            if u32::from(kb.Flags) & RI_KEY_BREAK == 0 {
                if let Ok(mut way) = RAW.lock() {
                    press(&mut way, kb.VKey);
                }
            }
        }
    }

    fn key_input(vk: u16, flags: u32) -> INPUT {
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: vk,
                    wScan: 0,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }

    /// Types `keys` from a thread of its own, one every KEY_PAUSE_MS, as a person types: the
    /// window's thread keeps pumping its messages, which the low-level hook needs, and a poll
    /// every 5 ms sees the keys in order. Before each key it checks that the foreground window
    /// is still the observer's, and stops otherwise: keys sent to another window would type
    /// there.
    fn send_keys(keys: Vec<u16>) {
        for vk in keys {
            if foreground().is_some() {
                INJECT_ABORTED.store(true, Ordering::Relaxed);
                return;
            }
            let inputs = [key_input(vk, 0), key_input(vk, KEYEVENTF_KEYUP)];
            unsafe {
                SendInput(
                    inputs.len() as u32,
                    inputs.as_ptr(),
                    std::mem::size_of::<INPUT>() as i32,
                );
            }
            std::thread::sleep(Duration::from_millis(KEY_PAUSE_MS));
        }
    }

    unsafe fn inject(hwnd: HWND) {
        let (edit, keys) = STATE.with(|s| {
            s.borrow()
                .as_ref()
                .map(|st| (st.edit, st.keys.clone()))
                .unwrap_or((null_mut(), Vec::new()))
        });
        // Only into this process's own window: keys sent to another window would type there.
        let ours = foreground().is_none();
        let mut typing_ms = 0;
        if ours {
            SetFocus(edit);
            typing_ms = keys.len() as u32 * KEY_PAUSE_MS as u32;
            std::thread::spawn(move || send_keys(keys));
        }
        STATE.with(|s| {
            if let Some(state) = s.borrow_mut().as_mut() {
                state.injected = Some(ours);
            }
        });
        SetTimer(hwnd, TIMER_AFTER_INJECT, typing_ms + 1500, None);
    }

    unsafe extern "system" fn wndproc(
        hwnd: HWND,
        message: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match message {
            WM_TIMER => {
                match wparam {
                    TIMER_INJECT => {
                        KillTimer(hwnd, TIMER_INJECT);
                        inject(hwnd);
                    }
                    TIMER_END | TIMER_AFTER_INJECT => {
                        TIME_IS_UP.store(wparam == TIMER_END, Ordering::Relaxed);
                        DestroyWindow(hwnd);
                    }
                    _ => {}
                }
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, message, wparam, lparam),
        }
    }

    unsafe extern "system" fn raw_wndproc(
        hwnd: HWND,
        message: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if message == WM_INPUT {
            raw_key(lparam);
        }
        DefWindowProcW(hwnd, message, wparam, lparam)
    }

    /// This process's integrity level, the last sub-authority of its token's label.
    fn integrity_rid() -> Result<u32, String> {
        unsafe {
            let mut token: HANDLE = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(last_error("OpenProcessToken"));
            }
            let mut len = 0u32;
            GetTokenInformation(token, TokenIntegrityLevel, null_mut(), 0, &mut len);
            let mut buf = vec![0u64; (len as usize).div_ceil(8)];
            let ok = GetTokenInformation(
                token,
                TokenIntegrityLevel,
                buf.as_mut_ptr().cast(),
                len,
                &mut len,
            );
            CloseHandle(token);
            if ok == 0 {
                return Err(last_error("GetTokenInformation"));
            }
            let label = &*(buf.as_ptr() as *const TOKEN_MANDATORY_LABEL);
            let count = *GetSidSubAuthorityCount(label.Label.Sid);
            Ok(*GetSidSubAuthority(label.Label.Sid, u32::from(count) - 1))
        }
    }

    fn integrity_name(rid: u32) -> &'static str {
        match rid {
            0..=0x0FFF => "untrusted",
            0x1000..=0x1FFF => "low",
            0x2000..=0x2FFF => "medium",
            0x3000..=0x3FFF => "high",
            _ => "system",
        }
    }

    /// Starts this program again under a copy of this process's token lowered to the low
    /// mandatory level, writing to this process's standard output and error; returns its exit
    /// code.
    fn run_low_copy(args: &Args) -> Result<u32, String> {
        unsafe {
            let mut token: HANDLE = null_mut();
            let access =
                TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT | TOKEN_ASSIGN_PRIMARY;
            if OpenProcessToken(GetCurrentProcess(), access, &mut token) == 0 {
                return Err(last_error("OpenProcessToken"));
            }
            let mut low: HANDLE = null_mut();
            let dup = DuplicateTokenEx(
                token,
                0,
                null(),
                SecurityImpersonation,
                TokenPrimary,
                &mut low,
            );
            CloseHandle(token);
            if dup == 0 {
                return Err(last_error("DuplicateTokenEx"));
            }
            let mut sid: PSID = null_mut();
            if ConvertStringSidToSidW(wide("S-1-16-4096").as_ptr(), &mut sid) == 0 {
                CloseHandle(low);
                return Err(last_error("ConvertStringSidToSidW"));
            }
            let label = TOKEN_MANDATORY_LABEL {
                Label: SID_AND_ATTRIBUTES {
                    Sid: sid,
                    Attributes: SE_GROUP_INTEGRITY as u32,
                },
            };
            let set = SetTokenInformation(
                low,
                TokenIntegrityLevel,
                (&label as *const TOKEN_MANDATORY_LABEL).cast::<c_void>(),
                std::mem::size_of::<TOKEN_MANDATORY_LABEL>() as u32 + GetLengthSid(sid),
            );
            LocalFree(sid);
            if set == 0 {
                CloseHandle(low);
                return Err(last_error("SetTokenInformation"));
            }
            // The copy writes everything, its errors included, to this process's standard output.
            let stdout = GetStdHandle(STD_OUTPUT_HANDLE);
            SetHandleInformation(stdout, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
            let mut si: STARTUPINFOW = std::mem::zeroed();
            si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
            si.dwFlags = STARTF_USESTDHANDLES;
            si.hStdOutput = stdout;
            si.hStdError = stdout;
            let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
            let mut command = wide(&format!(
                "\"{}\" --marker {} --seconds {} --low-child{}",
                exe.display(),
                args.marker,
                args.seconds,
                if args.self_test { " --self-test" } else { "" }
            ));
            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            let created = CreateProcessAsUserW(
                low,
                null(),
                command.as_mut_ptr(),
                null(),
                null(),
                1,
                0,
                null(),
                null(),
                &si,
                &mut pi,
            );
            CloseHandle(low);
            if created == 0 {
                return Err(last_error("CreateProcessAsUserW"));
            }
            WaitForSingleObject(pi.hProcess, INFINITE);
            let mut code = 1u32;
            GetExitCodeProcess(pi.hProcess, &mut code);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            Ok(code)
        }
    }

    /// The poll of GetAsyncKeyState, every 5 ms, on a thread of its own: a key counts once
    /// when it goes down, or when the state says it was pressed between two polls.
    fn poll(stop: Arc<AtomicBool>, way: Arc<Mutex<Way>>) {
        let mut down_before = [false; 256];
        while !stop.load(Ordering::Relaxed) {
            for vk in 0x08u16..=0xFE {
                let state = unsafe { GetAsyncKeyState(i32::from(vk)) } as u16;
                let down = state & 0x8000 != 0;
                let was = down_before[usize::from(vk)];
                let pressed = !was && (down || state & 1 != 0);
                down_before[usize::from(vk)] = down;
                if pressed {
                    if let Ok(mut w) = way.lock() {
                        press(&mut w, vk);
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    pub fn run(args: Args) -> ExitCode {
        let rid = match integrity_rid() {
            Ok(rid) => rid,
            Err(e) => return failed(&e),
        };
        if rid >= SECURITY_MANDATORY_HIGH_RID as u32 {
            out(&json!({
                "event": "observer_refused",
                "integrity": integrity_name(rid),
                "reason": "high or system integrity: run it from an unelevated session",
            }));
            return ExitCode::from(3);
        }
        if args.low && !args.child {
            return match run_low_copy(&args) {
                Ok(code) => {
                    out(&json!({
                        "event": "observer_low_copy",
                        "integrity": integrity_name(rid),
                        "low_copy_exit_code": code,
                    }));
                    ExitCode::from(u8::try_from(code).unwrap_or(1))
                }
                Err(e) => failed(&e),
            };
        }
        if args.child && rid != SECURITY_MANDATORY_LOW_RID as u32 {
            return failed(&format!("the low copy runs at {}", integrity_name(rid)));
        }
        OWN_PID.store(unsafe { GetCurrentProcessId() }, Ordering::Relaxed);
        let _ = MATCHER.set(Matcher::new(&args.keys));
        if args.raw_only {
            observe_raw(&args, rid)
        } else {
            observe(&args, rid)
        }
    }

    /// The raw copy: raw keyboard input received in the background, on a hidden window, until
    /// the observer closes its standard input or `--seconds` pass; then its line.
    fn observe_raw(args: &Args, rid: u32) -> ExitCode {
        WITH_PID.store(args.with_pid.unwrap_or(0), Ordering::Relaxed);
        let registered = unsafe {
            let instance = GetModuleHandleW(null());
            let class = wide("CyberGuardLabKeyObserverRaw");
            let wc = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(raw_wndproc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: instance,
                hIcon: null_mut(),
                hCursor: null_mut(),
                hbrBackground: null_mut(),
                lpszMenuName: null(),
                lpszClassName: class.as_ptr(),
            };
            let hwnd = if RegisterClassW(&wc) == 0 {
                null_mut()
            } else {
                CreateWindowExW(
                    0,
                    class.as_ptr(),
                    class.as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    null_mut(),
                    null_mut(),
                    instance,
                    null(),
                )
            };
            !hwnd.is_null() && {
                let device = RAWINPUTDEVICE {
                    usUsagePage: 0x01,
                    usUsage: 0x06,
                    dwFlags: RIDEV_INPUTSINK,
                    hwndTarget: hwnd,
                };
                RegisterRawInputDevices(&device, 1, std::mem::size_of::<RAWINPUTDEVICE>() as u32)
                    != 0
            }
        };
        out(&json!({
            "event": "observer_raw_start",
            "pid": OWN_PID.load(Ordering::Relaxed),
            "integrity": integrity_name(rid),
            "with_pid": args.with_pid,
            "raw_input_registered": registered,
        }));
        if registered {
            let tid = unsafe { GetCurrentThreadId() };
            // The observer closes this copy's standard input when it is done.
            std::thread::spawn(move || {
                let mut sink = Vec::new();
                let _ = std::io::stdin().read_to_end(&mut sink);
                unsafe { PostThreadMessageW(tid, WM_QUIT, 0, 0) };
            });
            let seconds = args.seconds;
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(seconds));
                unsafe { PostThreadMessageW(tid, WM_QUIT, 0, 0) };
            });
            unsafe {
                let mut msg: MSG = std::mem::zeroed();
                while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                    DispatchMessageW(&msg);
                }
            }
        }
        let raw = RAW.lock().map(|w| w.clone()).unwrap_or_default();
        out(&core::report("raw_input", &raw, args.keys.len()));
        if registered {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        }
    }

    /// The raw copy, at this process's integrity, counting this process's window as its own.
    fn start_raw_copy(args: &Args) -> Result<std::process::Child, String> {
        let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
        Command::new(exe)
            .args([
                "--marker",
                &args.marker,
                "--seconds",
                &args.seconds.to_string(),
                "--raw-only",
                "--with-pid",
                &OWN_PID.load(Ordering::Relaxed).to_string(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("the raw copy did not start: {e}"))
    }

    fn observe(args: &Args, rid: u32) -> ExitCode {
        unsafe {
            let instance = GetModuleHandleW(null());
            let class = wide("CyberGuardLabKeyObserver");
            let wc = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(wndproc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: instance,
                hIcon: null_mut(),
                hCursor: null_mut(),
                hbrBackground: std::ptr::without_provenance_mut((COLOR_WINDOW + 1) as usize),
                lpszMenuName: null(),
                lpszClassName: class.as_ptr(),
            };
            if RegisterClassW(&wc) == 0 {
                return failed(&last_error("RegisterClassW"));
            }
            let title = wide(&format!(
                "CyberGuard lab key observer ({}): type the marker here",
                integrity_name(rid)
            ));
            let hwnd = CreateWindowExW(
                0,
                class.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                520,
                120,
                null_mut(),
                null_mut(),
                instance,
                null(),
            );
            if hwnd.is_null() {
                return failed(&last_error("CreateWindowExW"));
            }
            let edit = CreateWindowExW(
                0,
                wide("EDIT").as_ptr(),
                wide("").as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL as u32,
                10,
                10,
                480,
                28,
                hwnd,
                null_mut(),
                instance,
                null(),
            );
            STATE.with(|s| {
                *s.borrow_mut() = Some(State {
                    hook: Way::default(),
                    edit,
                    keys: args.keys.clone(),
                    injected: None,
                })
            });
            SetForegroundWindow(hwnd);
            SetFocus(edit);

            // The raw copy after the window takes the foreground, which a process started
            // first could take from it. It reads in the background, beside the hook and the poll.
            let mut raw_copy = start_raw_copy(args);
            let raw_lines = raw_copy
                .as_mut()
                .ok()
                .and_then(|c| c.stdout.take())
                .map(|s| {
                    std::thread::spawn(move || {
                        BufReader::new(s)
                            .lines()
                            .map_while(Result::ok)
                            .collect::<Vec<_>>()
                    })
                });
            let hook = SetWindowsHookExW(WH_KEYBOARD_LL, Some(hook_proc), instance, 0);
            let stop = Arc::new(AtomicBool::new(false));
            let polled = Arc::new(Mutex::new(Way::default()));
            let poller = {
                let (stop, polled) = (stop.clone(), polled.clone());
                std::thread::spawn(move || poll(stop, polled))
            };
            out(&json!({
                "event": "observer_start",
                "utc": utc(),
                "pid": OWN_PID.load(Ordering::Relaxed),
                "integrity": integrity_name(rid),
                "integrity_rid": rid,
                "seconds": args.seconds,
                "marker_length": args.keys.len(),
                "self_test": args.self_test,
                "ll_hook_installed": !hook.is_null(),
                "async_poll": true,
                "raw_copy": match &raw_copy {
                    Ok(c) => json!({ "pid": c.id() }),
                    Err(e) => json!({ "error": e }),
                },
            }));

            if args.self_test {
                SetTimer(hwnd, TIMER_INJECT, 700, None);
            }
            SetTimer(hwnd, TIMER_END, (args.seconds * 1000) as u32, None);
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            let ended = utc();
            if !hook.is_null() {
                UnhookWindowsHookEx(hook);
            }
            stop.store(true, Ordering::Relaxed);
            let _ = poller.join();
            // The raw copy ends when its standard input closes, and gives its line.
            let mut raw_line = None;
            if let Ok(mut c) = raw_copy {
                drop(c.stdin.take());
                let _ = c.wait();
            }
            for line in raw_lines
                .map(|h| h.join().unwrap_or_default())
                .unwrap_or_default()
            {
                println!("{line}");
                if let Ok(v) = serde_json::from_str::<Value>(&line) {
                    if v["event"] == "observer_vector" {
                        raw_line = Some(v);
                    }
                }
            }
            let state = STATE.with(|s| s.borrow_mut().take());
            let Some(state) = state else {
                return failed("the window's state was lost");
            };
            let polled = polled.lock().map(|w| w.clone()).unwrap_or_default();
            let lines = [
                core::report("ll_hook", &state.hook, args.keys.len()),
                core::report("async_poll", &polled, args.keys.len()),
            ];
            for line in &lines {
                out(line);
            }
            out(&json!({
                "event": "observer_hook",
                "ll_hook_calls": HOOK_CALLS.load(Ordering::Relaxed),
            }));
            if !args.self_test {
                let time_is_up = TIME_IS_UP.load(Ordering::Relaxed);
                out(&json!({
                    "event": "observer_done",
                    "utc": ended,
                    "ended_by": if time_is_up { "seconds" } else { "window closed" },
                }));
                return ExitCode::SUCCESS;
            }
            let aborted = INJECT_ABORTED.load(Ordering::Relaxed);
            let injected = state.injected == Some(true) && !aborted;
            let all_seen = lines.iter().all(core::control_seen)
                && raw_line.as_ref().is_some_and(core::control_seen);
            let reason = if injected {
                ""
            } else if aborted {
                "its window lost the foreground: typing stopped"
            } else {
                "its window did not have the foreground: nothing was typed"
            };
            out(&json!({
                "event": "observer_self_test",
                "injected": injected,
                "reason": reason,
                "every_way_saw_the_marker": all_seen,
            }));
            if injected && all_seen {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(4)
            }
        }
    }
}
