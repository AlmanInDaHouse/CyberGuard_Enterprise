//! SPEC-036 silent_ac_016 (its Amendment 2026-12-25, §1): the kind and the
//! counts as this Windows gives them, against Windows' other accounts of the
//! same: the product type in the registry and the interrupt time, which both
//! go on while the computer sleeps. Read only: nothing here changes a power
//! setting or sends the computer to sleep.
#![cfg(windows)]

use std::process::Command;
use std::time::Duration;

use cg_agent::host_state::{self, HostKind};
use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
use windows_sys::Win32::System::SystemInformation::OSVERSIONINFOW;
use windows_sys::Win32::System::WindowsProgramming::QueryInterruptTime;

/// Set for the copy of this binary that runs under a compatibility mode.
const CHILD: &str = "CG_TEST_SILENT_AC_016_CHILD";

/// The product type Windows' setup wrote: `WinNT`, `ServerNT` or `LanmanNT`,
/// a domain controller.
fn kind_in_the_registry() -> HostKind {
    let key = "HKLM\\SYSTEM\\CurrentControlSet\\Control\\ProductOptions";
    let output = Command::new("reg.exe")
        .args(["query", key, "/v", "ProductType"])
        .output()
        .expect("run reg.exe");
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    match text.split_whitespace().last() {
        Some("WinNT") => HostKind::Workstation,
        Some("ServerNT" | "LanmanNT") => HostKind::Server,
        other => panic!("a product type: {other:?} in {text}"),
    }
}

/// Whole seconds of the interrupt time, sleep included.
fn interrupt_seconds() -> u64 {
    let mut hundreds_of_nanoseconds = 0;
    // SAFETY: writes the one value it is given.
    unsafe { QueryInterruptTime(&mut hundreds_of_nanoseconds) };
    hundreds_of_nanoseconds / 10_000_000
}

/// The version `RtlGetVersion` gives this process.
fn version() -> (u32, u32) {
    // SAFETY: OSVERSIONINFOW is plain data; all zeros is a valid value.
    let mut info: OSVERSIONINFOW = unsafe { std::mem::zeroed() };
    info.dwOSVersionInfoSize = std::mem::size_of::<OSVERSIONINFOW>() as u32;
    // SAFETY: a structure whose size field is set, as the call requires.
    unsafe { RtlGetVersion(&mut info) };
    (info.dwMajorVersion, info.dwMinorVersion)
}

#[test]
fn silent_ac_016_the_kind_is_windows_product_type() {
    let read = host_state::read().expect("a reading");
    assert_eq!(read.kind, kind_in_the_registry());
}

#[test]
fn silent_ac_016_the_counts_are_windows_and_the_process() {
    host_state::mark_start();
    let before = interrupt_seconds();
    let first = host_state::read().expect("a reading");
    let after = interrupt_seconds();
    // The two clocks tick apart by less than a second.
    let windows = first.now / 1000;
    assert!(
        windows + 1 >= before && windows <= after + 1,
        "{before} <= {windows} <= {after}"
    );

    std::thread::sleep(Duration::from_millis(1200));
    // The start is taken once.
    host_state::mark_start();
    let second = host_state::read().expect("a reading");
    assert_eq!(second.started, first.started);
    assert!(second.started <= first.now);
    let gone = second.now - first.now;
    assert!((1_100..10_000).contains(&gone), "{gone} ms");
}

/// Whether this computer has Modern Standby can be read; which it is, only
/// the computer knows.
#[test]
fn silent_ac_016_modern_standby_can_be_read() {
    let read = host_state::modern_standby();
    assert!(read.is_ok(), "{read:?}");
    println!("Modern Standby: {read:?}");
}

/// A compatibility mode in the environment lowers the version Windows gives
/// the agent and leaves its product type, a server's modes included.
#[test]
fn silent_ac_016_a_compatibility_mode_leaves_the_kind() {
    if std::env::var_os(CHILD).is_some() {
        let kind = host_state::read().expect("a reading").kind;
        println!("kind: {kind:?}; version: {:?}", version());
        return;
    }
    let kind = format!("kind: {:?};", kind_in_the_registry());
    for (layer, version) in [
        // Known to lower it (package_setup_executable's floor), so the modes
        // do reach the copy.
        ("WIN7RTM", "version: (6, 1)"),
        // Not every Windows has these: whatever they do, the kind stays.
        ("WINSRV08SP1", "version: "),
        ("WINSRV08R2RTM", "version: "),
    ] {
        let output = Command::new(std::env::current_exe().expect("this binary"))
            .args([
                "--exact",
                "silent_ac_016_a_compatibility_mode_leaves_the_kind",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("__COMPAT_LAYER", layer)
            .output()
            .expect("run this binary again");
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(output.status.success(), "{layer}: {output:?}");
        assert!(text.contains(&kind), "{layer}: {kind} in {text}");
        assert!(text.contains(version), "{layer}: {version} in {text}");
    }
}
