//! SPEC-024 install_ac_022 (the verb): `cg-agent.exe --release-isolation`
//! exits 0 when nothing of the product's filters is left and 9 without
//! elevation, and refuses any other option beside it. Elevated, it removes
//! what an isolation of the installed agent left, which this test never adds;
//! its removal, and 16, are the disposable runner's (SPEC-037
//! response_ac_009). Its end of an isolation, on keys of the test's own and
//! no filter of the host's: 0 only with no record of WSL's left, and 16 with a
//! line for each of the two that Windows can refuse (Amendment 2026-12-26,
//! point 3).

mod test_registry;

use std::process::{Command, Output};

fn agent(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cg-agent"))
        .args(arguments)
        .output()
        .expect("launch the agent binary")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Whether this test's token is an elevated administrator's.
#[cfg(windows)]
fn elevated() -> bool {
    use std::os::windows::process::CommandExt as _;
    // `fltmc` answers an elevated administrator alone.
    let status = Command::new("cmd.exe")
        .raw_arg("/c fltmc >nul 2>nul")
        .status()
        .expect("run fltmc");
    status.success()
}

#[test]
fn install_ac_022_the_release_answers_by_the_tokens_elevation() {
    let output = agent(&["--release-isolation"]);
    let (stdout, stderr) = (text(&output.stdout), text(&output.stderr));
    #[cfg(windows)]
    let expected = if elevated() { 0 } else { 9 };
    #[cfg(not(windows))]
    let expected = 0;
    assert_eq!(output.status.code(), Some(expected), "{stdout}{stderr}");
    if expected == 0 {
        assert_eq!(
            stdout.trim(),
            "cg-agent: no filter of an isolation is left on this host"
        );
        assert_eq!(stderr, "");
    } else {
        assert_eq!(stdout, "");
        assert_eq!(
            stderr.trim(),
            "cg-agent: --release-isolation must run as administrator, in an elevated terminal"
        );
    }
}

#[test]
fn install_ac_022_the_release_takes_no_other_option() {
    for arguments in [
        &["--release-isolation", "--service"][..],
        &["--service", "--release-isolation"],
        &["--release-isolation", "--config", "agent.toml"],
        &["--config", "agent.toml", "--release-isolation"],
        &["--release-isolation", "--release-isolation"],
        &["--release-isolation", "now"],
    ] {
        let output = agent(arguments);
        let stderr = text(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{arguments:?}: {stderr}");
        assert_eq!(text(&output.stdout), "", "{arguments:?}");
        assert!(
            !stderr.contains("invalid config") && !stderr.contains("service control manager"),
            "nothing else runs: {arguments:?}: {stderr}"
        );
        assert!(
            !stderr.contains("unexpected argument '--release-isolation'"),
            "the option is known: {arguments:?}: {stderr}"
        );
    }
}

#[cfg(windows)]
mod wsl {
    use std::sync::Arc;

    use cg_agent::response::release::{end, Left};
    use cg_agent::response::wsl::{Policy as _, Record, Setting, Value};
    use cg_agent::response::Refusal;

    use super::test_registry::Own;

    /// The verb's code and line for an isolation whose record is in `own`, and
    /// whose filters' removal ends as `filters`.
    fn verb(own: &Own, filters: Result<(), Refusal>) -> (u8, String) {
        match end(|| filters, Arc::new(own.registry())) {
            Ok(()) => (0, String::new()),
            Err(left) => Left::answer(left),
        }
    }

    fn off() -> Setting {
        Setting {
            key: true,
            value: Some(Value::number(0)),
        }
    }

    /// WSL off by an isolation, on a host that had no policy.
    fn isolated(own: &Own) -> Setting {
        let registry = own.registry();
        let former = registry.read().expect("read the policy");
        registry.keep(&former).expect("keep the record");
        registry.write(Some(&Value::number(0))).expect("write a 0");
        former
    }

    #[test]
    fn install_ac_022_the_release_is_0_only_with_no_record_left() {
        let own = Own::new();
        let former = isolated(&own);
        assert_eq!(verb(&own, Ok(())), (0, String::new()));
        assert_eq!(own.registry().record(), Ok(Record::None));
        assert_eq!(own.registry().read(), Ok(former));
        assert_eq!(verb(&own, Ok(())), (0, String::new()), "with none to give");
    }

    #[test]
    fn install_ac_022_wsl_alone_that_is_left_is_16_with_its_line() {
        let still_off = "cg-agent: the host has its network back, and WSL is still off: ";
        for (step, hold) in [
            (
                "write WSL's policy",
                Own::refuse_the_policy as fn(&Own) -> _,
            ),
            ("read the record of WSL's policy", Own::hide_the_record),
        ] {
            let own = Own::new();
            let former = isolated(&own);
            let held = hold(&own);
            let answer = verb(&own, Ok(()));
            drop(held);
            let line = format!("{still_off}{step}: Win32 error 5");
            assert_eq!(answer, (16, line));
            assert_eq!(own.registry().record(), Ok(Record::Of(former.clone())));
            assert_eq!(verb(&own, Ok(())), (0, String::new()), "the cause gone");
            assert_eq!(own.registry().read(), Ok(former));
        }
    }

    /// The filters go first: while Windows refuses them WSL stays off.
    #[test]
    fn install_ac_022_filters_that_are_left_are_16_with_theirs() {
        let own = Own::new();
        let former = isolated(&own);
        let refusal = Refusal {
            step: "begin a transaction",
            code: 0x8032_0012,
        };
        let line = "cg-agent: the isolation could not be lifted: begin a transaction: \
                    Win32 error 0x80320012";
        assert_eq!(verb(&own, Err(refusal)), (16, line.to_string()));
        assert_eq!(own.registry().read(), Ok(off()));
        assert_eq!(own.registry().record(), Ok(Record::Of(former)));
    }
}
