//! SPEC-024 install_ac_022 (the verb): `cg-agent.exe --release-isolation`
//! exits 0 when nothing of the product's filters is left and 9 without
//! elevation, and refuses any other option beside it. Elevated, it removes
//! what an isolation of the installed agent left, which this test never adds;
//! its removal, and 16, are the disposable runner's (SPEC-037
//! response_ac_009).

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
