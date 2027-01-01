//! SPEC-024 second Amendment 2026-11-01, item 2: `--service` runs only
//! when the service control manager started the process. Launched from a
//! console (or on a platform without an SCM) the agent exits with code 11
//! and its line, without running the console path and before it reads its
//! configuration. On Linux it is systemd that starts it, and `--service`
//! takes no other argument (SPEC-043 §Operational §1).

use std::process::Command;

const LINE: &str = if cfg!(target_os = "linux") {
    "cg-agent: --service requires a start by systemd"
} else {
    "cg-agent: --service requires a start by the Windows service control manager"
};

#[test]
fn install_ac_007_service_without_the_scm_exits_11_before_the_config() {
    let missing = std::env::temp_dir().join("cg-agent-install-ac-007-no-such-config.toml");
    let mut command = Command::new(env!("CARGO_BIN_EXE_cg-agent"));
    command.arg("--service");
    if cfg!(not(target_os = "linux")) {
        command.arg("--config").arg(&missing);
    }
    let output = command.output().expect("launch the agent binary");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(11),
        "--service without the SCM is code 11; stderr: {stderr}"
    );
    assert!(stderr.contains(LINE), "the line of item 2: {stderr}");
    assert!(
        !stderr.contains("invalid config"),
        "checked before the configuration: {stderr}"
    );
    assert!(
        output.stdout.is_empty(),
        "the console path does not run: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

/// SPEC-043 §Operational §1 and §2: on Linux its configuration has one place,
/// so neither `--service` nor `--enroll` takes `--config`; and each is the
/// library's, in this executable.
#[cfg(target_os = "linux")]
#[test]
fn install_ac_007_linux_the_two_verbs_take_no_other_argument() {
    for verb in ["--service", "--enroll"] {
        let output = Command::new(env!("CARGO_BIN_EXE_cg-agent"))
            .args([verb, "--config", "agent.toml"])
            .output()
            .expect("launch the agent binary");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{verb}: {stderr}");
        assert!(stderr.contains("cannot be used with"), "{verb}: {stderr}");
    }
    let output = Command::new(env!("CARGO_BIN_EXE_cg-agent"))
        .arg("--enroll")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("launch the agent binary");
    let stderr = String::from_utf8_lossy(&output.stderr);
    // 9 as root; else 2, since this computer has no configuration of an agent.
    assert!(
        matches!(output.status.code(), Some(2 | 9)) && stderr.starts_with("cg-agent: "),
        "{output:?}"
    );
}
