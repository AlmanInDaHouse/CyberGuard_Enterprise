//! Where the tests of the package may act (SPEC-043, Harness). They install it, make accounts and
//! end services, as root: on a runner of GitHub's, which is thrown away, or in the container of
//! `deploy/linux/test`, which has a mark for it. Anywhere else they fail before they do anything.

/// The file that the container's recipe leaves, and no other system has.
pub const MARK: &str = "/etc/cyberguard-test-machine";
/// What a systemd that runs in a container leaves, with the kind of container in it.
const CONTAINER: &str = "/run/systemd/container";

/// What is known of the system.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    /// `GITHUB_ACTIONS` and `RUNNER_ENVIRONMENT`, which a runner sets.
    pub github_actions: Option<String>,
    pub runner_environment: Option<String>,
    pub marked: bool,
    pub container: bool,
    pub root: bool,
}

impl Facts {
    /// Those of this system.
    pub fn here() -> Self {
        let exists = |path: &str| std::fs::exists(path).unwrap_or(false);
        Facts {
            github_actions: std::env::var("GITHUB_ACTIONS").ok(),
            runner_environment: std::env::var("RUNNER_ENVIRONMENT").ok(),
            marked: exists(MARK),
            container: exists(CONTAINER),
            root: is_root(),
        }
    }

    /// Why the tests do not act here, if they do not.
    pub fn refusal(&self) -> Option<String> {
        let runner = self.github_actions.as_deref() == Some("true")
            && self.runner_environment.as_deref() == Some("github-hosted");
        let container = self.marked && self.container;
        if !(runner || container) {
            return Some(format!(
                "refusing to act on this system: it is no runner of GitHub's and no container of \
                 deploy/linux/test ({self:?})"
            ));
        }
        (!self.root).then(|| "refusing to act: these tests are root's".to_string())
    }
}

#[cfg(unix)]
fn is_root() -> bool {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata("/proc/self").is_ok_and(|own| own.uid() == 0)
}

#[cfg(not(unix))]
fn is_root() -> bool {
    false
}
