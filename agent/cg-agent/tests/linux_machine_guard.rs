//! SPEC-043, Harness: the tests that install the agent's package (`linux_ac_011_machine.rs` and
//! `linux_ac_012_package.rs`, behind the feature `machine-tests`) act on a runner of GitHub's or in
//! their container, and nowhere else. What decides it is read here, on every system. That they ask
//! it before they do anything is a test of each of the two.

#[path = "machine/guard.rs"]
mod guard;

use guard::Facts;

fn runner() -> Facts {
    Facts {
        github_actions: Some("true".to_string()),
        runner_environment: Some("github-hosted".to_string()),
        root: true,
        ..Facts::default()
    }
}

fn container() -> Facts {
    Facts {
        marked: true,
        container: true,
        root: true,
        ..Facts::default()
    }
}

#[test]
fn linux_machine_guard_lets_the_two_places_through() {
    assert_eq!(runner().refusal(), None);
    assert_eq!(container().refusal(), None);
}

#[test]
fn linux_machine_guard_refuses_everything_else() {
    let text = |value: &str| Some(value.to_string());
    for (what, facts) in [
        ("nothing known", Facts::default()),
        (
            "root of a server",
            Facts {
                root: true,
                ..Facts::default()
            },
        ),
        (
            "a runner of somebody's own",
            Facts {
                runner_environment: text("self-hosted"),
                ..runner()
            },
        ),
        (
            "a runner that does not say whose",
            Facts {
                runner_environment: None,
                ..runner()
            },
        ),
        (
            "no run of a workflow",
            Facts {
                github_actions: None,
                ..runner()
            },
        ),
        (
            "another word",
            Facts {
                github_actions: text("1"),
                ..runner()
            },
        ),
        (
            "any container",
            Facts {
                marked: false,
                ..container()
            },
        ),
        (
            "the mark on a machine",
            Facts {
                container: false,
                ..container()
            },
        ),
    ] {
        let refusal = facts.refusal();
        assert!(
            refusal
                .as_deref()
                .is_some_and(|why| why.starts_with("refusing to act on this system")),
            "{what}: {refusal:?}"
        );
    }
    for facts in [runner(), container()] {
        let refusal = Facts {
            root: false,
            ..facts
        }
        .refusal();
        assert_eq!(
            refusal.as_deref(),
            Some("refusing to act: these tests are root's")
        );
    }
}

/// The computer that runs this, unless it is one of the two places.
#[test]
fn linux_machine_guard_knows_this_system() {
    let here = Facts::here();
    let runner = std::env::var("RUNNER_ENVIRONMENT").is_ok_and(|kind| kind == "github-hosted");
    if !runner && !std::path::Path::new(guard::MARK).exists() {
        assert!(here.refusal().is_some(), "{here:?}");
    }
}
