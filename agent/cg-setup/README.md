# cg-setup

The setup's elevated code, `cg-setup.exe` ([SPEC-024](../../docs/specs/SPEC-024-agent-installer-service.md) Amendment 2026-11-09, item 1), built from this workspace member with the workspace's existing Windows binding and no new third-party crate. It enables no privilege and does not adjust its token.

## What it holds today

- `inputs`: the bootstrap file's five admitted keys and their validation (item 2, §Data contracts §3), and that of `CG_COMMAND_KEY`, by the agent's own rule (SPEC-024's second Amendment 2026-12-25, points 1 and 2).
- `staged`: the configuration and trust anchor the setup stages, generated with the fixed installed paths, the host name and a UUIDv7 placeholder, and checked by the service's own adoption checks (items 3 and 6.4).
- `record`: `setup-attempt.json`, its four keys, the fifth of a setup given a command key, and the checks of its form (SPEC-024 Amendment 2026-11-10, item 5, and its second Amendment 2026-12-25, point 3).
- `staging`: `<P>` and the data root held and checked, what an earlier attempt left removed, the record, the staged anchor and configuration in that order, their removal in item 5's order, and the reversal, `reverse` (items 5 and 7).
- `service` and `scm`: the product service's configuration compared with the product's (26), `service_running`, the stop proved within 75 seconds (31), the failure actions with their flag set to false, and the start with its arguments, the adoption's and the command key's (41), each taking the service's name (SPEC-024 Amendment 2026-11-10, items 3, 6 and 8). Their tests against real services run only in a rust-ci job of their own on Windows, with the test-only `scm-tests` feature (SPEC-024 Amendment 2026-12-04 (third)).
- `observer`: configure's observer (item 8's outcome): the log's position recorded before the start, the agent's rotating log read after it without following a reparse point and without keeping rotation from renaming, and the service's state for 60 seconds from the start request; operational once it is `RUNNING` and `agent identity ready` and then `signed heartbeat sent` have appeared, 42 when it stops, 43 when it is still pending, 44 when it runs without both lines. Its tests against real services run with the SCM client's.
- `version`: the installed binary's version resource, the downgrade (29), and configure's check that it is this package's, 45 with a rename onto it held for the next restart and 40 otherwise (items 4 and 8).
- `preflight`: the host's state, read by `cg_agent::service::layout::classify` with the service's directory policy, the route each state and request allow, and the codes those checks reach, 22 to 25, 27, 28, 30, and 40 when the host cannot be read (items 3 and 7); `platform`: codes 20 and 21; `codes`: every exit code of item 7.

The executable runs preflight, configure and `reverse` as its verbs (SPEC-024 Amendment 2026-11-10, items 8 and 9), as the setup's chain runs them (`deploy/windows/bundle/`), and `purge` (its Amendment 2026-11-15, point 3): unconfirmed it exits 0 having read nothing under `<P>`, and `--confirm=yes` with an `--action=` other than Burn's uninstallation, 4, is unconfirmed (its Amendment 2026-11-16, item 2); confirmed it starts the product service with `--purge` and maps its end to 0, 46 or 47. Before either, on Burn's uninstallation of the agent of its own version, it ends the host's isolation through `cg_agent::response::release`, as the agent's `--release-isolation` does: the filters first, then WSL, given back from the agent's record; 50 when Windows refuses either (its second Amendment 2026-12-25, point 6, and its Amendment 2026-12-26, point 1). Its tests that run it, the MSI or the setup against the host run only in `package-ci`, never on a development host; `tests/package_host/` holds what the MSI's and the setup's share.

`examples/lab_key_observer.rs` is not part of the product: it is E4's key observer, a lab instrument of roadmap step 7 (`docs/product/validation-plan.md`, *What Claude Code prepares*, P3), which reads whether a process of lower integrity in the administrator's session observes the keys typed into the wizard's dialog. `cargo test` compiles it and runs its unit tests; no release builds it. Built with `cargo build -p cg-setup --example lab_key_observer`, it runs in the lab alone, with a marker of the lab's own, never a real token.

## Test

```sh
cargo test -p cg-setup
```
