# Agent

The CyberGuard endpoint agent.

The agent is a self-deployable program that sends telemetry (processes, network, files, users, logs, configuration) and heartbeat to the CyberGuard server through an mTLS-terminated channel signed with the agent's Ed25519 key. Today it enrolls, heartbeats over mTLS 1.3 with signed envelopes (SPEC-001/002/003), captures processes, connections and logons on Windows (SPEC-005, SPEC-017, SPEC-019, SPEC-020), and on Linux tells who enters by SSH and who uses sudo (SPEC-043).

## Current layout

| Path | Purpose |
|---|---|
| [`cg-agent/`](cg-agent/) | First concrete crate. Member of the workspace at the repo root. The agent, for Windows and for Linux. |
| [`cg-setup/`](cg-setup/) | The setup's elevated code (SPEC-024 Amendment 2026-11-09): preflight's inputs, the host's state and the configuration it stages. Member of the workspace. |
| [`crates/`](crates/) | Roadmap placeholders for the forward-looking multi-crate split (cg-agent-core / -windows / -linux / -cli). No code lives there; each `README.md` says what its crate would hold, and cg-agent-linux's why it stays empty. |

The workspace lives at the **repository root** ([`/Cargo.toml`](../Cargo.toml)) so that future Rust projects in this repo can join the same workspace without reorganising paths.

## Build

```sh
cargo build --release -p cg-agent
```

See [`cg-agent/README.md`](cg-agent/README.md) for run instructions, config schema and tests.
