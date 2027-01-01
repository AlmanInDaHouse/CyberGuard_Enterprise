# cg-agent

The CyberGuard endpoint agent crate: a single binary implementing [SPEC-001](../../docs/specs/SPEC-001-agent-heartbeat.md) (heartbeat), [SPEC-002](../../docs/specs/SPEC-002-agent-enrollment.md) (enrollment), [SPEC-003](../../docs/specs/SPEC-003-mtls-signed-envelope.md) (mTLS 1.3 + signed envelope) and, on Windows, process capture ([SPEC-005](../../docs/specs/SPEC-005-agent-process-telemetry-windows-etw.md), [SPEC-017](../../docs/specs/SPEC-017-agent-capture-normal-run-path.md)).

## What it does

- Loads `agent.toml` (`--config <path>`, default `./agent.toml`), enrolls on first run and persists its identity (DPAPI-sealed key on Windows). Enrollment runs over TLS 1.3, trusting the roots of `server.trust_anchor_path` alone: with `[enrollment]`, `server.url` must be `https://` and the trust anchor is required, or the configuration is refused (exit code 2); a server certificate the anchor does not vouch for ends enrollment with exit code 6 (SPEC-023 §Operational §6).
- With `server.trust_anchor_path` set, runs the secure path: TLS 1.3 mutual authentication and Ed25519-signed envelopes to `/v1/agents/heartbeat`.
- On Windows the secure path opens two ETW sessions and delivers process Launch / Terminate events inside the signed envelope, at least once, in batches of up to 1024 events and 3 MiB (SPEC-017, [SPEC-021](../../docs/specs/SPEC-021-agent-process-command-line-and-user.md)). `CGAgent-KernelProcess` gives the events and their path; `CGAgent-KernelTrace` gives a Launch its command line and its user's SID, joined by PID and time within 2 seconds. The secrets of a command line that a closed list of rules knows are replaced before it is serialized, and three markers say whether that was done, whether the line may be cut, and whether it is unknown. A Launch's image path is translated to Win32 form; a Terminate carries the image's base name: ETW reports it cut to 14 characters when it is longer, and the agent restores the whole one when it saw the Launch and the cut name begins that Launch's. A Launch also carries the process's creation time as the kernel records it, `process.cg_kernel_created_time`, by which an order to end the process finds it ([SPEC-037](../../docs/specs/SPEC-037-response-channel.md) §Data contracts §5).
- On Windows the agent must run **elevated**: an unelevated agent exits with code 9 and says so on stderr (SPEC-005 AC-002, ADR-0010). A console on another platform has no capture backend and sends heartbeats only.
- On Linux, `cg-agent --service` is a service of systemd with an account of its own and no capability, and `cg-agent --enroll`, run once as that account with the token on standard input, enrolls the server ([SPEC-043](../../docs/specs/SPEC-043-linux-agent.md)). A release for Linux takes those two, `--version` and `--help`, and nothing else: the run from a console, with `--config`, is a debug build's. Its configuration is `/etc/cyberguard/agent.toml`, of three keys, and its identity is in `/var/lib/cg-agent/identity/`. It tells who enters by SSH and who uses sudo, accepted or refused, from the lines that `journalctl` gives it, which it runs and starts again when it ends. It takes no orders. Its unit and its package are not there yet.
- On the secure path the server's answers may carry orders: isolate the host, release it, end a process. The agent checks each against the command key its administrator pinned, records it, obeys it on a thread of its own and reports how it ended ([SPEC-037](../../docs/specs/SPEC-037-response-channel.md)). A console takes its key and its state file's path from a `[response]` table (`command_key`, `state_path`), for development and tests, and isolates nothing; without the table it has no key and refuses every order. The service refuses the table: the setup gives it its key at a start, `--command-key=<value|none>`, which it writes to `response.json` in its data directory, SYSTEM's alone. On Windows, `cg-agent.exe --release-isolation`, from an elevated terminal, lifts an isolation on the host itself, with no server, service or configuration.
- Without a trust anchor and without `[enrollment]`, the SPEC-001 plain-HTTP heartbeat runs instead (no capture).

## Build

From the repository root:

```sh
cargo build --release -p cg-agent
```

The release binary lives at `target/release/cg-agent.exe` (Windows) or `target/release/cg-agent` (Linux). The one that Linux servers get is static, and [one recipe](../../deploy/linux/) builds it on any machine with Docker. A release build for another system is a compile error: there is no production secure-storage or capture backend there.

## Run

```sh
cargo run -p cg-agent -- --config path/to/agent.toml
```

See [SPEC-001 §Configuration](../../docs/specs/SPEC-001-agent-heartbeat.md#configuration), [SPEC-002](../../docs/specs/SPEC-002-agent-enrollment.md) and [SPEC-003 §Configuration](../../docs/specs/SPEC-003-mtls-signed-envelope.md#configuration) for the `agent.toml` schema and defaults.

## Test

```sh
cargo test --all
```

Integration tests under `tests/` map to the acceptance criteria of each SPEC (`ac_*` SPEC-001, `enroll_ac_*` SPEC-002, `mtls_ac_*` SPEC-003, `process_ac_*` SPEC-005, `capture_ac_*` SPEC-017, `cmdline_ac_*` SPEC-021, `response_ac_*` SPEC-037, `linux_ac_*` SPEC-043). The delivery tests feed synthetic events to a TLS mock and run on every platform. The tests that need real ETW are `#[ignore]`d; on Windows, in an elevated terminal:

```sh
cargo test -p cg-agent -- --ignored --test-threads=1
```

## Lint

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
```

CI runs both, and the tests, on Linux and Windows (`.github/workflows/rust-ci.yml`).

## Layout

| Module | Responsibility |
|---|---|
| `main.rs` | Entry point, CLI parsing, logger init, path selection, exit codes. |
| `lib.rs` | `run` (SPEC-001 plain path) and `run_secure` (secure path with capture). |
| `delivery.rs` | The secure path's batching, retry and shutdown loop (SPEC-017). |
| `response/` | The orders of the server's answers: checks, state, worker, reports, and on Windows the isolation's filters and the end of a process (SPEC-037). |
| `linux/` | The agent on Linux: its service, its enrollment, its configuration, the custody of its files, and the journal's logons (SPEC-043). |
| `service/` | The Windows service: its states and stop, its log, its installed paths, the command key a start is given, the purge (SPEC-024). |
| `etw/` | The two ETW sessions (Windows), dispatch, the join of a command line to its Launch, ring buffer, created-time cache, hygiene. |
| `cges/` | Rendering captured events to the CGES wire shape, and the replacement of secrets in a command line. |
| `paths.rs` | Kernel device path → Win32 path translation. |
| `config.rs` | TOML schema, validation, defaults. |
| `envelope.rs`, `signing.rs`, `canonical.rs` | Heartbeat envelope, signed outer envelope, JCS. |
| `tls.rs`, `transport.rs` | mTLS client and enrollment's TLS configuration; plain-HTTP client with retry. |
| `enrollment.rs`, `identity.rs`, `crypto.rs`, `secure_storage.rs` | Enrollment and identity. |
| `errors.rs`, `startup.rs`, `shutdown.rs` | Error types and exit codes, startup checks, shutdown signal. |
