# CyberGuard

Self-deployable enterprise SOC/XDR platform.

CyberGuard is composed of two main components:

- **CyberGuard Server** — central platform providing SIEM, SOAR, XDR/EDR, UEBA, forensic engine, SOC dashboard, agent management, secure login with OTP/MFA, RBAC, audit and observability.
- **CyberGuard Agent** — endpoint program that sends telemetry (processes, network, files, users, logs, configuration) and heartbeat to the server through an encrypted channel.

The product promise is to deploy a functional, self-hosted, auditable SOC in under 30 minutes, with real detections from day one and an exportable forensic report at the first incident.

## Status

Active development, past the bootstrap phase. Built and in the tree: the Rust endpoint agent (`agent/`), the TypeScript `ingest` and `api` services (`services/`), the Next.js SOC dashboard (`dashboard/`), the detection engine over processes, connections and logons with suppressions, incident grouping, the event explorer and an incident's timeline (SPEC-032), the SOC overview with ATT&CK coverage, KPIs and a period report (SPEC-033), webhook notification (SPEC-014), the forensic hash-chain and PDF report, email notification, and the response on a host, which a person orders from the dashboard: isolate it, release it, end a process (SPEC-037). See [`docs/adr/`](docs/adr/) for the accepted architecture decisions and [`docs/specs/`](docs/specs/) for the accepted specifications.

### MVP scorecard (Blueprint §18)

| # | Criterion | State |
|---|---|---|
| 3 | OTP login + RBAC (3 roles) | **Delivered** in the api (SPEC-008, its Amendment 2026-10-15: strict input, org scope, account disable, audit). The dashboard supports login/logout, user management and TOTP enrollment through invitations (SPEC-026). |
| 4 | Gmail/SMTP notification | **Delivered** (SPEC-014). |
| 5 | Incident PDF export | **Delivered** (SPEC-013). |
| 1 | 10 detection rules | **Delivered** (SPEC-016, SPEC-030, SPEC-034, SPEC-035, SPEC-040): 69 rules, each with a wired fixture and CI scenarios, over the processes, their command lines, the network connections and the logons a deployed agent captures (SPEC-017, SPEC-021), among them 23 over the command line and correlations over windows of 1 to 30 minutes (failed-logon bursts, password spray, a success after failures, an internal host sweep); alerts can be suppressed with an expiry and rules disabled per org (SPEC-031). |
| 2 | Windows agent: processes / network / logins | **Delivered** — processes (SPEC-005), TCP connections opened (SPEC-019) and logons succeeded and failed (SPEC-020), captured on the agent's normal run path (SPEC-017). |
| 6 | 1 SOAR playbook | **Delivered** (SPEC-022): `pb_high_severity_containment` runs on each new incident of severity High or more from a rule, records the agent's isolation in dry-run and tells the SOC by email and webhook, with a write-once, hash-chained execution record read at `GET /v1/incidents/:id/playbook-executions` (ADR-0021). The isolation itself is a person's order: an admin or an analyst isolates a host, releases it or ends a process from the dashboard, with a fresh code of their authenticator (SPEC-037, [the runbook](docs/operations/response.md)). |
| 7 | Installation docs (< 30 min) | **Pending** — F1's server bundle, release dry run and executable server runbooks have landed (SPEC-023, S44–S48). F2's installer/service contract is Accepted (SPEC-024, S49), including key custody and release version; its implementation started in S50 with the build-time version (install_ac_014); S51 added the executable's version resource and the release's tag check (#139), and chose the packaging tool (WiX v7); S53–S54 landed the instance lock and the Windows service with its rotating log (install_ac_009, 007, 010); S55 the service's custody (install_ac_002/004/005) and S57 the console installation's migration into it (install_ac_013), whose layout is outside the product since S85, the migration's triggers to be refused and its code kept dormant; S58–S75 the setup, the MSI, the wizard, the release's Windows assets and the purge (install_ac_001, 011, 012, 015); S77–S80 the endpoint runbooks; S86 SPEC-024 Amendment 2026-11-20's code with the runbooks' lines; S90–S100 F3 and F4; S102–S105 the custody verb for the setup's hosts, with its runbook and its release asset. Endpoint validation, first-release artifact verification and a timed fresh-host installation remain. [Release tags are frozen](docs/security/release-protection.md) pending the release decision. |

On the server side, criteria **1 / 4** run in a standing stack (detection → incident → notify), driven by the in-process detection driver (ADR-0012 Amendment 2026-06-07), over events read in arrival order (SPEC-018); on the agent side, process, network and logon capture run on the agent's normal secure path (SPEC-017). The latest session handoff, [`docs/handoff-session-129.md`](docs/handoff-session-129.md), is the canonical current state.

The remaining MVP work — phases ordered by technical dependency, plus the owner-STOP decisions gating them — is the work order in [`docs/product/roadmap.md`](docs/product/roadmap.md).

## Layout

| Path | Purpose |
|---|---|
| [`docs/`](docs/) | Specifications (SPEC-XXX), architecture decisions (ADR-NNNN), threat model, runbook. |
| [`schemas/`](schemas/) | CyberGuard Common Event Schema (CGES) and OpenAPI contracts. |
| [`services/`](services/) | Server-side services. Built: `api`, `ingest` and `ai`, the AI analyst's triage (SPEC-038, SPEC-039), which passed its evaluation on 2026-12-31 and is off as installed (TypeScript). Placeholders: `pipeline`, `ml`. Forensic ships inside `services/api` (SPEC-013) and SOAR inside `services/ingest` (SPEC-022); `services/soar/` holds only its README. |
| [`agent/`](agent/) | Rust workspace for the endpoint agent. |
| [`dashboard/`](dashboard/) | Next.js 15 SOC dashboard. |
| [`rules/`](rules/) | Sigma-compatible detection rules and per-rule tests. |
| [`playbooks/`](playbooks/) | SOAR playbooks (YAML) and tests. |
| [`harness/`](harness/) | Scenario-based harness that validates detections, pipelines and reports end-to-end. |
| [`deploy/`](deploy/) | Deployment manifests (docker, helm, terraform). |

## Tooling

The project uses [Task](https://taskfile.dev) as a cross-platform task runner. Install:

- **Windows (winget):** `winget install Task.Task`
- **Windows (scoop):** `scoop install task`
- **macOS / Linux:** see <https://taskfile.dev/installation/>

The top-level lifecycle targets below are still stubs pending the infrastructure SPEC. The working developer stack runs via `task dev:*` (see [`infra/dev/`](infra/dev/)) and per-workspace `cargo` / `pnpm` commands:

| Target | Purpose |
|---|---|
| `task bootstrap` | Initialize a developer environment. |
| `task up` | Bring up local stack via docker compose. |
| `task down` | Tear down local stack. |
| `task test` | Run unit and integration tests across services. |
| `task harness` | Run end-to-end harness scenarios. |
| `task lint` | Lint code, schemas, rules and docs. |
| `task reset-data` | Wipe local data volumes. |

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md).
