# Harness

Scenario-based end-to-end harness for CyberGuard.

The harness is the single most important asset in this project after the code itself. Every detection rule has at least one scenario that the harness validates (ADR-0005 §Harness obligation).

## Layout

| Subfolder | Purpose |
|---|---|
| [`scenarios/`](scenarios/) | One subdirectory per scenario (`SCXXX-name/`), each holding a `scenario.json`. |
| [`cmd/cg-harness/`](cmd/cg-harness/) | Placeholder for the Go runner of ADR-0002 Rule 3. Deferred: ADR-0012 §Compliance keeps the Go toolchain out until the event-firehose ADR. |
| [`lab/`](lab/) | Step 7's per-run scripts on the isolated lab (`docs/product/validation-plan.md`, P1.4 to P1.7 and P5), indexed by [`lab/README.md`](lab/README.md): [`h3/`](lab/h3/) the KVM host, [`server/`](lab/server/) S, [`endpoint/`](lab/endpoint/) E2, E3, E4, E5, E6, E8 and E9, [`policy/`](lab/policy/) E7, E10, E11 and E13 and DC's Group Policy objects, [`detection-sim/`](lab/detection-sim/) E14. Before its first action, each script exits with code 2 and one line naming the reason unless the machine carries the lab mark (`C:\cg-lab\lab-host.json` on Windows, `/etc/cg-lab/lab-host.json` on H3) naming the script's role and the machine's computer name (P1.6); the development host carries none. None is part of the product. |

## How scenarios run today

The scenario format is the contract in [`scenarios/README.md`](scenarios/README.md). Every scenario runs in CI through `rules_ac_003` (`services/ingest/test/rules-ac-003-scenarios.test.ts`, SPEC-016 §Data contracts §4): its events are inserted into ClickHouse, one detection cycle runs against the whole of `rules/windows/`, and the alerts must match the scenario's expectation exactly, so a positive scenario also proves that no other rule fires. `rules_ac_003` fails when a rule has no positive scenario, and `ts-ci` runs on changes to `rules/**` and `harness/**`.

A scenario declares whether it expects detection by rule, by ML, or by both (`track`, `expected_detection_source`). Only the rule track exists today.

The blueprint's richer layout (`manifest.yml`, `events.jsonl`, `expected_*.yml`, a report snapshot) is not used; incident, MITRE and report expectations would be future extensions of `scenario.json`.
