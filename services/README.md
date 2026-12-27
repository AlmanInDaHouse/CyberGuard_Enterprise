# Services

Server-side runtime components, one per subdirectory. A built service has its own build, tests and Dockerfile; the others are placeholders. TypeScript is the server-side default; the event firehose keeps Go, which its ADR confirms or changes ([ADR-0002](../docs/adr/0002-language-per-component.md), Amendment 2026-10-14).

| Service | Language | Purpose |
|---|---|---|
| [`api/`](api/) | TypeScript (Fastify + Zod) | The human-facing API: authentication and RBAC, the read API, and the forensic export and report (the `forensic/` role, SPEC-013). |
| [`ingest/`](ingest/) | TypeScript (Fastify) | The agents' enroll and mTLS heartbeat endpoints, event storage in ClickHouse, the detection driver (the `pipeline/` slice, ADR-0012), incident notification, and SOAR ([ADR-0021](../docs/adr/0021-soar-mvp-playbook-executor.md), [SPEC-022](../docs/specs/SPEC-022-soar-mvp-playbooks.md)). |
| [`ai/`](ai/) | TypeScript | Being built: the AI analyst ([ADR-0024](../docs/adr/0024-ai-analyst-on-hosted-models.md)). The filter and the message, which decide what leaves for a hosted model ([SPEC-038](../docs/specs/SPEC-038-ai-filter-and-message.md)), and the triage ([SPEC-039](../docs/specs/SPEC-039-ai-triage.md)), a reader and a sender in one image. |
| [`pipeline/`](pipeline/) | Go, for the firehose | Not built: the high-throughput event firehose, under its own ADR. The detection slice runs inside `ingest/` (ADR-0012). |
| [`soar/`](soar/) | — | Not built as a service: SOAR runs inside `ingest/` (ADR-0021). |
| [`ml/`](ml/) | Python (FastAPI) | Not built: the detection ML service, the only Python surface in the project. |
| [`forensic/`](forensic/) | — | Not built as a service: the report render runs inside `api/` (SPEC-013). |

Each built service owns its `Dockerfile`, its tests, and its harness scenario contributions.
