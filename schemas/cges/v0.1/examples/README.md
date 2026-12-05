# CGES v0.1 — examples

Validatable example payloads, one or more per category (process, network, auth, file, dns).

Each example must pass `ajv` against its corresponding schema. Examples double as fixtures for the harness.

The examples of the three classes the agent sends — `01_process_start.json`,
`02_process_terminate.json`, `03_process_start_unresolved_parent.json` (1007),
`02_network_connection.json` (4001) and `03_auth_login_success.json` (3002) — carry the
members the agent puts on the wire, in its forms (SPEC-017, SPEC-019 and SPEC-020 §Data
contracts), and besides them only the members `event.json` requires that no wire element
carries: `schema_version`, `ocsf_version`, `cg_ingested_at`, `severity_id`, `cg_agent`,
`cg_org` and, for 1007 and 4001, `category_uid` (debt #58). On the wire today `command_line`
and `subject_user_sid` are empty (ADR-0020), and a Terminate's `parent_pid` is `null`, since
ETW's ProcessStop carries no parent. `services/ingest/test/cges-examples-wire.test.ts` reads
each of them, without those members, with the server's element schema, and fails on a member
the wire lacks or a member the server requires that the example lacks (debt #39); an optional
wire member an example leaves out is not caught.

Populated by SPEC-XXX-cges-v0.1.
