# CGES v0.1 — examples

Validatable example payloads, one or more per category (process, network, auth, file, dns).

Each example must pass `ajv` against its corresponding schema. Examples double as fixtures for the harness.

The examples of the three classes the agent sends — `01_process_start.json`,
`02_process_terminate.json`, `03_process_start_unresolved_parent.json`,
`08_process_start_command_line.json` (1007), `02_network_connection.json` (4001) and
`03_auth_login_success.json`, `10_auth_ssh_refused.json` and `11_auth_sudo.json` (3002) — carry
the members an agent puts on the wire, in its forms (SPEC-017, SPEC-019, SPEC-020, SPEC-021 and
SPEC-042 §Data contracts), and besides them only the members `event.json` requires that no wire
element carries: `schema_version`, `ocsf_version`, `cg_ingested_at`, `severity_id`,
`cg_agent`, `cg_org` and, for 1007 and 4001, `category_uid` (debt #58). A Terminate's
`parent_pid` is `null`, since ETW's ProcessStop carries no parent.

`08_process_start_command_line.json` is a Launch as an agent that implements SPEC-021 sends
it: its command line with the secret replaced, its user's SID in `user.uid` and the three
markers. The other three of class 1007 are an older agent's, which the server still takes:
`command_line` and `subject_user_sid` empty, and no marker (SPEC-021 §Data contracts §2).

`10_auth_ssh_refused.json` and `11_auth_sudo.json` are a Linux agent's (SPEC-042 §Data contracts
§4): each has `service`, which no logon of Windows has. The first is the refused try of an account
that does not exist, so its name is withheld; the second is a use of sudo, with the account it turns
into and no address.

`services/ingest/test/cges-examples-wire.test.ts` reads each of the agent's examples, without
the members only `event.json` requires, with the server's element schema, and fails on a
member the wire lacks or a member the server requires that the example lacks (debt #39); an
optional wire member an example leaves out is not caught.

`09_auth_login_name_only.json` is no agent's: an agent sends a logon's `uid` with its name, on
Windows the SID and on Linux the account's number, or `-` when it is not known. It shows that a user with a name alone stays valid, now that `objects/user.json` also takes one
with a `uid` alone (SPEC-021 §Data contracts §5).

Populated by SPEC-XXX-cges-v0.1.
