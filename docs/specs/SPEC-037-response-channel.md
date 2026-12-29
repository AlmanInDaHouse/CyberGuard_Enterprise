# SPEC-037: The response channel — isolate a host, release it, end a process

- **ID:** SPEC-037
- **Title:** The response channel — isolate a host, release it, end a process
- **Status:** Accepted (ratified by Manuel on 2026-12-25, in chat: "Doy si a todo y sigo tus recomendaciones en lo demás", given to the five points put to him, with its Open questions 1 to 3 answered as recommended)
- **Depends on:**
  - ADR-0023, the decision this SPEC implements, with its Amendment 2026-12-25, which corrects it where the code and the measurements of 2026-12-25 differ from it.
  - Manuel's order of 2026-12-18 and of 2026-12-25 ("acepto ese orden"): the response first, and in it isolating a host and ending a process.
  - ADR-0004, ADR-0011 and ADR-0022, by their Amendments 2026-12-25: the protocol's new members, a process's kernel creation time, and the api's and ingest's rights on the orders.
  - The threat model's Amendment 2026-12-25 (SPEC-037).
  - SPEC-024's Amendments 2026-12-25: the agent accepts `PRESHUTDOWN` (debt #207), and the command key's route, the local release and the uninstallation. SPEC-028's Amendment 2026-12-25: the command key at rest.
  - This SPEC amends **by scope**:
    - SPEC-003 and SPEC-004: the signed body gains `command_state` and `command_results`, and the heartbeat's answer `commands` (§Data contracts §2, §3).
    - SPEC-005 and SPEC-017: a Launch carries `process.cg_kernel_created_time` (§Data contracts §5).
    - SPEC-008: a session's fresh code, with a counter of its own (§Operational §2).
    - SPEC-022: the detail of a dry-run `agent.isolate`, which says that no channel exists (§Effect on other documents).
    - SPEC-023: the grants and deploy_ac_004, and the command key's command.
    - SPEC-026: its role table, its agents' item, its audit vocabulary and its pages; and a fresh code in the acts that give someone an account or a role (§Operational §2).
- **Authors:** Manuel (project owner; the decisions of 2026-12-16, 2026-12-18 and 2026-12-25), Claude Code (proposal and implementation)

## Context

1. **The product detects and does not act.** An analyst who sees an attack in the dashboard must reach the host by other means. ADR-0023, ratified on 2026-12-16, decides the channel, who may order and what the agent does. This SPEC fixes what it leaves open: the members and their bounds, the filters, the tables, the routes, the pages and the tests.
2. **What the code is today.** The agent sends every heartbeat and batch through one loop, one POST in flight at a time, and reads nothing from a `2xx` (`agent/cg-agent/src/delivery.rs`). It keeps at most 64 KiB of an answer (`tls::MAX_RESPONSE`), resolves the server's name inside `TcpStream::connect`, and keeps no state on disk but its identity. Ingest reads the agent's row once per request, without a transaction, and answers `{ "status": "ok" }` (`services/ingest/src/routes/heartbeat.ts`).
3. **What was measured on 2026-12-25**, each on processes the measurement started:
   - On a hosted Windows runner (build 26100, probe pull request #259, closed without landing, run 51717940503): of 61 process starts, the `CreateTime` that the start event carries was exactly the creation time `GetProcessTimes` gives in 61. The event's own time, which the agent sends today as `process.created_time`, was 60 to 204 µs later, and equal in none. The event's image was the process's native image name in 61.
   - There too, `lsass.exe` is not marked critical, and an administrator is granted the right to end it, although Windows restarts when it ends. Microsoft Defender's processes refuse that right with error 5.
   - On the development host (build 26300): after a running image is renamed, the Win32 form of `QueryFullProcessImageNameW` gives the new name and the native form the one it started with. A second `TerminateProcess` on an ended process fails with error 5, the code of a refusal.
4. **What Microsoft documents of the Windows Filtering Platform (WFP)**, which decides §Operational §5:
   - a persistent filter is enforced once the Base Filtering Engine (BFE) runs, and a boot-time one from the start of the TCP/IP driver until then; no filter is both;
   - a filter of a provider that names a service is enforced at a boot only while that service starts automatically;
   - a filter's block overrides the permits of the sublayers after its own, and a filter's permit can be overridden by another sublayer's block;
   - a connection already open is checked again at its next packet after a filter is added, and nothing says that it is closed.

## Scope

### In scope

1. The three orders of ADR-0023 §3: `isolate`, `release` and `kill`, each given by a person.
2. The channel: `command_state` and `command_results` in the signed body, `commands` in the answer.
3. The api's command key, its command line, and the agent's pin (with SPEC-024's and SPEC-028's amendments).
4. The orders' table, its triggers and grants, and the agents' new columns.
5. The api's routes, the fresh TOTP code, also asked of the acts that make someone able to order, and the audit vocabulary.
6. The agent: verifying, recording, acting and reporting; the filters; the end of a process; the local release.
7. The dashboard: a host's page, the orders, and the control on a process's start.
8. The tests, where each runs, and the experiment on a real machine.

### Out of scope

Each item has its destination in brackets.

- A playbook that proposes an isolation (ADR-0023 §4, *A playbook*): the per-playbook state, the proposal and its confirmation [the next SPEC of this phase, with ADR-0021's amendment; until it lands the loader refuses a live `agent.isolate`, as today].
- Replacing the pinned key over the channel [*Open questions* 2].
- An isolation that allows more than the server, and ending a process by its command line or with its children [ADR-0023 *Out of scope*; *Open questions* 6].
- Notifying an order or a local release by email or webhook [*Open questions* 5].
- Agents on Linux and macOS [their platform's ADR].

## Data contracts

### 1. The command

A command is a JSON object with exactly these members, and no other:

| Member | Type | Rule |
|---|---|---|
| `command_version` | string | `"1"`. |
| `command_id` | string | A UUIDv7 in canonical lowercase form, generated by the api. |
| `org_id` | string | The order's org. |
| `agent_id` | string | The agent it is for, in canonical lowercase form. |
| `sequence` | integer | 1 to 2^53 − 1. Per agent, above every earlier order's and above the last one the agent reported (§Operational §2). |
| `action` | string | `isolate`, `release` or `kill`. |
| `params` | object | `{}` for `isolate` and `release`. For `kill`, exactly `pid` (integer, 0 to 4294967295), `created_time` (string: the process's kernel creation time in Unix nanoseconds, decimal, §5) and `image_path` (string: the Launch's `image_file_name`). |
| `issued_at`, `expires_at` | string | `YYYY-MM-DDTHH:MM:SS.sssZ`, the api's clock; `expires_at` is 15 minutes after `issued_at`. |
| `key_id` | string | `sha256:` and the 64 lowercase hexadecimal digits of the SHA-256 of the key's 32 raw public bytes, the form of the forensic key's fingerprint. |
| `signature` | string | Ed25519 by the command key, unpadded base64url, over the JCS form (RFC 8785) of the object without `signature`. |

A command's JSON is at most 40 KiB in UTF-8. The command key signs commands and, at the api's start, the fixed text of its key check (SPEC-028), which is not JSON; it signs nothing else.

### 2. What the agent sends

The signed inner body gains two members. An agent that has the channel sends `command_state` in every body, and `command_results` only when it has one to report.

**`command_state`**, an object:

| Member | Type | Meaning |
|---|---|---|
| `key_id` | string or null | The pinned key's id; `null` with no pin, and then the agent refuses every command. |
| `last_sequence` | integer | The last sequence accepted; 0 for none. |
| `isolation` | string | `none`; `isolated`; `partial`, when some of the agent's filters are there and some are not; `released_locally`, when the last isolation ended without an order; `undone`, when the agent lifted it because no answer came (§Operational §6); `unknown`, when the filters cannot be read. |
| `isolation_since` | string or null | When the host came to that state, by the agent's clock; `null` for `none` and `unknown`. |

**`command_results`**, an array of 1 to 16 objects, the earliest first and the rest in the next body, each with `command_id`, `outcome`, `detail` (string or null), `step` (string or null) and `at` (the agent's clock, in §1's form):

| `outcome` | Of | Means |
|---|---|---|
| `done` | all | The act was completed. |
| `already` | `isolate`, `release` | The host was already so; nothing changed. |
| `not_found` | `kill` | No running process has the pid, the creation time and the image. |
| `protected` | `kill` | The process is one the agent does not end (§Operational §8). |
| `denied` | `kill` | Windows refused. |
| `failed` | all | The act could not be completed. `detail` says why: `no_address`, `filtering_platform`, `server_unreachable`, `still_ending`, `state_not_written`, `not_installed` or `windows_error`. |
| `interrupted` | all | The agent stopped between accepting the order and completing it. |
| `refused` | all | A check of §Operational §4 failed; `step` names it: `signature`, `agent`, `time`, `replay` or `form`. |

`detail` and `step` hold those words alone: no path, name, address or text of an error. A refused command whose `command_id` is not a canonical UUID is logged and not reported.

### 3. What the server answers

An answer to `POST /v1/agents/heartbeat` whose request passed every check of its agent (the row, the revocation, the certificate, the time, the nonce and the signature) may carry `commands`, whatever its status: a `2xx`, and also the `500` or `503` of a store that failed. Commands are signed, so the status adds no trust, and an order reaches its host while ClickHouse is down.

- `commands` holds the agent's orders with no outcome and not expired, in ascending `sequence`: at most 8, and at most 48 KiB of JSON together. It is absent when there is none.
- It is absent for a body without `command_state`, for one whose `status` is `going_offline`, and in every other answer: a refusal of the agent, and the renewal's.
- An older agent ignores the member. An older server drops the two members of §2, whose signature still verifies, and answers no command.

### 4. Ingest's migration

One migration, with the next free number when it lands, run as `cg_ingest_owner` and idempotent, as SPEC-031 §Data contracts §1 writes its own.

**`response_orders`**, in ingest's schema:

| Column | Type | Meaning |
|---|---|---|
| `command_id` | `uuid PRIMARY KEY` | The order's id. |
| `org_id` | `text NOT NULL` | Its org. |
| `agent_id` | `uuid NOT NULL REFERENCES agents (agent_id)` | Its agent. |
| `sequence` | `bigint NOT NULL`, `UNIQUE (agent_id, sequence)` | Its sequence. |
| `action` | `text NOT NULL`, one of the three | What it orders. |
| `event_id` | `uuid` | For `kill`, the Launch it was ordered from; `NULL` otherwise, by a `CHECK`. |
| `command` | `jsonb NOT NULL` | The signed command of §1, whole. |
| `reason` | `text NOT NULL`, 1 to 500 characters | Why it was ordered. |
| `ordered_by` | `uuid NOT NULL` | The user who ordered it. |
| `issued_at`, `expires_at` | `timestamptz NOT NULL` | The command's. |
| `created_at`, `created_by_role` | `timestamptz`, `text`, `NOT NULL` | The database's time of the insert, and `session_user`. |
| `first_sent_at` | `timestamptz` | The database's time when an answer first carried it. |
| `outcome`, `outcome_detail`, `outcome_step` | `text` | The agent's report, in §2's words, held by `CHECK`s. |
| `outcome_at` | `timestamptz` | The report's `at`. |
| `recorded_at` | `timestamptz` | The database's time when the report was recorded. |

- **The row is what was signed.** The guard below refuses an insert whose `command` differs from the row in its `command_id`, `org_id`, `agent_id`, `sequence`, `action`, `issued_at` or `expires_at`, and one that expires more than 15 minutes after its issue. The pid and the image shown for a kill are those of the signed `params`; `event_id` is only the link to the event. Ingest sends the `command` of a row and nothing else. An order with no row could reach an agent only if whoever controls the api also controls ingest, or poses as it with the CA's key.
- **`response_orders_guard`**, `BEFORE INSERT OR UPDATE`, its function owned by `cg_ingest_owner`, on the model of `alert_suppressions_guard`:
  - on an insert, it sets `created_at` and `created_by_role`, leaves the report and `first_sent_at` empty, and refuses (`P0001`) an `issued_at` more than one minute from `now()`;
  - on an update, it refuses any change but two: `first_sent_at` from `NULL` to `now()`, and the report's columns, together, from `NULL` to a value, with `recorded_at` set to `now()`.
- **`response_orders_no_delete`** and **`response_orders_no_truncate`** refuse a deletion and a truncation, as `triage_history`'s triggers do. This table is the owner's history that ADR-0023 §4 asks for: no role that runs the services can change or remove what was ordered or its first report (Decision record 6).
- An index on `(agent_id, sequence) WHERE outcome IS NULL`, ingest's read; one on `(org_id, created_at, command_id)`, the list's.

**`agents`** gains, all `NULL` until an agent with the channel reports: `command_key_id text`, `command_sequence bigint`, `isolation text` (§2's six values, by a `CHECK`), `isolation_since timestamptz`, `command_state_at timestamptz`, the database's time when ingest last recorded a change of those four, and `command_signature_refused_at timestamptz`.

**The grants:**

| Table | `cg_api` | `cg_ingest` |
|---|---|---|
| `response_orders` | `SELECT`, through `cg_incident_reader`; `INSERT` of the columns from `command_id` to `expires_at` | `SELECT`; `UPDATE (first_sent_at, outcome, outcome_detail, outcome_step, outcome_at)` |
| `agents`, the six columns | `SELECT` | `UPDATE` |

Ingest cannot insert an order, and the api cannot write a report. No role gets `DELETE`.

### 5. The process's kernel creation time

A Launch (class 1007, activity 1) gains the optional member `process.cg_kernel_created_time`: the `CreateTime` of the event's payload in Unix nanoseconds, decimal, as a string (ADR-0011's Amendment 2026-12-25). It is absent when the payload has none. `process.created_time` and `process.uid` do not change.

- `schemas/cges/v0.1/objects/process.json` and ingest's schema admit it as optional, in `created_time`'s form.
- ClickHouse's `cges_events` gains `process_kernel_created_time Nullable(DateTime64(9, 'UTC'))`, by an `ALTER ... ADD COLUMN IF NOT EXISTS`.
- No route answers it: the api reads it to sign a kill. The drill, the export and the sealed form (SPEC-010, SPEC-012) are unchanged.

### 6. The api's schema

**`command_key`**, one row, on the model of `forensic_key`: `id` (always 1), `private_key bytea`, sealed, `public_key bytea`, 32 raw bytes, and `created_at`. `cg_api` has `SELECT` and `INSERT` on it. No other role has a right on it, so ingest cannot read it.

`node dist/cli/command-key.js`, in the api's image, prints the public key in unpadded base64url, 43 characters, and on a second line its id, as `forensic-key.js` does. It needs `API_PG_URL` alone and prints nothing private.

### 7. The routes

Each follows SPEC-026 §Data contracts §3's order of checks and sets `Cache-Control: no-store`. Every one is an admin's or an analyst's; a viewer gets `403`.

| Route | Body or query | Answer |
|---|---|---|
| `POST /v1/response/isolate` | `{ agent_ids, reason, totp_code }`: 1 to 100 distinct ids | `200 { items }`, one per id in the request's order: `{ agent_id, order, refused }`, `order` an order object or `null`, `refused` a code or `null` |
| `POST /v1/response/release` | The same | The same |
| `POST /v1/response/kill` | `{ event_id, reason, totp_code }` | `201` with the order object; `404` for an event the org does not have; `409` with a code |
| `GET /v1/response/orders` | `agent_id`, `action`, `state`, `limit`, `cursor`; newest first | `{ items, next_cursor }` |
| `GET /v1/response/orders/:id` | | The order object, or `404` |

- **Every order** can also answer `403 totp_rejected` and `429 rate_limited` (§Operational §2), and `503`.
- **The codes of `refused` and of `409`**, for the agent: `unknown_agent` (`404` for a kill), `agent_revoked`, `no_channel` (it never sent `command_state`), `no_key` (no pin), `other_key` (it pinned another key than the api's) and `too_many_pending` (16 orders with no outcome and not expired).
- **The `409` codes of a kill**, for its event: `not_a_launch`, `no_kernel_time` (an agent older than this SPEC sent it), `no_win32_path` (an image in device form) and `path_too_long` (the command would pass 40 KiB).
- **An order object:** `command_id`, `agent_id`, `hostname`, `action`, `target` (for a kill `{ event_id, pid, image_path }`, else `null`), `reason`, `ordered_by_email`, `issued_at`, `expires_at`, `first_sent_at`, `outcome`, `outcome_detail`, `outcome_step`, `outcome_at`, `recorded_at` and `state`.
- **`state`** is the outcome when there is one; else `expired` once `expires_at` has passed by the database's clock; else `sent` once an answer carried it; else `pending`. `expired` is read, not stored: an agent that acted in time and lost its connection reports later, and that report is then the order's one outcome.
- **An agent's item** (`GET /v1/agents`, `GET /v1/agents/:id`) gains `response`: `{ status, isolation, isolation_since, state_changed_at, signature_refused_at }`, `state_changed_at` being `command_state_at`, and `status` one of `ready`, `no_channel`, `no_key` and `other_key`.

### 8. The audit vocabulary

| Action | Written by | `target_id` | `detail` |
|---|---|---|---|
| `response.isolate`, `response.release` | one per order | the agent | `{ command_id }` |
| `response.kill` | its order | the agent | `{ command_id, event_id }` |
| the same three, `outcome` `denied` | a refused code | none | none |

No row holds a reason, a path or a pid; the order's row does.

## Operational

### 1. The constants

| Constant | Value |
|---|---|
| An order's life | 15 minutes |
| Commands per answer; orders pending per agent; hosts per submission | 8; 16; 100 |
| How far ahead of the agent's clock `issued_at` may be | 5 minutes (ADR-0004) |
| How long a new isolation waits for its first answer | 5 minutes |
| How long a kill waits for the process to end | 5 seconds |
| Wrong codes per user | 5 in 15 minutes |

None is a setting. No environment variable, port or dependency is added to the server.

### 2. Ordering

- **The code.** After the role, the CSRF token and the body, the api checks `totp_code` against the session's user, in one function that the password change's check also uses (`services/api/src/auth/service.ts`). It reserves a slot on a counter of its own, `rl:order:<user>`; a wrong code, one already used and a secret that does not open answer `403 totp_rejected`, keep the slot and write the denied audit row. An accepted code is used up by SPEC-008's rule and gives the slot back. It is `403`, not `401`, because the session stands.
- **The acts that let someone order ask for a code too.** Without this a stolen admin's session could make an analyst, complete the invitation with an authenticator of its own, and order. So `POST /v1/users`, `/v1/users/:id/invitation`, `/v1/users/:id/reset` and `/v1/users/:id/role`, and `/v1/users/:id/status` when it enables a user, take `totp_code`, checked by the same function on the same counter, with the same answers; a refused code writes the act's own action (`user.create`, `invitation.issue`, `user.reset`, the role's or `user.enable`) with `outcome` `denied` (*Open questions* 3). A change of role always asks, whatever the two roles. Disabling a user and withdrawing an invitation ask for none.
- **One code, one submission.** A submission on several hosts makes one order per host, each in its own transaction, so that a host that cannot be ordered does not stop the others.
- **An order's transaction:**
  1. It reads the agent's row, by the session's org, and refuses as §Data contracts §7 says. It never refuses an agent for being silent: the order waits its 15 minutes, and the dashboard says when the host was last seen.
  2. The sequence is one more than the greater of the agent's highest order and its `command_sequence`, so that a database restored from a backup does not go below the agent's mark; one made after a restore and before the agent's next request can still be refused as `replay`, and is ordered again. Two orders at once collide on `UNIQUE (agent_id, sequence)`: the second is tried again, three times in all, then `503`. The sequences of an agent therefore commit in order.
  3. It signs the command, inserts the row and writes the audit row. A failure of any leaves none.
- **A kill's event.** The api reads the event from ClickHouse by the session's org and the id, as the drill reads its events, and takes from it the agent, the pid, the kernel creation time and the image. The request names an event and never a pid or a path, so nobody orders the end of a process by typing one. The event is what ingest stored: a compromised ingest can store one that never happened (the threat model's R20).

### 3. Relaying

`services/ingest/src/routes/heartbeat.ts`, once the request's agent is authenticated and before any insert, for a body with `command_state`:

1. **The reports and the state first.** The agent's five state columns are written when a value differs from the row's, here and not with the row's later statement, which a ClickHouse that is down never reaches. Each result is written to the order of that `command_id` and of the request's agent, if it has no outcome. One already recorded is ignored. An element that does not have §Data contracts §2's form, or an id that is not an order of this agent's, is logged at `warn` with the agent's id and dropped, so that no report can hold the agent's events back. A `refused` whose step is `signature` counts whatever its id, since a forged order has no row: it sets the agent's `command_signature_refused_at` and logs `command_signature_refused` at `error`. A failure of these writes answers `503` before anything is inserted: a `2xx` always means that the reports it answered are recorded.
2. **Then the orders**, by §Data contracts §3's rule, `first_sent_at` set on those not sent before. A failure of this read is logged, and the request goes on without `commands`.

The cost is one indexed read per request of an agent with the channel, writes only when something changed, and nothing for an older one.

### 4. Accepting a command

The agent reads `commands` from any answer to its heartbeat route and hands them to a worker of its own, so that no act holds the delivery loop: heartbeats and batches go on while it works. It takes at most 8 commands of an answer, one at a time, in the order given, and does not queue twice one that waits. After its stop begins it takes none. For each, it checks in this order, and the first failure is a `refused` with that step:

1. `signature`: `key_id` is the pin's and the signature verifies under the pinned key, with `ed25519-dalek`'s strict verification, over the object as received. With no pin, every command fails here.
2. `agent`: `agent_id` is its own.
3. `time`: `issued_at` is no more than 5 minutes ahead of its clock, `expires_at` is at most 15 minutes after it, and has not passed.
4. `replay`: `sequence` is above the last one accepted.
5. `form`: the object has exactly §Data contracts §1's members and types.

The server sends an order until it knows its outcome, so a command that passes 1 and 2 and whose id the agent already accepted is ignored, not refused: its report is sent or on its way (ADR-0023's Amendment 2026-12-25, item 7).

After the five checks the agent writes the id, the sequence and the expiry to its state file (§7), and only then acts. When the file cannot be written it does nothing and reports `failed`, `state_not_written`. A report makes the next POST due at once. The agent keeps each report in the file until a `2xx` answers a body that carried it, and an accepted id until 5 minutes after its expiry, when `time` refuses it. Refusals are kept in memory alone, the last 16. A refusal for the signature is also an `error` line of the agent's log, which no server can hide.

At its start, an accepted order with no outcome is reported `interrupted` and never repeated.

### 5. Isolating

The agent writes the isolation in its state file as planned; then, in one WFP transaction, it adds what follows; then it marks the isolation applied. A transaction that fails takes the plan out of the file. At a start, a plan is marked applied when the filters are there, and taken out when they are not. The transaction adds the agent's provider, its sublayer, of the highest weight, and these filters, in which every permit weighs more than every block, all with fixed keys of the product's:

| Set | Layers | Rule |
|---|---|---|
| Block | connect and receive-accept, IPv4 and IPv6 (`FWPM_LAYER_ALE_AUTH_CONNECT`, `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT`) | everything |
| Block | forwarding, IPv4 and IPv6 (`FWPM_LAYER_IPFORWARD`) | everything, to cut a virtual machine or a container that reaches the network through the host's own routing; Microsoft does not say that it does, and E15 reads it |
| Permit | connect and receive-accept | loopback |
| Permit | the same | the agent's executable, TCP, to each address of the server and its port |
| Permit | the same | UDP and TCP to port 53 of each resolver the host has at that moment, only when the server is given by name |
| Permit | the same | DHCP: UDP 68 to 67, and 546 to 547 |
| Permit | the same, IPv6 | ICMPv6 types 133 to 136, without which no IPv6 address is reached |

- **It only narrows.** The permits are ordinary ones, which the host's own firewall can still block, so an isolation opens nothing that was closed.
- **Both layers, both directions.** Windows checks an open connection again at the layer where it was opened, whichever way the packet goes, so each permit is at both.
- **Open connections** pass no more traffic. They are not closed: Windows drops their packets and each end times out.
- **The server** is the heartbeat target's host and port (`server.heartbeat_url`, which the service requires). Its addresses are those its name resolves to then, with the one of the agent's last connection; none is `failed`, `no_address`, and nothing changes.
- **Persistent and at boot.** The filters are persistent. A second set, marked boot-time, holds the blocks and the permits of loopback, DHCP and ICMPv6, and covers the start of Windows until the filtering engine runs.
- **The provider names the agent's service.** Windows then enforces the filters at each boot whether or not the agent starts, while the service exists and starts automatically. Once the service is removed, by any route, the next boot no longer enforces the persistent ones, so no host stays isolated by a product that is gone; the boot-time ones may still hold for the seconds before the engine runs. An agent installed again finds what is left, reports it, and a release removes it.
- A transaction that fails is aborted and leaves nothing: `failed`, `filtering_platform`, with Windows' code in the agent's log alone.
- An `isolate` on an `isolated` host is `already`. On a `partial` one it removes what is left and adds the whole set.

**Following the server.** While isolated, the agent resolves the server's name itself before it opens a connection. When the addresses are others, it replaces the permits of the server, in one transaction, with the new ones and the last address that answered over verified TLS. When the name does not resolve it connects to the addresses it recorded. So neither a resolver that stops answering nor one that lies cuts the agent from a server that has not moved.

### 6. The first answer

Before it isolates, the agent closes the connection it keeps, so that the next request opens one under the filters. When no request sent over such a connection is answered within 5 minutes of the isolation, whatever the answer's status, the agent removes the filters and reports the state `undone`, and `failed` with `server_unreachable` in place of a `done` that no `2xx` acknowledged. If the server had recorded that `done` and only its answer was lost, the order keeps it: the host's state, not the order's outcome, says whether it is isolated. A restart of the agent or of the host starts the 5 minutes again. Once one request is answered the isolation is confirmed, and from then on the agent lifts it only by an order, however long the server is silent; on the host, an administrator can (§9, an uninstallation, or the service disabled and Windows restarted).

This is for a host whose path to the server the isolation itself cuts: a laptop that reaches it through a VPN client, whose tunnel is another program's traffic, is the usual case. Without it such a host stays cut until someone goes to it (*Open questions* 1).

### 7. The state file

`response.json` in the agent's data root: owner SYSTEM and a protected access list for SYSTEM alone, written as the agent rewrites `agent.toml` (a new temporary with its final security, flushed, then renamed over). It holds the pinned key, the last sequence and the accepted orders with their reports, the key's id they belong to, and the isolation: its order, whether it is planned, applied or confirmed, and since when, the server's addresses and the resolvers. With the pin removed the agent reports `key_id` `null` and the last sequence it holds.

- A file that is missing, or that cannot be read or parsed, is replaced by one that keeps the pin when it can be read, and otherwise has none. The sequence then starts at 0: within the 15 minutes of their life, orders the agent had already obeyed could be replayed by whoever can answer it. Only SYSTEM or an administrator can cause that.
- A file whose owner, access list or link count is not that is not read: an `error` line says so, and the agent has no pin.
- **From a console**, which is for development and tests, the agent takes its key and its state file's path from a `[response]` table of its own configuration, which the service refuses (code 2). That file is a development file, with the access its directory gives it and no check of its owner. It obeys `kill` alone: an `isolate` or a `release` is `failed`, `not_installed`, so that no run on a developer's machine cuts its network.
- **The filters decide, not the file.** At its start and before each POST the agent reads which of its filters exist. When there are none and the file has an isolation marked applied or confirmed, someone removed them: the state is `released_locally`, and the agent does not put them back. An isolation only planned says nothing of the state.

### 8. Ending a process

In this order, on one handle, whose existence keeps the pid from being reused:

1. pid 0, pid 4 and the agent's own are `protected`.
2. The process is opened with the rights to end it, to read its times and image and to wait on it. No such pid is `not_found`. A refusal is opened again to read alone, to tell the cases below apart.
3. A process that has ended, whose creation time is not exactly `created_time`, or whose image is not `image_path`, is `not_found`. The image is the native name Windows keeps from the process's start, translated as a Launch's is and compared without regard to ASCII case. The Win32 form follows a rename, with which an attacker's program would escape.
4. A process Windows marks critical, whose end stops the host, is `protected`, and so is `lsass.exe` in the system directory, whose end makes Windows restart.
5. A process whose opening was refused is `denied`. LocalSystem holds the debug privilege enabled, so an access list of the process's own refuses nothing; a protected process, an antivirus among them, does.
6. The agent ends it and waits up to 5 seconds: `done`, or `failed` with `still_ending`.

It ends that process alone. Its children go on, and a service's process may be started again by Windows; the form says so. The agent enables no privilege and starts no process.

### 9. The local release

`cg-agent.exe --release-isolation`, run by an elevated administrator, removes every filter, the sublayer and the provider of the product, the boot-time and disabled ones included, in one transaction. It needs no configuration, server or service, and does not take the instance lock. It exits 0 when nothing of the product's is left, 9 without elevation and 16 when Windows refuses (SPEC-024's second Amendment 2026-12-25). The service sees it at its next POST (§7) and reports `released_locally`.

### 10. The dashboard

The forms follow SPEC-026 §Operational §9: a handler under `/api/`, the same-origin check and the CSRF token. An order's form has a reason, the authenticator's code (the field the password form has), and what will happen, in plain words.

- **`/agents`**, for an admin or an analyst: each host shows *Isolated*, *Partly isolated*, *Released on the host* or *Isolation undone*, in words and not by colour alone, and whether it can take orders. The rows can be selected, and *Isolate* and *Release* act on the selection.
- **`/agents/[id]`**, new: the host's facts, its state, its two orders and its history of orders. It warns when a command with a bad signature reached the agent.
- **The form of an isolation** says that the host keeps only its connection to CyberGuard, that open work on the network is lost, that a server others depend on stops serving them, that the product does not know what the host is for, and how it is lifted on the host. When the host was last seen more than 2 minutes ago it says that the order expires in 15 minutes.
- **An incident's page** shows, to an admin or an analyst, its host's state and a link to the host's page, from `GET /v1/agents/:id`. A viewer, who does not read the agents, sees neither.
- **The user pages' forms** of §2's five acts have the code's field.
- **A process's start**, in an incident's events and timeline and in the explorer, has *End process* for an admin or an analyst, with its image, pid and host in the form.
- **`/response`**, for an admin or an analyst: the org's orders, newest first, with their filters.

### 11. Data about people

An order's row keeps its reason, who ordered it and, for a kill, an image path, which can hold a person's name. Postgres keeps them without a period, as R19's records. The agent's file keeps no name but the image of a kill not yet reported. The agent logs an order's id, action, outcome and step, and never the path.

## Security considerations

The threat model's Amendment 2026-12-25 (SPEC-037) states the threats, what stops each and what is accepted. In short:

- **Who can act on a host:** whoever holds the api's command key; or an admin's or analyst's session with a fresh code, which the acts that would make another such user need too. Neither ingest nor the CA's key can.
- **What they can do:** cut a host from the network, or end any process Windows does not protect. Nothing received is run.
- **What a compromised ingest can do:** withhold an order, and lie about it. The reports and the state pass through ingest, so it can show a host as isolated that is not, and hide the warning of a forged order, which the agent's own log keeps.
- **Off by default.** An endpoint takes orders only once its administrator gives it the server's key at the setup.

## Non-functional requirements

- **NFR-037-001 (latency).** With the server up and no POST being retried, an order is obeyed within one heartbeat interval, 30 s by default, and its outcome recorded within 10 s of the act.
- **NFR-037-002 (the loop).** No act delays a heartbeat or a batch.
- **NFR-037-003 (the server).** One indexed read per request more while nothing changes, measured in the implementation with 1,000 agents.

## Acceptance criteria

Where each runs: **[L]** `cargo test --all` or the workspace's vitest, locally and in CI; **[E]** real ETW, `#[ignore]`d, in rust-ci's Windows job and the elevated gate; **[R]** a disposable hosted runner alone, behind a test-only feature `response-tests` and the guard of the SCM tests, never on the development host and never in the elevated gate; **[M]** the experiment E15 on a real machine. A test marked [R] bounds itself: a second process removes the filters 60 seconds after the first is added, whatever the test does. It is seen failing on a probe pull request closed without landing, as CLAUDE.md's compensating control 1 asks of the package's tests and, since this SPEC, of these. A test of Windows' own functions runs in the Windows jobs and on Windows alone.

The agent, `agent/cg-agent/tests/`:

- **response_ac_001 (a command's checks) [L].** A command signed by the api's own code, held as a known answer, with an image outside ASCII, is accepted. Each step of §Operational §4 refuses its case, names itself and acts on nothing: any byte changed, another key, no pin, another agent's id, 5 minutes and 1 second ahead, expired by 1 ms, an expiry 15 minutes and 1 ms after the issue, a sequence equal to the last, an unknown member, an unknown action, a kill without a param. A ninth command of an answer is left.
- **response_ac_002 (at most once) [L].** The file holds the order before the act begins. With a write that fails, no act and `state_not_written`. With a stop injected between the write and the act, the next start reports `interrupted` and does not act. An order received again after it was accepted is neither acted on nor reported again.
- **response_ac_003 (the reports) [L].** Against the test server: a report is in every body until a `2xx`, and in none after; it makes a POST due at once; `commands` in a `503` and in a `500` are obeyed; those that answer the final request are not; `command_state` is in every body.
- **response_ac_004 (the loop) [L].** While an act takes 10 s, the heartbeats and batches leave on time, a stop ends within its deadline, and an order received again while it waits is done once.
- **response_ac_005 (the set of filters) [L].** For a server by name, by IPv4 and by IPv6 address, the set built is exactly §Operational §5's: no DNS permit without a name, each permit at both layers, the boot-time set without the server.
- **response_ac_006 (an isolated host) [R].** Before: another process holds an open TCP connection to an outside host. After an isolation whose server is an outside host and whose executable is the test's: that connection passes no more bytes either way; another process opens no TCP connection and gets no answer over UDP or ICMP; the test's executable reaches the server's port and no other port or host; loopback works. After a release, all of it works and no filter, sublayer or provider of the product's is left. A transaction made to fail half-way leaves none.
- **response_ac_007 (the first answer) [L], [R].** With no answer in the bound, which the test shortens, the filters are removed and `undone` and `server_unreachable` reported; with one answer of any status, a later silence lifts nothing; an answer over the connection opened before does not count; a stop, or a failure, between the plan and the filters leaves the state `none`, never `released_locally`, and a stop between the filters and the mark leaves it `isolated`.
- **response_ac_008 (the server's addresses) [L].** With a resolver of the test's: new addresses replace the permits and keep the last confirmed one; a failure to resolve connects to the recorded ones.
- **response_ac_009 (the local release) [R].** The verb removes everything and exits 0, again with nothing to remove, with the service stopped, and with one filter deleted by hand before; the agent then reports `released_locally` and puts nothing back.
- **response_ac_010 (ending a process) [L], on Windows.** On processes the test starts: `done`, and its child goes on; `not_found` for a creation time 100 ns off, another image, and a process already ended; `done` for one whose file was renamed after it started; `protected` for pid 0, 4 and the agent's own. The decision for a critical process, `lsass.exe` and a refusal is asserted on the function that takes it, which ends nothing.
- **response_ac_011 (from the event to the end) [E].** For a process the test starts, the Launch the agent captures carries the creation time `GetProcessTimes` gives, and a kill made from that Launch's three values ends it.
- **response_ac_012 (the whole path) [E].** In the elevated gate: the real agent from a console with its `[response]` table, ingest and Postgres, and a kill signed by the api's code for a process the gate starts: the process ends, and the order's row reads `done`. An `isolate` sent to the same agent is `failed`, `not_installed`, and the host has no filter of the product's.

Ingest, `services/ingest/test/`:

- **responseingest_ac_001 (relaying) [L].** An answer carries the agent's own orders, unexpired and without outcome, in sequence, within both bounds; it does in a `200`, and in the `503` and the `500` of ClickHouse's failures; not for a body without `command_state`, one going offline, a revoked agent, or a renewal. `first_sent_at` is set once.
- **responseingest_ac_002 (the reports) [L].** A report is recorded once; a second and another agent's change nothing; an unknown id is logged; an element of another form is dropped and the request goes on; when Postgres cannot be written the answer is `503` and ClickHouse holds no row of the request.
- **responseingest_ac_003 (the state) [L].** The columns follow the body, with ClickHouse down too, and are written only when a value changes; a refusal for the signature sets its time, with an id no order has too.
- **responseingest_ac_004 (the table) [L].** The database refuses: a row that differs from its command in any of the seven members; an expiry past 15 minutes; an insert with an outcome; a second outcome; a change of any other column; a deletion; a truncation. The migration run twice changes nothing.
- **responseingest_ac_005 (the kernel creation time) [L].** It is stored to the nanosecond; a Launch without it stores `NULL`.

The api, `services/api/test/`:

- **responseapi_ac_001 (the roles; blocks CI) [L].** Each route, for each role, as §Data contracts §7 says.
- **responseapi_ac_002 (the code) [L].** A wrong code and a used one answer `403 totp_rejected`, make no order and write the denied row; the sixth in 15 minutes answers `429`; the session stands. Each of §Operational §2's five acts on users does the same, and disabling a user or withdrawing an invitation needs no code.
- **responseapi_ac_003 (several hosts) [L].** Of five hosts, one ready, one revoked, one without the channel, one without a key and one of another org: one order and four codes. Two orders at once for one host take two sequences. A sequence is above the agent's reported one after a restore.
- **responseapi_ac_004 (a kill) [L].** The command holds the event's pid, kernel creation time and image; each `409` code has its case; another org's event is `404`.
- **responseapi_ac_005 (the signature and the record) [L].** The command verifies under the key `command-key.js` prints. When the audit row cannot be written there is no order.
- **responseapi_ac_006 (the reads) [L].** The states follow §Data contracts §7, a report after the expiry included; the list filters and pages.
- **responseapi_ac_007 (the key) [L].** The key is sealed at rest and loaded at a second start; one that does not open or does not match stops the start (SPEC-028).
- **deploy_ac_004, its rows for this SPEC [L].** Each grant of §Data contracts §4 and §6 is allowed and everything beyond it refused, ingest's insert of an order and its read of `command_key` among them.

The dashboard, `dashboard/test/`:

- **responsedash_ac_001 (the hosts) [L].** The states and the orders show for an admin and an analyst; a viewer reaches neither page.
- **responsedash_ac_002 (the forms) [L].** Each has its reason, code and warnings; a selection of three hosts sends three ids; each refusal is shown by its host. The forms of the five acts on users have the code's field, and show a refused one.
- **responsedash_ac_003 (a process) [L].** *End process* is on a start's row alone, for an admin or an analyst.
- **responsedash_ac_004 (the handlers) [L].** As dash_ac_009 asks.

**E15, on a real machine [M]**, run by Manuel on PE with a script of the lab's kit. PE's rule against experiments that break an endpoint admits it, since the local release and a reinstallation undo it:

1. Isolated from the dashboard: another machine and a program on PE lose it both ways, the agent goes on reporting, and a kill still works.
2. Restarted while isolated: isolated before anyone signs in, with another machine sending to it during the start to read what the boot lets through; with the agent stopped, still isolated.
3. Released from the dashboard, and on the host with the service stopped.
4. Through a VPN: the isolation is undone after 5 minutes, and says so.
5. Uninstalled while isolated: the network is back. Removed with `msiexec` while isolated: back after a restart.
6. With a virtual machine or WSL, where PE has one: what it still reaches.

An [R] criterion whose runner does not survive the isolation moves to E15 by an amendment of this SPEC. The first probe pull request reads it.

## Test scenarios

- **SC-037-001, a program encrypts files.** An alert names the process. The analyst ends it from the incident's timeline and isolates the host; both outcomes show within a minute. response_ac_010, response_ac_012, E15.
- **SC-037-002, several hosts at once.** The analyst selects 20 hosts, writes one reason and one code, and sees which took the order. responseapi_ac_003, responsedash_ac_002.
- **SC-037-003, a false alarm.** The analyst releases the host. The record keeps both orders, who gave them and why. response_ac_006, responseapi_ac_006.
- **SC-037-004, the server cannot be reached.** The host stays isolated for as long as it takes; an administrator lifts it on the host. response_ac_007, response_ac_009, E15.
- **SC-037-005, ingest is compromised.** It makes up a kill, and repeats an old isolation. The agent does neither, and its log holds the forged one; the host's page warns only if that ingest lets the report through. response_ac_001, responseingest_ac_003.

## Risks

| Risk | Mitigation |
|---|---|
| An isolation cuts the agent's own path | The first answer within 5 minutes, or it is undone (§Operational §6) |
| A defect in the filters leaves a host cut | One transaction, a local release that needs neither the service nor the server, a provider bound to the service, and E15 before any release |
| The host's clock drifts past 5 minutes while isolated, since time servers are cut too, and the server refuses the agent | Rare in days; the local release; recorded for E15's long run |
| Resolvers that only answer encrypted DNS | The agent goes on with the addresses it recorded |
| Another product's filters override ours, or ours stop another security product's cloud | The highest weight; the second is what an isolation is, and the form says it |
| The runner of CI does not survive an isolation | Its bound of 60 s; the first probe reads it; E15 otherwise |
| A stolen session orders | A fresh code each time, also to make or change a user, five wrong ones in 15 minutes, and every order kept with its author |

## Open questions

1. **The first answer. Answered: yes**, by Manuel on 2026-12-25. Whether an isolation that never reached the server undoes itself after 5 minutes. On 2026-12-16 Manuel answered "1- no" to a release while the server stays unreachable. This is narrower: it applies only until the first answer under the isolation, and never after. **Recommended: yes, as drafted.** Someone on the network path who blocks the agent for those 5 minutes can undo an isolation, but could as well have kept the order from arriving. Without it, isolating a laptop that works through a VPN cuts it until someone goes to it. Manuel's: ADR-0023's Amendment 2026-12-25, item 4.
2. **Replacing the key over the channel. Answered: none in v1.1**, by Manuel on 2026-12-25. ADR-0023 §2 foresees a rotation that the pinned key signs. **Recommended: none in v1.1, as drafted.** Whoever steals the key could use it to move every agent to a key of their own and leave us out. A new key is given as the first one was, by the setup on each endpoint. Reopen: a buyer's requirement, or a signer outside the api (ADR-0023 A6). Manuel's: the same amendment, item 5.
3. **A code to make a user or change a role. Answered: yes**, by Manuel on 2026-12-25. Whether the five acts of §Operational §2 ask for one. **Recommended: yes, as drafted.** An admin types one more code when adding someone. Without it, a stolen admin's session reaches the orders through a user of its own making, and the code of each order protects only against a stolen analyst's session. Manuel's: the authentication model.
4. **The retention of the orders.** Without a period, as R19's records. Reopen: roadmap step 9.
5. **Notifying a local release or a refused signature.** Both show on the host's page alone. Reopen: the first weeks of use.
6. **Ending a process with its children.** Reopen: analysts' feedback.

## Decision record

Claude Code's, inside ADR-0023, on 2026-12-25. Each names what was discarded.

1. **Commands in any authenticated answer, not only a `2xx`.** Discarded: `2xx` alone, with which a ClickHouse that is down also stops an isolation.
2. **The kernel's creation time as a member of its own.** Discarded: a tolerance around `created_time`, which would admit another process; changing `created_time` itself, which would change every `process.uid`; keeping the value in the agent's memory, which a restart of the agent loses.
3. **The native image name.** Discarded: the Win32 one, which follows a rename.
4. **Ordinary permits.** Discarded: permits that override the host's firewall, which would make an isolation open something.
5. **A provider bound to the service.** Discarded: a provider with no service, whose filters would outlive the product after a removal that runs none of our code.
6. **The orders' table as its own write-once record.** Discarded: SPEC-031's history table, whose checks admit rules and suppressions alone and whose trigger reads their columns; a second history table, which would repeat rows that cannot change.
7. **A kill ordered by its event.** Discarded: a pid and a path in the request, which could name a process nobody saw start.
8. **`expired` read, not stored.** Discarded: a stored expiry, which would hide a report that comes late from an agent that acted.
9. **One transaction per host.** Discarded: one for all, in which a host without a key would stop the isolation of the rest.
10. **The api's forensic passphrase for the command key**, with a context of its own: both sign. Discarded: the TOTP secrets' passphrase; a new variable, which ADR-0023 §2 excludes.
11. **A playbook's proposal in a SPEC of its own, next.** Discarded: all in this one. Manuel ordered the isolation and the kill first, and a proposal needs a catalog of playbooks the api does not have.
12. **The state recorded before the events.** Discarded: with the row's later statement, which a store that is down never reaches, so that the dashboard would show as free a host whose isolation it records.

## Effect on other documents

- **Owner's, ratified with this SPEC on 2026-12-25:** the threat model's Amendment 2026-12-25 (SPEC-037); the Amendments 2026-12-25 of ADR-0004, ADR-0011, ADR-0022 and ADR-0023; SPEC-024's two and SPEC-028's of the same date; and CLAUDE.md's compensating control 1, which gains the [R] tests.
- **SPEC-022, by scope.** A dry-run step's detail reads `would isolate agent <agent_id>; playbooks isolate in dry run only`, since a channel exists. A recorded step is not changed.
- **With the code**, each sentence that says the agent takes no order: `docs/security/security-overview.md`, `docs/security/data-inventory.md`, `playbooks/README.md`, `services/soar/README.md`, `schemas/playbooks/README.md`, the shipped playbook's texts, `README.md`'s criterion 6, and `docs/legal/`, which name the response as v1.1's.
- **The runbooks**, with the code: `install.md` (the key, the local release, the codes, what the purge removes), `upgrade.md` (the key on an upgrade), `data-protection.md` (the new tables and columns), `backup-and-restore.md` (the command key's id beside the forensic key's), and a runbook of its own for an analyst, `response.md`.
- **The release's check of the imports** of `cg-agent.exe` and `cg-setup.exe` admits `fwpuclnt.dll`, and `iphlpapi.dll` for the host's resolvers (`agent/cg-agent/tests/package_executable.rs`, `.github/scripts/release-windows.mjs`). `windows-sys` gains features and no crate is added.

## Amendment 2026-12-25: whose code, and the row of a refused one

**Status.** Claude Code's, inside the contract Manuel ratified that day. It adds a check and names a column; no answer or route changes.

**What surfaced it.** The code of §Operational §2's acts on users, before it landed. A user's sessions are deleted when an admin disables them, but a store that fails at that moment can leave one (SPEC-008 Amendment 2026-10-15, item 9), and §Operational §2 checks the code of "the session's user" without saying that the user must still be active. And §Data contracts §8 gives a refused code's row no target, for the orders alone.

**The amendment.**

- **§Operational §2, the code.** It is an active user's. The code of a user who is disabled, or who has no confirmed factor, is refused as a wrong one, for the orders and for the acts on users.
- **§Data contracts §8.** For the five acts on users, a refused code's row has the user the request names as its `target_id`, the path's id in lowercase, as every route reads it, and not looked up; a creation has none. The orders' rows have none, as stated.

**Effect.** responseapi_ac_002 gains the disabled user's case, and a change to the role a user already has, which asks for a code too. Status stays **Accepted**.

## Amendment 2026-12-25 (second): what the implementation settled, and the machines behind the host

**Status.** Claude Code's, inside the contract Manuel ratified that day. No act, role, data about people or trust boundary changes. An isolation cuts more than §Operational §5's table did (point 1), and one closed list gains a word (point 18), in a route that has not been released.

**What surfaced it.** The code, in the cases the text left open or stated in two ways; and the first isolations of a real Windows host, on the disposable runners of the probe pull requests #261 and #262.

**The amendment.** Points 1 and 2 are what an isolation cuts and who can change it, 3 to 13 the agent and its form, 14 to 19 the server.

1. **§Operational §5, the machines behind the host.** With the whole set in force, a WSL 2 distribution and a container with a kernel of its own kept their way out: what they send is no program's of the host, the forwarding layers do not see it, and those of the virtual switch are off by default. It is seen as Ethernet frames alone. The set gains, persistent:

   | Set | Layers | Rule |
   |---|---|---|
   | Block | the frames, both ways (`FWPM_LAYER_INBOUND_MAC_FRAME_ETHERNET`, `FWPM_LAYER_OUTBOUND_MAC_FRAME_ETHERNET`) | every frame whose other end has a hardware address of the range Hyper-V gives its machines, `00-15-5D` |
   | Permit | the same | the adapter Windows reaches the server through |

   The block needs no list of machines or switches, so a distribution started during the isolation is cut too. Loopback does not meet it, nor what the host exchanges with any machine outside the range. The permit is for a host that is a virtual machine itself, whose gateway or server may be of the same range; what a program sends through that adapter still meets the other layers, but a machine of the range on that same adapter's network is not cut by the frames. It is written with the server's other permits and again when the server's addresses change, so a host of that kind whose way to an unmoved server changes adapter needs a release on the host.

   Not cut: a machine bridged to the network, which has an address of its own there and is another host, with or without an agent; one whose hardware address is outside the range, which an administrator of the host alone can give it (root in a WSL 2 distribution changed its own, and lost its network altogether: the virtual switch does not carry it); WSL with its mirrored networking, which any user of the host can choose for their own distributions, which no hosted runner can start and which E15 reads; and, since Windows takes no boot-time filter at these layers, whatever a machine could send in the seconds of a start before the filtering engine runs. The machines of products other than Hyper-V were not tested. The form names what a user of the host is likely to have, the bridged machine, WSL's mirrored networking and the other products' machines; the runbook has all of it.
2. **§Operational §5, who can change it.** The provider, the sublayer and the filters carry an access list of their own, for SYSTEM and the Administrators alone. The one Windows gives by default also lets the members of Network Configuration Operators and four of Windows' own services delete them (read on the runner), and ADR-0023 says that on the host an administrator lifts an isolation. The list guards what the product put there and not the engine: whoever may add filters, as those operators may, could still add a permit marked as final in a sublayer of the same weight that Windows evaluates first.
3. **§Operational §4, reports.** The report of an accepted order makes the next POST due at once. A refusal does so at most once in 30 seconds and otherwise goes with the next regular POST: whoever answers the agent could put a new forged order in every answer, and 158 requests in 4 seconds were measured without that limit.
4. **§Operational §10, the form of an isolation** says that the host's Hyper-V machines and WSL lose the network too, and names the three of point 1 to turn off by hand. The 2-minute warning reads the host's last sight against the moment the page read it, not against the clock of a page left open. The form of a release, and that of the end of a process when the page knows when the host was last seen, have the 2-minute warning as well. A host that takes no orders shows why in place of the buttons on its page; in the list it can be selected and is named beforehand.
5. **§Operational §4, the checks.** A member that is absent or of another type fails the first check that needs it: no `agent_id` is `agent`, a time that cannot be read is `time`, a `sequence` that is no integer is `replay`. A time that can be read and is not in §Data contracts §1's form is `form`. The agent does not measure a command's 40 KiB, which bind the api and ingest; it keeps at most 64 KiB of an answer.
6. **§Operational §5, an address that is not the server.** While isolated, an address whose certificate does not verify, or that ends the handshake with an alert, is passed over for the next one. The agent ends with SPEC-003's code only when every address did so. Without this a resolver that lies would leave an isolated host without its agent. Not isolated, nothing changes. An IPv6 address in the server's URL is read in its brackets, isolated or not: SPEC-003's client took them for part of a name, and never connected.
7. **§Operational §5, the keys.** The provider's and the sublayer's are constants. A filter's is derived from what it is, its layer, life, action and conditions, so the same filter has the same key on every host, and no key holds the executable's path. The resolvers are those of the adapters that are up, without the addresses Windows writes where an adapter has none.
8. **§Data contracts §2, a disabled filter** counts as one that is missing. When the service no longer starts by itself and Windows restarts, the filters stay and are not enforced: the state is then `partial`, and not `isolated`, since the host is not cut.
9. **§Operational §5 and §6, filters no record knows,** those an installation left behind, count as confirmed: the agent reports them and never lifts them by itself. When Windows restarted between the removal and the new installation they are there and not enforced: the host reads `partial`, and is isolated again at its next start, until a release. The agent has no recorded address of its server then, and goes by the name alone.
10. **§Operational §7, the record of an isolation** also says why its filters are being removed, written before they are, so that a stop in between is not taken for a local release. A file that another program holds is tried 5 times, 200 milliseconds apart, before §7's rule for one that cannot be read.
11. **§Operational §5, a `release`** on a host with no filter is `already`, and the state is `none` again: a `released_locally` or an `undone` lasts until the next `isolate` or `release`. From a console every `isolate` and `release` is `not_installed`, whatever the host has.
12. **§Operational §8.** A process whose image Windows does not tell is `failed`, `windows_error`, and is not ended; neither is one that the agent may end and of which Windows does not say whether it is critical. One whose end Windows refuses to the agent is `denied`. When the system directory cannot be read, any image named `lsass.exe` is `protected`.
13. **§Operational §9 and §11, and §Data contracts §5.** The agent's file keeps no image: a kill not yet reported is its id and its outcome. On another system than Windows, where the agent isolates nothing, the verb exits 0. The creation time is also absent when the payload's is not after 1970, which the schema's form does not admit.

14. **§Data contracts §4.** The guard refuses an insert that gives a report or `first_sent_at`, as responseingest_ac_004 says; it does not empty them.
15. **§Operational §3, a `command_state` of another form** is logged at `warn` and not written. The request goes on, its reports are recorded and its orders sent: a defect of an agent's must not lose its events, nor leave a host that no one can release.
16. **§Data contracts §3.** An order that does not fit in the answer's 48 KiB holds the later ones back, since the agent refuses a sequence below the last it accepted.
17. **§Operational §3, a forged order with a real one's id.** The agent reports that id `refused`, `signature`, and ingest records it as the order's outcome, so an order the agent obeyed can read `refused`. Whoever can forge toward an agent can also withhold its orders, so this gives nothing away; the host's warning says that it happened.
18. **§Data contracts §7, a submission on several hosts** answers an item per host once its code was accepted. `refused` gains `unavailable`: the order could not be written, or the database did not confirm that it was. A row the database refuses, as for an agent that reports the last sequence there is, stops no other host; after a failure of the store itself the hosts left are `unavailable` without a try. The form sends the reader to the orders before ordering again. A kill, on one host, still answers `503`.
19. **§Data contracts §7, a kill.** An event id that two of the org's events carry is a `404`: agents choose their events' ids, and one that copied another's must not choose whose process ends. Two with one id and one time as well are one row in the store, the later: only whoever reads the org's events and holds one of its agents could make such a pair, and the form shows the host and the program of the row it orders. `no_win32_path` covers every image without a drive or a share: the device form, an NT path, a bare name, none, and one with a NUL. When several codes apply the event's come first, then the agent's, then `path_too_long`. The code is used up before the event is looked up, so an order refused with `404` or `409` needs a new one.

**What Windows did, read on the runners** (Windows Server 2025, probes #261 and #262): a runner survives an isolation of up to a minute. The open connection of another program ends with error 10053 and a new one is refused with 10013; the agent's program reaches its server's port and nothing else; loopback works; one refused filter leaves none; the boot-time filters are in the enumeration; after a release Windows' own `netsh wfp show state` names nothing of the product's. No echo leaves that cloud, so ICMP was read only as refused by the host itself. A container that shares the host's kernel is cut by the connection layers.

**Effect.** response_ac_005 gains point 1's filters. response_ac_006 [R] gains the access lists, a WSL 2 distribution that loses the network and gets it back, and one that is the server and is still reached. response_ac_007 gains point 11, responseapi_ac_003 point 18, responsedash_ac_002 point 4. response_ac_012, listed with the agent's tests, is `services/ingest/test/response-ac-012-marquee.test.ts`, with the console's part in the agent's. E15's step 6 reads, on PE, WSL with its default and its mirrored networking and a Hyper-V machine where there is one. The threat model's R21 accepts "one behind the host's own address translation if E15 shows that the forwarding filters miss it": they miss it, and point 1 closes it for the machines of the range; the sentence is Manuel's to correct. Status stays **Accepted**.

## Amendment 2026-12-25 (third): a machine behind the host with an address of its own

**Status.** Claude Code's, inside ADR-0023: it widens what an isolation cuts and opens nothing.

**What surfaced it.** The second amendment's point 1 left out a machine behind the host whose hardware address an administrator had set by hand. Manuel asked, of that and of the bridged machines, "mira a ver como se puede solucionar". Both were read on hosted runners (probe pull requests #265 and #266, closed without landing).

**The amendment.** The second amendment's point 1 blocks the frames whose **other end** has a hardware address of Hyper-V's range. The set gains, persistent, at the same two layers, a block of the frames whose **own end** has one: the adapter Windows makes for the host toward its virtual machines takes its address from that range by default, whatever address the machine has.

**Not where the host's own adapters are of the range.** A host that is a Hyper-V machine itself can have network cards of the range, and one whose own network is an adapter on a virtual switch can have that adapter of it. There the new block would cut a second one with everything on it: its DHCP, a resolver, the way to the server once the first is gone. So when a network card of the host, or another adapter that a default route goes through, has an address of the range, or when Windows does not say, the set is the second amendment's, and its sentence that the block does not meet "what the host exchanges with any machine outside the range" holds. Elsewhere that sentence is withdrawn for the adapters of the range, which are those toward the host's own machines.

**What it closes, as read.** A container in a Hyper-V machine of its own, with the address `02-11-22-33-44-55`, kept its network under the isolation as it was, loses it with the new block, and has it back after the release. In the second amendment's list of what is not cut, "one whose hardware address is outside the range" reads: one whose hardware address is outside the range, on a host of the paragraph above, on the network of the adapter the host reaches its server through, which stays permitted, or when an administrator also changed the address of the host's own adapter toward it.

**What nothing here closes: a machine bridged to the network.** The frames of a VirtualBox machine and of a Hyper-V one, each bridged to the runner's adapter, left with every variant of the frames' filters in force, one that permitted only the addresses of the host's own adapters among them. Windows' filter for these layers is not on their way: VirtualBox's driver sits below it, and on an adapter that a virtual switch has taken it is at the host's virtual adapter alone. The virtual switch's own filtering is off by default, and turning it on would change the client's switch; it was not tried. Short of that it takes a driver in the kernel, which the agent does not have. Such a machine is another host: with an agent it is isolated as one, and without one the form and the runbook say to turn it off.

**Effect.** §Operational §5's set and response_ac_005's list gain two filters where the host's own adapters are outside the range, and response_ac_005 the hosts where they are not. response_ac_006 [R] gains the machine with an address of its own, whose address the test reads. The runbook and the security overview change with the code. A set written before this one still reads whole, since each filter says how many its own set has; it gains the new block when it is written again, after a release or when it reads partial. "The machines of products other than Hyper-V were not tested" reads: a VirtualBox machine bridged to the network was, and is not cut; no other was. The threat model's R21 says that such a machine is not cut, and that no machine of another product was read: those sentences are Manuel's, and change with the code. Status stays **Accepted**.

## Amendment 2026-12-26: WSL is turned off while the isolation lasts

**Status.** Proposed by Claude Code and ratified by Manuel on 2026-12-26 ("Si"). To turn WSL off is his decision of that day ("Apagarlo (Recomendado)"), told the cost: whoever is using that Linux loses what is not saved, Docker Desktop stops, and what an attacker had in its memory is lost. The design is Claude Code's. It lands with the amendments of that date of ADR-0023, the threat model and SPEC-024, and its code after them.

**What surfaced it.** The second amendment's point 1 left WSL's mirrored networking, which any user of the host can choose, for E15 to read. E15 read it on PE on 2026-12-26 (`docs/product/validation-plan.md`, *Results of the lab of 2026-12-26*): started while isolated, a distribution with the default network was cut and one with mirrored networking was not.

**What Windows gives.** `AllowWSL`, a DWORD in `HKLM\SOFTWARE\Policies\WSL`, is Microsoft's policy to turn WSL off for all users of a computer ([WSL's settings](https://learn.microsoft.com/en-us/windows/wsl/intune), `intune/WSL.admx:12-21`). Read in [WSL 2.6.3's source](https://github.com/microsoft/WSL/tree/2.6.3), whose files are named here from `src/windows/`: its service watches the policies' key. At 0 it ends every user's sessions, the distributions of WSL 1 included, and refuses new ones; without the value it admits them again, with no restart (`service/exe/ServiceMain.cpp:75-88` and `:180-191`, `service/exe/LxssUserSessionFactory.cpp:38-101` and `:230-231`, `service/exe/LxssUserSession.cpp:2108-2115`). A value of another type, or neither 0 nor 1, counts as allowed (`inc/wslpolicies.h:44-88`).

**What Windows did, read on the runners** (probe pull request #273, closed without landing: Windows Server 2025 with WSL 3.0.5, and Windows Server 2022 with WSL 2.6.3; three rounds on each, one of them with a distribution busy and deaf to signals and one with the value written by LocalSystem):

- A TCP connection the distribution had open brought its last line before the 0 was written, in every round. WSL's machine was gone 0.5 to 0.9 seconds after it.
- A start, an import and `wsl --shutdown` were refused with `ERROR_ACCESS_DISABLED_BY_POLICY`, and so was a start with WSL's service stopped when the 0 was written.
- With the value gone, a distribution ran again within 3.3 seconds, with no restart. The files it had written were whole, one written just before and not flushed among them.
- A distribution of WSL 1 ended too, on both, its programs within 65 milliseconds. A text `0` and a 2 left WSL running.
- The machine is `vmmemWSL` on the first and `vmmem` on the second, a process of session 0, which LocalSystem sees.

**The amendment.**

1. **§Operational §5, WSL after the filters.** The isolation of today comes first, up to its mark, its 5 minutes begun (`agent/cg-agent/src/response/worker.rs:243-316`). Then the agent sets `AllowWSL` to 0.
   - It does so whether or not WSL is installed, so that one that comes later is refused, and whatever a distribution's network is, since any user can change it.
   - **No failure of this part weakens, delays or undoes the isolation.** The order is `done`, the state `partial`, and the log has the step and Windows' code. The agent waits at most 5 seconds for a registry that does not answer, and no heartbeat, undo or release waits longer. While a write has not ended the record stays (point 5), and what lands later is judged by the next reading (point 3).
   - The order does not wait for WSL to end; the state says when it did. A console does none of this (§7).
2. **The former value.** Before it writes the 0, the agent keeps what was there: whether the key and the value existed, and the value with its type.
   - The record is a key of the product's, `HKLM\SOFTWARE\CyberGuard\Agent\Isolation`, which users can read and only SYSTEM and the Administrators can write: the local release and the setup need it, and an administrator cannot read `response.json`, which does not change.
   - It is on the disk before the 0 is, and without it no 0 is written.
   - It is written once per isolation: while one exists, another `isolate` leaves it, so that our own 0 is never taken for the former value.
3. **§Operational §7, what is read.** Each reading of the filters also reads the value and whether a machine of WSL's runs.

   | Filters | WSL | What follows |
   |---|---|---|
   | Whole | The value is 0 and no machine of WSL's runs | `isolated` |
   | Whole | Anything else, a reading that fails included | `partial` |
   | Some | Anything | `partial` |
   | None | A record exists | The isolation is over: WSL is given back (point 5). The state is §7's |
   | They cannot be read | Anything | `unknown`, and WSL is left as it is |

   - WSL alone never makes the state `unknown`, nor delays a POST more than §7 does.
   - **That WSL ended is checked, not assumed.** It took under a second on the runners. Its own waits allow far more, 30 seconds each and up to three for each user with WSL running, one user after another (`service/exe/LxssUserSession.cpp:2089-2106`, `service/exe/WslCoreVm.h:33-34`), and WSL 3 adds one that a user can lengthen. So an isolation can read `partial` first. A machine that still runs 2 minutes after the 0 is one `warn` line.
   - The machine is a process that Windows names `vmmemWSL`, or `vmmem` on older builds (`service/exe/WslCoreVm.cpp:951-960` and `:1613-1617`). A program that a user gives that name does not count: a user's programs do not run in session 0. Where the name does not tell WSL's machine from another's, any of them counts, so a host with others can stay `partial`.
   - **The agent does not put back by itself a value that someone changed,** as with the filters. An `isolate` does. It also completes an isolation that a stop of the agent cut short before the 0, and one an older agent made: both read `partial`.
4. **§Operational §5, an `isolate` on a host with every filter.** It is `already` only when the value is 0 too, or when point 6 leaves WSL alone. Otherwise it does WSL's part alone and ends as point 1 says: the filters, the confirmation and the kept connection stay, and no 5 minutes begin again. With a filter missing, §5's rule stands and WSL's part follows.
5. **§Operational §5, §6 and §9: WSL is given back at every end of an isolation,** by an order, by the undo of the first 5 minutes, by the local release and by the uninstallation.
   - **The filters go first.** While Windows refuses to remove them, WSL is not touched.
   - **Only our 0 is undone.** Where the value is still 0, it becomes what the record says: a value that was 0 stays 0, one that did not exist goes, and so does a key that we made and that is empty. Any other value is someone else's, and stays. A 0 with no record, or with one that cannot be understood, is not ours to undo: it stays, and the log says so. In each of these cases the record goes, and it goes last: while Windows refuses, or a write of the agent's own has not ended, WSL is not given back yet and the record stays, which is the failure of the next line.
   - **A failure is told, and tried again at each reading.** It never says that the host is still isolated: a `release` is `failed`, `windows_error`, with the state `none`, and not `filtering_platform`, which the runbook reads as a host still isolated (`docs/operations/response.md:134`). A second `release` is not `already` while a record exists. An undo reads `undone` all the same.
   - **`--release-isolation`** exits 0 only when neither a filter nor a record is left, and 16 otherwise. Its line says which: for WSL alone, that the host has its network and WSL is still off.
   - No distribution is started again: its user does that. The setup's step, and what `msiexec` leaves, are SPEC-024's Amendment 2026-12-26.
6. **§Operational §5, a server on the host's own WSL.** The filters permit it, and response_ac_006 has it (`agent/cg-agent/tests/response_ac_006_isolated_host.rs:222-271`). No supported deployment is so. There, WSL's end is the server's.
   - When the address of the server is one of the host's own, loopback included, or is reached through an adapter the host has toward its own machines, whether the server is in WSL or in another of them, WSL is left alone and, unless it was off already, the state is `partial`. So it is when Windows does not say.
   - The address is that of the connection that last answered over verified TLS (`agent/cg-agent/src/tls.rs:414-419`), the order's or a later one, asked at each `isolate` and not in between. It is never what a name resolves to, which whoever controls the DNS could choose.
7. **§Data contracts §2, `partial`** reads: some of what isolates the host is missing, one of the agent's filters or WSL's being off. No word is added: ingest writes no state whose `isolation` it does not know (`services/ingest/src/schemas.ts:241`, `services/ingest/src/response/channel.ts:84-87`). `done` on an `isolate` says that the filters are in force; the state says the rest, and the log what is missing.

**What it still does not cover.**

- **WSL's own containers** (`wslc`, in WSL 3). They have a policy of their own, `AllowWSLContainer`, which WSL's service does not act on when it changes (WSL 3.0.5, `EvaluateWslPolicy` of the same file): it would stop new ones and not those running. The agent does not write it, and their network was not read.
- **The WSL inside Windows,** without the Store's package: whether it obeys was not read. While its machine runs, the host reads `partial`.
- **An administrator of the host** who puts the value back, and **a management policy** that writes `AllowWSL` 1 again. Both read `partial`.
- **A policy that turns WSL off, given during the isolation.** Its 0 is not told from ours and goes at the release, until its tool writes it again.
- **Whoever controls the DNS and runs a program on the host** can pass the agent's connection through loopback: WSL is left alone, and the host reads `partial`.
- **What mirrored WSL sends between the filters and its end,** under a second as read.
- **A 0 still on its way when the local release or the setup gives WSL back.** They are other programs and do not know of it: it lands with no record, and WSL stays off until the runbook's command.
- **A rollback to an older agent.** It releases the filters and does not know the record: WSL stays off until the runbook's command, or until a newer agent runs.

**Acceptance criteria.** An [L] test uses keys of its own, never the computer's policy. The [R] tests' second process gives WSL back too.

- **response_ac_013 (WSL after the filters) [L].** The filters, the mark, the record and the 0 come in that order. With the record or the 0 made to fail, and made to hang: the filters and the mark are those of an isolation without this part, and so is the first answer's clock; the order is `done`, the state `partial`; heartbeats leave on time; an undo and a release wait 5 seconds at most. Without a record the value is untouched. A 0 that lands after a release or an undo by the agent finds its record still there, and is given back at the next reading. On whole filters, an `isolate` does WSL's part alone: a confirmed isolation stays confirmed and no kept connection closes. A console does none of it.
- **response_ac_014 (the former value) [L].** For no key, a key without the value, 0, 1, another number and another type, an isolation and its end leave what was there. So do two `isolate` in a row, the second after a release that could not give it back too. What stays: a value changed during the isolation, and a 0 with no record or a damaged one.
- **response_ac_015 (what is read) [L].** Each row of point 3's table, with a reading that fails, a machine that ends later and one that does not. A value removed by hand is not put back until an `isolate`. A stop between the filters and the 0, and an isolation of an older agent, are `partial`. `response.json` has the form of before.
- **response_ac_016 (its end) [L].** Filters that Windows refuses to remove leave WSL off. A value it refuses to give back leaves a release `failed`, `windows_error`, with the state `none`, and an undo `undone`; both are tried again at the next reading, and a second `release` is not `already`.
- **response_ac_017 (a server on the host) [L].** By loopback, by an address of the host's own and behind an adapter toward its machines, WSL is left alone and the state is `partial`; so it is when Windows does not say. A DNS answer with 127.0.0.1 beside the real address changes nothing.
- **response_ac_018 (WSL on a real Windows) [R].** With the WSL 2 distribution of response_ac_006 running: after an isolation its machine ends, the state goes from `partial` to `isolated`, and starting it is refused. After a release it starts again, with no restart, and the policy's key is as before. A user's program named `vmmemWSL` does not count. response_ac_006's machines are read with the filters alone: that test still shows what the filters cut.
- **response_ac_007 [L], one case changes:** "a stop between the filters and the mark leaves it `isolated`" reads: leaves it `partial`, as response_ac_015 says, since the 0 is not written yet.
- **response_ac_009, the verb [R], gains:** after it WSL starts again and no record is left, with the service stopped and with no filter left too; code 16, with its line, when the value cannot be given back.
- **responsedash_ac_001 and responsedash_ac_002 [L]** hold the new texts of `partial` and of the form of an isolation.
- **E15, step 6, read again [M],** ordered from the dashboard:
  1. A mirrored distribution runs and holds a connection open: the machine ends, the other end receives nothing more, and the host reads `isolated` within 2 minutes and a heartbeat.
  2. Starting it while isolated is refused, before and after a restart of Windows.
  3. Released from the dashboard, with the verb and by the 5 minutes without an answer: it starts, and has its network.
  4. Uninstalled while isolated: WSL starts. Removed with `msiexec` and restarted: the host has its network, WSL is refused until the runbook's command, and starts after it.

**Effect.**

- **§Operational §1** gains the 5 seconds and the 2 minutes.
- **The second amendment, points 1 and 4:** mirrored WSL is no longer among what is not cut, nor what the form has turned off by hand.
- **The dashboard,** with the code: the form of an isolation (`dashboard/src/components/host-orders.tsx:61-65`) says that WSL is turned off for every user of the host, that what is not saved there is lost, and what an attacker had in its memory too, and that Docker Desktop stops when it runs on WSL. The note of *Partly isolated* (`dashboard/src/lib/api/response.ts:198-201`) names WSL, and the 2 minutes.
- **The runbook, `docs/operations/response.md`,** with the code. *Partly isolated* (`:159`) names WSL, and a restart of the computer for a machine that does not end: the filters and the 0 outlive it. *Windows answered with an error* (`:139`) says that after a release the host is free and WSL is off. Also `:60`, `:191-206`, the verb's codes (`:241-247`) and a host whose agent was removed (`:251-258`).
- **`docs/operations/install.md`,** with the code: `:821-825`, `:966-979` and code 50 (`:1005`). R21's row of the security overview (`docs/security/security-overview.md:340`).
- **`cg-agent`** gains the functions of `windows-sys` for the registry and for listing processes, and no crate, starts no process and uses no COM.

**Not established.** The lab machine reads the first three, in E15; the other two have no reading planned.

1. The same on Windows 11, with mirrored networking and with Docker Desktop, where PE has it.
2. That a distribution is refused from the first moment after a restart.
3. How long a distribution with systemd takes, which has a time of its own to end, and one that is being imported or exported. The 2 minutes and `partial` are for them.
4. How the machine's process is told from another machine's of the same name, on a Windows where the name is `vmmem`: any of them counts (point 3).
5. A distribution of WSL 1 that did not end. It has no machine for point 3 to see, so the host would read `isolated`. The one that was read ended.

The WSL inside Windows, WSL's containers and a real management policy have no reading planned. Status stays **Accepted**.

## Amendment 2026-12-26, the second: three sentences of WSL's amendment, as its code has them

**Status.** Claude Code's, inside ADR-0023 and its Amendment 2026-12-26: it changes no means, no right and nothing of what a user loses.

**What surfaced it.** The review of the code of the amendment above.

**The amendment,** to its points:

1. **Point 2, "while one exists, another `isolate` leaves it",** holds for a record that can be understood. One that cannot, or whose writing did not end, keeps nothing. Where the value is not 0, the agent writes the record again with what is there, before it writes the 0. Where it is 0, a record that cannot be understood stays as it is, since that 0 can be the agent's own.
2. **Point 5, a 0 that stays, "and the log says so".** The agent's log says it, and so does `--release-isolation`, whose code is then 0 with a second line: WSL stays off. The setup has no log. After an uninstallation that met a record it could not understand, the runbook tells it from what is left: no record, and a value of 0.
3. **Point 6, "an adapter the host has toward its own machines",** is one that is not a network card, holds no default route and has not the hardware address of a network card. An adapter with a card's address, as a team's, a VLAN's or an external virtual switch's, is on that card's network: a server reached through it is taken for another computer, and WSL is turned off.

**Effect.** response_ac_014 and response_ac_017 hold them. A server in the host's own WSL that is reached through an adapter of point 3's second sentence ends with it, and the isolation is undone after 5 minutes (§Operational §6). No supported deployment is so. Status stays **Accepted**.

## Amendment 2026-12-29: the end of an isolation does not wait for a retry

**Status.** Claude Code's, under CLAUDE.md, *Decision authority*: no order, right, member of the wire or data about people changes.

**What surfaced it.** Debt #212, read on PE in E15's step 4: the agent undid the isolation at 17:47:00 and the server showed it at 17:47:54 (`docs/debts.md`, #212; `docs/product/validation-plan.md`, *Results of the lab of 2026-12-26*, gives the 54 seconds). While a host is isolated its requests can fail, and the wait before a retry grows to 60 s (`agent/cg-agent/src/config.rs:180-182`). A report makes the next POST due at once (§Operational §4), but not one that already waits for its retry (`agent/cg-agent/src/delivery.rs:565-571`). Until the wait was over the dashboard kept a state that was no longer true.

**The amendment.**

1. **§Operational §4 and §6, the wait ends with the isolation.** While a POST waits for its retry, the end of the host's isolation sends it at once: an order's release, with its report, for which WSL's part has 5 seconds at most; the undo of the first 5 minutes; or a local release the agent saw. An end that comes while the POST is on its way does not let it go; if it fails, no wait follows it. An order's release that finds the host released locally already sends the state at once, and its own report with the next POST, which waits for its backoff when that one fails. So the server hears of an end by order or by the undo at once, or after one request's time-out, when it can be reached.
2. **Once for each end.** The backoff starts again from `backoff_initial_ms`, and when that attempt fails too the next one waits as after a first failure. Several ends with no attempt between them give one. An end that the reading before an attempt found is in that attempt's body: it cuts no wait short, and when the attempt fails the backoff's first wait follows. Nothing else of the response channel cuts the wait short: neither another order's report, nor a filter that is missing or cannot be read. A suspend still does (SPEC-036).
3. **It is the retry it would have been** (SPEC-017 §Operational §3): the same `sequence_number` and events, in a new envelope with the state and the reports of that moment. It counts as any attempt does: a POST without events, or one that is refused, still ends after `max_retries` in all, and may reach them sooner.
4. **§Operational §7 and §9, a local release is read during the wait.** The verb tells the agent nothing, and before this the agent read the filters only at its start and before each POST. While a POST waits for its retry on an isolated host, the agent also reads them every 5 seconds, as before a POST, WSL's part included. It does not on a host that is not isolated, nor when no POST waits: there the next POST still tells of it.

**Acceptance criterion.**

- **response_ac_019 (the end of an isolation during a retry's wait) [L].** Against the test server, with a first wait of a minute, and on the channel alone under a paused clock. A release that an order in a `503` gave, and an undo, each send the POST that waits at once; a local release does within the 5 seconds of a reading. The body has its number and its events, with the state `none`, `undone` or `released_locally`, and the reports of the orders. A release whose WSL part is slow, or has no answer in its 5 seconds, sends the POST when its report is made, and with it. An undo while the POST is on its way sends it again when it fails. When the attempt fails, no other follows before the first wait of the backoff, which is then `backoff_initial_ms`; nor after an attempt whose own reading found the end. Several ends with no attempt between them are one. Another order's report, a filter that is missing or unread, and a `release` of a host that is not isolated cut no wait short, and a host that is not isolated is not read during the wait. With `max_retries` 2, a batch refused before and after the end is dropped, and the next one goes under the next number. A stop during the wait sends the final request, with that number and those events.

**Effect.** §Operational §1 gains the 5 seconds between two readings of the filters during a wait, and §Operational §9's "at its next POST" reads with point 4. SPEC-017, by scope: §Operational §3's wait before a retry, for a transient failure and for a rejection, also ends when the host's isolation does, and the backoff then starts again. SPEC-036's request before a suspend and SPEC-017's final request are unchanged. The code is on the elevated gate's paths (`agent/cg-agent/src/delivery.rs`, `agent/cg-agent/src/response/`), so it lands with a green elevated run. Debt #212 closes with the code. Status stays **Accepted**.

## References

- [ADR-0023](../adr/0023-response-channel-v1-1.md), [ADR-0004](../adr/0004-agent-server-protocol.md), [ADR-0005](../adr/0005-detection-rules-and-ml-in-parallel.md), [ADR-0010](../adr/0010-agent-privilege-model-mvp.md), [ADR-0011](../adr/0011-cges-process-activity-v0-1.md), [ADR-0022](../adr/0022-single-node-production-deployment.md).
- [SPEC-003](SPEC-003-mtls-signed-envelope.md), [SPEC-004](SPEC-004-server-ingest-minimal.md), [SPEC-005](SPEC-005-agent-process-telemetry-windows-etw.md), [SPEC-008](SPEC-008-auth-core.md), [SPEC-017](SPEC-017-agent-capture-normal-run-path.md), [SPEC-022](SPEC-022-soar-mvp-playbooks.md), [SPEC-023](SPEC-023-production-deployment.md), [SPEC-024](SPEC-024-agent-installer-service.md), [SPEC-026](SPEC-026-dashboard-users-agents-triage-audit.md), [SPEC-028](SPEC-028-secrets-sealed-in-the-services.md), [SPEC-031](SPEC-031-alert-suppressions-and-rule-state.md).
- [Threat model](../security/threat-model.md), its Amendment 2026-12-25 (SPEC-037).
- Microsoft: [Object management](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management), [Basic operation](https://learn.microsoft.com/en-us/windows/win32/fwp/basic-operation), [FWPM_PROVIDER0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_provider0), [Filter arbitration](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration), [ALE reauthorization](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization), [TerminateProcess](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-terminateprocess), [LocalSystem account](https://learn.microsoft.com/en-us/windows/win32/services/localsystem-account).
