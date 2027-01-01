# SPEC-042: The platform of an event

- **ID:** SPEC-042
- **Title:** The platform of an event: the server tells Linux from Windows
- **Status:** Accepted. Part A refuses events that are taken today (§Data contracts §3 says which); Manuel gave his yes to the code of Linux on 2026-12-31 ("Y tienes mi sí para programarlo. Todo lo de Linux"). Parts B and C rest on ADR-0025, which he ratified the same day
- **Depends on:**
  - ADR-0025 (the Linux agent, what data about people it sends, and the amendments that come with it), for parts B and C.
  - SPEC-016, SPEC-018, SPEC-030 and SPEC-034 (the rules, the reads and the correlations); SPEC-020 (a logon); SPEC-025 and SPEC-026 (the agent's row, and its pages); SPEC-036 (the silent agent); SPEC-032 (the explorer); SPEC-039 (the AI's reader).
- **Authors:** Claude Code (drafts), Manuel (owner)

## Context

Read at `8d6939b1`, and each line cited here again at `e19c9cf5`.

1. **Every event is taken for one of Windows.** No row says its platform (`services/ingest/src/routes/heartbeat.ts:99-178`, `services/ingest/src/db/clickhouse-bootstrap.ts:85-102`). The loader takes rules of `windows` alone (`services/ingest/src/detect/engine.ts:423`), and the evaluator looks at the event's class and not at where it comes from (`:1251-1263`, `:1318-1331`).
2. **So the first Linux logon would raise a false alert.** Run on 2026-12-31, by a script outside this repository that calls the evaluator of `main`, the 69 rules over events as a Linux agent would send them (platform_ac_002 makes a test of it):
   - an SSH logon accepted from a public address raises `rule.rdp_logon_from_public_ip`, High, whose title speaks of Remote Desktop;
   - ten refused in ten seconds raise `rule.failed_logon_burst_from_source`, Medium, which on a server of the Internet would go on all day.
3. **And the wire refuses what Linux has.** A process's user must be a SID (`services/ingest/src/schemas.ts:61-64`, `:82`). A failed logon must carry two hexadecimal codes of Windows (`:169`, `:188-189`). One element out of form refuses the whole request (`services/ingest/src/routes/heartbeat.ts:234-237`).
4. **The server hears the platform and does not rely on it.** It is free text at the enrollment (`services/ingest/src/schemas.ts:12`, `services/ingest/src/routes/enroll.ts:118`) and every heartbeat writes it again with whatever the agent says (`services/ingest/src/routes/heartbeat.ts:438`, `:445`).
5. **The AI's triage was examined over Windows alone.** Its reader takes every event of the three classes (`services/ai/src/reader/events.ts:151-153`). The record of its exam holds only while a digest of certain files does not change (`services/ai/src/evaluation/digests.ts:29-42`). Worked out on 2026-12-31, that digest is the record's. No test asks for it.
6. **A silent agent needs nothing.** What decides is the kind the agent says (`services/ingest/src/silence/sql.ts:6`), and the wire already takes it (`services/ingest/src/schemas.ts:286-291`).

## Scope

**In scope,** in three parts, each a pull request that leaves the product whole:

| Part | What | Waits for |
|---|---|---|
| **A** | The platform of an agent and of each event; a rule reads the events of its own platform; what each platform may send | The elevated gate |
| **B** | A Linux logon: its user, its outcome, its service and the account that sudo turns into. **With it, the AI's reader leaves Linux out and says so,** so that no version takes a Linux logon and lets the AI read it | The elevated gate |
| **C** | The explorer shows a Linux logon, and the agents' pages the platform of the enrollment; the rest of the dashboard's words | Part B |

**Out of scope:**

- **Rules for Linux,** their folder, their fields and how they read a command line. Which threats they cover is Manuel's: Open questions 1.
- **Starts of programs and connections of Linux.** Their ADR adds them to §3 of the *Data contracts*.
- **The agent itself:** ADR-0025 and its SPEC.
- **The drill, the forensic export and the report of a Linux logon,** and the drill's row on an incident's page, which would write its name behind a dash and a backslash (`dashboard/src/components/incident-detail.tsx:156`). They show the events that alerts cite, and no alert cites one until there is a rule for it: Open questions 2.
- macOS: Open questions 3.

## Data contracts

### §1 The platform of an agent

An agent's platform is what it said **when it enrolled**: `windows` or `linux` when the text is exactly that, and `other` for any other text. Nothing it says later changes it.

- A migration of ingest, `0019_agent_platform`, adds to `agents`:

  ```sql
  ALTER TABLE agents ADD COLUMN IF NOT EXISTS enrolled_platform text NOT NULL DEFAULT 'windows'
    CONSTRAINT agents_enrolled_platform_value CHECK (enrolled_platform IN ('windows', 'linux', 'other'));
  ```

- The enrollment writes it (`services/ingest/src/routes/enroll.ts:106-121`). Ingest's runtime role may insert it and **has no `UPDATE` on it**, so in the bundle neither running service can change it.
- **The agents that exist read `windows`.** No agent for another system was ever built for use: its release build stops with an error on any other (`agent/cg-agent/src/secure_storage.rs:16-21`, `agent/cg-agent/src/etw/session_stub.rs:14-20`).
- `agents.platform` stays as it is: the last text the agent sent.

### §2 The platform of an event

`cges_events` gains one column, by an idempotent `ALTER TABLE … ADD COLUMN IF NOT EXISTS`, as the earlier ones (`services/ingest/src/db/clickhouse-bootstrap.ts:125-179`):

| Column | Type | Every class |
|---|---|---|
| `platform` | `String DEFAULT 'windows'` | The `enrolled_platform` of the agent that sent the event |

Rows stored before read `windows`, with no part of the table rewritten. The heartbeat route takes the value from the agent's row, which it reads already (`services/ingest/src/agent-request.ts:223-230`), and never from the request.

### §3 What each platform may send

| The agent enrolled as | 1007, a process | 4001, a connection | 3002, a logon |
|---|---|---|---|
| `windows` | as today | as today | as today |
| `linux`, with part A | no | no | no |
| `linux`, with part B | no | no | §4's form, and no other |
| `other` | no | no | no |

- A request with an event that its agent may not send is refused whole: `400 invalid_request`, and in the log the reason `event_not_of_platform` with the agent, the class and the platform, and nothing of the event.
- **A heartbeat with no events is taken from any of them,** so an agent of a system that this version does not know is seen alive, or silent.
- **Part A refuses what is taken today:** until it lands, an agent enrolled with any text may send events of Windows' form. No agent that exists does. A release build runs on Windows alone (§1), and a debug build of another system captures nothing and sends heartbeats alone (`agent/cg-agent/src/etw/session_stub.rs:3-5`). No form changes and no agent of Windows notices, so it is not taken for the break of a public contract.
- With part B, a logon from `windows` whose `user.uid` is digits alone is refused too. No agent of Windows sends one: it is the SID, or nothing is sent (`agent/cg-agent/src/logon/mod.rs:140`).

### §4 A Linux logon (part B)

One more shape of class 3002, told from Windows' two by `service`, which this one must have and those may not:

| Member | Value |
|---|---|
| `event_id`, `class_uid`, `category_uid`, `activity_id`, `time` | As in SPEC-020 |
| `status_id` | `1` accepted, `2` refused |
| `service.name` | `ssh` or `sudo` |
| `user.uid` | The account's number, 0 to 4294967294 in decimal digits with no leading zero, or `-` when it is not known |
| `user.name` | The account, up to 256 characters; `-` when it is not known; `<withheld>` when it does not exist |
| `user.domain` | `-` |
| `logon_type_id` | `10` (Remote Interactive) for `ssh`, `99` (Other) for `sudo` |
| `auth_protocol` | For `ssh`, the method as the server's program names it: `publickey`, `password`, `keyboard-interactive/pam`; up to 64 characters of `a` to `z`, `0` to `9`, `-` and `/`. It is `-` when the line names none, as that of a refused key of an account that does not exist (ADR-0025 Context 4). For `sudo`, `-` |
| `auth_protocol_id` | `99` for `ssh`, `0` for `sudo` |
| `src_endpoint.ip` | For `ssh`, the address, absent when there is none. `sudo` has no `src_endpoint` |
| `cg_logon_outcome` | On a refusal and only there: `no_such_account`, `wrong_credential`, `not_allowed` or `unknown` |
| `cg_target_user.name` | For `sudo` and only there: the account it turns into, up to 256 characters; `-` when it is not known; `<withheld>` when the agent does not find it on the server |
| `status_code`, `status_detail`, `cg_elevated_token` | Never. They are Windows' |

- **With `no_such_account` the name must be `<withheld>`,** or the request is refused: people type passwords in that field, and the server does not take one from an agent with a fault.
- **The target of a sudo is text that somebody types too,** and a line of classic sudo has it whether or not the account exists (ADR-0025 Context 4). No word of the request tells the server which it is, so here the agent alone answers for `<withheld>` (ADR-0025 §3), and the agent's SPEC tests it.
- **An account that the agent does not find in the server's own list,** as those of a directory (LDAP, SSSD), comes by half: from `ssh`, the name with `-` for `user.uid`; from sudo, classic or sudo-rs, the number with `-` for `user.name`. Both `-` is taken as well.
- **CGES gains the three members and changes none.** `status_detail` is defined as a hexadecimal code of Windows (`schemas/cges/v0.1/classes/3002_authentication.json`), and words there would change what it means. `service` is OCSF's name for it; the two `cg_*` are extensions (ADR-0006). An example of each service joins `schemas/cges/v0.1/examples/`.

They are stored in three more columns, by the same `ALTER`:

| Column | Type | A Linux logon | Every other row |
|---|---|---|---|
| `logon_service` | `String DEFAULT ''` | `service.name` | `''` |
| `logon_outcome` | `String DEFAULT ''` | `cg_logon_outcome`, or `''` | `''` |
| `logon_target_user` | `String DEFAULT ''` | `cg_target_user.name`, or `''` | `''` |

`status_code` and `status_detail` are `''` and `elevated_token` is `NULL` in its row. The rows follow class 3002's period, which the operator sets.

### §5 A rule and its platform (part A)

- `SigmaRule` keeps the product of its file (`services/ingest/src/detect/types.ts:195-207`) and a normalized event its `platform` (`:210-215`). **A rule whose product is not the event's platform selects nothing.** The check is the first thing of `blockResults` (`services/ingest/src/detect/engine.ts:1318`), which the single rules and the correlations both go through (`:1340`, `:1356`), so there is one place and not two.
- The forward read and the correlation's window read bring the column (`services/ingest/src/detect/read-model.ts:181-187`, `:529-551`).
- **The loader still refuses a rule of any product but `windows`.** The first Linux rule opens it, with the fields that such a rule has.
- An event of `linux` or `other` is read, moves the cursor and matches nothing.

### §6 The AI's mark (part B)

An event whose platform is not `windows` gets the mark `not_rated` with a new reason, `other_platform`:

- **The gate is in the reader,** before the filter is called (`services/ai/src/reader/marks.ts:136-156`). So no text of a Linux event is read by the filter, written, kept or sent, and it does not count among the acts seen before. One that arrived more than 24 hours ago reads `other_platform` too, and not `waited_too_long`.
- The reader takes the platform from its view of ClickHouse, `cyberguard_ai.cges_events`, which gains the column `platform` and no other. **It carries it in `StoredEvent`** (`services/ai/src/reader/events.ts:31-39`), beside the event, **and never in `AiEvent`,** which the filter declares (`services/ai/src/filter/index.ts:29-61`): one member more there voids the exam.
- **It is no warning.** SPEC-039 §Operational §11 has a computer's page warn of any event that was not rated. This reason says nothing against the computer, and on a Linux server the warning would never go away. So the warning leaves this reason out of its count, and the page says it in a sentence of its own (§Operational §4). The page *AI* counts it as any other reason.
- A migration of the schema `ai` adds the reason to the constraint `event_marks_reason` (`services/ai/src/db/migrations/0001_schema.ts:175-178`).
- **Nothing that the exam's record is tied to changes:** `services/ai/src/filter/`, `closed/`, `message/`, `reader/rating.ts` and `words/`, and `services/ai/questions/`. **`filter/not-sent.ts` is where a new reason would seem to belong, and one line there voids the exam.**

### §7 What the api shows (part C)

- A row of the explorer, and of an incident's *Timeline*, gains `logon_service`, `logon_outcome` and `logon_target_user`, `null` when they do not apply. **`logon_target_user` is an account's name:** a viewer's answer has `null` there, and the query does not read it, as with `user_name` (`services/api/src/explore/query.ts:238`, `:353-356`).
- `GET /v1/agents` and `/v1/agents/:id` gain `enrolled_platform`. A second migration of ingest, `0020_enrolled_platform_read`, gives the api `SELECT` on that column, which is then one that the agents' pages show (ADR-0022, Amendment 2026-11-20, item 2). It is not in `0019`: until part C no page shows it.
- The column `platform` of an event is not in the api's view, and no answer has it.
- No filter is added.

## Operational

1. **The order of the checks in the heartbeat route.** The form; the agent (its certificate, its row, the time, the nonce, the signature); **then §3**; then the rest as today. The platform is known only once the agent is, so this refusal spends the nonce, and the agent tries again with another. It comes before the response channel's record, so a refused request leaves nothing written.
   - **Nor does it move `last_seen`,** as no `400` does. The agent sends the same request three times by default, then drops its events and goes on (`agent/cg-agent/src/delivery.rs:566-568`, `agent/cg-agent/src/config.rs:171-173`). One whose every request has such an event is never answered `200`: a server that was heard before is raised as silent after 15 minutes, and one never answered `200` reads *never* on the page and raises nothing (SPEC-036). It is an agent with a fault, or an impostor, and ingest's log has the reason.
2. **An agent that says another platform than it enrolled with.** Its events are judged by the enrollment. The log says it at `warn`, `agent platform differs from its enrollment`, with the agent and the two as `windows`, `linux` or `other`, when what it says changes and not at every heartbeat. The dashboard shows both. It raises no alert and refuses nothing: a stolen key can say `windows` as well as anybody.
3. **The silent agent** is SPEC-036's with no change of code. On Linux, `windows_seconds` holds the seconds since the system started. The name stays, since changing it would break the wire for a word.
4. **The dashboard's words.** They speak of Windows or of a SID where a Linux server will now be. The two rows of the AI come with part B, and the rest with part C:

   | Where | Today | Then |
   |---|---|---|
   | `dashboard/src/components/alert-detail.tsx:44` | User SID | User id |
   | `dashboard/src/components/event-explorer.tsx:42` | The whole SID | The whole SID, or the number on Linux |
   | `dashboard/src/components/event-rows.tsx:79` | the domain, a backslash and the name | The name alone when the domain is `-` |
   | `dashboard/src/components/event-rows.tsx:85-90` | the type and the codes | For a Linux logon: *SSH* or *sudo*, the outcome in words and, for sudo, *to* and the account |
   | `dashboard/src/lib/api/silence.ts:42`, `:69`, `:72`, `:77`, `:102` | Windows | The computer |
   | `dashboard/src/components/always-on-form.tsx:28` | while Windows had not | while the computer had not |
   | `dashboard/src/components/agent-detail.tsx:134` | while Windows had not | while the computer had not |
   | `dashboard/src/components/agents-table.tsx:201`, `agent-detail.tsx:49` | the last text the agent sent | The same, and *enrolled as …* when it is another |
   | `dashboard/src/lib/api/ai.ts:117-146` (part B) | no word for the new reason, and a copy to ask for | *The AI rates the events of Windows alone. Nothing was sent.*, among those that never left |
   | `dashboard/src/components/agent-ai.tsx:41-52` (part B) | a warning whenever an event was not rated | `other_platform` out of the warning's count. When there is any, that sentence, and no warning when there is nothing else |

5. **Landing.** A, then B, then C. No Linux agent is given to anybody before the three have landed.
   - **The elevated gate** (CLAUDE.md, *Compensating controls* §4) covers A and B: both touch `services/ingest/src/routes/heartbeat.ts` and the schema of `cges_events`, A also `services/ingest/src/detect/` and B `services/ingest/src/schemas.ts`. C touches none of its paths. B's part of the AI touches none of them, but a change to it after the run asks for another run, so it is reviewed before. **If Manuel's yes to ADR-0025 comes before A's gate has run, A and B go on one branch with one run.**
   - The gate stops the capture of an agent that runs as a service on the same computer, so A's run goes before the agent is installed on the development computer. A later run stops that service first and starts it again at its end.
6. **A server already installed, at 0.0.1.**

   | Part | What the upgrade does | A step by hand |
   |---|---|---|
   | A and B, the tables | `ingest-migrate` adds the column of Postgres and those of ClickHouse, as the administrator (`deploy/docker/docker-compose.yml:277-291`). Ingest's user has its rights on the whole database (`deploy/docker/clickhouse/initdb/10-users.sh:43`) | **None** |
   | B, the AI's view | Nothing: a view of ClickHouse and its rights are made only when the store is empty (`docs/operations/upgrade.md:208-210`) | **One:** `platform` granted to `cg_ai_view`, and its view made again with it |
   | C | `0020` gives the api its right in Postgres. The api's view, nothing, for the same reason | **One:** `logon_service`, `logon_outcome` and `logon_target_user` granted to `cg_api_view`, and its view made again with them |

   - Each step is in `docs/operations/upgrade.md`, *Steps a release adds*, and runs after the migrations and before the services start; an upgrade that passes both parts runs both. Their statements are run on the pinned ClickHouse before they are written there; they have not been.
   - **Without B's** the AI's reader, when the AI is on, ends with a line that names what it lacks, and rates nothing. For that, its check at the start asks for the column by name, where today it asks for whatever there is (`services/ai/src/reader/rights.ts:90-102`). **Without C's** the explorer answers `503` to every search.
   - **A server installed for the first time from a commit that has B and C needs neither.** That is a reason to land them before the first installation, if the dates allow it, and not a reason to delay the installation.
   - The Windows agents need nothing and are not upgraded for this.

## Security considerations

- **What it closes.** An agent cannot leave the rules of its platform by saying that it is another, and no running service can change the platform it enrolled with.
- **What it does not.** Whoever has an enrollment token can enroll as any of the three. It could already send whatever events it liked.
- **What leaves for the AI's vendor.** Nothing of a Linux event, from the first version that takes one (§Data contracts §6 lands in part B).
- **Data about people.** Part B stores the names of accounts on a server, the addresses they enter from, and who became whom. ADR-0025 §3 lists them and decides them. A viewer reads the number alone.
- **A compromised api** reads through its view one more kind of name. It writes nothing more.
- **Text that an attacker chooses.** The name somebody tries by SSH arrives only when the account exists, and the account somebody asks sudo for only when the agent finds it. What arrives is shown as text.

## Acceptance criteria

**[I]** `services/ingest`, **[P]** `services/api`, **[N]** `services/ai`, **[W]** `dashboard`, vitest in `ts-ci`; **[D]** the bundle's tests in `deploy-ci`; **[E]** the elevated gate.

- **platform_ac_001 (each event carries its platform) [I], part A.** Of an agent enrolled as `windows`, one event of each class is stored with `platform` `windows`, also when its heartbeat says `linux`. A row written before the column reads `windows`. With part B, the logon of an agent enrolled as `linux` reads `linux`. A second run of the bootstrap changes nothing. *`platform-ac-001-stored.test.ts`*
- **platform_ac_002 (a rule stays in its platform) [I], part A.** Through ClickHouse and Postgres: one logon that `rule.rdp_logon_from_public_ip` selects raises it from a `windows` row and nothing from a `linux` or an `other` one, the three alike in all else. Ten that `rule.failed_logon_burst_from_source` counts, the same; and nine of `windows` with one of `linux` raise nothing. The reverse, in the evaluator: each of the 69 rules, with its product set to `linux`, selects none of the positive cases of its own fixture. The loader still refuses `product: linux`. *`platform-ac-002-rules.test.ts`*
- **platform_ac_003 (the user, by platform) [I], part B.** From a `linux` agent, a logon with the user `1000`, one with `0`, one with `-` and a name, and one with `1000` and `-` for its name are stored. The same four from a `windows` agent are `400`, and so is a logon of Windows' own form with a user of digits alone. From a `linux` agent, `400` for: a SID, `01000`, `4294967295`, Windows' shape, a process, a connection. Each refusal stores nothing of its request, its good events included, and the log has the reason and nothing of the event. *`platform-ac-003-user.test.ts`*
- **platform_ac_004 (the outcome, by platform) [I], part B.** Each of the four words is stored from `linux`, and `''` for an accepted logon. So is a sudo's target of `<withheld>`, and one of `-`. `400` for: a fifth word; a refusal with none; an accepted one with one; one with `status_code`; `no_such_account` with any name but `<withheld>`; `sudo` with no target, or with an address; `ssh` with a target. A refusal of `windows` still needs its two codes. The examples of CGES validate and pass the wire. *`platform-ac-004-outcome.test.ts`*
- **platform_ac_005 (an agent that says another platform) [I], [W], parts A and C.** An agent enrolled as `windows` whose heartbeats say `linux` keeps sending processes, and the rules read them. The log says it once for ten heartbeats, and again when it changes back and forth. As ingest's runtime role, an `UPDATE` of `enrolled_platform` is refused. The page shows both. *`platform-ac-005-enrolled.test.ts`, `platform-ac-005-page.test.tsx`*
- **platform_ac_006 (a platform it does not know) [I], part A.** Agents that enroll as `macos`, `Windows`, an empty-looking text and a text of 300 characters are `other`: their heartbeats are `200`, their `last_seen` moves, and any event is `400`. *`platform-ac-006-other.test.ts`*
- **platform_ac_007 (the AI leaves Linux out) [N], [W], part B.** With the triage on, a batch of events of both platforms: those of `linux` read `not_rated`, `other_platform`, one that arrived two days ago among them; the filter is not called for them; no text, map or act of theirs exists; and those of `windows` get what they got without the others. With the view lacking the column, the reader ends with a line that names it. The page of a computer whose events not rated are all of that reason has the sentence and no warning. With one of another reason among them it warns, and its count has that one alone. The mark offers no copy. *`platform-other.test.ts`, `platform-ac-007-ai-words.test.tsx`*
- **platform_ac_008 (a Linux server that goes silent) [I], part B.** An agent enrolled as `linux` that says it is a `server` and falls silent raises `cg.agent_silent` at 15 minutes, once. One that said `stop` raises `cg.agent_stopped` at 5. One that said `shutdown` raises neither. *`platform-ac-008-silence.test.ts`*
- **platform_ac_009 (Windows as before) [I], [E], parts A and B.** The fixtures and the scenarios of the 69 rules raise what they raised, with no expected value changed in any test. In the elevated run, `detect_ac_001` raises its one alert and the marquees pass, and the rows of the run read `windows`. *The tests that exist.*
- **platform_ac_010 (a server already installed) [D], parts B and C.** On a stack as the version before left it, with events in it: after the migrations alone, detection and the heartbeats go on and the old rows read `windows`. With each documented step the rights are those of a new installation, as its check prints them; the AI's reader starts after B's, and the explorer answers after C's. Without B's the reader ends with its line, and without C's the explorer is `503`; the alerts and incidents are `200` in both. *`deploy/docker/test/upgrade.test.mjs`*
- **platform_ac_011 (who reads the account that sudo turned into) [P], part C.** An analyst and an admin read it in the explorer and in the timeline. A viewer gets `null`, and the query that ClickHouse logged does not name the column. `deploy_ac_004` and `deploy_ac_007` assert every right that this SPEC adds, and no other. *`platform-ac-011-target.test.ts`*

**The exam's record** is checked at the landing of B and not by a test that stays, since a later change of the filter may end it on purpose: `git diff --quiet` between `main` and the branch over the paths of §6 returns 0, and `readEvaluation()` says `passed` on both.

## Harness

- **The trap of the test client.** The client of ingest's tests enrolls as `linux` when a test does not say (`services/ingest/test/helpers/test-client.ts:111`) and sends as `linux` (`services/ingest/test/helpers/test-client.ts:147`). With part A every test that sends events through it would get `400`. **Its two defaults change to `windows` in the same pull request,** and a test that wants Linux says so. One relies on the second default and will say so too: `services/ingest/test/renew-ac-011-what-the-agent-sends.test.ts:42-47`, which enrolls as `windows` and expects the heartbeat to write `linux`.
- `services/ingest/test/helpers/eval.ts` builds events by hand: its builders gain `platform: "windows"`.
- `0019_agent_platform` becomes the last migration with part A, and `0020_enrolled_platform_read` with part C. The test that runs the last ones again names each (`services/api/test/deploy-ac-004-005-postgres.test.ts:1321`, `:1451`), and both are idempotent for it.
- **The bundle's tests hold two lists of columns.** `API_EXCLUDED_COLUMNS` (`deploy/docker/test/lib.mjs:54-62`), what the api's view lacks, gains `platform` with part A, for good, and the three of §4 from part B until part C takes them out. `AI_COLUMNS` (`deploy/docker/test/upgrade.test.mjs:92-96`), what the AI's view has, gains `platform` with part B, and its count goes from 32 to 33 (`:395`).
- The scenarios under `harness/scenarios/` are of Windows and say nothing: their rows take the column's default.
- Addresses in tests are of the documentation ranges, and accounts have made-up names.

## Risks

| Risk | Mitigation |
|---|---|
| An upgrade step is forgotten, and the AI's reader (B's) or the explorer (C's) stops | Both landed before the first installation if the dates allow it; otherwise a check that prints the rights, and a line of its own in the release's notes |
| A test that expected an alert goes quiet because its events are taken for Linux's | They are refused and not ignored, so it fails loudly (*Harness*) |
| The new reason, or the platform, is written in the filter, and the exam is void | §6 names the two files; the landing check |
| An agent of Windows whose text is not exactly `windows` cannot send events | The agent writes it from a constant (`agent/cg-agent/src/lib.rs:659-669`); platform_ac_009 enrolls the real one |
| The logons of a server on the Internet fill the table | They follow the class's period. How many come in a day is measured before the agent's SPEC (ADR-0025 §11) |

## Open questions

| # | Question | Who decides | Reopen |
|---|---|---|---|
| 1 | **The first rules for Linux.** ADR-0025 Open question 8 proposes two over logons. With them: the loader takes `linux`, the folder `rules/linux/` is read beside `rules/windows/` (`services/ingest/src/config.ts:232-236`), and the fields get names of their own, since `EventID` and `SubStatus` are Windows' | The threats, Manuel. The fields and the folder, Claude Code | A week of real logons |
| 2 | **A Linux logon in the drill, the export and the report,** whose lines speak of a code and a detail (`services/api/src/forensic/report.ts:57`) and, on an incident's page, put a backslash before the name (`dashboard/src/components/incident-detail.tsx:156`) | Claude Code; the sealed evidence gains members and loses none (ADR-0016) | The first rule of 1 |
| 3 | **macOS** is `other`: seen alive, and nothing more | Manuel, product scope | He asks for it |
| 4 | **An alert for an agent that says another platform than its own** | Manuel, a new threat covered | One is seen in real use |
| 5 | **A filter by platform, service or outcome in the explorer** | Claude Code | An analyst asks |
| 6 | **The AI rates Linux** | Manuel: it needs a list, questions and an exam of its own (ADR-0024 §9) | The investigator is in use |
| 7 | **The two upgrade steps as a script of the bundle** and not blocks to paste | Claude Code | The first upgrade of a real server that needs it |

## Decision record

1. **The platform of the enrollment, and not the one of each heartbeat.** *Discarded:* the heartbeat's, with which an agent leaves its rules with one word; and one bound to the token, which an admin would have to choose for each.
2. **The agents that exist read `windows`.** *Discarded:* copying what they last said, which is the text that point 1 does not trust.
3. **The platform in each event's row,** with a default. *Discarded:* looking the agent up at each read. A correlation's window would need the join, and a row would not say by itself what it is.
4. **A refusal, and not a silent drop,** of an event that its platform may not send. *Discarded:* storing it with no rule over it, which hides a fault of the agent; and dropping it with a `200`, which hides it better.
5. **Linux sends logons alone.** *Discarded:* taking its processes and connections now, with numeric users. What they carry about people is not decided, and a form that is taken before that is a form that somebody uses.
6. **The gate in one function,** before a field is read. *Discarded:* two lists of rules, one for each platform, which a caller could mix.
7. **The loader stays shut to Linux.** *Discarded:* opening it with Windows' fields. A rule that asks a Linux logon for its `EventID` would load and mean nothing.
8. **New members for the outcome, the service and the target.** *Discarded:* words in `status_detail`, which changes what it means; and the target in `user.domain`, which is not a domain.
9. **The AI's gate reads its own view.** *Discarded:* a right on the agents' table, which ADR-0022 gives for the id and the host name alone, so that it would be one more amendment.
10. **The reason `other_platform`,** and not one of the five of SPEC-038: they are the filter's, and the filter is not asked. **It does not warn.** *Discarded:* the warning of the other reasons, which on a Linux server would be there every day and teach people to pass over it.
11. **The AI's gate lands with the logon,** in part B. *Discarded:* with the pages, in part C, which leaves a version that takes a Linux logon and lets the AI read it; and in a part of its own before B, one landing more for a version in which nothing is seen.
12. **Part A refuses at once** the events of an agent that did not enroll as `windows`. *Discarded:* taking them with a line in the log until part B. They would be stored as events of a platform whose form nobody has decided, for agents that do not exist.

## Effect on other documents

- **By scope:** SPEC-016 §Data contracts §1 and SPEC-030 §Operational §1 (a rule selects events of its product alone); SPEC-018 §Operational §1 and SPEC-034 §Data contracts §4 (one more column in each read); SPEC-020 §Operational §7 (a third shape; digits alone refused from Windows); SPEC-025 §Operational §1 (the enrollment writes one more column) and §2 (one more check of a heartbeat, after the signature); SPEC-026 §Data contracts §1 and §3 (one more column of `agents` for the api, and in the agents' answers); SPEC-032 §Data contracts §3 and §Operational §1 (three members, and the one that a viewer does not read); SPEC-036, its Amendment 2026-12-25 §1 (`host_state` on Linux); SPEC-039 §Data contracts §2 and §3 (the reason, and the view's column), §Operational §1 (such an event is marked before the filter is asked, whatever its age) and **§Operational §11 (a computer's page does not warn of that reason)**; SPEC-023 §Operational §4 with `deploy_ac_004` and `deploy_ac_007`.
- **SPEC-006, SPEC-021 and SPEC-038 do not change.** Neither does ADR-0012: no sentence of it says that a rule reads the events of every platform.
- **The amendments of the ADRs** are ADR-0025's, *Effect on other documents*.
- **With the code:** `docs/operations/upgrade.md`; `docs/security/data-inventory.md:241` (the agent's platform) and its logons; `docs/operations/data-protection.md` (what a Linux logon holds); `rules/linux/README.md`; `schemas/cges/v0.1/`; both catalogs.

## Amendment 2026-12-31: what the code of part A found

No requirement changes. Five sentences named less than there is:

1. *Harness*, on `eval.ts`: `services/ai/evaluate/raises.ts` builds events for ingest's evaluator too, and gains `platform: "windows"`. It is outside the paths that the exam's record is tied to (§6).
2. *Harness*, on the bundle's two lists of columns: a third is `EXCLUDED` in `services/api/test/explore-ac-010-readonly-user.test.ts`, and goes as `API_EXCLUDED_COLUMNS` does.
3. *Effect on other documents*, *With the code*: `docs/operations/agent-identity.md` too, whose list of the reasons for a refusal is closed; and `docs/operations/data-protection.md` gains the agent's platform with part A, not with the logon alone.
4. platform_ac_002: the evaluator's half is in `rules-ac-002-fixtures.test.ts`, where the fixtures become events, and the loader's in `rules-ac-001-loader-contract.test.ts`.
5. platform_ac_009: `detect_ac_001` gains one assertion, that its rows read `windows`.

**A limit of §Operational §2.** The line that says that an agent speaks of another platform is written once its row is updated. An agent whose every request is refused never gets it: each of its refusals is in the log with `event_not_of_platform` and the platform of its enrollment.

## Amendment 2026-12-31, the second: what the code of part B found

No requirement changes. What the text left open, or named short:

1. **§Data contracts §4.** A member that the table does not name is dropped and not refused, as from Windows (the source's host name, for one). The lengths are in characters and not in the units of UTF-16.
2. **§Data contracts §6,** on the computer's page. SPEC-039 §Operational §11 calls an agent an old one when half of its events not rated had no command line. That half is now of the events that the page warns of, without `other_platform`.
3. **§Operational §6,** the step of the AI's view. *The accounts of the schema `ai`*, the step that runs before the migrations, has what a new installation has, so it gains the column too. On an installation that has the accounts already it grants the column and leaves the view without it, and its check prints what a new installation prints. So the new step is needed there all the same, and its own check looks at the view. The statements were run on ClickHouse 24.8.14.39 on 2026-12-31: over a store as `main` left it, twice; over one with no account of the AI; and over a new one. The rights and the view came out the same each time.
4. **The reader's check at its start** asks for the column by its name beside whatever there is, and not in its place: a right that is missing on another column still ends it.
5. *Harness*, on the bundle's lists of columns: a fourth is `COLUMNS` in `services/api/test/triage-ac-004-clickhouse-user.test.ts`, and goes from 32 to 33 as `AI_COLUMNS` does.
6. **platform_ac_008 asks for no code,** as *Context* 6 says: it passes on part A, and stays to hold it.
7. **platform_ac_010** brings up a stack of its own with the initialisation of ClickHouse as the version before has it, and takes from the stores what the version before did not have. Its images are the commit's: it is no evidence of an upgrade between two releases.

## Amendment 2027-01-01: what the code of part C found

No requirement changes. What the text left open, or named short:

1. **§Operational §6,** the step of the api's view. *The api's ClickHouse user reads no command line*, the step that makes that view, has what a new installation has, so it gains the three columns too. On an installation that has the view already it grants them and leaves the view without them, and its check prints what a new installation prints. So the new step is needed there all the same, and its own check looks at the view. The statements were run on ClickHouse 24.8.14.39 on 2027-01-01: over a store as part B leaves it and over one as `main` left it, twice each; and over a new one. The rights and the view came out the same each time.
2. **§Operational §6,** *without C's*. An incident's *Timeline* is refused as the explorer is, since its query is the same. So is a viewer's, whose query reads the service and the outcome.
3. **§Operational §4,** the words that it leaves open. An accepted logon reads *Accepted*; a refused one *Refused:* and *no such account*, *wrong password or key*, *not allowed* or *reason not known*. What is `-` in a logon, as not known, is shown as a dash, or not at all when it is the name; beside a domain that is known, which only a logon of Windows has, the name stays as `-` after the backslash, as before. The row of the table takes away the type and the codes alone, so a logon by SSH still says where it came from and how, the second under *Method*; a sudo has neither, and shows neither. A word for the outcome that the page does not know, of a later version, is shown as it came. An agent that enrolled as `other` reads *enrolled as another platform*, since the server keeps no text of it, and only once it says `windows` or `linux`: any other text is what it enrolled as.
4. **Three tests that no criterion names.** The rows of §Operational §4 that are an event's are in `dashboard/test/platform-linux-logon.test.tsx`, and `enrolled_platform` in the agents' answers in `services/api/test/dashapi-ac-008-agents.test.ts`. The `503` of point 2, to each role and on both of the api's routes, is in `services/api/test/platform-ac-010-without-the-step.test.ts`: the stack's test asks as an admin, and for a search alone.

## References

- [ADR-0025](../adr/0025-linux-agent.md), and the documents named above in [the ADR catalog](../adr/README.md) and [the SPEC catalog](README.md).
- [Threat model](../security/threat-model.md). [Roadmap](../product/roadmap.md), *On servers of his own*.
