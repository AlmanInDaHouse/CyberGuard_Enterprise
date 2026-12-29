# SPEC-041: The command line, shown to an analyst or an admin who asks for it

- **ID:** SPEC-041
- **Title:** The command line, shown to an analyst or an admin who asks for it
- **Status:** Accepted
- **Depends on:**
  - The Amendments 2026-12-29 (SPEC-041) of ADR-0020 (who sees the line), of ADR-0015 (the api's second view) and of
    the threat model. Manuel ratified them on 2026-12-29.
  - SPEC-021 (the line, what is hidden in it, its three markers, and §Data contracts §7, the api's view).
  - SPEC-009, SPEC-010, SPEC-026, SPEC-031 and SPEC-032, which it extends by scope (*Effect on other documents*).
- **Authors:** Manuel (project owner; the decision of 2026-12-29), Claude Code (proposal and implementation)

## Context

1. **The line is stored and no page shows it.** ClickHouse keeps the command line of each process start for 365 days
   (ADR-0020 §2). The api cannot read it: its user reads the view `cyberguard_api.cges_events`, which has no such column
   (SPEC-021 §Data contracts §7). An alert whose rule is about the line (SPEC-040) cannot be judged without it.
2. **Manuel's decision, 2026-12-29:** "La línea de comandos la ven analistas y administradores en la alerta, el
   incidente y el explorador, y queda registrado quién la mira. Un viewer no la ve, y no sale por correo ni webhook."
3. **The first surface that shows the line states its access rules in its SPEC** (ADR-0020 §4 and §Compliance). This is
   it: an investigation of the AI may show pieces of a line, never the line (ADR-0020 Amendment 2026-12-26).
4. **A line is text that its author chose,** an attacker among them. It is also personal data: it names files, people
   and accounts, and can hold a secret that the agent's list does not know.
5. **The drill has no time bound and no cap** (`services/api/src/read/queries.ts:471-501`; SPEC-032 Open questions 3).
   **The explorer has no page for one event:** its table's row, which an incident's *Timeline* tab shows too, is all.

## Scope

**In scope:** three routes of the api; a second view in ClickHouse, with its upgrade step and its twin in the dev stack;
the audit action `command_line.read`; the alert's page, the incident's (both tabs) and the explorer.

**Out of scope:**

- **The SID of a process's user.** Nobody asked to see it, and no route gains it.
- **Email, the webhook and playbook records.** SPEC-021 §Data contracts §6 keeps the line out of them already.
- **The forensic export and the report.** Both seal the drill's rows (ADR-0016 §1). The product keeps no copy of either,
  and whoever saved one has it with no period: a line in it would outlive its 365 days where nothing can delete it. The
  drill does not gain the line, the seal does not change, and the incident's page says so.
- **A suppression's condition on the line:** SPEC-040 Open questions 2.
- **The AI's texts** and **a search by the line's text:** *Open questions* 1 and 2.

## Data contracts

### §1 The second view

`cyberguard_api.cges_events` does not change, so no query that carries a user's filters can name the line. The bundle's
initialisation adds, after it:

```sql
CREATE USER IF NOT EXISTS cg_api_line_view IDENTIFIED WITH sha256_hash BY '<64 zeros>' HOST NONE;
CREATE SETTINGS PROFILE IF NOT EXISTS cg_api_line_view_limits
  SETTINGS additional_table_filters CONST, parallel_replicas_custom_key CONST TO cg_api_line_view;
CREATE ROW POLICY IF NOT EXISTS cg_api_line_events ON cyberguard.cges_events
  FOR SELECT USING class_uid = 1007 TO cg_api_line_view;
GRANT SELECT(
  org_id, agent_id, event_id, class_uid, activity_id, time, process_command_line,
  process_cmd_line_redacted, process_cmd_line_possibly_truncated, process_kernel_record_unavailable
) ON cyberguard.cges_events TO cg_api_line_view;
CREATE VIEW IF NOT EXISTS cyberguard_api.process_command_lines (
  org_id String, agent_id UUID, event_id UUID, time DateTime64(9, 'UTC'),
  process_command_line String, process_cmd_line_redacted Bool,
  process_cmd_line_possibly_truncated Bool, process_kernel_record_unavailable Bool
) DEFINER = cg_api_line_view SQL SECURITY DEFINER AS SELECT
  org_id, agent_id, event_id, time, process_command_line, process_cmd_line_redacted,
  process_cmd_line_possibly_truncated, process_kernel_record_unavailable
FROM cyberguard.cges_events WHERE class_uid = 1007 AND activity_id = 1;
GRANT SELECT ON cyberguard_api.process_command_lines TO cg_api;
```

A row is a process's start. These statements ran on 2026-12-29 on the pinned ClickHouse, 24.8.14.39, before the table
existed, as the initialisation runs them. In the dev stack the api reads the table's own database, so the same view goes there with no `DEFINER`, as
`cyberguard.process_command_lines`, from a new folder `infra/dev/clickhouse/init/` that the dev compose mounts and, for a
volume that exists, by a command of its README.

### §2 The routes

| Route | Answers | Events |
|---|---|---|
| `GET /v1/alerts/:id/command-lines` | `200 { items: CommandLine[], more: boolean }` | the alert's `source_events` |
| `GET /v1/incidents/:id/command-lines` | the same | the `source_events` of the incident's alerts, as the drill has them |
| `GET /v1/events/:id/command-line` | `200 CommandLine` | that event, with `agent_id` and `event_time` in the query string |

- An event is named by its agent and its id, since an enrolled agent can send another's event id. The agent is the alert's, the incident's or the request's. The store keeps one row for each org, time and id
  (`clickhouse-bootstrap.ts`), so an agent that sends another's id with its very time takes that row's place, there and in
  every other page: this route then answers that there is no such event, and shows nobody else's line.
- `agent_id` and `event_time` are both required, written as an explorer's row has them
  (`YYYY-MM-DD HH:MM:SS.nnnnnnnnn`), each once. No other parameter is taken.
- `items` are in the drill's order, `(time, event_id)`, at most **500**; `more` says that there were others.

| Member of `CommandLine` | |
|---|---|
| `agent_id`, `event_id`, `event_time` | strings, as in the explorer's row |
| `state` | `line`; `unknown`, when the agent had no record of it; `empty`, when it was empty at the source or its 365 days have passed, which are not told apart (ADR-0020 §2) |
| `command_line` | the text exactly as stored when `state` is `line`, else `null` |
| `redacted`, `possibly_truncated` | booleans, the stored markers: something was hidden; the end may be missing |

**An event that is no process start has no item,** and neither has one that the store no longer holds: the lists do not
tell the two apart, and the third route answers `404`. An alert that cites no event answers an empty list.

### §3 The refusals

`401 unauthorized`; `403 forbidden` for a viewer, with its `access.denied` row, as every route refuses a role (SPEC-008
Amendment 2026-10-16); `404 not_found` for a malformed `:id`, or an alert, an incident or an event the org does not have;
`400 bad_request` for a parameter that §2 refuses; `429 rate_limited`; `503 unavailable` when a store cannot answer.
Every answer carries `Cache-Control: no-store`, and no route has a `HEAD` form.

### §4 The audit row

One action, `command_line.read`, so that one filter of the audit view gives every look. The row has the session's user
and org, the source address and the request's id, outcome `ok`, and `target_id` the alert, the incident or the event.
Its `detail` holds strings: `of` (`alert`, `incident` or `event`), `agent_id`, `events` (the items answered) and `lines`
(those whose `state` is `line`). It never holds a line, a piece of one or its length. Each `200` writes one row, also
when it gives no line.

## Operational

1. **The roles.** An analyst and an admin, on the three routes. No answer of another route changes for any role. A viewer
   still sees which rule fired and its title, which tell the kind of line and not its text.
2. **The order.** The session; the role; the `:id` and the parameters; the rate; the alert or the incident in Postgres;
   the lines in ClickHouse; the audit row, committed; the answer. If the row cannot be written, the answer is `503` with
   no line. The row says that the lines were sent, not that they arrived.
3. **The limits,** constants of the api: 60 reads a minute for each user, the three routes together, on a counter of
   their own (`rl:lines:<user_id>`); 500 lines; the explorer's 15 seconds and 200 000 000 rows read, sent with each query.
4. **The query.** One fixed statement on `process_command_lines`, each value a typed parameter, the org the session's,
   with the setting `final`, without which an event delivered twice comes back twice. For an alert or an incident it
   reads from one hour before the earliest of the alerts' `event_time` to five minutes after the latest. No cited event
   is outside: a correlation's window is at most an hour (SPEC-034 §Data contracts §2), and an alert from before
   migration 0004 has its time to five minutes. At 585 rows a second that is some 3.3 million rows at most.
5. **No other copy.** The api keeps no line after its answer. An error on these routes is logged with its type and code,
   never its message. The dashboard's server and the browser keep none after the answer and the page.
6. **The dashboard.**
   - **One click.** No page asks for a line when it opens. For an analyst or an admin, the alert's page and the incident's *Events* list, when it holds a process start, have one button, *Show command lines*, which asks for all of theirs at once. In the explorer and in the
     *Timeline* tab each process start's row has the button, for that one. *Hide* takes the text away.
   - An alert has no button when its rule is known to be of another class, or is built in.
   - **Beside the line,** by the markers and never by its text: something was hidden; the end may be missing. In words
     for the rest: not known; empty or expired; no command line, or no longer kept; the first 500 of more. In an
     incident, that lines are in neither the export nor the report.
   - **The text is shown as text:** no element, link or colour is made of it. It wraps and is never shortened, and reads
     from left to right in the order of its characters. Each character of Unicode's categories C and Z but the space (control, bidirectional, odd blanks), each with
     its property `Default_Ignorable_Code_Point` (invisible) and the blank Braille pattern U+2800 show as their code, `U+202E`, in a mark apart from the text.
   - ***Copy*** puts on the clipboard the text exactly as the api gave it. Beside it the page says that whoever started
     the program wrote it, and not to paste it in a console.
   - **The handlers:** `GET` of `/api/alerts/<id>/command-lines`, `/api/incidents/<id>/command-lines` and
     `/api/events/<id>/command-line`, made as that of the AI's copy: another site is refused by `Sec-Fetch-Site`, the
     session cookie and `X-Forwarded-For` alone go to the api, `HEAD` is `405`, all is `no-store`. Their addresses hold
     ids and a time, which name no person (SPEC-032 §Operational §5).
   - **The audit view** says *Reading command lines* beside the action.
7. **Installation and upgrade.** A new installation gets §1 from `10-users.sh`; an installed one from a step of its own in
   `docs/operations/upgrade.md`, after *The api's ClickHouse user reads no command line* and before the new api starts,
   with a check that prints the rights. Without the step the three routes answer `503` and nothing else changes. No
   variable, secret or port is added. No path of the elevated gate is touched.

## Security considerations

- **What it opens.** An analyst or an admin reads, by asking and one record at a time, what was run on any computer of
  their org in the last year. Each look is a row that no runtime role can change or delete, and an admin reads it.
- **A compromised api** reads through the second view every command line the store keeps, at once and with no audit row.
  Until now it could read only pieces, in what the AI's copies show. It still writes nothing in ClickHouse and reads no SID
  of a process's user. Nothing cheap bounds it, by what the pinned version showed on 2026-12-29:
  - a quota on the view's user counts nothing: a quota is of who signs in;
  - a quota of rows on `cg_api` is passed by one row that joins all the lines;
  - a quota of bytes on `cg_api` holds, and counts all that the api reads. The explorer's limits let one user ask for
    1 800 000 rows an hour, so a quota that never stops an analyst bounds little, and a tighter one stops everybody;
  - ClickHouse's `query_log` is no witness: with `log_queries = 0`, which `cg_api` may send, a query leaves no row.

  It is disclosed, and Manuel's yes to the threat model's amendment accepts it. *Open questions* 3 has what would bound it.
- **Hostile text on a screen and a clipboard.** It cannot act in the page. Pasted in a console it can, and no exact copy
  is harmless; the page says so.
- **A secret the agent did not know** is shown as it was typed (SPEC-021, *What is not hidden*).
- **The leg between the dashboard and the api** carries lines in clear, on the host's internal network (R13).

## Acceptance criteria

**[A]** `services/api` and **[W]** `dashboard`, vitest in `ts-ci`; **[D]** the bundle's tests in `deploy-ci`.

- **cmdview_ac_001 (the roles) [A].** On each route: `200` to an analyst and an admin, `401` without a session, and to a
  viewer `403` with one `access.denied` row and no query to ClickHouse. With a marked word in the stored lines, no answer
  of the alert, the incident, the drill, the search, the timeline, the export or the report holds it, for any role.
- **cmdview_ac_002 (an alert's lines) [A].** A line; one hidden in part; one cut; one unknown; one empty; one emptied by
  its time-to-live: each `state` and marker as §2 says. A connection, a logon, a process's end and a deleted event have no
  item. An event stored twice comes once. Another agent's event with the same id does not come. An alert with no event
  answers an empty list; another org's alert, `404`.
- **cmdview_ac_003 (an incident's lines) [A].** The items are the process starts of the drill's answer that the incident's agent sent, in its order; another agent's
  event with a cited id, which the drill shows, has none. Of
  501, the first 500 come and `more` is true; of 500, all, and it is false.
- **cmdview_ac_004 (one event) [A].** The event's line by its agent and time; `404` with another agent, another time or
  another org, for a connection and for an end; `400` for each malformed, absent, repeated or unknown parameter, with no
  query. A line with quotes, line breaks, control characters and 1024 units comes back equal to the stored one.
- **cmdview_ac_005 (the record) [A].** Each `200` writes one row as §4 says, committed before the answer, also with no
  line; `400`, `404`, `429` and `503` write none. When the row cannot be written the answer is `503` and holds no line. No
  table of Postgres holds the marked word afterwards.
- **cmdview_ac_006 (the limits) [A].** A user's 61st read in a minute is `429`, the three routes together, and the
  explorer's searches do not count. The query ClickHouse logged holds §Operational §4's settings and bounds. Over a table
  of 20 days, an alert's read and an event's take less than a fifth of its rows.
- **cmdview_ac_007 (nothing kept, nothing logged) [A].** `no-store` on every answer and no `HEAD`. With ClickHouse failing
  with a message that quotes a line, `503`, and no line of the api's log at `trace` holds the marked word.
- **cmdview_ac_008 (the rights) [A], [D].** With the bundle's statements, as `cg_api`: the three routes answer, an event
  stored twice once; both views
  refuse `process_user_uid` and `subject_user_sid`; the first still lacks the line and the markers; the second gives no
  row of another class or activity; and no setting tells what a column that a view lacks holds, asked as cmdline_ac_013
  asks. Nobody signs in as `cg_api_line_view`.
- **cmdview_ac_009 (the upgrade) [D].** The documented step, on a stack without the second view, gives the rights of a new
  installation, as its check prints them. Without it the three routes answer `503`, and the alert, the incident and the
  explorer `200`.
- **cmdview_ac_010 (who is offered it) [W].** A viewer has no button on any page. For an analyst, opening each page sends
  no request for a line, one click sends one, and a change of status sends no other. The alert of a connection's rule and
  that of a built-in rule have no button. *Hide* takes the text out of the document.
- **cmdview_ac_011 (the text) [W].** From a file of hostile lines (markup, an address, bidirectional, control and invisible
  characters, 1024 units with no blank): the page gains no element or link of their making, each such character shows as
  its code, the text is whole, and the clipboard receives a text equal to the api's. A typed `<redacted>` with the marker
  false is not announced as hidden. Each state, `more` and an incident's note on the evidence have their words.
- **cmdview_ac_012 (the handlers and the audit view) [W].** Another site is `403`, no session `401`; the api gets the session
  and `X-Forwarded-For` alone; its refusals pass by status and code; `HEAD` is `405`; all is `no-store`. The audit view
  names the action in words.

## Risks

| Risk | Mitigation |
|---|---|
| One click for each row is slow for a hunt in the explorer | *Open questions* 4 |
| `command_line.read` rows are kept without a period | SPEC-026 Open questions 1, the retention of `audit_log` |
| The staff notice says that no page shows a command line | It changes with the code; a client that gave it to its staff gives the new one before the upgrade |

## Open questions

1. **The line in the AI's texts.** An investigation shows what ADR-0024 lets it. **Reopen:** the investigator's SPEC, if
   an analyst has to leave its page to read the line.
2. **A search by the line's text.** It puts the line behind a user's filter, and pieces of it in the audit log with no
   period. **Reopen:** a pilot that asks for it, or a hunt that the image, the parent and the time cannot do.
3. **A sign-in of its own for the second view, with a quota of bytes,** which would bound a compromised api to so much an
   hour. It is a new secret of the deployment, which is Manuel's. **Reopen:** a buyer or a penetration test asks for it.
4. **All the lines of an explorer's page with one click.** **Reopen:** a pilot's analysts open many in a row.

## Decision record

1. **Who sees it, where, that it is recorded, and that no email or webhook has it:** Manuel's (*Context* 2). The rest is
   Claude Code's, each with what it discarded.
2. **A second view.** Discarded: the line as a column of the first, which every search could then name.
3. **Routes of their own.** Discarded: a member of the drill's and the explorer's rows, which would put the line in the
   sealed evidence and make each page a reading.
4. **A click, and not with the page.** A page opens for many reasons and is read again after each triage act, so its row
   would say that somebody opened an alert. With a click it says that somebody chose to look, for a second of an
   analyst's time. Discarded: a click for each line of an incident.
5. **The row after the lines are read and before they leave,** as the export's. Discarded: before the query, as the
   search's, which cannot say how many lines were given.
6. **The event's time asked of the caller.** On 3.5 million rows the read took 16 385 with it, and all of them without it.
7. **One audit action with `of`.** Discarded: three, which three filters would have to gather.

## Effect on other documents

- **SPEC-021** §Data contracts §7, **SPEC-023** §Operational §4 with deploy_ac_007, and **SPEC-032**'s Amendment
  2026-12-25: `cg_api` has the second view besides the first. **SPEC-032** §Out of scope: a search still neither shows nor
  filters the line; its row gains the button.
- **SPEC-026** §Operational §1 gains *Read command lines*, admin and analyst yes and viewer no; its §Data contracts §4
  gains `command_line.read`. **SPEC-008**: `detail` gains §4's members. **SPEC-009** NFR-009-004: these reads write a row.
- **SPEC-010** and **ADR-0016** do not change. With the code change: `docs/operations/upgrade.md`; `docs/operations/data-protection.md` (who reads the lines, `cg_api`'s row,
  and **a third use** beside the two it gives: an analyst's investigation); `docs/security/data-inventory.md`;
  `docs/security/security-overview.md` (the stores, and what a compromised api can do);
  `docs/legal/employee-privacy-notice-template.md` §5; `docs/security/product-incident-response.md` (what a compromised api's
  credentials allow); both catalogs.

## References

The documents named above, in [the ADR catalog](../adr/README.md) and [the SPEC catalog](README.md);
[threat model](../security/threat-model.md).
