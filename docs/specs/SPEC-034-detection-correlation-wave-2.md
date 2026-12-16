# SPEC-034: Detection wave 2: thresholds, sequences and the process of a connection

- **ID:** SPEC-034
- **Title:** Detection wave 2: thresholds, sequences and the process of a connection
- **Status:** Accepted
- **Depends on:**
  - Manuel's decisions of 2026-12-15, in chat. Question 1, "B ahora, C en v1.1 (Recomendado)": real
    response (isolating a host, killing a process, a server-to-agent channel) is v1.1's, its ADR
    (ADR-0023, proposed) drafted now and coded after the lab, so no rule here acts on a host. Question 2, "P1-P11 +
    red/logon (Recomendado)": L1 to L3 (a failed-logon burst, a password spray, a success after a
    burst of failures), N1 to N4 (a connection joined to its process) and N6 (an outbound sweep)
    are a wave-2 contract; levels honest; B2 and B3, the command line, parked.
  - SPEC-030 and its code; SPEC-031; SPEC-015; SPEC-016 §Operational §1 and its Amendment
    2026-12-06; SPEC-018; ADR-0013 §1; ADR-0018 §5; ADR-0005 §Harness obligation; the sizing note
    and debts #187 and #188 (`docs/debts.md:76`, `:77`). ADR-0012 §2, §3, §5 and its Amendments
    2026-05-31 and 2026-10-13: three points go to Manuel (*Points for an ADR amendment*).
  - It amends **by scope** SPEC-030, SPEC-031 and SPEC-016 (*Effect on other documents*).
- **Authors:** Manuel (project owner; the decisions of 2026-12-15), Claude Code (proposal)

## Context

1. **One event at a time.** An event meets its class's rules (`services/ingest/src/detect/index.ts:93`
   to `:158`), an alert cites it alone (`alerts.ts:86`); the loader refuses `timeframe`
   (`engine.ts:701`), the pipe (`condition.ts:67`), `Image` on a connection and a logon's account
   fields (`engine.ts:533` to `:553`).
2. **A connection has no image,** only its process's `process_pid` and, when the agent dispatched
   that pid's Launch first, the Launch's `process_uid` (`docs/adr/0018-cges-network-activity-v0-1.md:60`).
3. **A failed logon's account:** `user_uid` is the `TargetUserSid` Windows wrote
   (`agent/cg-agent/src/logon/mod.rs:170`), the name `<withheld>` unless the code names an existing
   account, the wrong password `0xc000006a` among them (`mod.rs:44`, `:155` to `:158`).
4. **The store** is ordered by `(org_id, time, event_id)` (`services/ingest/src/db/clickhouse-bootstrap.ts:95`):
   an org and a time range prune, an agent, pid or address do not. The parent queries read the look-back
   day each cycle, 50.6 M rows each at T (#187); a POST is a part (#188). N is 500; on the
   development host T is about 585 rows a second (`docs/product/sizing-note.md`).

## Scope

### In scope

1. **The process of a connection:** `Image` in `network_connection` rules (§Data contracts §1).
2. **The correlation block,** `event_count`, `value_count`, `temporal_ordered`, within one agent,
   over a window the cursor bounds (§2 to §4); **its alert**, evidence and people data (§5).
3. **Eight rules,** N1 to N4, N6, L1 to L3, with fixtures and scenarios (§6, §7).
4. **Suppressions** over them, `image` on class 4001 (§Operational §2); **the cost,** measured (§3).

### Out of scope

- Correlation across agents [§Open questions 3]; a process older than the look-back or the agent
  [§Open questions 4]; correlation over class 1007, or of more than two steps [a later SPEC].
- A rule that matches a named account [SPEC-030 §Open questions 3]; windows, thresholds or levels
  an operator sets [roadmap §F]; response on a host [v1.1]; the command line [roadmap §B2, §B3];
  new capture, UDP, DNS, Kerberos, 4648, 4740 [an ADR-0018 or ADR-0019 amendment, Manuel's].

## Data contracts

### §1 The process of a connection

Amends SPEC-030 §Data contracts §3 and SPEC-016 §Operational §1 by scope.

- **The field.** `network_connection` gains `Image`, a string: the `image_file_name` of the Launch
  of the connection's process; absent when it does not resolve.
- **Resolution.** To the Launch R (class 1007, `activity_id` 1) with the connection's `agent_id`,
  `process_pid` and `process_uid`, and `connection.time − 24 h ≤ R.time ≤ connection.time`
  (`PARENT_LOOKBACK_SECONDS`, `types.ts:14`). Without a uid the agent did not dispatch the Launch
  first (SPEC-019 §Operational §3), so one stored for the pid is another run's: no image, no guess.
- **No read of its own.** SPEC-016's Launches query (`read-model.ts:328` to `:346`) also takes the
  `(agent_id, process_pid)` of each batch connection with a uid, spans from the oldest of those
  children and connections, less the look-back, to the newest, and returns `process_name`. The
  Terminates query keeps the children's pairs. A batch with such connections and no child runs
  the Launches query alone. The normalized connection gains the actor's `image` and `processName`.

### §2 The correlation block

Amends SPEC-015 §Scope and SPEC-030 §Data contracts §5 by scope. A `network_connection` or
`authentication` rule may carry a top-level `correlation` block, after Sigma's correlation rules;
its `detection` block, unchanged, selects the events counted. Its keys: `type`; `group-by`, one to
three fields; `timespan`, `<n>s`, `<n>m` or `<n>h`; `condition: {gte: <n>}`, with `field` for
`value_count`; for `temporal_ordered`, `sequence: [{block, gte}, {block}]` in its place (§6).

- **`event_count`:** at least `gte` events; **`value_count`:** at least `gte` distinct values of
  `field`; **`temporal_ordered`:** `gte` or more of the first step's block, then one of the second's.
- **Group-by and counted fields:** the category's but `Image`, and two only these keys take,
  `ProcessId` (`process_pid`, class 4001) and `TargetUserName` (`user_name`, class 3002, absent
  when `''`, `-` or `<withheld>`). A detection block naming either stays refused.
- **Refused at load,** naming the construct: another `type`; a correlation in a `process_creation`
  rule; zero or more than three group-by fields, or one outside the vocabulary; a timespan outside
  10 s to 1 h; a `gte` not an integer from 2 to 1000; a `value_count` without `field`, or counting
  a grouped field; `field` or `sequence` where the type takes none; a `sequence` not of two steps,
  naming a block the rule lacks or one block twice, with `gte` on the second step or none on the
  first; `Image` in a correlation rule's block (its window rows are not joined); any other key.
  `timeframe` and the pipe stay refused; the condition passes SPEC-030 §5's check.
- **Only as a correlation:** a rule carrying `correlation` raises no alert per event; its
  `detection` block selects what it counts.

### §3 Evaluation

- **Ends:** the batch's events the condition selects (for `temporal_ordered`, its second step's);
  a resent copy is an end again and writes nothing new (§5). **Groups:** an event's `agent_id` and
  group-by values, none absent; strings lowercased, addresses parsed, numbers as integers.
- **The window of an end E:** its group's events the condition selects (the first step's, by its
  block) with `E.time − timespan ≤ time ≤ E.time` (`< E.time` for the first step), at or before
  the batch's last row in `(arrived_at, event_id)`, each once; E fires when it meets the condition.
  The count is by time: a batch row arriving after E counts when its time is in the window;
  arrival order only picks the alert's end (§5).
- **The cursor's order holds:** only rows the cursor passes with this batch, past the settle
  margin, so a re-run reads the same windows; time is the event's (ADR-0013 §1). An agent's events
  arrive in order (SPEC-017 §Operational §2); one arriving after a later one of its group (a clock
  stepping back) completes no window ending there.
- **One evaluator.** The window's rows are normalized as the forward read's (SPEC-030 §2), their
  blocks run by SPEC-015's evaluator, a pure `correlate(rule, rows, ends)` counting: SQL runs no rule.

### §4 The window read

One query per correlation rule with an end in the batch; a class's rules may share one.

```sql
SELECT argMax(<column>, arrived_at) AS w_<column>, ...    -- the forward read's columns
FROM   cges_events
WHERE  org_id = {org} AND class_uid = {class} AND activity_id = 1
  AND  (time BETWEEN {lo_1} AND {hi_1} OR ...)             -- the ends' windows, merged
  AND  (agent_id, <group keys>) IN ({groups})              -- the ends' groups
  AND  (arrived_at, event_id) <= ({last_arrived_at}, {last_event_id})
GROUP BY agent_id, event_id
ORDER BY w_time DESC, w_event_id
LIMIT 10000 BY w_agent_id, <w_ group keys>
LIMIT 100000
```

- **Group keys:** an integer group-by column as stored, an address as `toIPv6OrNull(<column>)` and
  the ends' values alike (`2001:DB8::5` meets `2001:db8::5`), a string column none (L3's
  `TargetUserName`): the filter merges no less than §3, and `correlate` groups exactly.
- **Ranges:** the ends' `[E.time − timespan, E.time]`, merged where they meet; the key prunes to
  them, and their length times the org's rate bounds the rows read.
- **Copies** collapse by `(agent_id, event_id)`, filter first. The parent queries group by
  `event_id` alone (SPEC-018 Amendment 2026-12-06); a copy keeps its agent, so the agent drops no
  copy and keeps apart an event id another agent reuses. Aggregates are named `w_`, which no
  column is (`read-model.ts:23`).
- **Caps:** 10 000 rows per agent and group keys, 100 000 per query, the newest, where an attack's
  windows end; reaching one logs `detect_correlation_capped` (org, rule) and the windows use what
  was read. An exception after the first rows fails the read (`read-model.ts:182`).

### §5 The alert of a correlation

Reads ADR-0012 §5 and SPEC-030 §Data contracts §10 (*Points for an ADR amendment*, item 2):

```text
dedup_key = "<agent_id>::<rule_id>::<subject>::<bucket_5min of E.time>"
subject, a correlation rule                 = "corr/" + class_uid          e.g. corr/3002
subject, a class 4001 rule that reads Image = "net/" + net_direction + "/" + dst_port + "/" + actor's process_name
subject, any other rule                     = SPEC-030 §10's, unchanged
```

- **One alert per agent, rule and 5-minute bucket,** by the batch's first firing end in arrival
  order. No group value enters the key: groups are addresses and accounts, which ADR-0012's
  Amendment 2026-10-13 and SPEC-030 §10 keep out of a key without a period. Two groups of one
  agent in a bucket are one alert; a lasting burst raises one per bucket, grouped by SPEC-007.
- **Fields** as a single-event alert's, from E; `final_score` is `heuristic_score`.
- **`source_events`:** E, then the newest other events its window counts, at most 20 ids; for
  `value_count` the newest of each other value, for `temporal_ordered` first-step events. The
  drill reads them all, a logon's user shown by role (decision a1, ADR-0015 Amendment 2026-12-15).
- **About people,** as SPEC-030 §Operational §2: no alert row, key, title, incident, notification
  or playbook record holds a logon's name or domain. L2 and L3 read `TargetUserName` in the window
  query and the cycle's memory, and write it nowhere.

### §6 The wave-2 rules

Amends SPEC-030 §Data contracts §7 by scope: 26 rules and these eight, **34**, under SPEC-030's
authoring constraints and file conventions.

| # | `id` | Category | `level` → `severity_id` | Score | Tactics | Techniques | Scenarios |
|---|---|---|---|---|---|---|---|
| 26 (N1) | `rule.lolbin_or_script_host_outbound_public` | network_connection | medium → 3 | 0.65 | command-and-control, defense-evasion | T1105, T1218, T1071.001 | SC052, SC060 |
| 27 (N2) | `rule.office_outbound_nonweb_port_public` | network_connection | medium → 3 | 0.6 | command-and-control, credential-access | T1571, T1187 | SC053, SC061 |
| 28 (N3) | `rule.outbound_to_c2_typical_port` | network_connection | low → 2 | 0.35 | command-and-control | T1571, T1090.003 | SC054, SC062 |
| 29 (N4) | `rule.remote_admin_port_from_unexpected_process` | network_connection | low → 2 | 0.4 | lateral-movement | T1021.001, T1021.002, T1021.006 | SC055, SC063 |
| 30 (N6) | `rule.internal_host_sweep` | network_connection | medium → 3 | 0.5 | discovery | T1046, T1018 | SC056, SC064 |
| 31 (L1) | `rule.failed_logon_burst_from_source` | authentication | medium → 3 | 0.55 | credential-access | T1110.001 | SC057, SC065 |
| 32 (L2) | `rule.password_spray_from_source` | authentication | medium → 3 | 0.6 | credential-access | T1110.003 | SC058, SC066 |
| 33 (L3) | `rule.logon_success_after_failures` | authentication | medium → 3 | 0.65 | credential-access, initial-access | T1110, T1078 | SC059, SC067 |

None is `high` before the lab measures it (§Open questions 2). What each sees; *also raised by*:

- **N1:** a proxy binary or script host reaching a public address. *`rundll32`, `msiexec`
  installers.* `bitsadmin` is not listed: BITS transfers from its service.
- **N2:** Office reaching a public address off 80 and 443: a payload's channel, or SMB leaking an
  NTLM hash. *Add-ins.*
- **N3:** a public address on a default C2, IRC or Tor port; a weak signal, no `Image`. *Tor
  Browser, a hosted Selenium grid (4444), IRC.*
- **N4:** SMB, RDP or WinRM to a private address from a process other than their clients; the
  kernel's SMB (System, no Launch, no image) is left out. *Backup, inventory, RDP managers.*
- **N6:** one process to 25 private addresses in a minute through the TCP stack (a raw-packet SYN
  scan is not seen; browsers reach public ones by dozens; a pid reused inside the minute joins two
  processes). *Inventory and monitoring agents.*
- **L1:** ten failures on one host from one address in five minutes, by source since absent
  accounts' names are withheld; loopback left out, a local service's retries (L2 and L3 keep it: a
  spray or a guess from the host itself is an attack's shape). *A device retrying a stale
  credential.*
- **L2:** wrong passwords for five existing accounts from one address in thirty minutes. *A jump
  host or NAT.*
- **L3:** five wrong passwords for one account from one address, then its success, in ten minutes.
  *A mistyping user; a device on an old password.* A lockout at five or fewer pre-empts it.

`<non-public>` is SPEC-030 §6's list, `<private>` its RFC 1918, 6598, link-local and unique-local
prefixes (seven), each in full in the files, which may use block style:

```yaml
# N1
outbound: {Initiated: 'true', DestinationIp|exists: true}
proxy_binary: {Image|endswith: ['\certutil.exe', '\mshta.exe', '\regsvr32.exe', '\rundll32.exe',
  '\msbuild.exe', '\installutil.exe', '\cmstp.exe', '\odbcconf.exe', '\wscript.exe', '\cscript.exe',
  '\msiexec.exe']}
non_public_destination: {DestinationIp|cidr: <non-public>}
condition: outbound and proxy_binary and not non_public_destination
# N2
outbound: {Initiated: 'true', DestinationIp|exists: true, DestinationPort|exists: true}
office: {Image|endswith: ['\winword.exe', '\excel.exe', '\powerpnt.exe']}
web_port: {DestinationPort: [80, 443]}
non_public_destination: {DestinationIp|cidr: <non-public>}
condition: outbound and office and not web_port and not non_public_destination
# N3
outbound_to_port: {Initiated: 'true', DestinationIp|exists: true,
  DestinationPort: [1337, 4444, 6667, 6697, 9001, 9030, 31337]}
non_public_destination: {DestinationIp|cidr: <non-public>}
condition: outbound_to_port and not non_public_destination
# N4
admin_port: {Initiated: 'true', Image|exists: true, DestinationPort: [445, 3389, 5985, 5986]}
private_destination: {DestinationIp|cidr: <private>}
expected_client: {Image|endswith: ['\mstsc.exe', '\msrdc.exe', '\rdcman.exe', '\powershell.exe',
  '\pwsh.exe', '\winrs.exe']}
condition: admin_port and private_destination and not expected_client
# N6
outbound: {Initiated: 'true'}
private_destination: {DestinationIp|cidr: <private>}
condition: outbound and private_destination
correlation: {type: value_count, group-by: [ProcessId], timespan: 1m,
  condition: {field: DestinationIp, gte: 25}}
# L1
failed_logon: {EventID: 4625, IpAddress|exists: true}
loopback_source: {IpAddress|cidr: ['127.0.0.0/8', '::1/128']}
condition: failed_logon and not loopback_source
correlation: {type: event_count, group-by: [IpAddress], timespan: 5m, condition: {gte: 10}}
# L2
wrong_password: {EventID: 4625, SubStatus: '0xc000006a', IpAddress|exists: true}
condition: wrong_password
correlation: {type: value_count, group-by: [IpAddress], timespan: 30m,
  condition: {field: TargetUserName, gte: 5}}
# L3
wrong_password: {EventID: 4625, SubStatus: '0xc000006a', IpAddress|exists: true}
success: {EventID: 4624, IpAddress|exists: true}
condition: wrong_password or success
correlation: {type: temporal_ordered, group-by: [IpAddress, TargetUserName], timespan: 10m,
  sequence: [{block: wrong_password, gte: 5}, {block: success}]}
```

### §7 Fixtures and scenarios

Amends SPEC-030 §Data contracts §8 and §9 by scope.

- **N1 to N4** keep SPEC-030 §8's single-event cases, `Image` among the keys.
- **A correlation case** lists `events` in arrival order, each with `offset_ms`, an optional
  `agent`, its fields (the category's, `ProcessId`, `TargetUserName`) and an optional `repeat`
  with `every_ms`; and `fires_at`, the indexes of the expanded events at which the rule fires,
  `correlate` running over them alone. Each fixture has: the threshold met exactly; one short;
  that count past the timespan; two groups and two agents each short; a group-by field absent; a
  repeated value (`value_count`); the second step first (`temporal_ordered`).
- **Scenarios** SC052 to SC067: a row may carry its `time` and its `process_uid` beside the Launch
  it joins. A positive one raises its rule alone among the 34, a benign one nothing; no new rule
  matches the existing suites' events.

## Operational

### §1 The cycle

Amends SPEC-030 §Operational §1 and SPEC-031 §Operational §2 by scope:

1. The controls' read; the forward read; the parent queries, whose Launches query also resolves
   the batch's connections (§Data contracts §1).
2. **The window reads (new):** each enabled correlation rule's ends and read (§4), before any alert
   of the cycle is written. A failed read throws: the cursor stays, the driver logs
   `detect_driver_pass_error`, the next pass reads the same batch.
3. Per event in arrival order: the single-event rules; then each correlation rule at which it is a
   firing end, a match whose source event is the end.
4. Scoring, suppression, insert, grouping, notification, playbooks, cursor: unchanged.

### §2 Suppressions

Amends SPEC-031 §Data contracts §2 and §3 by scope, answering its Open question 5. A suppression
applies to a correlation alert when its conditions hold for E's attributes; **a `user_name`
condition never holds for one** (§Open questions 1), so it suppresses no L2 or L3 alert, though
the api takes it, the catalog not marking a correlation rule. **`image` applies to
class 4001 rules,** read on the actor's image, an unresolved one never matching, and a class 4001
alert's `match_fields` gain `image` (`services/api/src/detection/conditions.ts:28`,
`dashboard/src/lib/api/detection.ts:118`, `services/ingest/src/detect/controls.ts:218`). No column,
grant or route changes.

### §3 Cost

- **The join** adds pairs to a query that already reads the look-back day (#187); a batch of
  connections and no child now reads that day, where it read nothing.
- **The window reads,** steady at T, read their ranges over every class: about 40 000 rows for N6,
  180 000 for L1, 360 000 for L3, 1.1 M for L2, under 2 % of the parent queries' 101 M, from the
  newest parts, before merges (#188). §4's caps bound what is returned.
- **Measured** (corr_ac_012): `services/ingest/bench/detect-sizing.ts` on the development host at
  T, N = 500, f = 0.1 %, Session 110's class shares, 0.01 logons a second per endpoint, one L1
  burst and one N6 sweep a minute as canaries. It passes when the sizing note's #35 thresholds hold
  for both canaries (lag p95 ≤ 25 s, drift ≤ 5 s) and the cycle's p95 is at most 1.2 times the
  run's without the wave-2 rules; each query's rows, time and memory go in the handoff. Failing,
  the rules do not land; the reopen is #187's table (Manuel's) or *Points* item 3. The release
  measures again on SPEC-023's Linux baseline.

### §4 Landing and gates

1. `Accepted` once Manuel has ratified ADR-0012's Amendment 2026-12-16, written on this branch
   for *Points for an ADR amendment* 1 to 3, and it has landed (contract before code); §Open
   questions 1 is answered. The code follows SPEC-030's on `main`; the anchors into
   `services/ingest/src/detect/` cite that code on `feat/s122-v1-batch` (`1014cc4`), checked again
   when it lands.
2. It touches `services/ingest/src/detect/` and `rules/windows/`: the elevated gate runs
   (detect_ac_001 over 34 rules, net_ac_010, auth_ac_013); corr_ac_012 passes before landing.

## Security considerations

- **A person's account.** L2 and L3 group and count by user name, as Manuel answered (§Open
  questions 1); no rule or suppression matches a named account, nothing written holds a name or
  domain (§Data contracts §5); `match_fields` holds the end's SID, as SPEC-031 §Data contracts §3.
- **A forging agent,** enrolled or a copy of its identity (threat model R18), counts in its own
  groups alone, at most one alert per rule and 5 minutes; times it spreads widen the window reads
  as they widen the parent queries (SPEC-018 §Operational §5), and caps bound the rows returned.
- **The actor's image is the agent's report,** which an `image` suppression trusts. **Bounds are
  public:** under a threshold, past a timespan or across hosts is not seen; a second group in an
  agent's 5-minute bucket raises no alert of its own (§Data contracts §5). No new dependency,
  store, setting, grant or capture.

## Acceptance criteria

Tests under `services/ingest/test/` unless named, in CI on synthetic events but corr_ac_012 and
corr_ac_013, each seen failing first against the tree without the code (compensating control 1).

- **corr_ac_001 (the process;** `corr-ac-001-actor.test.ts`). With a uid, a connection resolves to
  its Launch's image and process name; with a uid its pid's latest Launch lacks, to none; without a uid, to none
  though a Launch of its pid is stored; with its Launch 24 h 1 s before, to none. Children and
  connections send one Launches and one Terminates query; connections alone, one Launches query.
- **corr_ac_002 (the loader;** `corr-ac-002-loader.test.ts`). The eight rules load; each refusal of
  §Data contracts §2 happens at load, naming its construct; `Image` in a single-event
  `network_connection` rule loads.
- **corr_ac_003 (the correlator;** `corr-ac-003-correlate.test.ts`). Per type: the threshold met
  exactly fires at the event meeting it, one short does not; a row arriving after the end, its
  time in the window, counts; both ends of the timespan count; the
  first step strictly first; groups apart by agent and value; `ALICE` and `alice` one name,
  `2001:DB8::5` and `2001:db8::5` one address; `-` and `<withheld>` absent; a copy counts once.
- **corr_ac_004 (the read;** `corr-ac-004-window-read.test.ts`). Rows after the batch's last row,
  of another org, class or agent, or outside the ranges are not read; a row stored `2001:DB8::5`,
  or L3's `ALICE`, is read for an end's `2001:db8::5`, `alice`; a copy counts once, an id two
  agents carry in each; 10 001 rows of a group return the 10 000 newest, logged as capped.
- **corr_ac_005 (the alert;** `corr-ac-005-alert.test.ts`). An L1 burst writes one alert keyed
  `<agent>::rule.failed_logon_burst_from_source::corr/3002::<bucket>`, its end's `event_time`, its
  end first in at most 20 `source_events`; one failure alone, no alert; two sources in a bucket,
  one alert; the next bucket,
  another; an N1 subject ends `/certutil.exe`. L2 and L3 alerts: title, key, incident key and
  title, email and row hold no name, domain, SID or address outside `match_fields`.
- **corr_ac_006 (the cursor;** `corr-ac-006-cursor.test.ts`). Nine failures in one cycle and the
  tenth in the next fire in the next; a row inside the settle margin is in no window; a failed read
  writes nothing, the cursor stays, and the re-run writes one alert, incident and notification.
- **corr_ac_007 (suppressions, state;** `suppress-ac-002-matcher`, `suppress-ac-004-rule-state`,
  `services/api/test/suppressapi-ac-002-create`, amended). `src_ip` marks an L1 alert; `image`
  marks an N1 alert and is created for a class 4001 rule with 201; a `user_name` suppression
  naming an L3 end's account leaves its alert unmarked; a disabled rule runs no read.
- **corr_ac_008 to corr_ac_011** (`rules-ac-001`, `-002`, `-003`, amended): the 34 rules load with
  §6's values, every fixture meets §7, every scenario passes; SPEC-030's and SPEC-031's suites stay
  green but v1det_ac_003's `Image` case and the counts. **corr_ac_012** (measured, a landing
  gate): §Operational §3. **corr_ac_013** (elevated): `detect-ac-001-marquee.test.ts` over 34 rules.

## Test scenarios

Documentation-range addresses are public; a connection's process is a Launch with its uid.

| Rule | Positive (1 alert) | Benign (0 alerts) |
|---|---|---|
| N1 | SC052: `certutil.exe` to `203.0.113.80:443` | SC060: `certutil.exe` to `10.0.0.20:80` |
| N2 | SC053: `WINWORD.EXE` to `198.51.100.9:445` | SC061: `WINWORD.EXE` to `198.51.100.9:443` |
| N3 | SC054: `python.exe` to `203.0.113.66:4444` | SC062: `python.exe` to `192.168.1.10:4444` |
| N4 | SC055: `rundll32.exe` to `10.0.0.5:445` | SC063: `mstsc.exe` to `10.0.0.5:3389` |
| N6 | SC056: one pid, no Launch, to 25 addresses of `10.0.1.0/24` in 40 s | SC064: the same, evenly over 70 s |
| L1 | SC057: 10 failures for one account from `203.0.113.7` in 4 min | SC065: 9 failures |
| L2 | SC058: wrong passwords for 5 accounts from `198.51.100.40` in 20 min | SC066: 4 accounts |
| L3 | SC059: from `10.20.0.15`, 5 wrong passwords for `alice`, then her logon, in 8 min | SC067: her logon first |

## Risks

| Risk | Mitigation |
|---|---|
| Alerts on administration, inventory, backup, stale credentials | `medium` or `low`; suppressions; the lab (§Open questions 2) |
| No image for a process older than the look-back or the agent | Stated; §Open questions 4 |
| The window reads slow the drain | Bounded; corr_ac_012 before landing |

## Open questions

1. **A logon's account (L2, L3).** SPEC-030 §Open questions 3 reopens on "a rule that needs it,
   with Manuel's decision on that data about people". Reading of decision 2: it took L2 and L3 as
   defined, by account. **Recommendation:** `TargetUserName` to group and count only, never matched
   or written (§2, §5). **Answered 2026-12-16,** Manuel in chat: "Sí, solo para contar
   (Recomendado)": `TargetUserName` groups and counts only, never matched or written to an alert.
2. **Levels, thresholds, timespans** are estimates. **Reopen:** step 7's lab; a change amends §6.
3. **Across agents:** an alert has one agent, an incident groups by agent. **Reopen:** sprays or
   sweeps across hosts in the lab or at a client.
4. **Long-lived processes:** the uid holds the creation time (ADR-0011 §6), which could find the
   Launch by the key without the look-back. **Reopen:** the lab's unresolved actors in N1, N2, N4.
5. **A failure's name against the success's (L3):** a 4625 holds the name sent, a 4624 the
   account's; case is ignored, a domain prefix or UPN is not. **Reopen:** the lab records both.

## Points for an ADR amendment

Each is Manuel's (CLAUDE.md *Decision authority*); none is decided here. They are written as
[ADR-0012's Amendment 2026-12-16](../adr/0012-normalize-before-correlate-pipeline.md) on this
branch, ratified by Manuel on 2026-12-16 ("si ratifico adr-0012"): point 1 on his answer of that day, "Sí,
escríbelo (Recomendado)"; point 2 folded in it; point 3 there as stated here. ADR-0016 is unchanged: an
alert cites more events, and the unit, its sealing and the drill's collapse of ids stay.

1. **ADR-0012 Amendment 2026-05-31: the window of stateful correlation.** "incident/stateful
   correlation uses its own, wider window (value set in SPEC-007, per-org configurable)"
   (`docs/adr/0012-normalize-before-correlate-pipeline.md:269`; ADR-0013 §2). Each rule here has a
   timespan of 1 to 30 minutes, a constant like its threshold. **Proposed:** a correlation rule's
   timespan is the rule's, SPEC-007's window the incident's; else a sweep is written in 1800 s.
2. **ADR-0012 §5: the subject.** `process_name` is "the subject discriminator" (`:89`, `:95`); SPEC-030
   §Open questions 5 reads it per class, §Data contracts §5 adds two, under one paragraph if Manuel
   reads §5 as fixed. A key per group, holding an address or account (`:334`), is not proposed.
3. **ADR-0012 §2 and §3, normalize before correlate: kept.** Compiling a rule into a ClickHouse
   aggregate would evaluate it twice, the second in SQL over raw columns. Proposed only if
   corr_ac_012 fails on the rows returned.

## Decision record

Claude Code's, inside the accepted ADRs and the decisions of 2026-12-15, with what it discarded.

1. **Rows to the service, one evaluator.** Discarded: SQL aggregates (Points item 3); windows held
   in memory between cycles, lost at a restart; a table of windows, a new store, Manuel's.
2. **Ends from the batch, the window bounded by its last row.** Discarded: re-evaluating stored
   events, for a case the agent's order makes rare; no bound; arrival time, against ADR-0013 §1.
3. **The process by uid alone, in the Launches query.** Discarded: by pid with SPEC-016's
   Terminate check, which a pid reused across the agent's runs defeats; a second read of the day.
4. **Groups within one agent; a key per agent, rule and 5-minute bucket.** Discarded: per org;
   group values or their keyed hash in the key (people data, cryptography: Manuel's); a timespan.
5. **Twenty cited events; caps keeping the newest rows.** Discarded: one event, which shows no
   burst; no bound; the oldest rows, where a continuing attack's windows do not end.
6. **`TargetUserName` to group and count only.** Discarded: in blocks, a watch of a named account;
   the SID, on a 4625 what Windows wrote for the attempt (§Open questions 5).
7. **N6 by distinct private address; no `high`.** Discarded: public destinations (browsers); ports
   on one host, which decision 2 did not list; `high` for N1 and L3 (installers, stale passwords).

## Effect on other documents

Each point is superseded by scope where it differs; the text stays, each keeps `Accepted`.

- **SPEC-030:** *Out of scope*'s first item delivered; §3's refusal of `Image` in a
  `network_connection` rule ends, `TargetUserName` stays refused in blocks; §5 with `correlation`;
  §6's list carried by six rules, its private prefixes by two; §7's 26 rules become 34; §8, §9,
  §10 as §7 and §5 state; v1det_ac_003's `Image` case and v1det_ac_008's and v1det_ac_010's
  counts; Decision record 5 narrowed to blocks.
- **SPEC-031:** *Out of scope*'s "Conditions over the wave-2 rules" and Open question 5 answered;
  §Data contracts §2's `image` and §3's class 4001 row gain the actor's image; its `user_name`
  holds for no correlation rule.
- **SPEC-016** §Operational §1 and its Amendment 2026-12-06: the Launches query's pairs and span;
  **SPEC-015** §Scope: `correlation`; **SPEC-018** §Operational §1: the window reads; the sizing
  note and the READMEs of `rules/windows/`, `rules/tests/` and `harness/scenarios/`, with the code.

## Amendment 2026-12-16: three points the code surfaced

Session 122's build of this SPEC on `feat/s122-wave2` and its review surfaced three points where
the text says less than the code needs, or says it in two ways. None changes a rule, a threshold,
a column or what is written about a person.

1. **The process of a connection (corr_ac_001).** The criterion's "with a uid its pid's latest
   Launch lacks, to none" reads against §Data contracts §1 *Resolution*, which resolves by the
   connection's `agent_id`, `process_pid` and `process_uid` over the look-back, and Decision record
   3, by the uid. §1 holds: a connection resolves to the Launch in the look-back with its agent,
   pid and uid, whichever of the pid's Launches that is; a uid no Launch of its pid in the look-back
   carries resolves to none. corr_ac_001 asserts it with two Launches of one pid, each uid resolving
   to its own Launch and a third uid to none.
2. **An end must hold what it counts (§Data contracts §3).** For `value_count`, an event whose
   counted field is absent (`TargetUserName` `''`, `-` or `<withheld>`) is neither counted nor an
   end; for every type, an event with a group-by field absent is in no group, as §3 already states.
   L2 selects wrong passwords, whose names SPEC-020 §Operational §3 keeps, so in events the agent
   writes the case is a forged or malformed one.
3. **The fixtures' group-by absent case (§Data contracts §7).** §7 asks every fixture for "a
   group-by field absent". It applies to the fixtures whose group-by field can be absent: L1, L2
   and L3 (an address or a name). N6 groups by `ProcessId`, which a stored connection always
   carries (`process_pid`, `services/ingest/src/schemas.ts:111`), so its fixture has no such case.
   rules_ac_002 checks each case's content against its tag, not the tag alone.

Effect: §Data contracts §1, §3 and §7 are read as above, and corr_ac_001 and rules_ac_002 with
them; nothing else changes. The code lands with this amendment on `main` before it.

## References

*Depends on*'s documents, [ADR-0012](../adr/0012-normalize-before-correlate-pipeline.md), [SPEC-030](SPEC-030-detection-network-logon-and-process-pack.md),
[SPEC-031](SPEC-031-alert-suppressions-and-rule-state.md), [Sigma correlation](https://github.com/SigmaHQ/sigma-specification), [ATT&CK](https://attack.mitre.org/).
