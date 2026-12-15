# SPEC-030: Detection over connections and logons, and the v1 rule pack

- **ID:** SPEC-030
- **Title:** Detection over connections and logons, and the v1 rule pack
- **Status:** Accepted
- **Depends on:**
  - Manuel's decisions of 2026-12-15, in chat: (1) the scope of v1, "B ahora, C en v1.1
    (Recomendado)"; (2) the rules, "P1-P11 + red/logon (Recomendado)"; (3) the data about people
    and the evidence, "a1+b1+c1 (Recomendado)" (§Context item 4).
  - ADR-0012 — §3 (the columns detection reads), §5 (the `dedup_key`, and its Amendment
    2026-10-13, which keeps a user identifier out of it), §7 with its Amendments 2026-10-09 and
    2026-10-11 (the read-model, and the deferral this SPEC ends).
  - ADR-0018 §4, §5 and §9, and ADR-0019 §4, §5, §7 and §9 — the fields of classes 4001 and 3002,
    and what an alert that cites one of their events needs first.
  - ADR-0016 Amendment 2026-12-15 and ADR-0015 Amendment 2026-12-15, both ratified by Manuel on 2026-12-15, on this
    branch — `class_uid` and the classes' members in the drill's row and the sealed unit; the api's
    reads of classes 4001 and 3002, a logon's user shown by role. This SPEC's code relies on both.
  - The amendment of SPEC-010 that ADR-0016's Amendment 2026-12-15 requires (its items 2, 4 and
    6), SPEC-010's Amendment 2026-12-15, on this branch: the drill's row with `class_uid` and the
    members of classes 4001 and 3002, the count of cited events the store did not return
    (`missing_cited_events`), and the criterion that an earlier export verifies (drill_ac_008). It
    lands with ADR-0016's amendment, ratified on 2026-12-15. This SPEC's rules over classes 4001 and 3002 wait for
    it and its code (§Operational §6); its process rules do not.
  - SPEC-032 §Data contracts §7 — `cg_api`'s row policy widened to classes 1007, 4001 and 3002,
    which SPEC-023 §Operational §4 asks of the SPEC that adds a rule citing another class
    (`docs/specs/SPEC-023-production-deployment.md:208`); this SPEC's rules over those classes wait
    for it (§Operational §3).
  - SPEC-031 — the per-org rule state and the suppressions, which the cycle applies to every rule
    of the v1 set, and which read a logon's user and the addresses of an event.
  - ADR-0005 §Harness obligation — every rule has a paired scenario, run in CI.
  - This SPEC amends **by scope** SPEC-015, SPEC-016, SPEC-018, SPEC-019 and SPEC-020, and delivers
    the deferral of SPEC-006's Amendment 2026-10-11; each point with its line in *Effect on other
    documents*. Their other statements and acceptance criteria stand.
- **Authors:** Manuel (project owner; the decisions of 2026-12-15), Claude Code (proposal and
  implementation)

## Context

1. **Detection reads process events alone.**
   - The forward read and both parent queries select `class_uid = 1007`
     (`services/ingest/src/detect/read-model.ts:131`, `:243`, `:259`). A row of class 4001 or 3002
     is never read and never moves the cursor (SPEC-019 net_ac_004, SPEC-020 auth_ac_004).
   - The loader knows one category, `process_creation` (`services/ingest/src/detect/engine.ts:361`
     to `:363`), and refuses any other (`:375`). It admits the fields `Image` and `ParentImage`
     alone (`:264` to `:273`), and the modifiers `endswith`, `startswith` and `contains` besides
     exact match (`:62`). Values are strings. The evaluator skips anything but a Launch (`:341`).
   - The `dedup_key` is `<agent_id>::<rule_id>::<process_name>::<bucket>`
     (`services/ingest/src/detect/alerts.ts:32`). A row of class 4001 or 3002 has `process_name`
     `''` (`services/ingest/src/routes/heartbeat.ts:99`, `:124`).
2. **What the two classes hold.**
   - **4001, a TCP connection opened.** Kernel-Network's events 12 and 28 (an attempt, outbound)
     and 15 and 31 (an accept, inbound); `activity_id` is always 1, Open
     (`agent/cg-agent/src/cges/emit.rs:222` to `:250`). `src_endpoint` is the initiator and
     `dst_endpoint` the acceptor in both directions (ADR-0018 §4;
     `agent/cg-agent/src/etw/network.rs:82`): on an inbound row `src_ip` is the peer and `dst_port`
     the host's local port. The row holds `src_ip`, `src_port`, `dst_ip`, `dst_port`,
     `net_protocol` (`tcp`), `net_direction` (`outbound` or `inbound`), the actor's `process_pid`,
     and its `process_uid` or `''` (`heartbeat.ts:115` to `:133`;
     `services/ingest/src/db/clickhouse-bootstrap.ts:119` to `:124`). No image, name or user: the
     provider has none (ADR-0018 §5).
   - **3002, a logon succeeded or failed.** Security-log events 4624 and 4625 alone
     (`agent/cg-agent/src/logon/subscription.rs:56`). The row holds `status_id` (1 or 2),
     `logon_type_id` (`agent/cg-agent/src/logon/mod.rs:226`), `status_code` and `status_detail`,
     the event's `Status` and `SubStatus` as lowercase hexadecimal with `0x`, on a failure only
     (`emit.rs:214`, `:215`; `mod.rs:282`), `src_ip` and `src_hostname` when the event has an
     address, `auth_protocol`, `elevated_token`, and the user's `user_uid`, `user_name` and
     `user_domain`, the name and the domain withheld on a failure unless its code names an
     existing account (`mod.rs:44`, `:210`; ADR-0019 §5). No port, no logon id, no process
     (ADR-0019 §4). The columns: `clickhouse-bootstrap.ts:134` to `:144`; `heartbeat.ts:88` to
     `:113`.
3. **Where the earlier SPECs sent this work.** SPEC-006's Amendment 2026-10-11 (`:266`), SPEC-015's
   (`:100`), SPEC-016 (`:43`) with its Amendment 2026-10-11 (`:467`), SPEC-019 (`:45`) and SPEC-020
   (`:48`), after ADR-0012's Amendment 2026-10-11, send rules
   over these classes, and the read-model's widening, to "the detection SPEC that makes such a class
   load-bearing". ADR-0018 §9 and ADR-0019 §7 require the drill's row to carry `class_uid` before a
   rule cites an event of another class; ADR-0019 §9 asks the first rule that cites a logon to
   reconcile the logon's retention with the evidence an alert seals. This SPEC is that detection
   SPEC. ADR-0016's Amendment 2026-12-15 answers both conditions; this SPEC relies on it.
4. **Manuel's decisions of 2026-12-15.**
   - (1) "B ahora, C en v1.1 (Recomendado)": v1 adds eleven process rules, single-event detection
     over network (CGES 4001) and logon (CGES 3002) events, alert suppressions with expiry, an event
     explorer, MITRE coverage and KPI views, and a webhook notification; real response is v1.1's.
   - (2) "P1-P11 + red/logon (Recomendado)": the process rules P1 to P11 and the single-event rules
     N5, L4, L5, L6 and L7 are v1's; L1 to L3, N1 to N4 and N6, aggregation and the join of a
     process to its connections, are a wave-2 contract; P12 waits for a lab measurement; levels are
     honest, mostly medium; B2 and B3, the command line, stay parked.
   - (3) "a1+b1+c1 (Recomendado)": by a1, an analyst and an admin see a logon's `user_name`, a
     viewer its uid alone, and every explorer query is audited; by b1, ADR-0015 is amended for an
     org-scoped read-only search over `cges_events` with row and time-range limits; by c1,
     `class_uid` enters the drill's row and the sealed forensic unit, additively, by an ADR-0016
     amendment.
5. **The limits of the evidence the rules see.**
   - No command line: B2 and B3 are parked, so a rule over a living-off-the-land binary sees the
     binary and its parent, never the verb it ran with (`vssadmin delete shadows`, `wevtutil cl`).
   - No measured false-positive rate: no rule has run on a fleet. The levels below are estimates,
     which roadmap step 7's lab corpus measures (`docs/product/validation-plan.md`).
   - Long-lived parents: SPEC-016 set aside web-server, WMI and browser lineage rules because their
     parents often start before the agent, or more than a day before the child (`:453`). Decision
     (2) takes P2, P3 and P4 with that risk, which §Data contracts §7 states per rule.
   - Not captured: the lockout itself (4740), explicit credentials (4648), Kerberos, UDP and DNS
     (ADR-0019 §Out of scope, ADR-0018 §Out of scope). Each rule below is defined on what is.

## Scope

### In scope

1. **The read-model reads classes 1007, 4001 and 3002** with the one arrival cursor of SPEC-018,
   its order and its settle margin unchanged (§Data contracts §1).
2. **A normalized event per class,** a union told apart by `class_uid` (§Data contracts §2).
3. **Two logsource categories,** `network_connection` and `authentication`, each with a field
   vocabulary mapped to `cges_events` columns (§Data contracts §3).
4. **Operators:** `cidr` over addresses, IPv4 and IPv6; `exists`; numeric equality over ports,
   logon types and event ids (§Data contracts §4), with the loader's checks (§Data contracts §5).
5. **The v1 rule set:** 26 rules, the ten of SPEC-016 and sixteen new, P1 to P11, N5, L4, L5, L6
   and L7 (§Data contracts §6 and §7).
6. **Fixtures and scenarios per class,** a benign scenario for each new rule among them (§Data
   contracts §8 and §9).
7. **The alert of a non-process event:** a `dedup_key` that reads no process field, and no data
   about a person in the alert (§Data contracts §10, §Operational §2).
8. **The order of landing** that puts the drill's `class_uid` and SPEC-032's widening of the api's
   row policy before any rule over classes 4001 and 3002 (§Operational §3, §6).
9. **The tests** of §Acceptance criteria.

### Out of scope

Each item has its destination in brackets.

- Aggregation, thresholds, sequences and the join of a connection to its process: L1 to L3, N1 to
  N4 and N6 [SPEC-034, wave 2].
- Rules over a process's command line or user [roadmap §B2 and §B3, parked].
- P12, an abnormal parent of a core Windows process [after a lab measurement; decision (2)].
- New capture: the lockout event 4740, explicit credentials 4648, special privileges 4672,
  logoff, Kerberos, UDP and DNS [an amendment of ADR-0019 or ADR-0018, Manuel's].
- A logon's account in a rule: `TargetUserName`, `TargetUserSid`, `TargetDomainName` [§Open
  questions 3].
- The members of the drill's row for classes 4001 and 3002, a logon's user shown by role, and the
  count of cited events the store no longer holds [the amendment of SPEC-010 that ADR-0016's
  Amendment 2026-12-15 requires, SPEC-010's Amendment 2026-12-15; ADR-0015 Amendment
  2026-12-15, item 4].
- The event explorer and `cg_api`'s row policy [SPEC-032]; alert suppressions, their conditions,
  an alert's matched attributes, and enabling or disabling a rule [SPEC-031]; the coverage and KPI
  views [SPEC-033]; the webhook [ADR-0017 Amendment 2026-12-15].
- Response actions on the host [v1.1, under its own ADR].
- Windows, thresholds or levels an operator sets [roadmap §F].
- Rules over file and registry activity [the per-class ADR and SPEC that make each class flow].
- Third-party rule content [SPEC-016 Open question 2, unchanged].

## Data contracts

### §1 The forward read

Amends SPEC-018 §Operational §1 by scope. One read, one cursor, three classes:

```sql
SELECT event_id, agent_id, class_uid, activity_id,
       process_pid, process_uid, process_name, image_file_name, process_parent_pid,
       src_ip, src_port, dst_ip, dst_port, net_protocol, net_direction,
       logon_type_id, status_id, status_code, status_detail, auth_protocol, src_hostname,
       time, arrived_at
FROM   cges_events                              -- no FINAL (SPEC-018 §3)
WHERE  org_id    = {org}
  AND  class_uid IN (1007, 4001, 3002)
  AND  arrived_at >= {cursor.arrived_at}        -- its own predicate (SPEC-018 §7)
  AND  (arrived_at, event_id) > ({cursor.arrived_at}, {cursor.event_id})
  AND  arrived_at <= now64(3) - {settle}        -- the settle margin (SPEC-018 §2)
ORDER BY arrived_at ASC, event_id ASC
LIMIT  {batch}
```

- **The cursor** is SPEC-018's: the `(arrived_at, event_id)` of the batch's last row, whatever its
  class. An org whose rows are all of class 4001 or 3002 advances it as one of class 1007 does.
- **The batch** holds at most 1000 rows of the three classes together, duplicates included
  (NFR-018-002, restated in *Effect on other documents*).
- **No other class is read.** The list is explicit: a class that flows later is read only when a
  SPEC adds it.
- **Not read by this SPEC:** `user_uid`, `user_name`, `user_domain`, `elevated_token` and
  `auth_protocol_id`. No rule field maps to them (§3): a rule never reads a logon's account.
  SPEC-031 adds a class 3002 row's `user_uid` and `user_name` to this read, for its suppressions'
  conditions and its matched attributes (SPEC-031 §Data contracts §2 and §3), and no rule field
  maps to them under it either.
- **A process's command line and user stay with roadmap §B2.** ADR-0020 §4 and ADR-0012's
  Amendment 2026-10-13 have the forward read project `process_command_line`, `process_user_uid`
  and the three markers for class 1007; the read does not today (`read-model.ts:115`, `:116`):
  §B2, which carries them, has been parked since S38, and decision (2) keeps it so. This SPEC
  neither adds that projection nor removes it: §B2's code adds it to this read.
  `subject_user_sid` stays unread (ADR-0020 §3).
- **Parent resolution is unchanged** (SPEC-016 §Operational §1 and its Amendment 2026-12-06). Its
  children are the batch's rows of class 1007 that carry a parent pid, and its two queries keep
  `class_uid = 1007` (`read-model.ts:243`, `:259`): a row of class 4001, whose `activity_id` 1 means
  Open, is never a parent candidate. A batch with no such child runs neither query, as today
  (`read-model.ts:198`, `:199`).

### §2 The normalized event

Each row read becomes one normalized event of its class, a union told apart by `classUid`. Every
event has its `eventId`, `agentId`, `classUid`, `activityId` and `time`.

- **1007, a process.** As today (SPEC-015 §Data contracts): pid, uid, `processName`,
  `imageFileName`, parent pid and the resolved `parentImage`.
- **4001, a connection.** The actor's pid and uid (absent when the column is `''`), the direction,
  the two addresses and ports, and the protocol.
- **3002, a logon.** `statusId`, `logonTypeId`, `statusCode` and `statusDetail` (absent when the
  column is `''`), the source address and host name (absent when the column is `''`), and the
  authentication package.
- **An address that does not parse** as an IPv4 or IPv6 address is absent. The agent writes only
  parsed addresses (ADR-0018 §4, SPEC-020 §Operational §4); the rule keeps a hand-written row from
  matching as an address.
- **No member that a rule reads holds a logon's SID, name or domain.** The members SPEC-031 adds
  for its conditions are outside the rule vocabulary.

### §3 The field vocabularies

A rule's fields are those of its category. Each field reads one member of one class's event; a rule
never evaluates an event of another class (§Operational §1).

**`process_creation`, class 1007** (SPEC-015, unchanged):

| Field | Reads | Type | Absent when |
|---|---|---|---|
| `Image` | `image_file_name` | string | the column is `''` |
| `ParentImage` | the resolved parent's `image_file_name` | string | the parent did not resolve |

**`network_connection`, class 4001:**

| Field | Reads | Type | Value |
|---|---|---|---|
| `Initiated` | `net_direction` | flag | `'true'` for `outbound`, the host initiated; `'false'` for `inbound` |
| `SourceIp` | `src_ip` | address | the initiator's (ADR-0018 §4) |
| `SourcePort` | `src_port` | port | the initiator's |
| `DestinationIp` | `dst_ip` | address | the acceptor's |
| `DestinationPort` | `dst_port` | port | the acceptor's: on an inbound row, the host's own port |
| `Protocol` | `net_protocol` | string | `tcp`, the one protocol v0.1 captures |

`SourceIp` and `DestinationIp` are CGES's initiator and acceptor, not a host's local and remote
ends: a rule taken from another source is read against that before it is written here.

**`authentication`, class 3002:**

| Field | Reads | Type | Value |
|---|---|---|---|
| `EventID` | `status_id` | number | 4624 for `status_id` 1, 4625 for 2; absent otherwise |
| `LogonType` | `logon_type_id` | number | SPEC-020 §Operational §4's value: Windows' type for 2 to 5 and 7 to 13, 1 for Windows' 0, 99 for any other |
| `Status` | `status_code` | code | the failure's `Status`; absent on a success |
| `SubStatus` | `status_detail` | code | the failure's `SubStatus`; absent on a success |
| `IpAddress` | `src_ip` | address | absent when the logon has no address |
| `WorkstationName` | `src_hostname` | string | absent when the event names none; the client supplies it |
| `AuthenticationPackageName` | `auth_protocol` | string | as Windows writes it, `-` when it has none |

**Refused at load,** each with a message that names the reason:

- `CommandLine` and `User`, in any category, as today (B3);
- `TargetUserName`, `TargetUserSid` and `TargetDomainName`: a rule does not key on a person's
  account in v1 (§Open questions 3);
- any other field, and a field of one category in a rule of another, `Image` in a
  `network_connection` rule among them: the process of a connection is wave 2's join (SPEC-034).

### §4 Operators

Amends SPEC-015 §Scope (the modifiers) by scope. A field takes the modifiers its type allows:

| Type | No modifier | `endswith`, `startswith`, `contains` | `cidr` | `exists` |
|---|---|---|---|---|
| string | equality, ignoring case | yes, ignoring case | refused | yes |
| flag | equality with `'true'` or `'false'` | refused | refused | yes |
| number, port | integer equality | refused | refused | yes |
| code | equality, ignoring case | refused | refused | yes |
| address | the same address | refused | yes | yes |

- **Values.** A string, flag, code or address is a YAML string; a number or a port is a YAML
  integer; `exists` takes one YAML boolean. Any other YAML type is refused, a quoted number on a
  number field and an unquoted `true` on a flag among them.
  - A port is 0 to 65535.
  - `LogonType` is one of 1, 2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13 and 99, the values the agent
    writes; 0, 6 and the others never occur and are refused.
  - `EventID` is 4624 or 4625, the two events the agent reads.
  - A code matches `^0x(0|[1-9a-f][0-9a-f]{0,7})$` ignoring case, the form the agent writes.
  - An address is an IPv4 address or an IPv6 address; an IPv4-mapped IPv6 address is refused,
    because the agent writes the IPv4 form (ADR-0018 §4, SPEC-020 §Operational §4).
  - A `cidr` value is an address, `/`, and a prefix length (0 to 32 for IPv4, 0 to 128 for IPv6),
    with no bit set past the prefix. `10.0.0.1/8` and an IPv4-mapped prefix are refused.
  - SPEC-015's and SPEC-016's rules on strings stand: no wildcard, no `\\`, no empty value.
- **`cidr`.** True when the field's address lies in one of the prefixes. An IPv4 address never lies
  in an IPv6 prefix, nor the reverse.
- **`exists`.** `exists: true` is true when the field is present; `exists: false` when it is absent.
- **Absent fields.** A matcher over an absent field is false, `exists: false` excepted. As SPEC-015
  states for `ParentImage`, `not` over a block on a field that can be absent is therefore true when
  the field is absent; a rule that negates such a block also requires the field, with a block of
  `exists: true` or another block on that field ANDed with the negation (§Data contracts §7,
  authoring constraints).
- **Unchanged:** a value list is the OR of its values, a block the AND of its fields, one modifier
  per field key, and the condition's grammar (SPEC-015).
- **No new dependency.** Addresses and prefixes are parsed with Node's own `net` module; no regular
  expression runs over a field's value.

### §5 The loader contract

Amends SPEC-016 §Data contracts §1 by scope. On top of what SPEC-015 and SPEC-016 refuse, the loader
refuses, at load, with `UnsupportedRuleError` naming the construct:

- a `logsource.category` other than `process_creation`, `network_connection` and `authentication`;
- a field outside its category's vocabulary (§3), a modifier its type does not allow, or a value of
  the wrong type or outside its range (§4);
- **a rule that does not test a value.** The condition must be false whenever every block that
  holds a matcher other than `exists` is false, whatever the blocks made only of `exists` matchers
  are: the loader checks every assignment of those blocks, and refuses a rule with more than eight
  of them. SPEC-016's check, a condition true when every block is false, is the case with none.
  `SourceIp|exists: true` alone would raise an alert for every connection.

### §6 The non-public list

The three rules that test for a public address carry this list, the same in each, written as their
`cidr` values. An address outside it is public for v1:

```yaml
- '0.0.0.0/8'        # this network, unspecified
- '10.0.0.0/8'       # RFC 1918
- '100.64.0.0/10'    # shared address space, RFC 6598
- '127.0.0.0/8'      # loopback
- '169.254.0.0/16'   # link-local
- '172.16.0.0/12'    # RFC 1918
- '192.168.0.0/16'   # RFC 1918
- '::/128'           # unspecified
- '::1/128'          # loopback
- 'fc00::/7'         # unique local, RFC 4193
- 'fe80::/10'        # link-local
```

- The documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) are not
  listed: they count as public, which lets fixtures and scenarios use them for public addresses.
- An organisation that numbers its own networks from public space sees its internal logons and
  connections as public; that is the first false positive the lab and the suppressions answer.

### §7 The v1 rule set

Amends SPEC-016 §Data contracts §2 by scope: its table of ten rules becomes this table of
**26 rules**. Rules 0 to 9 are SPEC-016's, unchanged. The positive and benign scenarios are §9's.

| # | `id` | Category | `level` → `severity_id` | `heuristic_score` | `cg_mitre.tactics` | `cg_mitre.techniques` | Scenarios |
|---|---|---|---|---|---|---|---|
| 0 | `rule.office_spawns_script_host` | process_creation | high → 4 | 0.9 | execution, initial-access | T1059.001, T1566.001 | SC001, SC010 |
| 1 | `rule.office_spawns_lolbin` | process_creation | high → 4 | 0.8 | execution, defense-evasion | T1204.002, T1218 | SC011 |
| 2 | `rule.script_host_spawns_powershell` | process_creation | high → 4 | 0.75 | execution, defense-evasion | T1059.001, T1059.005, T1218.005 | SC012 |
| 3 | `rule.staged_payload_execution` | process_creation | high → 4 | 0.8 | execution, initial-access | T1204.002, T1566.001 | SC013 |
| 4 | `rule.deceptive_executable_name` | process_creation | high → 4 | 0.85 | execution, defense-evasion | T1204.002, T1036.002, T1036.007 | SC014 |
| 5 | `rule.system_binary_masquerading` | process_creation | high → 4 | 0.8 | defense-evasion | T1036.005 | SC015 |
| 6 | `rule.exec_from_suspicious_folder` | process_creation | medium → 3 | 0.6 | defense-evasion | T1036 | SC016 |
| 7 | `rule.exec_from_startup_folder` | process_creation | medium → 3 | 0.7 | persistence | T1547.001 | SC017 |
| 8 | `rule.psexec_like_service` | process_creation | medium → 3 | 0.6 | execution, lateral-movement | T1569.002, T1021.002 | SC018 |
| 9 | `rule.credential_theft_tool` | process_creation | critical → 5 | 0.9 | credential-access | T1003.001, T1555, T1558 | SC019 |
| 10 (P1) | `rule.uac_bypass_helper_spawns_child` | process_creation | high → 4 | 0.8 | privilege-escalation, defense-evasion | T1548.002 | SC020, SC036 |
| 11 (P2) | `rule.web_or_db_server_spawns_shell` | process_creation | high → 4 | 0.75 | persistence, initial-access, execution | T1505.003, T1190, T1059.003 | SC021, SC037 |
| 12 (P3) | `rule.remote_execution_parent_spawns_shell` | process_creation | medium → 3 | 0.55 | execution, lateral-movement | T1047, T1021.006 | SC022, SC038 |
| 13 (P4) | `rule.browser_or_reader_spawns_shell` | process_creation | medium → 3 | 0.6 | execution, initial-access | T1203, T1189 | SC023, SC039 |
| 14 (P5) | `rule.backup_destruction_binary_from_script_parent` | process_creation | medium → 3 | 0.5 | impact | T1490 | SC024, SC040 |
| 15 (P6) | `rule.anti_forensics_binary_from_remote_parent` | process_creation | medium → 3 | 0.55 | defense-evasion, impact | T1070.001, T1070.004, T1485 | SC025, SC041 |
| 16 (P7) | `rule.offensive_discovery_tool_names` | process_creation | medium → 3 | 0.55 | discovery | T1087.002, T1482, T1018, T1046 | SC026, SC042 |
| 17 (P8) | `rule.credential_dumping_dual_use_tools` | process_creation | medium → 3 | 0.5 | credential-access | T1003.001, T1003.003 | SC027, SC043 |
| 18 (P9) | `rule.exfiltration_and_tunnel_tool_names` | process_creation | medium → 3 | 0.5 | exfiltration, command-and-control | T1567.002, T1572, T1090 | SC028, SC044 |
| 19 (P10) | `rule.script_host_spawns_lolbin` | process_creation | medium → 3 | 0.6 | execution, defense-evasion | T1218, T1059.005, T1059.007 | SC029, SC045 |
| 20 (P11) | `rule.script_host_spawns_persistence_tool` | process_creation | medium → 3 | 0.5 | persistence | T1053.005, T1543.003, T1547.001 | SC030, SC046 |
| 21 (N5) | `rule.inbound_remote_admin_from_public_ip` | network_connection | medium → 3 | 0.6 | initial-access, lateral-movement | T1133, T1021.001, T1021.002, T1021.004, T1021.006 | SC031, SC047 |
| 22 (L4) | `rule.rdp_logon_from_public_ip` | authentication | high → 4 | 0.7 | initial-access, lateral-movement | T1021.001, T1133, T1078 | SC032, SC048 |
| 23 (L5) | `rule.network_logon_from_public_ip` | authentication | medium → 3 | 0.6 | initial-access | T1078, T1133 | SC033, SC049 |
| 24 (L6) | `rule.logon_attempt_on_locked_out_account` | authentication | medium → 3 | 0.5 | credential-access | T1110 | SC034, SC050 |
| 25 (L7) | `rule.new_credentials_logon` | authentication | medium → 3 | 0.5 | defense-evasion, lateral-movement | T1550.002, T1134.003 | SC035, SC051 |

Three of the sixteen are `high`, thirteen `medium`: decision (2)'s "honest, mostly medium". Each new
rule lives in `rules/windows/<name>.yml` (`id` = `rule.<name>`), with `status: test`, `logsource`
`windows` and its category, a `title`, a `description` that states what the rule cannot see,
ATT&CK `references`, Sigma `tags`, and the `detection` block below. A rule-only alert's
`final_score` equals its `heuristic_score` (ADR-0012 §4).

**Authoring constraints,** SPEC-016's four (`:89` to `:92`), the second widened and the third
restated for the new rules, and one more, all met by the 26 rules:

- **Both path forms** (SPEC-016's). Process values match the Win32 and the device form: no drive
  letter, names as `\name.exe` suffixes.
- **No `not` over a block on a field that can be absent** (SPEC-016's, widened from `ParentImage`)
  unless the condition also requires that field: by an `exists: true` block, or by another block
  on the same field that the condition ANDs with the negation. Never over a `ParentImage` block.
  Rules 4 and 5 negate `Image` blocks beside an `Image` selection; N5, L4 and L5, the three new
  rules with a `not`, negate an address block and require the address with `exists: true`.
- **The existing fixtures stay quiet** (SPEC-016's, restated). No new rule matches the events that
  the existing suites insert, the marquees' probes included, other than in the tests this SPEC
  restates (net_ac_004, auth_ac_004), where none matches either.
- **The confidence follows the evidence** (SPEC-016's): lower where legitimate use is plausible,
  as the levels and scores of the table show.
- **Every positive scenario raises its rule alone,** among the 26 (new).

#### P1 — `rule.uac_bypass_helper_spawns_child`: UAC Bypass Helper Spawns a Shell

An auto-elevating Windows binary, hijacked through the current user's registry, starts a shell or
a proxy binary, which then runs elevated without a prompt. `eventvwr.exe` starting `mmc.exe` is
normal and is not listed. The helper is started on demand, after the agent, so its child resolves.

```yaml
detection:
  selection:
    ParentImage|endswith: ['\fodhelper.exe', '\eventvwr.exe', '\computerdefaults.exe',
                           '\sdclt.exe', '\slui.exe']
    Image|endswith: ['\cmd.exe', '\powershell.exe', '\pwsh.exe', '\wscript.exe', '\cscript.exe',
                     '\mshta.exe', '\rundll32.exe', '\regsvr32.exe']
  condition: selection
```

#### P2 — `rule.web_or_db_server_spawns_shell`: Web or Database Server Spawns a Shell

A web server or SQL Server starts a shell or a reconnaissance or download tool: a web shell, or
`xp_cmdshell`. Legitimate `xp_cmdshell` use raises it. The parents are long-lived services: a
child whose server started before the agent, or more than 24 hours before it, is missed (SPEC-016
§Operational §1; IIS recycles a pool after 29 hours by default).

```yaml
detection:
  selection:
    ParentImage|endswith: ['\w3wp.exe', '\httpd.exe', '\nginx.exe', '\php-cgi.exe',
                           '\tomcat9.exe', '\sqlservr.exe']
    Image|endswith: ['\cmd.exe', '\powershell.exe', '\pwsh.exe', '\cscript.exe', '\wscript.exe',
                     '\certutil.exe', '\bitsadmin.exe', '\whoami.exe', '\net.exe', '\net1.exe']
  condition: selection
```

#### P3 — `rule.remote_execution_parent_spawns_shell`: WMI or WinRM Spawns a Shell

A shell or a proxy binary starts under WMI's provider host or a PowerShell remoting session: remote
execution. Management software does the same, hence `medium`. `services.exe` is not a parent here:
it starts at boot, before the agent, so its children never resolve a parent. Both parents start on
demand and resolve.

```yaml
detection:
  selection:
    ParentImage|endswith: ['\wmiprvse.exe', '\wsmprovhost.exe']
    Image|endswith: ['\cmd.exe', '\powershell.exe', '\pwsh.exe', '\mshta.exe', '\wscript.exe',
                     '\cscript.exe', '\rundll32.exe', '\regsvr32.exe']
  condition: selection
```

#### P4 — `rule.browser_or_reader_spawns_shell`: Browser or PDF Reader Spawns a Script Host

A browser starts a script host or a download tool, or a PDF reader starts a shell: an exploit, or a
drive-by download run. `cmd.exe` is not a browser's child here: Chromium browsers start an
extension's native messaging host through `cmd.exe`, and without the command line the two look
alike. A browser left open more than 24 hours no longer resolves as a parent.

```yaml
detection:
  browser_spawns_script:
    ParentImage|endswith: ['\chrome.exe', '\msedge.exe', '\firefox.exe', '\iexplore.exe']
    Image|endswith: ['\powershell.exe', '\pwsh.exe', '\wscript.exe', '\cscript.exe', '\mshta.exe',
                     '\certutil.exe', '\bitsadmin.exe', '\regsvr32.exe']
  reader_spawns_shell:
    ParentImage|endswith: ['\acrord32.exe', '\acrobat.exe', '\foxitreader.exe',
                           '\foxitpdfreader.exe', '\sumatrapdf.exe']
    Image|endswith: ['\cmd.exe', '\powershell.exe', '\pwsh.exe', '\wscript.exe', '\cscript.exe',
                     '\mshta.exe', '\certutil.exe', '\bitsadmin.exe', '\regsvr32.exe']
  condition: browser_spawns_script or reader_spawns_shell
```

#### P5 — `rule.backup_destruction_binary_from_script_parent`: Recovery Tool Started by a Script or Remote Parent

A tool that deletes shadow copies or disables recovery starts under a shell, a script host, WMI,
PsExec's service or an Office application: the ransomware precursor. The destructive verb is in
the command line, which is not captured, so an administrator listing shadow copies from a console
raises it too: `medium`, 0.5. Its value is mostly as a signal inside an incident.

```yaml
detection:
  selection:
    Image|endswith: ['\vssadmin.exe', '\wbadmin.exe', '\bcdedit.exe', '\diskshadow.exe']
    ParentImage|endswith: ['\cmd.exe', '\powershell.exe', '\pwsh.exe', '\wscript.exe',
                           '\cscript.exe', '\mshta.exe', '\wmiprvse.exe', '\winword.exe',
                           '\excel.exe', '\psexesvc.exe', '\wsmprovhost.exe']
  condition: selection
```

#### P6 — `rule.anti_forensics_binary_from_remote_parent`: Wiping Tool, or Log Tool from a Non-Interactive Parent

A secure-deletion tool runs, or `wevtutil` starts under WMI, PsExec's service, a remoting session,
a script host or an Office application. Log clearing normally happens at a console; the `cl` verb
is in the command line, which is not captured. IT's secure-erase workflows raise the first branch.

```yaml
detection:
  wiping_tool:
    Image|endswith: ['\sdelete.exe', '\sdelete64.exe', '\eraser.exe']
  log_tool_from_unusual_parent:
    Image|endswith: '\wevtutil.exe'
    ParentImage|endswith: ['\wmiprvse.exe', '\psexesvc.exe', '\wsmprovhost.exe', '\wscript.exe',
                           '\cscript.exe', '\mshta.exe', '\winword.exe', '\excel.exe']
  condition: wiping_tool or log_tool_from_unusual_parent
```

#### P7 — `rule.offensive_discovery_tool_names`: Discovery Tool Executed

An Active Directory collector or a network scanner runs under its public name. IT runs some of
them (`nmap`, `netscan`, Advanced IP Scanner), hence `medium`; renaming evades the rule, as it does
rule 9. `bloodhound.exe`, an analysis interface that discovers nothing itself, is not listed, nor
`ldapdomaindump`, a Python package rather than an executable of its own.

```yaml
detection:
  selection:
    Image|endswith: ['\sharphound.exe', '\adfind.exe', '\seatbelt.exe', '\sharpview.exe',
                     '\nmap.exe', '\masscan.exe', '\nbtscan.exe', '\netscan.exe',
                     '\advanced_ip_scanner.exe']
  condition: selection
```

#### P8 — `rule.credential_dumping_dual_use_tools`: Dual-Use Memory or Directory Dump Tool Executed

A tool that can dump LSASS's memory or the directory database runs. Developers, SQL Server
support and directory administrators run them daily; the target, `lsass`, is in the command line,
which is not captured: `medium`, 0.5. The offensive-only names are rule 9's.

```yaml
detection:
  selection:
    Image|endswith: ['\procdump.exe', '\procdump64.exe', '\sqldumper.exe', '\createdump.exe',
                     '\ntdsutil.exe', '\dumpit.exe']
  condition: selection
```

#### P9 — `rule.exfiltration_and_tunnel_tool_names`: Exfiltration or Tunnel Tool Executed

A cloud-sync tool common in double extortion, or a tunnel or proxy tool, runs under its public
name. Administrators use `plink` and `pscp`, developers `ngrok` and `cloudflared`: `medium`, 0.5.

```yaml
detection:
  selection:
    Image|endswith: ['\rclone.exe', '\megasync.exe', '\ngrok.exe', '\chisel.exe', '\frpc.exe',
                     '\plink.exe', '\pscp.exe', '\cloudflared.exe']
  condition: selection
```

#### P10 — `rule.script_host_spawns_lolbin`: Script Host Spawns a LOLBin

Windows Script Host or `mshta` starts a binary commonly abused to proxy execution or to fetch a
payload; rule 1 covers Office parents and rule 2 a PowerShell child. `cmd.exe` is not listed:
logon scripts call it constantly.

```yaml
detection:
  selection:
    ParentImage|endswith: ['\wscript.exe', '\cscript.exe', '\mshta.exe']
    Image|endswith: ['\rundll32.exe', '\regsvr32.exe', '\certutil.exe', '\bitsadmin.exe',
                     '\msiexec.exe', '\installutil.exe', '\regasm.exe', '\regsvcs.exe',
                     '\cmstp.exe', '\odbcconf.exe', '\msbuild.exe', '\wmic.exe', '\curl.exe']
  condition: selection
```

#### P11 — `rule.script_host_spawns_persistence_tool`: Script, WMI or Office Parent Starts a Persistence Tool

A dropper sets up persistence: a script host, WMI or an Office application starts the scheduled
task, service, registry or `netsh` tool. Office starting `schtasks.exe` is rule 1's, so the Office
branch leaves it out. Logon scripts and installers wrap the same tools: `medium`, 0.5.

```yaml
detection:
  script_or_wmi_parent:
    ParentImage|endswith: ['\wscript.exe', '\cscript.exe', '\mshta.exe', '\wmiprvse.exe']
    Image|endswith: ['\schtasks.exe', '\sc.exe', '\reg.exe', '\at.exe', '\netsh.exe']
  office_parent:
    ParentImage|endswith: ['\winword.exe', '\excel.exe', '\powerpnt.exe']
    Image|endswith: ['\sc.exe', '\reg.exe', '\at.exe', '\netsh.exe']
  condition: script_or_wmi_parent or office_parent
```

#### N5 — `rule.inbound_remote_admin_from_public_ip`: Remote Administration Service Reached from a Public Address

The host accepted a TCP connection on SSH, SMB, RDP or WinRM from a public address: the service is
exposed to the internet and was reached. Intended exposure (a bastion) and scanners raise it; both
are true for "exposed". A connection accepted is a handshake completed, so the peer's address is
the one the host saw. L4 and L5 are the logon that may follow.

```yaml
logsource:
  product: windows
  category: network_connection
detection:
  inbound_remote_admin:
    Initiated: 'false'
    DestinationPort: [22, 445, 3389, 5985, 5986]
  peer_present:
    SourceIp|exists: true
  non_public_peer:
    SourceIp|cidr: ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
                    '172.16.0.0/12', '192.168.0.0/16', '::/128', '::1/128', 'fc00::/7',
                    'fe80::/10']
  condition: inbound_remote_admin and peer_present and not non_public_peer
```

#### L4 — `rule.rdp_logon_from_public_ip`: Remote Desktop Logon from a Public Address

A remote interactive logon (type 10) succeeded from a public address: someone is in, over RDP,
from the internet. Through a Remote Desktop Gateway or a VPN the address is private and the rule
is silent. A Remote Desktop logon from a private address is not an alert in v1: it would open an
incident, and send its notification, for every help-desk session.

```yaml
logsource:
  product: windows
  category: authentication
detection:
  rdp_logon:
    EventID: 4624
    LogonType: 10
  source_present:
    IpAddress|exists: true
  non_public_source:
    IpAddress|cidr: ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
                     '172.16.0.0/12', '192.168.0.0/16', '::/128', '::1/128', 'fc00::/7',
                     'fe80::/10']
  condition: rdp_logon and source_present and not non_public_source
```

#### L5 — `rule.network_logon_from_public_ip`: Network Logon from a Public Address

A network logon (type 3, SMB or WinRM among them) or a network logon with cleartext credentials
(type 8, IIS basic authentication among them) succeeded from a public address. An anonymous logon
from an internet scanner is reported (ADR-0019 §3) and raises it: true for "exposed".

```yaml
logsource:
  product: windows
  category: authentication
detection:
  network_logon:
    EventID: 4624
    LogonType: [3, 8]
  source_present:
    IpAddress|exists: true
  non_public_source:
    IpAddress|cidr: ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
                     '172.16.0.0/12', '192.168.0.0/16', '::/128', '::1/128', 'fc00::/7',
                     'fe80::/10']
  condition: network_logon and source_present and not non_public_source
```

#### L6 — `rule.logon_attempt_on_locked_out_account`: Logon Attempted on a Locked-Out Account

A logon failed because the account is locked out (`0xc0000234`). The lockout itself, event 4740,
is not captured; this is its visible tail on the host that keeps being tried, typical of brute
force and of a stale saved credential alike. Windows is expected to write the code as `Status`,
with a `SubStatus` of `0x0`; the rule matches either field, so it does not depend on that
expectation (§Open questions 4). It needs the host to audit the Account Lockout subcategory's
failures (§Operational §5).

```yaml
logsource:
  product: windows
  category: authentication
detection:
  failed_logon:
    EventID: 4625
  locked_out_status:
    Status: '0xc0000234'
  locked_out_substatus:
    SubStatus: '0xc0000234'
  condition: failed_logon and (locked_out_status or locked_out_substatus)
```

#### L7 — `rule.new_credentials_logon`: Logon with New Credentials (Type 9)

A logon of type 9, NewCredentials, succeeded: a process now presents other credentials on the
network. Pass-the-hash tools and token-making implants create it; so do `runas /netonly` and some
sign-in flows, which look the same without the logon process, which is not captured: `medium`, 0.5.
It stands in for explicit-credential use (4648), which is not captured.

```yaml
logsource:
  product: windows
  category: authentication
detection:
  selection:
    EventID: 4624
    LogonType: 9
  condition: selection
```

### §8 Fixtures

Amends SPEC-016 §Data contracts §3 by scope. A fixture keeps its format; its `event` holds the
fields of the rule's category, and a case is evaluated as an event of the rule's class: a Launch
for `process_creation`, an Open of class 4001 for `network_connection`, a Logon of class 3002 for
`authentication`.

```json
{
  "rule": "rule.inbound_remote_admin_from_public_ip",
  "description": "what the cases pin",
  "cases": [
    {
      "name": "RDP accepted from a public IPv4 peer",
      "event": {
        "Initiated": "false",
        "SourceIp": "203.0.113.50",
        "SourcePort": 51515,
        "DestinationIp": "10.0.0.5",
        "DestinationPort": 3389,
        "Protocol": "tcp"
      },
      "expected_match": true
    }
  ]
}
```

- A key outside the rule's category is refused. In a `network_connection` or `authentication`
  fixture, a field omitted or `null` is absent; a `process_creation` fixture keeps both of its keys
  (SPEC-016).
- Each new fixture has at least two positive and two negative cases, one negative a near miss: the
  right event with the wrong port, logon type, status, range or parent.
- A rule that tests an address has a positive case with an IPv4 address and one with an IPv6
  address, a negative with the address absent where the field can be absent, and, for the
  non-public list, one negative and one positive on each side of the edge of at least one prefix
  (`172.31.255.255` and `172.32.0.1`).
- A rule over failures has a negative case on a success; a process rule keeps SPEC-016's minimums,
  the device form and the `ParentImage: null` negative included.

### §9 Scenarios

Amends SPEC-016 §Data contracts §4 by scope.

- **A row of any class.** A scenario's row carries `class_uid`; a row without it is of class 1007,
  so the existing scenarios stand unchanged. A row of class 4001 lists `activity_id`, `process_pid`
  and the six network columns of SPEC-019 §Data contracts; a row of class 3002 lists the columns of
  SPEC-020 §Data contracts' Storage table that the route sets, with synthetic users. The runner
  inserts each as the heartbeat route would, and derives the org, the agent, the event ids and the
  times as before. `harness/scenarios/README.md` gains the two shapes.
- **A benign scenario per new rule.** Each of the sixteen new rules has a scenario that names it
  with `expected.alert: false`, a near miss the rule must not raise: SC036 to SC051 (§Test
  scenarios). A benign scenario passes when its agent has no alert, of any rule.
- **Coverage.** Every rule has a positive scenario (unchanged); each of the sixteen has a benign
  one.

### §10 The alert of a non-process event

Amends SPEC-018 §Operational §3's statement of the `dedup_key` by scope, and reads ADR-0012 §5's
subject discriminator per class (§Open questions 5):

```text
dedup_key = "<agent_id>::<rule_id>::<subject>::<bucket_5min>"
subject, class 1007 = process_name                                  (unchanged, ADR-0012 §5)
subject, class 4001 = "net/" + net_direction + "/" + dst_port       e.g. net/inbound/3389
subject, class 3002 = "logon/" + logon_type_id + "/" + status_id    e.g. logon/10/1
```

- **Every component comes from the event's stored columns** and its time, so a resent event gives
  the same key (SPEC-018 §Operational §3). A `process_name` holds no `/`, so the subjects of the
  three classes never meet.
- **The key holds no data about a person:** no address, SID, user name, domain or host name. ADR-0012's
  Amendment 2026-10-13 keeps a user identifier out of the key because alerts have no period
  (`docs/adr/0012-normalize-before-correlate-pipeline.md:334`); an address is kept out for the same
  reason. Two logons of different users of the same type and outcome, on one agent, in one bucket,
  are therefore one alert, which cites the first.
- **The alert's other fields** are as for a process event: the event's `agent_id` and `time`
  (`event_time`), the rule's `title`, `rule_id`, `severity_id`, scores and `cg_mitre`, and
  `source_events` holding the event's id alone. This SPEC adds no column to `alerts`; SPEC-031
  adds its suppression and its matched attributes.
- **Grouping, notification and playbooks are unchanged.** An incident's `grouping_key` is the org,
  the agent, the tactic set and the window (SPEC-007); its title names the tactics and the agent.

## Operational

### §1 The cycle

- **Dispatch by class.** Each event is evaluated against the rules of its class's category alone:
  a `process_creation` rule evaluates class 1007 Launches (`activity_id` 1), a
  `network_connection` rule class 4001 Opens, an `authentication` rule class 3002 Logons. An event of
  another class or activity matches no rule. The class is the event's, never inferred from its
  members: `activity_id` 1 is a Launch, an Open and a Logon in the three classes (ADR-0018 §9).
- **Every rule against every event of its class,** each match an alert, collapsed by its
  `dedup_key` (SPEC-006, unchanged).
- **The order of the cycle is unchanged:** read, resolve the parents of the batch's process
  children, evaluate, score, upsert the alert, group it, notify, run the playbooks, then advance the
  cursor to the batch's last row. SPEC-031's rule state and suppressions apply to every rule of the
  v1 set, whatever its class, as that SPEC states its steps.
- **The production driver** loads the 26 rules once, at its start (SPEC-016 Amendment 2026-10-16);
  a rule outside the contract refuses the start, as before.

### §2 What an alert carries about a person

- **No name, anywhere.** No alert row, `dedup_key`, incident, `grouping_key`, incident title,
  notification email, webhook post or playbook record holds a logon's user name or domain. The
  alert holds the cited event's id; the event keeps the person's data in `cges_events`, for its
  class's period (ADR-0019 Amendment 2026-10-19).
- **No identifier or address in what this SPEC writes.** The `dedup_key` (§Data contracts §10), the
  alert's title and the incident's key and title hold no SID, address or host name. SPEC-031's
  matched attributes, a column of the alert, record a logon's SID and the events' addresses for its
  suppressions' conditions, and never a name (SPEC-031 §Data contracts §3); they are SPEC-031's.
- **Where the data is read.** Through the event the alert cites: the drill, the export and the
  report (ADR-0016 Amendment 2026-12-15, items 5 and 6, and the amendment of SPEC-010 it
  requires), and the explorer (SPEC-032). Each shows a logon's user name and domain to an admin and an analyst,
  and its uid alone to a viewer (decision a1; ADR-0015 Amendment 2026-12-15, item 4).
- **The reconciliation ADR-0019 §9 asks for** is ADR-0016 Amendment 2026-12-15, item 6: an
  alert's citation does not extend an event's life; after its period the drill no longer returns
  it, and an export made before still verifies. Because no alert holds a logon's name, the threat
  model's *a name in an alert outlives its logon* (its Amendment 2026-12-15) does not arise from
  these rules, nor R19's first record.

### §3 The api's ClickHouse row policy

- **Why it matters here.** In the bundle `cg_api` reads rows of class 1007 alone
  (`deploy/docker/clickhouse/initdb/10-users.sh:26`), so the drill of an alert that cites a
  connection or a logon would return no row for it. SPEC-023 §Operational §4 asks the SPEC that adds
  a rule citing another class to widen the policy
  (`docs/specs/SPEC-023-production-deployment.md:208`).
- **Met through SPEC-032.** SPEC-032 §Data contracts §7 replaces the policy with one that admits
  classes 1007, 4001 and 3002, with its upgrade step and deploy_ac_007 as it restates them. This SPEC
  writes no policy of its own: its rules over classes 4001 and 3002 land only on a `main` that has
  that change, or in the same change (§6).
- **Process rules are not concerned:** P1 to P11 cite class 1007 alone, which the policy already
  admits.

### §4 Cost

- **The batch** counts the rows of the three classes. Where SPEC-018's cycle read 1000 process
  rows, it now reads 1000 rows of which the connections and logons take their share.
- **The drain follows T, not Tp.** The sizing note's "The detection cycle reads process rows alone"
  (`docs/product/sizing-note.md:24`) no longer holds. On the development host, Session 110 read
  1.07 process and 0.10 connection events a second, and Session 111 110 process and 97 connection
  events in 30 minutes: connections ranged from a tenth of the process rows to almost as many.
- **The parent queries** run only for a batch with a process child that carries a parent pid, and
  each still reads the org's look-back day (debt #187). With fewer children per batch, the same
  process rows take more cycles, each with that cost.
- **Measured, not assumed.** The release sizing (roadmap step 7, E1 on SPEC-023's Linux baseline)
  measures the cycle with this SPEC's read and the three classes' real shares (§Open questions 1).

### §5 The hosts' audit policy

L4, L5 and L7 see a logon only where the host audits the Logon subcategory's successes; L6 where
it audits the Account Lockout subcategory's failures. On a host that does not, no event arrives and
the rule sees nothing; the agent does not report the policy (ADR-0019 Amendment 2026-11-03), and
the installation's runbook records it (SPEC-024 install_ac_016). N5 needs Kernel-Network alone.

### §6 Order of landing and the gates

1. **This SPEC** lands after Manuel ratified ADR-0015's and ADR-0016's Amendments 2026-12-15
   (on 2026-12-15; contract before code, CLAUDE.md compensating control 1), and its status becomes `Accepted` at
   landing.
2. **The process rules P1 to P11** need no change of the engine. They may land first, as a change
   of their own (`feat/s122-process-rules`): the rules, their fixtures, their scenarios, and
   rules_ac_001's table at 21 rules. That change is under `rules/windows/`, so the elevated gate
   runs for it (CLAUDE.md, *Developer-local SPEC-006 marquee validation* §6).
3. **The read, the vocabularies, the operators, and N5 and L4 to L7** land together, after the
   amendment of SPEC-010 that ADR-0016's Amendment 2026-12-15 requires is written and landed, and
   after its code and the row policy of SPEC-032 §Data contracts §7 are on `main`, or in the same
   change: no rule over class 4001 or 3002 is loaded before the drill's row carries `class_uid`
   (ADR-0018 §9, ADR-0019 §7) and before the api can read the row it cites. Until that amendment
   is on `main` this item does not land; items 1 and 2 do not wait for it. The change is under
   `services/ingest/src/detect/` and `rules/windows/`: the elevated gate runs, detect_ac_001,
   net_ac_010 and auth_ac_013 among it.
4. **Each change** passes the local gate of each workspace it touches, CI, and the self-review of
   CLAUDE.md compensating control 5.

## Security considerations

- **Fail closed, unchanged.** A rule the loader cannot evaluate exactly is refused at load, and the
  driver does not start. New refusals: an unknown category or field, a modifier a type does not
  allow, a value of the wrong type or range, an IPv4-mapped address, a prefix with host bits set,
  and a rule that tests only presence.
- **A rule does not read a person's account.** This SPEC's read projects no user column, and no
  rule field maps to one (§Data contracts §1, §3); SPEC-031's suppressions read the SID and the
  name, outside the rule vocabulary. A rule that names a person, the targeted watch of one account,
  needs a decision of Manuel's first (§Open questions 3).
- **No alert carries a logon's name** (§Operational §2), so the alerts table, which has no period,
  keeps none past the logon's own; what this SPEC writes holds no SID or address either.
- **A flood is bounded by the subject.** An enrolled agent that forges events, or a copy of its
  identity (the threat model's R18), raises at most one alert per rule, agent, subject and five
  minutes. For the five new rules over connections and logons the subjects are the ports and logon
  types their conditions admit: N5 five ports, L5 two logon types, L4 and L7 one, L6 one per logon
  type. The process rules' subject is the process name, as before. The server cannot tell a forged
  logon from a real one, and the alert names the reporting agent (the threat model's Amendment
  2026-12-15, §4 Spoofing); v1 takes no action on its own.
- **Fields an attacker writes.** `WorkstationName` is what the client sends; no v1 rule reads it. A
  4625's `IpAddress` is the address Windows saw for the attempt. An inbound connection's peer
  completed a TCP handshake; an outbound attempt may have failed (ADR-0018 §10).
- **Absent values.** `not` over a block on an absent field is true; every rule that negates an
  address block requires the address (§Data contracts §4, §7), and the fixtures test the absent case.
- **No regular expression and no new dependency** in matching (§Data contracts §4).
- **The api reads connections and logons** in the bundle once SPEC-032 widens the row policy
  (§Operational §3), under decision b1 and ADR-0015's Amendment 2026-12-15: its limits, its audit
  and the role rule on a logon's user are that amendment's and SPEC-032's.

## Acceptance criteria

Each maps to the test named; all are CI-able on synthetic events against the suites' test
containers, but v1det_ac_014, which runs in the elevated gate. v1det_ac_016 and v1det_ac_017 are
landing gates on tests other documents own, not tests of this SPEC. Before the code, each test of
this SPEC is run against the tree without it and seen failing for the missing behaviour (CLAUDE.md
compensating control 1).

- **v1det_ac_001 (three classes, one cursor).** `services/ingest/test/v1det-ac-001-three-classes.test.ts`.
  In one org, rows of classes 1007, 4001 and 3002 interleaved across three inserts, and one row of
  class 1001 written directly:
  1. one cycle reads the rows of the three classes in `(arrived_at, event_id)` order, and not the
     1001 row; `eventsEvaluated` counts them;
  2. the cursor ends on the batch's last row, a row of class 4001 in the test;
  3. in another org whose rows are all of class 3002, a cycle advances the cursor to its last row;
  4. a row younger than the settle margin, of class 4001, is not read until a cycle whose margin it
     has passed.
- **v1det_ac_002 (the normalized events).** `services/ingest/test/v1det-ac-002-normalized-events.test.ts`.
  - Each field of §Data contracts §3 reads its column: `Initiated` for both directions, `EventID`
    for both outcomes, each `LogonType` value the agent writes.
  - Each is absent where the table says so: `Status` and `SubStatus` on a success, `IpAddress` and
    `WorkstationName` on a logon without them, an address that does not parse.
- **v1det_ac_003 (the loader).** `services/ingest/test/v1det-ac-003-loader.test.ts`.
  - A rule of each new category, using every field of its vocabulary, loads.
  - Each refusal of §Data contracts §3, §4 and §5 happens at load and names the construct:
    `Image` in a `network_connection` rule; `TargetUserName`, `TargetUserSid` and
    `TargetDomainName`; `CommandLine`; `'3389'` quoted on a port; `true` unquoted on `Initiated`;
    `endswith` on a port or on an address; `cidr` on a string; port 65536; `LogonType` 0 and 6;
    `EventID` 4648; `Status` `'0xC000006X'`; `10.0.0.1/8`; `::ffff:10.0.0.0/104`; an `exists` value
    that is not a boolean; a rule whose only block is `SourceIp|exists: true`; a rule with nine
    blocks made only of `exists`; a category `registry_event`.
- **v1det_ac_004 (cidr).** `services/ingest/test/v1det-ac-004-cidr.test.ts`. IPv4 and IPv6 addresses
  match and miss at both edges of a prefix; `/0`, `/32` and `/128` behave as their lengths say; an
  IPv4 address never matches an IPv6 prefix, nor the reverse; exact match on an address compares
  addresses (`2001:DB8:0:0::5` matches a stored `2001:db8::5`).
- **v1det_ac_005 (exists and numbers).** `services/ingest/test/v1det-ac-005-exists-numeric.test.ts`.
  `exists: true` and `exists: false` on a present and an absent field of each class, `ParentImage`
  among them; a block that negates an address is true on an absent address, and the rule that
  requires the address with `exists: true` does not fire; a list of ports or logon types is their
  OR.
- **v1det_ac_006 (dispatch by class).** `services/ingest/test/v1det-ac-006-dispatch.test.ts`. A rule
  of each category against an event of each class: only its own class matches. A class 4001 row,
  whose `activity_id` is 1, matches no `process_creation` rule, not even one that requires
  `Image|exists: false`; a 1007 Terminate matches none.
- **v1det_ac_007 (the alert of a non-process event).** `services/ingest/test/v1det-ac-007-alert-identity.test.ts`.
  - Matches of N5 on two connections of one agent, inbound to port 3389, in one bucket: one alert.
    On port 445: a second.
  - Matches of L6 on two failed logons of different users and addresses, of one logon type, in one
    bucket: one alert. Of another logon type: a second.
  - A 1007 alert's `dedup_key` is byte for byte the key it was before this SPEC.
  - For an L4 alert: `source_events` holds the logon's id alone; `event_time` is its time; the
    alert's title and `dedup_key`, its incident's `grouping_key` and title, and the email the fake
    transport captured hold none of the logon's SID, name, domain, address or host name; no
    column of the alert's row holds its name or domain.
- **v1det_ac_008 (the rule set).** `services/ingest/test/rules-ac-001-loader-contract.test.ts`,
  amended. The 26 rules of §Data contracts §7 load, each with the table's category, level,
  severity, score, tactics and techniques; the three rules that test a public address carry §6's
  list, the same in each.
- **v1det_ac_009 (fixtures).** `services/ingest/test/rules-ac-002-fixtures.test.ts`, amended. Every
  rule has a fixture that meets §Data contracts §8, every case evaluates as expected, and every key
  of a case belongs to its rule's category.
- **v1det_ac_010 (scenarios).** `services/ingest/test/rules-ac-003-scenarios.test.ts`, amended.
  Every scenario passes against the 26 rules; every rule has a positive scenario, and each of the
  sixteen new rules a benign one; each new rule's positive scenario raises exactly one alert, of
  that rule, and its benign scenario none.
- **v1det_ac_011 (net_ac_004, restated).** `services/ingest/test/net-ac-004-detection-unaffected.test.ts`,
  which keeps its name. A matching `winword.exe` → `powershell.exe` pair of class 1007 is stored
  among 4001 rows of the same agent and the same pids, one of them a row of the parent's pid
  between the parent's Launch and the child. One cycle reads the two 1007 rows and the 4001 rows,
  `eventsEvaluated` counting them all; the child still resolves its parent to `winword.exe`, the
  4001 row never taken for a Launch; and the one alert written is the pair's.
- **v1det_ac_012 (auth_ac_004, restated).** `services/ingest/test/auth-ac-004-detection-unaffected.test.ts`,
  which keeps its name. The same pair among 3002 rows of the same agent: one cycle reads the 1007
  and the 3002 rows, evaluates the 3002 rows against the authentication rules, none of which
  matches them, and writes the pair's one alert.
- **v1det_ac_013 (regression).** The SPEC-006, SPEC-007, SPEC-011, SPEC-014, SPEC-015, SPEC-016 and
  SPEC-018 suites stay green and unchanged, but for the tests this SPEC names and one case of
  eval_ac_003 (`services/ingest/test/eval-ac-003-fail-closed.test.ts:102`): "another logsource
  category" is `registry_event`, since `network_connection` now loads.
- **v1det_ac_014 (the marquees, elevated).** `services/ingest/test/detect-ac-001-marquee.test.ts`,
  unchanged. In the elevated gate detect_ac_001 runs its cycle over the 26 rules and the three
  classes and asserts what SPEC-016 §Operational §3 and SPEC-006's Amendment 2026-12-09 state;
  alerts of other rules are logged, not asserted. net_ac_010, auth_ac_013 and the seven
  `--ignored` agent tests pass in the same run.
- **v1det_ac_015 (the drill reads the three classes).** `services/api/test/v1det-ac-015-drill-three-classes.test.ts`.
  An incident whose alerts cite a 1007, a 4001 and a 3002 event: the drill returns the three rows in
  `(time, event_id)` order, each with its `class_uid`, read through the api's own ClickHouse
  connection under the row policy SPEC-032 §Data contracts §7 writes. The other members of
  classes 4001 and 3002 in the drill's row are the criteria of the amendment of SPEC-010 that
  ADR-0016's Amendment 2026-12-15 requires.
- **v1det_ac_016 (an earlier export verifies), a landing gate.** ADR-0016's Amendment 2026-12-15,
  item 4, gives this criterion to SPEC-010's Amendment 2026-12-15, whose drill_ac_008
  (`services/api/test/drill-ac-008-earlier-export.test.ts`) asserts it: an export written before
  that amendment's code, kept as a fixture, verifies with the verifier of that code. This SPEC adds
  no test of its own for it. Its rules over classes 4001 and 3002 land only on a `main` where that
  test exists and is green (§Operational §6, item 3). A report already recorded is
  not re-read by the verifier, and nothing here changes its `forensic.report` row (the same item).
- **v1det_ac_017 (the row policy, through SPEC-032).** `deploy/docker/test/stack.test.mjs`, in
  `deploy-ci`. deploy_ac_007 as SPEC-032 restates it is green on the `main` where this SPEC's
  rules over classes 4001 and 3002 land.

## Test scenarios

Every scenario declares `expected_detection_source`, `rule` for a positive one and `null` for a
benign one (ADR-0005 §Harness obligation). Paths are in Win32 form; a single process has a parent
that was not captured. Public addresses come from the documentation ranges (§Data contracts §6).

| Rule | Positive scenario | Expected | Benign scenario | Expected |
|---|---|---|---|---|
| P1 | SC020: `C:\Windows\System32\fodhelper.exe` → `cmd.exe` | 1 alert, 0.8 | SC036: `eventvwr.exe` → `mmc.exe` | 0 |
| P2 | SC021: `C:\Windows\System32\inetsrv\w3wp.exe` → `cmd.exe` | 1 alert, 0.75 | SC037: `w3wp.exe` → `csc.exe`, ASP.NET compiling a page | 0 |
| P3 | SC022: `C:\Windows\System32\wbem\WmiPrvSE.exe` → `powershell.exe` | 1 alert, 0.55 | SC038: `WmiPrvSE.exe` → `wmiadap.exe` | 0 |
| P4 | SC023: `AcroRd32.exe` → `cmd.exe` | 1 alert, 0.6 | SC039: `chrome.exe` → `cmd.exe`, a native messaging host | 0 |
| P5 | SC024: `wscript.exe` → `vssadmin.exe` | 1 alert, 0.5 | SC040: a backup agent's `backupagent.exe` → `vssadmin.exe` | 0 |
| P6 | SC025: `C:\Users\alice\Downloads\sdelete64.exe` | 1 alert, 0.55 | SC041: `cmd.exe` → `wevtutil.exe`, at a console | 0 |
| P7 | SC026: `C:\Users\alice\Desktop\SharpHound.exe` | 1 alert, 0.55 | SC042: `C:\Program Files (x86)\Nmap\ncat.exe` | 0 |
| P8 | SC027: `C:\Tools\procdump64.exe` | 1 alert, 0.5 | SC043: `C:\Tools\procexp64.exe` | 0 |
| P9 | SC028: `C:\Users\alice\AppData\Local\rclone\rclone.exe` | 1 alert, 0.5 | SC044: `C:\Program Files\PuTTY\putty.exe` | 0 |
| P10 | SC029: `mshta.exe` → `rundll32.exe` | 1 alert, 0.6 | SC045: `wscript.exe` → `notepad.exe` | 0 |
| P11 | SC030: `wscript.exe` → `schtasks.exe` | 1 alert, 0.5 | SC046: `cmd.exe` → `schtasks.exe`, at a console | 0 |
| N5 | SC031: inbound to port 3389 from `203.0.113.50` | 1 alert, 0.6 | SC047: inbound to port 3389 from `192.168.1.20` | 0 |
| L4 | SC032: logon type 10 succeeded from `198.51.100.23` | 1 alert, 0.7 | SC048: logon type 10 succeeded from `10.20.0.15` | 0 |
| L5 | SC033: logon type 3 succeeded from `2001:db8::5` | 1 alert, 0.6 | SC049: logon type 3 succeeded from `172.16.4.2` | 0 |
| L6 | SC034: logon failed, `Status` `0xc0000234`, `SubStatus` `0x0` | 1 alert, 0.5 | SC050: logon failed, `0xc000006d` and `0xc000006a`, a wrong password | 0 |
| L7 | SC035: logon type 9 succeeded | 1 alert, 0.5 | SC051: logon type 2 succeeded | 0 |

The system binaries live under `C:\Windows\System32\`, the Office and reader parents under `C:\Program
Files\`, as in SC001. Each positive scenario raises its rule alone among the 26.

## Risks

| Risk | Mitigation |
|---|---|
| The new rules raise alerts on legitimate administration, development and management software | Levels mostly `medium`, scores below 0.7 where use is common; suppressions (decision 1); the lab corpus measures each rule (§Open questions 2) |
| P2, P3 and P4 miss a child whose parent started before the agent or more than 24 h before it | Stated per rule (§Data contracts §7); the exit is a parent stamped by the agent (roadmap §B2) |
| Without the command line, P5, P6, P8 and L7 cannot tell the harmful act from the routine one | Honest levels; the rules are signals inside an incident; B2 and B3 lift the ceiling |
| An organisation that numbers its networks from public space sees internal logons and connections as public | Stated (§Data contracts §6); suppressions; reopened with the lab or a client |
| Reading connections and logons slows the drain | Measured at the release sizing (§Operational §4, §Open questions 1) |
| A logon rule sees nothing on a host that does not audit logons | Stated (§Operational §5); the installation's evidence records the policy |
| A rule over class 4001 or 3002 loaded before the drill carries `class_uid` would seal unlabelled rows; one loaded before the row policy widens would leave alerts whose drill hides their event | §Operational §6 item 3 orders the landing after both |

## Open questions

1. **The drain with three classes.** Whether the cycle holds T with this SPEC's read. **Reopen:**
   the release sizing (step 7, E1), or the driver logging its cap on most passes.
2. **The levels and the scores.** Estimates until measured. **Reopen:** step 7's lab corpus; a
   change is an amendment of §Data contracts §7.
3. **A logon's account in a rule.** A rule on the built-in Administrator (a SID ending in `-500`)
   is a real detection, and a rule that names a person is a targeted watch of that person. **Reopen:**
   a rule that needs it, with Manuel's decision on that data about people.
4. **Where Windows writes a lockout's code.** L6 matches `Status` or `SubStatus`. **Reopen:** the
   lab records a lockout's 4625; narrowing the rule is a change of the rule, with its fixture.
5. **ADR-0012 §5's subject for a class without a process.** §5 fixes the key as
   `<agent_id>::<rule_id>::<process_name>::<bucket>` and calls `process_name` "the subject
   discriminator" (`docs/adr/0012-normalize-before-correlate-pipeline.md:89`, `:95`); §Data
   contracts §10 gives classes 4001 and 3002 a subject of their own and leaves class 1007's key as
   it is. **Reopen:** at the ratification of this branch, if Manuel reads §5 as fixing
   `process_name` for every class, a one-paragraph ADR-0012 amendment lands before this SPEC.

## Decision record

Claude Code's, inside the accepted ADRs and Manuel's decisions of 2026-12-15 (§Context item 4).
Each entry names the alternative discarded and why.

1. **One cursor over the three classes,** SPEC-018's. Discarded: a cursor per class, three rows of
   `detect_watermark` per org, three reads per cycle and a migration, for no gain in order: ADR-0018
   §9 put the classes in one table for one arrival order.
2. **A normalized event per class, told apart by `class_uid`.** Discarded: one wide record with
   every member nullable, where a rule over one class could read another's defaults as values.
3. **Windows Security's field names for logons** (`EventID`, `LogonType`, `Status`, `SubStatus`,
   `IpAddress`, `WorkstationName`, `AuthenticationPackageName`), so a reader of Windows' events
   reads the rule. Discarded: the column names (`status_id`, `logon_type_id`), which match no Sigma
   rule's text.
4. **Sigma's `Initiated` for the direction, and initiator and acceptor for the endpoints**
   (ADR-0018 §4). Discarded: a `Direction` field of the product's own; local and remote endpoints,
   which the stored row does not hold and which a rule would have to derive.
5. **No account in the rule vocabulary in v1.** Discarded: `TargetUserName` and `TargetUserSid`,
   which no v1 rule needs and which would let a rule watch a named person (§Open questions 3).
6. **Exact match and `cidr` alone on addresses.** Discarded: the string modifiers, where `10.1`
   as a prefix also matches `10.100.0.1`.
7. **`exists`, and a loader check that a rule tests a value.** Discarded: SPEC-016's stopgap, a
   `ParentImage|contains: '\'` block, which says presence by accident; and no check, which lets a
   presence-only rule raise an alert for every event.
8. **A `dedup_key` subject per class that names no person.** Discarded: the event id, which
   collapses nothing and lets one scanner raise an alert per connection; the peer's address or the
   account, data about people kept in alerts without a period (ADR-0012 Amendment 2026-10-13); an
   empty subject, which merges an exposed RDP and an exposed SMB into one alert.
9. **L4 redefined to a public source.** Discarded: any Remote Desktop logon at `low`, which opens an
   incident and sends a notification for every help-desk session; and the survey's two tiers, which
   a rule of one level cannot express.
10. **L6 redefined as a logon attempted on a locked-out account.** Discarded: "an account locked
    out", which needs event 4740, not captured, and a capture change that is Manuel's.
11. **P3 without `services.exe`,** which starts before the agent and so never resolves as a parent.
    Discarded: keeping a branch that cannot fire.
12. **P4 without `cmd.exe` under browsers** (native messaging hosts). Discarded: keeping it at a
    lower level, which keeps the noise.
13. **P8 dual-use tools alone; P7 without `bloodhound.exe` and `ldapdomaindump.exe`.** Discarded:
    the survey's offensive-only legacy names in a `medium` rule, which would undersell them (rule 9
    is their place, in a change of its own); an analysis interface that discovers nothing; and a
    tool with no Windows executable of its own.
14. **A benign scenario per new rule.** Discarded: positives alone, which do not show that a rule
    is silent on its nearest benign case in a whole cycle.
15. **The row policy widened through SPEC-032,** on which this SPEC's rules over classes 4001 and
    3002 wait (§Operational §3). Discarded: a widening of this SPEC's own, a second statement of the
    same policy, its upgrade step and deploy_ac_007; and rules that land before any widening, whose
    alerts' drill would hide their event.

## Effect on other documents

Each point below is superseded by scope where it differs from this SPEC; the text stays, and each
SPEC keeps `Accepted`. Records (*Ratification record* and *Context* entries) stand as records.

- **SPEC-006** (`docs/specs/SPEC-006-detection-mvp.md`): its Amendment 2026-10-11 (`:266`), which
  defers network and authentication rules to "the detection SPEC that makes the class
  load-bearing", is delivered here for classes 4001 and 3002; registry and file keep their
  destination.
- **ADR-0012's Amendment 2026-10-11** names this SPEC's place, and says the read-model selects class
  1007 "because the detection MVP reads Process Activity only"; the forward read it means is
  SPEC-018 §Operational §1's, which this SPEC widens. The ADR's text is not changed here: a line
  that records the widening in the ADR is an amendment of it, which is Manuel's.
- **SPEC-015** (`docs/specs/SPEC-015-detection-evaluator-generalization.md`):
  - `:22` the fields: `process_creation`'s are unchanged, and §Data contracts §3 adds the two
    categories' vocabularies;
  - `:23` and `:33` the modifiers: `cidr`, `exists` and numeric equality join them, by type (§4);
  - `:25` the dispatch: three categories are implemented;
  - `:35` "non-string values": integers on number fields and a boolean on `exists` are values;
  - `:37` and `:38`, other categories and the widening of the read-model: delivered for 4001 and
    3002, as its Amendment 2026-10-11 (`:100`) sent them here; file and registry stay out;
  - `:45` "A `null` field makes every item on that field false": except `exists: false`;
  - `:52` the guard: by the event's class and activity (§Operational §1);
  - `:61` eval_ac_003's "another logsource": a category none of the three (v1det_ac_013).
- **SPEC-016** (`docs/specs/SPEC-016-detection-rule-set-v1.md`):
  - `:30` "the SPEC-006 MVP rule plus nine rules": the 26 rules of §Data contracts §7;
  - `:43` and its Amendment 2026-10-11 (`:467`): rules over network and authentication are this
    SPEC's; file and registry keep their destination;
  - `:72` to `:83` the table: §Data contracts §7's;
  - `:85` "`logsource` `windows` / `process_creation`": each rule's own category;
  - `:89` to `:92` the authoring constraints: as §Data contracts §7 states them, `:90`'s `not`
    widened to any field that can be absent, and one more;
  - `:339` "Each case is evaluated as the Launch": as an event of the rule's class (§8);
  - `:350` a scenario's process columns: a row of any class (§9);
  - `:358` and `:406` coverage: a benign scenario for each new rule;
  - `:404` rules_ac_001's "the ten rules load": the 26 (v1det_ac_008); `:405` rules_ac_002: per
    category (v1det_ac_009);
  - `:453`, Ratification record item 2, which set aside web-server, WMI and browser lineage rules,
    stands as a record; decision (2) takes P2 to P4 with the risk it named.
- **SPEC-018** (`docs/specs/SPEC-018-detection-read-model-arrival-cursor.md`):
  - `:56` "Classes other than Process Activity 1007": read here;
  - `:91` `class_uid = 1007` in the forward read: `class_uid IN (1007, 4001, 3002)`, with the
    projection of §Data contracts §1;
  - `:100` "Launch events only": by category (§Operational §1);
  - `:115` the `dedup_key`'s components: with §Data contracts §10's subject;
  - `:150` NFR-018-002's "Launch and Terminate alike": every row of the three classes;
  - §Operational §5, parent resolution: unchanged; its children are rows of class 1007.
- **SPEC-019** (`docs/specs/SPEC-019-agent-network-telemetry-windows-etw.md`):
  - `:10` "the rows of this SPEC do not reach it": they do;
  - `:45` rules over network events: delivered here; the `class_uid` precondition is met by the
    amendment of SPEC-010 that ADR-0016's Amendment 2026-12-15 requires, with its code, before any
    such rule loads (§Operational §6);
  - `:149` and `:150` §Operational §8: the read-model reads class 4001, and the drill's row carries
    `class_uid`;
  - `:172` net_ac_004: restated as v1det_ac_011; `:205` its risk row stands, net_ac_004 still
    guarding a row of class 4001 taken for a Launch.
- **SPEC-020** (`docs/specs/SPEC-020-agent-logon-telemetry-windows-security-log.md`):
  - `:11` "the read-model selects class 1007": it reads class 3002;
  - `:48` rules over logons: delivered here; their API and dashboard views, with their access
    rules, are SPEC-032's and ADR-0015 Amendment 2026-12-15's;
  - `:178` and `:179` §Operational §9: as for SPEC-019 `:149` and `:150`;
  - `:206` auth_ac_004: restated as v1det_ac_012.
- **SPEC-023**: `:208`, the widening it asks of the SPEC that adds a rule citing another class, is
  met through SPEC-032 §Data contracts §7, which also restates deploy_ac_007 (`:316`); Decision
  record item 4 (`:374`) stands as a record.
- **The sizing note:** `:24`'s "The detection cycle reads process rows alone" reads that it reads
  rows of classes 1007, 4001 and 3002, with this SPEC's code.
- **The threat model:** its Amendment 2026-12-15 states the row policy's widening, R11 and R19; this
  SPEC's §Operational §2 is the "logon rules' SPEC" its §4 *Information Disclosure* names, and it
  keeps a logon's name out of the alert, its `dedup_key` and its incident's `grouping_key`.
- **`rules/windows/README.md`, `rules/tests/README.md` and `harness/scenarios/README.md`:** the rule
  set, the fixture format per category, and the scenario rows of classes 4001 and 3002, with the
  code.
- **Debt #38** closes with the code of the amendment of SPEC-010 that ADR-0016's Amendment
  2026-12-15 requires, not with this SPEC's.

## References

- [ADR-0005](../adr/0005-detection-rules-and-ml-in-parallel.md) — §Harness obligation.
- [ADR-0012](../adr/0012-normalize-before-correlate-pipeline.md) — §3, §4, §5 and its Amendment
  2026-10-13, §7 and its Amendments 2026-10-09 and 2026-10-11.
- [ADR-0015](../adr/0015-readonly-clickhouse-reader-in-api.md) — its Amendment 2026-12-15 (b1, a1).
- [ADR-0016](../adr/0016-forensic-evidence-hash-chain.md) — its Amendment 2026-12-15 (c1).
- [ADR-0018](../adr/0018-cges-network-activity-v0-1.md) — §4, §5, §9, §10.
- [ADR-0019](../adr/0019-cges-authentication-v0-1.md) — §3, §4, §5, §7, §9; its Amendments
  2026-10-19 and 2026-11-03.
- [SPEC-006](SPEC-006-detection-mvp.md), [SPEC-007](SPEC-007-incident-grouping-mvp.md),
  [SPEC-010](SPEC-010-forensic-event-drill.md), [SPEC-015](SPEC-015-detection-evaluator-generalization.md),
  [SPEC-016](SPEC-016-detection-rule-set-v1.md),
  [SPEC-018](SPEC-018-detection-read-model-arrival-cursor.md),
  [SPEC-019](SPEC-019-agent-network-telemetry-windows-etw.md),
  [SPEC-020](SPEC-020-agent-logon-telemetry-windows-security-log.md),
  [SPEC-023](SPEC-023-production-deployment.md), [SPEC-024](SPEC-024-agent-installer-service.md),
  [SPEC-031](SPEC-031-alert-suppressions-and-rule-state.md),
  [SPEC-032](SPEC-032-event-explorer.md),
  [SPEC-033](SPEC-033-soc-overview-coverage-kpis-report.md), SPEC-034 (wave 2, not yet written).
- [Threat model](../security/threat-model.md) — R11, R18, R19; its Amendment 2026-12-15.
- [Sizing note](../product/sizing-note.md) and [validation plan](../product/validation-plan.md).
- `services/ingest/src/detect/` (`read-model.ts`, `engine.ts`, `condition.ts`, `alerts.ts`,
  `index.ts`, `types.ts`), `services/ingest/src/routes/heartbeat.ts`,
  `services/ingest/src/db/clickhouse-bootstrap.ts`, `agent/cg-agent/src/cges/emit.rs`,
  `agent/cg-agent/src/logon/`, `agent/cg-agent/src/etw/network.rs`,
  `deploy/docker/clickhouse/initdb/10-users.sh`.
- [MITRE ATT&CK Enterprise](https://attack.mitre.org/tactics/enterprise/) — the tactics and
  techniques cited; RFC 1918, RFC 4193, RFC 5737, RFC 3849, RFC 6598 — the address ranges.
