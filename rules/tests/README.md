# Rule tests

One `<name>.test.json` fixture per rule in [`../windows/`](../windows/) (SPEC-016 §Data contracts §3, as SPEC-030 §Data contracts §8, SPEC-034 §Data contracts §7 and SPEC-040 §Data contracts §5 amend it), evaluated by `rules_ac_002` (`services/ingest/test/rules-ac-002-fixtures.test.ts`):

```json
{
  "rule": "rule.<name>",
  "description": "what the cases pin",
  "cases": [
    {
      "name": "short case name",
      "event": { "Image": "...", "ParentImage": "... or null" },
      "expected_match": true
    }
  ]
}
```

A case's `event` holds the fields of its rule's category, and the case is evaluated as an event of the rule's class:

| Category | Evaluated as | `event` keys |
|---|---|---|
| `process_creation` | the Launch (`activity_id = 1`) of a process of class 1007 | `Image` and `ParentImage`, both always present; `ParentImage: null` is a parent that was not resolved. And `CommandLine`, the line as the agent sends it (SPEC-040); `null`, or the key left out, is a line not known |
| `network_connection` | an Open of class 4001 | `Initiated` (`"true"` or `"false"`), `SourceIp`, `SourcePort`, `DestinationIp`, `DestinationPort`, `Protocol`, and `Image`, the image of the connection's process (SPEC-034); `Image: null` is a process that did not resolve |
| `authentication` | a Logon of class 3002 | `EventID` (4624 or 4625), `LogonType`, `Status`, `SubStatus`, `IpAddress`, `WorkstationName`, `AuthenticationPackageName` |

In a `network_connection` or `authentication` fixture a key omitted or `null` is an absent field; ports, `EventID` and `LogonType` are JSON integers. A key outside the rule's category fails the fixture. Each fixture has:

- `rule` equal to the `id` of `../windows/<name>.yml`;
- at least two positive cases and at least two negative cases, one negative a near miss: the right name in the wrong place, the right child under the wrong parent, or the right event with the wrong port, logon type, status or range;
- for a `process_creation` rule, a positive case with every path in the device form (`\Device\HarddiskVolume3\…`), and, when its `condition` reads `ParentImage`, a negative case with `ParentImage: null`;
- for a rule that tests an address, a positive case with an IPv4 address and one with an IPv6 address, and a negative case with the address absent; for the non-public list, a negative case on `172.31.255.255` and a positive case on `172.32.0.1`, the two sides of the edge of `172.16.0.0/12`; for the private prefixes (SPEC-034), the reverse: a positive case on `172.31.255.255` and a negative case on `172.32.0.1`;
- for a rule over failures (`EventID: 4625`), a negative case on a success;
- for a rule that reads `CommandLine` (SPEC-040 §Data contracts §5), at least three positive and four negative cases, and among them:
  - a positive case whose line holds, past its program, the three kinds of trick together: a run of blanks, or a blank that is no space; a quote, a backtick or a caret; and a long dash, or a `/` that starts a word;
  - a negative case that writes `CommandLine: null`;
  - two more negative cases, each with a line: a near miss, one key away from a positive case, and an ordinary use of a positive case's program;
  - a positive case with `<redacted>` in its line, as the agent's own hiding writes it (SPEC-021 §Data contracts §1).

`rules_ac_002` fails when a rule has no fixture, a fixture has no rule, a fixture misses a minimum, a case holds a key of another category, or a case does not evaluate as expected. For the sixteen rules of SPEC-030, N1 to N4 of SPEC-034 and the twelve of SPEC-035, it reads the near miss as a negative case that differs from one of the fixture's positive cases in exactly one key; for SPEC-016's ten, the near miss is checked in review.

## Ordinary command lines

[`ordinary-command-lines.json`](ordinary-command-lines.json) is no fixture of a rule: it holds lines of ordinary programs, over which `cmdrule_ac_009` (`services/ingest/test/cmdrule-ac-009-ordinary-lines.test.ts`) runs the whole rule set (SPEC-040 §Data contracts §5). We write them from the products' public documentation. No line, name or address comes from a real computer.

```json
{
  "description": "what the file is",
  "lines": [
    {
      "name": "a name no other entry has",
      "from": "windows",
      "source": "the public documentation the line was written from",
      "Image": "...",
      "ParentImage": "... or null",
      "CommandLine": "...",
      "raises": ["rule.<name>"]
    }
  ]
}
```

- `from` is one of `windows`, `office`, `browser`, `printing`, `antivirus`, `backup`, `remote_support`, `developer`, `management` and `administrator`.
- `raises` names the rules that match the line, as SPEC-040 §Data contracts §4 expects of ordinary use, and is left out when none does.

`cmdrule_ac_009` fails when the file has fewer than 150 lines, or none from one of those places; when two entries have the same name, or the same image, parent and line; when a rule matches a line that is not marked with it, or does not match one that is; and when a rule is marked on more than three lines.

## Correlation cases

A rule that carries a `correlation` block (SPEC-034 §Data contracts §2) has correlation cases alone (§7):

```json
{
  "name": "met: ten failures from one address in three minutes",
  "events": [
    { "offset_ms": 0, "EventID": 4625, "IpAddress": "203.0.113.7", "repeat": 10, "every_ms": 20000 },
    { "offset_ms": 200000, "agent": "b", "EventID": 4625, "IpAddress": "203.0.113.7" }
  ],
  "fires_at": [9]
}
```

- `events` lists the case's events in arrival order. Each has `offset_ms`, its time after the case's base; an optional `agent`, a name the case gives a host (`a` when absent), each name one agent; its fields, those of the category's table above and the key only a correlation takes, `ProcessId` for a connection and `TargetUserName` for a logon; and an optional `repeat`, with `every_ms`: the event `repeat` times, `every_ms` apart.
- `fires_at` lists the indexes, in the expanded events, of the events at which the rule fires, `correlate` running over those events alone.
- The case's name starts with a tag and a colon that says what it pins. Each fixture has a case of each of these tags: `met:`, the threshold met exactly, which fires; and, none of which fires, `short:`, one short of it; `past timespan:`, that count past the timespan; `two groups:` and `two agents:`, two groups or two hosts each short; `group-by absent:`, a group-by field absent, but for a rule grouped by `ProcessId` alone, whose column is never absent in a stored row; `repeated value:`, a value repeated, for a `value_count`; `second step first:`, for a `temporal_ordered`. Other cases may carry other names.
