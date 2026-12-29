# SPEC-038: What leaves for the AI — the second filter, the public list and the message

- **ID:** SPEC-038
- **Title:** What leaves for the AI — the second filter, the public list and the message
- **Status:** Accepted. Manuel answered its open question on 2026-12-26 (Decision record 10).
- **Depends on:**
  - ADR-0024 §4 (the second filter), §5 (what comes back), §8 (the vendors) and its *Evidence*, ratified on 2026-12-26. This SPEC implements them. Its amendment of the same date corrects three of its sentences (Decision record 10).
  - ADR-0020 and its Amendment 2026-12-26: neither the command line nor the SID leaves as stored.
  - The threat model's Amendment 2026-12-26 (ADR-0024), R22 and R27.
  - SPEC-021: the first filter, on the endpoint, and its marks and markers. It does not change.
  - SPEC-030 §Data contracts §1 and SPEC-034 §Data contracts §1: the columns of an event, its parent's image and a connection's process.
- **Used by:** SPEC-039, the triage. The investigator's SPEC will use it too.
- **Authors:** Manuel (project owner; the decisions of 2026-12-25 and 2026-12-26), Claude Code (proposal and implementation)

## Summary

One function turns an event into a text that can leave the client's server, or says why it cannot. The text is made of the words of a public list, of placeholders and of short numbers, and of nothing else. A second function, which shares only the list with the first, reads the exact text that would leave and refuses it if anything else is there. This SPEC fixes that language, the list and how it is renewed, what makes two events the same act, the message to the decision model and the answer that is accepted. All of it can be built and tested without a vendor.

## Context

1. **Why a second filter.** The agent's filter hides the secrets it knows and says which it misses (SPEC-021). A text that goes to a vendor needs the opposite: what is not known does not pass (ADR-0024 §4, A6).
2. **What is known to work.** A prototype was built and attacked twice before the ADR (ADR-0024, *Evidence*). This SPEC writes its rules as requirements. The product's code brings its cases as its first tests. **Its last version has not been attacked again.**
3. **What the server knows of an event.** Detection reads the columns this filter needs, but for a logon's domain (`services/ingest/src/detect/read-model.ts:180-187`, `:165-171`). A process carries its user's SID and not the name. The computer's name is `agents.hostname` (`services/ingest/src/db/migrations/0010_agent_certificates.ts:47`).
4. **What the agent already says.** A line of 1,024 UTF-16 units or more may be cut (`agent/cg-agent/src/cges/redact.rs:45`, `:61`). A process without its kernel record is marked, and a row of an older agent reads so too (`services/ingest/src/db/clickhouse-bootstrap.ts:167-180`).

## Scope

### In scope

1. The filter and the checker, for a process's start, an opened connection and a logon.
2. The list of words: its file, its sources, its exceptions, its renewal and its checks.
3. The act: what makes two events the same.
4. The map from placeholders to what they stand for, and the way back.
5. The message to a decision model and the form of its answer.
6. The test vectors, and the generator of hostile events.

### Out of scope

- The service, its queue, its keys, the questions' use, the schema, the pages and the notices [SPEC-039].
- The investigation by Mistral and its messages [the investigator's SPEC, on this filter].
- The inspection of mail, which needs fields and kinds of text of its own [its SPEC, with an amendment of ADR-0024].
- The evaluation's numbers: how much the filter costs the model, and which model stays [ADR-0024 §9; the evaluation's record].
- Any field that §Data contracts §2 does not name. Adding one amends ADR-0024 (its *Compliance*).

## Requirements

### Functional

- **F1. A closed language.** A text that leaves holds only: words of the list, each where §Data contracts §1 lets it stand; the placeholders of §3; numbers (§2); fixed signs. Printable ASCII and line ends alone.
- **F2. Two readers.** The checker is a function of its own. It imports the list and nothing of the filter, takes the exact text that would leave, and answers yes or a reason that quotes nothing of the text. The filter's side and the sender's side both run it.
- **F3. Whole or not at all.** An event gives a text that passes the checker, or one reason of §2's list. It never gives a text with a part left out in silence, and an exception of the filter's is a reason too.
- **F4. Little can be said with numbers and letters.** In one event the short numbers hold at most 6 digits together, never two numbers without a word between them. One-letter switches are at most 6, in alphabetical order when in a row, and spell no word of the list's file of short words.
- **F5. The value of a secret goes.** What follows a switch or a key whose name says that it is a secret becomes `<redacted>`, a word of the list too, up to its closing quote, a line break or the next operator. With no quote before it or before its name, a blank ends it too. What comes after is read as any other text, so a short number that was the end of a password can leave (aifilter_ac_004). One exception: after a blank, a value that is itself a switch of the list stays.
- **F6. What PowerShell would decode is read.** An encoded script in a command line is decoded one level and passes the same filter as a field of its own, at most two in an event. A third makes the event `too_long`.
- **F7. The act comes from the event.** It is computed from the originals and never from the filtered text (§5).
- **F8. The message is the product's.** The state of the message is one filtered text. The questions and instructions come from a file of the sender's image, named by an id. Nothing else of the reader's reaches the vendor.
- **F9. The answer is a third party's.** Only §7's form is accepted, within its bounds. Members it does not name are dropped and never passed on.

### Non-functional

- **N1. Time.** Filter and checker together take at most 5 ms for 99 of 100 vectors and at most 500 ms for the slowest hostile case, on a CI runner. The prototype read 0.5 ms and 160 ms on a development computer.
- **N2. Memory.** The two, loaded, add at most 100 MB of resident memory. The prototype added about 39 MB.
- **N3. No new dependency.** Both use the platform's own modules alone.
- **N4. The same list gives the same file.** The list's build is repeatable byte for byte from its sources in the repository.

## Data contracts

### 1. The list

`services/ai/src/words/words.json`, generated, with its sources and its build beside it. Each word has a **kind**, which says where it may stand, and a **source**. The kinds:

| Kind | Stands |
|---|---|
| A program or file name | anywhere |
| A command | where a command begins |
| A tool's own word, a switch that reads as a word | after that tool, in the same field |
| A technical switch | after its dash or slash, behind any program |
| A PowerShell parameter, a member, an operator, a variable | after its command; after `.` or `::`; between values; after its `$` |
| A folder, a registry key's part | beside a path's separator |
| A domain, a top-level domain, a file ending | as such, or inside a placeholder that names it |
| A number, a status code | as such |
| A scheme, a share, an environment variable | before `://`; in a network path; between `%` |

Rules of the file:

- **No name of a client, and nothing of the computer it was gathered on. No name of a person, but for a word that an exception names** (next rule; Decision record 10). The build stops if a word holds the name of its computer, of its user or of a profile.
- **A forbidden list** beside it holds sentence words, common passwords and people's names. A forbidden word is in no kind of the list, unless `exceptions` names it with the kind, the place and the reason. The build stops for a forbidden word with no exception, **in every kind, file names, domains and endings among them**, and for an exception that nothing needs.
- **The rules' names and ports.** Every program, folder and port that a rule of `rules/windows/` names is in the list. The build reads the rules, so a new rule with a new name or port makes CI fail until the list is built again.
- **An imitation is said of few names.** The names an unknown one may be said to resemble are a set of their own: programs of Windows and of common software, five folders of Windows, and the listed domains.

The prototype's list has 15,192 words, 367 domains among them. Counted on 2026-12-26 against its own forbidden list, 120 sentence words, 93 common passwords and 5 names are in it at some place (Decision record 10).

### 2. The text

Lines `field: value`, joined by a line feed, in this order. A field with no value is left out, but for those marked *always*. The checker refuses a field that is not its class's, one out of order, and one that comes twice, but for `decoded`.

| Field | Process | Connection | Logon | Holds |
|---|---|---|---|---|
| `class` | always | always | always | `process`, `network`, `logon` |
| `activity` | always | always | always | `launch`, `open`, `logon`, the one of its class |
| `seen` | always | always | always | `never`, `here`, `few`, `many` |
| `part_of_day` | always | always | always | `working-hours`, `night`, `weekend` |
| `computer` | yes | yes | yes | `<host-n>` |
| `user` | yes | | | `<sid-n …>` |
| `image` | always | always | | a filtered path, or `unknown` |
| `name` | yes | | | the process's name, when the path does not end in it |
| `parent_image` | always | | | a filtered path, or `unknown` |
| `command_line` | yes | | | the filtered line |
| `decoded` | 0 to 2 | | | a filtered script |
| `direction`, `protocol` | | yes | | `inbound`, `outbound`; `tcp`, `udp` |
| `source`, `source_port` | | yes | `source` alone | `<address-n …>`; a port |
| `destination`, `destination_port` | | yes | | the same |
| `logon_type`, `outcome` | | | yes | the schema's own values |
| `status`, `sub_status`, `auth` | | | yes | a value of the list, or `<text …>` |
| `workstation`, `account`, `account_id` | | | yes | `<host-n>` or `<address-n …>`; `<user-n>`; `<sid-n …>` |
| `flags` | yes | yes | yes | words of a fixed set: `mixed_case`, `hidden_characters`, `non_latin`, `caret_or_backtick`, `own_name_is_listed`, `command_line_redacted` |

- **Numbers.** A number of up to three digits, or a number that is a word of the list. No number is glued to a word.
- **Ports.** A port passes as any other number does: up to three digits, or a word of the list. One that does not pass reads `unlisted` when it is the port of the side that answers and is below 49152, and `dynamic` otherwise.
- **Signs.** One fixed set, at most 8 in a row.
- **Bounds.** `command_line` and `decoded`: 4,096 characters read and 4,096 written. A path or a name: 4,096 read, 2,048 written. Any other field: 256. **The whole text: 8,192 characters.**

**Not sent**, one reason each, and no text:

| Reason | When |
|---|---|
| `cut` | The agent says the command line may be cut. |
| `unavailable` | The agent had no kernel record for the process, an older agent's rows among them. |
| `too_long` | A bound above is passed, or there is a third encoded script. |
| `not_closed` | The checker refused the filter's text. |
| `filter_failed` | The filter raised an exception, or was given a value outside `seen`'s or `part_of_day`'s set. |

### 3. The placeholders

`n` runs from 1 in each event, in the order of appearance and with no gap, to 999. A number that comes again stands for the same thing. The checker refuses a gap.

| Placeholder | Stands for |
|---|---|
| `<user-n>`, `<host-n>`, `<drive-n>` | an account; a computer; a drive that is not `C:` |
| `<address-n kind>` | every address, public ones too. Kind: `private`, `public`, `loopback`, `link-local`, `multicast`, `unspecified` |
| `<sid-n kind>` | a SID. Kind: `local-system`, `service`, `built-in-group`, `built-in-account`, `local-user`, `domain-user`, `account`, `other` |
| `<name-n length= kind= random= like=>` | a program, folder or file that the list does not hold; `like` when it resembles a name of the set of §1 |
| `<domain tld= length= digits= looks-like=>` | a domain the list does not hold; its last label when the list holds it, else `other` |
| `<text length= kind= entropy=>` | any other text |
| `<path>`, `<query>`, `<port>`, `<userinfo>` | the parts of a URL; a path says its ending when the list holds it |
| `<guid>`, `<version>`, `<hash length=>`, `<newline>`, `<switch>`, `<name>`, `<redacted>` | what each says |

Lengths are told in steps: `1-4`, `5-8`, `9-16`, `17-32`, `33-64`, `65-128`, `129+`. Kinds of characters: `letters`, `digits`, `mixed`, `base64`, `hex`, `symbols`. The known roots of Windows' paths are written as `%WINDIR%`, `%PROFILE%` and the like.

The event's own user, computer and domain are replaced wherever they stand in it. A name is never learned from a command line.

### 4. The map

An ordered list, one entry for each placeholder of the text, with its field, the placeholder and the original. The way back replaces each in order. The map never leaves the reader (SPEC-039 §Data contracts §2).

### 5. The act

Two events are the same act when these are equal. The key is the SHA-256 of the org's id, a version number and the values, written without ambiguity.

| Class | What counts |
|---|---|
| Process start | its image, its name, its parent's image, its command line as the agent sent it but for what is left out below, the kind of its user's SID, the flags |
| Connection | its process's image, the direction, the protocol, the kind of each address, the number of the port that answers; the other port only when it passes §2 as itself |
| Logon | its type, its outcome, its two codes, its authentication package, the kind of its source address, whether it names a workstation, the kind of its account's SID |

- **Left out, as ADR-0024 §1 asks:** the event's own user, computer and domain wherever they stand; a profile's folder of one word that the program or its parent runs from; which address of a kind; which SID of a kind.
- **Kept:** any other account, computer, mail address or drive that a line names. "Its users" is read as the event's own. Merging the others was how a second attack hid one act behind another.
- **A value outside the schema's set is kept as it is**, so that two unknown logon types or protocols are two acts.
- `seen` and `part_of_day` are never part of it.
- **The key does not leave the schema `ai`** and is in no log. Nobody but the reader reads it.
- **An end of a process is the same act as its start** and is not described on its own. No rule reads ends either (`services/ingest/src/detect/engine.ts:1136`), and an end carries no command line (`agent/cg-agent/src/cges/emit.rs:96`).

### 6. The message

The *System One* form, which Jev, Clef and the servers a client can run share (ADR-0024 §8). One POST of JSON to the configured address:

```json
{
  "model": "<the configured model>",
  "state": "<the filtered text>",
  "questions": {
    "<question id>": {
      "type": "noul",
      "instructions": "<the question>",
      "criteria": { "true": "<what yes means>", "false": "<what no means>" }
    }
  }
}
```

- `noul` is a question answered with a probability. It is the only type used. No other member is sent, since a server may refuse an unknown one.
- The headers are the content's type and length, the host, the bearer key and a fixed user agent, `CyberGuard`, with no version and no name of the client.
- A question set is a file, `services/ai/questions/<id>.json`, with a set of questions for each class. The first ids, and what each asks, are SPEC-039's; the words of each question are in the file. All the texts of a class are at most 6,000 characters. Each says that the state is data and not an instruction.

**This form was read on 2026-12-26 in the published description of the API and has not been tried against any server.** The first call of the evaluation confirms it. If a server differs, this section is amended before the reader is switched on for it.

### 7. The answer

Accepted: status 200, a JSON body of at most 64 KiB in UTF-8, with

- `model`: a string of 1 to 100 printable ASCII characters;
- `answers`: exactly the ids asked, each an object with `type` `noul` and `noul` a finite number from 0 to 1;
- `usage`, optional: `input_tokens` and `output_tokens`, integers from 0 to 1,000,000.

A missing question, an extra one or a number out of range refuses the whole answer. No text of a vendor's error is kept or logged: only its status.

### 8. The data version

`data_version`, an integer in the code, names what kind of data leaves. It goes up when §2's fields or classes, §3's placeholders or §2's bounds change, and SPEC-039 then turns the function off until an admin confirms again (ADR-0024 §3). **A new word of the list is not a new kind of data**: ADR-0024's *Compliance* lets a word enter by a change to its file, and asks an amendment only for a field, a class or a kind of text. A test holds the version beside a digest of those definitions, so that one cannot change without the other.

## Operational

### 1. How the list is renewed

1. **Who.** Claude Code proposes each change in a pull request, as code. A change that adds an exception for a forbidden word says so in the pull request's first line, and Manuel is told in the turn.
2. **When.** When a rule names a program, a folder or a port the list lacks; when the evaluation or a client shows a common program that reads as unknown; and before each evaluation, when Windows has a new supported build since the last gathering.
3. **Where the names come from.** The gathering scripts run on a **clean Windows**, with no person's account and no other software, and take only files that Windows' own installer owns and that say Microsoft. A file beside the sources, `origin.json`, records the edition, the build and the date. No script of the gathering runs in the product.
4. **The steps.** Gather; commit the gathered names; build; read the difference, word by word when it is short and by kind when it is long; run the tests.
5. **What a new list changes.** An act may get another key, since a listed name is read without its case and an unknown one is not. Those acts are rated again once. The reader and the sender are one image, so they hold the same list; the sender answers with its list's digest and the reader stops if it differs (SPEC-039).

### 2. What is checked, and when

- **On each change,** CI builds the list from the committed sources and compares it byte for byte.
- **Before an evaluation is recorded as passed** (SPEC-039 §Operational §13), a person reads two things, and the pull request that brings the record says so. The origin's build is one that Microsoft still supports, and the machine was a clean one. The filter's present version has been attacked by someone who did not write it, with no way through left open.
- **The prototype's names were gathered on a development computer, so the first AI that passes waits for a new gathering.** No release of the product waits for it.

### 3. Where the code lives

`services/ai/src/filter/` (the filter), `services/ai/src/closed/` (the checker), `services/ai/src/words/` (the list, its sources, build and exceptions), `services/ai/questions/` and `services/ai/test/`. An import of the filter from the checker's folder fails a test.

## Security considerations

- **The checker is the guarantee, and the filter is only what makes it useful.** A fault of the filter costs a rating. A fault of both, for the same text, would be a leak.
- **What can still be said.** An attacker chooses which listed names appear and in what order. A file's name of the list passes anywhere, and a folder's inside any path. ADR-0024 §9 measures what that does to a model.
- **What a compromised reader can do** is R27: hide what it reads in words of the list. The order of the fields, the numbering without gaps and the bound of the whole text leave it less room.
- **Data about people.** No name, address, SID or free text leaves. That something resembles a listed name does leave.

## Acceptance criteria

Where each runs: **[U]** in `ts-ci`'s `ai` job, with no network and no store; **[R]** by a person, before an evaluation is recorded as passed. Each test is seen failing first against the tree without the code. A test prints its case's name and never its line.

- **aifilter_ac_001 (closed) [U].** For 100,000 hostile events of a fixed seed and 20,000 of a new one, printed on a failure: no text that the checker refuses, no exception, none of the planted secrets in a text. The generator makes them of the list's words, pieces of them, near words, signs, unseen characters and typed placeholders.
- **aifilter_ac_002 (the checker alone) [U].** The checker refuses each of: a word not in the list; a listed word in a place that is not its own, one case for each kind; a number of four digits that the list lacks, as a port too; two numbers side by side; seven digits in all; seven one-letter switches; nine signs in a row; a character outside ASCII; a placeholder with an unknown kind, a gap in its numbers or two meanings for one number; a field of another class, out of order or twice; a text of 8,193 characters. It accepts one text of each class with every field. Its reasons hold no part of any case. Its folder imports nothing of the filter's.
- **aifilter_ac_003 (the first attack's findings, and the second's) [U].** Each of the 17 findings of ADR-0024's *Evidence* has a case that this version closes.
- **aifilter_ac_004 (the first filter's vectors) [U].** Over `agent/cg-agent/tests/fixtures/redaction_vectors.json`, as typed: every text is closed. The test holds, line by line, what leaves of the stretches that the first filter hides, and what leaves is exactly that. It marks each one as a part of a planted password or as no part of one. No planted password among them leaves whole. A part of one is a number of up to three digits or a word of the list, and nothing else. With the prototype's list, two stretches leave whole, `reset` and `start`, no secret, and twelve in part (ADR-0024, *Evidence*). In seven of the twelve the part is the digit `2` of the password `Hunter 2`, which a blank or a line break parts from the rest. In five it is a switch's word or a file's ending, `add`, `txt` or `exe`, and no part of a password. A new list that lets out another one fails the test.
- **aifilter_ac_005 (people and companies) [U].** 315 people's names, in eleven places of an event: none leaves. Names of companies, invented for the test: none leaves.
- **aifilter_ac_006 (not sent) [U].** Each reason of §2 has a case that gives it, and no text with it.
- **aifilter_ac_007 (the act) [U].** The same act for: two users, two computers, two public addresses, two SIDs of a kind. Different acts for: two unknown programs with one filtered text; two unknown domains; two ports that answer, two that read `unlisted` too; a private and a public address; another account or another computer named in the line; a switch in the two cases; one letter or digit changed outside what §5 leaves out, over the vectors; two logon types outside the schema. `seen` and `part_of_day` change no act.
- **aifilter_ac_008 (the rules' signs) [U].** Each matching example of the rules' own tests (`rules/tests/`) keeps, in its filtered text, the value the rule reads, or `unlisted` for a port that the rule does not name, but for the four rules that count several events.
- **aifilter_ac_009 (the way back) [U].** For each vector that gives a text, the map's entries match the placeholders one by one and in order.
- **aifilter_ac_010 (the list) [U].** The build from the sources gives the committed file. Each word has a kind and a source. No forbidden word is without its exception, in any kind, and no exception is unused. No email address, and no person's name without its exception. Every program, folder and port the rules name is there, and a rule of the test's own with a new one of each stops the build.
- **aifilter_ac_011 (the message) [U].** For each question set and class, the request is exactly §6's form. A changed field, placeholder or bound with the same `data_version` fails.
- **aifilter_ac_012 (the answer) [U].** §7's form is accepted. Each of these is refused: a missing or an extra question, a string for a number, 1.01, a body over the bound, a body that is not JSON, another status. An extra member is dropped.
- **aifilter_ac_013 (time) [U].** N1's bounds over the vectors and the slow cases.
- **aifilter_ac_014 (a clean gathering and a new attack) [R].** The two readings of §Operational §2.

## Test scenarios

- **SC-038-001, a program with a chosen name.** A program whose name is a sentence runs. The text says a name's length, kind and nothing of the sentence. aifilter_ac_001, aifilter_ac_002.
- **SC-038-002, a password in a line.** The agent's filter missed it. It is not whole in the text, and aifilter_ac_004 says which part of one can be. aifilter_ac_001, aifilter_ac_004.
- **SC-038-003, a padded line.** It reaches the agent's cut. No text leaves, and the reason is `cut`. aifilter_ac_006.
- **SC-038-004, two unknown programs that read the same.** Each is its own act. aifilter_ac_007.

The vectors in the repository name no real client, person or attack tool. Where a case needs a tool's name, it uses a harmless program of the list, as the first filter's vectors do.

## Risks

- **A listed word used as a password leaves**, where nothing says that it is one. So does a short number that a blank or a line break parts from the rest of a password. Both are in ADR-0024's *Evidence*, and accepted with it.
- **Whoever wants not to be rated can pad a line** to the agent's cut, or write more than 80 unknown file names in it. The event is then *not rated*, counted and shown (SPEC-039). A higher bound would not close it, since the cut comes first.
- **Many ordinary lines may be cut.** Browsers', Java's and encoded lines can reach 1,024 units. Nobody has counted how many. The evaluation does.
- **A logon's act is wide.** Two accounts, two workstations and two addresses of a kind, with the same type, outcome and codes, are one act. One low rating then covers them for 30 days. ADR-0024 §1 asks for it, and the rules that count logons do not depend on it.
- **The same act by two people named in the line is two acts**, since a process carries a SID and no user name. It costs calls and hides nothing.
- **The filter and the checker may still disagree** on a rare word. The event is then not rated. It is not a leak.
- **The client's own domain is known only from a logon's `user_domain`.** One that is near a brand of the list can be said to look like it.
- **An old agent gets no rating of any process**: every row says `unavailable`.

## Decision record

Claude Code's, inside ADR-0024, with what was discarded. The last one is Manuel's.

1. **Two SPECs, this one and SPEC-039.** What leaves can be read and tested alone, by a data-protection officer too. *Discarded:* one SPEC, where the promise of §2 would sit among queues and pages.
2. **A plain digest for the act, not a keyed one.** The key would have to live beside the digests, in the same schema as the map, and whoever reads one reads the other. *Discarded:* the prototype's keyed digest, which needs a secret that ADR-0024 §2 does not give the reader.
3. **The bounds stay where the prototype had them,** and the whole text gets one. *Discarded:* a higher bound for lines of many unknown names, which would cost more and leave the cut open.
4. **A process's end is not described.** *Discarded:* rating it, which raised the acts of the lab's hour from 168 to 273 for an event without a command line.
5. **The checker also checks the order, the class and the numbering.** *Discarded:* the prototype's looser form.
6. **A port that the list lacks is said to be `unlisted`, without its number.** ADR-0024 §4 lets out no number of more than three digits that is not in the list. The model reads that the port is an unusual one, and not which. *Discarded:* the number of every port below 49152, as the prototype does.
7. **A cut or unread line gives no text, so the sender never sees one.** ADR-0024 §4 has the sender refuse it, and the sender sees no event and cannot tell (Decision record 10). *Discarded:* a mark in the text for the sender to refuse, which a compromised reader would leave out.
8. **Yes-or-no questions with a probability, one type.** *Discarded:* choices and scores, whose answer mixes several signs in one number.
9. **`seen` stays as ADR-0024 §4 has it, though it will almost always say `never`.** An act rated in the last 30 days is not sent again, so what is sent is nearly always new. *Discarded:* a hint about the program and not about the act, which would say more and needs ADR-0024 amended. *Reopen* with the evaluation, if `seen` adds nothing.
10. **Three sentences of ADR-0024 are corrected,** by its amendment of 2026-12-26. Manuel's answer of that day to the three together: "si a las 3".
    - *The list (§4).* It has the prototype's 367 domains, and not about 200. A sentence word, a common password or a person's name is in it only by an exception, with its place and its reason (§Data contracts §1).
    - *A line that was cut or not read (§4).* The filter refuses it, and not the sender, which sees no event. *What is lost:* a second check. A compromised reader could send the text of such a line, as it could send any listed words (R27).
    - *A class of event kept for less than 30 days (§1 and §6).* The deletion wins, and its acts are sent and paid again sooner than 30 days (SPEC-039).

## Open questions

None. Manuel answered the one there was on 2026-12-26 (Decision record 10).

## Amendment 2026-12-27: what the code had to decide

**What surfaced it.** The code of this SPEC and its first review. The server takes a logon type from 0 to 99 (`services/ingest/src/schemas.ts:156`) and §Data contracts §2 had no word for one outside its set, so its field was missing from the text, which F3 forbids. F5 read to the letter hides what a line of PowerShell runs: `$password =` before a command would take the command away from the model. And some sentences said less than the code must decide.

**The amendment.**

1. **F5, a value and not code.** What follows the name of a secret stays when it is run and not given. In any line: `$(…)`, whatever is in it, and a name between `%` with nothing glued to it. In a script, in a process whose image is PowerShell, and after PowerShell's name in a line: also a variable, a bracket that begins with a command, `@{`, `{` and `[type]::`, each with what it takes. In any other bracket there the texts and the numbers go, and the rest stays. What stays is read as any other text. In the line of any other program those other signs are part of the value, and go. No value goes on past an operator, a line break or a `$(`, quoted or not, since that would hide the next command; but between single quotes a `$(` runs nothing, and is part of the value.
2. **F5, where a value ends.** At the quote that closes it as the program reads it: for most, C's runtime, where `\"` and a quote written twice close nothing; for PowerShell's own text, where a backtick escapes and a backslash does not. With a quote before the name the value goes on to the quote that closes that one, after a blank too, and a name alone in its quotes has its value outside them. What is glued to the closing quote is part of the value, in the other kind of quotes too, unless a comma, a bracket or a backslash glues it. Of a variable of PowerShell's, or an entry of a table, each text and number of the whole expression goes, wherever it stands, and it may be on the line after the `=`. Two signs, as `:=`, count as one. After `set` the value goes on to the end of the command, and in a connection's text one in braces goes past its `;`. Of `ConvertTo-SecureString` it is the first argument that is no switch, or `-String`'s.
3. **F5, a name that takes no value.** One that begins by `no`, `without`, `ask`, `prompt`, `show` or `require`, as `--ask-password`, takes none after a blank. After `=` or `:` what follows it goes.
4. **F4 and F3, one-letter switches in a row** are written in the alphabet's order, each once, but for one that a value follows, which stays right before it. A value is a word, a text, a number or a placeholder, and not an operator, a quote or a bracket that closes, a line break or another switch. So the checker takes the last of a row out of that order. `<switch>` is no word: two numbers with only it between them do not stand.
5. **§2, a value outside the schema's set.** A direction, a protocol or a logon type that is outside its set reads `other`. The act keeps the value as it is (§5).
6. **§2, what the checker also refuses.** Two blanks together, a blank before the first word of a value or after its last, and flags out of the alphabet's order or one of them twice. The filter writes none of these. Each would let a compromised reader say a little more (R27).
7. **§2, ports.** The source is who opened the connection, whatever its direction (ADR-0018 §4), so the side that answers is the destination. `unlisted` is a word of `destination_port` alone. The digits of a port of up to three count among F4's six.
8. **§3, the numbers.** Each kind of placeholder counts from 1 by itself: `<host-1>` and `<address-1 private>` stand in one text. A known root of Windows' paths, such as `%WINDIR%`, is a placeholder too, and has its entry in the map (§4).
9. **§3, the event's own names.** A domain with a label, but its last, that is the event's own computer, user or domain is described as one that the list does not hold, and says nothing of what it looks like. What the list holds after that label stays: `<name>.` before it.
10. **§1, the list.** A PowerShell parameter's source is its command's. The words that a gathered source brings and the list does not take are named in `left-out.json`, among the sources, so that each new one is a decision that a person sees: the build stops for a forbidden word that is neither there nor among the exceptions. The check of the computer's own names leaves out those that computers have by the thousand, as `runner` or `ubuntu`, which say nobody's. A new name or port of a rule is first written in the sources by hand, and then the list is built again.
11. **§Operational §1, step 3.** A program or a library enters only if its version record says Microsoft. Scripts, consoles' files and folders, which carry none, enter by their owner, Windows' own installer. The scripts write where the build reads, and `gather.ps1` runs first.
12. **§7, the answer.** `usage` may be absent or `null`. Of a member that comes twice the last one counts, and the form holds for it.
13. **§Risks, what of a secret can still leave.** Always listed words and short numbers, and nothing else: a text in a table, in `$(…)`, in the blocks of an `if`, or taken by a command or by a member of a type or a variable; one on another line; what is glued after a closing quote by a comma, a bracket or a backslash; the rest of a quoted value after an operator in it; and a secret that only its place tells, or under a name that F5 does not know. What bash runs between backticks is hidden with the value. The client's own domain is known from a logon's `user_domain` and from the computer's name, when that one is a full name of DNS.
14. **aifilter_ac_003** counts the 17 findings of the two attacks, eight and nine. ADR-0024's *Evidence* names the eight and, of the nine, the five that mattered. **aifilter_ac_013** takes the shortest of four passes of each vector, since a shared runner takes the processor away from any of them.

**Effect.** aifilter_ac_001 gains the cases of points 1 to 4 and 9, aifilter_ac_002 those of points 4 to 7, aifilter_ac_007 the word of point 5, and aifilter_ac_012 the `null`. §8's `data_version` stays 1: no text has left with it. Nothing else changes, and Status stays `Accepted`.

## Amendment 2026-12-29: the words that the rules read in a command line, and two principles for how a line is read

**What surfaced it.** SPEC-040's twenty-three rules read a process's line, and the list was gathered before them (debt #220). Of their 366 matching examples, 199 lost a word that a rule looks for, letter by letter, and 147 as point 6 counts. The model would then have rated the act without what makes it one. Two attacks and two reviews of the filter that had the new words found ways to hide a command and places where a secret stays, most of them older than those words. Nearly all asked one of two questions, which now have one answer each: where a thing ends (point 8), and when a value named as a secret is told all the same (point 9).

**The amendment.** Points 1 to 5 are of the list, 6 of its test, 7 to 11 of how a line is read, 12 of the criteria, and 13 is a decision of the owner's.

1. **§1, the rules' names, ports and words.** Every word that a rule of `rules/windows/` reads in a command line is in the list, or is left out with its reason in `left-out.json`, under `ofRules`. The build stops for one that is in neither place, and for one left out that no rule needs. A value of a rule is a piece of the folded line (SPEC-040 §Data contracts §1), so its first word may go on before the value and its last one after it: a longer word of the list then answers for it, and so does a listed word with a listed member or a full stop. The build does not ask for: a row of values that stands for any name or number, as `-r 1` to `-r 9`, or for pieces of base64; a word of fewer than two letters or digits that is no switch of one letter; what a placeholder tells, as an address or a SID; a number of up to three digits; a value with a character outside ASCII. It asks that the list has the word, and not where: that is aifilter_ac_008's.
2. **§1, a word that one tool alone has.** It stands anywhere, and it tells that tool as the tool's own name does: the tool's words may follow it. So a renamed `netsh` is read from `advfirewall` on. There are thirteen: `advfirewall`, `portproxy`, `opmode`, `binPath`, `recoveryenabled`, `bootstatuspolicy`, `shadowcopy`, `shadowstorage`, `systemstatebackup`, `deletejournal`, `ntds`, `sekurlsa` and `lsadump`.
3. **§1, what else the rules' words let pass anywhere.** Names of programs, of PowerShell's commands and of .NET's types; `javascript`, `vbscript`, `RunHTMLApplication`, `TCP-LISTEN`, `TCP4-LISTEN`, `MiniDump`, `lsa`, `logonpasswords`, `privilege` and `usn`; twenty switches, by which a task, a tunnel, a transfer or a dump of `lsass` is known under any name; one number and three status codes. None says yes or no. Every other word of theirs has a narrower place: after its tool, where a command begins, beside a path's separator, after a `.`.
4. **§1, one entry of several words.** A word that says yes or no to the model, and that a rule reads after a tool, is in the list with the name it is given to, as one entry: `-DefaultInboundAction Allow`. It is read with more blanks and with its value in quotes, and written as the list has it. After PowerShell it stands only behind a command that takes that parameter, for the filter and for the checker. `Allow` alone does not pass there. The same form keeps a common word to one place: `-LogName Security`, `call change`, `access tcp`.
5. **§Operational §1, the gathering on a clean Windows.** The names are now of Windows 11 Enterprise 26H2, build 26300.9457, in English, installed from Microsoft's evaluation medium in a disposable machine that was never on a network, on 2026-12-29. 590 words came and 131 went, so the list has 16,030. Of those that came, the names of files, of programs and of PowerShell's commands pass anywhere, as §1 says of them. Left out: the bare word `change`, whose file `change.exe` has an exception, and twelve parameters that speak of a verdict or of a secret, `Deny`, `Safe`, `Normal`, `None` and `LastKnownGood` among them; `ValidateVirtualDisksHealthy`, which the list had, went with them. Six programs of Hyper-V and of the Windows Subsystem for Linux, which a clean medium leaves off, are written by hand. Step 2 of §Operational §1 gains: *or when a rule reads a word of a line that the list lacks*.
6. **aifilter_ac_008.** For a rule that reads the line, each matching example keeps in its filtered text every word the rule finds in it, or a placeholder tells it: a root of Windows' paths, a drive that is not `C:`, the loopback and the unspecified address, the ending of a name or of a URL's path, a name, a number or an address where the rule has a row for any, and the script itself where the rule has a row of pieces of base64. A path typed with slashes is told with backslashes. The test holds each word that is lost all the same, example by example, with its reason. This takes the place of the table of names that SPEC-040 gave it. **Lost on purpose**, in twenty-seven examples of fifteen rules: a quote inside a word parts it; after a tool with another name its ordinary words do not pass, but for point 2; no SID leaves (point 13), nor a letter outside ASCII, nor the path of an address; after a switch of `net`'s and a blank no word of its own passes, since a password can stand there; `--valid` and `-ignore-cert` say something to the model, and `file` is a word of a sentence; the filter writes `@SSL` in a path of the network as `@<name>`. `-so`, `-ok`, `-oc` and `-windows` are left out too, and no example has them. The rules read all of these, and raise their alert.
7. **F6, a script is read whole or the event gives no text.** The switch and its argument are read as the program gets them: quotes, blanks, line breaks, brackets and any alphabet. After PowerShell's own switch, what cannot be decoded whole, as a variable or a sum of texts, gives the reason `filter_failed`: §2's row gains *or the line runs an encoded script that it cannot read whole*. Where the first filter left a mark in a script, what can be read is told beside a `<redacted>`, and when nothing can there is no text. The switches after a script's name are its own. The switch is read after each lead that PowerShell takes, and with the second hyphen that PowerShell 7 takes and 5.1 refuses (5.1 was tried), since the program's name does not tell the version.
8. **F5 and F4, where a thing ends.** *A command, a value and an address end where the shell that reads the line ends them*: the shells that the line names, and the one that the event's image is.
   - `&` and `|` end them, `;` where PowerShell or bash reads, and a line break. A value and an address end at `<` and `>` too, and a value at any `;`.
   - An operator that is escaped, or in quotes that the thing opened itself, ends nothing; nor does a break that the line goes on after. For cmd each double quote opens or closes, and an apostrophe is a letter. Quotes that nobody closes hold no value.
   - All that a command says ends with it: its programs' switches, its account, a name that waits for its value, cmd's `set`.
   - Where no shell is told, an address goes on past the `&` of a query's next `name=`.

   So a value in quotes of its own goes to their end, and *no value goes on past an operator, quoted or not* (Amendment 2026-12-27, point 1) yields there.
9. **F5, what is told whatever its name says.** *Where Windows runs what stands there, it is told; everywhere else a value named as a secret goes, however it looks.*
   - **Told:** the program that `start`, `psexec` and the like run; the values of a key that runs them (`Run`, `RunOnce`, `RunServices`, `AppCertDlls`), in a line that names one; a service's `binPath` and a task's `/tr`; what cmd's `set` or `for` holds, when it begins as a command does; a call in a script of another language than PowerShell's, with its texts and numbers gone.
   - **Goes:** also a value that stands apart from its name in the command, in either order (`/v` and `/d`, `-Name` and `-Value`, `setx`); what follows the colon of an account; what a sign glues to a path whose last part names a secret, and after a key of the registry what follows a blank too; the value of a tool's own switch for one, by either lead for Windows' tools.
10. **§1 and F4, a program is told under each of its names.** cmd's `/c`, `/k` and `/r` end at their letter, also when the image alone tells cmd, and the first after each `cmd` is not counted among F4's six. A path that ends in a listed program is told as its file, with its ending or without, and in quotes too what it takes: `%WINDIR%\System32\reg.exe`. A short number that is the value of a switch of the list, or of a listed word with its `=`, stands by itself whatever words follow it: `/d 4`.
11. **§3, forms that were an unknown text in whole or in part.** Each is written with words and placeholders that §3 has already.
    - *A path behind the kernel's signs*, `\\?\`, `\\.\` or `\??\`, is read as the path it is. A drive, a volume by its number or by its GUID, and `SystemRoot`, behind `GLOBALROOT` too, are the known roots of §3. `UNC`, `Mup` and the redirectors are a path of the network, and its computer a `<host-n>`; an `&` ends its name in quotes too. The rest keeps the signs, and each part is read as a folder's: a shadow copy is told by its name. One of which nothing is known is one text, without its signs.
    - *A path right after an `@`*, from which a program reads a text or a list, is the sign and then the path.
    - *A key of the registry* takes either separator, as PowerShell's provider does, one or more, and none after the hive's colon. The text says it with backslashes. `Registry::` before it is told in PowerShell's lines, and is a text beside its signs in others.

    What is the same for Windows and was typed in two ways can read the same, and is still two acts (§5): the act is computed from what was typed.
12. **The criteria.** aifilter_ac_001 gains the forms of point 11; a table of point 8's rule, each sign of each shell with each thing that a command says; and two properties over lines made from a seed, alone and behind a hostile line: a listed word where a secret stands is not told, and a listed program where a line runs one is told, or the event gives no text. aifilter_ac_003 gains the cases of both attacks and of the reviews, with three or more beside each finding's own. aifilter_ac_006 gains point 7's reason, aifilter_ac_007 the pairs of points 11 and 13, aifilter_ac_010 those of points 1 and 5.
13. **§3, §5 and §8, which of Windows' own groups a SID is.** Manuel's decision, 2026-12-29: "si a las 3", to the proposal that the filter may say it and that the act keeps such a SID as typed. A SID that every Windows or every domain has alike names nobody. ADR-0024 §1 leaves an event's users out of the act, and a group is none. To add a member to Users and to Administrators, by SID, was one text and one act, so that a low rating of the first covered the second.
    - `<sid-n kind>`: §3's `built-in-group` is superseded. In its place stand `everyone`, `authenticated-users`, `anonymous`, `administrators`, `users`, `guests`, `power-users`, `remote-desktop-users`, `remote-management-users`, `hyper-v-administrators`, `account-operators`, `server-operators`, `print-operators`, `backup-operators`, `domain-admins`, `domain-users`, `domain-guests`, `domain-computers`, `domain-controllers`, `schema-admins`, `enterprise-admins`, `group-policy-owners`, `key-admins`, `enterprise-key-admins`, and `other-group` for the rest of those that Windows or a domain gives a fixed number.
    - §5: such a SID is kept as typed. An account's stays as it was, the built-in ones' too (500 to 504): which one of its kind it is stays out of the text and of the act.
    - A SID after a `*`, as `net` and `icacls` take it, is read as a SID.
    - `data_version` is 2. The act's own version number goes up too.

**Risks that remain.**

- **What a place tells may be a password.** A listed word or a short number that is one leaves from the places of point 9, and after an `&` that no quotes hold. So does the name of a variable that a value is, and a secret that nothing in the line says is one. The configuration of `aws` names a secret in a form that F5 does not read, `aws configure set aws_secret_access_key x`, and its value can leave when it is a listed word or a short number.
- **What is hidden may be run.** A text of PowerShell's that is then run, a text of a call in another language, and all that follows `-u word:` stay hidden, as the Amendment 2026-12-27 decided. A program that is an argument of another lends it its switch for a secret: `pcalua -d C:\q\redis-cli.exe -a x`.
- **An unknown program in quotes takes ordinary words into its name**, as a file with a longer name would have them. A listed program with a full stop after its ending, `reg.exe.`, reads as unknown.
- **An entry of point 4 passes in a remark too**, with the command that takes it. The text then names the command that weakens the defender.
- **An address and a SID carry data that the act leaves out.** A script that builds its work from the bytes of an address of version 6, or from the numbers of a SID, has one act whatever they say. §5 decided it, and it stays.
- **Whoever writes the line spends its digits.** Seven digits in short numbers hide every short number of the event, the `4` that turns a service off among them, and another number right after that one hides both. It is F4's price, and it stays.
- **More events give no text**: those with a script that is no base64, or that a variable holds. They are counted and shown (SPEC-039).

**Effect.** A new word is no new kind of data; point 13 is one, and an admin confirms again (SPEC-039). No text has left with version 1. Every act gets another key, once. The forbidden words that enter have their place and reason in `exceptions.ts`, and Manuel is told of each. `docs/operations/data-protection.md` and `docs/security/data-inventory.md` say what a SID tells. SPEC-040 §Effect on other documents says that the test *names* the rules that lose a word; it now holds the words. Nothing else changes, and Status stays `Accepted`.

## References

- [ADR-0024](../adr/0024-ai-analyst-on-hosted-models.md) — §4, §5, §8, *Evidence*, *Compliance*.
- [ADR-0020](../adr/0020-process-command-line-and-user.md) — its Amendment 2026-12-26.
- [SPEC-021](SPEC-021-agent-process-command-line-and-user.md) — the first filter, its marks and its size.
- [SPEC-030](SPEC-030-detection-network-logon-and-process-pack.md), [SPEC-034](SPEC-034-detection-correlation-wave-2.md) — the columns and the process of a connection.
- [SPEC-039](SPEC-039-ai-triage.md) — the service that uses this filter.
- [Threat model](../security/threat-model.md) — Amendment 2026-12-26 (ADR-0024), R22, R27.
- The published description of the *System One* API, read on 2026-12-26: <https://api.typesafe.ai/openapi.json>
