# Where these events come from

They are records of events, as text. Nothing here is ever run, and nobody of this project wrote an attack.

## `exam-attacks.json`

Its events are taken from **splunk/attack_data** (`https://github.com/splunk/attack_data`), recordings of attacks that others
made on computers of their own to test defences, at the commit `5950536c6392deaf5332da997ce41c48f4ac4e05`. That project publishes
them under the **Apache License 2.0**, whose text is this repository's [`LICENSE`](../../../../LICENSE).

**They are changed.** `from-recordings.ts` takes some of the events that raise one of this repository's rules, up to three for
each rule, and writes what CyberGuard's agent would send of each: the program, its line, its parent and its kind of user, or
the ends of a connection. The rest of each event is left out. A line is cut where the agent's source cuts it. Each form
says in `from` the recording it was taken from and its place in it. No recording is in this repository:
`exam-recordings.json` names them all, each with its SHA-256 and whether it was read, is another product's and was passed over, or
was not there. The program refuses any others.

**No attack is a case of `rules/tests/`, and each is in one form** (`said.ts`). Two are the same when the model is asked the same text
for both, which the filter makes of different lines, or when their program and what it is given are the same, whatever the quotes,
the blanks and the case, and whoever their parent and their user are. Of two rules that see one event, the first by name has it. A
parent whose text is asked for another event of the file, or for a case, is given as the image of what it started and not as an
event, so no answer counts for two attacks.

This repository is public, so some values are changed too, by rule and for no event by hand (`written.ts`). The same one becomes
the same in every form, and also inside a script that a line holds in base64:

- **Every line goes through the agent's own first filter,** as it would before it left a computer. A password that it finds
  reads `<redacted>`. What a line holds in any base64 then goes through it too and is written again, which the agent would not
  do: it reads the one that follows PowerShell's switch, and marks it.
- A public address becomes one of the ranges reserved for documentation.
- The name of a profile or of an account becomes an invented one, unless it is a role's, such as `Administrator`. One that any
  form shows is changed in all of them. So is the name before the `@` of an e-mail's address, and whose a repository is in the
  address of a public code host.
- 32, 40 or 64 hexadecimal digits that stand alone, as a password's hash does, become others.

The order in which events are taken does not depend on it: it goes by each event as it was recorded. **Which are taken can:** one
that cannot be written so, that its rule no longer sees or that then says what another form says is passed over, and the next is
looked at. The program says how many. The names of computers, of their domains and of hosts of the web are left as they were.

## `exam-without.json`

The rules of the simulator that no recording raises. On 2026-12-30 the owner of this project agreed that the exam goes on
without them. Its report names them.

## `tune-attacks.json`

Made by `from-rules.ts` of this repository's own cases, `rules/tests/`.
