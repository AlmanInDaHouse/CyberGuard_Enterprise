# The public list

`words.json` holds the only words that may leave for a hosted model ([SPEC-038](../../../../docs/specs/SPEC-038-ai-filter-and-message.md)
§Data contracts §1). It is generated: change a source and run `pnpm run words`. CI builds it again and compares it byte for byte.

- `sources/*.txt`: names read from Windows by the scripts of `gathering/`, `gather.ps1` first, since the others read what it wrote. `origin.json` says from which Windows, and when.
- `sources/lists.ts`, `takes.ts`, `imitated.ts`: lists made by hand. A new rule's program or folder goes in `RULE_PROGRAMS` or `RULE_FOLDERS`, and a port in `NUMBERS`.
- `sources/forbidden.ts`: words that may not enter. One that a source brings needs its place and its reason in `exceptions.ts`, or a line in `sources/left-out.json`; the build stops until it has one of the two.
- `build.ts` and `rules.ts`: the build, and what the detection rules name.

How and when the list is renewed: SPEC-038 §Operational §1.
