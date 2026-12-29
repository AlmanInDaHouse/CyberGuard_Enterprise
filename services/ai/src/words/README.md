# The public list

`words.json` holds the only words that may leave for a hosted model ([SPEC-038](../../../../docs/specs/SPEC-038-ai-filter-and-message.md)
§Data contracts §1). It is generated: change a source and run `pnpm run words`. CI builds it again and compares it byte for byte.

- `sources/*.txt`: names read from Windows by the scripts of `gathering/`, `gather.ps1` first, since the others read what it wrote. They run on a clean Windows that [`gathering/clean-windows/`](gathering/clean-windows/README.md) makes and throws away. `origin.json` says from which Windows, and when.
- `sources/lists.ts`, `takes.ts`, `imitated.ts`: lists made by hand. A new rule's program, file or folder goes in `RULE_PROGRAMS`, `RULE_FILES` or `RULE_FOLDERS`, and a port in `NUMBERS`. A word that a rule reads in a command line goes to its tool, in `AFTER` or `TAKES`, and anywhere only when it is no ordinary word. One that says yes or no to the model goes with what it is given to, as one entry (`-DefaultInboundAction Allow`).
- `sources/forbidden.ts`: words that may not enter. One that a source brings needs its place and its reason in `exceptions.ts`, or a line in `sources/left-out.json`; the build stops until it has one of the two. A word of a rule's that no list takes has its reason in the same file, under `ofRules`.
- `build.ts` and `rules.ts`: the build, and what the detection rules name and read in a command line.

How and when the list is renewed: SPEC-038 §Operational §1.
