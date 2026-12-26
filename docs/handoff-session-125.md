# Handoff — Session 125

Session 125, 2026-12-25 and 26. Three product capabilities landed: the v1.1 response (isolate a host,
release it, end a process), the silent agents, and the command line and user of each process, with its
secrets replaced on the computer. Each had its elevated gate.

## State

- **`main` = `origin/main`** at this close's commit. Anchors: `36af365` SPEC-037 with its amendments;
  `e95e4d9` the fresh code for the acts that let someone order (#260); `2612a28` the response channel
  (#264); `516c6f4` the elevated gate covers `response/`; `92b4fa7` SPEC-036 redesigned; `84e735f` the
  silent agents (#269); `6020b6e` SPEC-021 accepted; `ae46366` its code (#270). Catalogs: 23 ADRs / 36
  SPECs.
- **Open branches:** none. `docs/s123-spec-021` (`31cd7b4`), the draft SPEC-021 replaced, was deleted on
  Manuel's word of 2026-12-26. The CI line's worktree `cg-ci-land`, as before.
- **Worktree:** `C:/Users/manul/cg-s125-batch`, detached at `main`, its build and packages warm. What the
  session deleted, with each SHA: `C:\tmp\s125-deleted.md`.

## Decisions

- **Manuel's:**
  - the response: "Doy si a todo y sigo tus recomendaciones en lo demás"; the gate over `response/`
    ("sigo tu recomendación"); R21, twice ("si corrijelo"; "sí, entra con este mismo código. R21");
  - a computer that is off raises no alert ("es una mala práctica"), SPEC-036 redesigned ("si a las 5");
  - the command line before the AI, October's condition lifted ("Sí, rehaz eso. Quita la condición de
    octubre y sigue escribiendo tú"); its closed list, no release for a customer that collects command
    lines before a rule or the AI reads them, 365 days fixed, a backup kept a year at most, and four
    sentences of the threat model ("si a las cinco y si expreso ala 4 y 5");
  - the api reads the events through a view, ADR-0015's Amendment 2026-12-25 ("1- si", 2026-12-26);
  - the AI: each client's own account; names replaced in what leaves; a first triage by Jev or Clef,
    measured later; Mistral 5 investigates; a person sends the reports. `docs/product/roadmap.md`, *The
    order to the AI-native SOC*. Its ADR and the threat model's amendment still need his "sí".
- **Anticipated (Claude Code):** a return is judged by Windows' and the agent's own counts (discarded: the
  endpoint's clock), SPEC-036 §3; the daily summary goes by email alone (discarded: a webhook too),
  SPEC-036 §4; the rules live in Rust's standard library, by tables (discarded: a regex crate, a new
  dependency of an elevated agent), SPEC-021 §Data contracts §1.
- **Reactive:**
  - a column grant hides no column: a query's settings told what it held, and a subquery's skip the
    profile; the view is another user's (discarded: settings fixed in a profile, `readonly = 1`, a table
    apart), SPEC-021's Amendment 2026-12-25;
  - a line break ends a command where a shell reads, and not in SQL or JSON (same amendment);
  - a change of the retention's periods no longer waits for the parts' rewrite (`alter_sync = 0`);
  - an incident closes 15 minutes after an agent's return; a silence joins a group once; a suspend
    cancelled its own request in a loop; the frames' filter asks for the host's own cards first.

## Reviews

- #260, #264, #269, and SPEC-036's and SPEC-037's texts: own pass and two fresh rounds each.
- SPEC-021's text: two rounds; one blocker fixed. #270: own pass and two rounds, a lane per half. Round 1:
  a line break did not end a command, a continuation left a password in clear, a setting told a hidden
  column. Round 2, on those fixes: the setting still told it inside a subquery, and a value below its
  name stayed in clear; both fixed, no third round. The tables are in the pull request.

## Gates

- **Elevated,** Manuel, three times, all `VERDICT GREEN`: `7329464` (#264), `76b745c` (#269) and
  `11e04cb` (tree `6d648af`, #270): 17 of the agent's tests, 8 marquees, `services/ingest` 1415 passed, 2
  skipped, the api's 198, and 19 of 19 real starts joined to their line. Logs `C:\tmp\s125-gate1-*` to
  `gate3-*`.
- **Local,** #270: `cargo test --all` 1035 passed, 0 failed, 17 ignored; `services/ingest` 1407 passed, 4
  skipped and the six marquees that need elevation; `services/api` 1279 passed, 1 skipped; the bundle's
  120 of 124, 4 skipped. `auth_ac_015_a_failed_read_while_the_agent_runs_leaves_the_warning` failed once:
  Windows set the clock back 2.7 s during it (System log, 22:27:39 to 22:27:36 UTC).
- **CI ledger** `C:\tmp\s125-ci-ledger.md`: every landing `ALL GREEN` on its pull request and on `main`,
  the last `ae46366`. Red and not landed: the probes (#259, #261 to #263, #265, #266, #268), by
  design. This close's own verdict is read after its push, in the ledger.

## Debts

Closed: **#52, #53, #54, #56, #62, #64** (SPEC-021's code) and **#205** (the buyer's citations). Changed:
**#207** (its code landed; E6's shutdowns wait). Opened: **#208** (an alert's answer does not carry its
incident), **#209** (three forms of PowerShell hide a second command from the rules' result), **#210** (a
compromised api can lift its 300 seconds). **Open: 28**, with 6 in *Post-pilot*.

## How Session 126 resumes

1. **Waits on Manuel:** the AI's questions still open (when it is turned on, the spending ceiling, who sees
   its answers and for how long, where it lives), the mail inspection's place and the letter to TypeSafe
   (`C:\tmp\s125-draft\correo-typesafe.txt`).
2. **Next, the AI's triage:** ask him those questions, then its ADR with ADR-0002's amendment, the threat
   model's and the second, stricter filter. Nothing is written before.
3. **One lab session on PE** when he has it: E15 (isolation, WSL mirrored and Hyper-V), E6's shutdowns
   (#207), E16 and the second ETW session under load, over a sleep and a shutdown. The server is to be
   built again.
4. **Before a customer's release:** roadmap §B3's rules over the command line, or the AI, must read what
   the agent collects; #209 goes first.
