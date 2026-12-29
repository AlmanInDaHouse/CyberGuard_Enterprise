# Handoff — Session 128

Session 128, 2026-12-29. CyberGuard detects by what each program runs, and an analyst sees it: 23 rules over the
command line, 69 in all, and the line in the alert, the incident and the explorer for analysts and admins.

## State

- **`main` = `origin/main`** at this close's commit. Anchors: `9abc911` the contracts (SPEC-040, SPEC-041, the
  Amendments 2026-12-29 of ADR-0020, ADR-0015, the threat model and SPEC-037); `7973b49` the api and the bundle
  (#288); `3be7efc` the dashboard (#289); `bab9b59` SPEC-021's Amendment 2026-12-29; `e879b0e` the rules, the
  engine, the simulator, #209 and #212 (#290); `d261b74` a watch for the isolation's runner in rust-ci (#291).
- **Open:** no branch and no pull request. The CI line's worktree `cg-ci-land`, as before.

## Decisions

- **Manuel's, 2026-12-29:** the rules over the line go before the AI's evaluation, "porque una regla nueva obliga
  a repetir el examen"; the ten threats (SPEC-040 *Decision record* 1); who sees the line, "analistas y
  administradores", recorded, never a viewer, an email or a webhook, and the three texts it changes: "sí a los
  tres cambios"; the hour of measuring on his PC; what the agent hides, "sí a la #209".
- **Anticipated (Claude Code):** the line is compared folded, in one form (discarded: a list of variants in each
  rule); a line not known fires nothing (discarded: a third truth value); the line is asked for, by a click that
  is recorded before the answer (discarded: shown with the alert, which would record everybody). SPEC-040 and
  SPEC-041, *Decision record*, hold the rest.
- **Reactive:**
  - the lab's evidence holds no command line, so its hours could not measure the rules: an hour of his PC did,
    by a tool that keeps counts alone (discarded: reading the evidence's private part);
  - `cmdline_ac_004`'s test raced with the loop it tests, on `main` too: CI met it on #290's second head. Fixed in
    the test, before the elevated run (discarded: running CI again, which hides it);
  - the silent agents' tests shared a certificate's path with the suite: fixed (#290).
- **`main` was red after #290:** rust-ci's isolation job lost its runner for good, as once before (#216). Not #290's
  doing by what is known: the same trace on 2026-12-27, before its change, and its three heads passed. #291 makes the
  next loss tell its cause (discarded: accepting the red as a debt; running the job again, which proves nothing).
- **An incident:** at 04:20 Microsoft Defender blocked a shell command of an agent's that held a test line, no file
  touched. Work stopped, Manuel was told and said to go on. Agents that write such lines use files alone; three
  had not, against their orders.

## Reviews

A reader with a fresh context for each, on Sonnet, two rounds at most; dispositions in each description.

- **Contracts:** contradictions with the repo, fixed in the text. **#288, #289:** no blocking defect left; #218 comes
  from the first.
- **#290, the rules:** a `high` when the shadow storage is enlarged, a tunnel told on an ordinary firewall rule,
  downloads that passed by a name: fixed, each with a case seen red. **#212:** a release could leave without its
  report: fixed. **#209:** a password shown after words such as `filter`, a trick that hid the second command
  again, a line made to be slow: fixed. The race's fix: own pass, test code alone.
- **#291:** own pass, CI alone. Its probe #292 (four heads, closed) refused two versions of the watch: it died with its step,
  and then gave its log when nothing could take it.

## Gates

- **Elevated:** `s128-gate1`, Manuel, `VERDICT GREEN` on `6622b66`, whose tree is `e879b0e`'s: 17 ignored tests, the
  eight marquees, ingest 1644 passed and 2 skipped, api 198.
- **Local:** `cargo test -p cg-agent` 812 passed, 17 ignored; clippy and fmt 0; the simulator's 55 (no workflow
  runs them). **ts-ci's baselines** on #290's head: ai 672, api 1425, dashboard 1419, ingest 1633 passed and 13
  skipped. rust-ci: 509 on Linux, 1203 on Windows.
- **The measure:** 60 minutes, 4,170 events, 170 different lines, no alert ([validation
  plan](product/validation-plan.md), *Results of 2026-12-29*).
- **CI ledger** `C:\tmp\s128-ci-ledger.md`: every landing `ALL GREEN` on its pull request, and on `main` but for
  `e879b0e`, the lost runner, green again on `d261b74`; #290's head `a9d2ab4` was `FAILURES`, the race above. This close's own verdict is read after its push.

## Debts

Closed: **#209**, **#212** (`e879b0e`). Opened: **#218** (a huge incident's ids travel in the URL), **#219** (an old
rule that a new one does better), **#220** (the AI's filter drops words the 23 rules look for), **#221** (three seeds
of the redaction's generator fail, as before), **#222** (what #209 leaves). Changed: **#216**, met a second time. **Open: 35**, with 7 in *Post-pilot*.

## How Session 129 resumes

1. **The AI triage's evaluation** (SPEC-039 §Operational §13, triage_ac_022). First #220 and the list gathered again on
   a clean Windows, then an attack on the filter's last version, the measuring tool, the events and the first call.
   Its lines cannot be the simulator's own, which say `exit 0;` and `.example`: it needs others of ours.
2. **Waits on Manuel:** the account at OVHcloud, and TensorX's if he wants the comparison; where hours of ordinary use
   **with** command lines come from, since this session's were deleted.
3. **His too, before a release:** whether the agent hides what follows `/tr:` and `/s:` of `schtasks` (SPEC-040 *Open
   questions* 4), and what reads the user's SID, or that it is not sent (*Open questions* 5; RC-30).
4. **Before a customer's release:** N2 and N3 on the sizing's machine (triage_ac_021). **Waits on others:** TypeSafe's
   answer; Jev stays refused.
