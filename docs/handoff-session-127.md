# Handoff — Session 127

Session 127, 2026-12-27. The AI's triage is written, by SPEC-039's pull requests: from the filter of what
leaves to the page *AI*. It is off, and no admin can turn it on until an evaluation passes. No vendor was
called and no account opened.

## State

- **`main` = `origin/main`** at this close's commit. Anchors: `3088df2` the filter, its checker, the public
  list and the message (#276); `1844844` the sender (#277); `37f2cc1` the accounts and the schema (#278);
  `49fab0c` the reader (#279); `c1922b8` the image, the compose and the runbook (#280); `d7809dd` a change of
  recipient ends the admin's confirmation (#284); `d8d7a64` the api (#285); `2e53c74` the dashboard (#286);
  `d2d65a3` the isolation's tests rest (#282). SPEC-038's and SPEC-039's Amendments 2026-12-27, of 14 and 37
  points, say what the code had to decide.
- **Open: #283, the five emails** (SPEC-039's pull request 8), branch `land/s127-9-emails`, one commit over
  `main`, worktree `C:/Users/manul/cg-s127-emails`. Two reviews and its CI are green. It waits for Manuel's word
  on ADR-0017's Amendment 2026-12-27, asked in chat that day.
- **From Session 126's window:** `77386e1`, an isolation turns WSL off while it lasts (#274), and `b45f1e5`,
  which closed #211. Its worktree `cg-s125-batch` and the lab's server `cg-lab`, stopped, stay for one reading
  on PE. The CI line's worktree `cg-ci-land`, as before.

## Decisions

- **Manuel's:** none in the session. Asked, and open: ADR-0017's amendment (five emails that no incident
  causes, by email alone, with fixed texts, tried again for a day). The recommendation is yes.
- **Anticipated (Claude Code).** Each pull request's description has its own with what it discarded. The ones
  that weigh:
  - the database writes when a row ends, and a row keeps the arrival it counts from (SPEC-039, point 3;
    discarded: the reader writes it, which a taken-over reader could stretch);
  - the evaluation's digest covers also the message and the rating (point 28; discarded: the filter and the
    list alone, by which another form of the message would run with the old evaluation).
- **Reactive:**
  - a changed recipient asks the admin again also when the old one comes back: ADR-0024 §3's word over
    SPEC-039 §Operational §6's definition (point 31, #284; discarded: amending the ADR);
  - the pull requests land as a stack, one commit each, so that CI runs on all at once (discarded: in turns);
  - rust-ci's isolation was cancelled now and then: it cuts the runner's own renewals. The tests rest between
    them (#282; the runner's log is in the probe #281; discarded: letting the runner through the filters).

## Reviews

A reader with a fresh context for each, on Sonnet, two rounds at most; findings and dispositions are in each
description. What mattered:

- #276: secrets that the filter did not see as such; names inside domains. #277: a text of another class.
  #278: a taken-over reader could keep rows for ever by moving their arrival.
- #279: a changed model's notice that another recipient's held back; and, in the first round's own fix, an
  event sent again that lost its rating.
- #280: a key that came back after day 30 kept all that had to go. #284, one round: a change undone while
  PostgreSQL was away.
- #285: the return of the old recipient (above). #286: terms shown for a host that is not OVHcloud's service.
- #283: with more than ten notices failing at once, the last had one try. #282: own pass, test code alone.

## Gates

- **Elevated:** none was due, no path of the gate changed. Session 126's `s126-gate1`, Manuel, GREEN on
  `f7b9b99`, whose tree is `77386e1`'s: 17 ignored tests, the eight marquees, ingest 1415 passed.
- **Local,** last lines: `services/ai` without containers `Tests 474 passed (474)`, the dashboard `Tests 875
  passed (875)`, the AI in the bundle's stack `tests 19`, `pass 19`; the suites with containers one file at a
  time. **ts-ci's baselines,** on #286's head: ai 670, api 1387, ingest 1414 passed and 12 skipped, dashboard 1333.
- **CI ledger** `C:\tmp\s127-ci-ledger.md`: every landing `ALL GREEN` on its pull request and on `main`,
  the last `d2d65a3` before this close, whose own verdict is read after its push. deploy-ci takes 12 minutes with the fifth image (its budget is 20).

## Debts

Closed: **#211** (`77386e1`). Opened: **#216** (a runner lost for good in the isolation's step, once in some
thirty jobs, with no log), **#217** (the counts of what was not rated read every text of the org). **Open: 32**,
with 7 in *Post-pilot*.

## How Session 128 resumes

1. **Manuel's answer on #283.** With a yes: his words go in ADR-0017's amendment in place of "Not yet ratified",
   the branch goes over `main` as one commit, its CI, and it lands. With a no: the texts of the page *AI* and of
   SPEC-039 §Operational §9 that promise an email change first.
2. **The evaluation, before any client turns it on** (SPEC-039 §Operational §13, triage_ac_022): a new gathering
   of the list on a clean Windows, a new attack on the filter's last version, the tool that measures the bar,
   and accounts of ours at the vendors, which are Manuel's to open. Its first call confirms the address, the
   model's name and the form.
3. **E15's step 6 on PE with Manuel,** some 30 minutes and two restarts, from `cg-lab`, by Session 126's window
   (`C:\tmp\s126-wsl\ESTADO.md`); then `cg-lab` goes.
4. **Before a customer's release:** a rule of roadmap §B3, or an AI that passed, must read the command lines;
   #209 goes first. N2 and N3 on the sizing's machine (triage_ac_021).
5. **Waits on others:** TypeSafe's answer to Manuel's letter. Jev stays refused until it comes.
