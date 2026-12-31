# Handoff — Session 129

Session 129, 2026-12-29 to 2026-12-31. The AI triage was evaluated and passed, at the limit: 113 of 125 attacks,
where 113 were needed. It stays off as installed, and no client turns it on yet.

## State

- **`main` = `origin/main`** at this close's commit. Anchors: `917e098` the evaluation's tool (#294); `15bb661` the
  filter keeps what the rules read (#295); `75fbd03`, `d3db71b` the evaluation's events (#297, #296); `8a8bccf` TensorX
  as a recipient (#298); `47e585b` the second set of questions (#299); `ea8d135` the record (#300).
- **Open:** no branch and no pull request. The CI line's worktree `cg-ci-land`, as before.

## Decisions

- **Manuel's:** what is used and what leaves, "te doy mi si"; the recordings of others' attacks, "si a las 3"; the exam
  without eight rules, "Acepto que el examen se haga sin esos 8 tipos de ataques"; Clef-2 at TensorX, "te doy el sí. Vamos
  a usar clef 2"; its 6 euros, "No se puede exceder de ahí"; the risk of its terms for the evaluation's filtered attacks,
  "Sí, hazlo"; the record and the recommended values, "Sí, guarda el aprobado. Y la configuración recomendada".
- **His too, not done yet:** the agent stops hiding what follows `/tr:` and `/s:` (#224); the account that started a
  program is shown in the alert (#225); CyberGuard on a server of its own that watches three Linux servers of his, his
  Windows computers first ([roadmap](product/roadmap.md), *On servers of his own*). The triage behind a button: the
  switch exists and is off, so nothing changes.
- **Anticipated (Claude Code):** questions, weights and thresholds set over one part and judged on another that nobody who
  tuned had read (discarded: one set of events, which measures nothing); the weights near 1 and a threshold (discarded:
  the best weights a search finds, which held worse on the other half); the attack on the filter before the exam
  (discarded: after it, since a hole would have spent the exam). SPEC-039's Amendments of 2026-12-29 to 31 hold the rest.
- **Reactive:**
  - Clef-flash marked 94.9 % of ordinary acts: Clef-2, and then other questions. Asked the new ones, Clef-flash held to the
    bar in 1 of 24 random halves of the tuning part, and Clef-2 in 23;
  - an amendment said that a filtered attack is not code. Its reviewer showed that it can be: the run was stopped with
    55 texts sent, Manuel was told, and he decided;
  - a red of `ts-ci` read as a hole of the filter was a fault of its test's generator (#297). He was told that he had a
    hole, and then that he had not;
  - the test that no variable skips the evaluation took for granted a tree with no record (#300).

## Reviews

A reader with a fresh context for each, on Sonnet, two rounds at most; dispositions in each description.

- **#294, #295, #296, #297:** as their descriptions say. **SPEC-039, 2026-12-30:** one blocking entry, the sentence above,
  fixed. **#298:** nothing blocking. **#299:** four questions ask more than the amendment said, and the page's words with
  them: fixed, with a test that no question lacks its words. **#300:** with the record in, the bundle no longer tried a version that has not
  passed, and nine documents still said that none had: fixed, with an image made without its record. Recorded: no test
  asks that the committed record passes, since a later change of the filter may end it and holds back no release.
- **The filter** (SPEC-038 §Operational §2): Manuel attacked it by hand, 46 lines, nothing private through.

## Gates

- **Elevated:** none was due: no change to the capture, the detection or the schema of the alerts or the events.
- **Local,** at #299 and #300: services/ai 673 tests with no store and 231 with stores; dashboard 1,424; `tsc` and `biome`
  clean. The bundle's in deploy-ci.
- **The exam:** [SPEC-039](specs/SPEC-039-ai-triage.md), its second Amendment of 2026-12-31. 10,248 requests and 21.1
  million tokens in all; 3.63 USD at TensorX and 0.24 at OVHcloud, before taxes.
- **CI ledger** `C:\tmp\s129-ci-ledger.md`: every landing `ALL GREEN` on its pull request and on `main`. Red on the way:
  #295's first head and #296's first two, fixed in the next. This close's own verdict is read after its push.

## Debts

Closed: **#220** (`15bb661`). Opened: **#223** (what another exam would be asked), **#224** (`/tr:` and `/s:`), **#225** (the
account in the alert), **#226** (a line of 1,024 characters is never asked), **#227** (the sender's pace, and what the form
says of TensorX), **#228** (the daily check after another set), **#229** (one text paid twice). **Open: 41**, with 7 in
*Post-pilot*.

## How Session 130 resumes

1. **CyberGuard on a server of its own:** a fourth machine, apart from the three that it will watch (his yes; Hetzner's CX33
   was proposed). He contracts it when the installation is ready. Then his Windows computers.
2. **The Linux agent:** a draft of ADR-0025 is in `C:\tmp\s129\linux\` (eBPF for programs and connections, the journal for
   SSH and sudo), with nine decisions of his. The server has to tell Linux from Windows first. The three machines are KVM
   with kernels 6.8 and 7.0; whether they are x86-64 or ARM is to be read.
3. **Before a client turns the triage on:** TensorX's answer in writing (a draft for him is `C:\tmp\s129\tensorx\correo.md`)
   and #227.
4. **Then** the project is consolidated, and the investigator with Mistral gets its SPEC (ADR-0024).
5. **His, before a release:** what reads the user's SID (`security/release-protection.md`).
