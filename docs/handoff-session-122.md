# Handoff — Session 122

Session 122, 2026-12-15 to 2026-12-16. Manuel asked to go much faster ("me defrauda que cyberguard
lleve tanto siendo programado y haga tan poco"). The session measured why, he chose v1's scope and
a lighter process, and v1's product work landed through parallel agents under one elevated gate.

## State

- **`main` = `origin/main`** at this close's commit, CI ALL GREEN (the ledger below). Start was
  `39e98c4` (Session 121's close), clean, CI ALL GREEN with the weekly runs of 2026-12-14 green.
- **Landed:** the plan's P1.4/E14 (`441ff98`, `318fbf1`, `ade53f2`); v1's contracts and the process
  package (`f101571`); SPEC-031's names (`e23558c`); the debts' *Post-pilot* (`d7e97f7`);
  ADR-0022's amendment and the webhook's format (`8dc2a10`); the buyer's documents (`056dbe9`); the
  lab kit, PR #241 (`bca4117`); the drill and `cg_api`'s row policy, PR #242 (`7546e98`); SPEC-031
  and SPEC-033 Amendments 2026-12-16 (`f8e4416`); the explorer, PR #243 (`9066fef`); ADR-0012's
  amendment and SPEC-034 (`855d4b7`); the v1 detection batch, PR #244 (`753cf7d`); this close
  (`101f15f`); ADR-0023, ratified (`3652dda`).
- **Open:** `feat/s122-wave2` (worktree `cg-s122-wave2`), SPEC-034's code, building; it needs an
  elevated gate. The CI line's `cg-ci-land` as before. Catalogs on `main`: 23 ADRs / 33 SPECs.

## Decisions

- **Manuel's** (chat, his words): 2026-12-15 "B ahora, C en v1.1 (Recomendado)", "P1–P11 +
  red/logon (Recomendado)", "a1+b1+c1 (Recomendado)", "Paquete completo (Recomendado)"; "sí,
  ratifico todo, adelante con el código" (`f101571`). 2026-12-16 "sí a los dos, ratifico ADR-0022 y
  la variable"; on the gate's one red, "Arregla y repito la prueba"; "Sí, solo para contar" (L2/L3's
  account) and "Sí, escríbelo" then "si ratifico adr-0012"; ADR-0023's questions "1- no", and, the
  consequence explained, "No, que confirme una persona" after "2 -si"; "La da el instalador" (its
  question 1) and "Apruebo adr--0023" (`3652dda`). "Háblame claro".
- **Anticipated (Claude Code):** parallel tracks per SPEC in worktrees, test-first builders, a
  Sonnet reviewer and one fix round each (discarded: serial sessions); one gated batch for every
  detect/ change (discarded: a gate per feature); the lab kit under `harness/lab/` (discarded:
  beside each service, as S121's instruments); SPEC-031's creation SERIALIZABLE (its Amendment
  2026-12-16; discarded: granting `cg_api` an advisory lock).
- **Reactive:** SPEC-010's amendment was missing (written); ADR-0022's amendment SPEC-031 needed
  (written, ratified); a mistyped base SHA stopped the first code wave (relaunched); a memory
  reaper stopped two background tasks (orphans killed, rerun serially in the foreground); two
  pushes slipped the rules: `056dbe9` before `318fbf1`'s verdict, and #243 before infra-ci's
  local mirror (both green afterwards).

## Reviews

Every SPEC/ADR text: a fresh Sonnet reviewer, at most two rounds, List A fixed. Code: each track
(T1a drill, T1b detection, T2 suppressions, T3 explorer, T4 overview, T5 webhook), the batch's
integration, the lab kit's five folders and the buyer's documents had one fresh review and a fix
round; their lists and dispositions are in the workflow journals; the residual recorded: a logon
read with an empty user is not asserted as null (v1det_ac_002 asserts the present case).

## Gates

- **Elevated gate s122-gate1** (Manuel), run 1 on `1014cc4`: all marquees green, one red,
  bench-measure under WSL's bash (#198); run 2 on `9308fba` (tree `ea986bb`, = `753cf7d`'s):
  ignored tests 8 of 8 ok; vitest `Test Files 143 passed (143)`, `Tests 908 passed | 2 skipped
  (910)`; detect_ac_001, net_ac_010, auth_ac_013, SPEC-005 green; no CGAgent session left.
- **Local, unelevated, on the batch:** api `Tests 1060 passed (1060)`; dashboard `Tests 875 passed
  (875)`; deploy `tests 112`, `pass 108`, `skipped 4`, licences 438; ingest `Tests 4 failed | 902
  passed | 4 skipped (910)`, the four capture marquees, the expected result.
- **CI ledger** `C:\tmp\s122-ci-ledger.md`: every SHA above ALL GREEN; PR #242's first head red
  (#197), superseded.

## Debts

Debts #197 and #198 opened and closed; #59, #143, #145, #154 and #167 moved to *Post-pilot*. **Open: 31**,
with 5 in *Post-pilot*.

## How Session 123 resumes

1. **Waits on Manuel:** the wave-2 elevated gate, when its branch is ready; the lab from 2026-12-19 (the plan's
   preparation checks, then E1).
2. **Next:** finish SPEC-034's branch (gates, PR, CI), a gate script for it; P4, the Windows assets
   at `0.9.0` and `0.9.1` on the final SHA; the campaign's scripts copied to the lab per
   `harness/lab/README.md`; after the lab, ADR-0023's SPEC (with SPEC-024's setup input for the
   command key) and the threat model's amendment, both before v1.1's code.
