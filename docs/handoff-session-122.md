# Handoff — Session 122

Session 122, 2026-12-15 to 2026-12-17. Manuel asked to go much faster ("me defrauda que cyberguard
lleve tanto siendo programado y haga tan poco"). The session measured why, he chose v1's scope and
a lighter process, and v1's product work landed through parallel agents under two elevated gates.
GitHub then stopped starting hosted jobs for the account's billing, and CI moved to his PC.

## State

- **`main` = `origin/main`** at this close's commit (its verdict: the ledger). Start: `39e98c4`,
  clean, CI ALL GREEN.
- **Landed:** the plan's P1.4/E14 (`441ff98`, `318fbf1`, `ade53f2`); v1's contracts and the process
  package (`f101571`); SPEC-031's names (`e23558c`); the debts' *Post-pilot* (`d7e97f7`);
  ADR-0022's amendment and the webhook's format (`8dc2a10`); the buyer's documents (`056dbe9`); the
  lab kit, PR #241 (`bca4117`); the drill and `cg_api`'s row policy, PR #242 (`7546e98`); SPEC-031
  and SPEC-033 Amendments 2026-12-16 (`f8e4416`); the explorer, PR #243 (`9066fef`); ADR-0012's
  amendment and SPEC-034 (`855d4b7`); the v1 detection batch, PR #244 (`753cf7d`); a first close
  (`101f15f`); ADR-0023, ratified (`3652dda`, `560eb94`); SPEC-034's Amendment 2026-12-16
  (`dc1307c`); detection wave 2, PR #245 (`bf3596b`): 34 rules; CI on Manuel's runner, PR #247
  (`2d6b501`).
- **`bf3596b` stays red** (no job started: billing); `main`'s green is `2d6b501`'s ts-ci re-run on
  `cg-ci`, Manuel's acceptance. Runners: `MANUELPC-CI` (WSL distro `cg-ci`, `ghrunner`, rootless
  Docker) runs six workflows; `MANUELPC` (Windows, medium integrity) runs none.
- **Open:** none of this session's. The CI line's `cg-ci-land` as before. Catalogs on `main`: 23
  ADRs / 33 SPECs.

## Decisions

- **Manuel's** (chat, his words): 2026-12-15 "B ahora, C en v1.1 (Recomendado)", "P1–P11 +
  red/logon (Recomendado)", "a1+b1+c1 (Recomendado)", "Paquete completo (Recomendado)"; "sí,
  ratifico todo, adelante con el código" (`f101571`). 2026-12-16 "sí a los dos, ratifico ADR-0022 y
  la variable"; on the gate's one red, "Arregla y repito la prueba"; "Sí, solo para contar" (L2/L3's
  account) and "Sí, escríbelo" then "si ratifico adr-0012"; ADR-0023's questions "1- no", and, the
  consequence explained, "No, que confirme una persona" after "2 -si"; "La da el instalador" (its
  question 1) and "Apruebo adr--0023" (`3652dda`). "Háblame claro". On `bf3596b`'s billing red,
  "Lo arreglo yo" and "Sí, vale la repetición", then, 2026-12-17, his plan instead: runners of his
  own, no billing fix, `main`'s green from a new commit; "Sí, lanza la sonda", "Sí, en mi Ubuntu",
  "Sí, apruebo el diff", "Todos a 60 min" (budgets), "Distro de CI aparte" (isolation), "Deuda +
  ignorar solo esa" (#201), "cg-ci y repetir allí" (`2d6b501`'s ts-ci re-run there counts).
- **Anticipated (Claude Code):** parallel SPEC tracks, test-first, one Sonnet round each
  (discarded: serial sessions); one gated batch for detect/ (discarded: a gate per feature);
  SPEC-031 SERIALIZABLE (discarded: an advisory lock); only six Linux workflows move (discarded:
  Windows jobs on the dev host, deploy-ci's root, release.yml's provenance).
- **Reactive:** SPEC-010's and ADR-0022's amendments written when found missing; agents stopped by a
  mistyped SHA and a reaper (relaunched); two pushes slipped the rules (green afterwards); wave 2's
  reads run together (`fb44007`; discarded: in turn, 1.23 times the p95) and SPEC-034's Amendment
  (`dc1307c`). CI: an empty verdict-tool copy exited 0 (now refused); `MANUELPC` first ran elevated
  (relaunched; probe #246 saw `S-1-16-8192`); `ghrunner` reached `C:` through `/mnt/c` and Docker
  Desktop, contrary to what Manuel was told (told at once; moved to `cg-ci`, whose shared WSL mounts
  are made private before their unmount); Docker's ports collided with the suite's sockets (#202).

## Reviews

SPEC/ADR texts: a fresh Sonnet reviewer, at most two rounds, List A fixed; SPEC-034's Amendment's
only after `dc1307c` landed (missed before; List A empty). Code: the six tracks, the integration,
the lab kit, the buyer's documents and PR #245 had one fresh round and a fix round (journals, the
PR); residual: an empty logon user not asserted as null. PR #247 (CI): own pass, in the PR.

## Gates

- **s122-gate1** run 2 on `9308fba` (= `753cf7d`'s tree): vitest `Tests 908 passed | 2 skipped
  (910)`, the four marquees green. **s122-gate2** on `3d6fe93` (= `bf3596b`'s tree): ignored tests
  11 passed, 0 failed; vitest `Tests 997 passed | 2 skipped (999)`; detect_ac_001 over 34 rules.
- **Local on `3d6fe93`:** api 1061, dashboard 876 passed; ingest `4 failed | 991 passed | 4
  skipped`, the four marquees. corr_ac_012 at a day: cycle p95 1866.6 against 1831.7 ms (1.02).
  On PR #247: ci-tools `pass 144`, release-workflow `pass 13`, markdownlint 0 issues.
- **CI ledger** `C:\tmp\s122-ci-ledger.md`: every SHA up to `dc1307c` ALL GREEN; PR #245 `3d6fe93`
  ALL GREEN; `bf3596b` FAILURES (no job started: billing); PR #246 a probe, closed; PR #247
  `ef77844` ALL GREEN (`e4c8b92` superseded, red on #201); `2d6b501` FAILURES with ts-ci RERUN
  (attempts 1 and 2 red on #202, attempt 3 green on `cg-ci`), accepted by Manuel as `main`'s green;
  this close's commit, docs only (markdown-lint): its verdict in the ledger, read at S123's start.

## Debts

Opened: **#199**, GitHub's hosted jobs refused for billing (rust-ci, package-ci, deploy-ci and
release.yml cannot run); **#200**, the self-hosted runner outside the threat model; **#201**,
semver's CVE-2026-137201, ignored in the production audit (no product code parses a range).
Opened and closed: #197, #198, #202. To *Post-pilot*: #59, #143, #145, #154, #167. **Open: 34**.

## How Session 123 resumes

1. **Waits on Manuel:** #199 (billing, or runners for those workflows: the Windows jobs never on
   this PC); the lab from 2026-12-19, whose P4 assets need release.yml, so #199 first; the VHDX
   compaction (`C:\tmp\s112-compact.ps1`, elevated).
2. **Next:** the threat model's amendment for #200 on owner review; #201's semver fix once #199
   lets a `services/` change be green; P4 when #199 allows; after the lab, ADR-0023's SPEC.
