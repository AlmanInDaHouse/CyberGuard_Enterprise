# Handoff — Session 124

Session 124, 2026-12-20 to 2026-12-25. Manuel ran the lab of 2026-12-20 on H1 and H2. The product
held on real hardware; the verdicts and what the lab found are in `docs/product/validation-plan.md`,
*Results of the lab of 2026-12-20*.

## State

- **`main` = `origin/main`** at this close's commit. Anchors: `b6bd2cd` the false copy signal (#252);
  `e59f402` the endpoint kit (#253); `c456f0c` the detection cap's level and the runbook (#254);
  `d4439a9` a test's race (#255); `ce739d7` and `166faeb` four amendments of 2026-12-24;
  `f839266` ADR-0011's, with SPEC-005 and SPEC-017; `234e227` the agent batch (#257); `eb3e153` the
  stop of the api and the ingest (#258). Catalogs: 23 ADRs / 34 SPECs.
- **The repository is public** since 2026-12-25. GitHub had started no job from 2026-12-24 ("recent
  account payments have failed or your spending limit needs to be increased"), with no payment pending
  or refused by Manuel's reading. It charges a public repository nothing for its standard runners, the
  only ones the workflows use, and it started jobs once the change was made: attempt 3 of
  `markdown-lint` 51543191789. That the month's included use had run out fits and is not confirmed. What
  the change means for CI and for outside contributors: `docs/engineering/agent-operations.md`,
  *Environment facts*.
- **The lab, taken down** on 2026-12-24: PE without the agent and its files, both agents revoked, H1's
  network lines and firewall rule removed, and `cg-lab` unregistered, its CA's keys and its database
  with it.
- **The evidence,** on H1 only: `C:\tmp\s123-lab\pe-evidence\` and `C:\tmp\s124-*`. An observer's record,
  `guia.jsonl`, holds window titles of Manuel's personal session: neither it nor the exported event logs
  enter the repository.
- **Open branches:** `docs/s123-silent-agent-adr` (Manuel's "sí" on A2), `docs/s123-spec-021` (his
  read) and `ci/s124-windows-once` (`6ed1178`), written, reviewed and not to land by his decision of
  2026-12-25; its deletion is his too. S123's local leftovers and worktrees, and the CI line's
  `cg-ci-land`, as before.

## Decisions

- **Manuel's,** 2026-12-24: ADR-0011's amendment ("apruebo el adr-0011"); the changes written now and
  landed in January ("cambialo en el repo y el 1 de enero hacemos la pr como lo ves"); `install.md` asks
  for `vm.overcommit_memory=1` ("sí"); 175 % stands for E4's 200 % ("sí"); `PRESHUTDOWN` stays a debt,
  #207 ("seguimos tu consejo"); `cg-lab` deleted ("Sí, borra CGLab"); 18 $ a month for GitHub and no
  more ("yo voy a pagar 18").
- **Manuel's,** 2026-12-25: the repository goes public ("lo cambio a público y seguimos por ahí"); the
  Windows jobs a pull request passed are repeated on `main` ("es mejor mas comprobaciones"), which
  replaces his decision of the day before to drop them; the approval of outside contributors' workflows
  stays at GitHub's default, not the stricter setting Claude Code proposed ("la dos no la voy a hacer");
  the runner `MANUELPC` removed ("borrada MANUELPC"); the order after the lab: response, AI analyst,
  more data, UEBA, XDR and SOAR complete ("acepto ese orden"); the AI on hosted APIs, Mistral's and
  Jev's ("lo vamos a hacer por api de mistral y jev para el zdr y normativa europea"), its
  architecture to be asked of him when that step opens. Both in `docs/product/roadmap.md`, *The order
  to the AI-native SOC*, with the ADR they need and what Jev's hosting in the United States leaves open.
- **Anticipated (Claude Code):**
  - the false copy signal fixed by reading the client's certificate before the first wait (discarded:
    ignoring a request without one, which loses a real refusal);
  - the agent's findings as amendments and one batch (discarded: a SPEC of its own), with the lost
    identity of 0.24 % of the process ends in it (discarded: a debt);
  - #29's code written before its contract was on `main`, since nothing could land; the contract lands
    first (*Compensating controls* §1; discarded: to wait a week);
  - the runbook's kernel setting, with SPEC-023's Amendment 2026-12-24, in the stop fix's pull request,
    whose deploy-ci it shares (discarded: one of its own).
- **Reactive:** a detection pass at its cap is a warning, not an error; #145 back in *Open debts*, since
  the lab found defects on its path (whether the installer hold's exception covers an observability gap
  is Manuel's to correct); E4's passes repeated, because the first ones never had the dialog open; the
  api and the ingest held a stop for up to 72 s, for the connection of a request in flight (discarded: a
  deadline that cuts requests); a dependency on `EventLog` dropped, not a debt: at a shutdown Windows
  ignores dependencies (Microsoft, *Service Control Handler Function*), which SPEC-024's Amendment
  2026-12-24 did not know.

## Reviews

- #252: own pass and one fresh round. #253: own pass and two. #254, #255, #258: own pass.
- #257: own pass and three fresh reviewers, one per part (the log's lines, the cache's sweep, the name).
- `ci/s124-windows-once`, not landed: own pass and two fresh reviewers.
- `ce739d7`: two rounds; nine items fixed, one not checkable; recorded, #145's reopen condition read as
  met. `166faeb`: one round, nothing that blocks. ADR-0011's amendment: two rounds, one item that
  blocked, fixed; its SPEC-005 and SPEC-017 texts, one round, nothing that blocks.
- The lab's results: four verifiers against the raw evidence; of 88 claims, 65 held, and the 15
  overstated, 5 not checkable and 3 wrong were corrected or taken out.

## Gates

- **Elevated,** Manuel, 2026-12-24, on `08159f0` (tree `515a29f`, the one #257 landed): the release
  build, then 12 passed, 0 failed of the agent's elevated tests, and `services/ingest` 1039 passed, 2
  skipped, `detect_ac_001` with exactly one alert. The new real-ETW test failed on the commit before the
  code, on the cut name. Logs `C:\tmp\s124-gate1-*`.
- **Local:** #257: 807 passed, 0 failed, 12 ignored, and the bundle's 108 of 112, 4 skipped. #258:
  `services/api` 1062 passed, 1 skipped, which passed on Linux; `services/ingest` 1035 passed, 4 skipped
  and the four marquees that need elevation; the upgrade test with its stack, 7 passed.
- **CI ledger** `C:\tmp\s124-ci-ledger.md`: every landing `ALL GREEN` on its pull request and on
  `main`, the last `eb3e153`, but `c456f0c`: its rust-ci was red on `main` (51528965281), a race of a
  test, fixed by `d4439a9`. Red and not landed: #256, a probe, by design; the first runs of #257, which
  GitHub did not start. This close's own verdict is read after its push, in the ledger.

## Debts

Closed: **#29** (an end carries its image's whole name; its path decided against), **#50** (E7), **#61**
(E12: no change is due). Changed: #59, #145, #167, #170, #203. Opened, in *Post-pilot*: #206 (what
E4 could not read on PE), #207 (`PRESHUTDOWN`). #199's block came back on 2026-12-24 and ended the next
day: not reopened. **Open: 31**, with 7 in *Post-pilot*.

## How Session 125 resumes

1. **Next:** the v1.1 response (Manuel's order of 2026-12-18), #207 in its agent batch; #205 in a docs
   sweep. After it, the AI analyst, which opens with the roadmap's questions to Manuel.
2. **Waits on Manuel:** his "sí" on A2 (`docs/s123-silent-agent-adr`); SPEC-021's read
   (`docs/s123-spec-021`); whether `ci/s124-windows-once` and the WSL distribution `cg-ci`, with its
   shortcut in his Startup folder, are deleted; S123's local leftovers.
