# Handoff — Session 98

Session 98, 2026-11-30, landed the dashboard's visual design, RUSTSEC-2026-0620's fix
(ed25519-dalek 3.0 and curve25519-dalek 5.1, under the elevated gate), and SPEC-026's phase 3
api half but the revocation: the agents' inventory and the enrollment tokens. It executed #178.
The revocation's route waits for the threat model's Amendment 2026-11-30 (SPEC-026), on R5 and
R18, which is on an owner-review branch for Manuel. No tag was pushed; the release freeze stays.

## Start and resulting state

- Start: `main` = `origin/main` = `ce602be` (Session 97's close), clean, no stash; the only branch
  `main`; no open PR. Counts: 22 ADRs / 25 SPECs, 53 open debts, no Known CI debt. The tip's CI:
  `markdown-lint -> success`. The repo agreed with Session 97's handoff.
- Claude Code's terminal was unelevated (`whoami /groups` from PowerShell: medium mandatory level,
  `S-1-16-8192`).
- Landed on `main`, one commit per push, CI green on each (`event=push`):
  - PR #167 by fast-forward: `f4075a0`, RUSTSEC-2026-0620;
  - PR #166 by fast-forward, rebased onto `f4075a0`: `ec34c83` (the design, `7097e4e` before the rebase), `8c45eca` (the review's test and fixes);
  - PR #168 by fast-forward, rebased: `c293692` (the agents' inventory), `99d1c91` (the enrollment tokens), `55c6d46` (the review's fixes), `5c1bcf2`, `f90f478` and `f394089` before the rebase;
  - #178: `b482426`;
  - this close's commit.
- Branches: `main`, and `docs/tm-r5-route-revokes` (owner review, `NOT YET RATIFIED`, no PR):
  the Amendment 2026-11-30 (SPEC-026), four commits `685fc63`..`5093801`. PRs #166, #167 and
  #168 closed (merged by fast-forward), their branches deleted, local and on origin. The two
  session worktrees under `.claude/worktrees/` (`s98-api`, `s98-tm`) were removed with `rmdir`, their junctions' targets inside them, and so was the RUSTSEC review's worktree, which held none; the six directories of earlier sessions remain.
- Catalogs: 22 ADRs / 25 SPECs, unchanged.

## What landed

- **RUSTSEC-2026-0620** (`f4075a0`, PR #167). The advisory of 2026-11-29 (curve25519-dalek's
  AVX-512 backend, patched in 5.1.0) turned `dependency-audit`'s `cargo audit` red on every
  change to a lockfile; the agent's 4.1.3 compiled that backend only on nightly, the repository
  pins stable 1.93.0. Manuel chose the major upgrade (Session 98: "Subida mayor ahora"):
  ed25519-dalek 2.2 -> 3.0 in `cg-agent` and `cg-setup`, which takes curve25519-dalek 5.1.0,
  ed25519 3, signature 3, pkcs8 0.11, der 0.8, spki 0.8, fiat-crypto 0.3, and adds digest 0.11,
  sha2 0.11, crypto-common 0.2, block-buffer 0.12, hybrid-array 0.4 and cpufeatures 0.3, all
  RustCrypto's. 3.0 puts the PKCS#8 encoder the TLS client key needs behind `alloc`, which 2.x's
  default `std` carried: named in both manifests. No source change. The lock's re-resolution
  also moved errno, quinn-udp, rustix and tempfile from windows-sys 0.52 to the 0.61.2 the tree
  held.
- **The dashboard's visual design** (PR #166), on Manuel's request, recorded in
  `dashboard/README.md`'s *Visual design*: Archivo and Martian Mono, variable faces with a width
  axis, from `@fontsource-variable/archivo` and `@fontsource-variable/martian-mono` 5.3.0 (OFL-1.1,
  admitted by name in `.github/scripts/licences-allowed.json`, their LICENSE in the image's
  THIRD-PARTY-NOTICES), served from the dashboard's origin, the CSP unchanged; colour tokens as
  RGB triplets for a light and a dark theme by the system's preference; one cool accent for what
  can be acted on, the warm ramp kept for the OCSF severities; statuses with glyphs; dense tables
  with a severity rail; the incidents' severity column SPEC-011 deferred to a polish increment;
  times with the date over the time of day; `translate="no"` on machine data, after a browser's
  page translation rewrote `C:/Program Files/...` and the rule ids in a look at the pages. The
  review's commit adds `dashboard/test/visual-design.test.tsx` (6 tests, red 6 of 6 against
  `ce602be`).
- **SPEC-026 phase 3, the api's half but the revocation** (PR #168):
  - the agents' inventory (`GET /v1/agents`, `GET /v1/agents/:id`), an admin's and an analyst's:
    migration 0011's `SELECT` columns, `org_id` aside, never a key or certificate; by state
    (active: not revoked) and enrolling token; pages of `(enrolled_at, agent_id)` descending; the
    runbook's copy-flag sentence names the inventory;
  - the enrollment tokens (`POST`/`GET /v1/enrollment-tokens`, `POST .../:id/withdraw`), an
    admin's: 32 random bytes in base64url, answered once, kept as SPEC-025's SHA-256, one use for
    15 minutes or 2 to 1000 uses for 1 to 168 hours, the end the database's; `token.issue` and
    `token.withdraw` in the change's transaction, 503 with nothing changed when the row fails;
    the threat model's token line (`:293`) by the Amendment 2026-11-20 (SPEC-026)'s text;
  - `services/api/src/fleet/` (`paging.ts`, `agents.ts`, `tokens.ts`, `routes.ts`);
    `services/api/test/helpers/ingest-harness.ts` starts ingest's enrollment and heartbeat
    listeners on the api test's stores, loading ingest's own test harness by a computed path.
- **#178** (`b482426`): §8's assets add the host name, platform and version each agent sends;
  the accepted threats add the ten-year CA and the token for several uses.

## Decisions

### Manuel's

- 2026-11-30, RUSTSEC-2026-0620: "Subida mayor ahora" (the major upgrade, with his OK for the
  cryptographic dependency of `cg-agent` and the crates it brings, and an elevated gate), over
  an ignore as debt or waiting.

### Anticipated (Claude Code)

- **The visual direction**: Archivo + Martian Mono hosted by the dashboard; a graphite neutral
  with one ultramarine accent, the warm ramp for risk alone; light and dark by the system's
  preference; dense tables. Discarded: the system's stack alone (Bahnschrift), which leaves the
  type to each platform; a theme switch, which needs an inline script the CSP refuses.
- **The two fonts admitted by name** in the licence allowlist, as `caniuse-lite` is, not
  OFL-1.1 for every package.
- **The incidents' severity column** in the redesign, SPEC-011's destination "a dashboard polish
  increment".
- **`translate="no"` on machine data**, after seeing a browser's translation rewrite paths.
- **The nav shows the user's own role**, which the session already carried (the review's
  finding, kept).
- **The api's phase 3 in two commits, A (inventory) then B (tokens)**, the revocation held: its
  route makes R5's text false (STOP, Manuel's instruction).
- **`src/fleet/` split in `paging.ts`, `agents.ts`, `tokens.ts`**, so that each commit adds
  files whole.
- **An agent's `state=active` is "not revoked"**; an expired certificate is not a state.
- **A filter given twice, a state or token id its schema refuses, and a foreign cursor are a
  400**; `limit` reads as the other lists read it.
- **A revocation's reason refuses a NUL** (Postgres's text refuses it) — held with the route.
- **dashapi_ac_007 and 008 enroll and heartbeat through ingest's real listeners**, loaded by a
  computed path as `read-schema.ts` loads ingest's migrations, rather than an ingest-side test of
  an api criterion.
- **The token test's enrollment in the org `default`**, which ingest alone enrolls (SPEC-025).
- **The threat model's amendment updates R5 in two steps**, the route's commit then the page's,
  the runbook's sentences changing with each; their text is SPEC-026's, by an amendment of
  SPEC-026 to land before the route.

### Reactive corrections

- **RUSTSEC-2026-0620** surfaced on PR #166's `dependency-audit`; diagnosed from the job's log
  (`cargo audit`: `RUSTSEC-2026-0620`, curve25519-dalek 4.1.3), not from the change.
- **C: had 4.5 GB free** before the elevated gate; `cargo clean --profile dev` freed 33.8 GiB of
  `target/debug`, and the gate's script built without debug information.
- **The design review's findings** (Sonnet): a README reference to this handoff, not yet true at
  its SHA; no test of the severity column; a stale fixture comment: fixed by the review's commit.
- **The api review's findings**: `paging.ts`'s comment overstated what a repeated `limit` does;
  no test sent a non-canonical id to the new routes: `f394089` (`55c6d46` on `main`).
- **The threat-model amendment's four text-review rounds**: the one-commit landing clashed with
  the PRs' order (two steps instead); the runbook's text is SPEC-026's; R18's read between the
  steps; the citations; round 4 clean.
- **The roles test's setup** used `$1` as a uuid and as text (`inconsistent types deduced`):
  cast.
- **The api is reachable from the host alone**, so the revocation's route without its page
  reaches no admin: the reason for the two steps.
- **Discipline slips**: several helper scripts outside the repository carried `\n`, `\x27` or
  escaped quotes inside node strings or a heredoc, against the session's rule; each result was
  read back; later scripts were written with the Write or Edit tool.

## The review (CLAUDE.md compensating control 5)

Reviewers and verifiers on Sonnet, the reviewers of code in isolated worktrees, the fixed
prompts; one verifier per finding.

- **The visual design** (`ce602be..7097e4e`, landed rebased as `ec34c83`; contract: Manuel's request with its limits, and
  SPEC-011's deferred column; its criteria C1 to C6 below).
  Claude Code's matrix: C1 no test changed, 519 then 525 green — covered; C2 CSP and middleware
  unchanged, no external URL in the diff or the built CSS — covered; C3 accessible names — covered
  by the suites; C4 the two fonts recorded, licence check, 434 packages admitted — covered; C5 both themes,
  severity and status not by colour alone — covered (and `visual-design.test.tsx`); C6 no new data
  but the severity — covered. The reviewer and 13 verifiers: none blocked; four minor, three fixed
  (`8c45eca`), the role in the nav kept.
- **RUSTSEC-2026-0620** (`ce602be..f4075a0`): D1 audit clean — covered; D2 `cargo test --all`
  649/0/11 — covered; D3 manifests and lock alone — covered; D4 added crates' licences, `436
  packages` — covered; D5 wire formats, by the round trips — covered. Reviewer and verifiers: none
  blocked; the windows-sys re-resolution recorded above.
- **The api's half** (`ce602be..f90f478`, landed rebased as `c293692`, `99d1c91`): Claude Code's matrix:

| Criterion | Test | Verdict |
|---|---|---|
| dashapi_ac_007, 15 minutes / 24 hours by the database's clock | `dashapi-ac-007-tokens.test.ts`, *an issue* | covered |
| dashapi_ac_007, 1001 / 169 / hours with 1 use, 400 | same, the `test.each` | covered |
| dashapi_ac_007, the hash, and the list without token or hash | same | covered |
| dashapi_ac_007, withdrawal 204 then 409, `token.issue` and `token.withdraw` | same, *a withdrawal* | covered |
| dashapi_ac_007, enrolls through ingest, listed by `token_id` | same, *through ingest* | covered |
| dashapi_ac_008, the inventory half | `dashapi-ac-008-agents.test.ts`, *the inventory* | covered |
| dashapi_ac_008, the revocation half | none | held with the route |
| dashapi_ac_001, the five routes' rows | `dashapi-ac-001-roles.test.ts` | covered |
| deploy_ac_004, the routes as `cg_api` | `deploy-ac-004-005-postgres.test.ts`, two tests | covered |

  Red first, the four files without the implementation: 47 failed, each on its route not found,
  the files' earlier tests passing (32, then 106 once the roles' setup cast its parameter). The reviewer and 9 verifiers: none blocked; two minor fixed in `f394089`, landed as `55c6d46`.
  Not a security fix, so no further fresh pass.

- **The threat model's Amendment 2026-11-30 (SPEC-026)** (owner review): four rounds of two
  reviewers, the fourth with list A empty in both. Residuals (list B): "the api's writes by a
  column grant" reads stiffly; the host's request needs an admin session, unsaid; the runbook's
  "characters" against SPEC-026's "code points".

## Gates and CI

- `dashboard`, on `8c45eca`'s tree: build, typecheck and lint `0`; "Test Files 21 passed (21)" /
  "Tests 525 passed (525)" (519 on `ec34c83`'s, 6 more with the review's test).
- `services/api`, on `99d1c91`'s tree: typecheck, lint and build `0`; "entrypoints ok"; "Test
  Files 71 passed (71)" / "Tests 675 passed (675)"; on `55c6d46`'s, the roles' file "Tests 129
  passed (129)" (677 in all).
- Rust, on `f4075a0`'s tree: `cargo fmt --all -- --check` `0`; `cargo clippy --all-targets
  --all-features -- -D warnings` `0`; `cargo test --all` 649 passed, 0 failed, 11 ignored;
  `agent version matrix: all steps passed`; `cargo audit` `0` ("2 allowed warnings found");
  `licences admitted: 436 packages`.
- The bundle and runbooks bullet, on each change that touched its paths: `pnpm install
  --frozen-lockfile --ignore-scripts` `0`, licences admitted (434 on the design, 436 with the
  crates), deploy tests 64, 60 pass, 0 fail, 4 skipped. The Windows package's node tests: 86, 77
  pass, 0 fail, 9 skipped.
- `pnpm audit --prod --audit-level=high` `0`; `pnpm audit --audit-level=critical` `0`.
- markdownlint `0` on every Markdown file touched.
- **The elevated gate** (Manuel, `C:\tmp\s98-gate1.ps1`, logs `C:\tmp\s98-gate1-*.log`), on
  `f4075a0`, tree `e9b59104d2b1c48076218a20fa048a22d2dbf9b5`, clean status, an elevated terminal
  (`S-1-16-12288`): `cargo build --release -j 2 -p cg-agent` exit 0 (`target\release\cg-agent.exe`
  written 2026-11-30 05:02); `cargo test -j 2 -p cg-agent --no-fail-fast -- --ignored
  --test-threads=1` 11 passed, 0 failed (process_ac_004, 007, 009, capture_ac_006 elevated,
  net_ac_008, net_ac_009, auth_ac_012 among them); ingest's `pnpm test` "Test Files 102 passed
  (102)" / "Tests 574 passed | 2 skipped (576)", the two `skipIf(win32)`; `detect_ac_001 captured
  image_file_name — probe: C:\Users\manul\AppData\Local\Temp\cg-detect-probe-1oufdt\winword.exe;
  child: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`; `detect_ac_001 drained 51 rows
  in 1 cycles`; `detect_marquee_elapsed_seconds: 38.609`; no `cg-agent` process and no
  `CGAgent-*` session left. It covers the agent's crates of `f4075a0`, which landed by
  fast-forward with that tree.
- CI, each push, the REST fallback:

```text
SHA 7097e4e (PR #166)
  markdown-lint, ts-ci, deploy-ci, package-ci -> success
  dependency-audit -> failure (RUSTSEC-2026-0620)
Verdict: FAILURES (diagnosed, fixed by f4075a0)
SHA f4075a0 (PR #167)
  rust-ci, package-ci, dependency-audit, ts-ci, deploy-ci -> success
Verdict: ALL GREEN
SHA f4075a0 (push, main)
  dependency-audit, ts-ci, rust-ci, package-ci -> success
Verdict: ALL GREEN
SHA ec34c83 (PR #166, rebased)
  markdown-lint, dependency-audit, ts-ci, deploy-ci, package-ci -> success
Verdict: ALL GREEN
SHA 8c45eca (PR #166)
  deploy-ci, markdown-lint, ts-ci -> success
Verdict: ALL GREEN
SHA ec34c83 (push, main)
  dependency-audit, markdown-lint, ts-ci, package-ci -> success
Verdict: ALL GREEN
SHA 8c45eca (push, main)
  markdown-lint, ts-ci -> success
Verdict: ALL GREEN
SHA 5c1bcf2, f90f478, f394089 (PR #168, before its rebase)
  markdown-lint, ts-ci, deploy-ci -> success each
Verdict: ALL GREEN
SHA c293692, 99d1c91, 55c6d46 (PR #168, rebased)
  markdown-lint, ts-ci, deploy-ci -> success each
Verdict: ALL GREEN
SHA c293692 (push, main)
  markdown-lint, ts-ci -> success
Verdict: ALL GREEN
SHA 99d1c91 (push, main)
  markdown-lint, ts-ci -> success
Verdict: ALL GREEN
SHA 55c6d46 (push, main)
  ts-ci -> success
Verdict: ALL GREEN
SHA b482426 (push, main)
  markdown-lint -> success
Verdict: ALL GREEN
```

- This close's push: CI on its SHA (`event=push`), reported in the turn.

## Test baselines

- `dashboard`: 525 tests, 21 files (519 in 20 at Session 97's close).
- `services/api`: 677 tests, 71 files (616 in 69).
- `services/ingest`: unchanged, 576 tests, 102 files (elevated, this session: 574 passed, 2
  skipped by `skipIf(win32)`).
- Rust, unelevated: unchanged, 649 passed, 11 ignored.

## Debts

- Closed: **#178**, by `b482426`.
- Opened: **#179**, R13 (`docs/security/threat-model.md:328`) is not restated by the
  Amendment 2026-11-20 (SPEC-026), though the invitations, their completion's password and code,
  the password change's and the TOTP provisioning URI have crossed the dashboard–api leg since
  Session 94. Destination: the commit that lands `/tokens`, whose enrollment token is the
  restatement's last item, with the restated text whole.
- Open at close: **53**.

## Waiting on Manuel

- **The Amendment 2026-11-30 (SPEC-026)'s ratification**, at
  `https://github.com/AlmanInDaHouse/CyberGuard_Enterprise/compare/main...docs/tm-r5-route-revokes`;
  the revocation's route and its page wait for it.
- The fonts' OFL-1.1 among #130's legal readings.
- Unchanged since Session 87's close: the Authenticode decision and its purchase; #130's legal
  readings; the commercial licence and terms; `SECURITY.md`'s contact; the isolated machines
  (M3); a penetration test; #99, #124 and #125.

## After the close

- Manuel ratified the Amendment 2026-11-30 (SPEC-026) on 2026-11-30: "enmienda ratificada". It
  landed as `922a6f5`, squashed from `docs/tm-r5-route-revokes` (`5093801`): its Status names the
  ratification, and the rest of its text is the text ratified. CI: `markdown-lint (push) ->
  success`, `Verdict: ALL GREEN`. The branch is deleted, local and on origin. *How Session 99
  resumes* step 2 is done; its start protocol finds `main` at this section's commit, with the
  branch `main` alone.
- The fonts' OFL-1.1 is in #130's entry in `docs/debts.md`, with its reading. Read on
  2026-11-30: both packages are production dependencies of the dashboard, so the image's
  THIRD-PARTY-NOTICES carry their LICENSE (each font's copyright line and the licence's text). The
  woff2 files a browser downloads carry, in their name tables, the copyright line (name ID 0) and
  the licence's URL (name ID 14), but not the licence's text (name ID 13). Manuel accepted the
  reading as it stands on 2026-11-30: "OFL ok, dalo por bueno". #130 keeps the other five, and
  *Waiting on Manuel*'s fonts item is met.

## How Session 99 resumes

1. Run the start protocol:
   - `main` is this close's commit; branches `main` and `docs/tm-r5-route-revokes`; no PR;
   - 53 open debts; 22 ADRs / 25 SPECs;
   - whether the terminal is elevated (`whoami /groups` from PowerShell).
2. If Manuel ratified the Amendment 2026-11-30 (SPEC-026): land it as Integration path §4 says,
   the marker stripped.
3. **SPEC-026's amendment for the runbook's first step**, before the route: the text of
   `docs/operations/agent-identity.md`'s *Revoking an agent*, *Undoing a revocation* and *A copied
   identity* while the route exists without its page; the reason in code points. After its
   self-review, straight to `main`.
4. **The revocation's route** (`POST /v1/agents/:id/revoke`, dashapi_ac_008's revocation half and
   its heartbeat through ingest, its rows of dashapi_ac_001 and deploy_ac_004), with R5's first
   step and the runbook's first-step text, through a branch and a PR; the code and tests are in
   `C:/tmp/s98-full/` (`service.ts`, `dashapi-ac-008-agents.test.ts`, the roles' and deploy's
   rows), seen red then green in this session.
5. **Phase 3's pages** (§Operational §9, item 3; dash_ac_010's agents part, dash_ac_012's token
   half), in the visual design: `/agents` with its filters and the copy flag, the revocation for
   admins with R5's second step, R18's read and the runbook's SPEC-026 Amendment 2026-11-22 text;
   `/tokens` for admins, the token shown once with its warning, #179's R13 restatement; the
   navigation's entries by role.
6. Then phase 4 (the audit view, the rest of `:302` and of `:312`), then F4's agent half after its
   SPEC-024 amendment.
