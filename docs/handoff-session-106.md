# Handoff — Session 106

Session 106, 2026-12-05, worked roadmap step 6's first three items, each a contract on owner
review: the encryption of #125 moved into the services (SPEC-028), the release checks of #162
(SPEC-024's Amendment 2026-12-05) and the notices and sources of #130 (SPEC-029). It landed one change on `main`, #21's sweep
(`0192715`). No code of the three contracts was written: each waits for Manuel's ratification. No tag
was pushed, and the release freeze stays.

The CI line ran its fifth turn beside this session, in its own worktrees, and landed `cc83ca3` and
`c69af78` (#113); the two messaged before every push to `main`.

## Start and resulting state

- **Start:** `main` = `origin/main` = `9fa3509`, Session 105's after-the-close commit. The tree was
  clean, no stash.
  - The branches: `main`; the CI line's worktrees `cg-ci-land` (`5ea897b`) and `cg-ci-gate`
    (`c356461`) and its probe pull requests #198 and #199, named by its ledger.
  - The tip's CI, by SPEC-027's tool from `main` (`push --sha 9fa3509 --before c8c3181`):
    `markdown-lint → PASS` (run 47461110311), the rest NOT_APPLICABLE, `Verdict: ALL GREEN`;
    `c8c3181` (before `477e167`) likewise (run 47461036048).
  - Counts: 22 ADRs / 26 SPECs, 49 open debts, no *Known CI debt*. The repo agreed with
    `docs/handoff-session-105.md` and `docs/handoff-ci-line-4.md`.
- **The terminal** was unelevated: `whoami /groups` from PowerShell gave the medium mandatory
  level, `S-1-16-8192`.
- **Landed on `main`:** `0192715` (PR #203), #21's sweep; this close's commit.
- **The CI line** landed, each reported ALL GREEN to this session: `cc83ca3` (SPEC-027's
  Amendment 2026-12-05), `c69af78` (#113's workflows pinned by commit), `df3fdeb` (SPEC-024's
  Amendment 2026-12-05 and SPEC-027's Amendment 2026-12-05 (second), the bundle job in shards) and
  `617bf30` (PR #202, the shards). This close lands after them.
- **On owner review,** each with no pull request, its commits marked `NOT YET RATIFIED`:
  - `docs/spec-028-sealed-secrets` at `1ed98a0` (#125);
  - `docs/spec-024-release-checks` at `9a135f1` (#162);
  - `docs/spec-029-third-party-notices` at `cc973a9` (#130), stacked on the #162 branch.
- **Worktrees:** `C:/Users/manul/cg-s106-docs`, this session's for the owner-review branches, kept
  for the next session's landing (clean, on `docs/spec-029-third-party-notices`); every reviewer's
  worktree removed by the Agent tool, or by hand after its reparse points were checked (none).
- **Catalogs on `main`:** 22 ADRs / 26 SPECs, unchanged. SPEC-028 and SPEC-029 are `Proposed` on
  their branches.

## What landed

### #21's sweep, `0192715` (PR #203)

- **The api's `NotImplementedError`** (`services/api/src/errors.ts`) and its 501 mapping in
  `services/api/src/app.ts` are removed: no route throws it since the read slice and the auth core
  landed.
- **The tests' red-phase comments**, in 28 files of `services/ingest/test`, `services/api/test` and
  `dashboard/test`: each header or trailing comment that described the harness-first red phase (a
  stub, a 501, "RED: X. GREEN: Y.") states what the test asserts. No test code, assertion or name
  changed: every changed line of a test file is a comment, or an assertion that lost its trailing
  comment.
- **Left:** ingest's `NotImplementedError` (`services/ingest/src/detect/errors.ts`), which the debt
  names. A change under `services/ingest/src/detect/` needs the elevated gate (CLAUDE.md,
  *Developer-local SPEC-006 marquee validation* §6), and a dead-code removal does not qualify for
  reuse of an earlier gate (*Elevated gate evidence validity*). It goes with the next change to the
  detection path. The SPEC-005 marquees' headers, which still describe their red phase, likewise.

## The contracts on owner review

Each is on its own branch, with no pull request, every commit marked `NOT YET RATIFIED`; Manuel reads
each on GitHub (`compare/main...<branch>`). None lands before his explicit "sí", and no code of
theirs is written before it.

### #125: SPEC-028, the secrets sealed in the services (`docs/spec-028-sealed-secrets`, `1ed98a0`)

- **SPEC-028:**
  - The CA's key (ingest), the forensic key and the TOTP secrets (api) are sealed in the services'
    processes, with AES-256-GCM.
  - Each key is derived by scrypt (N 32768, r 8, p 1, 64 MiB bound) from the passphrase it
    protects, salted with a fixed context per class. The variables and their values do not change:
    no change to the deployment contract.
  - The sealed value is `0x01 ‖ nonce ‖ ciphertext ‖ tag`. A TOTP secret is bound to its user by
    the additional authenticated data, so the invitation's SQL copy of the pending secret stays
    valid. A known-answer vector is in the SPEC.
  - The values pgcrypto wrote are read in the process, never decrypted in Postgres once more, and
    converted at the start. In the profile measured on the bundle's Postgres 16.15 / pgcrypto 1.3,
    400 values had S2K coded counts 96 to 127, and seven other options wrote other shapes.
  - Each runtime role gets `UPDATE (private_key)` on its key's table. An owner's trigger allows only
    `0xc3`→`0x01` with every other column unchanged.
  - The key check at load refuses a key that is not its stored public half's. The constant work is
    an opening in the process. A TOTP secret that does not open is a wrong code.
  - The threat model's entries (R10 closed, §8, R3, what an attacker on Postgres's side keeps) land
    verbatim with the implementation.
- **Amended:**
  - ADR-0022 (§5 gains the rule) and ADR-0016 (§5 and §Compliance), both on Manuel's list;
  - SPEC-004, SPEC-008, SPEC-012, SPEC-023 and SPEC-026 by scope.

### #162: SPEC-024's Amendment 2026-12-05, the release's checks beyond point 2 (`docs/spec-024-release-checks`, `9a135f1`)

- One string table per version resource.
- No `MsiEmbeddedUI` or `MsiEmbeddedChainer` table.
- One attached container, every package payload embedded in it, none with a `DownloadUrl`, each
  compared by its bytes.
- The `UX` closed to its six payloads, with `wixstdba.exe` and `logo.png` compared with the pinned
  `WixToolset.BootstrapperApplications.wixext`'s embedded library and the theme compared with the
  repository's.
- The engine's sections but `.wixburn` and `.rsrc`, and its headers as far as `.rsrc`, compared with
  the pinned `wix` package's x64 `burn.exe`.
- The pinned packages read from the folder the build's scrubbed restores used.
- Each fact read on Session 105's local release build of `cb77d3b`. Packaging is on Manuel's list,
  as the Amendment 2026-11-14 says of its points.
- **Its title on landing:** the CI line lands two SPEC-024 amendments of 2026-12-05 first, so this
  one titles itself "(third)" when it lands after them (agreed with the CI line).

### #130: SPEC-029, third-party notices and corresponding source (`docs/spec-029-third-party-notices`, `cc973a9`)

Stacked on the #162 branch.

- **A notices file for the Windows binaries:** CyberGuard's own licence, the 207 runtime crates'
  texts, the Rust standard library's, the static C runtime, and WiX's section. It is installed by
  the MSI beside the agent, carried by the setup inside its MSI and named on its first page, and
  published as `cyberguard-agent-X.Y.Z-x64-third-party-notices.txt`.
- **MS-RL's five readings,** each the most demanding way:
  - the OSMF EULA's text;
  - the engine's original version fields;
  - the setup, as a file, under MS-RL, with the source archive gaining `cyberguard-X.Y.Z/`, the
    tag's tree written from git's objects and checked by tree ID (Manuel's "Fuente completo").
- **The images:**
  - the proxy's notices generated with Caddy's Go modules' texts and Go's standard library;
  - Next's vendored packages, three through a reviewed table;
  - every OS package named.
  - The packages under GPL, LGPL or MPL that the runtime does not use are removed from every layer
    (a final stage `FROM scratch` copying a pruned root filesystem), and the source of the rest,
    by origin, is published as `cyberguard-image-sources-X.Y.Z.tar`. It is made before the images
    are built, and each image is checked against it before it is attested (Manuel's "Quitar +
    fuentes").
- **Amended by scope:** SPEC-023 and SPEC-024.

## Decisions

### Manuel's

- **2026-12-05, the session's work order** (his prompt): the start protocol; roadmap step 6 in the
  order #125 (contract on owner review, no code before ratification), #162 (amendment first), #130
  (contract for his "sí" if packaging changes), then, time allowing, #42, the sizing note, the
  sweeps. Not this session's: #113 and #181 (the CI line), Authenticode, the agent's SBOM, the
  licence and the penetration test.
- **2026-12-05, #130's two questions,** each asked with the options and a recommendation:
  - MS-RL's "source code to that file" for the setup: "Fuente completo (Recomendado)".
  - The base images' GPL packages: "Quitar + fuentes (Recomendado)".

### Anticipated (Claude Code)

- **SPEC-028's design** (its Decision record, 10 entries), among them:
  - AES-256-GCM from Node's `crypto`, not a sealing library with a native build;
  - scrypt with a fixed context salt, not HKDF or a stored salt;
  - the same variables;
  - the legacy values read in the process, not decrypted in Postgres a last time, which would let
    a value in pgcrypto's format written on Postgres's side make a service send its passphrase;
  - the conversion as the runtime role, under a one-way owner trigger, not in the migration
    one-shots, which would then hold the passphrases.
- **SPEC-028 is a new SPEC**, with short amendments by scope in the five SPECs it changes, rather
  than one amendment of SPEC-023.
- **#162 goes to owner review** although its checks only refuse: the Amendment 2026-11-14 says each
  of its packaging points is on Manuel's list, and a doubt about the list is his.
- **#162's engine check:** the measured layout, `.wixburn` and `.rsrc` excepted; headers as far as
  `.rsrc`, so that larger setup resources move `.reloc` without a failure; Authenticode's change
  named in advance.
- **#130's questions asked before the contract,** since each answer shaped it.
- **SPEC-029:**
  - the notices named on the setup's first page and carried inside its MSI, not a seventh `UX`
    payload behind a link, which would reopen #162's closed `UX`;
  - the image sources made from the pinned bases before the build, not from an OCI layout pushed
    later, which would need a new tool;
  - the stores' images out of scope, CyberGuard not publishing them.
- **#21:** the api's twin class and every red-phase comment swept, ingest's class left for the next
  detection change and its elevated gate; the comment rewrite delegated to a subagent in its own
  worktree, its diff checked to be comments only.

### Reactive corrections

- **SPEC-028**, from its reviews:
  - the constant-work tests count openings, not queries;
  - the tests' seeds seal;
  - scrypt's memory bound;
  - a stricter trigger with a fixed `search_path`;
  - the pending secret opened at completion alone;
  - a deleted key row makes a new key, not a stopped start;
  - SPEC-008's items 11 and 12 cited for their property, not for a decrypt;
  - R3's sentence rewritten whole;
  - the triggers created in every database.
- **#162**, from its reviews:
  - "package payloads", not every payload;
  - the size rule for compared sections only;
  - the pinned packages read from the default folder, since the build scrubs `NUGET_PACKAGES`;
  - the residuals named.
- **SPEC-029**, from its reviews:
  - the file's pinned inputs;
  - the tree written blob by blob;
  - the assets' counts, six Windows assets and eight or nine payload assets;
  - `apk del` leaves the packages in lower layers, so the removal is from every layer;
  - sources by origin;
  - `libidn2` and `libunistring` have no permissive alternative, and `curl` is why they are there;
  - Next's three vendored packages with no licence;
  - `ca-certificates-bundle` alone in the Node images;
  - deploy_ac_001 with `scratch`.
- **Process:**
  - the sweep's branch was first created in the main directory while the subagent tried to create
    it in its worktree, then deleted;
  - a conflict on rebasing SPEC-029 onto the #162 branch, both inserting before SPEC-024's
    *References*, was resolved keeping both;
  - a scratch edit script failed on a phrase that lived in the README, wrote nothing, and was
    corrected.

## The reviews (CLAUDE.md compensating control 5)

The reviewers ran on Sonnet, with fresh context and the fixed prompts verbatim.

### SPEC-028 and its amendments (text)

Claude Code's own pass:

- Each claim made in more than one place agrees: the grants and the trigger in SPEC-028 §6,
  ADR-0022's amendment and SPEC-023's; the constant work in SPEC-028 §4 and SPEC-008's amendment.
- Each `path:line` cited was read.
- The known-answer vector was computed with Node's `crypto` and checked again by every round.

- **Round 1 (`b7ab04b`):** list A, two, both fixed in `ef78d94`:
  - the constant-work tests count decrypt queries;
  - the tests' seeds write with pgcrypto.
  - List B fixed: scrypt's memory bound, the trigger's wording and `search_path`, the pending
    secret opened lazily, the S2K wording.
- **Round 2 (`ef78d94`):** list A, two, both fixed in `fc30ba0`:
  - a deleted key row makes a new key, it does not stop the start;
  - SPEC-008's items 11 and 12 do not name the decrypt.
  - List B fixed: the refusal after Argon2, the legacy seeds by `INSERT`, the migrations' comments,
    the operations documents, deploy_ac_004 for `cg_api`, R3's sentence whole.
- **Round 3 (`fc30ba0`):** list A empty. List B fixed in `1081eb3`:
  - §1's exception for an unconvertible TOTP secret;
  - the trigger's other columns;
  - the constant work's value and its additional data;
  - the seeding before the logging;
  - the development stack's comments;
  - SPEC-004's rotation.
- **Final round (`1081eb3`):** list A empty. List B fixed in `1ed98a0`:
  - the triggers created in every database;
  - sealed_ac_008 a plain search;
  - the ADR amendments' status lines.
  - Left: "Manuel asked for the migration" rests on his prompt of this session, which the debt's row
    also records.

### #162, SPEC-024's Amendment 2026-12-05 (text)

Claude Code's own pass read each fact again on Session 105's build:

- the sections and headers by a script;
- the `UX`, the manifest and the extension's library with the pinned `wix`;
- the string tables and the MSI's tables with the release script's own readers.

- **Round 1 (`fd7411d`):** list A, two, fixed in `e4de3a3`:
  - "every payload" against the `UX`'s;
  - the size rule for `.rsrc`.
- **Round 2 (`e4de3a3`):** list A empty. List B fixed in `41e18bd`:
  - the headers, measured;
  - the residuals;
  - where the packages are read;
  - the tests of each check.
- **Round 3 (`41e18bd`):** list A, one, fixed in `2a6fe57`: the build scrubs `NUGET_PACKAGES`, so the
  checks read the default folder.
- **Round 4 (`2a6fe57`):** list A empty. List B fixed in `9a135f1`:
  - the headers as far as `.rsrc`;
  - the six payloads named;
  - Authenticode foreseen;
  - the matrix's count.
- **Final round (`9a135f1`):** list A empty. Recorded:
  - the section order of point 5, read on the build: `.wixburn` comes before `.rsrc`, its header
    identical;
  - "the checks ignore `NUGET_PACKAGES`", which is about the new checks.

### SPEC-029 and its amendments (text)

Six rounds. The list A entries, each fixed:

- **Round 1:** the file's inputs; the CyberGuard tree's tree ID; the `UX`'s count; the assets' counts
  and attestation.
- **Round 2:** the Windows asset count; Next's three packages with no licence; the removal from every
  layer (`apk del` leaves the base's layers); the licences of `libidn2` and `libunistring`; the
  sources by origin.
- **Round 3:** a stale "six become seven"; the base image named by the notices, not a label;
  deploy_ac_019 with a final stage from `scratch`.
- **Round 4:** `ca-certificates-bundle` alone in the Node images.
- **Round 5:** the SPEC-023 sentence on when the asset is made; Next's vendored packages at any
  depth.
- **Round 6 (`863940c`):** Caddy's module and its build stub; Next's nested manifest
  (`@babel/runtime/helpers/esm`) and BSD-3-Clause's text (`@hapi/accept`); fixed in `cc973a9`.
- **Round 7 (`cc973a9`):** list A empty. List B, for the implementation:
  - which job attests the image-sources asset;
  - the Dockerfiles' `RUN` steps moving to the pruning stage;
  - `images.test.mjs`'s reading of the last stage;
  - the `Modify` page, which a repair or removal shows instead of `Install`;
  - the `File` table's short|long names;
  - a licence file that is not UTF-8;
  - the archive's third top-level directory;
  - whether `libcap` itself survives;
  - npm and yarn in the Node images;
  - "(#162)" beside SPEC-029's citation of the amendment of the same date;
  - the sizes, unmeasured.
  - Left as reviewed, for Manuel's reading.

### #21's sweep (`0192715`, code)

Contract: debt #21's entries (`docs/handoff-session-30.md:118`, `docs/handoff-session-31.md:143`).

Claude Code's matrix:

| Criterion | Evidence | Verdict |
|---|---|---|
| `NotImplementedError` is dead code | the api's removed, typecheck 0, api 707/707; ingest's left (the detection path) | weak: ingest's half deferred |
| The `detect_ac_*` headers describe the red phase | the diff, comments only; `git grep` of the red-phase patterns empty | covered |
| No behaviour change | the api's handler mapped a class nothing throws; the suites pass | covered |

The reviewer (the fixed code prompt, `c69af78..0192715`):

- **Ingest's class still there, "contradicted":** deliberate, as above; the register narrows #21.
- **The register untouched:** the close's.
- **The api's class and the wider sweep, not asked:** the same debt's dead code and red-phase
  comments, behaviour preserved.
- No change to authentication, authorization, cryptography, privileges or collected data.

## Gates and CI

- **Gate 1, #21's sweep, on `0192715`** (tree `2cc78bf`), ts-ci's local mirror
  (`C:\tmp\s106-gate1.log`):
  - ingest: typecheck 0, lint 0, build 0, the entrypoint check 0; `pnpm test` "Test Files 4 failed |
    97 passed | 1 skipped (102)", "Tests 4 failed | 569 passed | 3 skipped (576)". The four failures
    are the unelevated capture marquees (`auth-ac-013`, `detect-ac-001`, `net-ac-010`,
    `spec-005`), CLAUDE.md's expected unelevated result.
  - api: typecheck 0, lint 0, build 0, the entrypoint check 0; "Test Files 72 passed (72)", "Tests
    707 passed (707)".
  - dashboard: build 0, typecheck 0, lint 0; "Test Files 26 passed (26)", "Tests 668 passed (668)".
- **The contracts:** `markdownlint-cli2` 0 issues on every changed document at each commit; `git diff
  --check` clean.
- **No elevated gate:** no change touched the capture or detection path; ingest's class was left for
  that reason.
- **CI,** by SPEC-027's tool from `main` (blob `f8cd4e1`; `MSYS_NO_PATHCONV=1` for its `git show`);
  the ledger is `C:\tmp\s106-ci-ledger.md`. The owner-review branches were pushed with no pull
  request open, so no workflow ran on them.

```text
SHA 9fa3509 (push; start; before c8c3181)
  markdown-lint → PASS            run 47461110311
Verdict: ALL GREEN
SHA 0192715 (pull_request PR #203; merge 79ec749 on c69af78; tree 2cc78bf; verifier f8cd4e1)
  deploy-ci → PASS 47466316178; ts-ci → PASS 47466316162; the rest NOT_APPLICABLE
Verdict: ALL GREEN
SHA 0192715 (push; before c69af78; tree 2cc78bf)
  ts-ci → PASS 47467280061; the rest NOT_APPLICABLE
Verdict: ALL GREEN
```

## Test baselines

- `services/ingest`, unelevated: 576 tests, 569 passed, 4 failed (the capture marquees), 3 skipped.
- `services/api` 707 and `dashboard` 668, all passed.
- `cargo test --all` and the deploy and Windows-package tests: not run, no change under their
  paths; Session 105's stand.

## Debts

- **Narrowed: #21**, by `0192715`. The tests' red-phase comments and the api's dead class are swept.
  Ingest's `NotImplementedError` and the SPEC-005 marquees' headers wait for the next change under
  `services/ingest/src/detect/`, which runs the elevated gate.
- **Contracts on owner review:** #125 (SPEC-028), #162 (SPEC-024's Amendment 2026-12-05), #130
  (SPEC-029). Their destinations are unchanged, their contracts written.
- **#113:** met by the CI line's `c69af78`; its record moves the row to *Closed*, after which 48
  stay open.
- **Opened:** none.
- **Open at close: 49.**

## Waiting on Manuel

- **His "sí", each read on GitHub:**
  - SPEC-028 with ADR-0022's and ADR-0016's amendments:
    `https://github.com/AlmanInDaHouse/CyberGuard_Enterprise/compare/main...docs/spec-028-sealed-secrets`;
  - SPEC-024's Amendment 2026-12-05:
    `https://github.com/AlmanInDaHouse/CyberGuard_Enterprise/compare/main...docs/spec-024-release-checks`;
  - SPEC-029, read against the branch it is stacked on:
    `https://github.com/AlmanInDaHouse/CyberGuard_Enterprise/compare/docs/spec-024-release-checks...docs/spec-029-third-party-notices`.
- Unchanged: the Authenticode purchase, the commercial licence, a penetration test, the isolated
  machine (M3), the agent's SBOM, and the lawyer's reading before the first sale.

## How Session 107 resumes

1. **Start.**
   - Run the start protocol.
   - `main` is this close's commit, or the CI line's later one: after it, the CI line lands its SCM
     pair, SPEC-024's Amendment 2026-12-05 (second) and rust-ci's shards.
   - Read its latest record.
2. **For each contract Manuel has ratified:**
   - Rebase its branch onto `main`. #162's amendment retitles itself "(third)" after the CI line's
     two, and SPEC-029's branch follows it.
   - Remake the commits on the approved tree with the marker stripped, as the CI line did for R1.
     Put his words in each status line and in the ADR amendments.
   - Land the docs straight to `main`, one commit per push, after messaging the CI line.
3. **Then the code, contract before code:**
   - #125 first, by a branch and a pull request, each criterion's test seen failing first, with
     ts-ci's gate for both services; its threat-model entries land with it, verbatim.
   - #162's checks next, under the *Windows package* bullet's gate and the release's build.
   - #130's after them, with deploy-ci's image tests and the release's dry run.
4. **A contract not ratified:** Manuel's comments start a new round on its branch.
5. **Time allowing:** #42 (measure first, which needs Manuel's elevated run on a co-located host),
   the sizing note of #25, #35 and #61, and the sweeps (#39).
6. **Message the CI line before any push to `main`.**
