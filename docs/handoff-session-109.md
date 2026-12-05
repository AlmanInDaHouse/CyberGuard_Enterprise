# Handoff — Session 109

Session 109, 2026-12-05, implemented the images' half of #130, SPEC-029 §3 and §4. It first landed
SPEC-029's Amendment 2026-12-05 (`0a7a2da`), which records the readings the implementation needed;
two of them are Manuel's choices of the day. Then three changes landed, each through its own pull
request:

- the dashboard's notices name each package Next vendors (`c4c1203`, PR #210, notices_ac_006);
- each image copies a pruned root into an image of its own, and its notices name its
  operating-system packages (`a60d711`, PR #211, notices_ac_007);
- the image-sources asset is made before the images, and each image is checked against it
  (`597d15c`, PR #212, notices_ac_007's last clause and notices_ac_008).

Debt #130 closes with them. No tag was pushed, and the release freeze stays.

The CI line did not push to `main`. It was messaged before each push and answered each time that
it was not pushing. It added notes on ci-tools' hygiene checks and on the verdict tool's YAML
reader.

## Start and resulting state

- **Start:** `main` = `origin/main` = `32875b8`, Session 108's close. The tree was clean, with no
  stash.
  - The branches: `main` alone, and the CI line's worktree `C:/Users/manul/cg-ci-land`, detached at
    `a0214a5`, named by `docs/handoff-ci-line-5.md`. No pull request was open.
  - The tip's CI, by SPEC-027's tool from `main` (blob `f8cd4e1`; `push --sha 32875b8 --before
    4559071`): `markdown-lint → PASS` (run 47493014046), the rest NOT_APPLICABLE, `Verdict: ALL
    GREEN`.
  - Counts: 22 ADRs / 28 SPECs, 46 open debts, no *Known CI debt*. The repo agreed with
    `docs/handoff-session-108.md`.
- **The terminal** was unelevated: `whoami /groups` from PowerShell gave the medium mandatory
  level, `S-1-16-8192`.
- **Disk:** `C:` had 34 GB free at the start and 39 GB later.
- **Landed on `main`,** one commit per push, each by fast-forward, CI ALL GREEN on each:
  - `0a7a2da`, docs only, straight to `main`: SPEC-029's Amendment 2026-12-05;
  - `c4c1203` (PR #210): change (a);
  - `a60d711` (PR #211): change (b);
  - `597d15c` (PR #212): change (c);
  - this close's commit.
- **Branches:** `main` alone. The branches of PRs #210, #211 and #212 are deleted, local and on
  origin. The session's worktrees (`cg-s109-docs`, `cg-s109-c`) and the reviewers' are removed. The
  CI line keeps its worktree `cg-ci-land`, detached at `a0214a5`.
- **Catalogs:** 22 ADRs / 28 SPECs, unchanged; SPEC-029's row names its amendment.

## What landed

### SPEC-029's Amendment 2026-12-05, the images' half's readings (`0a7a2da`)

- **Points 1 and 2, Manuel's choices** (packaging, his list), each given with the options and a
  recommendation in chat:
  - §4, what the process does not use: the tools and the libraries nothing remaining needs go; the
    data packages stay (`alpine-baselayout` and its data, `alpine-release` and `alpine-keys`, which
    identify the system to scanners, `ca-certificates-bundle`, `mailcap`). Measured: the Node images
    keep 10 of 19 packages, the proxy 9 of 32;
  - npm, npx, Yarn and Corepack leave the Node images.
- **Points 3 to 5, Claude Code's,** each the most demanding way under Manuel's posture:
  - the vendored-package table bound to `next`'s version;
  - a vendored font named by its name table;
  - a symbolic link refused;
  - the licence files read as UTF-8;
  - the form of the MPL sources the notices name.
- **Effect:** notices_ac_007 covers npm, Yarn and Corepack's files. SPEC-023's base-software list
  (`SPEC-023-production-deployment.md:473`) reads, for the Node images, Node.js and the operating
  system's packages.

### (a) The dashboard's vendored packages (`c4c1203`, PR #210, notices_ac_006)

- `third-party-notices.mjs --vendored <table>` names each directory under the image's `next`'s
  `dist/compiled`, read where `--sources` says `next`'s files are:
  - each directory whose `package.json` names a package, or that holds a licence file and no
    `package.json`;
  - each with its name, version, declared licence and licence files' texts, or its licence's
    standard text;
  - a directory whose `package.json` names no package and no licence is part of its nearest
    ancestor.
- The reviewed table, `.github/scripts/vendored-licences.json`, is bound to `next` 15.5.28. It holds:
  - `babel-packages`, `constants-browserify` and `querystring-es3`, with their upstream, licence and
    copyright, read from Next.js's `package.json` and `taskfile.js` at v15.5.28 and the npm registry;
  - the sources of the two MPL directories, `@vercel/og` 0.7.2 and its `satori` (0.15.2), npm's
    tarballs with their integrity;
  - the font `@vercel/og/noto-sans-v27-latin-regular.ttf`, whose name table must state the licence
    URL `http://scripts.sil.org/OFL` and no description. The notices give its copyright line from
    the font ("Copyright 2015-2021 Google LLC. All Rights Reserved.") and OFL-1.1's text.
- Any other case fails the build, as do a stale table entry and a table of another `next`.
- `next`'s own entry leaves out `dist/compiled`, whose files its vendored entries give.
- MPL's scope:
  - a Node package under MPL names its npm package;
  - a Go module under MPL names its Go module proxy archive (none today);
  - MPL is detected by the declared licence or by a licence file's text anywhere in the file.
- Every licence file is read as UTF-8; a file that is not fails the build.
- `licence-texts/` gains Apache-2.0, BSD-3-Clause, CC0-1.0 and OFL-1.1 from SPDX's
  `license-list-data` v3.29.0, recorded in its README.
- Measured: Next 15.5.28's `dist/compiled` gives 145 entries (144 with a `package.json`, the 145th
  `@vercel/og/satori`).

### (b) The pruned roots and the operating-system packages (`a60d711`, PR #211, notices_ac_007)

- **Each Dockerfile's `root` stage** is its pinned base:
  - apk's world is set to the packages it keeps, then the rest are removed;
  - in the Node images, npm, npx, Yarn and Corepack are removed too;
  - the build fails unless exactly the kept packages remain.
- **The final stage** is `FROM scratch` with that root copied. It restates the environment, working
  directory, entry point and command, and holds no `RUN`: the proxy's `setcap -r` and `chown` and
  ingest's directories move to the root stage.
- **`os-packages.mjs`** appends to each image's notices the packages its root's database records:
  - each with its version, origin and licence;
  - for each under GPL, LGPL or MPL, the image-sources asset's name.
- **The proxy** renders the section in a build stage, `FROM` the pinned Node base, after its
  committed notices. `proxy-notices.mjs` finds the base image through the stage the final one
  copies.
- **The tests:**
  - the kept packages exact, and each named in the notices;
  - no layer shared with the base;
  - no layer holding a removed package's file, or npm, Yarn or Corepack;
  - every kept package's file present, the layers read from `docker save` by a tar reader in
    `deploy/docker/test/lib.mjs`;
  - Caddy's file capability read from the layers, since the image holds no `getcap`;
  - the Node images' entry point and `NODE_VERSION`.

### (c) The image-sources asset (`597d15c`, PR #212, notices_ac_007's last clause, notices_ac_008)

- **`image-sources.mjs make`:**
  - It builds each Dockerfile's root stage (`docker build --target root --output type=tar`) before
    any image, and reads its package database and Alpine release.
  - For each package under GPL, LGPL or MPL it finds, on the image's Alpine branch of `aports`, the
    commit that brought its version and release: the oldest of the newest run of commits whose
    `APKBUILD` gives them.
  - It takes the origin's directory at that commit from GitLab's API.
  - It fetches each upstream file the `APKBUILD` names, from its URL or else Alpine's distfiles.
    Each file, local or fetched, is checked against its `sha512sums` entry. A read that names no
    source, or leaves out an entry `sha512sums` names, fails.
  - The `APKBUILD` is read by the pinned Node base's shell, with abuild's build variables, in a
    container with no network, no capability, a read-only filesystem, uid 65534 and globbing off.
- **The asset** is `cyberguard-image-sources-X.Y.Z.tar`, a deterministic tar. Its `SOURCES` names
  each origin, its commit, the packages that need it and each file's SHA-512. Measured for
  0.0.0-ci: seven origins, 107.8 MB, gcc's source 101 MB of it:
  - 3.23: `alpine-baselayout` 3.7.2-r0, `busybox` 1.37.0-r30, `ca-certificates` 20261020-r0;
  - 3.24: the same three at 3.7.2-r1, 1.37.0-r31 and 20261020-r0, and `gcc` 15.2.0-r5.
- **`release-images.mjs --sources`** runs `image-sources.mjs check` on each image after its build,
  before any attestation. The image is read from its OCI layout, or pulled by digest, created and
  copied from without being started. A package that asks for its source outside the asset stops
  the builds.
- **`release.yml`:**
  - the images job makes the asset first, checks each image, then attests and keeps the asset;
  - the release publishes nine payload assets, the asset in `SHA256SUMS` and in the notes.
- **`deploy-ci`'s dry run** makes the asset and checks each image against it.
- **The tests:**
  - `release.test.mjs` lists the asset against the four images' databases and reads each
    `APKBUILD`'s `sha512sums` in the asset, apart from `SOURCES`;
  - `release-workflow.test.mjs` checks nine payload assets and the images job's order;
  - `image-sources.test.mjs` covers the readers, the commit search, the fetch and its refusals, and
    the asset and its check;
  - `images.test.mjs` covers the sandbox and the reading of an image that is never started.
- **Documents:** `install.md` and the workflows' README name the asset.

## Decisions

### Manuel's

- **2026-12-05, the session's work order** (his prompt):
  - the start protocol;
  - #130's images' half, SPEC-029 §3 and §4, in three changes: (a) Next's vendored packages and the
    `@vercel/og` font, (b) the pruned roots `FROM scratch` and the system packages, (c) the
    image-sources asset, walking aports' history;
  - time allowing, #42, the sizing note of #25, #35 and #61, the sweeps (#39), and #21 with the
    next detection change.
  - Not this session's: #181, Authenticode, the Windows assets' SBOM, the licence and the
    penetration test.
- **2026-12-05, two packaging choices,** in chat, to questions that gave the options and Claude
  Code's recommendation:
  - npm, npx, Yarn and Corepack in the Node images: "Quitarlos (Recomendado)";
  - §4's reading of what the process does not use: "Mantener los de datos (Recomendado)".

### Anticipated (Claude Code)

- **The amendment before the code,** for the readings §3 and §4 left (round 7's list B of
  `docs/handoff-session-106.md`). Discarded: the readings recorded in the handoff alone, which the
  reviewers could not check the code against.
- **(a) The reviewed table bound to `next`'s version.** Discarded: per-entry bindings, which a
  vendored directory with no version cannot carry.
- **(a) The font's licence read from its name table,** with OFL-1.1's text and the font's own
  copyright line. Discarded: the font named only under `@vercel/og`'s MPL-2.0 `LICENSE`.
- **(a) `resvg.wasm` and `yoga.wasm`,** which `@vercel/og` ships, given as code of their package,
  under its licence: they carry no licence metadata. Recorded for the lawyer's reading.
- **(a) `licence-texts/` from SPDX's `license-list-data`,** pinned by its tag's commit, the
  template's copyright line removed from BSD-3-Clause's.
- **(b) apk's world set to the kept list before `apk del`,** and the build failing unless exactly
  those packages remain. Discarded: `apk del` alone, which purged `ca-certificates-bundle` as an
  orphan once `apk-tools` was gone (measured in a probe container).
- **(b) The operating-system section from the root stage's database,** which the final stage
  copies whole and holds no `RUN` to change. Discarded: a stage built from the final image, which
  lacks the build's licence files for the dashboard.
- **(b) The proxy's notices: the committed file, then the section, rendered in a stage `FROM` the
  pinned Node base.** Discarded: a committed file naming the system packages, which nothing would
  bind to the built root.
- **(b) The proxy exposes 8443 and 8080 alone;** the base's 80, 443 and 2019 are not restated. No
  base declares a `VOLUME`.
- **(c) The root stages built before the images** to read what each image will hold. Discarded:
  parsing each Dockerfile's removal list.
- **(c) The commit that brought the version,** the oldest of the newest run. Discarded: the newest
  commit with that version, which can postdate the build.
- **(c) The `APKBUILD` read in a sandboxed container.** Discarded: parsing the shell in JavaScript,
  and running it on the runner, which holds `packages: write` and `attestations: write`.
- **(c) Alpine's distfiles after the `APKBUILD`'s URL,** each file bound by its SHA-512.
- **(c) `release-images.mjs` runs the check as a subprocess** of `image-sources.mjs check`.
- **(c) The asset attested in the images job,** which makes it (round 7's list B: which job).

### Reactive corrections

- **(a)**
  - A test passed `render` the texts without BSD-3-Clause and OFL-1.1.
  - The review's fixes:
    - the licence-file pattern aligned in the tests;
    - MPL detected anywhere in the text, the anchored detection seen failing first;
    - `.eot` among the fonts;
    - the image test reads each entry's texts, sources and standard-text lines.
  - On this host the release dry run's bundle modes test fails, since NTFS loses git's modes
    (`redis/entrypoint.sh` read as 0755). GNU tar also reads `C:\` as a remote host, so
    `release.test.mjs` runs through a relative path. Both are host limits; deploy-ci's dry run is
    the authority.
- **The amendment's three rounds:**
  - round 1: SPEC-023:473's base-software list, and notices_ac_007's reach;
  - round 2: who authors points 3 to 5;
  - round 3: a clause on §3's naming.
- **(b)**
  - A variable name clashed in the proxy's notices test.
  - The unit test's filter caught the section's header.
  - `proxy-notices.mjs` read `scratch` as the base; deploy's test was red.
  - The empty layer's digest, `5f70bf18…`, which a `WORKDIR` over an existing directory leaves,
    counted as shared with the base.
  - The review's fixes: every kept package's file present, and `NODE_VERSION` checked.
- **(c)**
  - GitLab answered Node's `fetch` with 406, so the fetch uses `node:https`.
  - The aports directories hold symbolic links (`alpine-baselayout`).
  - `apkbuildVersion` takes literals only.
  - The import cycle with `release-images.mjs` deadlocked `make` (exit 13, an unsettled top-level
    await), found by the gate; the check became a subprocess.
  - The review's fixes:
    - the empty or partial read of an `APKBUILD` fails, seen failing first against the code
      before;
    - the workflow order is tested;
    - the dry run's test reads `sha512sums` apart from `SOURCES`;
    - a shadowed variable in that test;
    - `set -f`;
    - `imageEntries` tested on a built image.
  - **PR #212's first deploy-ci run was red** (run 47518146966, the dry run's "Make the image
    sources": "3.23-stable/alpine-baselayout-3.7.2-r0: its APKBUILD names no source").
    - The cause: `mkdtemp` makes the sandbox's directory 0700. On Linux the container's uid 65534
      cannot enter it, so `cd /aports` failed and the read came back empty. Docker Desktop on
      Windows does not apply those modes to a bind mount, so the local gate passed.
    - The empty-read check the review added stopped it, where the asset would otherwise have lacked
      the upstream files.
    - The cause was reproduced on a Linux volume: mode 700 gave "can't cd … Permission denied" and
      no source; mode 755 gave the sources.
    - Fixed in `597d15c`: the directory 0755, the file 0644, `cd /aports || exit 3`, and a failed
      container named as an unreadable `APKBUILD`.
- **Process:**
  - Four times against the session's discipline: three `node -e` edits with escaped quotes (the
    catalog row, an import, a count in a scratch file of this handoff), and a heredoc holding a
    backslash (a test). Each file was checked afterwards by the tests and the lint.
  - One push named a mistyped full SHA and failed, with no effect.

## The reviews (CLAUDE.md compensating control 5)

All reviewers ran on Sonnet with the fixed prompts. The code reviewers ran in isolated worktrees,
which the Agent tool removed with their branches. The text reviewer read the docs worktree; in
round 3 it moved and restored its `HEAD`, found clean on `main` at `35340c7` with its reflog read.

### SPEC-029's amendment (text)

- **Round 1** (list A, fixed): SPEC-023:473's list; notices_ac_007's extension to npm, Yarn and
  Corepack.
- **Round 2:** one conditional list A item (who authors points 3 to 5), answered in the text.
- **Round 3:** list A, one clause ("each of which §3 names"), fixed.
- **List B, recorded:**
  - §3's "today" sentences are records, read with the amendment;
  - the scanner claim is unverifiable in the repo;
  - MPL's wide detection errs on the demanding side.

### (a) (code)

Claude Code's own pass (lines at `c4c1203`):

| Criterion | Tests | Verdict |
|---|---|---|
| notices_ac_006: every vendored package, at any depth, scoped, licence-only directories, with texts or the standard text | `images.test.mjs` (notices_ac_006, its own walk of the installed `next`); `notices.test.mjs` (the fixture's nine kinds; the installed `next` with the committed table) | covered |
| §3: a part of its nearest ancestor; the reviewed table; one in none fails | `notices.test.mjs` (fixture; twelve refused cases) | covered |
| §3: BSD-3-Clause with the copyright its `package.json` states, or none | `notices.test.mjs` (`@s/accept`) | covered |
| §3: a font under a licence of its own | `notices.test.mjs`; `images.test.mjs` (the font's licence line) | covered |
| §3, MPL's scope: Node, vendored and Go sources | `notices.test.mjs`; `proxy-notices.test.mjs`; `images.test.mjs` (the dashboard's two MPL sources) | covered |
| Amendment points 3 to 5 | `notices.test.mjs` (UTF-8, link, table version, stale entries) | covered |

The reviewer (`32875b8..b7b384d`) found nothing contradicted. Dispositions:

- Its weak points were fixed before the push: the test patterns, MPL anchored, `.eot`, and the
  image test's standard texts, sources and font lines.
- **The table bound to the version, a link refused, UTF-8 failing:** do not block. They are in the
  amendment.
- **The image test reads the workspace's `next`:** does not block. The lockfile pins it with its
  integrity, and the versions are compared.

### (b) (code)

Claude Code's own pass (lines at `a60d711`):

| Criterion | Tests | Verdict |
|---|---|---|
| notices_ac_007: no layer holds a removed package's file, nor npm, Yarn or Corepack | `images.test.mjs` (layers from `docker save`; no base layer; kept files present) | covered |
| notices_ac_007: the process and health check run | dashboard and proxy healthy (`images.test.mjs`); ingest and api's `node` entry point; their processes healthy in deploy-ci's stack tests | covered, ingest and api's health in CI |
| notices_ac_007: the notices name each package with version, origin, licence and the asset | `images.test.mjs`; `os-packages.test.mjs` | covered |
| Amendment points 1 and 2 | the kept sets exact (`images.test.mjs`); each root stage's own check | covered |
| SPEC-023's amendment: the base named through the copied stage; `scratch` pinned by nothing | `images.test.mjs` (`lastBase`, deploy_ac_001); `proxy-notices.test.mjs` (`baseImage`) | covered |

The reviewer (`c4c1203..6ecf6ef`) found nothing contradicted. Dispositions:

- **The CA bundle's file and `NODE_VERSION` untested:** fixed in `a60d711`, the kept files present
  and the version compared.
- **Ingest and api's health weak locally:** does not block. deploy-ci's stack tests run them
  healthy (PR #211's deploy-ci run).
- **The notices from the root stage, not the final image:** does not block. They are the same
  database, and the test compares the notices with the image's own.
- **`/certs`, `/data`, `/config` owners:** covered by the existing tests, which passed.
- **Two parsers of the database:** do not block. The test reads on its own.

### (c) (code)

Claude Code's own pass (lines at `597d15c`):

| Criterion | Tests | Verdict |
|---|---|---|
| notices_ac_007's last clause: each package under GPL, LGPL or MPL has its origin's source in the asset, listed against the four images' databases | `release.test.mjs` (the dry run: databases, `APKBUILD` versions, `sha512sums` files and `SOURCES`, each SHA-512) | covered |
| §4: made before any image; each image checked before attestation; a failure stops | `release-workflow.test.mjs` (order); the dry run's check of four images; `image-sources.test.mjs` (the check's refusals) | covered |
| §4: the release fails when a source cannot be fetched or does not verify | `image-sources.test.mjs` (fetch, tamper, no sum, no file, empty read, unclaimed sum) | covered |
| notices_ac_008: notes and `SHA256SUMS` | `release-workflow.test.mjs` (nine assets, notes) | covered |

- **Reviewer 1** (`a60d711..2bc64ba`). Its list-2 item (an empty read of an `APKBUILD` passing)
  was fixed and seen failing first. The order test was added, and the independent `sha512sums`
  check. It also noted the distfiles fallback beside the risk table's "listed mirrors", and
  package-ci's release job unchanged (Windows assets only); both recorded.
- **Reviewer 2,** on the fixes (`a60d711..3f08a82`), found nothing contradicted. Its two
  falsifiers were fixed in `1ac619a`: `set -f` before the sources' expansion, and the reading of an
  image never started, tested on the built images. Recorded:
  - push mode's `docker pull` runs first in the real release;
  - unauthenticated GitLab calls can be rate-limited, which fails the release closed.

## Gates and CI

- **Red evidence (CLAUDE.md compensating control 1),** each test seen failing for its missing
  behaviour before its code, unelevated:
  - **(a):** the notices' tests against stub exports, "tests 25, pass 16, fail 9", each an assertion
    (`C:\tmp\s109-a-red.log`); the review's MPL cases against the anchored detection, "tests 25,
    pass 23, fail 2" (`C:\tmp\s109-a-probe.log`).
  - **(b):** `os-packages.test.mjs` against a stub, "tests 4, pass 0, fail 4"
    (`C:\tmp\s109-b-red-unit.log`); `images.test.mjs` against the images (a) built, unpruned, "tests
    47, pass 37, fail 10": base layers shared, the package sets, the section missing, Caddy's
    capability in the base's layer (`C:\tmp\s109-b-red-images.log`).
  - **(c):** `image-sources.test.mjs` against a stub, "tests 9, pass 0, fail 9", each an assertion
    (`C:\tmp\s109-c-red-unit.log`); the sandbox test, 1 failed (`C:\tmp\s109-c-red-sandbox.log`);
    `release-workflow.test.mjs` against (b)'s workflows, "tests 12, pass 10, fail 2", and the order
    test, 1 failed (`C:\tmp\s109-c-red-rw.log`, `C:\tmp\s109-c-red-order.log`); the dry run's asset
    test against (b)'s dry run, which made no asset (`C:\tmp\s109-c-red-release.log`); the empty
    read's test against the code before its fix, "tests 9, pass 8, fail 1"
    (`C:\tmp\s109-c-probe.log`); on Linux, the sandbox test against the 0700 directory, "not ok 37
    - the image-sources asset's reading of an APKBUILD" in PR #212's first deploy-ci run
    (47518146966), green on `597d15c`.
- **Gate a, on `b7b384d`'s tree `a5eb135`** (`C:\tmp\s109-gate-a.log`): the four images built, each
  exit 0; `images.test.mjs` "tests 36, pass 36"; the dry run's `release-images.mjs` 0 and
  `release-bundle.mjs` 0; `release.test.mjs` read through a relative path, "tests 11, pass 10": the
  bundle's modes test, NTFS (`C:\tmp\s109-gate-a-release2.log`).
- **Gate a2, on `fb0984e`'s tree `fb69b81`,** after the review's fixes (`C:\tmp\s109-gate-a2.log`):
  the four images built, 0; `images.test.mjs` "tests 36, pass 36"; the deploy tests "tests 81, pass
  77, skipped 4"; the Windows package's tests "tests 128, pass 115, skipped 13". Before it,
  markdownlint 0, ci-tools "tests 116, pass 116" and "tests 28, pass 28", `pnpm install
  --frozen-lockfile --ignore-scripts` 0, the licence check 0 ("licences admitted: 438 packages").
  The rebase onto `0a7a2da` added the amendment's two documents alone (`git diff --stat fb0984e
  c4c1203`).
- **Gate b2, on `6ecf6ef`'s tree `61fedea`** (`C:\tmp\s109-gate-b2.log`): the four images built, 0;
  `images.test.mjs` "tests 47, pass 47"; the deploy tests "tests 86, pass 82, skipped 4"; the
  Windows package's tests "tests 128, pass 115, skipped 13"; the dry run's `release-images.mjs` 0
  and `release-bundle.mjs` 0, `release.test.mjs` "tests 11, pass 10" (NTFS). The amend to `a60d711`
  changed `images.test.mjs` alone; its changed tests ran on the same images, "tests 7, pass 7"
  (`C:\tmp\s109-b-fix.log`). markdownlint 0; ci-tools "tests 116, pass 116" and "tests 28, pass 28".
- **Gate c, on `2bc64ba`'s tree `67d0124`** (`C:\tmp\s109-gate-c.log`): markdownlint 0; ci-tools
  116 and 28 passed; the deploy tests "tests 95, pass 91, skipped 4"; the Windows package's tests
  "tests 128, pass 115, skipped 13"; `images.test.mjs` "tests 48, pass 48"; `make` exit 13, the
  import cycle; `install_ac_002_setup_runbook` "2 passed".
- **Gate c2, on `2c0b8ca`'s tree `9112dea`** (`C:\tmp\s109-gate-c2.log`): the deploy tests "tests
  95, pass 91, skipped 4"; the Windows package's tests "tests 129, pass 116, skipped 13";
  `images.test.mjs` "tests 48, pass 48"; `make` 0, seven origins, 107 812 864 bytes, SHA-256
  `ed3df37d305585d8a760d74c83109748f0e7a0e123550ab1bdb68d25030638b3`; `release-images.mjs
  --sources` 0, each of the four images "holds no package outside the asset"; `release-bundle.mjs`
  0; `release.test.mjs` after the test's fix (`3f08a82`) "tests 12, pass 11" (NTFS)
  (`C:\tmp\s109-gate-c3-release.log`).
- **On `1ac619a`,** the review's last fixes: the two image-sources tests of `images.test.mjs` "tests
  2, pass 2", `image-sources.test.mjs` "tests 9, pass 9", ci-tools 116 and 28 passed; `make` again,
  0, the same SHA-256 `ed3df37d…` (`C:\tmp\s109-gate-c4-make.log`).
- **`markdownlint-cli2`** 0 issues on every changed Markdown file.
- **No elevated gate:** no path of CLAUDE.md's SPEC-005 §5 or SPEC-006 §6 changed.
- **CI,** by SPEC-027's tool from `main` (blob `f8cd4e1`); the ledger is `C:\tmp\s109-ci-ledger.md`:

```text
SHA 32875b8 (push; start; before 4559071)   markdown-lint → PASS 47493014046; ALL GREEN
SHA 0a7a2da (push; before 32875b8)           markdown-lint → PASS 47513368728; ALL GREEN
SHA c4c1203 (pull_request #210; base 0a7a2da; merge 62db499; tree 55d9ded)
  ci-tools → PASS 47513433618; deploy-ci → PASS 47513433655; markdown-lint → PASS 47513433615;
  package-ci → PASS 47513433645; ts-ci → PASS 47513433652; ALL GREEN
SHA c4c1203 (push; before 0a7a2da)
  ci-tools → PASS 47514558073; markdown-lint → PASS 47514558078; package-ci → PASS 47514558084;
  ts-ci → PASS 47514558077; ALL GREEN
SHA a60d711 (pull_request #211; base c4c1203; merge e94652e; tree 4dd0100)
  ci-tools → PASS 47515934876; deploy-ci → PASS 47515934844; markdown-lint → PASS 47515934890;
  package-ci → PASS 47515934881; ts-ci → PASS 47515934830; ALL GREEN
SHA a60d711 (push; before c4c1203)
  ci-tools → PASS 47516997621; markdown-lint → PASS 47516997590; package-ci → PASS 47516997589;
  ts-ci → PASS 47516997591; ALL GREEN
SHA 1ac619a (pull_request #212; base a60d711)
  deploy-ci → FAIL 47518146966 (the dry run's make, the sandbox's 0700 directory); FAILURES,
  superseded by 597d15c
SHA 597d15c (pull_request #212; base a60d711; merge 9772648; tree d506b32)
  ci-tools → PASS 47518471254; deploy-ci → PASS 47518471259; markdown-lint → PASS 47518471264;
  package-ci → PASS 47518471248; rust-ci → PASS 47518471270; ALL GREEN
SHA 597d15c (push; before a60d711)
  ci-tools → PASS 47519634768; markdown-lint → PASS 47519634786; package-ci → PASS 47519634770;
  rust-ci → PASS 47519634833; ALL GREEN
```

## Test baselines

- The deploy tests (all but `images.test.mjs`): 95, 91 passed, 0 failed, 4 skipped;
  `image-sources.test.mjs` 9, `os-packages.test.mjs` 4, `notices.test.mjs` 17,
  `proxy-notices.test.mjs` 9 among them.
- `images.test.mjs` on a local build: 49, all passed (gate c2's 48 and the reading of an image never
  started).
- The release dry run's `release.test.mjs` on this host: 12, 11 passed; the bundle's modes test fails
  on NTFS, as on `main` before the session.
- The Windows package's tests (`node --test "deploy/windows/test/*.test.mjs"`): 129, 116 passed, 13
  skipped (the tests of built files).
- ci-tools: `ci-verdict.test.mjs` 116, `test-shards.test.mjs` 28, all passed.
- `cargo test -p cg-setup --test install_ac_002_setup_runbook`: 2 passed.
- `services/ingest`, `services/api` and `dashboard`'s own gates were not run locally: the session
  changed their Dockerfiles alone, which their builds, lints and tests do not read; ts-ci ran them on
  each pull request and push, PASS. `cargo test --all` was not run; Session 107's and the CI line's
  stand.

## Debts

- **Closed: #130,** by `c4c1203`, `a60d711` and `597d15c`, with the Windows half (`bd4afdc`,
  `8fd22d5`) and the proxy's modules (`4559071`): SPEC-029 is implemented. The lawyer's reading
  stays before the first sale (SPEC-029 Open question 1).
- **Opened:** none.
- **Open at close: 45.**

## Waiting on Manuel

1. **Unchanged from Session 108:**
   - notices_ac_003's "`OSMFEULA.txt` byte-identical" against §1's LF;
   - the engine header fields point 5 does not list;
   - the CI line's #181 and its other items;
   - the Authenticode purchase, the commercial licence, a penetration test, the isolated machine
     (M3), the Windows assets' SBOM, and the lawyer's reading before the first sale.
2. **For the lawyer's reading, new:**
   - `@vercel/og` ships `resvg.wasm` and `yoga.wasm`, compiled from projects of their own, given
     under the package's MPL-2.0;
   - Next's vendored bundles carry their dependencies' code, named through each directory's licence
     files alone.

## How Session 110 resumes

1. **Start.** Run the start protocol, and read the CI line's latest record. Message the CI line
   before any push to `main`.
2. **#130 is closed.** A bump of `next` now needs `.github/scripts/vendored-licences.json`
   reviewed again: the build fails until its version is the installed one. A change of a base image
   needs each root stage's kept list and the images test's `KEPT` measured again.
3. **Next, from roadmap step 6:**
   - #42, measured first, with Manuel's elevated run on a co-located host;
   - the sizing note of #25, #35 and #61;
   - the sweeps (#39);
   - ingest's `NotImplementedError` (#21) with the next change under `services/ingest/src/detect/`
     and its elevated gate;
   - #181 is the CI line's, as Manuel decides.
