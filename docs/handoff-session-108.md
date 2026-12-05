# Handoff — Session 108

Session 108, 2026-12-05, implemented #162, SPEC-024's Amendment 2026-12-05 (third): the release's
check gains seven lines, landed as `f2fc149` (PR #207). It then implemented the Windows half of #130,
SPEC-029: the source archive holds the release's commit's tree (`bd4afdc`), and the Windows notices
are generated, installed by the MSI, named by the setup's first page and published as the sixth
Windows asset (`8fd22d5`), PR #208. Then the proxy's notices name the Go modules Caddy is built
from, with their texts (`4559071`, PR #209, notices_ac_005). The rest of SPEC-029's images' half is
the next session's, its facts measured here. No tag was pushed, and the release freeze stays.

The CI line did not push to `main` during the session; it was messaged before each landing and
answered each time that it was not pushing.

## Start and resulting state

- **Start:** `main` = `origin/main` = `11beaee`, Session 107's close. The tree was clean, no stash.
  - The branches: `main` alone; the CI line's worktree `C:/Users/manul/cg-ci-land`, detached at
    `a0214a5`, named by `docs/handoff-ci-line-5.md`. No pull request was open.
  - The tip's CI, by SPEC-027's tool from `main` (blob `f8cd4e1`; `push --sha 11beaee --before
    e8f2cbb`): `markdown-lint → PASS` (run 47482267701), the rest NOT_APPLICABLE, `Verdict: ALL
    GREEN`.
  - Counts: 22 ADRs / 28 SPECs, 47 open debts, no *Known CI debt*. The repo agreed with
    `docs/handoff-session-107.md`.
- **The terminal** was unelevated: `whoami /groups` from PowerShell gave the medium mandatory
  level, `S-1-16-8192`.
- **Disk:** `C:` had 12 GB free at the start; `cargo clean --profile dev` freed 25.4 GiB of
  `target/debug` (CLAUDE.md *Environment facts*), 36 GB free after.
- **Landed on `main`,** one commit per push, each by fast-forward, CI ALL GREEN on each:
  - `f2fc149` (PR #207): #162's code;
  - `bd4afdc` and `8fd22d5` (PR #208): SPEC-029's Windows half;
  - `4559071` (PR #209): the proxy's notices;
  - this close's commit.
- **The CI line** did not push to `main`; it was messaged before each landing and answered each
  time, with a note on the bundle job's shards and ci-tools' path-list test (both held).
- **Branches:** `main` alone. The branches of PRs #207, #208 and #209 are deleted, local and on
  origin; the reviewers' worktrees are removed. The CI line keeps its worktree `cg-ci-land`,
  detached at `a0214a5`.
- **Catalogs:** 22 ADRs / 28 SPECs, unchanged.

## What landed

### #162: SPEC-024's Amendment 2026-12-05 (third), the release's checks (`f2fc149`, PR #207)

`.github/scripts/release-windows.mjs check` gains seven lines, 23 in all, each run before the
assets are attested, none installing anything:

- **Point 1,** `agent string tables`, `cg-setup.exe string tables`, `setup string tables`: one
  string table in each version resource. `readVersionInfo` lists every table's key (`tables`), and
  `strings` keeps the first table's, the first of a key kept.
- **Point 2,** `msi embedded ui and chainer`: the MSI's script reads every `MsiEmbeddedUI` and
  `MsiEmbeddedChainer` row by its first field; an empty table passes.
- **Point 3,** `setup container`: one container, attached; every payload outside the `UX` embedded in
  it and the MSI or a `cg-setup.exe`; no `Container` or `Payload` with a `DownloadUrl`. The payload
  comparisons read every payload, not only those with a container.
- **Point 4,** `setup ux`: the `UX` closed to its six payloads, `wixstdba.exe` its primary one;
  `wixstdba.exe` and `logo.png` byte-identical to the pinned extension's library's x64
  `wix-ir/wixstdba.exe-<n>` and `wix-ir/logo.png`, `thm.xml` and `thm.wxl` to `bundle/theme/`'s.
- **Point 5,** `setup engine`: the section table, each section but `.wixburn` and `.rsrc` (raw size,
  bytes, virtual size, characteristics), the virtual address of each section before `.rsrc`, the
  entry point, and every data directory that points before `.rsrc`, against the pinned `wix`
  package's `tools/net8.0/any/x64/burn.exe`.
- **Point 6:** the pinned packages read from the default nuget folder (`NUGET_PACKAGES` not read),
  each `.nupkg` checked against `pins.json`'s SHA-512 and read with a zip reader on Node's `zlib`;
  `check` and the matrix take `--packages` for a run of the check alone, which CLAUDE.md's *Windows
  package* bullet now passes.
- **The readers:** the manifest by an XML tokenizer that keeps the `UX`'s payloads apart and refuses
  what it cannot read (an element left open, a namespace prefix, an attribute twice, an undefined
  entity); the PE reader extended to the section table (`readPeLayout`); a zip reader (one disk, no
  ZIP64, no encryption, stored or deflated, each size and CRC-32 checked); the CLI header's manifest
  resources (`readManagedResources`), whose one zip is the extension's library.
- **The tests:** the readers' tests on synthetic and built inputs, and three built cases in the
  matrix (one byte of the engine's `.text`, an `MsiEmbeddedUI` row through `msi.dll`, a second
  string table in the raw executable), `deploy/windows/test/release-fixtures.mjs` making the files.

### #130, SPEC-029's Windows half (`bd4afdc` and `8fd22d5`, PR #208)

- **`bd4afdc`, the source archive's tree (§2 item 5, notices_ac_004).** `wix-<release>-source.tar.gz`
  gains `cyberguard-X.Y.Z/`, the release's commit's tree: read from this repository's objects through
  an alternate of the archive's repository, added after WiX's fetch so that WiX's objects still come
  from WiX's repository with git's checks on; no attribute applied; each mode as the tree records
  it. The check reads the archive back and recomputes the directory's tree ID against the commit's.
  `buildArchive` and the `archive` command take the version. Measured: the archive of `f2fc149`'s
  tree holds 1064 files under `cyberguard-1.2.3/` and weighs 13.0 MB, 9.6 MB before.
- **`8fd22d5`, the Windows notices (§1, §2, notices_ac_001 to 003, and notices_ac_008's Windows
  asset).**
  - `.github/scripts/windows-notices.mjs` writes `THIRD-PARTY-NOTICES.txt`: CyberGuard's
    `LICENSE` and `NOTICE`; the 207 runtime crates of `cg-agent` and `cg-setup`, the licence check's
    set (`check-licences.mjs` exports `runtimeCrates`), sorted, each with its licence expression and
    files, each text once as `[Tn]`; the Rust standard library's `COPYRIGHT-library.html` (its prose,
    each `<pre>` a text) and `share/doc/rust/licenses`; the static C runtime; WiX's section, which
    states the five readings of §2. UTF-8, LF, deterministic; 675 KB for 1.2.3.
  - The MSI installs it beside `cg-agent.exe`, a second component (`Notices`) of its one feature,
    from `NoticesFile`, which `Directory.Build.targets` requires. The theme's `Install` page says
    where the notices are; its label is taller for the longer text.
  - The release build writes it into `out` as `cyberguard-agent-X.Y.Z-x64-third-party-notices.txt`
    before the MSI, the sixth Windows asset; `release.yml` publishes eight payload assets and names
    it in the notes.
  - The check: the MSI's File table holds the two files (in place of point 2's one), and two lines
    join, 25 in all: `msi notices payload` (the MSI's file byte-identical to the asset) and `notices
    file` (UTF-8, LF, of the release's version, under 1 MiB, SPEC-029's *Risks*).
  - package-ci's `msi` and `bundle` jobs and the three matrices build each MSI with the generator's
    file; the MSI matrix refuses a build without it; the release job runs the generator's tests with
    `CG_REQUIRE_RELEASE_FILES=1`.
  - Documents: `docs/operations/install.md` (the assets, eight payload assets, the archive's tree,
    the uninstallation's removal), `deploy/windows/README.md`, `.github/workflows/README.md`.

### #130, the proxy's notices (`4559071`, PR #209)

- **SPEC-029 §3's proxy part and notices_ac_005.** `.github/scripts/proxy-notices.mjs fetch` reads
  `caddy build-info` of the pinned proxy image's binary (go1.26.8, 147 modules, the main module
  `caddy (devel)` skipped), fetches each module's archive from the Go module proxy, checks it
  against the h1 the binary records, and writes the licence and notice files at its root under
  `deploy/docker/proxy/notices/` (UTF-8, LF), with `modules.txt` and Go's standard library's
  `LICENSE` from the toolchain module `golang.org/toolchain@v0.0.1-go1.26.8.linux-amd64`, checked
  against the checksum database's h1. Measured: 189 MB of archives, every hash verified, every
  module with a licence file at its root, 165 files (131 `LICENSE`, 9 `PATENTS`), 1.4 MB committed.
- **`render`** writes `deploy/docker/proxy/THIRD-PARTY-NOTICES` (255 KB) from the committed files,
  in place of the hand-written one: SPEC-023's first Amendment 2026-10-26, item 2's lines, then each
  module and Go's standard library, each text once. The image's build fetches nothing.
- **The tests:** `deploy/docker/test/proxy-notices.test.mjs` (the readers, the render, the committed
  files to the committed notices); `images.test.mjs` (the image's notices are the committed file, and
  the built binary's Go version and modules are the committed list's, each named).
- **deploy-ci** also runs on the script and the two Windows scripts it reads with.

## Decisions

### Manuel's

- **2026-12-05, the session's work order** (his prompt): the start protocol; #162's code by SPEC-024's
  Amendment 2026-12-05 (third); then #130's by SPEC-029, after #162; time allowing #42 (his elevated
  run on a co-located host), the sizing note of #25, #35 and #61, and the sweeps (#39); ingest's
  `NotImplementedError` (#21) with the next detection change. Not this session's: #181 (the CI
  line), Authenticode, the Windows assets' SBOM, the licence and the penetration test.

### Anticipated (Claude Code)

- **#162's check lines:** one line per file for point 1 (`agent`, `cg-setup.exe`, `setup string
  tables`), one line for each of points 2 to 5, each new line beside its asset's in `CHECKS`.
  Discarded: point 1 folded into the version-resource lines, which would hide which file failed.
- **The pinned packages read from their `.nupkg`,** checked against `pins.json`'s SHA-512, not from
  the folder NuGet extracted: the comparison's reference is bound to the pin even in a run of the
  check alone. Discarded: the extracted `tools/net8.0/any/x64/burn.exe` and `wixext7/…dll`, which
  anything that writes the user's profile could change after `verify-pins.mjs`.
- **The extension's library found through the CLI header's manifest resources** (one zip among
  them), not by scanning the DLL for a zip signature.
- **The manifest read by an XML tokenizer** that keeps the `UX`'s payloads apart and refuses what it
  cannot read (a namespace prefix, an element left open, an attribute twice, an undefined entity).
  Discarded: the regular expressions over the whole text, which could not tell the `UX`'s payloads
  from the others.
- **The engine's data directories compared unless both point at or past `.rsrc`,** so that an added
  security or TLS directory fails, and `.reloc`'s move with larger resources passes.
- **#130 in two commits,** the archive's tree first, the notices second, so that the notices' text
  (which names the archive's `cyberguard-X.Y.Z/`, the MSI's file and the asset) is true at its own
  SHA. Discarded: the notices first.
- **The `archive` command's usage test names a ref that does not exist,** so that the red run, whose
  code built the archive with no version, fails at once and fetches nothing.
- **The archive's tree read through an alternate,** added after WiX's fetch. Discarded: fetching the
  release's commit into the archive's repository, a second copy of its objects; the recomputed tree
  ID binds what the archive holds to the commit either way.
- **The notices' generator a script of its own,** `windows-notices.mjs`, which the release build runs
  as a step and the matrices and package-ci call; the crate set from `check-licences.mjs`'s own
  traversal, exported as `runtimeCrates`. Discarded: a second traversal.
- **`COPYRIGHT-library.html` read as text:** its prose stripped of tags, each `<pre>` a text of its own
  kept line for line, so that the file stays text and 69 blocks become 22 texts (the file 675 KB).
  Discarded: the HTML verbatim (425 KB).
- **The MSI's notices file a component of its own** (`Notices`), keyed by the file, in the one
  feature. Discarded: a second file in `AgentExe`'s component, which would make a repair of one
  depend on the other's key path.
- **The notices' check a line of the release check** (UTF-8, LF, the version's header, under 1 MiB),
  SPEC-029's *Risks* "its size is a check line of the build".
- **No host test for the installed notices:** notices_ac_002 is the release check's; the removal
  with the product is `package_msi_host`'s and `package_bundle_host`'s `!exists(program_files_root)`
  after an uninstallation, which a left file would fail. So no probe pull request was needed.

- **The proxy's notices a committed, rendered file,** checked against the render of the committed
  texts and, in the image, against the built binary's module list; the image's build fetches
  nothing (SPEC-029 §3). Discarded: rendering them in a build stage, which the proxy's image, Caddy
  on Alpine, has no Node for; that moves with the pruned roots of the images' half.
- **Go's `PATENTS` among a module's notice files** (nine modules), as an additional grant of rights
  that goes with the licence. Discarded: SPEC-029 §1's list alone.
- **The committed texts written with LF,** as the repository keeps text (`* text=auto eol=lf`) and as
  the render reads them. Discarded: the bytes as served, which git would normalize on commit.
- **Go's standard library's `LICENSE` from the toolchain module,** checked against the checksum
  database's h1 read over TLS; the database's signed tree is not verified (recorded below).
  Discarded: the licence from a web page, which nothing checks.
- **deploy-ci runs on `proxy-notices.mjs`, `windows-notices.mjs` and `release-windows.mjs`,** since
  the proxy's script reads with the latter two. Discarded: a copy of the zip reader and of the
  normalization in the proxy's script.

### Reactive corrections

- **The second string table's fixture first dropped `VarFileInfo`** to fit the resource's size; WiX's
  ICE60 then refused an MSI around the copy (no language). The fixture keeps `VarFileInfo` and
  leaves out, from the last, strings point 2 does not read (the agent's `ProductName`).
- **The matrix made its engine case with the script's new reader,** which the red run's stub threw
  from; the fixtures read the section table on their own.
- **The `<pre>` texts were first collapsed like prose,** found while writing their test; they are
  kept line for line.
- **Process:**
  - a `node -e` with escaped backslashes, against the session's discipline, failed before it wrote
    (the file checked unchanged) and was redone with Edit;
  - a backslash-u sequence in an Edit became a literal byte order mark in a test's regular
    expression; found by the non-ASCII scan before the commit, replaced by a code point built in
    code;
  - the first push of `bd4afdc` named a mistyped short ID and failed; pushed again by the full ID;
  - **`4559071` was pushed to its branch while `8fd22d5`'s push to `main` was still running CI,**
    against CLAUDE.md's *Work while CI runs* (its pull request's verdict was ALL GREEN); a memory
    entry now holds the rule.
- **The proxy's script's usage test** first expected a shorter usage line than the script prints;
  the test reads the full line.

## The reviews (CLAUDE.md compensating control 5)

### #162, SPEC-024's Amendment 2026-12-05 (third) (code)

Claude Code's own pass, the diff against each point (lines are
`deploy/windows/test/release-windows.test.mjs`'s at `8fd22d5`, where #130 has added tests around
them; the matrix's cases `deploy/windows/test/release-check-matrix.mjs`'s):

| Point | Tests | Verdict |
|---|---|---|
| 1. One string table | the unit test (`:390`); the built copies of the agent, the `cg-setup` asset and the setup with a second table (`:823`); the matrix's raw executable case | covered |
| 2. No embedded UI or chainer | the unit test (`:398`); the built MSI with empty tables, a UI row and a chainer row (`:855`); the matrix's `MsiEmbeddedUI` case | covered |
| 3. One attached container, every package payload embedded, no `DownloadUrl`, every payload read | `:443`, `:475`; the check on the built setup | covered |
| 4. The `UX` closed, its files compared | `:498`, `:569`, `:554`, the pinned library (`:681`); the check on the built setup | covered |
| 5. The engine | `:609`; the built setup and a `.text` copy (`:846`); the matrix's `.text` case | covered |
| 6. The default folder, `NUGET_PACKAGES` aside, `--packages`, a package not found | `:646`, `:657`, the check with `NUGET_PACKAGES` set and with `--packages` (`:939`) | covered |
| The matrix's count and header | the matrix's guard (23) | covered |

**The reviewer** (Sonnet, the fixed code prompt, `11beaee..a5ea823`): every criterion covered,
nothing contradicted. Dispositions:

- **Point 1's refusal seen for the agent alone.** Fixed in the same commit before its push (`f2fc149`):
  the built copies of the `cg-setup` asset and the setup with a second table are refused too.
- **At least one `cg-setup.exe`, not three; a `UX` payload with a `Container` not refused.** Do not
  block: point 3 names no count (SPEC-024's Amendment 2026-11-15 does, and its test reads three), and
  it reads the payloads outside the `UX`.
- **CLAUDE.md's matrix command gains `--packages`.** Does not block: it adds an argument the
  amendment's point 6 names ("which the local gate passes"); a weakening alone is Manuel's.
- **The `.nupkg` checked against its SHA-512, stricter than point 6's "not found".** Does not block:
  the amendment compares with "the pinned" packages, and a package whose bytes are not the pin's is
  not the pinned one; on a real build `verify-pins.mjs` has passed first, so no build it accepted is
  refused.
- **`readVersionInfo` throws unless the image holds one version resource.** Not this change: it is
  `11beaee`'s code.
- **The XML reader refuses more than the amendment states.** Does not block: it refuses only what it
  cannot read as Burn would, which no build of the pinned binder writes.

The reviewer ran in an isolated worktree, which the Agent tool left; it was found clean on
`a5ea823` with no stash, and removed with its branch.

### #130, SPEC-029's Windows half (code)

Claude Code's own pass (lines at `8fd22d5`):

| Criterion | Tests | Verdict |
|---|---|---|
| notices_ac_001: every crate with its files' texts; the standard library's and WiX's sections; the same bytes twice; a crate with no file and no standard text fails | `deploy/windows/test/windows-notices.test.mjs:80`, `:100`, `:115`, `:153`, the real tree (`:205`, each crate's files read on their own) | covered |
| notices_ac_002: the File table's two files, the notices byte-identical to the asset; the setup's first page | `release-windows.test.mjs:276`; the matrix's appended-notices case; `projects.test.mjs:86`, `:103`; the check on the built files | covered |
| notices_ac_003: MS-RL, `LICENSE.TXT`, `OSMFEULA.txt`, the engine's four fields, the archive's name | `windows-notices.test.mjs:124`, `:189`, the real tree | weak: the EULA given with LF (§1), not byte-identical (*Waiting on Manuel*) |
| notices_ac_004: the archive's `cyberguard-X.Y.Z/`, its tree ID; a file changed, missing or converted refused | `release-windows.test.mjs:1141`, `:1287`, `:1308` | covered |
| notices_ac_008, the Windows asset: in `SHA256SUMS` and the notes | `release-workflow.test.mjs:124`, `:287` | covered for the Windows asset; the image-sources asset is the images' half |
| §1 the notices file's checks (size, LF) | `release-windows.test.mjs:380`; the matrix's CRLF case | covered |
| The MSI's build refuses no notices file | the MSI matrix's case | covered |

**The reviewer** (Sonnet, the fixed code prompt, `f2fc149..d8625bf`): nothing contradicted in the
code. Dispositions:

- **notices_ac_001 weak: the real-tree test named each crate but read its texts from the generator's
  own inputs.** Fixed in `8fd22d5` before its push: each crate's licence and notice files are read
  from its package directory by the test and found in the file.
- **notices_ac_003's "byte-identical" against §1's LF.** The contract's two sentences clash on the
  EULA's CRLF; the file follows §1. Recorded for Manuel (*Waiting on Manuel*).
- **§Operational 1's "beside the licence report it takes from the licence job".** Does not block: the
  notices are written in the agent job, which takes the report, from the same crate set the licence
  check reads (`runtimeCrates`).
- **The `archive` and `check` commands take new arguments; the theme's label is taller.** Do not
  block: the version names the archive's directory, the notices are an asset the check reads, and
  the label holds the longer text; the setup's window is driven by package-ci's bundle job.
- **The file says `wixstdba.exe` and `logo.png` are unmodified.** Covered by #162's `setup ux` line,
  which compares them with the pinned library.

The reviewer ran in an isolated worktree, which the Agent tool removed with its branch.

### #130, the proxy's notices (code)

Claude Code's own pass (lines at `4559071`):

| Criterion | Tests | Verdict |
|---|---|---|
| notices_ac_005: the notices name every module of the built binary's build information, each with its texts | `deploy/docker/test/images.test.mjs` (the proxy's branch of "carries THIRD-PARTY-NOTICES": the binary's list, each module named, the file the committed one); `deploy/docker/test/proxy-notices.test.mjs` (the committed files to the committed notices) | covered |
| notices_ac_005: a test fails when the committed list and the binary's differ | `images.test.mjs`, the same branch; seen red on the image built before the change | covered |
| §3: each module's archive verified against the binary's hash; the main module skipped; Go's standard library by the binary's version | `proxy-notices.test.mjs` (build information, h1, a module's root files) | covered |
| SPEC-023's first Amendment 2026-10-26, item 2, kept | `images.test.mjs` (the base image's line, no package added) | covered |

**The reviewer** (Sonnet, the fixed code prompt, `8fd22d5..e24de63`): nothing contradicted; it
re-ran the fetch into a scratch directory and found it identical to the committed one. Dispositions:

- **The image's check named the modules but did not compare the notices' bytes.** Fixed in
  `4559071` before its push: the image's `THIRD-PARTY-NOTICES` is the committed file, which the
  other test holds to the render of the committed texts.
- **The committed directories counted, not compared as a set.** Does not block: `readCommitted`
  reads each listed module's directory and fails on one missing.
- **No MPL module today, and nothing would say where a future one's source is (§3's MPL scope).**
  Recorded for the images' half, with the dashboard's MPL-2.0 vendored package.
- **The checksum database's signed tree not verified** for Go's `LICENSE`. Recorded: a residual of
  the same kind as SPEC-029 §4's for Alpine's `APKBUILD`; the modules' archives are bound to the
  binary's own hashes.
- **Texts below a module's root, and licence files of other names, are not read.** Does not block:
  §3 reads the module's licence and notice files, as §1 reads a crate's at its root; every module
  has one there, and none was unmatched in the measured names.
- **deploy-ci's wider paths.** Recorded in *Anticipated*.

The reviewer ran in an isolated worktree, which the Agent tool left; it was found clean on `e24de63`
and removed with its branch.

## Gates and CI

- **Red evidence (CLAUDE.md compensating control 1),** each check and test seen failing for its
  missing behaviour before its code, unelevated:
  - **#162** (the new lines stubbed to accept everything): `release-windows.test.mjs` with the
    built files of `11beaee`'s release build, "tests 55, pass 36, fail 19", the 19 new or changed
    tests (`C:\tmp\s108-red-tests.log`); the matrix, its three new cases accepted ("exit 0") and every
    other case passing, "release check matrix: 3 failed" (`C:\tmp\s108-red-matrix.log`).
  - **#130's archive** (the code before it): five tests failed, among them the commit's tree under
    `cyberguard-X.Y.Z/` and the release version (`C:\tmp\s108-c1-red.log`).
  - **#130's notices:** the generator's tests against a stub generator, "tests 11, pass 1, fail 10"
    (the determinism test passes against a stub that always writes nothing;
    `C:\tmp\s108-c3-red-notices.log`); the package's static tests before the MSI, the steps and the
    workflows changed, 10 failing (`C:\tmp\s108-c3-red-static.log`); the File table's and the
    notices file's unit tests against the one-file check and a stubbed line, 2 failing
    (`C:\tmp\s108-c3-red-unit.log`); the matrix with the two lines stubbed, its two new cases and the
    "checked as 1.2.4" case failing, "release check matrix: 3 failed" (`C:\tmp\s108-c3-red-matrix.log`).
  - **The proxy's notices:** 7 of 7 against a stub script (`C:\tmp\s108-p1-red.log`); the image test on
    the image built before the change, "cel.dev/cel-go v0.32.0 is not named"
    (`C:\tmp\s108-p1-images-red.log`).
- **Gate 1, on `a5ea823`'s tree `ccd110e`** (#162; `C:\tmp\s108-gate1.log`), each exit read alone:
  package tests 0 ("tests 110, pass 97, skipped 13"); pins 0; licences 0; the release build at
  1.2.3 0, its 23 checks PASS; the development builds 0; the matrix 0, "release check matrix: all
  cases passed" (12 cases); the readers on the built files 0, "tests 55, pass 55". The review's fix
  then ran on `f2fc149`'s tree: package tests "tests 110, pass 97, skipped 13", the readers "tests
  55, pass 55" (read in the session; their logs were later overwritten by gate 2's of the same names).
- **Gate 2, on `d8625bf`'s tree `c836952`** (#130's two commits; `C:\tmp\s108-gate2.log`): package
  tests 0 ("tests 128, pass 115, skipped 13"); ci-tools 0 ("tests 116, pass 116"; "tests 28, pass 28");
  pins 0; `pnpm install --frozen-lockfile --ignore-scripts` 0; licences 0; the deploy tests 0 ("tests
  65, pass 61, skipped 4"); the release build at 1.2.3 0, its 25 checks PASS and "PASS the source
  archive is the pinned tree, the setup's sources and the commit's tree"; the MSI matrix 0 (15 cases,
  "no notices file" among them); the bundle matrix 0 (10 cases); the development builds 0; the release
  matrix 0 (14 cases); the readers' and the notices' tests on the built files 0, "tests 70, pass 70";
  install.md's runbook test 0, "test result: ok. 2 passed". The review's fix (`8fd22d5`) re-ran the
  notices' tests with `CG_REQUIRE_RELEASE_FILES=1`, "tests 11, pass 11", and the package tests, "tests
  128, pass 115, skipped 13".
- **`bd4afdc` alone:** its tree had the package tests ("tests 113, pass 100, skipped 13") and a real
  `archive` run ("cyberguard-1.2.3/ is the tree 35f6e9e … (1064 files)"); its release build ran
  inside gate 2's tree, which holds it, and in package-ci's dry run on its pull request.
- **The proxy's notices, on `e24de63` and `4559071`:** markdownlint 0; ci-tools "tests 116, pass 116"
  and "tests 28, pass 28"; the deploy tests "tests 72, pass 68, skipped 4"; licences 0; the proxy image
  built and `images.test.mjs` with `--test-name-pattern=proxy`, "tests 10, pass 10", again after the
  review's fix.
- **`markdownlint-cli2`** 0 issues on every changed Markdown file.
- **No elevated gate:** no path of CLAUDE.md's SPEC-005 §5 or SPEC-006 §6 changed.
- **CI,** by SPEC-027's tool from `main` (blob `f8cd4e1`); the ledger is `C:\tmp\s108-ci-ledger.md`:

```text
SHA 11beaee (push; start; before e8f2cbb)       markdown-lint → PASS 47482267701; ALL GREEN
SHA f2fc149 (pull_request #207; base 11beaee; merge 652ec8f; tree 35f6e9e)
  markdown-lint → PASS 47485535197; package-ci → PASS 47485535105; ALL GREEN
SHA f2fc149 (push; before 11beaee)
  markdown-lint → PASS 47486545917; package-ci → PASS 47486545896; ALL GREEN
SHA bd4afdc (pull_request #208; base f2fc149; merge 8a802a5; tree 5db8e44)
  markdown-lint → PASS 47488114661; package-ci → PASS 47488114690; ALL GREEN
SHA 8fd22d5 (pull_request #208; base bd4afdc; merge 99cd689; tree 6f1a6be)
  ci-tools → PASS 47489218071; dependency-audit → PASS 47489218036; deploy-ci → PASS 47489218037;
  markdown-lint → PASS 47489218072; package-ci → PASS 47489218042; rust-ci → PASS 47489218292;
  ALL GREEN
SHA bd4afdc (push; before f2fc149)
  markdown-lint → PASS 47489229195; package-ci → PASS 47489229127; ALL GREEN
SHA 8fd22d5 (push; before bd4afdc)
  ci-tools → PASS 47490582588; dependency-audit → PASS 47490582583; markdown-lint → PASS 47490582618;
  package-ci → PASS 47490582534; rust-ci → PASS 47490582545; ALL GREEN
SHA 4559071 (pull_request #209; base 8fd22d5; merge ae9a891; tree 0e205a9)
  ci-tools → PASS 47490664126; deploy-ci → PASS 47490664220; markdown-lint → PASS 47490664009;
  package-ci → PASS 47490664048; ALL GREEN (pushed before 8fd22d5's main verdict, see Process)
SHA 4559071 (push; before 8fd22d5)
  ci-tools → PASS 47491754438; markdown-lint → PASS 47491754372; package-ci → PASS 47491754404;
  ALL GREEN
```

## Test baselines

- The Windows package's tests (`node --test "deploy/windows/test/*.test.mjs"`): 128, 115 passed, 13
  skipped (the tests of built files); with the release's built files, `release-windows.test.mjs` and
  `windows-notices.test.mjs` 70, all passed.
- The deploy tests (all but `images.test.mjs`): 72, 68 passed, 0 failed, 4 skipped; the proxy image's
  tests in `images.test.mjs` 10 of 10 on a local build.
- ci-tools: `ci-verdict.test.mjs` 116, `test-shards.test.mjs` 28, all passed.
- `cargo test -p cg-setup --test install_ac_002_setup_runbook`: 2 passed.
- `services/ingest`, `services/api`, `dashboard` and `cargo test --all`: not run, no change under
  their paths; Session 107's and the CI line's stand.

## Debts

- **Closed: #162,** by `f2fc149`: SPEC-024's Amendment 2026-12-05 (third) implemented.
- **Narrowed: #130:** its Windows half (`bd4afdc`, `8fd22d5`) and the proxy's Go modules' notices
  (`4559071`) landed; the dashboard's vendored packages, the pruned roots with the operating-system
  packages, and the image-sources asset remain (SPEC-029 §3, §4, notices_ac_006 to 008).
- **Opened:** none. Recorded, not debts: the readings and the proposal under *Waiting on Manuel*.
- **Open at close: 46.**

## Waiting on Manuel

1. **SPEC-029 notices_ac_003's "`OSMFEULA.txt` byte-identical to the pinned packages'".** The four
   pinned packages carry the same `OSMFEULA.txt`, 3565 bytes with CRLF line endings (64 CRs); §1 says
   every text of the file is given with LF line endings, and the file gives the EULA so. The two
   sentences clash on those CRs. Options: (a) a one-line SPEC-029 amendment, "byte-identical to the
   pinned packages', its line endings LF as §1 gives every text" (recommended: the file stays one
   text file, and the EULA's words are unchanged); (b) the EULA given with its CRLF inside an LF
   file. The licences' readings are his.
2. **#162's engine check leaves header fields point 5 does not list:** the DLL characteristics (ASLR,
   DEP), the subsystem, the stack and heap sizes, `SizeOfInitializedData` and the checksum, and a
   base-relocation directory that points elsewhere at or past `.rsrc`. A setup the pinned binder
   wrote has them as `burn.exe` has them. A short SPEC-024 amendment could compare every header byte
   but a named list, and the relocation directory against `.reloc`'s place; packaging is his. Not
   a debt: proposed, his to take or leave.
3. **A record of the amendment, not edited:** its "Read on the build above, only `.rsrc`'s virtual
   size and the resource directory's size differ" leaves out `SizeOfInitializedData`, which also
   differs (read on `11beaee`'s and Session 105's builds). No rule depends on it.
4. **The CI line's,** unchanged: #181's four decisions, `schema-validation.yml`'s unpinned `ajv-cli`
   and `ajv-formats`, and later CLAUDE.md's monitoring budgets (`docs/handoff-ci-line-5.md`).
5. **Unchanged:** the Authenticode purchase, the commercial licence, a penetration test, the isolated
   machine (M3), the Windows assets' SBOM, and the lawyer's reading before the first sale.

## How Session 109 resumes

1. **Start.**
   - Run the start protocol; read the CI line's latest record (`docs/handoff-ci-line-5.md` or later).
   - `main` is this close's commit, or a later one of the CI line's.
   - Message the CI line before any push to `main`; after a landing with `git push origin <sha>:main`,
     fast-forward the local `main` before cutting a branch.
2. **#130's images' half, SPEC-029 §3 and §4,** with SPEC-029's round 7 list B at hand
   (`docs/handoff-session-106.md`, *The reviews*). The proxy's Go modules landed with this session
   (notices_ac_005). Next, each a change of its own, its facts measured on 2026-12-05:
   - **(a) The dashboard's vendored packages (notices_ac_006).** Next 15.5.28's `dist/compiled`: 144
     directories with a `package.json` (MIT 107, ISC 8, Apache-2.0 6, BSD-3-Clause 3, CC0-1.0 2,
     BSD-2-Clause 1, MPL-2.0 1, none 16), one directory with a licence file and no `package.json`
     (`@vercel/og/satori`), 32 without a licence file (`babel-packages`, `constants-browserify` and
     `querystring-es3` with no licence either; `@babel/runtime/helpers/esm` with no name), and one
     font, `@vercel/og/noto-sans-v27-latin-regular.ttf`, with no licence file of its own beside
     `@vercel/og`'s MPL-2.0 `LICENSE`: its licence is to be read and named (§3's "files a vendored
     package ships under licences of their own, such as fonts").
   - **(b) The pruned roots and the operating-system packages (notices_ac_007).** The Node base holds
     19 packages, Caddy's 32 (versions, origins and licences as SPEC-029's Context 5 gives them). `node`
     needs only `musl`, `libstdc++` and `libgcc` (`ldd`); the Node base also carries npm, Corepack and
     Yarn (`/usr/local/lib/node_modules`, `/opt/yarn-v1.22.22`), list B's question. Caddy's binary is
     static, and the proxy removes its file capability, so a `FROM scratch` copy needs none.
   - **(c) The image-sources asset (§4, notices_ac_008's second asset).** The branch heads do not
     always give the installed release: 3.24-stable's `busybox` is `1.37.0-r32` while the Node base
     holds `r31`, so the source of each origin is found by walking the branch's history for the
     `APKBUILD` with the installed `pkgver` and `pkgrel` (GitLab's commits by path); `gcc 15.2.0-r5`,
     `libcap 2.78-r0` (3.23), `alpine-baselayout 3.7.2-r1` and `ca-certificates 20261020-r0` match the
     heads today.
   - The gate: deploy-ci's bullet, the images built and `images.test.mjs` run locally, and the
     release's dry run.
3. **Time allowing,** as before: #42 (measure first; Manuel's elevated run on a co-located host), the
   sizing note of #25, #35 and #61, and the sweeps (#39). Ingest's `NotImplementedError` (#21) goes with
   the next change under `services/ingest/src/detect/` and its elevated gate.
