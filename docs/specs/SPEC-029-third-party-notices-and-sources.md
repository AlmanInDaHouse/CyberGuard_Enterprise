# SPEC-029: Third-party notices and corresponding source, in the packages and in the release

- **ID:** SPEC-029
- **Title:** Third-party notices and corresponding source, in the packages and in the release
- **Status:** Accepted (Manuel ratified it on 2026-12-05, in chat: "Ratificó todo"; packaging and the licences' readings are his)
- **Depends on:**
  - SPEC-023 (the images and their notices, its first Amendment 2026-10-26, item 2; the release's assets) and SPEC-024 (the Windows package; the release's Windows assets and checks, its Amendment 2026-11-14 and its Amendment 2026-12-05 (third)), each amended by scope on 2026-12-05 (SPEC-029).
  - Debt #130; Manuel's posture of 2026-12-05, "Conservadora ya + abogado luego", and his choices of the same day on two of its questions.
  - SPEC-024's Amendment 2026-12-05 (third) on the release's checks (#162), which landed before this SPEC.
- **Authors:** Manuel (project owner; the posture and the two choices of 2026-12-05), Claude Code (proposal and implementation)

## Context

1. **Debt #130** (`docs/debts.md`, row 130) names what the product ships without its notices or its source:
   - the agent's crates, whose notices no Windows asset carries;
   - Caddy's Go modules, named by the proxy's notices without their licences' texts;
   - the base images' GPL packages, named without a source;
   - Next's vendored packages in `next/dist/compiled`, named only through Next's own licence files;
   - five readings of MS-RL that SPEC-024's Amendment 2026-11-14, point 4, left open for the setup.
2. **Manuel's posture,** 2026-12-05 (`docs/handoff-session-105.md`, *After the close*): the most demanding reading of each question, with the notices inside the package and in the release; a lawyer reads them before the first sale.
3. **His choices,** 2026-12-05, in chat, to two questions that gave the options and Claude Code's recommendation:
   - MS-RL's "source code to that file" for the setup: "Fuente completo (Recomendado)". The setup's executable holds Burn's engine with the MSI and `cg-setup.exe` attached, so the most demanding reading reaches their source, and the setup, as a file, is distributed under MS-RL.
   - The base images' GPL packages: "Quitar + fuentes (Recomendado)". The runtime images drop the packages they do not use, and the release publishes the source of those that remain.
4. **What the build has today.**
   - The three Node images carry `/usr/share/doc/cyberguard/THIRD-PARTY-NOTICES`, generated from their Node packages by `.github/scripts/third-party-notices.mjs`; the proxy carries a hand-written one of 11 lines (`deploy/docker/proxy/THIRD-PARTY-NOTICES`).
   - The MSI installs one file, `cg-agent.exe` (`deploy/windows/msi/Package.wxs`), which the release checks (SPEC-024's Amendment 2026-11-14, point 2).
   - The release publishes the licence report, `licences-X.Y.Z.md`, which names each npm package, crate and carried nuget package with its licence, and WiX's texts; and the source archive, `wix-7.0.1-source.tar.gz`, which holds WiX's tree at its pinned commit and the setup's own sources.
5. **Measured on 2026-12-05.**
   - The runtime crates of `cg-agent` and `cg-setup` for `x86_64-pc-windows-msvc`, as the licence check reads them, are 207, each with a licence file in its package, 1.8 MB of files before identical texts are merged.
   - The base images `node:22.23.4-alpine3.24` and `caddy:2.11.7-alpine` hold, under GPL or LGPL, alone or among other licences: `alpine-baselayout`, `alpine-baselayout-data`, `apk-tools`, `libapk`, `busybox`, `busybox-binsh`, `scanelf`, `ssl_client` and `musl-utils`; in the Node image, GCC's `libgcc`, `libstdc++` and `libatomic`; in Caddy's, `libcap` and its tools and `zstd-libs`, each also under BSD-3-Clause, and `libidn2` and `libunistring`, under GPL-2.0-or-later or LGPL-3.0-or-later; these last three are there for `curl` and `libcurl`, under curl's own licence, which Caddy's image carries with `libpsl`, `c-ares`, `brotli-libs` and `nghttp2-libs`.
   - Every image holds `ca-certificates-bundle`, under MPL-2.0 and MIT, its origin `ca-certificates`; the proxy's also holds `ca-certificates`.
   - Alpine files a package's source under its origin, the package database's `o:` field: `libgcc`, `libstdc++` and `libatomic` under `gcc`, `busybox-binsh` under `busybox`, `alpine-baselayout-data` under `alpine-baselayout`, `libcap`'s tools under `libcap`.
   - The two bases are Alpine 3.24 (Node) and 3.23 (Caddy).
   - The proxy's health check runs BusyBox's `sh`, `nc`, `head` and `grep` (`deploy/docker/proxy/Dockerfile`).
   - The Rust toolchain carries the standard library's licences in `share/doc/rust/licenses` and `COPYRIGHT-library.html`; the agent links the C runtime statically (`.cargo/config.toml`).
   - Each pinned WiX package carries `OSMFEULA.txt`.
   - The pinned x64 `burn.exe`'s version resource reads `CompanyName` "WiX Toolset", `ProductName` "WiX Toolset", `FileDescription` "Native component of WixToolset.Burn" and `LegalCopyright` "Copyright (c) .NET Foundation and contributors. All rights reserved."; the setup's reads CyberGuard's in their place, with WiX's copyright line in its own.

## Scope

### In scope

1. **The Windows notices** (§Data contracts §1): one file, generated at the release's build, inside the MSI, inside the setup, and published as an asset.
2. **MS-RL's readings** (§Data contracts §2), each read the most demanding way, the source archive gaining CyberGuard's tree.
3. **The images' notices** (§Data contracts §3): Caddy's modules' texts, Next's vendored packages, and the base images' packages with their source.
4. **The base images' packages under a source-asking licence** (§Data contracts §4): those the runtime does not use removed from every layer, the source of those that remain published.
5. **The release's checks and tests** (§Acceptance criteria).

### Out of scope

- The legal readings' final word, which is a lawyer's before the first sale (Context item 2).
- The commercial licence, which Manuel decides later. The repository stays Apache-2.0.
- The images CyberGuard does not build or publish: Postgres, ClickHouse and Valkey, which the bundle names by digest and the operator pulls from their publishers.
- An SBOM of the Windows assets, which SPEC-024's Amendment 2026-11-14, point 5, does not publish (Manuel's to decide), and Authenticode (ADR-0022 Open question 1).

## Data contracts

### §1 The Windows notices

- **The file,** `THIRD-PARTY-NOTICES.txt`, UTF-8, LF line endings, made by the release's build. Its inputs are the tree of the tag and what the tree pins: the crates by `Cargo.lock`, the Rust toolchain by `rust-toolchain.toml`, WiX's packages by `deploy/windows/pins/pins.json`. The same tree and version give the same bytes. Each text is given as UTF-8 with its line endings normalized to LF; a file that is not valid UTF-8 fails the build. It holds, in this order:
  1. a header naming the version of the build that wrote it and the file's purpose, then CyberGuard's own `LICENSE` and `NOTICE`;
  2. each runtime crate of `cg-agent` and `cg-setup` the licence check reads, sorted by name and version, with its licence expression and the names of its licence and notice files (`LICENSE*`, `LICENCE*`, `COPYING*`, `NOTICE*`, `COPYRIGHT*`), each file's text given once and referred to by every crate that carries it;
  3. the Rust standard library compiled into both executables: the toolchain's `COPYRIGHT-library.html`'s list and the licences' texts in `share/doc/rust/licenses`;
  4. the C runtime linked statically, named as Microsoft's Visual C++ runtime under the Visual Studio licence's terms for distributable code;
  5. WiX's section of §2.
- **A crate with no such file** fails the build, unless its declared licence's standard text is in `.github/scripts/licence-texts/`, which is then given; that directory gains the standard texts such a crate needs (none does today).
- **Inside the package:**
  - the MSI installs the file beside `cg-agent.exe`, as a second component of the same feature, removed with the product. The MSI's build takes the file as it takes the executable; `package-ci`'s builds and the local gate's pass the file the same generator writes for their tree, which runs wherever cargo and the pinned packages are;
  - the setup carries it inside the MSI it carries, and its first page, the theme's `Install` page, says in its text that the product's third-party notices are in `THIRD-PARTY-NOTICES.txt`, installed beside the agent and published with the release; no acceptance is asked, and an unattended run shows nothing. The theme, the repository's modified copy of WiX's, gains that text in `deploy/windows/bundle/theme/CyberGuardTheme.wxl`, which the setup carries as `thm.wxl`.
  - The setup's `UX` is unchanged: SPEC-024's Amendment 2026-12-05 (third) on the release's checks, point 4, keeps its six payloads.
  - The MSI's copy is the file this run built, the asset's bytes.
- **In the release:** an asset of its own, `cyberguard-agent-X.Y.Z-x64-third-party-notices.txt`, byte-identical to the file the MSI carries, made and attested by the agent job as its sixth Windows asset, and in `SHA256SUMS`.

### §2 MS-RL's five readings

Each is read the most demanding way; WiX's section of the file of §1 states each.

1. **A recipient of the setup alone** has the notices inside it, in its MSI, readable once installed, or extracted with WiX's tool, and its first page says where they are and that they are published with the release (§1); in them is where the source is: the release's source archive, by its name and the release's URL. Whether that suffices is the lawyer's reading (Open question 1).
2. **A notice inside the package:** the MSI carries the file of §1, and so the setup does.
3. **The OSMF EULA:** its text, `OSMFEULA.txt` as the pinned packages carry it, is given in full in WiX's section, beside MS-RL's text and WiX's `LICENSE.TXT`.
4. **The engine's version fields:** the setup's executable is Burn's engine, whose version resource the binder rewrites. WiX's section gives the engine's own fields as the pinned `burn.exe` carries them, `CompanyName` "WiX Toolset", `ProductName` "WiX Toolset", `FileDescription` "Native component of WixToolset.Burn" and its `LegalCopyright`, as attribution kept; the setup's `LegalCopyright` keeps WiX's line (SPEC-024's Amendment 2026-11-14, point 10).
5. **"Source code to that file":** the setup's executable, as a file, is distributed under MS-RL. The source archive gains `cyberguard-X.Y.Z/`, the tree of the tag's commit, which holds the source of everything the setup carries: `cg-agent`, `cg-setup`, the MSI's and the bundle's sources. The archive's name does not change.
   - The directory is written as WiX's tree is (SPEC-024's Amendment 2026-11-14, point 3), from git's objects, with pax headers for long paths: every path of the commit's tree, each blob's bytes as the commit holds them, with no line-ending conversion and no attribute applied (`export-ignore` and `export-subst` included), each mode and symbolic link as the tree records it.
   - The release's check recomputes the directory's tree ID from the archive and compares it with the commit's.
   - The whole tree is published, its documents among them; the repository is public already. `cyberguard-setup/`, the setup's sources the Amendment 2026-11-14 gives, stays.

### §3 The images' notices

Each image's `/usr/share/doc/cyberguard/THIRD-PARTY-NOTICES` keeps what SPEC-023's first Amendment 2026-10-26, item 2, gives it, and gains:

- **In the proxy's,** a generated file in place of the hand-written one:
  - each Go module Caddy's binary is built from, by the module list its build information records, with the texts of the licence and notice files of the module at that version, and Go's standard library, by the Go version the binary records, with its licence's text; Caddy itself is the dependency `github.com/caddyserver/caddy/v2` at its release, verified like the others, and the build's main module, `caddy (devel)`, the stub its builder wrote, which has no version or hash, is skipped;
  - the texts are fetched by a script of the repository from the Go module proxy, each module's archive verified against the hash the binary records, and committed under `deploy/docker/proxy/notices/`;
  - the image's build reads the committed texts and fetches nothing; a test compares the committed module list with the built binary's.
- **In the dashboard's,** each package vendored under the installed `next` package's `dist/compiled`, at any depth: each directory that holds a `package.json`, scoped ones under `@<scope>/` among them, and each directory that holds a licence file but no `package.json`; files a vendored package ships under licences of their own, such as fonts, are named with their licence files. Each is given with its name, its version when its `package.json` gives one, its declared licence and the texts of its licence files. A vendored package with no licence file gets its declared licence's standard text. A directory whose `package.json` names no package and no licence, such as `@babel/runtime/helpers/esm`, is part of its nearest ancestor package and takes that package's licence. One with neither a licence file nor a declared licence otherwise takes its licence from a reviewed table in the repository, which names the package, its upstream and the licence that upstream states: today `babel-packages`, `constants-browserify` and `querystring-es3`. One in none of these fails the build. `.github/scripts/licence-texts/` gains the standard texts the vendored packages' declared licences need (today Apache-2.0, BSD-3-Clause and CC0-1.0 beside ISC and MIT); a package given BSD-3-Clause's standard text is named with the copyright its `package.json` states, or, with none, as having stated none.
- **MPL's scope.** §4 publishes the source of operating-system packages. A Go module or a Node package under MPL is given its licence's text in the notices, and its source is the module's or the package's own published source, which the notices name.
- **In every image's,** the operating-system packages the published image holds, each with its name, version, origin and licence as its package database records them, and, for each package §4 publishes the source of, the name of the release's asset that holds it.
- **Where they are made.** Each image's notices are generated from its final filesystem, after §4's removal, so that they name what the image holds; the Node images generate theirs in the build stage today.

### §4 The base images' packages under a source-asking licence

- **Removed, from every layer.** Each published image holds none of the packages its process and its health check do not use: at least `apk-tools`, `libapk`, `scanelf`, `ssl_client` and `musl-utils`; in the proxy, also `libcap`'s tools after `setcap`, `curl` and `libcurl`, and each library no remaining package needs.
  - A removal in a later layer leaves the package in the base image's layers, which the image distributes. So the final image is built from a root filesystem from which the packages were removed, copied into an image of its own (`FROM scratch`), not on top of the base image's layers.
  - The image's notices still name the base image by its reference and digest (SPEC-023's first Amendment 2026-10-26, item 2): the pinned stage whose root filesystem the final image copies.
  - The final stage restates what the base image set and the image needs: its environment, user, working directory, exposed ports, entry point (the Node images' `docker-entrypoint.sh`), command and health check.
  - The images job builds, pushes and attests each image as it does today (SPEC-023 §Operational §12).
  - BusyBox stays: the proxy's health check runs it, and the Node images' entry point, the base image's `docker-entrypoint.sh`, is a shell script. So does every package a removal would break; the image tests say which.
- **Their source.** The release publishes `cyberguard-image-sources-X.Y.Z.tar`, an asset of its own in `SHA256SUMS`, attested as the bundle is. The images job makes it before it builds any image, from the pinned base images' package databases less the packages each Dockerfile removes, so that the asset exists before any image is published. After each build, and before it attests the image, it checks that the image's package database holds no package under those licences outside the asset, which also catches a package a Dockerfile adds; a failure stops the job with that image pushed and not attested, and the release, whose publish job needs the images job, is not created. The job uploads the asset as its artifact, and the publish job publishes it with the others. For each package that remains in any of the four images under a licence that asks for its source, GPL, LGPL or MPL, alone or among other licences, it holds Alpine's source for that package's version, once for each origin:
  - the directory of the package's origin in Alpine's `aports` repository, at the commit of the image's Alpine branch whose `APKBUILD` gives that version and release;
  - the upstream files its `APKBUILD` names, each verified against its `sha512sums` entry.
- **The release fails** when a package's source cannot be fetched or does not verify.
- **A residual.** The `APKBUILD` comes from Alpine's repository over HTTPS, unpinned beyond its version. A compromised source could make the published source differ from what Alpine built. The images' binaries, which come from the pinned base images, are unaffected.

## Operational

1. **Where each part is made.** The Windows notices by the release's script in the agent job, on Windows, beside the licence report it takes from the licence job; the images' notices by each image's build; the image sources by the release's images job, from the pinned base images' package lists, before it builds.
2. **Network.** The release already fetches WiX's source (SPEC-024's Amendment 2026-11-14, point 3); it also fetches Alpine's sources. The images' builds fetch nothing more than today.
3. **Size.** The image sources weigh about 100 MB, GCC's source most of it. The Windows notices file weighs under 1 MB once identical texts are merged.
4. **The documents and the notes.** `docs/operations/install.md`'s list of the release's assets and `release.yml`'s release notes name the two new assets; the licence report keeps its WiX section.
5. **The dry runs.** `package-ci`'s release job and `deploy-ci`'s release dry run make and check each part, as they make the assets today.

## Acceptance criteria

- **notices_ac_001 (the Windows file).** The release's build writes `THIRD-PARTY-NOTICES.txt`:
  - it names every crate of the licence check's set, each with its files' texts;
  - it holds the Rust standard library's and WiX's sections;
  - two builds of the same tree write the same bytes;
  - a crate with neither a licence file nor a known standard text fails the build.
- **notices_ac_002 (inside the package).** The MSI's `File` table holds `cg-agent.exe` and `THIRD-PARTY-NOTICES.txt`, the latter byte-identical to the asset. The release's checks assert it, in place of point 2's "holds one file". The setup's MSI payload is the MSI asset, so it carries the same file; the theme's `Install` page names it.
- **notices_ac_003 (WiX's section).** It holds MS-RL's text, WiX's `LICENSE.TXT`, `OSMFEULA.txt` byte-identical to the pinned packages', the engine's four fields as the pinned `burn.exe` carries them, and the source archive's name.
- **notices_ac_004 (the archive).** The source archive holds `cyberguard-X.Y.Z/`, written as §2 item 5 says, whose recomputed tree ID is the tag commit's; a file changed, missing, or converted to CRLF fails the release's check.
- **notices_ac_005 (the proxy).** The image's notices name every module the built Caddy binary's build information lists, each with its texts; a test fails when the committed list and the binary's differ.
- **notices_ac_006 (the dashboard).** The image's notices name every vendored package of §3 under the installed `next` package's `dist/compiled`, the build's, at any depth, scoped packages and directories with a licence file but no `package.json` among them, each with its texts or its licence's standard text.
- **notices_ac_007 (the base images).** In each built image, no layer holds a file of a removed package, the image's process and health check run, and the notices name each operating-system package the image holds; each one under GPL, LGPL or MPL has its origin's source in the image-sources asset, which a test lists against the four images' package databases.
- **notices_ac_008 (the release).** The release's notes name the notices asset and the image-sources asset; `SHA256SUMS` covers both.

## Test scenarios

- The generators' unit tests: synthetic crates, a crate without a file, identical texts merged, a deterministic output.
- `deploy/windows/test/` and the release matrix: the MSI's two files, the archive's CyberGuard tree, each refused when changed; the theme's `Install` page text.
- `deploy/docker/test/`: the proxy's and the dashboard's notices; the removed packages; the image-sources asset in the release dry run.
- Each check is seen refusing a case made for it before its code lands (CLAUDE.md's control §1).

## Risks

| Risk | Mitigation |
|---|---|
| An upstream source of an Alpine package moves | The release fails before it publishes; the fetch takes the `APKBUILD`'s listed mirrors |
| A removal breaks an image | The image tests run each image's process and health check |
| A Caddy update changes its modules | The test of notices_ac_005 fails until the script regenerates the texts |
| The notices file grows with the crates | Identical texts are merged; its size is a check line of the build |

## Open questions

1. **The lawyer's reading** before the first sale may narrow any of §2's readings, or the image sources' form; each would be an amendment. Reopen: the lawyer's opinion.
2. **The commercial licence** may make MS-RL's reach over the setup a reason to change the packaging, for instance a container beside the setup instead of inside it. Reopen: Manuel's licence decision.

## Decision record

1. **One notices file for every Windows binary,** inside the MSI, inside the setup and as an asset. Discarded: a file per binary, the same crates repeated; the licence report alone, which carries no text of the crates' licences.
2. **The setup names the notices on its first page, with no acceptance; the file rides in its MSI.** Discarded: a licence to accept, which the product's own licence does not ask; a seventh `UX` payload opened by a link, which the standard bootstrapper application opens only through its licence control and its acceptance, and which would reopen the `UX` that SPEC-024's Amendment 2026-12-05 (third) closes.
3. **CyberGuard's tree in the existing archive** (Manuel's choice). Discarded: a detached container, with which the setup would no longer be one file; the archive as it is, which is not the most demanding reading.
4. **Caddy's modules' texts committed, fetched by a script, checked by a test.** Discarded: a fetch at each image build, a network input of every build; building Caddy from source, which SPEC-023's first Amendment 2026-10-26 discarded.
5. **Unused GPL packages removed from every layer, the rest's source published** (Manuel's choice), with MPL's added under the posture. Discarded: a written offer for three years, an operational duty; publishing the source of every package as it is, which ships packages no process uses.
6. **The stores' images out of scope:** CyberGuard neither builds nor publishes them.

## Effect on other documents

- **SPEC-023:** its first Amendment 2026-10-26, item 2, reads with §3: the notices name the base image's packages and their source's asset, and the proxy's notices are generated; deploy_ac_019 gains notices_ac_005 to notices_ac_007; the release's assets gain the image-sources asset. Its *Discarded* record stands.
- **SPEC-024:** its Amendment 2026-11-14's point 2 reads with notices_ac_002 (the MSI's two files), point 3 with §2 item 5 (the archive's CyberGuard tree), point 4's five open readings with §2, and points 1, 5 and 6's assets with §1's notices asset; its Amendment 2026-12-05 (third) on the release's checks keeps its six `UX` payloads. Its Amendment 2026-11-12 (second)'s chain is unchanged.
- **SPEC-024's Amendment 2026-12-05 (third) on the release's checks** says that nothing is added to the setup, the MSI or the delivery: that holds of its own checks. This SPEC adds the MSI's second file and two assets.
- **Debt #130** closes with this SPEC's implementation, the lawyer's reading staying before the first sale.

## Amendment 2026-12-05: the images' half, its readings

What surfaced it: the implementation of §3 and §4 (Session 109) and the readings round 7's list B left to it (`docs/handoff-session-106.md`, *The reviews*). Points 1 and 2 are packaging, Manuel's: he chose them on 2026-12-05, in chat, from the options Claude Code gave, "Mantener los de datos (Recomendado)" and "Quitarlos (Recomendado)". Points 3 to 5 are Claude Code's: each carries out a reading §3 already makes, the most demanding way under Manuel's posture (Context item 2), and narrows none.

1. **§4, what the process and the health check do not use.** The removal takes the tools neither runs and the libraries no remaining package needs. The data packages stay: `alpine-baselayout` and `alpine-baselayout-data`; `alpine-release` and `alpine-keys`, whose `/etc/os-release` and `/etc/alpine-release` identify the system, so that a scanner can match the image's packages to Alpine's advisories; `ca-certificates-bundle`; and `mailcap`. Measured on the pinned bases on 2026-12-05:
   - the Node images keep 10 of their base's 19 packages: `alpine-baselayout`, `alpine-baselayout-data`, `alpine-keys`, `alpine-release`, `busybox`, `busybox-binsh`, `ca-certificates-bundle`, `libgcc`, `libstdc++` and `musl`. `node` links `musl`, `libstdc++` and `libgcc` alone. They remove `apk-tools`, `libapk`, `scanelf`, `ssl_client`, `musl-utils`, `libatomic`, `libcrypto3`, `libssl3` and `zlib`;
   - the proxy keeps 9 of its base's 32: `alpine-baselayout`, `alpine-baselayout-data`, `alpine-keys`, `alpine-release`, `busybox`, `busybox-binsh`, `ca-certificates-bundle`, `mailcap` and `musl`. Caddy's binary is static. It removes the other 23: §4's list with `curl` and `libcurl`; `libcap`, its tools `libcap-getcap`, `libcap-setcap` and `libcap-utils`, and its library `libcap2`; `ca-certificates`; and the ten libraries only removed packages needed (`brotli-libs`, `c-ares`, `libcrypto3`, `libidn2`, `libpsl`, `libssl3`, `libunistring`, `nghttp2-libs`, `zlib` and `zstd-libs`).
2. **npm, npx, Yarn and Corepack.** The Node images' pruned root holds none of them: not `/usr/local/lib/node_modules`, `/opt/yarn-v<version>`, or their commands in `/usr/local/bin`. No process, health check or runbook runs them. The notices' line on the base image's software names Node.js and the Alpine Linux packages; §3 names each of those packages.
3. **§3, the dashboard's vendored packages.**
   - The reviewed table is `.github/scripts/vendored-licences.json`. It names the version of `next` it was reviewed for. A build whose `next` is another version fails until the table is reviewed again. So does a table entry that no vendored directory matches.
   - A vendored file under a licence of its own with no licence file beside it is named in the table with its licence. Today that is the font `@vercel/og/noto-sans-v27-latin-regular.ttf`, under OFL-1.1. The font's name table must state the licence description and URL the table records, a description the table records as none being none in the font. The notices give the copyright the name table states, and that licence's standard text, which `.github/scripts/licence-texts/` gains. A font the table does not name fails the build.
   - A symbolic link under the vendored directory fails the build.
4. **The texts.** Every licence or notice file an image's notices give is read as UTF-8: a byte order mark is dropped and the line endings made LF. One that is not UTF-8 fails the image's build, as §1's does the Windows file, so that the notices give its text.
5. **MPL's scope, the source the notices name.** A Node package or a Go module is under MPL when its declared licence names MPL or a licence file's text does, anywhere in the file. For each, the notices name a source:
   - a Node package: its package as the npm registry publishes it;
   - a vendored package: the table's source, with its integrity;
   - a Go module: its archive on the Go module proxy.

Effect:

- §3 and §4 read with these points.
- The acceptance criteria are unchanged but for notices_ac_007: its "no layer holds a file of a removed package" also covers the files of npm, npx, Yarn and Corepack, which are not packages of the image's package database.
- Points 3 to 5's failures and lines are the generators' tests' (§Test scenarios), each seen refusing its case; notices_ac_006's test reads the dashboard's MPL sources and its font's line.
- SPEC-023's first Amendment 2026-10-26, item 2, names the base image's software as "Node.js, npm, Yarn, Corepack and the operating system's packages" (`SPEC-023-production-deployment.md:473`). For the Node images that list reads: Node.js and the operating system's packages. The proxy's list is unchanged.

## Amendment 2026-12-27 (SPEC-039): a fifth image

What surfaced it: SPEC-039's pull request 5 adds the image `ai` to the release.

1. **§3 and §4** hold for five images. `ai` is a Node image: its notices are made as ingest's and the api's, from the packages it ships and the packages of its root. Its pruned root is the other Node images', from the same base and digest, and keeps the same 10 packages (the Amendment 2026-12-05, points 1 and 2).
2. **The image-sources asset** is made from the five Dockerfiles, and each image is checked against it.

Effect: notices_ac_005 to notices_ac_007 read the fifth image as they read the other Node images. No package enters by it that ingest's image or the api's has not.

## References

- [SPEC-023](SPEC-023-production-deployment.md), [SPEC-024](SPEC-024-agent-installer-service.md) — the images, the Windows package and the release.
- MS-RL; GPL-2.0 §3; the OSMF EULA v1.1 (`OSMFEULA.txt`); Alpine's `aports`; the Go module proxy protocol.
