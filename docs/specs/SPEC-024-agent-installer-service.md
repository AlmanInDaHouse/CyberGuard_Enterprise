# SPEC-024: Windows agent installer, service lifecycle and key custody

- **ID:** SPEC-024
- **Title:** Windows agent installer, service lifecycle and key custody
- **Status:** Accepted
- **Depends on:** ADR-0008 (the startup reclaim of the ETW session), ADR-0010 (the packaging SPEC expressly supersedes its installation posture), ADR-0022 (F2, key custody and release protection), SPEC-001, SPEC-002, SPEC-003, SPEC-017, SPEC-019, SPEC-020 and SPEC-023.
- **Authors:** Manuel (project owner), Claude Code (design and implementation)

## Context

At `f07fa39`, `cg-agent` is an operator-launched process. `main.rs` reads
`--config`, logs to stdout and waits for Ctrl+C. No installer, SCM dispatcher
or service registration exists. `identity.rs` writes identity files and then
sets a DACL admitting the enrolling user's SID and SYSTEM. Machine-scope
DPAPI does not prevent that user's unelevated processes decrypting a readable
blob (#87, threat-model R1). The enrollment request and both heartbeat paths
use Cargo's version, independently of the release tag (#131).

This is F2's implementation contract, not evidence that these gaps are fixed.
ADR-0010 §Decision part 2 and §Compliance explicitly delegate the production
installation posture to a packaging SPEC: LocalSystem, MSI, service recovery
and logging. This SPEC exercises that provision without editing the ADR or
changing its elevated privilege baseline. Its accompanying SPEC amendments
identify the older clauses it supersedes. The service still runs the existing
secure capture and delivery path; it adds no sensor or remote command channel.

## Scope

### In scope

- Windows x86-64 installation, repair, upgrade and uninstall; one setup `.exe`
  containing an MSI, with an interactive and unattended route.
- A LocalSystem Windows service, automatic startup, bounded stop and failure
  recovery, local diagnostics and private rotated JSON logs.
- SYSTEM custody from creation of the installed identity, its parent directory
  and temporary files; explicit handling of legacy manual installations.
- One release version across installer, binary, enrollment and heartbeats.
- Executable lifecycle/security tests, the Windows validation matrix and the
  endpoint portion of the installation/upgrade runbooks.

### Out of scope

- Certificate renewal, revocation and server enrollment hardening (#88/#89)
  remain F4. No automatic re-enrollment on an expired or broken identity.
- Dashboard pages, invitations and the enrollment-token UI remain F3. Before
  those pages exist, use SPEC-023's administrative token-issuance command.
- Automatic product updates, remote execution, a new telemetry class, a disk
  event buffer, multiple agents on one host, non-Windows production agents,
  tamper resistance against an elevated administrator or SYSTEM.
- Authenticode purchase/signing remains ADR-0022 Open question 1, to reopen
  before publication. No release tag or publication is authorized by this SPEC.

## Data contracts

### 1. Artifacts and version (#131)

The product tag remains `vX.Y.Z`. In a release build the exact `X.Y.Z`, without
`v`, is the agent's version. A build-only input `CG_RELEASE_VERSION` supplies
it; this is not an operator/runtime environment variable. A build with that
input malformed or empty fails. A release job must supply it from the tag,
require an exact match and reject an absent input before packaging. A build
without the input reports `<Cargo package version>-dev`; it must not silently
masquerade as a product release. Rebuilding after changing or removing the
input must refresh the embedded value, including in the same target directory.

The same embedded value appears in `cg-agent --version`, enrollment's
`agent_version`, both heartbeat paths' `agent.agent_version` and lifecycle
version fields. The envelope and CGES schema versions remain independent.
`--version` requires no config, network, identity, service or elevation.

The existing raw executable asset
`cg-agent-<version>-x86_64-pc-windows-msvc.exe` remains. Add
`cyberguard-agent-<version>-x64-setup.exe` and
`cyberguard-agent-<version>-x64.msi`. The setup contains that MSI and the MSI
contains that exact raw executable; no endpoint toolchain or network download
of installer components is required. Publish SHA-256 entries and provenance
for all three, tied to the same source revision. Verify the outer artifacts
and the installed binary against those digests. These additions extend
SPEC-023's release asset list; they do not replace the server bundle.

MSI `ProductVersion` is `X.Y.Z`; PE numeric file versions use `X.Y.Z.0`, with
the product string `X.Y.Z`. Packaging rejects versions outside MSI's limits
(major/minor 0–255, patch 0–65535), rather than truncating, wrapping or
inventing a second product version. Development builds are not publishable
release packages. The MSI upgrade family is stable across releases; a higher
version replaces the installed product, and a lower one is refused.

### 2. Installed paths, identity and configuration

Resolve Windows' machine directories through the OS, not a caller-controlled
environment variable. Default locations:

| Object | Location | Access policy |
|---|---|---|
| Binary | `%ProgramFiles%\CyberGuard\Agent\cg-agent.exe` | SYSTEM and elevated Administrators may write; ordinary users may read/execute |
| Configuration | `%ProgramData%\CyberGuard\agent\agent.toml` | SYSTEM owner; protected DACL, SYSTEM and Administrators only |
| Server trust anchor | `%ProgramData%\CyberGuard\agent\server-ca.pem` | Same as configuration; only the product uses this trust store |
| Identity | `%ProgramData%\CyberGuard\agent\identity\{cert.pem,key.dat,identity.json}` | SYSTEM owner and SYSTEM-only protected DACL |
| JSON logs | `%ProgramData%\CyberGuard\agent\logs\agent.jsonl` and archives | SYSTEM owner; SYSTEM writes, elevated Administrators may read |

The private data root and its parents within `CyberGuard` must prohibit
unprivileged creation, replacement, deletion and ACL/owner changes. Identity
directories admit SYSTEM only; configuration/staging directories admit SYSTEM
and Administrators only. No individual enrolling-user ACE is installed. A
filtered administrator token has no access through the Administrators ACE,
and must not gain owner rights through the enrolling user's SID. Elevated
administrative maintenance remains possible; it is not a threat boundary.

The config uses the existing TOML fields and defaults. Installed mode requires
`[enrollment]`, explicit HTTPS enrollment and heartbeat URLs, an explicit
server trust-anchor file, and the fixed absolute identity paths above. It
rejects a plain/test path, relative paths or a path escaping the private
data tree. Installation takes the hostname from Windows; the server-issued
UUID remains authoritative. Until enrollment, the existing required
`agent.id` field is a generated UUIDv7 placeholder, never a claimed enrolled
identity. No private key or identity comes from the installer package.

### 3. Operator interface and service state

The setup wizard elevates before writing machine state. It takes the two
URLs, the server trust-anchor PEM and its expected SHA-256 fingerprints,
obtained independently through SPEC-023's CA distribution procedure, and a
masked enrollment token. A mismatched fingerprint is a failure, not a prompt
to trust the network certificate. It does not add roots to Windows' global
trust store or modify firewall, audit policy or antivirus settings.

The unattended route accepts a bootstrap TOML file path (the existing config
fields plus `setup.trust_anchor_sha256`, a nonempty array of `sha256:` followed
by 64 lowercase hexadecimal digits), never a token
in argv, MSI properties or environment. It requires a regular local file
whose owner/DACL exclude unprivileged access, including the enrolling user's
filtered token; creation instructions must establish protection before
writing the token. Read it without echo, copy into the protected destination
without an exposure window, and leave deletion of the operator's original to
the documented operator procedure. Do not silently delete arbitrary inputs.
Each fingerprint is over one certificate's DER, as in SPEC-023's export;
the list must match exactly the distinct certificates in the trust-anchor
file, with no extra unverified root. A trailing export fingerprint line is
not a substitute for the independently obtained list. Setup supplies the
fixed installed paths, hostname and placeholder ID rather than accepting a
bootstrap override of them. The installed TOML contains no `setup` table. UI and unattended
inputs follow the same validation and secret-handling rules.

The service name is `CyberGuardAgent`, display name `CyberGuard Agent`,
account `LocalSystem` (SID `S-1-5-18`), own process, automatic start without
an interactive desktop. Its command line is the quoted absolute binary path,
`--service`, and `--config` with the quoted fixed absolute config path. No
token or secret appears in the service configuration. Only SYSTEM and
elevated Administrators may change, start, stop or delete the service;
ordinary users may query status. The ordinary console CLI remains available
for development and regression tests; `--service` requires a real SCM launch
and cannot silently fall back to console mode.

## Operational

### 1. Installation and enrollment

Validate platform, elevation, input protection, versions, paths and existing
installation state before changing the host. Refuse a conflicting service,
untrusted/pre-existing data directory, unsupported platform or reparse-point
destination without following it or overwriting it. A legitimate existing
installation is managed through the repair/upgrade route below. Resolve and
check paths with handles so a path swap between checking and writing cannot
redirect privileged writes; reject hard-linked destination files too.

The MSI installs machine-owned files and service metadata transactionally.
Enrollment happens after package commit, in the service as SYSTEM, not in an
MSI action or the administrator's process. On enrollment failure the package
remains installed with an explicit pending/failed configuration state; do not
report operational success or roll back a server-side enrollment as though it
were a local transaction. Retrying setup/configuration must not create a second
identity when a complete valid identity already exists.

SCM `RUNNING` means local initialization succeeded and the supervisor can
receive controls. It does not prove connectivity, enrollment or capture.
The wizard distinguishes installed, enrolling, operational and failed; it
reports operational only after identity persistence, capture startup and an
acknowledged secure heartbeat. With a reachable nominal server and valid
inputs this occurs within 60 seconds after configuration is committed. A
timeout shows the pending/failure reason and a safe retry procedure, without
claiming that F3's not-yet-built dashboard has displayed anything.

### 2. Key custody and failure atomicity (#87)

Keep Ed25519, zeroized key buffers and machine-scope DPAPI. The protection
against an ordinary local user is the filesystem access boundary, not DPAPI
alone. Create a SYSTEM-owned protected directory before writing any sensitive
byte. Every new identity file, token-bearing config, replacement, staging file
and backup has its final restrictive access at creation. Tightening an ACL
after a broad file write is not sufficient. Check existing ownership, DACLs,
type and containment before reading secrets or modifying files; invalid
custody fails closed before enrollment or network delivery.

Identity persistence commits a complete, mutually consistent set of cert,
DPAPI key and metadata, or leaves a detectable incomplete state. Check that
the certificate public key matches the private key and metadata fingerprint,
and that its agent identity matches the stored `agent_id`. A partially written,
corrupted or mismatched identity never triggers automatic fresh enrollment,
never overwrites a valid identity and never reaches heartbeat/capture. The
failure identifies the repair action without exposing keys or tokens. A
consumed token plus lost enrollment response can still require a new token
and server-side cleanup; F2 does not invent an idempotent enrollment protocol.

Token removal remains SPEC-002 FR-014's best-effort operation after successful
persistence. A failure leaves only an already-consumed token in protected
storage and emits a redacted warning. The atomic rewrite must retain the
same owner/DACL; startup ignores a stale token when identity is valid.

For an existing manual installation, default setup refuses to adopt or erase
its identity. A documented, explicit elevated migration on the same host may
stop the manual agent, verify its three identity files and trust configuration,
and transfer them through private staging into SYSTEM custody before starting
the service. It preserves agent ID and key fingerprint, and verifies old
product-owned copies are removed with the operator's explicit migration
choice. Failure preserves a recoverable original and leaves the service
stopped. Copied keys on another host are not a migration mechanism.

Migration cannot recall copies previously read by the enrolling user's
processes. Disclose that residual R1 exposure and the need for F4's credential
replacement/revocation work when compromise is suspected. #87's implementation
evidence must distinguish fresh installation from legacy migration; neither
the contract nor a narrower ACL proves that an old key was never stolen.

### 3. Service lifecycle and logging

The SCM entry point invokes the same secure runtime as the console path,
without requesting additional privileges or changing security context at
runtime. It reports start/stop pending progress with bounded wait hints,
accepts STOP and SHUTDOWN once running, and reports terminal status accurately.
Control handlers signal shutdown promptly; they do not block on HTTP or capture
teardown. No pause/continue support is advertised. Failure before capture is
visible in local diagnostics, not a permanently pending service.

STOP uses SPEC-017/SPEC-020's ordering: stop logon subscription and ETW capture,
then one best-effort final `going_offline` send and log undelivered events.
Service shutdown has a 60-second total deadline, including the final request;
if the normal request timeout would exceed the remaining budget, bound it by
that budget. On expiry log the incomplete stop and report failure, never a
clean drain. Windows may terminate earlier during OS shutdown; no lossless
shutdown or persistent queue is promised. Normal stop leaves no agent session
or subscription, and a second start succeeds. Deliberate stop/uninstall does
not trigger automatic recovery.

Unexpected process death restarts after 60 seconds, then 120, then 300 seconds
for subsequent failures, resetting the failure count after a day without
failure. Transient initial enrollment/network failure retries without a tight
loop (at least 60 seconds between exhausted enrollment rounds), and stop stays
responsive while waiting. Invalid config, rejected tokens, corrupted identity,
failed custody or trust and missing capture privilege require operator action;
they do not trigger endless enrollment, key replacement or silent plain HTTP.
The existing console exit codes remain; service diagnostics expose the same
cause through SCM status and the Windows Application Event Log.

Only one production capture instance may run on a host. Service and console
startup must reject a second live instance before it can reclaim that
instance's fixed ETW session. Crash recovery may reclaim an orphan after
establishing no live product instance owns it. Run elevated marquees with the
installed service stopped, or on a separate machine, never by killing an
unidentified ETW session on a development host.

Service logs are UTF-8 JSON lines: one active file limited to 10 MiB and five
archives of at most 10 MiB each, rotated without broadening access. An oversized
record is replaced by a bounded diagnostic, not split into invalid JSON.
Register source `CyberGuardAgent` in Windows' Application log for lifecycle and
fatal diagnostics, including failures before file logging. Secrets, full
config, private-key bytes, token values and raw telemetry payloads are excluded
at every log level, including bootstrapper/MSI verbose logs. File logging
failure at startup prevents operational success; persistent runtime write
failure emits a bounded Event Log diagnostic and stops with failure, without
silently continuing indefinitely. Windows controls Event Log retention; local
rotation is a space bound, not the server's year-long retention policy.

### 4. Repair, upgrade, uninstall and rollback

Same-version repair restores package-owned binary/service metadata and checks
custody without resetting configuration, anchor, agent ID or keys. Upgrade
verifies new artifacts first, stops the service and proves it stopped before
replacing files. It preserves those same data and rolls back binaries and
service metadata if the package transaction fails. Validate rollback of each
supported adjacent version pair before shipping an upgrade; a same-version
test is not that evidence. Refuse downgrade and incompatible data formats
before stopping a healthy service; no automatic downgrade or auto-update.

A failure to restart after a committed upgrade is reported as installed but
unhealthy, with a recovery procedure; it is not proof that an older binary
can read data already changed. This phase introduces no identity format
migration. Interrupted maintenance must be recoverable without re-enrollment
and must never leave the service pointing into temporary or user-writable
locations. Do not restart the computer automatically; surface a required
reboot separately from successful service startup.

Default uninstall stops and removes the service and binaries, preserving the
private data/config/logs with their ACLs for a reinstall. Explicit purge is a
separate elevated, deliberate operator choice: remove only validated
product-owned paths, never follow junctions or remove arbitrary configured
paths. It removes local identity, not the server's agent or retained events,
and is not secure erasure or certificate revocation. Reinstall with preserved
valid state loads the same identity without using a token. Document the
network-data-loss window during maintenance and the lack of offline buffering.

### 5. Release and validation boundaries

The package sources belong under `deploy/windows/`. Build tooling must be
pinned, licence-reviewed and recorded before use; this contract adds no agent
dependency and does not authorize a paid tool or certificate. Prefer the
existing Win32 binding for SCM and filesystem calls over another elevated
runtime dependency. Local tests/dry runs publish nothing. The release workflow
must check version agreement and package contents before publication, with
the existing licence gate and least-scoped permissions preserved.

The endpoint runbook must include read-only inspection of the effective
logon audit policy and the host's existing crash/memory-dump configuration,
including centrally managed settings where applicable. A working Security-log
subscription does not establish that logons are audited. Record absent or
unknown audit coverage and the possibility of secrets in externally produced
dumps; do not report either as a verified protection. No product dump
generator/uploader or host-policy mutation is introduced here. The inherited
architecture questions about automatic audit-policy reporting and dump policy
remain explicitly reopened below, not silently treated as resolved.

Keep the active release-tag freeze. F2 completion requires its code, tests,
runbooks and endpoint evidence; first public release additionally waits for
F3/F4, #130 and Manuel's explicit publication approval. Positive published
provenance and the timed <30-minute install remain first-release evidence.

## Acceptance criteria

Each `install_ac_*` is a required outcome, not an assertion that a test already
exists. A contract-only change closes neither #87 nor #131.

| ID | Observable acceptance condition |
|---|---|
| install_ac_001 | Setup/MSI install per-machine on Windows x64; one automatic LocalSystem service points at the quoted protected binary/config; an ordinary user cannot change its control/configuration or binary. |
| install_ac_002 | Interactive and unattended routes validate the same inputs; wrong anchor fingerprint, HTTP, unsafe paths and unsafe bootstrap ACLs fail before enrollment. No token appears in process argv, environment, MSI properties or logs. |
| install_ac_003 | With a real ingest and valid token, fresh service installation enrolls once, persists identity under SYSTEM and acknowledges its first secure heartbeat with capture active within 60 seconds of configuration commit. No interactive session is required. |
| install_ac_004 | A different standard user and the enrolling administrator's filtered token cannot read/decrypt, replace, delete, take ownership through owner rights, or change the ACL of identity/config/staging files; SYSTEM can use the identity. Check effective access as well as full owner SIDs/DACLs. |
| install_ac_005 | Observing file creation/replacement and injecting persistence/ACL failures exposes no broadly readable intermediate secret; partial/mismatched state fails closed, sends no heartbeat and does not re-enroll or destroy an existing valid identity. |
| install_ac_006 | Reboot and service restart preserve agent ID/key fingerprint; the service runs without the installer user's session. Token hygiene and a failed hygiene rewrite preserve restrictive access and disclose no token. |
| install_ac_007 | STOP/SHUTDOWN during normal delivery, initial enrollment and retry waits is responsive, follows capture teardown/final-send ordering and terminates within the 60-second deadline; a stalled final request yields truthful failure/loss diagnostics. Normal stop leaves no agent ETW session and permits restart. |
| install_ac_008 | In an isolated Windows machine, crash recovery follows 60/120/300-second delays and reset policy; intentional stop does not restart. Permanent configuration/identity/trust failures do not loop or re-enroll. |
| install_ac_009 | A concurrent console/service instance fails before reclaiming the live instance's ETW session; an orphan after a crash is recoverable without affecting another application's sessions. |
| install_ac_010 | Rotation limits the JSON files to one active plus five archives of 10 MiB each, with valid bounded JSON and unchanged protection; disk/write failures and pre-logger failures have redacted Application-log diagnostics and truthful service status. |
| install_ac_011 | Repair and a tested adjacent-version upgrade preserve config, CA, ID and key; injected transaction failure restores the previous binary/service. Downgrade, unsafe pre-existing paths and incompatible state are refused without corrupting a healthy installation. |
| install_ac_012 | Default uninstall preserves protected data and reinstall reuses it without enrollment; explicit purge removes only owned data and never follows a reparse point. Neither claims server revocation or remote deletion. |
| install_ac_013 | Legacy installation is refused by default; explicit same-host migration preserves ID/key and restricts all remaining product-owned copies. Failure leaves recoverable original state and a stopped service. Document prior-copy exposure. |
| install_ac_014 | With a fixture release version different from Cargo's, CLI, enrollment, plain and secure heartbeat and lifecycle fields all match that version. Without the build input they all report the documented dev value. Rebuild changing/removing the input proves it is not cached stale. |
| install_ac_015 | Release packaging rejects absent/invalid/mismatched/out-of-range versions; setup, MSI and installed/raw binary have the same product version and contained agent-payload digest (outer package hashes differ). All required asset checksums/provenance subjects are present; a modified or unattested artifact fails verification. |
| install_ac_016 | Endpoint runbook commands execute against the packaged artifact, including failure/recovery paths and read-only audit/dump-policy inspection. Record absent/unknown audit coverage and external dump exposure, OS/build, privileges, versions, package/binary SHA-256, source/tree, results and cleanup. Windows 11 evidence does not substitute for Windows 10 or Server 2019 (#59). |

## Test scenarios

- Unit/portable integration: config and version validation, lifecycle state
  transitions, injected shutdown deadlines, log rotation and secret redaction
  (001/002/007/010/014/015). Exercise behavior, not text-matching this SPEC.
- Windows integration as real SYSTEM and restricted user tokens: actual SCM,
  machine DPAPI, NTFS access/ownership, installation transactions and path-race
  fixtures (001–002, 004–013). Tests may use isolated temporary roots; that does
  not enable an operator to redirect the production service's private paths.
- Real Windows plus ingest/Docker: enrollment, all three existing capture
  classes, acknowledgements, stop and reinstall/upgrade continuity
  (003/006/007/011/013). Run the existing full elevated capture/detection gate
  as well; a mock-only SCM test is insufficient. Resolve #4/#37's marquee
  fixture evidence/drain issues with the first capture/gate implementation.
- Disposable Windows VM: reboot, killed service, interrupted MSI, rollback
  and disk-failure experiments (006–013). Manuel runs the elevated experiments;
  do not reboot the development host or change its Event Log service for #50.
  A dead Security-log subscription experiment remains #50 until actually run.
- Packaging CI: build/install/extract/repair/uninstall and verification failures
  with fixture versions (011/012/014/015). Real published verification remains
  separate from a local checksum or negative unattested fixture.
- Compatibility record: exercise the above endpoint paths on Windows 11,
  Windows 10 and Windows Server 2019, recording exact editions/builds. Do not
  claim all newer OS releases tested, or vendor support from product testing.
  #59 remains open until the two missing platforms have execution evidence.

Before each implementation, write acceptance tests from these criteria and
observe the missing-behavior failures locally. Push only green commits, with
the complete applicable workspace/package gate, fresh-context review and
CLAUDE.md's elevated evidence where required. #46's unified evidence rule
applies; documentation of a future gate is not gate evidence.

## Risks

- LocalSystem compromise still defeats endpoint custody. This adopts the
  production posture expressly anticipated by ADR-0010, not privilege isolation
  from a malicious administrator. No new risk is accepted by this text.
- An ordinary user who previously copied a legacy DPAPI blob may already have
  the key. Migration and restrictive new ACLs cannot undo that exposure.
- Consumed enrollment tokens, interrupted persistence and absent F4 renewal
  require explicit recovery; retries must not manufacture another identity.
- Unsigned setup triggers platform warnings. Checksums alone authenticate no
  publisher; use provenance and the independently obtained release reference.
- Reboot/crash experiments can disrupt capture and lose buffered events; only
  isolated machines provide the destructive fault-test evidence.

## Open questions

1. **Authenticode** remains ADR-0022 Open question 1: Manuel decides purchase
   before the first public release. The release freeze stays active meanwhile.
2. **External Windows evidence** (#59/#50): reopen when Manuel provides the
   isolated Windows 10/Server 2019 environments and the fault-test window.
   The implementation may progress with available Windows 11/CI evidence;
   no missing-platform claim is waived.
3. **Packaging tool pin/licence**: decide and record before the package build
   change. A paid choice or one requiring an ADR waits for Manuel's approval;
   no tool installation is implied by accepting this contract.
4. **Automatic audit-policy reporting**, ADR-0019 Open question 1, carried here
   by SPEC-023: reopened by F2. ADR-0019 still excludes managing/reporting that
   policy. Read-only operator preflight is required above; it does not answer
   whether the agent should inspect/report it at startup. Before F2 endpoint
   validation is called complete, propose its disposition; any change to the
   ADR's boundary needs Manuel's explicit yes before implementation.
5. **Endpoint crash/memory-dump policy**, ADR-0020 Open question 4, likewise
   reopened by F2. Inventory existing host policy and disclose exposure; no
   automatic generation/upload is added by this SPEC. Before F2 endpoint
   validation is called complete, put the keep/send/access/retention policy
   to an explicit disposition, with Manuel's ratification if an ADR changes.
   Do not treat the absence of a product dump writer as absence of host dumps.

## Decision record

Decisions taken by Claude Code under Manuel's Session 49 delegation,
2026-10-27; ADR approval and elevated execution remain Manuel's:

- Use the LocalSystem/MSI posture already named in ADR-0010, with an offline
  setup `.exe` wrapping the MSI to meet the Blueprint's single-executable
  installation route. Reject a scheduled task and a shell-only installer.
- Retain machine-scope DPAPI and establish SYSTEM ownership/access before any
  write. Reject making the enrolling user's SID the installed key's owner;
  reject treating DPAPI as an account-level access control.
- Keep network enrollment outside MSI rollback and distinguish package,
  supervisor and telemetry readiness. Reject reporting SCM RUNNING as proof
  of a working server connection.
- Preserve identity on upgrade/repair/default uninstall; migration and purge
  are explicit. Reject silent key regeneration or assumed remote revocation.
- Embed the release version once at build time, with a visibly distinct dev
  default and checked MSI limits. Reject relying on unchanged Cargo metadata
  or truncating the product version to fit the package.
- Bound shutdown/log storage and test isolated failure recovery. Reject
  lossless-shutdown claims or using the development host as a crash fixture.
- Implementation follows this contract in separate changes; F3/F4 and the
  publication guard retain their current destinations. No ADR is amended.

## Amendment 2026-10-31: the release version's form

**What surfaced it.** The review of #131's implementation. §Data contracts §1
takes the tag's exact `X.Y.Z` as the version, and §Scope asks for one release
version across installer, binary, enrollment and heartbeats, but neither says
whether a component may carry a leading zero. The tag filter of `release.yml`
(`v[0-9]+.[0-9]+.[0-9]+`) admits `v01.2.3`: the executable would report
`01.2.3` while Windows Installer compares the `ProductVersion` as `1.2.3`,
two spellings of one product version.

**Amendment.** Each of X, Y and Z is a SemVer numeric identifier: `0`, or
ASCII digits without a leading zero. A build given any other input, an
empty one included, fails; `<Cargo package version>-dev` is reported only when
the input is absent. MSI's numeric limits stay with packaging (§1, last
paragraph; install_ac_015).

**Effect.** It narrows §Data contracts §1's "exact `X.Y.Z`" and "malformed",
and the §Decision record's version bullet, to that form; install_ac_014 and
install_ac_015 are unchanged, and the build's refusal of a malformed input is
to be exercised with install_ac_014's version tests. The release job's supply
of the tag's version to the agent build lands with the version implementation;
then a tag such as `v01.2.3` makes that build fail, so no GitHub Release is
created, while the images and bundle jobs, which do not wait for the agent's,
can still push and attest the images and attest the bundle under that tag.
Checking the tag's form before any publication belongs to install_ac_015's
release-workflow change, and the active release-tag freeze stops every `v*`
tag meanwhile. No release or version tag exists, so nothing published is
affected. The narrowed decision is this SPEC's own delegated one, and the
amendment adds no setting a deployment or an operator chooses. Taken by
Claude Code under Manuel's delegation (#131). Status stays **Accepted**.

## Amendment 2026-11-01: packaging tool, version resource, release check, test venue and coverage inventory

**What surfaced it.** Session 50 left three points for Manuel: Open question
3 with the way the executable's version resource is written; the place of
the tests that need the real service control manager (SCM) or SYSTEM; and
the disposition of Open questions 4 and 5, which bears on what the product
tells an operator about its own coverage. On 2026-11-01 he delegated the
three in chat: "esas opciones la decida claude code en beneficio del
proyecto". ADR changes, Authenticode, the approval of a publication, any
payment or recurring cost and accepting a EULA in his name stay his.
Debt #139 showed that no criterion places the release's version check
before the images' push.

**Amendment.**

1. **Packaging tool (Open question 3).** WiX Toolset v7 builds the MSI and
   the setup bootstrapper. Its `wix` tool and every extension the package
   uses are pinned in the repository at one exact release, and the .NET
   SDK that tool needs is pinned too; the .NET CLI runs with its telemetry
   off, locally and in CI. WiX's source is MS-RL (Microsoft Reciprocal
   License). Its binary releases are licensed to their user, the project,
   under the Open Source Maintenance Fee EULA v1.1 (EULA ID `wix7`), which
   sets the fee for their use: a fee to the WiX maintainers, under a heading that
   calls it monthly, for revenue-generating use by a user with annual gross
   revenue of US$10,000 or more, and none below (its §1 and §2). The same
   EULA lets the binaries be redistributed as MS-RL allows (its §4), so the
   buyer receives the WiX binaries the setup carries under MS-RL. The choice of the tool is taken under the
   delegation; as Open question 3 requires of a choice that can bring a
   fee, Manuel approved the fee: on 2026-11-01, asked in chat whether he
   accepted that EULA and its fee for the project, he chose "Acepto EULA y
   cuota futura". WiX and its extensions come from nuget.org, a channel
   outside CLAUDE.md's *Package manager preference*, and the SDK by
   winget, a machine-wide install that changes the system `PATH`; the
   first use of each is confirmed in chat. The EULA is accepted in the
   repository's build files and workflows only by the packaging change,
   which carries the pins. This
   amendment's commit adds both tools to CLAUDE.md's *Approved local
   toolchain*, as that table asks of the SPEC that introduces a dependency.
   The WiX binaries that the setup or the MSI carries (Burn's engine, an
   extension's custom action) run elevated on the buyer's endpoints. They
   ship unmodified, under MS-RL, whose reciprocity reaches each distributed
   file of WiX's own and not the agent: for each, the release carries
   MS-RL's text in its third-party notices (#130) and, as one release
   asset, an archive of those files' source from the pinned release's tag,
   in `SHA256SUMS` and attested like the setup, the MSI and the raw
   executable. By scope this amends SPEC-023's Amendment 2026-10-27, whose
   `SHA256SUMS` then covers six payload assets. The licence allowlist
   (`.github/scripts/licences-allowed.json`, under the policy of
   `docs/security/dependency-review.md`), which admits permissive licences
   and a few reviewed packages by name, gains those binaries by name under
   MS-RL, the licence of their source and of their redistribution, as a
   reviewed change with the packaging change. The licence check reads the
   nuget pins of what the setup or the MSI carries and admits them by name,
   since a nuget package declares its licence as
   a file, the EULA, not as an SPDX expression. Each nuget package is
   restored by its pinned version and checked against its recorded content
   hash before use, by a mechanism the packaging change provides, and an
   advisory check of those pins joins `dependency-audit` with it. Rejected: WiX v5.0.2 (no maintenance fee, but past its consumer security fixes' end date,
   2026-02-05, while its Burn engine would run inside the setup); WiX v6
   (its consumer security fixes end on 2027-02-05, and it carries an
   earlier maintenance-fee EULA, OSMF v1.0); NSIS and Inno Setup (no MSI); an
   MSI written through `msi.dll` by the project's own code (more installer
   code to audit, no bootstrapper).
2. **The executable's version resource.** The agent's own build writes the
   version resource of `cg-agent.exe` from the input of §Data contracts §1,
   with no new crate, build dependency or external tool, and refreshes it
   when that input changes or is removed. Its numeric file and product
   versions are `X.Y.Z.0`. Its `FileVersion` and `ProductVersion` strings
   are the version that `cg-agent --version` prints after the program's
   name: `X.Y.Z` in a release build, and `<Cargo package version>-dev` in a
   development build, whose numeric versions are Cargo's `X.Y.Z.0`. A
   component above
   65535, which a PE version field cannot hold, fails the Windows build;
   as for the other refusals of the build (Amendment 2026-10-31),
   install_ac_014's version tests exercise it and the resource's values in
   both builds, on Windows. Rejected: a
   resource crate (a new build dependency of the elevated agent, Manuel's
   decision); the Windows SDK's `rc.exe` called by the build (a Windows
   SDK tool the build would have to find, while the linker the MSVC target
   already uses takes a compiled resource file, which the build can write
   itself); stamping the file after the
   build (a new tool).
3. **The release's version check (#139).** One release job checks the tag
   before every other release job: the form of the Amendment 2026-10-31 and
   MSI's limits of §Data contracts §1, with `contents: read` alone. Every
   job that pushes, attests or
   publishes depends on it, directly or through another job; a tag that
   fails it ends the workflow with nothing pushed, attested or published.
   install_ac_015's rejection of invalid and out-of-range versions includes
   that order. SPEC-023's Amendment 2026-10-27 already requires that release
   jobs "reject version mismatches before publication"; this point makes
   the images' push and every attestation wait for the check too, and so
   publishes less. By scope it amends SPEC-023 §Operational §12 and its
   first Amendment 2026-10-26, item 4: the release runs the check ahead of
   the licence check, and §12's list of jobs and their permissions gains
   it. Its Amendment 2026-10-27's check of the payloads' agreement stays
   before publication; this tag check comes before any push or attestation.
   SPEC-023 classes that ordering as packaging, on Manuel's list; he
   approved this point in chat on 2026-11-01 ("OK, compruébalo antes").
4. **Where `cg-agent`'s service and SYSTEM tests run.** A Cargo test of
   `cg-agent` that creates, starts, stops or deletes a Windows service, runs
   code as SYSTEM or creates a local account runs only in rust-ci's Windows
   job, whose hosted runner runs its steps as the built-in Administrator and
   is discarded after the job. Each such test creates its own uniquely named
   service or account and removes it on every exit path. It fails without
   acting when a service named `CyberGuardAgent` exists, or outside a
   GitHub-hosted runner (`GITHUB_ACTIONS` and `RUNNER_ENVIRONMENT` say
   so), and never stops or changes a service it did not create. Only test targets require the
   test-only Cargo feature they need, and that feature changes no code of
   the executable. rust-ci's clippy steps, which enable every feature,
   compile these targets in both jobs (on Linux as empty files, the tests
   being Windows-only); `cargo test --all` and the elevated gate's
   `--ignored` run neither build nor run them. They run one at a time. The gate's commands stay as
   they are, and no service or account is created on the development host.
   On the runner, which is discarded, a test may use the fixed paths of
   §Data contracts §2.
   - **Evidence.** Their run in that job is their evidence. Compensating
     control §1 of CLAUDE.md asks to see them fail locally against the tree
     without the implementation, which this venue rules out. Manuel
     approved, in chat on 2026-11-01 ("Sí, PR sonda en CI"), a run in the
     same job instead: a step that cannot fail the job, on a probe pull
     request closed without landing, the probe pattern of SPEC-017's second
     Amendment 2026-10-19. That step's log is the red evidence. On the branch
     that lands, the step fails the job when a test fails. This is an
     exception to control §1 and to §Test scenarios' "observe the
     missing-behavior failures locally". Before the probe and before any
     such test lands, CLAUDE.md's control §1 states the exception and its
     *Local pre-commit gate* names these tests among those only CI runs,
     through Manuel's owner review (*Integration path* §4).
   - **What the job does not give.** The job runs the real SCM and SYSTEM
     against the test's own enrollment and heartbeat server. It gives no
     real ingest (that runner offered no container runtime for the
     backends' Linux images, ADR-0010's Amendments 2026-05-29 and
     2026-10-19), no reboot and
     no OS shutdown, so no real `SHUTDOWN` control. The service against a
     real ingest (install_ac_003, and
     §Test scenarios' "Real Windows plus ingest/Docker" line for the
     service) and the "Disposable Windows VM" experiments run on the
     isolated Windows machine where Manuel runs those experiments, once he
     provides it (like the Windows 10 and Server 2019 environments of Open
     question 2; #50, #59), never as a service on the
     development host; F2's completion therefore waits for that machine. On
     the development host the elevated gate keeps running the console
     agent. By scope this amends SPEC-023 deploy_ac_021: once
     `docs/operations/install.md`'s endpoint steps are the setup and the
     service, they run on that isolated machine with install_ac_016, not in
     the elevated gate; until then they stay the gate's console steps.
   - **The package's tests**, which install the MSI and its fixed-name
     service, keep §Test scenarios' "Packaging CI" line.

   Rejected: `#[ignore]`d tests left out of the gate by a name filter (a
   change to the gate's command that a misnamed test would pass); Manuel's
   machine (a service on the development host); a mocked SCM (insufficient
   by §Test scenarios).
5. **Open questions 4 and 5.** Neither changes an ADR. The agent does not
   read, manage or report its host's audit policy (ADR-0019 §Out of scope
   excludes managing and reporting it). The product writes, collects and
   sends no crash or memory dump, which no ADR adds (ADR-0020 Open question
   4 leaves the matter open). The endpoint runbook of install_ac_016 reads,
   with administrator rights and without changing anything, and records
   with the installation evidence:
   - the effective success and failure auditing of the Logon subcategory
     and of the Account Lockout subcategory, which logs the failures of
     locked-out accounts, queried by their GUIDs
     `{0CCE9215-69AE-11D9-BED3-505054503030}` and
     `{0CCE9217-69AE-11D9-BED3-505054503030}`, since their names are
     localized; the effective policy includes one that Group Policy
     applied;
   - whether any account has a per-user audit policy, which can exclude
     its logons from auditing, and how many do, without their names;
   - the kernel dump settings under
     `HKLM\SYSTEM\CurrentControlSet\Control\CrashControl`, and the page
     file's and hibernation's settings, since those files can also hold
     the agent's memory;
   - Windows Error Reporting's `LocalDumps` settings, global and for
     `cg-agent.exe`, and its consent and upload policy, which decides
     whether reports and their dumps leave the host.

   It records each subcategory's success and failure auditing apart: one
   not enabled is that coverage absent (Logon's success, 4624; Logon's and
   Account Lockout's failure, 4625), and one it could not read is unknown. It states that a dump of the agent's
   process can hold its decrypted private key and the events it holds, and
   a kernel dump any memory of the host, and that who reads such files and
   how long they are kept follow the host's own policy, which it records.
   This SPEC's Open questions 4 and 5 are resolved for F2 by this
   disposition, which supersedes §Operational §5's "remain explicitly
   reopened below". The agent's reporting of its host's audit coverage
   reopens with F3's agents page or a buyer's requirement, and the dump
   policy when a buyer asks the product to collect dumps; any change to either
   ADR's boundary needs Manuel's explicit yes. Rejected: a startup
   audit-policy check in the agent (it would change ADR-0019's boundary);
   turning dumps off from the product (a change to host policy, which
   §Operational §5 excludes).

**Effect.** Open question 3 is resolved but for the pin's value: WiX v7,
with its EULA and fee accepted by Manuel. For WiX v7 alone, his approval of
its fee takes the place of §Operational §5's "does not authorize a paid
tool". The packaging change names the
exact WiX release, its extensions' and the .NET SDK's versions in the
change itself, before WiX is restored or run, and checks that the pinned
release's EULA ID is `wix7`, the EULA Manuel accepted; for the pin's value
alone, this supersedes Open question 3's "decide and record before the
package build change". Open questions 4 and 5 are resolved for F2, and
ADR-0019 Open question 1 and ADR-0020 Open question 4 stay open in their
ADRs. §Test scenarios' local red run gains point 4's exception, which
CLAUDE.md's control §1 and its *Local pre-commit gate* are to state,
through owner review, before the probe and before the first such test
lands. install_ac_015 gains the order of point 3; install_ac_014's version
tests gain point 2's refusal and the resource's values; install_ac_016's
inspection is named.
When the test-only feature lands, CLAUDE.md's *Environment facts* gain
these tests, which only rust-ci's Windows job runs. No ADR is changed, and no
dependency of `cg-agent` or setting a deployment or an operator chooses is
added. Third-party pieces enter under the delegation and are listed for
Manuel's audit: at build time the .NET SDK, a runtime, and WiX's tool, its
MSBuild SDK and its extensions; on the buyer's endpoints, where they run
elevated, the WiX binaries the setup or the MSI carries (Burn's engine, an
extension's custom action). Points 1,
2, 4 and 5 are taken by Claude Code under Manuel's delegation of
2026-11-01, with his approvals quoted above; point 3 is his. Status stays
**Accepted**.

## Amendment 2026-11-01 (second): the service's outcomes

**What surfaced it.** Implementing §Operational §3 (install_ac_007,
install_ac_009 and install_ac_010) needs outcomes it names without fixing:
the exit codes of a second live instance, of `--service` without the SCM,
of an incomplete stop and of a failed service log; the states the SCM
reports; the entries of the Application log.

**Amendment.**

1. **The instance lock.** On the secure path, before the identity step and
   so before the capture start reclaims the agent's fixed ETW session
   (ADR-0008 §Decision part 2; SPEC-017 Amendment 2026-10-27), the console
   and the service take one lock per host; the service takes it before it
   opens its file log, and so before it reports `RUNNING`. It lasts only as long as the process that took it,
   and only an elevated administrator's token or SYSTEM, the principals of
   ADR-0010 §Decision part 1, can create it, so an ordinary user can
   neither take nor hold it. Only a start that holds the lock reclaims
   (ADR-0008 Amendment 2026-11-02). A platform without capture takes no lock.
   - **Held.** When another live process holds it, the agent exits with
     code **10** and
     `cg-agent: another CyberGuard agent instance is running on this host`
     on stderr, and in its log for the console; the service has no file log
     when it takes the lock, so it reports the cause through `STOPPED` with
     that code and entry 1002 (item 4). It exits before it enrolls and
     without stopping any ETW session.
   - **Without the lock, for privilege.** When its token is an ordinary
     user's or an administrator's unelevated one, and cannot control trace
     sessions (the next bullet is checked first), the agent goes on
     without the lock, through the identity step, to an ETW start without
     the reclaim. That start fails for privilege, or because a session of
     the agent's name already exists, which such a token may not reclaim.
     Both are ADR-0010's insufficient privilege (§Decision part 1,
     §Compliance; its Amendment 2026-11-02, item 2): code 9
     with SPEC-005 AC-002's line. After a failed start it stops the
     session of its name only when the start failed for privilege, the
     case where its own start left that session (SPEC-017 Amendment
     2026-10-13). It stops no session it did not start, so it never stops
     a live instance's capture (ADR-0008 Amendment 2026-11-02).
   - **ETW control outside ADR-0010's model.** A token that cannot create
     the lock but can control trace sessions (a member of Performance Log
     Users, LocalService, NetworkService, or a holder of
     `SeSystemProfilePrivilege`) could stop or keep a live instance's
     session. The agent does not start with it: code 1 and
     `cg-agent: instance lock failed: this token controls ETW sessions but is not an elevated administrator's or SYSTEM's`,
     before the identity step. ADR-0010 names those memberships as enough
     to open the provider (§Context) and requires an elevated local
     administrator (§Decision part 1), whose detection it places at the
     first ETW open (§Compliance). For these tokens §Decision part 1
     is amended by ADR-0010's Amendment 2026-11-02, item 1: they are refused
     before the ETW open, with code 1 and that line. A principal that a host administrator grants
     trace-session control through ETW's own security descriptors is not
     detected, and is outside that model.
   - **Any other failure** to take the lock ends the start with code 1 and
     `cg-agent: instance lock failed: <step>: Win32 error <code>`, since the
     agent cannot establish that no live instance holds the lock.

   After a crash the lock is free again, and the next elevated start takes
   it and reclaims the orphaned session of the agent's name; no session of
   another name is stopped. A session of the agent's name left behind for
   any other reason waits for that start too. The plain development path,
   which has no capture, takes no lock. Rejected: the lock where the
   capture starts (a second elevated instance would enroll first, using up
   its token and leaving an agent on the server); the reclaim without the
   lock (a token Windows let stop sessions could stop a live instance's).
2. **`--service`.** It runs only when the SCM started the process.
   Otherwise, and on a platform without an SCM, the agent exits with code
   **11** and
   `cg-agent: --service requires a start by the Windows service control manager`,
   without running the console path; this is checked before the
   configuration. In service mode a `--config` that is
   not an absolute path is a configuration error, code 2, with the line
   `cg-agent: invalid config: --config must be an absolute path in service mode`.
3. **The SCM states.**
   - `START_PENDING` lasts until the configuration is loaded and valid,
     the lock is taken and logging has started: for `RUNNING`, that is the
     local initialization of §Operational §1. Then `RUNNING`, accepting
     `STOP` and `SHUTDOWN` and no other control, before the identity step,
     enrollment and capture, which may wait.
   - After `STOP` or `SHUTDOWN`, `STOP_PENDING` lasts until the stop ends
     within the 60-second deadline of §Operational §3. A `STOP` or
     `SHUTDOWN` during enrollment, its retries or the wait between
     enrollment rounds (SPEC-002 Amendment 2026-10-27) ends it promptly as
     a clean stop; a token whose enrollment request was in flight may
     already be consumed (§Operational §2).
   - In both pending states the checkpoint advances at least every 10
     seconds, with a wait hint of at most 30 seconds.
   - `STOPPED` carries `dwWin32ExitCode` 0 after a clean stop. Otherwise it
     carries `ERROR_SERVICE_SPECIFIC_ERROR` (1066), and
     `dwServiceSpecificExitCode` is the code of the cause: the console's
     exit code for a cause the console shares (1 to 10); **12** when the
     stop deadline expired; **13** when the service's file log cannot be
     opened at startup or keeps failing to write (§Operational §3), with
     the line `cg-agent: the service log cannot be written: <reason>`.
   - Whether the SCM restarts a service that reported `STOPPED` with a
     failure code is the installer's setting, decided with the package
     (install_ac_008); it must not restart a deliberate stop, code 12
     included, nor a failure that §Operational §3 says requires operator
     action (invalid config, rejected tokens, corrupted identity, failed
     custody or trust, missing capture privilege) (§Operational §3). Until it restarts or an operator acts, the endpoint
     is not covered; entry 1002 below is what monitoring watches for.
4. **The Application log.** In service mode the agent writes these entries
   under the source `CyberGuardAgent`, before and after file logging works:
   - 1000, information: it reports `RUNNING`, with its version;
   - 1001, information: it stopped cleanly;
   - 1002, error: it stopped on a failure other than the expired deadline,
     with its code and the cause's line, as below;
   - 1003, error: the stop deadline expired, with the work still pending
     and the number of events not delivered.

   The cause's line is the one the console path writes to stderr, or the
   service's own line above, except that no entry carries a secret (a
   token, a key) or a line of the configuration file. A configuration
   error's line can quote the file, so for it entry 1002 names the file,
   and the line and column of the error when the parser gives them; the
   operator reads the parser's message with the file in hand. The Application log is readable by the host's
   interactive users, and any of them can write entries under any source:
   these entries are diagnostics, not evidence. Until the installer
   registers the source, Windows records them and their strings without
   message text. The console path writes none. Console Ctrl+C keeps its
   semantics (SPEC-017 Amendment 2026-10-27), so codes 12 and 13 are the
   service's alone.

**Effect.** Codes 10, 11, 12 and 13 are new, and every existing code keeps
its meaning. Code 9 gains one cause (an unlocked ETW start refused because
a session of the agent's name exists), code 1 two (the refusal of a token
that controls trace sessions outside ADR-0010's model, and any other
failure to take the lock), and code 2 one (a `--config` that is not an
absolute path, in service mode). By scope:

- SPEC-005 §Failure modes, SPEC-017 §Operational §1 (code 9 for Win32
  errors 5 and 1314 alone, code 1 for any other start failure) and SPEC-017
  capture_ac_001: for a token without the lock, an ETW start refused
  because a session of the agent's name exists is code 9 with AC-002's
  line, where it was code 1, or code 9 when the token could reclaim a
  session it had left itself; such a session now stays for the next start
  that holds the lock. A token that holds the lock keeps code 1 for that
  refusal.
- SPEC-017's Amendment 2026-10-13: without the lock, the stop after a
  failed start follows only a privilege failure.
- ADR-0010 §Decision part 1: its detection is unchanged for its principals
  and for ordinary or unelevated tokens that cannot control trace sessions.
  For a token that controls trace sessions outside that model, part 1 is
  amended by ADR-0010's Amendment 2026-11-02, item 1: it no longer reaches
  the ETW open, and ends with code 1 before the identity step.
- §Operational §1's "local initialization" is, for `RUNNING`, the
  configuration, the lock and logging.

The exit-code table of the installation runbook
(`docs/operations/install.md`) gains the new codes with the code that
introduces them. install_ac_007, install_ac_009 and the Application-log
half of install_ac_010 are tested against these outcomes. No setting a
deployment or an operator chooses is added. ADR-0010 calls the service's
lifecycle and its Event Log integration packaging, on Manuel's list:
Manuel approved this amendment in chat on 2026-11-01 ("OK a la segunda
enmienda"), and the refusal of tokens that control trace sessions outside
ADR-0010's model ("Rechazarlos al arrancar"). The two ADR changes it needs
landed first, ratified by him on 2026-11-02 ("sí a las dos enmiendas,
aterrízalas"): ADR-0008 Amendment 2026-11-02 (the reclaim, and the stop after
a failed start) and ADR-0010 Amendment 2026-11-02 (items 1 and 2 above).
Status stays **Accepted**.

## Amendment 2026-11-04: the service's paths, custody checks and identity writes

**What surfaced it.** Debt #142: the service accepts any identity and
trust-anchor paths (a relative one resolves against `System32`) and checks
no custody before it reads the configuration, the trust anchor or the
identity. It writes the identity with `std::fs::write` into a directory
that `create_dir_all` made under the data root, so each file holds the data
root's inherited Administrators entry until it is hardened after the write
(#87's write-before-hardening window). And the buffer that machine-scope
DPAPI returns is freed without being zeroed. Implementing §Data contracts
§2 and §Operational §2 for the service (install_ac_002, install_ac_004 and
install_ac_005) needs what those sections name without fixing: when the
agent is in installed mode, how it compares a configured path with a fixed
one, what a custody check accepts, the order and exit code of each refusal,
and the order in which an identity is written.

**Amendment.**

1. **Installed mode is the service.** `--service` (the second Amendment
   2026-11-01, item 2) is installed mode; the console keeps its paths and
   checks (SPEC-002 Amendment 2026-10-27: console and test paths are a
   development surface), and items 2 to 6 do not apply to it. In installed
   mode the agent derives its paths from `%ProgramData%` as the OS reports
   it (`SHGetKnownFolderPath`, after item 2's check of a relative
   `--config`; a failure is code 1, before the configuration is read): `<ProgramData>\CyberGuard`, the data root
   `<ProgramData>\CyberGuard\agent`, and in the data root `agent.toml`,
   `server-ca.pem` and `identity\` with `cert.pem`, `key.dat` and
   `identity.json`. §Data contracts §2 gives these as default locations
   and §Data contracts §3 has setup supply them without an override; in
   installed mode they are the only ones accepted, a narrowing of §2's
   "default". Setup does not create `identity\`; the service does (item 4).
2. **The configured paths are the fixed ones.** The service refuses a
   `--config` other than the fixed `agent.toml`, before any other check of
   item 3. After parsing the configuration, it refuses one without
   `[enrollment]` or `server.trust_anchor_path` (the plain path, as
   before), then one whose `server.trust_anchor_path`,
   `enrollment.cert_path`, `enrollment.key_path` or
   `enrollment.identity_path` is not its fixed path, then one without
   `server.heartbeat_url` (§Data contracts §2's "explicit HTTPS enrollment
   and heartbeat URLs"; the fallback to `server.url` of SPEC-003's
   Amendment 2026-05-22, "separate enroll and heartbeat URLs", stays the
   console's). A path is its fixed path when the two strings are equal but
   for ASCII case; any other spelling (forward slashes, `..`, a `\\?\` or
   UNC prefix, a short name, a case variant outside ASCII) is refused, not
   resolved. Each refusal is code 2, before `RUNNING`: a path other than
   its fixed one with the line
   `cg-agent: invalid config <file>: <key> must be <fixed path> in service mode`
   (`<key>` is `--config` for the first), the missing heartbeat URL with
   `cg-agent: invalid config <file>: the service requires server.heartbeat_url`.
   Where the second Amendment 2026-11-01 refused only a `--config` that is
   not absolute, the service now refuses every `--config` but the fixed
   one; that amendment's line stays for a relative one, which is checked
   first.
3. **The custody check.** The service opens each object it checks without
   following a reparse point and checks it through that handle: a
   directory where one is expected, otherwise a regular file with one
   link; not a reparse point; and a DACL, not null, with allow entries for
   the object's principals and no one else (an object need not have an
   entry for each). Deny entries may name anyone; an entry of another type
   is refused. Per object:
   - `<ProgramData>\CyberGuard` and the data root: owned by SYSTEM or
     Administrators; allow entries for SYSTEM and Administrators only. This
     is the check the service's file log has made of its directories since
     it landed, which this item states; a refusal is code 13, the code of a
     file log that cannot be opened (the second Amendment 2026-11-01, item
     3), with its line, `cg-agent: the service log cannot be written: <reason>`.
   - `agent.toml` and `server-ca.pem`: owned by SYSTEM; a protected DACL;
     allow entries for SYSTEM and Administrators only.
   - `identity\` and its three files: owned by SYSTEM; a protected DACL;
     allow entries for SYSTEM only (§Data contracts §2). Another file in
     `identity\` is neither checked nor read. These checks run before item
     4's check that the set is complete.

   Once an object and its parents pass, an ordinary user can neither
   replace nor change them, so the service may read them again by path.
   The order and the codes:
   - Before the configuration is read, after item 2's check of `--config`:
     `<ProgramData>\CyberGuard`, then the data root, each when it exists
     (code 13 as above; when either is absent, so is `agent.toml`, code 2);
     then `agent.toml`, which the service reads from the checked handle:
     code 2, `cg-agent: invalid config <file>: <reason>`. Then item 2's
     checks after parsing, the instance lock, and the file log, which checks
     its directories again as it opens them.
   - After `RUNNING`, at each start's identity step, whether or not it
     enrolls, once per start and before the first enrollment round:
     `server-ca.pem`, code 6,
     `cg-agent: tls: client configuration failed: <reason>`; then
     `identity\` when it exists and each of its three files that exists,
     code 5, `cg-agent: identity error: <reason>`.

   The reasons name the path and the failed condition, never a file's
   content.
4. **Writing the identity.** After enrollment the service creates
   `identity\` with its final security: owner SYSTEM and a protected DACL
   whose only entry, inherited by its files, is SYSTEM's. Then it seals the
   key and writes `cert.pem`, then `key.dat`, then `identity.json`, each
   created new (never over an existing file) with its final security, owner
   SYSTEM and a protected DACL for SYSTEM alone, and flushed before the
   next. In installed mode the identity set is absent only when `identity\`
   is: an `identity\` with some of the three files but not all, none
   included, is incomplete, and an `identity.json` that does not parse is
   corrupt. Either is code 5 at the next start, without enrollment,
   heartbeat or change to what is there, and the line names the repair
   (restore the identity, or remove `identity\` and enroll with a new
   token). So any write that stops after `identity\` is created leaves a
   detectable state. The one that leaves nothing, a failure to create
   `identity\`, is §Operational §2's consumed token with its enrollment
   response lost: nothing was persisted, and the next start enrolls again
   with that token (code 3). No byte of the identity is written under
   another security, and no file is restricted after it is written.
5. **Mutual consistency.** In installed mode an identity is consistent
   when its certificate's Ed25519 public key is the key's, its certificate's
   subject has one common name, `identity.json`'s `agent_id`, and the
   fingerprint in `identity.json` is that key's. The agent reads those two
   fields of the certificate with a DER reader of its own, with no new
   dependency, and validates nothing else of it there (its signature and
   validity stay with TLS, SPEC-003). At enrollment, a certificate in the
   server's answer that fails either of the first two is a malformed
   answer, code 3, and nothing is written. At the identity step, a loaded set that fails
   them is code 5, with item 4's repair. The console keeps FR-008's
   fingerprint check alone.
6. **Token hygiene.** In installed mode FR-014's rewrite of `agent.toml`
   creates its temporary file, `agent.toml.hygiene-tmp` in the data root,
   new, with the owner and DACL read from the original through its handle,
   as a protected DACL, and replaces the original with it; a leftover file
   of that name is deleted first, which deletes no reparse point's target.
   A failure stays FR-014's best-effort warning. The console's rewrite is
   unchanged.
7. **Decrypted key bytes.** In every mode, the buffer that machine-scope
   DPAPI returns is zeroed before it is freed.

**Effect.** install_ac_002 is met for the service's refusals: plain HTTP,
paths other than the fixed ones, and a configuration or trust anchor that
others can reach or change. Its "no token in logs" holds for the service
as for the console (the redacted configuration, and entry 1002 quoting no
line of the file). Its setup half (the two routes, the anchor's
fingerprints, the bootstrap file and its ACLs, no token in argv,
environment, MSI properties or MSI logs) stays with the package's setup and
MSI. install_ac_004 and install_ac_005 are tested against
items 3 to 6 for a fresh service installation: by unelevated tests of the
checks, the order of writes and the consistency, and by the service and
SYSTEM tests in rust-ci's Windows job (Amendment 2026-11-01, point 4),
which on the runner use the fixed paths and probe effective access under a
standard user created for the test and a filtered administrator's token.
That runner runs as the built-in Administrator, which has no linked
filtered token, so the test builds one with `CreateRestrictedToken`
(Administrators for deny only, `DISABLE_MAX_PRIVILEGE`, which disables
every privilege but `SeChangeNotifyPrivilege` without deleting them). It
differs from a UAC filtered token of an enrolling administrator: its user
is the built-in Administrator, its integrity level stays high, and it
enables fewer privileges; the evidence says so. The
service tests that landed with install_ac_007, install_ac_009 and
install_ac_010 move to the fixed paths too; §Test scenarios' isolated
temporary roots stay for every other test. Item 7 has no test: a freed
buffer cannot be observed, and the change is read in review. Debt #142 is
closed by the implementation. #87 is not: its legacy migration
(install_ac_013), the package, and §Operational §2's disclosure of earlier
copies remain; the console runbook's layout, with the identity files
directly in the data root and forward-slash paths, is not installed mode's,
and moving a host from it is that migration's. A host the console runbook
set up keeps the threat model's R17 outcome, code 13, since its data
directories fail the check before its configuration is read. By scope:
§Operational §2's "a detectable incomplete state" and install_ac_005's
"does not re-enroll" for the failure to create `identity\` (item 4), the
default locations of §Data contracts §2 (item 1), SPEC-003's Amendment
2026-05-22 "separate enroll and heartbeat URLs" (its fallback is the
console's), SPEC-002 FR-001, FR-007, FR-008 and FR-014 for installed mode
(as its Amendment 2026-10-27 already announces), and the second Amendment
2026-11-01, item 2. Codes 1, 2, 3, 5 and 6 gain the causes above and keep
their meanings; code 13 keeps its causes and is reached earlier for the
data directories; no code is added. The installation runbook's exit-code
table gains these causes, and the note that an editor that replaces
`agent.toml` instead of rewriting it gives it a new owner and DACL that the
next start refuses, with the change that implements them. No setting a
deployment or an operator chooses is added, no dependency of `cg-agent`
and no privilege. Like the second Amendment 2026-11-01, whose outcomes it
extends, this amendment is Manuel's to approve: he approved it in chat on
2026-11-04 ("Sí, apruebo"). Status stays **Accepted**.

## Amendment 2026-11-05: the legacy migration

**What surfaced it.** One remaining part of debt #87, install_ac_013.
§Operational §2 asks for "a documented, explicit elevated migration on the
same host" that verifies the manual installation's identity and trust
configuration and transfers them "through private staging into SYSTEM
custody before starting the service", and install_ac_013 for a default
refusal, the restriction of every remaining product-owned copy and a
recoverable original on failure. Neither says who runs the migration, how
it is asked for, what it accepts, in what order it changes the host or what
each failure reports. The manual installation is the one the console
runbook sets up (`docs/operations/install.md`): an elevated `New-Item`
creates `C:\ProgramData\CyberGuard` and its `agent` directory with the ACL
they inherit from `%ProgramData%`, which lets ordinary users create files
and directories in them; an elevated administrator puts `server-ca.pem` and
`agent.toml` there, with no ACL of CyberGuard's; and the console agent
writes `cert.pem`, `key.dat` and `identity.json` directly there, each with
the protected DACL it sets, SYSTEM and the account that ran it, owned by
that account's default owner. The service's data root is that same
directory (Amendment 2026-11-04, item 1), and the service started there
reports code 13 (the threat model's R17).

**Amendment.** Below, `<P>` is `<ProgramData>\CyberGuard`, the data root is
`<P>\agent`, the staging directory is `<P>\agent.migrating`, the legacy
directory is `<P>\agent.legacy`, and the enrolling account is the SID, if
any, that the legacy identity files' DACL allows besides SYSTEM or, once
item 2.4 has restricted them, the one this migration's record holds. A console
layout is a data root that holds `cert.pem`, `key.dat` or `identity.json`
directly. Every object below is opened without following a reparse point,
and checked through that handle; an open, a security change, a rename or
a deletion that Windows makes wait on another process (an opportunistic
lock) is cancelled after 30 seconds and fails as one
the object's sharing refuses; a security change applies to the object it
names and propagates to no child; a reason names a path and the failed
condition, never a file's content or a SID.

1. **The service migrates, asked by its start arguments.** The service
   performs the migration, as SYSTEM, while it reports `START_PENDING`,
   advancing its checkpoint as the second Amendment 2026-11-01, item 3,
   requires; no other process writes the migrated objects, and no
   privilege is enabled (ADR-0010 §Compliance). A migration starts only on
   a start whose SCM start arguments after the service's name, which only
   the holders of the service's start right (SYSTEM and elevated
   Administrators, §Data contracts §3) can pass and which the SCM does not
   keep, are exactly:
   - `--migrate-legacy=remove` or `--migrate-legacy=keep`, once (item 5);
   - `--trust-anchor-sha256=sha256:<64 lowercase hexadecimal digits>`, one
     or more, with the form and the exact-set rule of
     `setup.trust_anchor_sha256` (§Data contracts §3), obtained
     independently through SPEC-023's CA distribution procedure.

   Any other start argument, either kind without the other, migration
   arguments on a host that is neither a console layout nor a migration
   in progress (item 4), or arguments other than those a migration in
   progress recorded, are code 2 with
   `cg-agent: invalid migration arguments: <reason>`, before any change;
   the line never repeats an argument's value. Start arguments carry no
   secret. The package's setup is the operator's route: it asks for the
   choice and the fingerprints, installs without creating or changing
   anything under `<P>`, and starts the service with them once the MSI
   transaction has committed, not from an MSI action. Until the package
   exists the migration runs only in the tests and on the isolated machine
   of the Amendment 2026-11-01, point 4; the operator runbook documents it
   with the package.
2. **The route.** On a migrating start the service checks `--config` as
   the Amendment 2026-11-04, item 2, does before parsing, reads the names
   under `<P>` (item 4), takes the instance lock (code 10 while an elevated
   console agent runs) and then goes through the steps below in order. On
   every start that finds a migration in progress the lock is likewise
   taken before any rename or deletion of items 4 and 5.
   1. **Closes the directories.** `<P>` and the data root must be
      directories, not reparse points, owned by SYSTEM or Administrators,
      whose DACL lets no one else change it or take their ownership (code
      13, the file log's reason, as R17; a directory owned by another
      account, or whose DACL lets one, is refused with code 13 and item
      2.2's repair). The service gives each
      owner SYSTEM and a protected DACL that allows SYSTEM and
      Administrators, or stops with code 13 when it cannot. From here on no ordinary user can create an entry in
      them, through a handle opened before or after. This change is not
      undone: reopening them would reopen R17, and an elevated console
      agent keeps working under them.
   2. **Checks what is there** (code 5 unless shown): `<P>` holds no entry
      but the data root, and, on a continued migration, the staging
      directory item 4 accepted; the data root, with case-sensitive lookup
      off, holds `agent.toml`, `server-ca.pem`, `cert.pem`, `key.dat`,
      `identity.json` and, optionally, `agent.toml.hygiene-tmp`, and
      nothing else (another entry is named, neither read nor deleted, and
      refused with the repair: an administrator who has checked that it is
      not the agent's removes it); each
      of those files is a regular file with one link, owned by SYSTEM or
      Administrators, checked before any file is changed; the leftover
      temporary is never read or adopted, and item 2.4 and item 5 treat it
      as a copy (one that fails these checks is refused with the repair: an
      administrator deletes it, since it holds at most a consumed token); a
      file with another link is refused with the repair: an administrator
      gives it item 2.4's owner and DACL, so that no one else can link it
      again, then removes its other names;
      each identity file's DACL allows SYSTEM alone, or SYSTEM and either
      one other SID, the same in each file that has one, or Administrators,
      as item 2.4 leaves it. A
      directory or file owned by another account, as an unelevated console
      run, or a host whose policy makes an administrator's account the
      owner of what it creates, leaves it, is refused with the repair: after a restart, before
      that account signs in again, an elevated administrator of another
      account who has checked that the owner is the account that set up or
      enrolled the agent makes Administrators
      its owner and, for a directory, gives it item 2.1's DACL, then starts
      the migration again; an owner the
      administrator cannot so confirm could read and change it, and the
      host enrolls anew instead (item 6).
   3. **Reads each file once.** Each but the leftover temporary is opened for reading, sharing read
      access alone, so the open fails while any process holds it open for
      writing or deletion, or without sharing read access (code 5, the
      file named), and read whole into
      memory through that handle; everything after is checked and written
      from those bytes. `agent.toml` is a valid configuration with
      `[enrollment]`, HTTPS enrollment and heartbeat URLs, the four paths
      of the console layout, each the data root's file of its name,
      spelled with either slash and equal but for ASCII case, and no
      `setup` table (code 2; a host that relied on SPEC-003's fallback to
      `server.url` adds `server.heartbeat_url` first). The distinct
      certificates of `server-ca.pem` are exactly those of the fingerprints
      given (code 6,
      `cg-agent: tls: client configuration failed: migration: <reason>`).
      `key.dat` unseals with the machine's DPAPI key to an Ed25519 seed
      whose public key's fingerprint is `identity.json`'s and, on a
      continued migration, the recorded one, with the recorded
      `agent_id`; `cert.pem` holds one
      certificate, consistent with that key and `agent_id` (Amendment
      2026-11-04, item 5); `identity.json`'s `expires_at` is in the future
      (code 5).
   4. **Restricts the console installation in place.** Each file gets
      owner SYSTEM and a protected DACL that allows SYSTEM and
      Administrators, through a handle whose file ID is the one checked.
      The enrolling account's unelevated processes, and ordinary users,
      can no longer open them; an elevated console agent still can, so a
      refusal leaves a console installation that runs.
      Each file's link count is read through its handle before the change
      and again after it; a file the service cannot restrict, or that has
      more than one link either time, refuses the migration (code 5, with
      item 2.2's repair for a link).
   5. **Records and stages.** It creates the staging directory, new (on
      a continued migration it keeps the staging directory and its record,
      clearing any reversal mark, and replaces the staged files), owned by SYSTEM with a protected DACL that allows SYSTEM and
      Administrators, and in it `migration.json`, owned by SYSTEM with
      `agent.toml`'s policy and flushed: the choice, the fingerprints given, `agent_id`,
      the key's fingerprint, the enrolling account's SID, read in item 2.2
      before item 2.4 changes the DACLs, and the checked files' IDs (on a
      continued migration, this attempt's). A crash between items 2.4 and
      2.5 loses that SID, which the record then gives as unknown. Then, each object new, with its final security (the
      Amendment 2026-11-04, item 3, for each) and flushed: `agent.toml`,
      generated from the legacy configuration with the fixed paths, the
      legacy `agent.id`, the hostname Windows reports and no
      `enrollment.token`; `server-ca.pem`, from the verified certificates;
      `identity\` with `cert.pem`, `key.dat`, its sealed bytes unchanged,
      and `identity.json`, in the order of the Amendment 2026-11-04,
      item 4. It checks the staged tree as a start checks the data root,
      and that the staged identity loads with the legacy `agent_id` and
      key fingerprint.
   6. **Commits.** With every handle of its own under the data root
      closed, it renames the data root to the legacy directory, then
      the staging directory to the data root; the second rename is the
      commit. A failed first rename stops the start (code 5), the console
      installation in place. Before reversing a failed second rename it
      records the reversal in `migration.json`, renames the legacy
      directory back, clears the mark, and stops the start (code 5); when
      the rename back fails, the next start retries it (item 4).

   Each refusal before the commit says the console installation is in
   place, and which of its objects item 2.1 or 2.4 restricted, except after
   a failed rename back, whose line says that the data root is at the
   legacy directory's name and that the next start, with or without
   arguments, puts it back (item 4). After the
   commit the start goes on as any start of the service, from the checks
   of the Amendment 2026-11-04, item 3, to `RUNNING`, the identity step,
   which loads the migrated identity without enrolling, and capture.
3. **The record.** `migration.json` holds the operator's request and
   what item 2.5 lists, a reversal pending (item 2.6) and the copies not
   reached (item 5); which step a start has reached is otherwise read from
   which directories exist (item 4). It is created, and flushed, before the staged files,
   rewritten as the Amendment 2026-11-04, item 6, rewrites `agent.toml`,
   keeping its owner and DACL, and moves with the staging directory into
   the data root, where, after the commit, it passes `agent.toml`'s
   policy too, or the start refuses it with code 2 like a configuration
   file.
4. **Interruptions and their completion.** On every start, after the
   checks of `--config` before parsing and before the data directories'
   check, the service reads which of the data root, the staging and the
   legacy directory exist. A staging or legacy directory counts only when
   it is a directory, not a reparse point, SYSTEM owns it and its DACL
   passes `agent.toml`'s policy; one that does
   not is not used, read or deleted, and the start goes on as if it were absent, so a name an
   ordinary user created changes no outcome of a start without migration
   arguments (item 2.2 refuses it on the migrating route). A staging
   directory that counts holds a migration in progress when its
   `migration.json` passes that policy and parses; without one, beside a
   console-layout data root, it is the service's own creation
   interrupted, and a start with migration arguments deletes it, without
   following a reparse point, and migrates, while a start without them is
   code 5, which names it. Then:
   - a data root alone, or none of the three: no migration in progress; a
     start with migration arguments on a console layout migrates (item 2),
     and any other start is the Amendment 2026-11-04's (this amendment's
     item 6 for a console layout);
   - a staging directory beside a console-layout data root, an
     interruption before the first rename or after a reversal: a start
     with the recorded arguments continues from item 2.1; a start without
     them is code 5, which names the interrupted migration;
   - no data root, a staging and a legacy directory, an interruption
     between the renames: when `migration.json` records a reversal, the
     next start, with or without arguments, renames the legacy directory
     back, clears the mark and stops with code 5; otherwise it completes the commit once
     the staged tree passes item 2.5's checks, or stops with code 5 and
     names both directories;
   - a data root that is not a console layout, with a legacy directory
     and the data root's `migration.json`: a migration committed; the
     start runs, and item 5 continues;
   - any other combination: code 5, which names the directories, and
     nothing is changed.

   The start that the SCM's automatic start or its recovery runs carries
   no arguments; from the first rename on, the arguments the operator gave
   are the ones `migration.json` recorded, and no second request is
   needed.
5. **The old copies.** After the commit, each start, after it reports
   `RUNNING`, until no copy is left with `remove`, and always with
   `keep`, opens each object of the
   legacy directory without following a reparse point, matches its file
   ID with the record and checks it has one link, and gives it owner SYSTEM
   and a protected DACL that
   allows SYSTEM alone for an identity file and for the legacy directory,
   which holds them (§Data contracts §2's identity directory), SYSTEM and
   Administrators for the others; with `remove` it then deletes it, and the legacy directory
   once empty. A copy the service cannot open, restrict or delete, for
   instance one whose owner and DACL a handle held from before item 2.4
   changed, or one with another link, does not stop the start: it is logged as a warning in the file log, named in
   `migration.json` and retried at the next start. Deletion is not secure
   erasure. The legacy executable outside `%ProgramData%` holds no secret
   and is the package's. §Operational §4's purge removes the legacy
   directory and `migration.json` with the product's paths.
6. **The default refusal.** A start without migration arguments never
   starts a migration: on a console layout with no migration in progress
   it keeps the outcome of the Amendment 2026-11-04's checks (item 3),
   code 13 at the data directories (R17) or code 2 at `agent.toml`, and
   its reason adds
   `the data directory holds a console installation's identity files: migrate them before removing anything`.
   It completes a migration only from the first rename on (item 4). The
   package's default setup refuses a console layout before it changes the
   host (§Operational §1). A console installation the migration refuses
   for a cause item 2 gives no repair for (an identity that is expired,
   does not unseal or is inconsistent, an identity file whose DACL allows
   more, an owner the administrator cannot confirm) has one route: an administrator keeps its files aside, removes
   `<P>`, and installs anew with a new token, the old agent removed on
   the server.
7. **Evidence and disclosure.** After a migration the service's file log
   says so, with `agent_id`, the key's fingerprint, the choice and the
   copies' result; no log line or Application-log entry carries a token,
   key bytes or a SID; the enrolling account's SID is recorded in
   `migration.json` alone, readable by SYSTEM and elevated
   Administrators. The runbook that documents the migration discloses,
   for §Operational §2's "prior-copy exposure": the enrolling account's
   processes could read and decrypt `key.dat`, and replace the identity
   files, since enrollment (R1), and the migration cannot tell an identity
   they resealed on this host from the one enrolled here; every local user
   could read the identity files until the console agent restricted them,
   and `agent.toml`, with its token until the token was removed, until the
   migration; backups, shadow copies, crash dumps, the page file,
   antivirus quarantine and the console's command history (the token) may
   keep copies; a clone of the machine's disk unseals the same key; a
   handle opened before item 2.4 keeps the access it was granted, which
   for the enrolling account includes taking the copy's ownership, out of
   the service's reach; the certificate stays valid until it expires,
   there being no revocation before F4. When a compromise is suspected the
   remedy is a new enrollment and the removal of the old agent on the
   server, not the migration.

**Tests.** Unelevated tests over temporary roots, with the current user in
SYSTEM's place as the Amendment 2026-11-04's tests do and a failure injected
at each step without a Cargo feature, assert items 1 to 7: each refusal and
its code, with the console installation's bytes and place as item 2 leaves
them; a file held open for writing refused; a staging or legacy directory
not owned by the service ignored and left; the generated configuration and
anchor; each interrupted state completed, reversed or refused as item 4
says; the copies under both choices, and one the service cannot restrict
reported without stopping the start; no secret or SID in any line. A target
of the service and SYSTEM tests (the Amendment 2026-11-01, point 4),
`install_ac_013_migration`, enrolls a real console agent elevated, against
the test's own enrollment and heartbeat server, into a console-layout
fixture on rust-ci's runner and asserts: the default refusal
unchanged; item 2's refusals with the console installation in place and an
elevated console agent still starting from it; with each choice, a service
that reaches `RUNNING` and sends a heartbeat with the legacy `agent_id` and
client key without enrolling, the identity's owner and DACL, and effective
access to the migrated identity and the remaining copies denied to a
standard user and to the restricted administrator token of the Amendment
2026-11-04's tests; a restart without arguments. Its red run is a probe pull
request, as point 4 provides. A real ingest and reboots stay with the
isolated machine of point 4.

**Effect.** install_ac_013 is tested against items 1 to 7; its setup half
(the default refusal, the route that asks for the migration, which starts
the service with its arguments from the setup's own elevated code, and an
MSI that leaves `<P>` alone on it) stays with the package (install_ac_001,
install_ac_011), which also decides the migration codes'
place among those the SCM does not restart (install_ac_008). By scope:
§Operational §1's refusal of a pre-existing data directory does not apply to
the migration route on a console layout; §Operational §2's "may stop the
manual agent" becomes the refusal while it runs (item 2), its "before
starting the service" becomes "during the service's `START_PENDING`, before
`RUNNING`", its "Failure preserves a recoverable original" is item 2's
console installation in place and restricted, and its "verifies old
product-owned copies are removed with the operator's explicit migration
choice" becomes item 2.4's restriction of every copy and item 5's
restriction and removal, and §Operational §4's purge removes the staging
and legacy directories and `migration.json`; §Data contracts §2's layout,
and the Amendment 2026-11-04, item 1's, gain the staging and legacy
directories under `<P>` and `migration.json` in the data root; §Data
contracts §3's operator inputs gain the start arguments, which carry no
secret; the second Amendment 2026-11-01, item 3 (`START_PENDING` lasts
through a migration); the Amendment 2026-11-04, item 3 (on every start, the
read of item 4 precedes the data directories' check, and on the migration
route the lock precedes the configuration's checks, which apply to the
generated configuration), item 4 (the migration is a second writer of
`identity\`, with the same rules) and item 5, whose consistency check runs
on the legacy identity. Codes 2, 5, 6 and 13 gain the causes above, within
their meanings; no code or Application-log entry is added. The installation
runbook's code-13 repair says not to remove a console installation's
identity files before migrating them, or before keeping them aside when the
migration refuses them (item 6). Debt #87 closes with the implementation and the package's
half. The threat model's R1 and R17 are amended with it (its Amendment
2026-11-05). No ADR changes, no dependency of `cg-agent` and no privilege is
added; `migration.json` records the enrolling account's SID, a datum about a
person that stays on the host. Manuel took the design's four choices in chat
on 2026-11-05 (the service as SYSTEM asked by start arguments; `remove` or
`keep` required; completion forward without arguments from the commit; the
threat model in the same review); the completion, without arguments, of a
commit interrupted by a crash between the two renames extends the third.
Like the amendments it extends, this one is Manuel's to approve: asked in
chat on 2026-11-05 with the compare URL, the points of his list it touches
(those amendments, the start arguments, the security posture, the threat
model, the enrolling account's SID, that extension of the third choice and
the codes' new causes), he answered "Sí, apruebo". Status stays
**Accepted**.

## Amendment 2026-11-07: the client certificate's PEM

**What surfaced it.** Debt #146. A `cert.pem` whose first `CERTIFICATE`
block is good, in a document TLS refuses, passes the Amendment 2026-11-04,
item 5: the identity step's reader stops at that block
(`certificate_identity`, `agent/cg-agent/src/x509.rs`), while the one TLS
uses goes through the whole document (`certificates_from_pem`,
`agent/cg-agent/src/tls.rs`). The service then reports `RUNNING`, opens its
capture and ends with code 6 when it builds its TLS configuration, and a
server's answer that carries such a document is written first. Refusing it
at the identity step is stricter than that item's "validates nothing else of
it there", so the item changes before the code does.

**Amendment.** In installed mode the identity step accepts no certificate
document that the reader TLS uses refuses. Such a document fails the
consistency check of the Amendment 2026-11-04, item 5, as a certificate that
fails either of its two fields does: code 3 at enrollment, with nothing
written, and code 5 at the identity step, with item 4's repair. The line
names the failed condition and not the reader's message, which can quote the
file. The two fields are still read from the document's first `CERTIFICATE`
block, the end-entity certificate TLS presents, and FR-006's check of the
server's answer stays. The agent validates nothing else of the certificate
there: its signature and validity stay with TLS (SPEC-003), and a
certificate TLS refuses for what it holds and not for how its document is
written, for instance one that is not X.509 v3, stays code 6. The console
keeps FR-008's fingerprint check alone.

**Effect.** For the PEM document alone this supersedes "validates nothing
else of it there". A `cert.pem` of that shape now ends the start at the
identity step, before capture and heartbeat, with code 5 where it was code 6
after capture opened; in the server's answer it is code 3, where the file
was written and code 6 followed. Codes 3 and 5 gain that cause, within their
meanings (a malformed answer, an identity that fails item 5), and the
installation runbook's table gains it with the code that implements it. The
legacy migration's check of `cert.pem` (Amendment 2026-11-05, item 2.3) reads
the document the same way and still requires one certificate. install_ac_005
is tested against this amendment by unelevated tests of the reader and of
`check_issued`. What TLS accepts does not change; no exit code, setting,
dependency, privilege or ADR is added. Like the amendments it changes, this
one is Manuel's to approve: asked in chat on 2026-11-07 with the compare URL,
he answered "Sí, apruebo". Status stays **Accepted**.

## Amendment 2026-11-07 (second): the migration's residuals

**What surfaced it.** The fresh-context review of install_ac_013's
implementation. An ordinary user who created an entry in a file transaction
(TxF) before the Amendment 2026-11-05, item 2.1, can commit it in `<P>` or the
data root after that item, past the DACL it gave them, so its "no ordinary user
can create an entry in them, through a handle opened before or after" does not
hold for a transaction, and item 2.2's listing does not see a name a
transaction still holds. A named stream on either directory is no entry
either. The enrolling account can lengthen a file item 2.3 reads whole to any
size. That amendment gives no code to a failure of its item 2.5, of its item
4's deletion or of recording a reversal, its item 4 takes a record that cannot
be read for one that is not there and deletes it, and its "each refusal before
the commit" does not say what it reaches. Below, an item with a dot, and "the amendment's item", are
that amendment's.

**Amendment.**

1. **File transactions.** Item 2.1's sentence holds for handles, not for an
   entry created in a file transaction before it. Just before the first rename
   the service reads the names of `<P>` and the data root again. Apart from the
   staging directory, a name that was not there when item 2.2 checked stops the
   start with item 2.2's refusal and repair (code 5). A file item 2.2 requires
   that has gone stops it as one missing there does, with the amendment's item
   6's route. A failure a pending transaction causes is the failing step's: on
   the route, code 13 at item 2.1 and code 5 after it. Where Windows says that
   a transaction caused it the line says so; a transaction can also show as a
   sharing failure. An entry a transaction commits after that read is neither
   read nor used: under `<P>` it stays, and in the legacy directory the
   amendment's item 5 names it as not reached, so that with `remove` that
   directory stays. A hard link created in a transaction is the same: the
   checks of items 2.2 and 2.4 do not see it while it is pending, and the
   amendment's item 5 reports that copy as not reached, restricted.
2. **Named streams.** A named stream on `<P>` or the data root is not listed or
   read. One on the data root moves with it to the legacy directory, and with
   `remove` goes with that directory. Nothing of the agent's reads them.
3. **The read's bound.** Item 2.3 refuses a file above 16 MiB, unread (code 5,
   the file named). No file of the console installation comes near it.
4. **Other failures.** A failure of item 2.5, of the amendment's item 4's
   deletion of a staging directory or of recording or clearing a reversal is
   code 5. A
   `migration.json` in a staging directory that counts, which cannot be opened
   or read for a reason other than its custody check, is neither a record nor
   its absence: the start is code 5 and nothing is deleted. Beside a console
   layout an administrator who has checked it may remove the staging directory,
   which, past item 2.4, loses the enrolling account's SID; between the renames
   the line names both directories, and the start goes on once the record can
   be read.
5. **What "each refusal" reaches.** It reaches every refusal of the route from
   the lock on, the lock's included, whose line stays and is followed by that
   sentence, and each stop beside a console layout with a staging directory
   that counts and no legacy directory that does, arguments other than the
   recorded ones included. Three refusals do not add it: one of the amendment's
   item 1 for the form of the arguments, which precedes the route; a failed
   rename back, as the amendment's item 2 says; and a failure to record a
   reversal,
   after which too the data root is at the legacy directory's name, whose line
   names both directories and says that the next start completes the commit.
   The objects it names are read when the refusal is made, so that it says what
   an earlier, refused start restricted too, as far as they can be read then.

**Effect.** Item 2.1's sentence is read with this amendment's item 1, and by
scope so is §Data contracts §2's "must prohibit unprivileged creation", for an
entry created in a file transaction before a host's migration closed its
directories. Item 2.2's listing is repeated, by name, just before the first
rename. Item 2.3 gains the bound,
codes 5 and 13 gain these causes within their meanings, the amendment's item 4
gains the third state of a record, and the lock's lines on the route gain that
sentence after them. The threat model's §1 is amended with it (its Amendment
2026-11-07). install_ac_013's unelevated tests assert these items, with real
file transactions for item 1. No exit code, setting, dependency, privilege or
ADR is added. Like the amendments it changes, this one is Manuel's to approve:
asked in chat on 2026-11-07 with the compare URL, he answered "Sí, apruebo".
Status stays **Accepted**.

## Amendment 2026-11-09: the setup's elevated code and the service's adoption of its configuration

**What surfaced it.** The package. §Data contracts §3 and §Operational §1 ask
setup to take a masked token and report the outcome, §Data contracts §2 has
`agent.toml` and `server-ca.pem` owned by SYSTEM, and the Amendment 2026-11-05 has setup start the
service "from the setup's own elevated code", but no text says what that code
is. WiX's Burn reaches a package only by its command line or an MSI property
and gives it no input stream (read at the `v7.0.1` tag), so the standard
bootstrapper cannot carry the token within §Data contracts §3. An elevated
administrator cannot create a file owned by SYSTEM without enabling
`SeRestorePrivilege` (error 1307, `install_ac_004_custody_residuals.rs`),
which the agent may not do (ADR-0010 §Compliance) and item 1 keeps for the
setup; SYSTEM can. On a fresh installation no service exists before
the MSI commits, and inputs are to be validated before it. The spike of pull
request #91 ran the chain below on a hosted runner, with the agent's executable
standing in for `cg-setup`.

**Amendment.** `<P>` and the data root are as in the Amendment 2026-11-05.

1. **`cg-setup`.** The setup's elevated code is one Rust executable,
   `cg-setup.exe`, built in this workspace from `agent/cg-setup/` with the
   workspace's existing Windows binding and no new third-party crate, at the
   same release version as the agent (§Data contracts §1). Applying ADR-0010
   §Compliance to it as well, it enables no
   privilege and does not adjust its token. The
   setup is WiX's unmodified Burn engine and standard bootstrapper
   application, whose chain is: `cg-setup` **preflight**, the MSI, a vital
   rollback boundary, then `cg-setup` **configure**. Burn carries no secret:
   the token is read only by `cg-setup`, from the bootstrap file or the
   wizard, and is written only to the staged configuration (item 3).
   Both steps run on every install, repair and upgrade, and on uninstall
   neither; if the MSI fails, Burn's rollback runs preflight's reversal
   (item 3). The interactive route is a Win32 dialog of the same executable
   with a masked field, feeding the same validation and staging, built
   after the unattended route; whether its window is visible and in the
   foreground from a Burn child is tested on the isolated machine of the
   Amendment 2026-11-01, point 4, and if it is not this choice reopens for
   the wizard alone.
2. **The unattended route's inputs.** `setup.exe` takes, as bundle variables
   that carry no secret: `CG_BOOTSTRAP=<path>`, the bootstrap file of §Data
   contracts §3; `CG_MIGRATE_LEGACY=remove|keep` and
   `CG_TRUST_ANCHORS=<fingerprints, comma-separated>`, the migration route
   of the Amendment 2026-11-05. The bootstrap file admits exactly
   `server.url`, `server.heartbeat_url`, `server.trust_anchor_path` (the
   source of the anchor, which is read once and checked by fingerprint),
   `enrollment.token` and `setup.trust_anchor_sha256`; any other key is
   refused. The runbook's unattended command includes `-norestart`: the
   standard bootstrapper application reads it only from the command line,
   and without it a silent run may restart the computer if the MSI asks,
   which §Operational §4's "Do not restart the computer automatically"
   excludes and this setup cannot enforce. By scope, §Operational §4 holds
   for the runbook's command.
3. **Preflight.** Before anything changes the host it checks the platform
   and elevation, and refuses (27) a `<P>` or data root that is a reparse
   point, without following it. Then it reads the state of the host, by name
   without opening `identity\`, the first of these that applies:
   - a migration in progress, which it reads by name, a directory
     `agent.migrating`, or `agent.legacy` with no data root: only the
     migration route, with the arguments it recorded, continues; any other
     request is refused (28);
   - a console layout: refused (28) unless the migration is requested, the
     package's default refusal (the Amendment 2026-11-05, item 6);
   - `<P>` or the data root exists and is not a directory, or fails the
     service's check of those directories (the
     Amendment 2026-11-04, item 3), or `agent.legacy` exists with a data
     root and no `identity\`: refused (27);
   - `identity\` present (an enrolled or preserved host, a kept legacy
     directory included): with a bootstrap, refused (30); without one, no
     token is taken and the service is started with no argument;
   - `agent.toml` and no `identity\` (a pending host): new input replaces
     the configuration; without any, the service is started with no
     argument;
   - neither: a bootstrap or the wizard's input is required (22).

   A migration requested on any state but the first two is refused (28). On
   those two it checks only the arguments' form and reads no file under
   `<P>`, the service being the one that checks them (the Amendment
   2026-11-05, item 2); a name an ordinary user planted yields at most a
   refusal. On the others it then checks what that state takes in: the inputs; the trust anchor
   against the fingerprints; the generated configuration, by the same
   checks the service applies (the Amendment 2026-11-04, item 2); a
   conflicting service; and a downgrade found from the installed binary.
   Only then, on every route but a migration's, does it remove the staged
   files and the record an earlier attempt left, and, on a route that
   stages, create what is absent of `<P>` and the data root with owner
   Administrators and a protected DACL for SYSTEM and Administrators alone,
   and in the data root, each created new with that security,
   `server-ca.pem.setup` and `agent.toml.setup`, the only file the setup
   writes this token to (a pending host's `agent.toml` keeps its own earlier
   token until item 6.6 deletes it, and the bootstrap file is the
   operator's, §Data contracts §3). On every route but a migration's, staging
   or not, it writes `setup-attempt.json` in the data root, which records what
   it created, if anything, the fingerprints and whether the service was
   running, and holds no secret.
   It then stops a running service and proves it `STOPPED` within 75
   seconds, longer than the service's 60-second stop deadline; a refusal or
   failure after staging removes what it staged before it returns. On the
   migration route it creates and changes nothing under `<P>`, and a running
   service refuses that route (26). If the MSI fails, Burn runs preflight's
   reversal, which removes what the record names and starts again a service
   the record says was running. "Before
   changing the host" (§Operational §1) excludes Burn's own registration
   and package cache, which precede any package and which Burn removes on a
   refusal.
4. **The MSI.** It creates nothing under `<P>`, on any route. It is
   installed only through the setup: a launch condition admits it only when
   the setup runs it or when it is already installed, so a direct `msiexec`
   installation or major upgrade is refused. The published MSI is a
   verifiable release asset, not an installation route; by scope this
   narrows install_ac_001's "Setup/MSI install". The upgrade family is one
   `UpgradeCode`; the previous product is removed early in the new
   transaction (`afterInstallInitialize`), so that a failure rolls its
   removal back. It registers the Event Log source, whose message file is
   `cg-agent.exe`, which gains a message table for entries 1000 to 1003.
5. **Configure.** After the MSI commits, with no token in hand, it checks
   the staged files' custody and that the installed binary is this
   package's version, applies the failure actions (item 8), records the
   position of the service's log, starts the service with the arguments of
   item 6 or of the Amendment 2026-11-05, or with none, deletes the record,
   and observes the outcome for up to 60 seconds (item 7).
6. **The adoption.** The service adopts the staged configuration only on a
   start whose SCM start arguments after the service's name are exactly
   `--adopt-staged-config`, once, and `--trust-anchor-sha256=sha256:<64
   lowercase hexadecimal digits>`, one or more, with the form and exact-set
   rule of the migration's. Those arguments carry no secret, only the
   holders of the service's start right can pass them, and the SCM does not
   keep them. A start without them never adopts, and leaves staged files
   untouched. As SYSTEM, during `START_PENDING`, advancing its checkpoint:
   1. Before any change it reads the names under `<P>`: on a console layout
      or a migration in progress these arguments are code 2, as the
      Amendment 2026-11-05, item 1, rules for arguments a migration did not
      record.
   2. It takes the instance lock (code 10 while another instance runs).
   3. A name `identity` in the data root is code 5: adoption never points
      an enrolled identity at new inputs (§Operational §1). No staged
      configuration is code 2.
   4. It opens each staged file without following a reparse point and holds
      that handle: a regular file, one link, owner SYSTEM or Administrators,
      a protected DACL with allow entries for SYSTEM and Administrators
      only, at most 16 MiB, read through the handle excluding writers. A
      configuration that fails this or the checks the service applies to
      `agent.toml` (the Amendment 2026-11-04, item 2), has no token, or has
      a `setup` table, is code 2. An anchor that fails this, or does not
      match the fingerprints exactly, is code 6.
   5. It closes `<P>` and the data root to owner SYSTEM as the Amendment
      2026-11-05's item 2.1 does (code 13 if it cannot), sets each staged
      file's owner to SYSTEM and its protected DACL for SYSTEM and
      Administrators, and checks its link count again.
   6. With no name `identity`, whatever final `agent.toml` or
      `server-ca.pem` exists, a pending host's or one an interrupted
      adoption left, it deletes through a handle, the configuration first.
      It closes its handles and renames the anchor, then the configuration
      last, without replacing. That last
      rename is the configuration's commit. A failure in steps 5 and 6 with
      no code above is code 5 (as the Amendment 2026-11-07, second, item 4).

   The start then continues as any other, and the file log opens after
   adoption. A process that dies during adoption is restarted without
   arguments and adopts nothing: before step 6's deletion a pending host
   runs on its earlier `agent.toml`; from that deletion to the last rename
   it is code 2 at the absent file; after it, the commit stands. The retry
   is the setup. A token left in `agent.toml.setup` because the service
   never adopted it stays readable by SYSTEM and Administrators alone, and
   the next setup that passes its checks removes it, on any route but a
   migration's. A default
   uninstall leaves it, which the runbook discloses; an enrollment token is
   single-use (SPEC-002), and its lifetime is the server's.
7. **The outcome.** Configure reads `logs\agent.jsonl` after the recorded
   position, the file's ID and size, which accounts for a file that does
   not yet exist or that rotates. Operational is `RUNNING`, then the
   identity line, then a
   successful heartbeat line, whose text a test of the agent pins; it
   claims nothing on a level that hides those lines. `setup.exe`'s exit code
   is the operator's result: 0 operational. 20 to 31, refused before the
   MSI: 20 platform, 21 elevation, 22 no input, 23 bootstrap's access,
   24 invalid input, 25 anchor, 26 conflicting service, 27 an untrusted
   path, 28 console layout or a migration asked otherwise, 29 downgrade,
   30 already configured, 31 service not proved stopped. 40 to 45: 40 the
   setup could not write or check its own state (staging before the MSI,
   or configure's checks and failure actions after it), and, the MSI having
   committed and staying installed, 41 the SCM refused the start, 42 the
   service stopped with a code, 43 pending at the timeout, 44 running but
   not observable, 45 a restart is pending. Burn's own results pass through
   unchanged: a downgrade Windows Installer finds first is 1638, before any
   package runs, and an MSI failure is its Windows Installer code.
8. **Failure actions.** Configure applies them with
   `ChangeServiceConfig2W`, on every route that reaches them: restart after 60, 120 and 300
   seconds, the count reset after 86400 seconds, and the failure-actions
   flag left unset, so the SCM restarts a process that dies and no service
   that reported `STOPPED`, whatever its code. This settles the second
   Amendment 2026-11-01's "the installer's setting" and the Amendment
   2026-11-05's placing of the migration codes: none is restarted.
   Windows Installer's own failure-action table is documented as not
   working, and WiX's utility action holds one delay.

**Tests.** `package-ci`, on a hosted Windows runner, installs the setup and
MSI; those tests have no local venue and follow the Amendment 2026-11-01,
point 4's probe (CLAUDE.md control §1); a test that runs `cg-setup` against
the host itself runs only in that job and fails without acting elsewhere. The
agent's adoption is tested like
the migration: unelevated over temporary roots, with a failure and a crash
injected at each step, and in the SCM target. A filtered administrator's and
a standard user's access to the staged files, and `SERVICE_START` denied to
both, are asserted. That an administrator creates the staged files with no
privilege enabled is asserted by launching the real `cg-setup`. A real UAC
token, the wizard's window and the 60 seconds against a real ingest stay with
the isolated machine.

**Effect.** By scope, §Operational §2's "Create a SYSTEM-owned protected
directory before writing any sensitive byte" is, for the configuration on a
fresh installation, item 3's Administrators-owned protected directory, whose
ownership item 6.5 passes to SYSTEM; the identity's directory stays SYSTEM's
from creation. §Data contracts §2's layout gains the staged files and
`setup-attempt.json`. §Data contracts §3's "the protected destination" is the
staged file; its "existing config fields" narrow to item 2's, the others
taking their defaults, and `server.trust_anchor_path` is there the anchor's
source; its operator inputs gain items 2 and 6. §Operational §1's
"pre-existing data directory" is read by item 3's states. §Operational §2's
token hygiene gains item 6's leftover. §Operational §4's repair and upgrade and install_ac_011
keep their text but for a pending host given new input, whose configuration
item 6 replaces. `cg-setup`'s source sits with the agent, as a workspace
member, and the package's other sources stay under `deploy/windows/`
(§Operational §5). The second Amendment 2026-11-01, item 3 (`START_PENDING`
lasts through adoption). The Amendment 2026-11-04, item 3 (adoption, and its
lock, precede the read of `agent.toml`). The Amendment 2026-11-05, item 1 ("Any other start
argument" excepts item 6's), and its item 4's "any other start" excepts a start
with item 6's arguments. Codes 2, 5, 6, 10 and 13 gain these causes within
their meanings; the setup's exit codes are
new and are not the agent's. Purge (§Operational §4, install_ac_012) is not
settled here: this amendment gives it no route, and it is decided with that
criterion. No ADR changes, and no dependency of `cg-agent` or privilege is
added; `cg-setup` is a new elevated component, a new operator interface and a
change to what SYSTEM adopts, and the threat model is amended with it (its
Amendment 2026-11-09). Manuel chose on 2026-11-09, in chat, each in the
recommended option: `cg-setup` on stock Burn; the service's adoption over
`SeRestorePrivilege`; the operator contract of items 2, 3, 4 and 7, with the
`-norestart` of item 2 as one proposal; and the probe for `package-ci`. He
approved this text on 2026-11-09, in chat: "Sí, apruebo". Status stays
**Accepted**.

## Amendment 2026-11-10: the setup's floor, its readings, the record, the stop and the outcome

**What surfaced it.** C4, the first half of `cg-setup`
(`docs/handoff-session-60.md`), and the plan of the second. Code 20 refuses
an architecture but no Windows version, and `IsWow64Process2`, which
`cg-setup` imports, is absent from early Windows 10 releases, so such a
Windows fails to start it instead of exiting 20. Item 3 of the Amendment
2026-11-09 leaves four of preflight's readings open (#151). It names a
conflicting service (26) and a downgrade found from the installed binary
(29) without saying what either is, `setup-attempt.json` without its form,
and the reversal without how Burn reaches it. Item 7 names 45 without
saying where the setup learns of a restart, and its heartbeat line is
pinned by no test of the agent. The Amendment 2026-11-01, point 4, governs
the real SCM tests of `cg-agent` alone. This amendment settles those
points.
Below, the product service is the service named `CyberGuardAgent`, its
command line is the one §Data contracts §3 gives with the fixed paths, and
the installed binary is `<ProgramFiles>\CyberGuard\Agent\cg-agent.exe`, with
`<ProgramFiles>` resolved through the OS (§Data contracts §2).

**Amendment.**

1. **The platform's floor.** Code 20 is also a Windows below version 10.0
   build 17763 (Windows 10 1809, Windows Server 2019). The compatibility
   record (§Test scenarios) names Windows 10 without a build and Server
   2019, whose build this is, so earlier Windows 10 releases are outside
   it.
   `cg-setup` reads the version with `RtlGetVersion`, which no
   compatibility manifest changes, before any other check, and its line
   names the version it read: a compatibility mode applied to the setup
   lowers it, which yields 20. It resolves `IsWow64Process2` at run time
   after that check, so that a Windows 10 below the floor reaches the check
   and exits 20. The Rust standard library of this target supports
   Windows 10 and later; a Windows before 10 that does not load `cg-setup`
   gets its package's failure from setup.exe, not 20.
2. **Item 3's readings (#151).** An untrusted state is 27 whatever the
   request asks, a migration included: its bullet refuses it as a state.
   On a migration in progress or a console layout, a request that gives a
   bootstrap, or asks for no migration, is 28. A migration request whose
   form is not the service's is 24 there. A host whose names cannot be
   read is 27, in the order of states of that item 3, the service's own
   reading. A
   `%ProgramData%`, `%ProgramFiles%` or host name that Windows does not
   report is 40.
3. **A conflicting service (26).** A product service whose configuration
   cannot be read, or is not the product's, is a conflicting service. It
   is not the product's when its type is not exactly own process, its
   account not `LocalSystem`, or its command line not the product's, the
   two paths in it equal but for ASCII case, as the service compares them
   (the Amendment 2026-11-04, item 2), and the rest exactly.
   Its start type is not compared: a disabled service is 41 at configure.
   The check runs on every route, a migration's included, since the
   service's configuration is not a file under `<P>`. On the migration
   route a product service in any state but `STOPPED` is 26 too. No
   product service is no conflict. A service control manager that cannot
   be opened is 40.
4. **A downgrade (29).** Preflight reads the installed binary's version
   resource, on every route. A numeric file version above `X.Y.Z.0`, where
   `X.Y.Z` is the numeric version `cg-setup` was built with, is 29. An
   installed binary that does not exist is none. One that exists and whose
   version cannot be read is 40.
5. **The staging and the record.** On every route but a migration's, after
   items 3 and 4, preflight removes the staged files and the record an
   earlier attempt left. Before any removal or creation under `<P>`, it
   holds `<P>` and the data root open, each as it finds or creates it,
   without following them and sharing no deletion, and checks them through
   those handles with the service's check of them. A directory it creates
   is created new: a name that is there by then, or one that fails that
   check, is 27. It deletes each name without following it, and a
   directory under one of those names is 27. On a route that stages it
   creates what is absent of `<P>` and the data root, writes
   `setup-attempt.json`, and creates the staged anchor and the staged
   configuration, in that order. On the route that starts without input,
   it writes the record alone. The record is created new, with the staged
   files' security. It holds a JSON object of at most 64 KiB with exactly
   these keys:
   - `format`, the number 1;
   - `created`, the names it created or is about to create, from
     `product_root`, `data_root`, `staged_anchor` and `staged_config`;
   - `fingerprints`, the anchor's, an empty array when nothing is staged;
   - `service_running`, whether the product service was in a state other
     than `STOPPED`, `STOP_PENDING` included, before preflight stopped
     it.

   It names no path and holds no secret. A refusal or failure after the
   record removes what the record names, in this order: the staged files,
   the record, then the data root and `<P>`, each only if the record names
   it and it is empty. That happens before preflight returns. A crash
   before the record, or between the record's removal and a directory's,
   leaves empty directories with their final security, which the next
   preflight accepts.
6. **The stop (31).** Preflight then sends the product service, if it is
   not `STOPPED`, the stop control. Within 75 seconds of the first request
   it proves `STOPPED`, sending the control again while the service cannot
   accept it. A service still in another state at the end is 31, after the
   removal of item 5. A service that does not exist needs no stop.
7. **The reversal.** Burn reaches it as `cg-setup`'s `reverse` verb (item
   9) when it rolls preflight back. Before it opens any file, the reversal
   reads the host's state as preflight does (item 3 of the Amendment
   2026-11-09). On an untrusted state, a migration in progress, a console
   layout or a host with no data root it changes nothing and exits 0. A
   host whose names cannot be read, which preflight refuses as untrusted,
   is the one untrusted state on which it exits 40 instead.
   Otherwise it holds `<P>` and the data root as item 5 does, and changes
   nothing, with exit 0, if either fails that check. It then reads the
   record with item 8's checks of the record. With no record it changes
   nothing and exits 0. A deletion that fails is 40.
   With a record that passes them, it removes what the record names, in
   item 5's order, and then starts the product service with no argument
   when `service_running` is true. With a record that fails them, it
   removes the staged files and the record by their names, starts nothing,
   and exits 40. Each name is deleted without following it, and a
   directory under one of those names is left, with exit 40. A record that
   a crash left behind belongs to that earlier attempt, and the next
   preflight that passes items 3 and 4 removes it (item 5). Until then a
   reversal that reads it starts the service only if that attempt had
   found it running.
8. **Configure.** It reads no input file. On a route other than a
   migration's, it holds `<P>` and the data root as item 5 does, 40 if
   either fails that check, and reads the record as item 6.4 of the Amendment
   2026-11-09 opens a staged file, and checks its form: these are the
   record's checks. On a route that staged it checks each staged file that
   way. Either failure is 40, and leaves the record for the next preflight.
   - **The version.** The installed binary's numeric file version must be
     `X.Y.Z.0`, and its `ProductVersion` string `cg-setup`'s own version.
     If not, configure starts nothing and leaves the record. It exits 45
     when Windows holds a rename onto the installed binary for the next
     restart (`PendingFileRenameOperations` or
     `PendingFileRenameOperations2`, a destination compared without its
     `!` and `\??\` prefixes and equal but for ASCII case), and 40
     otherwise. After
     that restart the product service starts without arguments, so the
     staged files are not adopted, and the operator runs the setup again,
     as before.
   - **The failure actions.** Item 8 of the Amendment 2026-11-09 sets the
     failure-actions flag to false, which its "left unset" means: a flag
     set earlier is cleared.
   - **The start.** With the record's fingerprints it starts the service
     with the arguments of the Amendment 2026-11-09, item 6. With an empty list it starts the service
     with none. On the migration route it uses the arguments of the
     Amendment 2026-11-05, item 1, from its own variables.
   - **The outcome.** The identity line of the Amendment 2026-11-09, item
     7, is the agent's `agent identity ready` and its heartbeat line the agent's `signed heartbeat sent`,
     each a JSON line whose `fields.message` is that text. A test of the
     agent pins both. Before the start, configure records the log's
     position: the file ID and size of `agent.jsonl`, or its absence, and
     the IDs of the log files present. It then reads, without following a
     reparse point and sharing read, write and delete, that file from that
     size, wherever rotation has moved it, then each log file whose ID was
     not present, oldest first (the archives from the highest number, then
     `agent.rotating.jsonl`, then `agent.jsonl`), each up to its last line
     end. The 60
     seconds run from the start request. A service that reports `STOPPED`
     in them is 42, and one still pending at their end is 43. One
     `RUNNING` whose two lines have not both appeared in order by then is
     44.
9. **`cg-setup`'s command line.** Burn runs `cg-setup.exe` with one verb,
   `preflight`, `configure` or `reverse`. `preflight` takes `--bootstrap=`,
   `--migrate-legacy=` and `--trust-anchors=`, `configure` the last two,
   from the bundle variables of item 2, each at most once, an empty value
   as not given. `reverse` takes nothing. `cg-setup --version` answers
   `cg-setup <version>`. Any other command line is 40. Each verb checks
   item 1 and the elevation first. `cg-setup` writes its refusal or
   failure as one line on standard error, never the token or a line of an
   input file. Its version resource follows the agent's (the Amendment
   2026-11-01, point 2) with its own file name, and carries no message
   table.

**Tests.** Item 1's comparison is tested on build numbers below, at and
above the floor. Item 5's staging and the reversal are tested on temporary
roots, with a failure injected at each step. The product service's checks,
the stop, the failure actions and the observer are tested against test
services of their own name: `cg-setup`'s SCM client takes the service's
name, as its tests take the paths. Those tests follow the Amendment
2026-11-01, point 4, as `cg-agent`'s SCM tests do: a test-only feature of
`cg-setup`, rust-ci's Windows job alone, a failure without acting off a
GitHub-hosted runner, and their red run on a probe pull request; CLAUDE.md
states it. The real `cg-setup` runs against the host only in `package-ci`,
under the Amendment 2026-11-09's *Tests*: `preflight` and then `reverse` on
a fresh hosted runner, with a bootstrap file and anchor the test creates
and a token from which every privilege but `SeChangeNotifyPrivilege` is
deleted. That asserts the staged files' security, the record and its
removal, and that the staging needs no privilege.

**Effect.** §Scope's "Windows x86-64" gains item 1's floor; the
compatibility record and #59 are unchanged. Item 3 of the Amendment
2026-11-09 changes by items 2 to 7, which supersede it where they differ
(an untrusted state with a migration requested is 27, not 28; the
reversal is narrowed to item 7's): its conflicting service and downgrade are
checked on the migration route too, and the order it gives (record, then
stop) holds, with item 5's order inside the staging. Its item 5 gains item
8, and its item 7 gains item 8's lines and 45's cause. Its item 7's code 40
gains the causes of items 2, 3, 4, 7 and 9: what the setup could not read
of the host or of its own state before the MSI, the reversal's failure, and
a command line Burn did not form; its 27 gains item 5's names. Its item
8's "left unset" is item 8's flag set to false. §Operational §4's "Refuse downgrade ... before stopping a
healthy service" is item 4, which precedes item 6's stop. The Amendment
2026-11-01, point 4, covers `cg-setup`'s SCM tests. No ADR changes. No
dependency of `cg-agent` or privilege is added, and no operator input: item
9's command line is Burn's, not the operator's, and carries no secret. The
stop, the record and the reversal are those of the Amendment 2026-11-09's
item 3, with which the threat model's Amendment 2026-11-09 was ratified.
The reversal opens no file under `<P>` on a host where preflight opens
none (item 7). The record is written and read only in a data root held
open and checked as item 5 says. Four cases stay with the setup's
administrator, within that threat model's "elevated administration is not
a threat boundary". In the first, a record a crash left behind drives a
later reversal (item 7). In the second, a second setup that runs while the
service is still adopting replaces staged files the service then renames
without checking them; the service then refuses them (code 2 or 6, owner
not SYSTEM). In the third, a configure that exits 40 or 45 before its start
leaves stopped a service preflight stopped, until the setup runs again. In
the fourth, a reversal on a host that became untrusted leaves the staged
files, readable by SYSTEM and Administrators alone, until a setup passes
its checks there. Manuel chose item 1's floor on 2026-11-10, in chat: "a, suelo en
build 17763". He approved this text on 2026-11-10, in chat: "Sí, apruebo". Status stays
**Accepted**.

## Amendment 2026-11-11: the stop's reading in the record, the reversal's start and the observer's readings

**What surfaced it.** C5's libraries (`docs/handoff-session-62.md` and
`docs/handoff-session-63.md`) and the review of configure's observer
(pull request #106) found four readings that the Amendment
2026-11-10 leaves open or settles against its own intent:

- `service_running` is read at item 3's check, and the record is written
  before item 6's stop. A product service started between the two, by an
  administrator or by a restart its failure actions schedule, is stopped
  while the record says it was not running, and the reversal leaves it
  stopped (#153).
- A reversal whose deletion fails after the record's removal exits 40 and
  starts nothing, though the record had found the service running (#152).
- A refusal after the record whose removal then fails keeps the refusal's
  code; item 5 does not say so (#152).
- After a start the SCM accepted, a product service whose state cannot be
  read, or that no longer exists, has no code in item 8.

Manuel chose the four readings on 2026-11-11, in chat.

**Amendment.** Below, items 3 to 9 without a date are those of the
Amendment 2026-11-10, and the numbered points are this amendment's.

1. **The stop's reading (#153).** Item 6's stop reports whether its first
   reading found the product service in a state other than `STOPPED`,
   `STOP_PENDING` included. When it did and the record's `service_running`
   is false, preflight rewrites the record, its `service_running` true and
   the rest unchanged, after the stop and before any removal of item 5
   that a refusal after the stop makes. It opens the record without
   following a reparse point and sharing nothing, through the data root
   held as item 5 says, checks it as item 8 opens the record (a regular
   file with one link, and its security), and writes it whole through that
   handle, its end set at the new length. This is the one write to a record
   after item 5 creates it. A rewrite that fails is 40, after item 5's
   removal. A crash leaves the record that says false, the one that says
   true, or a partial record that fails item 8's checks, which a later
   reversal removes without a start: the first disclosed case of the
   Amendment 2026-11-10's *Effect*. The rewrite goes one way: a record that
   says true stays true when the stop finds the service `STOPPED`, and the
   reversal starts it, as item 3 had found it running.
2. **The reversal's start (#152).** With a record that passes item 8's
   checks, the reversal takes `service_running` from it before it removes
   anything. When that is true, it starts the product service with no
   argument after item 5's removals, also when they stopped at one that
   failed or left a directory under a name; that removal is then 40, its
   line naming it. A product service in a state other than `STOPPED` needs no start. A
   start the SCM refuses is 40, the reversal's failure, its line naming it
   and any removal that failed.
3. **A removal that fails after a refusal (#152).** A refusal or failure
   after the record whose removal (item 5) then fails keeps its own code.
   Its line names the removal's failure too. What is left is the next
   preflight's, under item 5.
4. **The observer's readings.** After a start the SCM accepted, a product
   service whose state configure cannot read, or that no longer exists, is
   44, its line saying so. At the end of the 60 seconds, a state other than
   `STOPPED` and `RUNNING` is 43, `PAUSED` included. A log position that
   cannot be recorded before the start is 40: configure starts nothing and
   leaves the record, as for item 8's other checks.

**Effect.** Item 5 gains point 1's rewrite and point 3's code. Item 6's
stop gains its reading. Item 7's reversal starts the service as point 2
says. Item 8's outcome gains point 4's readings. The Amendment
2026-11-09's item 7 changes accordingly: its 44 also covers a state
configure cannot read after the start and a service that no longer exists,
its 43 any state at the end but `STOPPED` and `RUNNING`, and its 40 a log
position that cannot be recorded and a start the reversal makes and the
SCM refuses. The third disclosed case of the Amendment 2026-11-10's
*Effect* also covers a preflight that exits 31, or whose record cannot be
rewritten, after its stop request, and, on the migration route, which
writes no record, a product service started after item 3's check: such a
preflight may leave stopped a service it stopped, until the setup runs
again. The other disclosed cases are unchanged. No ADR changes. No
dependency of `cg-agent` or privilege is added, and no operator input. #152
and #153 close with the code that implements these points. Manuel approved
this text on 2026-11-11, in chat: "Sí, apruebo". Status stays **Accepted**.

## Amendment 2026-11-11 (second): the reversals that start nothing, and two codes

**What surfaced it.** The third text review of the Amendment 2026-11-11
(#155), and the review of its implementation (pull request #110).

- The reversal of the Amendment 2026-11-10, item 7, starts the product
  service only from a record that passes item 8's checks of the record
  (the Amendment 2026-11-11, point 2). The reversals that start nothing
  include:
  - one that changes nothing and exits 0: on an untrusted state, a
    migration in progress, a console layout, a host with no data root, a
    `<P>` or data root that fails to be held or checked as item 5 says, or
    no record;
  - one that changes nothing and exits 40, on a host whose names cannot be
    read;
  - one that reads a record failing item 8's checks of the record, which a
    record that cannot be opened or read also does, removes the staged
    files and the record by their names, and exits 40.

  Where preflight found the product service running and stopped it, each
  of these leaves it stopped. The disclosed cases of the Amendment
  2026-11-10's *Effect*, as the Amendment 2026-11-11 widened them, name
  some of them: the reversal that reads the partial record a crash left
  (the Amendment 2026-11-11, point 1), and those after a preflight that
  exits 31, or cannot rewrite its record, after its stop request, or that
  took the migration route. None names another as leaving the service
  stopped.
- Point 1 of the Amendment 2026-11-11 makes a rewrite that fails 40, and
  item 6 makes a service not proved stopped 31. A preflight whose stop is
  31 and whose rewrite then fails meets both, and no text orders them.
- Configure deletes the record after the start (the Amendment 2026-11-09,
  item 5). No text gives the code of a deletion that fails after a start
  the SCM accepted: every cause of configure's 40 comes before the start.
  Nor does any text say whether a start the SCM refuses (41) deletes it.

Manuel chose on 2026-11-11, in chat, each in the recommended option: to
disclose those reversals rather than have them start the service; 31 for
the stop and the rewrite; and the outcome's code for the deletion.

**Amendment.** Below, items 5 to 9 without a date are those of the
Amendment 2026-11-10.

1. **No start without a record that passes its checks (#155).** A reversal
   starts the product service only as the Amendment 2026-11-11, point 2,
   says. Every other reversal starts nothing, whatever preflight found: it
   has read no record that passes item 8's checks of the record, so it
   holds no reading of the service's state before preflight's stop. Item
   7's "fails that check", for `<P>` and the data root, includes one that
   cannot be opened to be held.
2. **The disclosed cases.**
   - The third disclosed case of the Amendment 2026-11-10's *Effect*, as
     the Amendment 2026-11-11 widened it, widens again to every reversal of
     point 1; to a reversal that ends, by a crash or a kill, before its
     start; and to a reversal whose start fails, which is 40 (the
     Amendment 2026-11-11, point 2). Such a reversal may leave stopped a
     product service that preflight stopped, until something starts it
     again: a later setup's start, an administrator, or, while its start
     type is automatic, as the product configures it, Windows at the next
     restart.
   - The fourth disclosed case widens to every reversal of point 1 that
     changes nothing: it leaves any staged files, readable by SYSTEM and
     Administrators alone, until a setup that is not a migration's passes
     its checks there.
   - The first disclosed case widens to a record configure leaves: before
     its start (its 40 and 45), at a start the SCM refuses (41), or after
     a start it accepted (point 4). Until a later preflight that is not a
     migration's removes it (item 5), a reversal that reads it starts the
     service when it says the service was running, though an
     administrator may have stopped it since.
   - Where a reversal of point 1 follows a preflight that stopped the
     service, it comes from what the disclosed cases already name, or from
     one of these between preflight and the reversal:
     - a change to `<P>`, the data root or the record by an account that
       administers the host, within the threat model's "elevated
       administration is not a threat boundary";
     - an ordinary user's lever that the threat model names: a read-handle
       opportunistic lock on `<P>`, or, on a host that was migrated, an
       entry of a file transaction or a handle opened before the
       migration's restriction (its Amendments 2026-11-05 and 2026-11-07),
       whose effect on a reversal its Amendment 2026-11-11 adds;
     - an open, a listing, a check or a read that fails with no change:
       another process's handle that excludes the setup's, such as an
       antivirus's or a backup's, an open that waits on another process
       longer than the setup waits, or a failure of Windows.

     Beyond these levers, the record's own DACL admits SYSTEM and
     Administrators alone, `<P>`, as it passes item 5's check, gives an
     ordinary user no access but its attributes, and the data root none.
3. **31 for the stop and the rewrite.** A preflight whose stop is 31 and
   whose rewrite (the Amendment 2026-11-11, point 1) then fails exits 31,
   its line naming the rewrite's failure too, as a refusal whose removal
   fails keeps its own code (the Amendment 2026-11-11, point 3). Point 1's
   40 holds for a rewrite that fails after a stop that proved the service
   `STOPPED`.
4. **The record after the start.** Configure deletes the record only after
   a start the SCM accepted; a start it refuses (41) leaves it. A deletion
   that fails after a start the SCM accepted does not change configure's
   code: it exits with the outcome's, 0, 42, 43 or 44, and writes one line
   that names the outcome, if it is not 0, and the record left, with 0 too.
   A record left is the next preflight's, as one that configure's 40 or 45
   leaves is (item 5, and point 2's widening of the first disclosed case).

**Effect.** Item 7 changes by point 1's reading of a hold; its sentence on
a record a crash left behind is read with point 2's widening of the first
disclosed case to the records configure leaves. The Amendment 2026-11-10's *Effect* gains point 2's widening of its
first, third and fourth cases; its second is unchanged. That *Effect*
places its cases with the setup's administrator. Point 2's ordinary user's
levers are the threat model's, which its Amendment 2026-11-11 extends to
the reversal, and its failures with no change are not administration. A
reversal of point 1 reports these by its exit and, for 40, its line,
neither of which says that the service was left stopped; one that changes nothing exits 0
with no line. The operator reads the failure of the setup
whose rollback it is, not that the service was left stopped. The Amendment
2026-11-11, point 1, gains point 3's order. The Amendment 2026-11-09's
item 5 deletes the record only after a start the SCM accepted (point 4). The Amendment 2026-11-09's item
7 changes accordingly: its 0 may come with a line on standard error, the
record left (point 4), and its codes from 42 to 44 keep their meaning with
that line. Item 9's one line on standard error is also written with 0 in
that case. No ADR changes; the threat model gains its Amendment 2026-11-11. No dependency of
`cg-agent` or privilege is added, and no operator input. Debt #155 closes
with this amendment. Points 3 and 4 hold in the code that lands with it:
point 3 in the staging, point 4 in the verbs. Manuel approved this text on
2026-11-11, in chat: "Sí, apruebo". Status stays **Accepted**.

## Amendment 2026-11-12: the MSI's launch conditions, the service's security and the uninstallation's stop

**What surfaced it.** C6, the MSI (`docs/handoff-session-59.md#how-session-60-resumes`),
and the review of its plan, before any of its code landed:

- Item 4 of the Amendment 2026-11-09 has the MSI "installed only through the
  setup", admitted "only when the setup runs it or when it is already
  installed". Windows Installer cannot tell Burn's call from an administrator's
  `msiexec`: whatever the setup passes, a command line can pass too.
- `ALLUSERS` and `MSIINSTALLPERUSER` are public properties of every MSI.
  `ALLUSERS=2` with `MSIINSTALLPERUSER=1` selects a per-user installation, in
  which `ProgramFiles64Folder` is a folder of the installing user's own
  profile; an empty `ALLUSERS` selects a per-user installation too.
- §Data contracts §3 says who may change, start, stop or delete the service, but
  not the security the MSI gives it. Windows' default security for a new service
  also lets interactive and service users send it user-defined controls.
- Item 1 runs no `cg-setup` step on uninstall, so there the MSI alone stops the
  service, waiting at most 30 seconds (Windows Installer's `ServiceControl`
  table), while the service's stop deadline is 60 seconds (§Operational §3).

**Amendment.** `<ProgramFiles>` is the folder the OS reports, as in the Amendment
2026-11-10.

1. **The launch conditions.** The setup's chain passes the MSI property
   `CG_SETUP_CHAIN=1` on every action. The MSI's launch conditions admit an
   installation only when `CG_SETUP_CHAIN` is `1` or the product is already
   installed (`Installed`, which a repair or an uninstallation is), and only
   per machine (`ALLUSERS` is `1` and `MSIINSTALLPERUSER` is not set). A
   `msiexec` that does not meet them is refused, with Windows Installer's 1603,
   and changes nothing. The property carries no secret and is no operator
   input: the runbook names no route that passes it, and the tests pass it to
   install the MSI without the bundle. It stops a mistaken direct installation,
   not an elevated administrator, who can pass it, or run a direct repair, and
   so run the MSI without preflight and configure; that is within §Data
   contracts §2's "Elevated administrative maintenance remains possible; it is
   not a threat boundary".
2. **The service's security.** The MSI gives the product service an explicit
   DACL (Windows Installer's `MsiLockPermissionsEx`), not Windows' default:
   SYSTEM and Administrators with the rights Windows' default gives them, and
   interactive and service users (`IU`, `SU`) the rights to query its
   configuration and status, enumerate its dependents, interrogate it and read
   its security, which is Windows' default for them without
   `SERVICE_USER_DEFINED_CONTROL`; no other entry. Its SDDL is
   `D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)`.
   This is §Data contracts §3's "Only SYSTEM and elevated Administrators may
   change, start, stop or delete the service; ordinary users may query status",
   and install_ac_001's "an ordinary user cannot change its
   control/configuration", of which a user-defined control is one. An account
   logged on neither interactively nor as a service cannot query it, as under
   Windows' default.
3. **The binary's directories.** The MSI's directories are not public
   properties, so no command line moves them. The MSI sets no security on
   `<ProgramFiles>\CyberGuard\Agent` or the binary: they inherit what their
   parent gives. When the MSI creates `<ProgramFiles>\CyberGuard`, that is what
   `<ProgramFiles>` gives, and §Data contracts §2's binary policy holds. An
   existing one, a console installation's (`docs/operations/install.md`) or one
   an administrator made, keeps its own, and neither the MSI nor preflight
   checks it: only an administrator can create it there or set its security,
   and one who grants others write access to it has chosen that, within the
   boundary of point 1. The policy holds there as far as that security keeps
   it.
4. **The uninstallation's stop.** The MSI stops the product service on
   uninstall and on its removal by a major upgrade, waiting up to Windows
   Installer's 30 seconds; on an install, repair or upgrade through the setup,
   preflight has already proved
   it `STOPPED` (the Amendment 2026-11-10, item 6). **Open:** an uninstallation while the service takes
   longer to stop. What Windows Installer then does is read on a hosted runner
   with the bundle (C7), and settled before the bundle lands. Its options are
   an uninstallation that fails and is retried, or a `cg-setup` step that stops
   the service first, which would amend item 1 and is Manuel's.
5. **The publisher's name.** The MSI's manufacturer, and the setup's, is
   `CyberGuard`, provisionally: it reopens with ADR-0022's Open question 1, whose
   signing certificate names a publisher, and in any case before the first
   release.

**Tests.** `package-ci` builds the MSI at a fixture release version, and the
same package at a higher one; it installs the first on its hosted runner with
`msiexec` and `CG_SETUP_CHAIN=1`, as the setup will, and uninstalls it. It
asserts:

- the service's configuration as §Data contracts §3 states it, which the
  setup's check also reads as the product's (the Amendment 2026-11-10, item 3),
  and point 2's DACL;
- the rights to start, stop, pause or continue the service, send it a
  user-defined control, change its configuration, delete it, or change its DACL
  or owner, and changes to its registry key and to the Application log
  source's, denied to a standard local user the test creates and logs on
  interactively, and to a filtered administrator's token, each of which may
  query the service's status, a positive control;
- their effective access to the binary and its directories;
- the raw executable carried byte for byte, at this package's version;
- the source's message file, and nothing under `%ProgramData%\CyberGuard`;
- the uninstallation's removals, which leave a file the test put under
  `%ProgramData%\CyberGuard`.

A direct installation and a direct major upgrade without the property, and a
per-user installation with it, are refused. The MSI's build refuses a version
outside the release's form (the Amendment 2026-10-31) or MSI's limits (§Data
contracts §1). These tests follow the Amendment 2026-11-09's *Tests*:
`package-ci` alone, seen red first on a probe pull request. They are a Cargo
test target of `cg-setup`, built only with its test-only `host-tests` feature,
which installs the product service and creates a local account of its own.
The Amendment 2026-11-10's *Tests*, which send `cg-setup`'s tests that create
or delete a service to rust-ci's Windows job, do not reach it; the Amendment
2026-11-01, point 4, is `cg-agent`'s and leaves the package's tests to the
"Packaging CI" line already. It fails without acting outside a GitHub-hosted
runner, or when a product service, `%ProgramData%\CyberGuard`,
`%ProgramFiles%\CyberGuard` or a product of the MSI's upgrade family already
exists, and on every exit path removes what it installed and created and the
account. Repair and extraction, which that line also names, are tested with the
bundle (C7).

**Effect.** Point 1 supersedes item 4's "It is installed only through the setup"
and "admits it only when the setup runs it" where they differ, and adds the
per-machine condition; item 4's "a direct `msiexec` installation or major
upgrade is refused" reads as one that does not pass the setup's property, and
its other sentences stand. §Data contracts §3's service access gains point 2's
DACL, and its "ordinary users may query status" holds for interactive and
service logons. By scope, point 3 narrows §Data contracts §2's binary row,
install_ac_001's "an ordinary user cannot change its ... binary" and
install_ac_011's "Downgrade, unsafe pre-existing paths and incompatible state are
refused" for an existing
`<ProgramFiles>\CyberGuard`, and §Operational §1's "untrusted/pre-existing data
directory ... or reparse-point destination" does not reach it. Nor does
§Operational §1's "Resolve and check paths with handles ... reject hard-linked
destination files too" reach the MSI's own writes under `<ProgramFiles>`:
Windows Installer makes them as SYSTEM, into directories only administrators
can change when the MSI creates them, and into an existing one as point 3 says.
§Operational §4's default uninstall gains point 4's open case. By scope, the
*Tests* narrow the venue of the Amendment 2026-11-10's *Tests*. No ADR changes, and no dependency of `cg-agent`,
privilege or operator input is added: `CG_SETUP_CHAIN` is the chain's. Point 1
restates part of item 4, which Manuel chose on 2026-11-09 with items 2, 3 and
7; point 4 leaves open what may amend item 1, his choice of the same day;
points 2, 3 and 5 and the *Tests*' venue bear on the security posture, the
product's name and the tests' venue. He approved the whole
amendment on 2026-11-12, in chat: "Apruebo tal cual". Status stays **Accepted**.

## Amendment 2026-11-12 (second): the setup bundle

**What surfaced it.** C7, the setup (`docs/handoff-session-67.md#how-session-68-resumes`):
an audit of this SPEC against the source of WiX's Burn engine and standard bootstrapper
application at `v7.0.1`, then the probe pull request #123 (`766d4f8`, closed without
landing), whose job built the setup at 1.2.3 and 1.2.4, a 1.2.4 whose MSI fails inside its
transaction and a second build of 1.2.3, and ran each against cg-agent's test enrollment and
heartbeat servers on a hosted runner (run 43299813902, its job log and its `burn-logs`
artifact):

- Point 4 of the Amendment 2026-11-12 leaves open the uninstallation while the service takes
  longer than 30 seconds to stop (#156).
- Item 7 of the Amendment 2026-11-09 makes cg-setup's code `setup.exe`'s. The standard
  bootstrapper application replaces it when Windows Installer asks for a restart.
- Item 1 of that amendment has Burn run the reversal when the MSI fails. Burn also runs it when
  preflight itself fails, and it runs the installed older setup again when an upgrade fails.
- Its item 7 has "a downgrade Windows Installer finds first" yield 1638. It is Burn that finds
  it, from the installed setup's version.
- Two builds of one version get two product codes, and the MSI neither upgrades nor refuses
  the second (#157).
- Burn starts cg-setup with no standard handles, so the line of the Amendment 2026-11-10's
  item 9 reaches no log.

**Amendment.** Below, the setup is `cyberguard-agent-<version>-x64-setup.exe`, the
installed setup is one of its upgrade family that Burn has registered, items without a date
are those of the Amendment 2026-11-09, and "read" marks what the probe showed; the rest is
Burn's source at `v7.0.1`.

1. **The chain as built.** Item 1's chain is Burn's: preflight, an `ExePackage` per machine,
   vital, detected absent so that it runs on every install, repair and upgrade, whose
   rollback runs cg-setup's `reverse`; the MSI with `CG_SETUP_CHAIN=1` on every action; a
   vital rollback boundary; configure, an `ExePackage` per machine, vital and permanent, detected
   by no condition so that it too runs on every install, repair and upgrade (read), which
   nothing rolls back or uninstalls. The bundle variables of item 2 are the only variables
   the command line sets; they are not persisted, so a repair or an uninstallation from the
   registered setup passes none, and each reaches cg-setup in quotes. Burn does not escape a
   quote inside a value, so a value that holds one breaks out of its quotes, and an option it
   adds is one cg-setup's command line already has, which it refuses (40; read). Burn ignores an attempt to
   set any other (read: `WixBundleUILevel`). The setup is one upgrade family across releases,
   its version the release version; it carries its packages inside it and verifies each one
   before any runs; it registers one entry in the installed programs, its own, the MSI's being
   hidden (read). It has no condition or search of its own: preflight decides.
2. **The reversal's reach.** Burn runs preflight's rollback, `reverse`, after a failure of
   preflight itself or of the MSI, that is before the rollback boundary, preflight's own
   refusal included (read: after 22, 25, 30, 40 and the MSI's 1603). After the boundary it
   does not: a failure of configure runs no reversal (read: after 44), as the Amendment
   2026-11-10's third disclosed case already has it. The reversal reads the host as that
   amendment's item 7 says. After a refusal of preflight before its record it finds no record
   of this attempt, since preflight removes an earlier record only after the checks of that
   amendment's items 3 and 4 and writes its own after them; after a refusal after its record
   whose removal failed (the Amendment 2026-11-11, point 3), it reads this attempt's record.
   It may find one that an earlier configure or a crash left, which it reads as the first
   disclosed case says (the Amendment 2026-11-11 (second), point 2): it removes what that
   record names, as that item 7 does, and starts the service if the record found it running.
   That reversal is a new path to that case, which before this amendment a refusal of
   preflight did not take.
3. **The restore of the installed setup.** When an upgrade fails, Burn runs the installed older
   setup again, quietly and with no bundle variable, after the newer setup's rollback: its
   preflight, its MSI unless Burn finds it installed or superseded, and its configure. The
   older setup's cg-setup applies its own contract to the host, and `setup.exe` exits with the
   newer setup's failing code whatever the restore does, unless point 4's restart codes
   apply. Read:
   - the newer MSI failing inside its transaction (1603), and the newer preflight refusing an
     enrolled host's new input (30): the older version is installed and its agent `RUNNING`,
     with point 2's DACL of the Amendment 2026-11-12 and item 8's failure actions;
   - the newer configure failing (44), the newer MSI having committed: the older preflight
     refuses the downgrade (29) before it changes anything, the newer agent runs, and both
     setups stay registered. The retry is the newer setup, as for any of 41 to 44.

   So a newer setup's refusal, 20 to 31, is not the end of the run on an upgrade: the older
   chain follows it, which may stop and start the agent, set its failure actions and start a
   service an administrator had left stopped. The restore after the other failures of an
   upgrade (configure's 40, 41, 42, 43 and 45, and the other refusals of preflight) is not
   read; its outcome is what the older setup's checks give on the host the failure left. After
   a 45, whose rename onto the binary waits for a restart, the older binary is still in
   place, so the older preflight does not refuse the downgrade and its configure may start
   the older binary under the newer package until that restart.
4. **The exit codes.** Item 7 changes thus. When Windows Installer asks for a restart in this
   run, which Burn suppresses (`REBOOT=ReallySuppress`), `setup.exe` exits 3010 if the chain
   succeeded and 3017 if it failed, whatever cg-setup's code; the step's own code is then in
   Burn's log, and a configure's 45 in such a run reaches the operator as 3017. A 45 in a run
   where Windows Installer asked for none, such as a rename an earlier run left pending, stays
   45. 1638 is Burn's refusal of a setup older than the installed setup, before any package
   runs (read). Preflight's 29 is an installed agent newer than the setup on a host that
   passes item 3's states, such as one installed without a newer setup (not read: on the
   probe's fresh host with no input, item 3's 22 came first), or the older setup's own
   preflight in point 3's restore (read). 1602 is a cancellation and 1223 a declined elevation
   prompt (neither read: the runner has no prompt). Windows Installer's own codes pass through
   as item 7 says. During an upgrade or a repair, Windows Installer's Restart Manager closes
   the applications that hold the installed binary open (read: it closed the probe's own
   process), so that only one it cannot close leaves a restart pending; an administrator's
   console agent run from the installed binary is one it closes. The runbook lists
   these codes with 20 to 45, and its unattended command keeps item 2's `-norestart`.
5. **cg-setup's line.** Burn starts cg-setup with no standard handles and records only its exit
   code, so the line of the Amendment 2026-11-10, item 9, is written to no log when the setup
   runs it (read: no log of the probe held one). Under the setup, the exit code and the
   runbook's table are what the operator reads; the line is read when cg-setup runs alone. By
   scope, this narrows the Amendment 2026-11-11 (second)'s "for 40, its line" and its point 4's
   line with 0 to that use.
6. **A cancellation.** The setup's window offers no cancellation while it applies the chain
   (point 8), but the window can still be closed, which cancels; the unattended route has no
   window. Burn does not wait for a running cg-setup when the run is cancelled: it goes on to
   its rollback. A configure so left goes on after `setup.exe` exits 1602, and its outcome
   reaches no one but its effect on the host. A preflight so left runs alongside the reversal
   of its own rollback, and whatever the order of their steps, the service may be left
   stopped, and the staged files and record left or removed, until something starts the
   service again: a later setup's start, an administrator, or, while its start type is
   automatic, Windows at the next restart. A cancellation during preflight is thus a cause
   beside those of the Amendment 2026-11-11 (second)'s point 2, whatever record the reversal
   reads, and the first, third and fourth disclosed cases of the Amendment 2026-11-10's
   *Effect*, as the Amendment 2026-11-11 (second) widened them, widen to it. A
   cancellation is the elevated administrator's own action, not an ordinary user's lever.
7. **The uninstallation's stop (#156).** Point 4 of the Amendment 2026-11-12 is read: Windows
   Installer waited on the service's stop past its 30 seconds while the agent reported
   `STOP_PENDING`, which the agent's 60-second deadline bounds (§Operational §3). With a
   request timeout of 55 seconds and a final request that never answered, Windows Installer's
   stop of the service took 55.6 seconds by its log, the whole uninstallation 56.8 seconds,
   and it exited 0, the service and the binary removed; with the agent's default request
   timeout of 10 seconds, which the configuration the setup writes leaves, the stop took 10.6
   seconds and the uninstallation 11.9. A service that stops reporting progress is not read;
   the agent's deadline ends its stop. No cg-setup step is added, and item 1's "on uninstall
   neither" stands. This supersedes point 4's "waiting up to Windows Installer's 30 seconds"
   and its open case.
8. **The setup's window.** Its window is the standard bootstrapper application's, with the
   project's own theme: no licence to accept, no image, no cancellation while the chain
   applies, and a failure page that names the exit code and Burn's log rather than the system
   text of the code, which for cg-setup's codes is another error's. Its publisher is
   `CyberGuard` and its copyright `Copyright (c) CyberGuard`, both provisional with point 5 of
   the Amendment 2026-11-12, as Manuel chose. Item 1's wizard is unchanged.
9. **Two builds of one version (#157).** The MSI is to upgrade a product of its family and its
   own version as it upgrades a lower one, so that the later build replaces the earlier inside
   its own transaction. A release is built once from its tag; a second build of a version is
   a rebuild of it. Without that, read on the probe's MSI: Burn treats an installed setup of
   the same version from another build as one it upgrades, and one setup and one MSI were
   left, the agent running, with no new enrollment, but the earlier MSI was removed after the
   later one committed, outside its transaction. A repair runs the same build again (read:
   `-repair` restored a changed binary, the start type and the failure actions, with no new
   enrollment).
10. **The setup's launch.** The runbook's unattended route starts the setup from an elevated
    administrator's console or as SYSTEM, as a deployment tool does. Started without
    elevation, Burn copies its engine into the starting user's temporary folder before the
    elevation prompt, where that user's other processes can reach it; started elevated, it
    does not. The interactive route, which an administrator starts from their own desktop,
    keeps that residual, which the runbook discloses. Started as SYSTEM, Burn writes its log
    under `%SystemRoot%\SystemTemp`, which admits SYSTEM and Administrators alone (read, on
    the runner's Windows; on the floor's builds, which may lack that folder, it is read on the
    isolated machine). cg-setup,
    which Burn runs elevated from its package cache with that folder as the working
    directory, is to load the system libraries it imports from the system directory only,
    which its build sets.

**Tests.** `package-ci` builds the setup at a fixture release version and at a higher one,
a higher one whose MSI fails inside its transaction, and a second build of the first, and
runs a Cargo test target of `cg-setup`, built only with its test-only `host-tests` feature,
against cg-agent's test enrollment and heartbeat servers. It asserts: a fresh installation
operational (0), with the token found nowhere but the bootstrap file and the staged and
adopted configuration, in Burn's and Windows Installer's logs, the temporary folders, the
package cache, Windows Installer's cache, the registry's installation, uninstallation,
`RunOnce`, service and current-user keys and the latest entries of the Application, System and
PowerShell logs; refusals that pass through with the reversal run, and a configure failure
without it; an upgrade, a downgrade refused with 1638, and the restores of point 3 it read; the
same version of point 9; a repair; an uninstallation with a final request that never answers
and a request timeout of 55 seconds; an uninstallation and a reinstallation with no new
enrollment; the extracted payloads' digests equal to the raw executables'; a setup whose
payload was changed refused before preflight runs; and cg-setup's system-directory loading.
The MSI that fails is a test build with one deferred action that fails; the release MSI has
none, which the job checks. These tests follow the Amendment 2026-11-12's *Tests*:
`package-ci` alone, seen red first on a probe pull request. The servers are cg-agent's test
code, which `cg-setup`'s tests take with their crates as dev-dependencies at cg-agent's own
requirements, so no package enters the lock file, `cg-setup`'s entry gains those
dependencies, and none reaches an executable (Manuel's choice of 2026-11-12). The failing MSI
is evidence in `package-ci` beside, not instead of, the interrupted installations of §Test
scenarios' "Disposable Windows VM" line, which stay with the isolated machine, as do a real
elevation prompt, a cancellation and the floor's builds.

**Effect.** Item 1's "if the MSI fails, Burn's rollback runs preflight's reversal" widens to
point 2, and its chain gains point 3's restore; "WiX's unmodified Burn engine and standard
bootstrapper application" holds with point 8's theme, which is data, not code. Item 7 changes
by point 4: its "refused before the MSI" holds for the newer setup's own steps, which on an
upgrade point 3's restore follows, and its "a downgrade Windows Installer finds first is 1638"
reads as point 4 says. The Amendment 2026-11-10's item 9 is narrowed by point 5, and its first,
third and fourth disclosed cases, as the Amendment 2026-11-11 (second) widened them, widen
again to points 2 and 6. Point 4 of the Amendment 2026-11-12 is superseded by point 7 where
they differ, and #156 closes with the bundle's code. §Data contracts §1's "a higher version
replaces the installed product, and a lower one is refused" gains point 9: an equal one
replaces it too, and #157 closes with the bundle's code. §Operational §4's "Do not restart the
computer automatically; surface a required reboot separately" holds through point 4's 3010 and
3017. §Operational §1's "Validate ... before changing the host" excepts Burn's registration
and cache, as item 3 says, and, on an upgrade, point 3's restore. No ADR changes, and no
dependency of `cg-agent`, privilege or operator input is added; the setup's launch route and
its residuals bear on the threat model, which is amended with this text (its Amendment
2026-11-12). Manuel chose, on 2026-11-12 in chat, each in the recommended option: the window
of point 8; the test servers as dev-dependencies; #156 settled by the reading; item 7 amended
for the restart's codes; `AllowSameVersionUpgrades` for #157; the restore declared and
tested; and the launch route with its disclosures. He approved this text on 2026-11-12, in
chat: "apruebo". Status stays **Accepted**.

## Amendment 2026-11-12 (third): the setup's failure page

**What surfaced it.** C7's code (`docs/handoff-session-68.md#how-session-69-resumes`). Point 8
of the Amendment 2026-11-12 (second) has the setup's window show "a failure page that names the
exit code and Burn's log rather than the system text of the code". WiX's standard bootstrapper
application at `v7.0.1` fills its failure page from the run's final result, or from a bundle
condition's message, of which this setup has none. No variable of Burn or of that application
holds a step's exit code. The one control that shows the result writes it as an HRESULT followed
by the system's text for it, and Burn fails an executable package that exits N with
`HRESULT_FROM_WIN32(N)`, so for cg-setup's codes that text is another error's. Showing the code
in decimal, or the result without that text, would take a library of the project's own inside the
setup (a `BAFunctions` library),
which the Amendment 2026-11-09's item 1, "WiX's unmodified Burn engine and standard bootstrapper
application", excludes.

**Amendment.**

1. **The failure page.** It names Burn's log, by its path and by a link that opens it, and two of
   the log's lines where the failure's code is, each found by the text it contains after the
   prefix Burn puts at the start of every line (`[process:thread][time]` and the message's
   identifier, such as `i319:`):
   - "Applied execute package: (step), result:", the step being `Preflight`, `Agent` or
     `Configure`, with a result other than `0x0`, names the step that failed, cg-setup's or the
     MSI. For those three only the step's own run writes it: a reversal's line reads "Applied
     rollback package", a restore's "Applied rollback package" or, when the restore fails, "Applied
     non-vital package", and the line of an older setup an upgrade removes names that setup's code
     in braces. A step the run cancels writes it too, with the cancellation's result, which is not
     the step's own outcome;
   - "Apply complete, result:", written as the page shows, carries the run's result, and is the
     line for a failure no step reports, such as Burn's 1638, a declined elevation or a payload
     refused before any step runs.

   A failure before Burn's "Apply begin" line writes neither. When `setup.exe` exits, after its
   window has closed, Burn writes its last line, unless the run then restarts the computer, "Exit code: 0x(code), restarting:", which carries the code
   it exits with in hexadecimal, restart codes included (`0xbc2` is 3010, `0xbc9` 3017): it is
   the log's record of the code on either route, and the page cannot name it while it shows.

   The first two carry HRESULTs. When one starts with `0x8007`, its last four hexadecimal digits
   are the code: `0x8007001e` is cg-setup's 30, `0x80070643` Windows Installer's 1603 and
   `0x80070666` Burn's 1638. Any other is itself the code `setup.exe` exits with, such as
   `0x80091007` for a payload whose digest does not match, unless point 4's restart codes apply.
   A declined elevation is reported, by Burn's source at `v7.0.1`, as a cancellation, and
   `setup.exe` exits 1602, not 1223: point 4 of the second amendment's "1223 a declined elevation
   prompt", which it marks as not read, is to read 1602. The runbook (C10) is to explain each code
   in decimal and in hexadecimal. The page has no control that shows the system's text of the code.
   In the interactive route, the standard bootstrapper application can still show a message box
   with Windows Installer's own message during the MSI's step, or with the system's text for an
   error Burn reports outside a step's exit code; the page itself does not. On the unattended route
   the code reaches the operator as `setup.exe`'s exit code itself.
2. **No image.** The window shows no image. The standard bootstrapper application's payloads,
   which the project's theme and texts replace in part, still carry WiX's default logo, so the
   setup holds that file without showing it.

**Tests.** The setup's test in `package-ci` (the second amendment's *Tests*) reads, on each run, Burn's last line "Exit code: 0x(code)" equal to `setup.exe`'s exit code, and, where a step fails, that step's "Applied execute package" line with `0x8007` and the step's code. The theme's texts are checked by the package's tests. The window, its failure page and a declined elevation stay with the isolated machine, as the second amendment's *Tests* have a real elevation prompt.

**Effect.** Point 8's "a failure page that names the exit code and Burn's log rather than the
system text of the code" reads as point 1 says, and its "no image" as point 2 says; its other
sentences stand; the second amendment's point 4 reads 1602 for a declined elevation, as point 1
says. The runbook of C10 gains point 1's lines and the codes in hexadecimal. No ADR
changes, and no dependency, privilege or operator input is added. Manuel chose point 1 on
2026-11-12, in chat ("Log y línea"), over the application's own text of the code and over a
library of the project's own. He approved this text on 2026-11-13, in chat: "Apruebo". Status stays
**Accepted**.

## Amendment 2026-11-13: the setup's wizard

**What surfaced it.** The wizard (`docs/handoff-session-69.md#how-session-70-resumes`). Item 1 of
the Amendment 2026-11-09 makes the interactive input "a Win32 dialog of the same executable with a
masked field, feeding the same validation and staging", and leaves its window from a Burn child to
the isolated machine, and §Data contracts §3 lists what the wizard takes. No text says when the
dialog shows, how it takes those inputs, what a cancellation exits with, or how `cg-setup` knows
that the setup has a window; item 3's "a bootstrap or the wizard's
input is required (22)" is the only state that names it. An audit of Burn's source at `v7.0.1`,
then the probe pull request #127 (closed without landing; run 43445276014, its job log), which
built the setup with `cg-setup` recording what its window saw and ran it on a hosted runner
quietly, passively, with its window to its end, and with its window closed while preflight held,
found:

- Burn starts `cg-setup` from its elevated process with no window state of its own, on the
  interactive desktop (`WinSta0\Default`, read), and waits for it with no timeout. Neither Burn nor
  the standard bootstrapper application asks for the foreground or makes a window topmost.
- `WixBundleUILevel`, which Burn sets once from the setup's command line and which a variable on
  that command line cannot set (the Amendment 2026-11-12 (second), point 1, read), reaches a
  package's arguments formatted: `2` with `-quiet`, `3` with `-passive`, `4` with the full window
  (read).
- Closing the setup's window while preflight runs cancels the run. Burn abandons the running
  `cg-setup`, records preflight's result as `0x80070642`, and skips its rollback ("Skipping
  rollback of package: Preflight due to abandoning its process", read): no reversal runs. The
  Amendment 2026-11-12 (second), point 6, has "a preflight so left runs alongside the reversal of
  its own rollback", which is wrong. The setup's window then stays on its last page, and the
  elevated Burn process that started `cg-setup` stays running while it shows (read, for the 150
  seconds the probe held).

**Amendment.** Items without a date are those of the Amendment 2026-11-09.

1. **The signal.** Preflight's arguments gain `--ui=[WixBundleUILevel]`, at most once, as item 9 of
   the Amendment 2026-11-10 takes its options; configure and reverse take no `--ui`. Only the
   value `4`, the setup's full window, lets the wizard show; any other value, or none, does not, so
   a quiet or passive setup started from an administrator's desktop asks nothing. This is the
   setup's window, not its launch: the interactive route of the Amendment 2026-11-12 (second),
   point 10, is a setup started from an administrator's desktop, with or without its full window,
   and a setup started elevated has its full window unless `-quiet` or `-passive` is given. The value carries
   no secret, and the operator does not set it: Burn ignores a command-line variable of that name.
   The runbook's unattended command is to carry `-quiet` with item 2's `-norestart`, and it is the
   command for a setup started as SYSTEM or by a deployment tool, so that no dialog waits on a
   desktop no one sees.
2. **When the wizard shows.** With the setup's full window, no `CG_BOOTSTRAP` and neither
   migration variable, on two of item 3's states:
   - a fresh host ("neither"): the wizard is the input that item 3 requires; without the
     full window it stays 22;
   - a pending host (`agent.toml` and no `identity\`): the wizard offers to keep the current
     configuration, which starts the service with no argument, as that state does without input,
     or to replace it with new input, which item 3 stages.

   On every other state, and on any route with `CG_BOOTSTRAP` or a migration variable, no wizard
   shows and item 3 applies as written: a bootstrap file is the input whenever it is given; an
   enrolled or preserved host starts the service with no argument, or refuses a bootstrap (30); a
   migration in progress or a console layout is 28 unless the migration route is asked; an
   untrusted path is 27. The interactive migration is the setup run with `CG_MIGRATE_LEGACY` and
   `CG_TRUST_ANCHORS` on its command line, as on the unattended route: the wizard does not ask for
   the choice or the fingerprints, and the Amendment 2026-11-05, item 1's "it asks for the choice
   and the fingerprints" reads as those variables.
3. **Its order.** The wizard shows after the state, the conflicting service (26) and the downgrade
   (29) are read, so that a run they refuse asks nothing. On submission its input is checked as a
   bootstrap file's is; preflight then checks that the process that started it, which it holds by
   a handle it opened, on the wizard's route only, after the elevation and before the dialog, to
   the process that created it and was created before it, is still running (if preflight cannot
   open that handle, it shows no dialog and exits 40),
   reads the state, the conflicting service and the downgrade again, and applies item 3 to what it
   reads as it would to a bootstrap file's input: a host that became enrolled is 30, one that became
   untrusted 27, a migration in progress or a console layout 28, and a conflicting service or a
   downgrade 26 or 29, while a fresh host that became pending, or a pending one that became fresh,
   takes the input. A choice to keep a pending host's configuration takes no input and needs the
   host still pending: one that became enrolled is 30, and one that became fresh is 22. The
   record's reading of the service is this second one. Then preflight goes on with the staging,
   if any, its record and the stop, in the order the Amendment 2026-11-10 gives them.
4. **What it asks.** The keys item 2 admits, as fields: the server's URL and the heartbeat URL; the
   trust anchor's absolute path, typed, from which the anchor is read once as
   `server.trust_anchor_path` is, with no file picker; the fingerprints, one per line, each as
   `setup.trust_anchor_sha256` takes them; and the token, masked. No field is pre-filled, and no
   fingerprint is computed from the anchor or offered from it: §Data contracts §3's list obtained
   independently is the operator's to type, and a mismatch is a failure, not a prompt to trust. The
   input passes the checks a bootstrap file's passes: its values, the anchor against the
   fingerprints exactly (25), and the configuration generated from it by the service's checks
   (24); there is no bootstrap file, so 23 does not apply. A refusal of a field (24) or of the
   anchor (25) shows in the dialog with the refusal's text, which names a field, the anchor's
   path or the check the generated configuration failed, and never the token, and the dialog asks again with the fields as they were; any other refusal or failure
   closes the dialog and exits with its code, as on the unattended route.
5. **Cancellation and time.** The dialog's cancellation, 15 minutes after it shows with no
   accepted submission (a refused submission does not restart them), or the exit of the process that started it closes the dialog and exits 22,
   the code of a run with no input, with nothing changed. After a cancellation or the 15
   minutes, unless Burn has already abandoned preflight (point 8), Burn runs preflight's reversal, which finds no record of this attempt (the Amendment 2026-11-12 (second),
   point 2). A submission once that process has exited also exits 22 with nothing changed. Under
   Burn that process is Burn's elevated process; how long it runs when the setup was started from
   an administrator's desktop without elevation is the isolated machine's to read. An enrollment
   token's lifetime is the server's (SPEC-002), and a token that expires while the dialog waits
   fails after configure starts the service, as any expired token does; the runbook says so.
6. **The token in the dialog.** A single-line masked field, from which nothing can be copied or cut
   and which has no control that shows it; pasting into it is allowed. Preflight reads it at each
   submission into memory it zeroes after use, keeps it in the field while the dialog asks again,
   and clears the field before the dialog closes. The memory of the field itself, which Windows'
   control keeps, is not the setup's to zero: the token may stay in `cg-setup`'s process until it
   exits, which SYSTEM and elevated administrators alone can read. No line, log or argument carries
   it, as on the unattended route. The field refuses `WM_GETTEXT` from another process, as
   Windows' masked fields do; the other fields, which hold no secret, do not. The runbook (C10)
   discloses that a pasted token passes through the clipboard of the administrator's session, its
   clipboard history and any clipboard synchronisation the session has, that a window of that
   session can imitate the dialog, that the dialog shows only during the setup's own run, after
   its elevation, and that the token may stay in `cg-setup`'s memory until it exits; and it
   reads and records Windows Error Reporting's `LocalDumps` settings for `cg-setup.exe` too, as the
   Amendment 2026-11-01, point 5, has it do for `cg-agent.exe`, since a dump of `cg-setup`'s
   process may hold the token. Whether a process of lower integrity in that session can observe
   the keys typed into the dialog is not read; the isolated machine reads it.
7. **The window.** A dialog of `cg-setup`'s own, topmost, shown normally, which asks for the
   foreground and, when Windows refuses it, flashes its taskbar button. The isolated machine reads
   it from a setup with its full window started from an administrator's desktop, with a real
   elevation prompt, and the reading item 1 asks for is:
   the dialog is visible above the setup's window, and it takes the keyboard at once or after one
   click on it or on its taskbar button. If it does not, item 1's choice reopens for the wizard
   alone. On the probe's runner, with no one at its console and no elevation prompt, the window was in the
   foreground at once (read); that is not this reading.
8. **A cancellation while preflight runs.** The Amendment 2026-11-12 (second), point 6, reads thus:
   Burn abandons a running preflight and skips its rollback, so no reversal follows it, and the
   abandoned preflight goes on with no configure and no reversal after it. It may leave the staged
   files and its record, and the service stopped, until a later setup removes those files and that
   record (item 3, on any route but a migration's) and starts the service, an administrator starts
   it, or, while its start type is automatic, Windows does at the next restart. The wizard keeps
   preflight waiting on the operator for up to point 5's 15 minutes, and it stages and stops only
   on an accepted submission or a choice to keep: the dialog closes when the process that
   started it exits, and point 3's check refuses a submission after it, but not while the setup's
   window shows its last page after the cancellation, when that process was still running on the
   probe's runner. A submission then stages and stops the service, and a choice to keep stops it,
   which is not one preflight read as enrolled: on a fresh host there is none, or one an earlier setup installed whose configure failed,
   with no configuration to run on, and on a pending host it is a service with no identity. Whether a cancelled upgrade of a pending host
   runs the installed older setup again (the Amendment 2026-11-12 (second), point 3) alongside the
   abandoned preflight is not read; the probe ran a fresh host. The first, third and fourth
   disclosed cases of the Amendment 2026-11-10's *Effect*, as the Amendments 2026-11-11 (second)
   and 2026-11-12 (second) widened them, read with this correction.
9. **The outcome the operator reads.** §Operational §1's "The wizard distinguishes installed,
   enrolling, operational and failed" is, under the standard bootstrapper application, the setup's
   result: the wizard takes the input, and configure's code is `setup.exe`'s (item 7, as the
   Amendment 2026-11-12 (second), point 4, amends it). The window's success page follows 0 and
   3010; its
   failure page names Burn's log and the log's lines where the code is, which it does not show
   itself (the Amendment 2026-11-12 (third)); and the runbook (C10) says which codes leave the agent
   installed and enrolling, installed and failed, or not installed, and the safe retry for each.
   Its "A timeout shows the pending/failure reason and a safe retry procedure" is configure's 43
   or 44 (the Amendment 2026-11-10, item 8), found through that page in the log, and the
   runbook's retry.

**Tests.** Unit tests, on every platform: the wizard's fields and a bootstrap file of the same
values give the same staged configuration, anchor and fingerprints; each refusal of a field names
the field and never the token; the signal's values; item 2's states with the full window and
without. A Windows test of the dialog, created hidden in the test's own process and driven by its
controls' messages, which acts on nothing outside that process, in the local gate and `rust-ci`:
the token field masked and single-line, refusing copy and cut, and
empty after a valid submission or
a close; a refused field shown and asked again; cancellation, an injected timeout and the exit of a
starting process the test stands in giving 22; a valid submission giving the fields' input. In `package-ci`'s `bundle`
job, which drives the setup's window by its controls as pull request #127 did and the dialog by its
controls, seen red first on a probe pull request (the
Amendment 2026-11-12's *Tests*): a fresh installation through the wizard, operational (0), with the
token in none of the places the Amendment 2026-11-12 (second)'s *Tests* list; a cancelled wizard, 22, with the
reversal run; a quiet run, 22, with no dialog; a pending host kept and replaced. The window's
visibility, foreground and focus from a Burn child with a real elevation prompt, its scaling,
closing the setup's window while the dialog shows, and what another process of the session reads
of the keys typed into it stay with the isolated machine.

**Effect.** Item 1's "a Win32 dialog of the same executable with a masked field, feeding the same
validation and staging" is points 1 to 7, and its test on the isolated machine is point 7's
reading. Item 3's "neither: a bootstrap or the wizard's input is required (22)" and its pending
host's "new input replaces the configuration" gain point 2, and its order gains point 3 on the
wizard's route. Item 7's 22 gains point 5's causes. §Data contracts §3's "UI and unattended inputs
follow the same validation and secret-handling rules" is point 4 and point 6, whose control memory
is disclosed, and its "the server trust-anchor PEM" is, in the wizard, point 4's typed path. §Operational §1's four states read as point 9. The Amendment 2026-11-12 (second),
point 6, is corrected by point 8, and the Amendment 2026-11-05, item 1's "it asks" reads as point
2 says. The Amendment 2026-11-10, item 9's command line gains point 1's option, which is not
"any other command line". The Amendment 2026-11-01, point 5's runbook gains point 6's `cg-setup.exe`. install_ac_002's
input is the wizard. No ADR changes, and no dependency or privilege is added: the
dialog uses further features of `windows-sys`, a crate `cg-setup` already depends on, and `--ui`
is Burn's, not the operator's, and carries no secret. The wizard is an operator input surface
in the setup's elevated process, and the threat model is amended with this text (its Amendment
2026-11-13). Manuel chose on 2026-11-13, in chat, each in the recommended option: the wizard on a
pending host with the choice to keep its configuration; 22 for a cancellation; point 7's reading;
and the starting process's check with the 15 minutes, disclosing what it does not cover after
pull request #127 showed the setup's process still running on its last page. The dialog's closing when
that process exits, and the second reading of point 3, are Claude Code's, from the text's review.
Claude Code proposed, and Manuel's approval of this text decides: the fields of point 4, the
anchor's path typed with no file picker, the fingerprints never computed from the anchor, and
pasting allowed into the token's field with the clipboard disclosed. He approved this text on
2026-11-13, in chat: "si". Status stays **Accepted**.

## Amendment 2026-11-14: the release's Windows assets

**What surfaced it.** C8, the release, is to publish the assets §Data contracts §1 and the
Amendment 2026-11-01, point 1, name. Reading the texts against the package that `package-ci`
builds left points no text settles: where the Windows assets are made and checked; how their
payloads are compared without installing them, since a test that installs the MSI runs in
`package-ci` alone (the Amendment 2026-11-09); what the source archive of point 1 holds, where
it comes from and how it is pinned; where MS-RL's text travels; that the setup carries the
project's own theme, two modified MS-RL files, while point 1 says the WiX binaries "ship
unmodified"; that the release MSI carries no custom action, while point 1 names "an
extension's custom action" among what runs elevated; that SPEC-023 §Operational §12 and its
Amendments 2026-10-26, item 4, and 2026-10-27 name three and then five payload assets, which
point 1 made six by scope without listing them; debt #158 (a release MSI built with the test
build's define); #140 (a development build's version resource reads as a release's); #149
(`ubuntu-latest`); and #131's remainder (install_ac_015). Read on the setup and the MSI that
`package-ci`'s recipe builds at the fixture version `1.2.3`, with the pinned `wix` tool and
nothing installed: `wix burn extract` yields an MSI payload byte-identical to the MSI and two
`cg-setup.exe` payloads byte-identical to `cg-setup.exe`; its bootstrapper application's files
are `wixstdba.exe`, `logo.png`, the theme as `thm.xml` and `thm.wxl`, and data WiX's binder
writes; `wix msi decompile -x` yields the agent's file byte-identical to `cg-agent.exe`, and the
MSI has no `CustomAction` and no `Binary` table. WiX's binder writes the setup's own version
resource over the engine's, from `Bundle.wxs`, so the setup's executable, Burn's engine, carries
`Copyright (c) CyberGuard` and not WiX's line, `Copyright (c) .NET Foundation and contributors. All
rights reserved.`, which the nuget package's `burn.exe` carries; `wixstdba.exe` keeps its own
resource. WiX's
tag `v7.0.1` is annotated and names the commit `642f1a0f7c857ffa4fc9fa3f9d1433aab895dd29`, the one
`deploy/windows/pins/pins.json` abbreviates, whose tree is
`7ebe172bb319de1070dbac860425531ac04379c0`: 5192 files, at its root `LICENSE.TXT` (WiX's copyright
line and MS-RL) and `OSMFEULA.txt` (the EULA its nuget packages declare), WiX's own licence documents
under `src/` (placeholders and a copy of its EULA), and other projects' licence files only under its test data.

**Amendment.**

1. **Where the Windows assets are made.** `release.yml`'s agent job, on Windows, makes its four
   assets from the tag in one run: the raw executable (§Data contracts §1), the MSI from that
   executable without the test build's define (`CgInjectFailure`), the setup from that MSI and from
   `cg-setup.exe`, built at the same version, and the source archive of point 3. It restores the
   pinned .NET SDK and `wix` tool and checks each nuget package against its recorded hash and the
   tool's EULA ID, as `package-ci` does, before WiX runs. No release job restores a cache, and no
   file of an earlier run enters an asset: the toolchains, the nuget packages and the Node packages
   are fetched by their pins, WiX's binaries the setup carries being those of its pinned nuget
   packages. SPEC-023 §Operational §12's jobs and their permissions stay as they are: the agent job
   holds `contents: read`, `id-token: write` and `attestations: write`, and attests its four assets
   once every check of points 2 and 3 has passed.
2. **What the job checks before it attests.** A failure ends the job with nothing of it attested
   and the GitHub Release not created; the images job runs alongside it, so its images, and the
   bundle after them, may already be pushed and attested, as they may be today. None of
   these checks installs anything or runs the MSI or the setup:
   - the raw executable: `--version` prints `cg-agent X.Y.Z` (as today); its version resource has
     the numeric file and product versions `X.Y.Z.0`, the `FileVersion` and `ProductVersion`
     strings `X.Y.Z` and no pre-release flag (point 8); its import tables, the delay-loaded one
     included, name only DLLs every supported Windows ships, the list
     `agent/cg-agent/tests/package_executable.rs` holds, or an API set other than the C
     runtime's (SPEC-001 NFR-004); and its message table holds entries 1000 to 1003 (the
     Amendment 2026-11-09, item 4) and neither 999 nor 1004;
   - `cg-setup.exe`: its `ProductVersion` string is `X.Y.Z`, with no pre-release flag;
   - the MSI, its database opened read-only: its `ProductVersion` is `X.Y.Z`; its `File` table
     holds one file, the agent's executable; it has no `Binary` table, and its `CustomAction`
     table is absent or empty (#158);
   - the setup: its version resource's `ProductVersion` string and the version its manifest
     registers (Burn's `manifest.xml`, read with the pinned `wix` tool) are `X.Y.Z`, and its
     `LegalCopyright` holds WiX's line (point 10);
   - the payloads, read with the pinned `wix` tool: the MSI the setup carries is byte-identical to
     the MSI asset, and each `cg-setup.exe` it carries to the one built; the agent's file the MSI
     carries is byte-identical to the raw executable asset. The installed binary's digest is the
     raw executable's, which the endpoint runbook (C10) verifies.

   This is install_ac_015's "setup, MSI and installed/raw binary have the same product version
   and contained agent-payload digest" for the published assets, and, on the release's own MSI, the check the Amendment 2026-11-12
   (second) gives `package-ci` ("the release MSI has none, which the job checks"). The comparison of
   the agent's own version with the package's, which `deploy/windows/README.md` leaves to the
   release, is this point's: the MSI's build does not make it, since `package-ci` builds an MSI
   of a higher version around the same executable for its upgrade tests.
3. **The source archive.** One asset, `wix-<release>-source.tar.gz` for the pinned WiX release
   (`wix-7.0.1-source.tar.gz` today), holds the source of the WiX files the setup carries and the
   setup's own:
   - `wix-<release>/`: every file of the pinned commit's tree, its bytes as the commit holds them,
     with no line-ending conversion and no file left out (WiX's `OSMFEULA.txt` and the test data's
     own licence files among them);
   - `cyberguard-setup/`: the setup's own sources as the release's tag holds them, under their
     paths in `deploy/windows/`, from which WiX's binder makes the setup's executable: the
     bundle's `Bundle.wxs`, `CyberGuardSetup.wixproj` and `packages.lock.json`, the directory's
     `Directory.Build.props`, `Directory.Build.targets`, `global.json` and `nuget.config`, and the
     theme (`bundle/theme/`), two files adapted from WiX's `HyperlinkTheme` and kept under MS-RL,
     with the `LICENSE.TXT` their headers name, WiX's, which the theme's directory of the
     repository gains and holds once; the headers, which place it in the project root, gain a line
     that places it beside them.

   `deploy/windows/pins/pins.json` gains the commit's full ID and its tree's ID, and its tests check
   that the informational version it records names that commit. The job fetches that commit by its
   ID from `https://github.com/wixtoolset/wix` with git's object checks on, and builds no archive
   unless the tag `v<release>` there names that commit and the commit's tree is the pinned one. It
   checks that the archive's `wix-<release>/` holds exactly the pinned tree's files, each with its
   blob's bytes (the tree's ID recomputed from the archive), and that its `LICENSE.TXT` is
   byte-identical to the copy the licence report reads (point 4); the commit holds it with LF
   line endings, as the repository does. The archive is in `SHA256SUMS` and attested like the setup, the MSI
   and the raw executable. A release that cannot reach `github.com` fails before it attests. Git
   recomputes each object's ID from the content it receives, so other content under the pinned
   IDs needs a SHA-1 collision; git's collision detection refuses the known attacks of that kind,
   and one it would miss is the threat model's accepted residual (its Amendment 2026-11-14).
4. **MS-RL's text and WiX's notices.** The licence report, `licences-<version>.md`, gains a section
   on the WiX files the setup carries, named as it carries them: Burn's engine, which is the
   setup's own executable, its code unmodified and its version resource the setup's (point 10);
   the standard bootstrapper application, `wixstdba.exe`, and its `logo.png`, unmodified; and the
   theme, `thm.xml` and `thm.wxl`, modified from WiX's `HyperlinkTheme` files. The job takes the
   report from the licence check's job. It gives their WiX
   release and commit; that they are distributed under MS-RL; the name of the archive that holds
   their source; and the text of WiX's `LICENSE.TXT`, WiX's copyright line and MS-RL's full text,
   from the copy beside the theme (point 3). The release MSI carries no WiX file. The licence check also reads `cg-setup`'s runtime
   crates, which the setup carries, as it reads the agent's: a licence it would admit for neither
   yet is Manuel's. #130's WiX part, whose destination was this change, is met by points 3, 4 and
   10; the questions it leaves, legal readings, move to #130's first-release part: whether the
   release's notice reaches, as MS-RL asks, a recipient of the setup alone; a notice inside the
   package; the OSMF EULA's text beyond the archive's copy; whether the engine's other version
   fields WiX's binder replaces (its company, product and description) are attribution notices
   MS-RL asks to keep; and whether MS-RL's "source code to that file" for the setup's executable,
   which is Burn's engine with the MSI and `cg-setup.exe` attached, asks more than point 3's
   archive, which holds the engine's source and the setup's own.
5. **The release's assets.** `SHA256SUMS` covers six payload assets: the bundle, the raw
   executable, the setup, the MSI, the licence report and the source archive. Attested: the four
   images and the bundle (as today), the raw executable, the setup, the MSI and the source archive;
   neither the licence report nor `SHA256SUMS`. `cg-setup.exe` is no asset of its own: it reaches
   the endpoint inside the setup, whose digest and attestation cover it. The release's notes name
   the assets. No SBOM of the Windows assets is published.
6. **The dry run.** `package-ci` gains a job that runs the agent job's builds, checks and archive
   through the same script, on the runner image of point 7, at a fixture version, restoring no
   cache, attesting and publishing nothing. A test that reads `release.yml` itself (`node --test`,
   under `deploy/windows/test/`, in `package-ci` and the local gate) holds its six assets in
   `SHA256SUMS` and the publish step, each job's permissions, that each job that pushes or attests
   needs the licence check, directly or through another job, that no step passes the test build's
   define, that no step restores a cache (no cache action; Node and .NET set up with their caches
   off; Rust from `rust-toolchain.toml` through `rustup`), and its runners' labels. `package-ci`
   runs on a change to `release.yml` or to a script the release runs. By scope this amends
   SPEC-023's Amendment 2026-10-27, whose "deploy_ac_019's asset checks extend to these additions":
   the Windows additions' checks are this job's, since `deploy-ci`'s dry run is Linux's. The
   published provenance (`gh attestation verify`) stays first-release evidence.
7. **Runner images (#149).** `release.yml`'s Ubuntu jobs and `deploy-ci`'s release dry run run on
   `ubuntu-24.04`, the image `deploy-ci`'s images job is pinned to, rather than `ubuntu-latest`, where
   the dashboard's `next build` dies with `kill EACCES` for a cause not yet known. The agent job and
   point 6's job run on `windows-2025`. By scope this amends SPEC-023's *Test scenarios* line, whose
   "run on `ubuntu-latest`" reads `ubuntu-24.04`. A move to another image is a reviewed change of
   both workflows together.
8. **A development build's flag (#140).** The version resource of `cg-agent.exe` and of
   `cg-setup.exe`, which one resource writer builds, carries the pre-release flag
   (`VS_FF_PRERELEASE`, in its file flags; their mask already admits it) in a development build,
   the `<Cargo package version>-dev` one, and not in a release build. install_ac_014's version tests
   read the flag in both builds, and point 2 refuses it in a release asset.
9. **Text that the package made inexact.** Point 1 of the Amendment 2026-11-01 says the WiX
   binaries the setup or the MSI carries are "Burn's engine, an extension's custom action" and that
   they "ship unmodified": the setup carries Burn's engine, its code unmodified and its version
   resource the setup's, the standard bootstrapper application and its `logo.png`, unmodified, and
   the theme, two modified MS-RL files whose source point 3 publishes; the release MSI carries
   neither a WiX file nor a custom action. Its *Effect* names the same pieces, and reads the same.
   So do the sentences of the same kind: the Amendment 2026-11-09, item 1's "The setup is WiX's
   unmodified Burn engine and standard bootstrapper application", the Amendment 2026-11-12
   (second)'s *Effect*, which holds that sentence with its theme, and the Amendment 2026-11-12
   (third), which relies on it, read "unmodified" of the engine as its code, its version resource
   being the setup's (point 10).
   The licence allowlist's entries keep their names and licence; the `WixToolset.Sdk` entry's
   reason reads as this point says, with the release's code.
   SPEC-023 §Operational §12 and its first Amendment 2026-10-26, item 4, list three payload assets,
   and its Amendment 2026-10-27 five: by scope, both read as point 5;
   §12's agent job, which "builds `cg-agent.exe` in release mode, and attests it",
   reads as point 1, its "its dry run is `deploy-ci.yml`'s" as point 6 for the Windows assets, and
   its *Licences* bullet, which reads "the agent's runtime dependencies", as point 4, with
   `cg-setup`'s crates and the WiX section. The Amendment 2026-11-01's "MS-RL's text in its
   third-party notices (#130)" is the licence report's section of point 4. Point 10 changes the
   version resource alone: the setup's window keeps its own copyright text. The release's list in
   `docs/operations/install.md` follows point 5 with the release's code.
10. **WiX's copyright line in the setup's executable.** The setup's copyright is
    `Copyright (c) CyberGuard. Burn engine: Copyright (c) .NET Foundation and contributors. All
    rights reserved.`, so that its executable, Burn's engine under the version resource WiX's binder
    writes, keeps WiX's copyright line as `burn.exe` states it: MS-RL's section 3(D) asks a
    distribution to retain the copyright, patent, trademark and attribution notices present in the
    software. `wixstdba.exe` keeps its own resource. This amends point 8 of the Amendment 2026-11-12 (second) in its copyright, which
    stays provisional with the publisher.

**Tests.** Point 6's job and its static test, the tests of the script's readers against the
binaries that job builds, and install_ac_014's version tests for point 8, on Windows. Every check
installs nothing, so each is seen refusing a case made for it locally before the release's code
lands (CLAUDE.md's control §1): builds the local gate makes where a build makes the case, such
as a test-build MSI (a custom action), a
setup built around another build of the MSI, an MSI around another executable, a development
executable, a setup of another version, a setup whose copyright lacks WiX's line, an archive
whose `LICENSE.TXT` had its line endings converted or that lacks a file of the tree, and a pinned
tree ID the commit does not have; and, where no build makes it, a copy of a built file changed for
the test, such as an executable with a foreign import or another message entry, or an MSI with a
second file or a `Binary` table. Point 6's job's run on the hosted runner is the dry run's
evidence.

**Effect.** §Data contracts §1's "Publish SHA-256 entries and provenance for all three" holds, and
the source archive is a fourth Windows asset with its own entry and attestation (the Amendment
2026-11-01, point 1). install_ac_015 is met for the release's code by points 2, 5 and 6, its
published provenance staying first-release evidence. §Operational §5's "check version agreement and
package contents before publication" is point 2. The Amendment 2026-11-01's point 1 reads as point 9
says. SPEC-023's Amendment 2026-10-27 reads as points 5 and 6, and its *Test scenarios* line as
point 7. ADR-0022 §7, whose release "also carries the agent's executable", is not changed: the
setup, the MSI and the archive are added by SPEC-023's Amendment 2026-10-27 and this SPEC, as
assets of the same release, under the same attestation and permissions; the archive's fetch from
WiX's upstream repository is a new input of an attested asset, pinned by point 3, which §7 does not
name. No dependency of `cg-agent` is added. The release-tag freeze stays, and so does Authenticode
(ADR-0022 Open question 1). CLAUDE.md's *Local pre-commit gate* names `release.yml` and the release
scripts among the *Windows package* bullet's triggers when point 6's test lands. Every point bears
on packaging, on Manuel's list: the design is Claude Code's proposal, and lands only with his
approval of this text. Manuel chose, on 2026-11-14 in chat, each in the recommended option: the
archive of WiX's whole tree with the theme, fetched by the pinned commit ("Árbol entero + tema"), to which the review added the setup's
other sources, `Bundle.wxs` and its build files, for point 4's last question;
MS-RL's text and WiX's notices in the licence report ("En licences-<v>.md"); and WiX's
copyright line kept in the setup's version resource ("Conservarla en el recurso"). He approved
this text on 2026-11-14, in chat: "doy el si". Status stays **Accepted**.

## Amendment 2026-11-15: the purge

**What surfaced it.** C9, the purge (`docs/handoff-session-72.md#how-session-73-resumes`).
§Operational §4 makes "Explicit purge" a "separate elevated, deliberate operator choice" that
removes "only validated product-owned paths" and never follows junctions, and install_ac_012 asks
for it; the Amendment 2026-11-09's *Effect* gave it no route ("it is decided with that criterion"),
and its item 1 runs neither `cg-setup` step on an uninstallation. An audit of the code found that
no route of the product's but the service's can remove the data: `identity\` and its files admit
SYSTEM alone (`agent/cg-agent/src/identity.rs:483-485`), `logs\` and its files give Administrators
read access only (`agent/cg-agent/src/service/log_file.rs:32-34`), and `cg-setup` enables no
privilege (item 1, ADR-0010 §Compliance); the MSI removes the service on an uninstallation, so the
purge runs before it. The probe pull request #134 (closed without landing; run 43659558742, job
"The setup on the host", its readings step), which added to the chain a step detected present after
the MSI whose `cg-setup` recorded how Burn ran it, read on a hosted runner:

- On an uninstallation Burn runs the step before the MSI, with the service `RUNNING` and the binary
  in place, from the step's folder in the package cache, which Burn caches on the installation; its
  arguments carry `CG_PURGE` as the command line gives it, `--confirm="yes"`, or `--confirm=""`
  when the command line has none, and an uninstallation from the installed programs' registered
  entry passes none.
- On a repair, and on the installation of an upgrade or of a second build, Burn plans no action for
  the step and runs nothing (read with `CG_PURGE=yes`, and the plan is the same without it); a
  fresh installation with `CG_PURGE=yes` was not run. On an upgrade, and on a second build of the
  same version, the setup that is replaced is uninstalled after the newer chain, with no bundle
  variable: its step runs with `--confirm=""`, while the newer agent runs.
- A step that exits other than 0 stops the uninstallation before the MSI: the setup stays
  registered, the MSI installed and its service in the state the step left, and `setup.exe` exits
  with the step's code (read: 1 and 46). Burn then runs the step's rollback, its installation
  action, which with no `InstallArguments` runs `cg-setup.exe` with no argument (read: 40).

**Amendment.** Items without a date are those of the Amendment 2026-11-09. `<P>` is
`%ProgramData%\CyberGuard` and the data root `<P>\agent`, as the Amendment 2026-11-04, item 1,
derives them, and the legacy directory `<P>\agent.legacy`, as the Amendment 2026-11-05 names it.

1. **The route.** The purge is an uninstallation of the setup with the bundle variable
   `CG_PURGE=yes`: `setup.exe -uninstall CG_PURGE=yes`, with item 2's `-norestart`, with `-log` and
   a file for Burn's log (point 7) and, unattended, `-quiet`, run with the registered setup, in the
   package cache, or with the file it was installed from (read with the latter). `CG_PURGE` carries
   no secret and is not persisted, as item 2's variables: an uninstallation from the installed
   programs' entry, a repair, an installation and an upgrade never purge (read on an upgrade, a
   second build and a repair; a fresh installation plans the step as they do), and nothing in the
   setup's window offers it; an uninstallation chosen in the setup's window purges only when
   `CG_PURGE=yes` is on that setup's command line. Its values are empty, which purges nothing, and
   `yes`; `cg-setup` compares the value its command line parses, and any other is 40 before
   anything changes. Burn does not escape a quote inside a value (the Amendment 2026-11-12
   (second), point 1), so a value whose quotes the command line's parsing removes, leaving `yes`,
   purges: the value is an elevated administrator's own command, not a boundary.
2. **The chain's step.** Item 1's chain gains `cg-setup` **purge**, an `ExePackage` per machine,
   vital, not permanent, detected present by a condition that is always true, placed after the
   rollback boundary and before configure, whose uninstallation runs `cg-setup.exe purge
   --confirm="[CG_PURGE]"` and whose installation, which only Burn's rollback of that
   uninstallation runs, `cg-setup.exe purge` with no option (not read: the probe's step had no
   `InstallArguments`, and its rollback ran `cg-setup.exe` with no argument, 40). Its cache folder
   is its build's own, as preflight's and configure's are. Burn runs it on every uninstallation,
   before the MSI, and on no installation or repair (read). On an upgrade, and on a second build of
   the same version, the setup replaced is uninstalled after the newer chain with no bundle
   variable, so its step runs with no value and changes nothing (read). A step that exits other
   than 0 stops the uninstallation before the MSI: the setup, the MSI and the service stay
   installed, and `setup.exe` exits with the step's code (read). So every uninstallation, a default
   one included, now runs `cg-setup` and depends on its exit 0, which without a value needs only
   the platform and the elevation (point 3) that Burn's uninstallation per machine has, so a step
   that fails, its cached payload missing included, blocks a default uninstallation too, until it
   exits 0; what Burn does when a replaced setup's step fails during an upgrade is not read; the
   setup carries three `cg-setup.exe` payloads, which the Amendment 2026-11-14, point 2, checks
   each of.
3. **`cg-setup purge`.** The verb takes `--confirm=` at most once, as item 9 of the Amendment
   2026-11-10 takes its options, its absence or an empty value as not given, and checks the
   Amendment 2026-11-10, item 1's platform and the elevation as that item 9 says. Not given, it
   reads nothing under `<P>`, opens no service and exits 0, which is every uninstallation with no
   `CG_PURGE` or an empty one, the replaced setup's on an upgrade included, and the rollback of the
   step. With `yes`, in order:
   1. With `<P>` absent, it exits 0: nothing to remove.
   2. It reads the host's state as preflight does (item 3, the Amendment 2026-11-10, item 2), by
      name: an untrusted path is 27, and a migration in progress or a console layout 28; the
      service is not touched. Any other state goes on.
   3. It checks the product service as preflight does (the Amendment 2026-11-10, item 3): a
      conflicting service is 26, and an absent one 46, since no other process may remove what only
      SYSTEM can reach.
   4. It stops a running service and proves it `STOPPED` within 75 seconds, as the Amendment
      2026-11-10, item 6, does, and notes whether it was running; 31 leaves the service as it is.
   5. It holds no handle under `<P>`, and starts the service with the single start argument
      `--purge` (point 4) and waits up to 300 seconds for `STOPPED`, reading its state at least
      every second, so that item 8's first restart, 60 seconds after a death, is not read as the
      purge's outcome, and reading its exit code. `STOPPED` with `dwWin32ExitCode` 0 is 0; with
      1066, `ERROR_SERVICE_SPECIFIC_ERROR`, the code is `dwServiceSpecificExitCode` (the second
      Amendment 2026-11-01, item 3); any other value, 1067 for a process that died included, is
      "any other code" below. A start the SCM refuses, or `STOPPED` with a code that point 4 gives
      before any removal (1, 2, 10, 13 or 14), is 46, and `cg-setup` then starts the service again
      if it was running, as the reversal does (the Amendment 2026-11-10, item 7), a failure of that
      start named in 46's line. `STOPPED` with 15 or with any other code, a purge process that died
      included, a state it cannot read, or any other state at the 300 seconds, is 47, and the
      service is left as it is.

   46 and 47 join item 7's codes before the MSI; the uninstallation stops at either, with the
   product installed. 46 is a purge that removed nothing; 47 one that may have removed some, or
   whose outcome `cg-setup` could not read. Under the setup the operator reads the code, as the
   Amendment 2026-11-12 (second), point 5, says; `cg-setup`'s line names the service's code, and
   for the service's 15 of a name left or of the 120 seconds, its entry 1002 (point 7) names what
   the purge left; an abnormal end's names nothing, and the purge run again names what remains. A
   step that fails reaches the setup's failure page as the others do (the Amendment 2026-11-12
   (third), point 1): its line "Applied execute package: Purge, result:" carries the code.
4. **The service's purge start.** The Amendment 2026-11-05, item 1's start arguments gain
   `--purge`, alone: with any other argument, a migration's or the adoption's included, it is code
   2, before any change, with the line `cg-agent: invalid purge arguments: --purge is given with
   another argument`. A purge start checks `--config` as the Amendment 2026-11-04, item 2, does,
   then takes the instance lock (code 10 while another instance runs, code 1 when it cannot be
   taken, as on the migration's route), then opens `<P>` and the data root, if there, without
   following a reparse point, checks them as the Amendment 2026-11-04, item 3, does (code 13, R17,
   with the line `cg-agent: the purge's directories fail their check: <reason>`) and holds each
   open, sharing no deletion; then reads the state as point 3.2 does, and refuses an untrusted
   state, a migration in progress or a console layout with code 14, which names it. The order of
   the Amendment 2026-11-04, item 3, before the configuration is read is not this start's: it takes
   the lock before it checks the directories, reads no `agent.toml`, and an absent `<P>` or data
   root is not code 2 but what point 5 skips. It is not the Amendment 2026-11-05, item 4's reading
   of "every start": it renames, commits, reverses and removes nothing as a migration and does not
   continue the Amendment 2026-11-05, item 5's old copies, and every state on which that reading
   renames, commits or reverses is a migration in progress, which it refuses. It reads no
   configuration, opens no file log, ETW session or subscription, enrolls nothing and never reports
   `RUNNING`: it works during `START_PENDING`, whose checkpoint advances at least every 10 seconds,
   and reports `STOPPED` with its code. Every open and deletion it makes is cancelled after 30
   seconds when Windows makes it wait on another process, and fails as one the object's sharing
   refuses, as the migration's are (the Amendment 2026-11-05); it begins no removal 120 seconds
   after it took the lock, and stops with what it has not reached named. Codes 1, 2, 10, 13 and 14
   are given before any removal; 15 after those checks, whenever a name is left or the 120 seconds
   end, and for any abnormal end of a purge start, a panic included, with the line `cg-agent: the
   purge ended abnormally`, whatever it had removed; 0 when nothing is left.
5. **What it removes and what it leaves.** It works only in `<P>`, the data root, the data root's
   `identity\` and `logs\`, and the legacy directory, each when it is there: a directory, not a
   reparse point, owned by SYSTEM or Administrators (the legacy directory by SYSTEM, with a
   protected DACL that passes `agent.toml`'s policy, as the Amendment 2026-11-05, item 4, counts
   it) and with allow entries for SYSTEM and Administrators only, opened without following a
   reparse point and held open, sharing no deletion, while its entries are removed. Each file it
   removes is opened without following a reparse point, checked through that handle, a regular file
   with one link owned by SYSTEM or Administrators, and deleted through the same handle. It removes
   these names, compared but for ASCII case, and no others:
   - in the data root: `agent.toml`, `agent.toml.setup`, `agent.toml.hygiene-tmp`, `server-ca.pem`,
     `server-ca.pem.setup`, `setup-attempt.json`, `migration.json` and
     `migration.json.rewrite-tmp`;
   - in `identity\`: `cert.pem`, `key.dat` and `identity.json`;
   - in `logs\`: `agent.jsonl`, `agent.1.jsonl` to `agent.5.jsonl` and `agent.rotating.jsonl`;
   - in the legacy directory, the console installation's data root that the migration moved:
     `agent.toml`, `server-ca.pem`, `cert.pem`, `key.dat`, `identity.json` and
     `agent.toml.hygiene-tmp`, the names the Amendment 2026-11-05, item 2.2, admits there;
   - the directories `identity\`, `logs\`, the legacy directory, the data root and `<P>`, each once
     it is empty, which the purge reads again just before, so that an entry a file transaction
     commits after its first listing leaves it in place (the Amendment 2026-11-07 (second)), each
     without following a reparse point, through a handle opened after its hold is closed and
     checked as above.

   Every other entry is left, unopened beyond that check and never followed: another name, another
   directory, a reparse point, a file with another link or another owner; the purge names it and
   exits 15, and so does a removal Windows refuses. No path comes from the configuration:
   §Operational §4's "arbitrary configured paths" are never read, and "only validated product-owned
   paths" are these names.
6. **Order, a crash and a rerun.** In this order, each step only once the one before it left
   nothing: `agent.toml.setup`, then `agent.toml` once `agent.toml.setup` is gone, and
   `agent.toml.hygiene-tmp`, the staged file first, so that no start, the adoption's included,
   finds a configuration to run or adopt once `agent.toml` is gone; then the legacy directory's
   files, its `agent.toml` first, and the directory; then `identity\`'s files and `identity\`. A
   name left at one of these three steps, whatever object is there, one point 5 does not enter or
   remove included, ends the purge there with 15, so that it never leaves a configuration without
   its identity, nor a data root without `identity\` beside a legacy directory, which item 3 reads
   as untrusted, nor a data root without `migration.json` beside one, which the Amendment
   2026-11-05, item 4, reads as code 5. Then the data root's other names, `logs\`'s files and
   `logs\`, the data root and `<P>`, going on past a name left, with 15 at the end. A service start
   without arguments after the first step finds no `agent.toml` and is code 2 (the Amendment
   2026-11-04, item 3), before any enrollment or heartbeat. A name the purge leaves at those steps,
   such as a legacy file whose owner changed, which an administrator cannot reach without taking
   ownership, ends every run at its step until the runbook's repair (C10) removes it. A purge
   process that dies is restarted by item 8's failure actions without arguments: before the removal
   of `agent.toml` that start runs the agent as before the purge, a pending host's enrolling as it
   would have, and after it, it is code 2; `cg-setup` reads the death as 47 either way. A purge run
   again, through the same command, continues from what is left, since every state it leaves is one
   that point 3.2 and point 4 go on from, and one that finds nothing exits 0.
7. **The record.** Under the setup, `cg-setup`'s line reaches no log (the Amendment 2026-11-12
   (second), point 5); Burn's log records the step's arguments, `--confirm="yes"`, and its exit
   code, and point 1's command names that log's file, which is not to be under `<P>`: a log there
   keeps `<P>` (15). The service writes the Application log's entry 1001 when the purge exits 0,
   and 1002 with its code and its line otherwise (the second Amendment 2026-11-01, item 4); 15's
   line, for a name left or the 120 seconds, names what was left, at most 20 names and then their
   number, and an abnormal end's is point 4's, and no line carries a file's content. The purge
   removes the file log with the rest (Manuel's choice): those entries and Burn's log are the
   purge's record, diagnostics, not evidence, as item 4 of that amendment says, and once the MSI
   removes the source Windows keeps their strings without their message text.
8. **What it is not.** The purge removes the local identity, configuration, token, logs and the
   migration's record with the enrolling account's SID; it does not revoke the certificate, remove
   the agent or its events from the server, erase securely, or reach a copy outside these
   directories: backups, shadow copies, the page file, dumps, quarantine, a file a hard link made
   elsewhere, and what an ordinary user read before (R1). A host purged and set up again is fresh:
   it needs a new token (item 3's 22 without input), and its old agent stays on the server until an
   operator removes it there, which this SPEC does not provide (R5). An elevated administrator can
   also run `cg-setup purge --confirm=yes` or start the service with `--purge` themselves, which,
   when it exits 0, leaves the product installed with its data removed and its next start code 2,
   or 13 once an ordinary user has created `<P>`; elevated administration is not a threat boundary
   (§Data contracts §2). Closing the setup's window while the step runs cancels the uninstallation,
   and Burn does not wait for a running `cg-setup` (the Amendment 2026-11-12 (second), point 6):
   the purge goes on, and the product stays installed with what it left, for the same command to
   finish. A purge that exits 0 before an MSI uninstallation that fails leaves the same: the
   product installed with its data removed, its next start code 2. With `<P>` gone and the product
   installed, an ordinary user can create `<P>` first (R17), and a setup or a purge run then
   refuses it (27 or 28). The runbook (C10) says each, with the network-data-loss window of
   §Operational §4.
9. **A host uninstalled without the purge.** There is no product service left to run it, so the
   route is to set up the same or a later version again, which on an enrolled or pending host needs
   no token and on a host left with neither, item 3's "neither", a bootstrap file or the wizard's
   input (the Amendment 2026-11-13), and then to uninstall with `CG_PURGE=yes`. A pending host may
   then enroll, and a bootstrap file's token enrolls, so this route can create an agent on the
   server only to purge it, which the operator removes there (point 8). That setup runs the agent,
   which sends its heartbeats while its certificate is valid; with an expired one configure ends 42
   or 44, and the uninstallation with `CG_PURGE=yes` still purges. The console executable a
   migrated host may keep outside `%ProgramData%` (the Amendment 2026-11-05, item 5) holds no
   secret and is outside the purge; the migration's runbook (C10) removes it.

**Tests.** Unit tests: `cg-setup purge`'s command line (`--confirm=` absent, empty, `yes`, another
value 40, given twice 40, an unknown option 40) and the service's `--purge` start argument (alone;
with another argument code 2). The service's purge on temporary roots, unelevated, as the
migration's and the adoption's are, in the local gate and `rust-ci`: every name of point 5 removed
in point 6's order, on a fresh, an enrolled, a pending and a migrated host (`keep` and `remove`),
with a failure and a crash injected at each step, no state in which `identity\` or one of its files
is gone while `agent.toml` is there, and every state it leaves read by point 3.2 as one the purge
goes on from; `agent.toml` and a legacy file left, ending the purge at their step (15); a junction
planted as `<P>`, as the data root, as each of point 5's other directories and as an entry in each,
its target and a canary in it intact, and each named (13 for `<P>` and the data root, 15 for the
others); a file with a second link, a file of another owner, an unknown name and an unknown
directory left and named (15); an untrusted state, and a migration in progress and a console layout
whose directories pass item 3's check, refused (14), each with nothing changed; a rerun completing;
an empty tree giving 0. `cg-setup purge`'s refusals before the stop (27, 28, 26, the absent
service's 46) as preflight's are, the states over temporary roots and the service's in the SCM
target, and its mapping of the service's codes to 0, 46 and 47, with the restart after 46, in
`rust-ci`'s SCM target against the test service that stands in for the agent. In `package-ci`'s
`bundle` job, seen red first on a probe pull request (the Amendment 2026-11-12's *Tests*): an
operational installation, then `-uninstall CG_PURGE=yes`, 0, with `<P>`, the service, the binary,
the MSI and the setup gone, and Burn's log holding the step's `--confirm="yes"`; a reinstallation
after it with no input, 22; an entry an administrator planted in the data root, a junction to a
directory holding a canary, left with the canary, 47, the product installed and the service
stopped, Burn's rollback of the step exiting 0, then the junction removed and the purge run again,
0; `CG_PURGE` of another value, 40, with nothing changed and the agent `RUNNING`; an upgrade, a
repair and a second build with `CG_PURGE=yes`, the data kept and no step run with `yes` in Burn's
logs; and install_ac_012's first half strengthened: a default uninstallation keeps `agent.toml`,
`server-ca.pem`, `logs\`, the data root and `<P>` with the security descriptors they had, and the
reinstallation's identity line names the agent ID the first installation's did, its heartbeat
verified under the key the first enrollment certified, with no second enrollment.

**Effect.** The Amendment 2026-11-09's *Effect* sentence "Purge (§Operational §4, install_ac_012)
is not settled here" is settled by points 1 to 9, and §Operational §4's purge is them;
install_ac_012's text does not change, and its "only owned data" is point 5's names. Item 1's chain
gains point 2's step, and its "on uninstall neither" stays true of preflight and configure; the
Amendment 2026-11-12 (second), point 1's chain as built gains the step, and its point 7's "No
cg-setup step is added" stays true of the uninstallation's stop (#156), which an uninstallation
without the purge leaves to Windows Installer as before. Item 2's variables, and §Data contracts
§3's operator inputs, gain `CG_PURGE`. Item 7's codes gain 46 and 47 and 40's bad value, and 20,
21, 26, 27, 28 and 31 gain the purge's causes within their meanings. §Operational §2's "Check
existing ownership, DACLs, type and containment before reading secrets or modifying files" is, for
the purge's deletions, point 5's checks: the directories' DACLs and every file's type, link count
and owner, the file's own DACL not being checked before it is deleted. The Amendment 2026-11-12
(third), point 1's three steps, and the theme's text that names them, gain `Purge`, whose own run
writes its line as theirs do. The Amendment 2026-11-10, item 9's verbs gain `purge`, which is not
"any other command line". The Amendment 2026-11-05, item 1's start arguments gain `--purge`, and
its items 2 and 4's "on every start" and "with or without arguments" except a purge start (point
4), as the Amendment 2026-11-09's *Effect* excepts item 6's start from its "any other start"; the
Amendment 2026-11-04, item 3's order before the configuration is read excepts a purge start, whose
order is point 4's, and §Operational §3's "The SCM entry point invokes the same secure runtime as
the console path" is not a purge start's, which runs none of it; ADR-0008's Amendment 2026-11-02,
"A start that holds it reclaims a session of the agent's name", is read as the start that opens the
capture session, which §Decision part 2's reclaim precedes, so a purge start, which opens none,
reclaims none, and a session an earlier crash left stays until the next capture start or the host's
restart; the Amendment 2026-11-05, item 6's default refusal, and the Amendment 2026-11-09, item 6's
"A start without them never adopts, and leaves staged files untouched", except a purge start, which
refuses a console layout with 13 when its directories fail the Amendment 2026-11-04, item 3's
check, as item 6 has it but with point 4's line, and with 14 when they pass, and removes the staged
files (points 4 to 6); the Amendment 2026-11-12 (second), point 1's "a repair or an uninstallation
from the registered setup passes none" reads as one started from the installed programs' entry, or
with no variable on its command line, since the registered setup run with `CG_PURGE=yes` passes it
(point 1); the second Amendment 2026-11-01, item 3's codes gain 14 and 15, which the SCM does not
restart (item 8), and codes 1, 2, 10 and 13 gain a purge start's causes within their meanings, 13
with point 4's line, and its "`START_PENDING` lasts until the configuration is loaded" excepts a
purge start, which ends `STOPPED` from `START_PENDING` (point 4). The Amendment 2026-11-05, item
5's "the legacy executable outside `%ProgramData%` … is the package's" reads as point 9 says:
outside the purge, the migration's runbook removes it. By scope, the Amendment 2026-11-05's
"§Operational §4's purge removes the legacy directory and `migration.json` with the product's
paths" stands, the legacy directory's files being point 5's, and its *Effect*'s "removes the
staging and legacy directories and `migration.json`" narrows to the legacy directory and
`migration.json`: a staging directory exists only during a migration, which the purge refuses (14,
28), and after its reversal, beside a console layout, which the purge refuses too: the purge never
removes a staging directory. The Amendment 2026-11-14, point 2's check of each `cg-setup.exe`
payload covers the step's. No ADR changes, and no dependency of `cg-agent` or privilege is added:
the service already runs as SYSTEM and removes the migration's copies under the lock, and
`cg-setup` gains a verb. The purge is a new operator input and a destructive operation the service
runs as SYSTEM, and the threat model is amended with this text (its Amendment 2026-11-15). Manuel
chose on 2026-11-15, in chat, each in the recommended option: the route through the setup's
uninstallation with `CG_PURGE=yes` ("setup.exe -uninstall CG_PURGE=yes"); the service as SYSTEM
with `--purge` as the one that removes ("El servicio como SYSTEM con --purge"); the logs removed
with the rest ("Se borran con el resto"); and the command line alone, with no control in the
setup's window ("Solo línea de comandos"). Claude Code proposed, and Manuel's approval of this text
decides: the codes 46 and 47 and the service's 14 and 15, the refusal of a migration in progress,
the closed list of point 5, the route of point 9, the console executable left to the migration's
runbook, and the reading of ADR-0008's reclaim above, which changes no ADR text and which Manuel
chose on 2026-11-15, in chat ("Lectura por alcance"). He approved this text, at `21f0344`, on
2026-11-15, in chat: "Apruebo". Status stays **Accepted**.

## Amendment 2026-11-16: the purge step's detection and the setup's action

**What surfaced it.** C9's third commit, the bundle's `Purge` step of the Amendment 2026-11-15,
point 2. The probe pull request #138 (closed without landing; run 43774679884, `package-ci`'s
`bundle` job, its leg with no mutant) ran the purge's tests against the step as point 2 gives it,
and read that a fresh installation preflight refuses with 22 leaves the setup registered among the
installed programs, with nothing else installed: the step, detected present by its condition, is
the one package Burn expects present after the rollback (`i201: Planned package: Purge, state:
Present, ... execute: None, rollback: None, ... expected install registration state: Present`), so
Burn keeps the setup's registration. That contradicts the Amendment 2026-11-09, item 3: "Before
changing the host" excludes Burn's own registration and package cache, "which Burn removes on a
refusal"; the setup's host test asserts it of preflight's refusals
(`package_bundle_refusals_pass_through_with_the_reversal`) and of the wizard's cancellation (the
Amendment 2026-11-13). The probe pull request #139 (closed without landing; run 43776864823, job
"The setup on the host", every test of the setup's host test passed, 16) read the step detected
present by Burn's variable `WixBundleInstalled`, true once the setup is installed:

- A fresh installation, a second build of the same version and an upgrade's newer setup detect the
  step absent and run its installation, `cg-setup.exe purge` with no option, which exits 0, after
  the MSI and before configure. A fresh installation preflight refuses never reaches it, and Burn
  removes its cached payload and the setup's registration (`i351: Removing cached package: Purge`,
  `install registration state: Absent`): nothing is registered or cached, as before the step.
- A repair detects it present and plans no action for it (`default requested: Repair, ...
  execute: None, rollback: None`).
- Every uninstallation of an installed setup runs it as point 2 says: with no value, 0; with
  `CG_PURGE=yes`, the purge; another value 40, then its rollback, `cg-setup.exe purge`, 0; and the
  setup an upgrade or a second build replaces runs its own with no value.
- An upgrade whose configure fails rolls the newer setup's step back with its uninstallation,
  `cg-setup.exe purge --confirm=""` (read with no `CG_PURGE`), 0.

That last reading is the purge's hazard: Burn formats the uninstallation's arguments with the
variables of the run it rolls back, so an installation or an upgrade given `CG_PURGE=yes` whose
configure fails would roll the step back with `--confirm="yes"`, and purge the agent the failed run
leaves installed (not read: inferred from the formatting Burn applies to every other argument; a
fresh installation's rollback of the step is inferred from the upgrade's). Burn's own variable
`WixBundleAction`, read in each of these runs' logs, is 4 on an uninstallation, the replaced
setup's included, 6 on an installation and an upgrade, and 8 on a repair.

**Amendment.** These points amend the Amendment 2026-11-15, points 1, 2 and 3, and its *Tests*.

1. **The step's detection.** Point 2's "detected present by a condition that is always true"
   becomes "detected present once the setup is installed", Burn's `WixBundleInstalled`. Its
   installation, `cg-setup.exe purge` with no option, runs on every installation of a setup not
   installed, a second build and an upgrade's newer setup included, after the MSI and before
   configure, and as Burn's rollback of its uninstallation; with no confirmation it reads nothing
   and exits 0 (point 3), after the platform and the elevation, which preflight before it needed
   too, so it changes nothing. A code other than 0 there, from a cached payload missing or a
   process that cannot start, ends the run after the MSI and before configure, as configure's own
   failure does, with that code (not read): Burn's own error, outside item 7's codes, which name
   the setup's refusals and outcomes and not Burn's failure to run a step. Burn rolls an installation's step back, when configure
   fails after it, with its uninstallation, which point 2 below makes change nothing; a rollback
   that exits other than 0, such as 40 for a `CG_PURGE` of another value, does not change the code
   `setup.exe` exits with (read on probe #134 for the uninstallation's rollback). A repair runs
   nothing of the step. Every uninstallation of an installed setup runs the step's
   uninstallation, before the MSI.
2. **The setup's action.** The step's uninstallation arguments gain `--action="[WixBundleAction]"`:
   `cg-setup.exe purge --confirm="[CG_PURGE]" --action="[WixBundleAction]"`. The Amendment
   2026-11-15, point 3's verb takes `--action=` at most once, as it takes `--confirm=`, its absence
   or an empty value as not given, and a value of ASCII decimal digits alone, read as a number,
   leading zeros included (`0004` is 4); any other value, a sign or a space included, is 40 before
   anything changes. Given, a number other than 4, Burn's
   uninstallation as `v7.0.1` numbers it (read), one too large to read included, makes
   `--confirm=yes` not given: the verb reads nothing under `<P>`, opens no service and exits 0, so
   that no run but an uninstallation, an installation's rollback included, purges whatever
   `CG_PURGE` is. Not given, as when an elevated administrator runs `cg-setup purge --confirm=yes`
   themselves (point 8 of that amendment), `--confirm=` alone decides, as before. An
   uninstallation with `-unsafeuninstall`, and Burn's update-replace actions, which Burn numbers
   otherwise (not read), purge nothing. `WixBundleAction` is Burn's own variable, which a command
   line does not set: Burn ignores a command line's attempt to set its own variables (read of
   `WixBundleUILevel`, the Amendment 2026-11-12 (second), point 1; inferred of this one), and the
   value is an elevated administrator's own command in any case. That Burn formats the rollback's
   `[WixBundleAction]` with the action of the run it rolls back, 6, is what the *Tests* below
   read.

**Tests.** `cg-setup purge`'s command line gains: `--action=` absent, empty, of digits, leading
zeros and a number too large included, given twice 40, not of digits 40, a sign or a space
included; `--confirm=yes` with `--action=4` or `04` confirmed, with no action confirmed, with
`--action=6`, `8`, `3` or `0` not given. `cg-setup.exe purge
--confirm=yes --action=6` checks the platform and the elevation first, which
`package_setup_executable` reads as 20 and 21 under a filtered token; its exit 0 having read
nothing is the command line's unit tests and the `bundle` job's. In `package-ci`'s `bundle` job: a
fresh installation runs the step's installation, `purge`, 0, and a refused one leaves nothing
registered or cached (`package_bundle_refusals_pass_through_with_the_reversal` and the wizard's,
unchanged); a repair runs nothing of the step; an installation, a second build and an upgrade with
`CG_PURGE=yes` never purge, and the step of each uninstallation carries `--action="4"`; and an
upgrade with `CG_PURGE=yes` whose configure fails (44) rolls the newer setup's step back with
`--confirm="yes" --action="6"`, exits 0, and the agent keeps its data and its one enrollment, seen
red first on a probe pull request against a `cg-setup` whose `--action=` is ignored.

**Effect.** In the Amendment 2026-11-15: point 1's "a fresh installation plans the step as they
do" reads as point 1 above says: an installation runs the step's installation, which changes
nothing. Point 2's "whose installation, which only Burn's rollback of that uninstallation runs" and
"Burn runs it on every uninstallation, before the MSI, and on no installation or repair" read as:
its installation runs on every installation of a setup not installed and as that rollback, its
uninstallation on every uninstallation, before the MSI, and no installation or repair purges. Point 3's "takes `--confirm=` at most once" gains `--action=`, and
its "Not given, ... which is every uninstallation with no `CG_PURGE` or an empty one, the replaced
setup's on an upgrade included, and the rollback of the step" gains every installation's run of
the step and `--confirm=yes` with another action. Its *Tests*' "an upgrade, a repair and a second
build with `CG_PURGE=yes`, the data kept and no step run with `yes`" stays true of each run that
succeeds, and of a run that fails reads as no step run with `yes` and Burn's uninstallation, 4,
since an installation's rollback of the step carries `yes` with an action, 6, that makes it not
given. The Amendment 2026-11-09, item 3's "which Burn removes on a refusal" and the Amendment
2026-11-13's cancellation stand as written. The threat model's Amendment 2026-11-15 records in its
*Context* what the probe pull request #134 read ("on no installation or repair", "on an upgrade only the replaced
setup's step runs") and is not changed: no threat is accepted, point 2 closes the route the hazard
above opened before any code relies on it, and its Denial-of-Service entry's step that blocks an
uninstallation until it exits 0 now also runs on an installation, where with no confirmation it
needs only what preflight needed. No ADR changes, and no dependency or privilege is added. Manuel
chose on 2026-11-16, in chat, each in the recommended option: the step detected by
`WixBundleInstalled` ("WixBundleInstalled (Recomendado)") and the setup's action as the guard of
the installation's rollback ("Acción de Burn (Recomendado)"); his approval of this text decides the
rest. He approved this text, at `fa09dc8`, on 2026-11-16, in chat: "Doy mi OK y mi sí". Status stays
**Accepted**.

## Amendment 2026-11-16 (second): a protected DACL is the DACL as stored

**What surfaced it.** Debt #163 (`docs/handoff-session-74.md#debts`): a directory created with an
explicit DACL whose SDDL has no `P` passed `custody::check` against a policy that requires a
protected DACL, while `GetFileSecurityW` renders its DACL without `P`. Session 76 read on the
development host, unelevated (Windows 11, build 26200; its handoff, `docs/handoff-session-76.md`,
records the readings), with a parent whose protected DACL holds two inheritable entries and
children created with explicit DACLs:

- A directory or file created with an explicit DACL without `P` is stored without
  `SE_DACL_PROTECTED`, and without `SE_DACL_AUTO_INHERITED` even when its SDDL has `AI`.
- `GetSecurityInfo`, which the check called through the checked handle, and
  `GetNamedSecurityInfoW` do not return that stored control: they recompute a DACL not stored
  auto-inherited against the parent's DACL at the time of the reading. When one of the parent's
  inheritable entries is not in the child's DACL, they report the DACL protected; when all are,
  they report those entries inherited and the DACL not protected.
- A change to the parent's DACL that propagates (`SetNamedSecurityInfoW`, `icacls /grant`) wrote
  `D:PAI` into a child of the first kind, and replaced a child of the second kind's entries with
  the parent's new inheritable ones, a new entry for Everyone included.

The check therefore passed, under the configuration's and the identity's policies, an object whose
stored DACL is not protected, and its verdict on the same object depended on the parent's DACL when
it read it.

**Amendment.**

1. **The reading.** Wherever this SPEC requires a protected DACL, among them the Amendment
   2026-11-04, item 3's `agent.toml`, `server-ca.pem`, `identity\` and its files; `migration.json`
   and the staging and legacy directories, under `agent.toml`'s policy (the Amendment 2026-11-05,
   items 2 to 4, and the Amendment 2026-11-15, point 5); and the staged files and the setup's
   record of the Amendments 2026-11-09 and 2026-11-10, it is the DACL as the file system stores
   it: the descriptor read through the checked handle (`GetKernelObjectSecurity`) carries
   `SE_DACL_PROTECTED`. Every check of an owner or of allow entries, under a policy that requires
   protection or not, reads them from that stored descriptor, and the replacement of the Amendment
   2026-11-04, item 6, copies it. An object whose stored DACL is not protected fails such a policy
   as a DACL that is not protected does, with whatever outcome that check gives, whatever its
   parent's DACL.
2. **What changes verdict.** Everything the product writes under such a policy is created with an
   SDDL that has `P`, set with `PROTECTED_DACL_SECURITY_INFORMATION`, or, for the replacement,
   created with the stored descriptor its original passed with, so none of it changes verdict. The
   stored owner and allow entries name the same accounts, with the same masks, as the reported
   ones (read), so no check of an owner or an entry changes verdict either. An object an
   administrator gave an explicit DACL without protection, which passed before, is now refused;
   `icacls <path> /inheritance:r` stores it protected (read), keeping its explicit entries.

**Tests.** `install_ac_004_a_dacl_stored_unprotected_is_refused`: under a parent whose protected
DACL holds an inheritable entry the child lacks, a directory and a file created with explicit DACLs
without `P` (stored unprotected, which `GetNamedSecurityInfoW` reports protected) are refused by
the check, and the file by the read and the replacement too, unchanged; a directory created with
`P` under that parent passes.
`install_ac_005_the_replacement_keeps_owner_and_dacl` reads the replacement stored protected.

**Effect.** No policy changes: who may own or be allowed on each object, and which objects are
checked, stay as the amendments above state them. The Amendment 2026-11-04, item 3's "a protected
DACL" reads as point 1 says, and so does every other requirement of a protected DACL in this SPEC.
The threat model is not changed: no entry relies on the reported reading. No ADR changes, and no
dependency or privilege is added. Taken by Claude Code under *Decision authority* (the design
inside the accepted ADRs, nothing of Manuel's list), as the destination of debt #163 asks before
the fix that narrows the check. Status stays **Accepted**.

## Amendment 2026-11-17: the token's copies in the setup's checks, and the images job after the agent's

**What surfaced it.**

- Debt #160 (`docs/handoff-session-71.md#debts`): the Amendment 2026-11-13, point 6, says that
  preflight reads the token "into memory it zeroes after use", and gives the memory Windows'
  control keeps for the field as the reason the token may stay in `cg-setup`'s process. Preflight
  zeroes the copies it reads and the configuration it stages, but it also serializes the
  configuration it generates and checks it by parsing it, with the check the service applies at
  adoption (`cg_agent::service::check_staged_config`), and those steps leave copies of the token
  that are freed without being zeroed (`agent/cg-setup/src/staged.rs`,
  `agent/cg-agent/src/config.rs`, `agent/cg-agent/src/service/mod.rs`). The threat model's
  Amendment 2026-11-13 says that `cg-setup` "zeroes its own copy after use".
- Debt #162 (`docs/handoff-session-72.md#debts`): the release's images job runs alongside the agent
  job, so a failed Windows build can leave the version's images pushed and attested, and its
  bundle attested, with no GitHub Release.

Manuel chose, on 2026-11-17, a correction of the text for the first, not a zeroed secret type for
`enrollment.token`, and, for the second, that the images job waits for the agent job.

**Amendment.**

1. **The token's copies in the setup's process.** The Amendment 2026-11-13, point 6's "Preflight
   reads it at each submission into memory it zeroes after use" reads: preflight reads it, at each
   submission and from the bootstrap file, into memory it zeroes after use, and zeroes the
   configuration it generates and stages; other steps leave copies of the token in `cg-setup`'s
   process that are freed without being zeroed, among them: the serialization of that
   configuration and its check, which parses it, once for each submission or bootstrap file whose
   inputs and anchor pass and reach that check; the parse of a bootstrap file whose token is
   written with an escape, whose parser builds the token in buffers it frees as it grows; and a
   bootstrap file refused as invalid (24), the parser's error keeping the text of a file that is
   not valid TOML, with the token when it holds one, and a token under a key the file does not
   admit not being zeroed. Its "The memory of the field itself, which Windows' control keeps, is
   not the setup's to zero: the token may stay in `cg-setup`'s process until it exits" reads:
   neither those copies nor, on the wizard's route, the memory of the field itself, which Windows'
   control keeps, are zeroed, so the token may stay in `cg-setup`'s process until it exits, on the
   bootstrap file's route as on the wizard's. Who can read that memory is unchanged: SYSTEM and
   elevated administrators. The runbook's disclosure that the token may stay in `cg-setup`'s
   memory until it exits is to name these copies and both routes. The service applies the same
   check at adoption, in its own process, which runs as SYSTEM.
2. **The images job after the agent job.** The release's images job waits for the agent job, and
   for the licence check as before (`needs: [licences, agent]`, which `.github/workflows/release.yml` is to
   carry).
   The Amendment 2026-11-14, point 2's "the images job runs alongside it, so its images, and the
   bundle after them, may already be pushed and attested, as they may be today" reads: the images
   job waits for it, so no image is pushed or attested and no bundle is attested. A failure of a
   later job, the images', the bundle's or the release's, leaves the agent job's four assets
   attested with no GitHub Release, and a failure of the bundle's or the release's job leaves the
   images pushed and attested too, as before. A release starts its images only once the agent job
   has passed, which lengthens it by that job's run. By scope, SPEC-023's first Amendment
   2026-10-26, item 4's "The images and agent jobs start once it has passed" reads: the agent job starts once
   it has passed, and the images job once the agent job has; and this SPEC's Amendment
   2026-10-31's *Effect*, on "the images and bundle jobs, which do not wait for the agent's", reads as this
   point says.

**Tests.** Point 1 changes no code: its copies are read from the code it names and the libraries
that code calls, not from the process's memory. Point 2: `deploy/windows/test/release-workflow.test.mjs`
asserts that the images job depends on the agent job, and is seen failing on a `release.yml` whose
images job does not.

**Effect.** The Amendment 2026-11-13's *Effect*, "point 4 and point 6, whose control memory is
disclosed", reads "point 4 and point 6, whose memory, the control's and the
Amendment 2026-11-17, point 1's copies, the runbook is to disclose". The threat model's Amendment 2026-11-13 entry on the token in the setup's dialog is
corrected by its Amendment 2026-11-17. Point 2 changes the images job's order alone: what each job
builds, pushes, attests and publishes, and the permissions it holds, are unchanged, as ADR-0022 §7
and the Amendment 2026-11-14, point 1, state them. No ADR changes, and no dependency or privilege is added. Debt #160 closes when the
runbook names the copies (C10); debt #162 keeps the release's checks beyond the Amendment
2026-11-14's wording, its job-order clause leaving the register with the commit that changes
`needs`. Point 1 bears on the security posture's text and point 2 on packaging, both
on Manuel's list: he chose them on 2026-11-17, and approved this text on 2026-11-17, in chat:
"doy el ok a la enmeinda y a claude.md". Status stays **Accepted**.

## Amendment 2026-11-18: a console installation whose compromise is suspected, the routes that enroll anew, and the old agent on the server

**What surfaced it.** C10's migration runbook (debt #87). The Amendment 2026-11-05, item 7, ends:
"When a compromise is suspected the remedy is a new enrollment and the removal of the old agent on
the server, not the migration." Its item 6 gives the one route that keeps a console installation's
files aside, removes `<P>` and installs anew, for a console installation the migration refuses for a
cause item 2 gives no repair for; and its *Effect* has the installation runbook say not to remove a
console installation's identity files "before migrating them, or before keeping them aside when the
migration refuses them (item 6)". For a console installation whose compromise is suspected the two
pull apart: item 7's remedy, without a migration, removes what the *Effect* keeps until a migration
has run or refused it. A migration also needs the fingerprints of the anchor, obtained apart from
the host (item 1), which a deployment built before SPEC-023 may not hold for its old CA. Item 2
names no route for a refusal that a restart and a retry do not clear, a file held by a process or a
file transaction among them, and item 2.2's repair of a file with another link removes names that
may lie in directories another account controls, which can put a junction on such a name's path
between the listing and the removal. And item 6's "the old agent removed on the server", item 7's
"the removal of the old agent on the server" and the service's line for item 6 (`REPAIR_ANEW`,
`agent/cg-agent/src/service/migration.rs`) name what no command of the server does (the Amendment
2026-11-15, point 8; the threat model's R5). Manuel chose, on 2026-11-17, that a suspected
compromise goes to item 6's route without a migration, by an amendment of this SPEC, and that a
console installation whose anchor is another CA's, or whose identity has expired, is migrated
first.

**Amendment.**

1. **A suspected compromise.** A console installation whose compromise an administrator suspects,
   of the host or of the account that set up or enrolled the agent, takes item 6's route without a
   migration: an administrator keeps its files aside, removes `<P>` and installs anew with a new
   token. Any other console installation whose anchor's fingerprints were recorded (point 2) is
   migrated first, one whose trust anchor is another CA's
   than the server's, or whose identity has expired, included; it takes item 6's route once the
   migration refuses it for a cause item 2 gives no repair for, or once an owner that item 2.2's
   repair asks the administrator to confirm cannot be confirmed, which item 2.2 already sends to it.
2. **No fingerprints to give.** A console installation whose anchor's fingerprints were not recorded
   apart from the host cannot be asked to migrate (item 1), and takes item 6's route as well. The
   fingerprints are never computed from the host's own `server-ca.pem`.
3. **What a retry does not clear.** A console installation the migration refuses again, after a
   restart and a retry from the session of an administrator other than the account that set up or
   enrolled the agent, with code 1, or with code 5 for a file another process holds, a file
   transaction holds, that is not the file that was checked, or that exceeds the Amendment
   2026-11-07 (second), item 3's bound, takes item 6's route.
4. **A file with another link.** Item 2.2's repair of a file with another link is `cg-setup
   custody`'s (the Amendment 2026-11-19, point 6): once `<P>` and the data root are closed and
   held, it reads every name of the file through the file's handle, each as its parent's file ID,
   and only when each of them lies in one of those two directories does it give the file owner
   Administrators where another account owns it, by the plan that printed that owner once the
   administrator has checked that it is the account that set up or enrolled the agent, and a
   protected DACL that allows SYSTEM and Administrators, then remove its names that are not the
   product's; a file two product names share is not repaired; it changes no owner, DACL or attribute of a file one
   of whose names lies elsewhere. A console installation one of whose files has a name elsewhere
   takes item 6's route instead, which leaves that name where it is.
5. **The old agent on the server.** Item 6's "the old agent removed on the server", item 7's "the
   removal of the old agent on the server", and the service's line for item 6, which keeps its
   words, read: the old agent stays on the server, which has no command that removes it, and its
   certificate stays valid there until it expires or an operator deletes its row, which no runbook
   gives (the Amendment 2026-11-15, point 8; the threat model's R5); the runbook says so.

**Tests.** No product code changes. `deploy/docker/test/install.test.mjs` is to assert that the runbook
quotes the service's repair lines as `migration.rs` writes them, item 6's included, that its section
on enrolling anew names the routes of points 1 to 3 and that the old agent stays on its server, and
that each of its blocks that repairs the agent's directories, keeps a console installation's files
aside or removes the console
executable is a `cg-setup custody` command of the Amendment 2026-11-19, none holding `cmd`,
`takeown`, `icacls`, `attrib`, `rmdir`, `Remove-Item` or a placeholder for a name;
`deploy/docker/test/upgrade.test.mjs` is to assert
that `upgrade.md` sends an agent of a deployment built before SPEC-023 to the migration, to the
re-enrollment after it, and, without its old CA's fingerprints, to item 6's route.

**Effect.** Item 7's last sentence reads with point 1: its new enrollment is item 6's route, taken
without a migration. Item 6's causes gain those of points 2 to 4. Item 2.2's repair of a file with
another link reads with point 4. The Amendment 2026-11-05's *Effect*, "The installation runbook's
code-13 repair says not to remove a console installation's identity files before migrating them, or
before keeping them aside when the migration refuses them (item 6)", reads: before migrating them, or
before keeping them aside when the migration refuses them, when no fingerprints were recorded for
their anchor, or when their compromise is suspected (item 6 and this amendment). The threat model's
R1, R17, §1 and accepted threats are to be amended once C10's migration runbook has landed (its
Amendment 2026-11-18). This amendment changes no code, exit code, setting, dependency, privilege
or ADR; item 2.2's repairs and item 6's route are the Amendment 2026-11-19's verb. Point 1
bears on the security posture, and points 2 to 5 on what the operator of a deployment is told to
do, all on Manuel's list: he chose point 1 on 2026-11-17, and approved this text, points 2 to 5
included, on 2026-11-19, in chat: "ok a la url". Status stays **Accepted**.

## Amendment 2026-11-19: the setup's custody verb

**What surfaced it.** C10's repairs of the agent's directories (debts #87, #166 and #167). The
runbook repaired the setup's 27, the service's 13, the migration's refusals (the Amendment
2026-11-05, item 2.2) and what a purge leaves (the Amendment 2026-11-15, point 6), and took item 6's
route and the Amendment 2026-11-18's, with Windows' commands an administrator ran in PowerShell.
Their second review (`docs/handoff-session-81.md:141-176`) found that the administrator pasted names
another account chose into commands that PowerShell and `cmd` parse, and that the commands changed a
file's owner, DACL or attributes before its other names were known. Read unelevated in Session 82
on Windows 11 build 26200 (`docs/handoff-session-82.md`): a DACL that Windows' commands or .NET
write to a directory is written to each of its children whose DACL is not protected, a planted hard
link's target included, even through a child no administrator can list and for a grant that does
not inherit; Windows' commands and .NET ask for `SYNCHRONIZE`, which only the object's own DACL
grants, to move an object and to delete a directory or a read-only file, so none of them does
these to an object whose DACL admits no administrator without first writing its security, though
they delete a regular file through the parent's grant; and a path an administrator acts on is resolved
again at each command, so an account that can rename a directory on it can put a junction in its
place between a listing and the act. An open through the native API that asks for `DELETE` and
`FILE_READ_ATTRIBUTES` alone, relative to a handle held on the parent and without following a
reparse point, is granted by the parent's `FILE_DELETE_CHILD` and `FILE_LIST_DIRECTORY` on a file,
a read-only file, a hard link, a junction and a directory whose own DACL admits no one; a rename
through that handle into another held directory, never over an existing name, moves the object with
its descriptor, attributes and contents unchanged, a junction as a link; a deletion through it
removes a file or a junction, and fails for a read-only file, which such a handle cannot clear; a
file's names, each with its parent's file ID, are read through a handle that holds
`FILE_READ_ATTRIBUTES` alone; a directory a handle holds without sharing deletion is neither renamed
nor opened for deletion; and a directory beneath which a file is open is not renamed. Manuel decided
on 2026-11-19 that these repairs live in a new verb of `cg-setup`, in Rust, not in the runbook nor
in a helper that PowerShell compiles.

**Amendment.** `<P>`, the data root, the staging directory and the legacy directory are the
Amendment 2026-11-05's; the console executable is `%ProgramFiles%\CyberGuard\cg-agent.exe`;
`%ProgramData%` and `%ProgramFiles%` are the folders Windows reports, which the verb takes on the
system drive that the Windows directory the kernel reports names, refusing (48) known folders other
than that drive's `ProgramData` and `Program Files`, so that no environment variable of the session
moves them. A directory is *closed* when it
is a directory, not a reparse point, owned by SYSTEM or Administrators, with a protected DACL that
holds allow entries for SYSTEM and Administrators and no other entry. A directory is *held* while
the verb has it open without following a reparse point, with `FILE_LIST_DIRECTORY`, so that its
share mode binds, sharing no deletion.

1. **The verb.** `cg-setup custody` reads and changes nothing (*show*); `cg-setup custody
   --mode=<mode>`, `<mode>` one of `in-place`, `aside`, `legacy` and `executable`, reads what that
   mode would act on, changes nothing, and prints its plan (*dry run*); the same with
   `--plan=<plan>`, 32 lowercase hexadecimal digits, acts. Each option is given at most once, an
   empty value counting as not given; any other command line is 40 (the Amendment 2026-11-10,
   item 9, whose verbs gain `custody`). It checks the platform and the elevation as the other
   verbs do (20, 21). The operator types a mode and the plan the verb printed: no name, path or SID
   is an input. No step of the setup's chain runs it. The runbook runs every mode after a restart,
   from the session of an administrator other than any account that owned, or could change, what it
   acts on, as item 2.2's repair asks; the verb cannot check it.
2. **What it trusts.** The inputs' directory is the directory that holds the running
   `cg-setup.exe`. The verb opens it without following a reparse point and holds it while it runs,
   and refuses (48) when it is not a directory, its final path is not the one opened, it is not
   local or not on the NTFS volume of `<P>`, it is not closed, or the verb's own file has another
   name or lies elsewhere, or SYSTEM or Administrators does not own it or its DACL lets another
   account write it or change it. No environment variable decides a path it acts on. `in-place`, `aside` and `legacy` hold
   the per-host instance lock (install_ac_009) for the whole run and refuse (48) when it is held;
   `in-place` and `legacy` refuse (29) an installed agent newer than the verb, as preflight does
   (the Amendment 2026-11-10, item 4). It enables no privilege and does not adjust its token (the
   Amendment 2026-11-09, item 1), and refuses (48) a token in which the backup, restore,
   take-ownership or security privilege is already enabled. It lists no directory but `<P>`, the
   data root, `%ProgramFiles%\CyberGuard` and the inputs' directory, and opens only names a listing
   gave, but for the objects point 3 opens by name, so it does not reach what the staging and the
   legacy directory hold; the data root's `identity` and `logs`, which that token could open for deletion
   through the data root's grant, it leaves by point 3's rule.
   It writes no file;
   what it moves goes into a new directory it creates in the inputs' directory, owned by
   Administrators with the DACL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`, where it stays. Once the
   inputs' directory holds such a directory, the runbook is not to remove it, take it or write its
   security or that of anything in it, which would reach what the verb moved there, and is to run
   a later setup either from it or from a new directory. The runbook is to create the inputs'
   directory new, with its security given at its creation, failing when the name exists, before it copies
   anything into it.
3. **How it opens and acts.** It opens `<P>` and `%ProgramFiles%\CyberGuard` from the system
   drive's root, one name at a time, each relative to the directory above it, and refuses (48) a
   directory above them that is a reparse point; `<P>` or `%ProgramFiles%\CyberGuard` that is
   itself a reparse point it opens as the link, which `aside` alone moves, `<P>` as a link, and
   every other mode refuses (48); it opens the inputs' directory by its
   path, checking its final path (point 2); it opens the service's `Agent\cg-agent.exe` below
   `%ProgramFiles%\CyberGuard`, through `Agent`, without following a reparse point, to read its
   presence and version; and it opens every other object below them only by one name its parent's listing
   gave, relative to its held handle on that parent, each without following a reparse point and
   without backup intent. It lists a directory through its handle, each entry with its file ID,
   name as stored, attributes and reparse tag, and acts on an entry only through a handle whose
   file ID is the one listed. It writes an owner or a DACL only through a handle on the one object,
   which no other object receives, and gives an owner only where SYSTEM or Administrators do not
   own the object: Administrators. It changes a file's owner or DACL only when every name of the
   file, read through its handle as its parent's file ID, lies in `<P>` or the data root while it
   holds them closed, as that read gives them: a name an account with access to the file adds after
   it, or one a file transaction has not committed, it does not see. It
   removes an entry that is not the product's by moving it whole, unopened beyond its handle, into
   its new directory under a number, never over another name, writing nothing of its owner, DACL or
   attributes; it deletes only another name of a product file, a temporary that item 2.2 refuses,
   and the console executable; nothing is recursive. Each open, write, rename and deletion is
   cancelled after 30 seconds, as the Amendment 2026-11-05's are; an open that Windows would make
   wait on another process's lock, and a hold that another process's open for deletion refuses, are
   refused as in use: 48 before any act, 49 after one. It takes an entry of the data root named
   `identity` or `logs`, in any case of their ASCII letters and whatever its kind, for the service's
   unless Administrators can read its owner and it is an account other than SYSTEM and
   Administrators; it never opens such an entry beyond reading its owner, moves it
   except with `<P>` whole (point 7), or deletes it or anything it holds.
4. **What it tells apart.** It compares each entry's name with the product's names for that
   directory and layout, held in one module of `cg-agent` that the migration, the purge and the
   reading of the host's layout also use. A name is the product's when its UTF-16 units equal those
   of a product name or, in a directory whose case-sensitive lookup is off, differ from them only
   in the case of ASCII letters. An entry is the agent's when its name is the product's and its
   kind is the one the layout gives that name there; the staging and the legacy directory are the
   agent's only when they count (the Amendment 2026-11-05, item 4); two entries with one product
   name are *twice*; every other entry is foreign. A data root is of the service's layout when it
   holds none of `cert.pem`, `key.dat` and `identity.json`, and a console installation's
   otherwise. In any data root, `identity` and `logs` that point 3 does not take for the service's,
   and an entry named `agent.toml.setup`, `server-ca.pem.setup`, `setup-attempt.json` or
   `migration.json` whose owner Administrators can read and is an account other than SYSTEM and
   Administrators, are foreign; and a legacy directory beside a console installation's
   data root, which no migration leaves there, is foreign whatever the next sentence reads.
   The
   verb reads item 4's count where Administrators can read a staging or legacy directory's
   security; where they cannot, it takes the directory for the agent's when SYSTEM owns `<P>` with
   a protected DACL that allows SYSTEM and Administrators alone, as item 2.1 leaves it, and for a
   foreign one otherwise.
5. **The plan.** A dry run's plan is the first 128 bits of the SHA-256 of a fixed prefix, which
   names the verb's version and the mode, and the lines it printed before it: for each directory it holds, its file ID, kind, owner, DACL as
   stored and case-sensitive lookup; for each entry it lists, its verdict, kind, link count,
   attributes, file ID and name; for each file of the agent's, its owner, DACL and every name; and
   each act. Run with `--plan=`, the verb takes its holds, reads with the same code and, when the
   plan differs, refuses (48), changing nothing and printing no plan. A mode that must first close
   a directory plans that close alone, binding each directory's file ID, owner and DACL and not what
   it holds; its next dry run plans the rest.
6. **`in-place`.** For the setup's 27 on an installed host or a console installation, the
   service's 13, item 2.2's repairs and what the purge left in `<P>` and the data root while the data
   root is there, a name it left in `<P>` once it removed the data root being `aside`'s once the
   setup is uninstalled; the product
   service absent or stopped, and, when it is absent, a console installation. It refuses (48) when
   `<P>` or the data root is not a directory Administrators can list, and a console installation's
   data root that holds an `identity` or `logs` point 3 takes for the service's, which `aside` moves
   with `<P>`. It closes `<P>`, then the data root, each
   not closed: an owner other than SYSTEM and Administrators is replaced only by the plan that
   printed it, after the administrator checked that it is the account that set up or enrolled the
   agent. Then, with both closed and held, it refuses (48) an entry twice; repairs each file of the
   agent's with another link as the Amendment 2026-11-18, point 4, says; gives each file of the
   agent's that another account owns, with one name, owner Administrators, its DACL unchanged, only
   by the plan that printed that owner, after the administrator checked it as for a directory;
   deletes `agent.toml.hygiene-tmp` that item 2.2 refuses, or moves it when the deletion fails; moves each foreign entry of `<P>` and the
   data root, a staging or legacy directory it does not take for the agent's included, but not
   another name of a file of the agent's; and turns case-sensitive lookup off. It deletes no name of the agent's
   files but their other names and the temporary item 2.2 refuses. What an administrator's token cannot change it prints as not
   repaired, with item 6's route for a console installation.
7. **`aside`.** Item 6's route, and the removal of a `<P>` that holds nothing of the agent's or is a
   link or a file; the product service absent. It refuses (48) a data root of the service's layout,
   whose owner Administrators can read and is SYSTEM or Administrators, that holds an `identity` or
   `logs` point 3 takes for the service's, an `agent.toml.setup`, `server-ca.pem.setup`,
   `setup-attempt.json` or `migration.json` that point 4 does not make foreign, or an `agent.toml` or
   `server-ca.pem` that SYSTEM owns; and a legacy directory it takes for the agent's, which are the purge's (the Amendment 2026-11-15, points 5 and
   9). Where the data root is a console installation's, SYSTEM or Administrators owns `<P>` and the
   data root, and Administrators can list and close them, it closes `<P>` and the data root,
   writing no owner; gives each
   console installation's file that SYSTEM or Administrators owns, every name of which lies in
   `<P>` or the data root, held closed, a protected DACL that allows SYSTEM and Administrators; and prints each
   such file's size and SHA-256, read through one handle, for a file within the Amendment 2026-11-07
   (second), item 3's bound. It then moves `<P>`, whole and unopened beyond
   its handle, as `CyberGuard` into its new directory, a staging directory with it, unopened, its
   `identity\` unchanged. Any other `<P>` it moves whole without closing or reading what it holds.
   A file it cannot so restrict or read, and every file of a `<P>` or a data root it cannot close,
   are kept unread with their own owners and DACLs; a name of a file outside `<P>` stays where it
   is and is printed.
8. **`legacy`.** For a purge the setup ends with 47, the service's line naming the legacy directory
   or a name in it; the product
   service stopped, `<P>` closed and the data root holding `identity` and neither `agent.toml` nor
   `agent.toml.setup`. It moves the legacy directory whole into its new directory; the purge run
   again goes on without it.
9. **`executable`.** After a migration's 0 or 44, the purge that follows a committed migration, or
   item 6's new installation. With `%ProgramFiles%\CyberGuard` a directory that SYSTEM,
   Administrators or TrustedInstaller owns and whose DACL lets no other account write in it or
   change it, it deletes
   `cg-agent.exe` there, a regular file of one link; one that runs is refused (48). It says
   whether the console executable and the service's `Agent\cg-agent.exe` are present.
10. **Output and codes.** Lines go to standard output in ASCII and English, each beginning with its
    verdict or keyword. Every name, path and DACL the verb prints, on either stream, is printed with
    every UTF-16 unit outside `!` to `~`, and `[`, `]` and `\`, written `\u` and four hexadecimal
    digits, a name and a DACL between brackets, so that no character another account chose moves the cursor
    or rewrites a line; an owner is printed as its full SID, an error as its Win32 or NTSTATUS
    number without Windows' message text; the last line, after a dry run's plan, names the backup,
    restore, take-ownership and security privileges as disabled or absent, read from its token. Codes: 0, a
    reading printed or every act of the plan made; 20, 21, 29 and 40 as the other verbs'; 48,
    refused, nothing changed; 49, something changed and the verb stopped, its lines naming what it
    made. A refusal is one line on standard error that names a path and a condition, never a SID.
11. **The release's asset.** `cg-setup.exe` at the release's version is an asset of its own,
    `cg-setup-X.Y.Z-x86_64-pc-windows-msvc.exe`, in `SHA256SUMS` and attested with the agent job's
    assets; before it attests, the job checks its `ProductVersion`, that it has no pre-release flag,
    that its imports name only DLLs every supported Windows ships, and that it is byte-identical to
    the `cg-setup.exe` it built, and so to each one the setup carries. The runbook verifies it as it
    verifies the setup, copies it into the inputs' directory, where it takes that directory's
    security, and runs it from there.
12. **The readings this gives.** Item 2.2's "removes it" is `in-place`'s move; its repairs of a file
    with another link, of an owner and of the temporary are `in-place`'s, its "owner SYSTEM" reading
    owner Administrators where another account owns the object, which item 2.4 or item 2.1 then
    makes SYSTEM. Item 6's "keeps the files aside, removes `<P>`" is `aside`. The service's repair
    lines keep their words (`agent/cg-agent/src/service/migration.rs:79-87`). The Amendment
    2026-11-15, point 6's "until the runbook's repair (C10) removes it" is `in-place` for `<P>` and
    the data root and `legacy` for the legacy directory, and a name left in `identity\` or `logs\`
    keeps its refusal; the `<P>` an ordinary user created first, which its point 8 leaves to the
    service's 13, is `aside`, once the setup is uninstalled.

**Tests.** install_ac_017, the custody verb, against points 1 to 12. In the local gate and
`rust-ci`, enabling no privilege, over temporary roots, with the current user's SID in the places
of the accounts each fixture names, as the migration's tests put it in SYSTEM's: the command line and its 40s; the names, which the migration, the purge,
the layout and the verb take from one module; the escaping; the plan; the primitives on objects
whose own DACL admits the current user nothing, each kept resettable by its owner: a move of each
kind of entry and a deletion of a link with descriptors, targets and contents unchanged, a close that
leaves an unprotected child and a hard-linked canary unchanged, names read through a handle, a held
directory that refuses an open for deletion, and names that end with a dot or a space or hold a
quote, `&`, `%`, a right-to-left mark, a soft hyphen or an unpaired surrogate acted on exactly, and
printed escaped, as a DACL whose conditional entry holds a control character is; each
mode's acts and refusals, nothing changed on a refusal, a stale plan refused, a failure injected
after each act; and a static reading of the verb's source. In `package-ci`'s `host` job, under
`cg-setup`'s `host-tests` feature, as the runner's Administrator, with a standard local account the
test creates and removes on every exit path, against the runner's `%ProgramData%` and
`%ProgramFiles%`: that account's planted `<P>`, preflight's 27, `aside`, then preflight past 27; a
console installation's fixture with that account's entries, `in-place` and then the migration's
checks; `aside` with the hashes of the fixture; a plan refused after that account changed what it
controls; another process holding `<P>` for deletion; the verb run from a directory that account can
change; `legacy` on a purge's leftover; `executable` running and stopped; the token's privileges.
This test runs in `package-ci` because it runs the real `cg-setup` against the host (the Amendment
2026-11-09), and creates an account as the MSI's install test does (the Amendment 2026-11-12,
*Tests*); CLAUDE.md's *Local pre-commit gate* names it beside that test when it lands, which
Manuel's approval of this amendment covers. In
its `bundle` job: a first installation refused with 27, the release build's `cg-setup.exe` run from
the inputs' directory with `aside`, then the setup's 0. Each `package-ci` test is seen red first on
a probe pull request, as the Amendment 2026-11-09 provides. The release's dry run checks point 11.

**Effect.** The Amendment 2026-11-10, item 9's verbs gain `custody`; the Amendment 2026-11-09,
item 7's codes gain 48 and 49, `cg-setup`'s alone, which the setup never exits with; item 1's "it
enables no privilege and does not adjust its token" stands. The Amendment 2026-11-05, items 2.2 and
6, the Amendment 2026-11-15, points 6 and 8, and the Amendment 2026-11-18, point 4, read as point 12
says. The Amendment 2026-11-14, point 1's four attested assets of the agent job are five, its point
2's checks gain point 11's, and its point 5's six payload assets, and its point 6's test's, are
seven, `cg-setup.exe` being an asset of its own; the Amendment 2026-11-17, point 2's "the agent
job's four assets" reads five; SPEC-023 §Operational §12 reads with it, by scope. The service's name comparison
moves into the shared module, its behaviour unchanged. The Amendment 2026-11-10's *Effect*, "item
9's command line is Burn's, not the operator's", holds for the chain's verbs; `custody` is the
operator's, and §Data contracts §3's operator inputs gain it. §Acceptance criteria reads with
install_ac_017: `cg-setup custody` repairs as points 1 to 12 say, its tests above passing in
`rust-ci` and `package-ci`. No ADR changes, and no privilege,
environment variable, setting or crate is added: `cg-setup` takes `sha2` at `cg-agent`'s
requirement, already in its executable, and features of the workspace's Windows binding. What the
verb moves stays in the inputs' directory, the old key's copies among them, until an
administrator's later route removes it, which this amendment does not give; it prints the SIDs it
reads for the administrator's comparison and writes them nowhere. The threat model is amended with
it, once the runbook gives the verb (its Amendment 2026-11-18). The verb, its codes, the release's
asset, the moves that keep what they move and the readings of items 2.2 and 6 are on Manuel's
list. He chose on 2026-11-19, each in the recommended option, in chat: the repairs in a verb of
`cg-setup`; its delivery as the release's asset of its own; no privilege; the restriction, hashes
and move of item 6's files, the legacy directory's move after a purge, the staging directory moved
with `<P>`, what the verb moves kept in the inputs' directory with no removal given, and the
"owner SYSTEM" of item 2.2's repairs read as Administrators; and the verb's name, modes, plan,
codes and the shape of this amendment. He approved this text on 2026-11-19, in chat: "ok a la url",
which covers the custody host test's venue and CLAUDE.md's naming of it. Status stays
**Accepted**.

## Amendment 2026-11-19 (second): the custody verb's readings of four states

**What surfaced it.** Debt #169. Session 83 read the Amendment 2026-11-19's points 2 to 7 with a
fresh context, the fixed prompt for a text (`docs/handoff-session-83.md`, *The reviews*), and found
four points where the amendment's statements clash with each other or with the states they
classify:

- **A1.** Point 4 takes a staging or legacy directory whose security Administrators cannot read
  for the agent's when SYSTEM owns `<P>` with item 2.1's DACL. No staging directory of the
  product's is such: item 2.5 creates it with a DACL that gives Administrators full access
  (`agent/cg-agent/src/service/migration.rs:1397`, `agent/cg-agent/src/service/log_file.rs:31`).
  On a console installation, whose `<P>` an ordinary user can write (the Amendment 2026-11-05,
  *What surfaced it*), that user's `agent.migrating`, closed to Administrators, makes the setup
  read a migration in progress (28) and the migration refuse it with item 2.2's repair once item
  2.1 has closed `<P>`; from then on point 4 takes it for the agent's, and `in-place`, which is
  item 2.2's repair (point 12), leaves it.
- **A2.** Point 6 gives `in-place` the setup's 27 on a console installation. The setup's 27 on a
  console installation that `docs/operations/install.md:7` names is that of one whose agent never
  enrolled: its data root holds no identity file, so point 4 reads it as the service's layout, and
  with the product service absent `in-place` takes only a console installation. Read as a condition,
  point 7's first sentence gives `aside` item 6's route and a `<P>` that holds nothing of the
  agent's, neither of which it is, so that no mode takes it; and point 7 would refuse it once an
  ordinary user, who can write its data root, plants there an `identity`, a `logs` or a
  `setup-attempt.json` whose owner Administrators cannot read.
- **A3.** In a data root of the service's layout, an `identity` or `logs` whose owner
  Administrators cannot read is the service's (point 3): `in-place` leaves it, `aside` refuses the
  data root (point 7), and the purge, which cannot open it or finds it owned by another account,
  leaves it and ends with the service's 15, which `cg-setup` reads as 47 (the Amendment
  2026-11-15, points 3, 5 and 6). An ordinary user who could write the data root before `in-place`
  closed it, as on the setup's 27, plants one, and no route removes it.
- **A4.** Point 5 prints each listed entry's link count, which a directory's listing does not give
  and only an open of the entry reads, while point 3 opens an entry it takes for the service's no
  further than to read its owner, which for the service's `identity\` Administrators cannot do.

The first three share a cause: the amendment takes an entry whose owner Administrators cannot read
for the product's, and an ordinary user who could write the directory can plant one. Of what the
product writes in `<P>` and a data root of the service's layout, only `identity\` and its files, the
legacy directory and its identity files after item 5, and a staging directory's `identity\` and its
files are closed to Administrators; and a file of the configuration's names that SYSTEM owns with a
protected DACL is one the service wrote or adopted, one that an administrator or another process
running as SYSTEM made so, or one another account moved or linked in, which an ordinary user can
neither create nor give that owner and DACL. Session 83's fifth point, the owner of the copy of
`cg-setup.exe` on a host whose policy makes an administrator's account the owner of what it creates,
is the runbook's, which is to create the copy owned by Administrators as it creates the inputs'
directory.

**Amendment.** Points are the Amendment 2026-11-19's, items the Amendment 2026-11-05's, and §1 to §4
are this amendment's numbered paragraphs below. Below, a *console installation* is point 4's, a data
root that holds `cert.pem`, `key.dat` or `identity.json`, as §1's third reading reads them; a
*console installation whose agent never enrolled* is the console runbook's data root before any
enrollment wrote an identity file (`docs/operations/install.md:7`), which holds none of them and so
is no console installation in that sense: point 4 reads it as of the service's layout. An entry's
owner and DACL are read through an open, by a name its parent's listing gave and through a handle
whose file ID is the one listed, that asks for `READ_CONTROL` and `FILE_READ_ATTRIBUTES` alone:
Administrators *cannot read* them when Windows denies that open for its access, and the open is in
use, 48 before any act and 49 after one (point 3), when an oplock or the 30 seconds end it or the
entry is pending deletion. An entry *owned so* by an account is a regular file, not a reparse point,
whose owner Administrators can read and is that account; a file of the agent's that is owned so by
SYSTEM or Administrators and has another link is repaired as point 6 and the Amendment 2026-11-18,
point 4, repair one, its names that are not the product's deleted where they lie in `<P>` or the
data root, and is not repaired where one lies elsewhere; an `agent.toml.hygiene-tmp` that item 2.2
refuses is §1's sixth reading's instead.

1. **What the verb takes for the product's (A1 to A3).** Points 3 and 4 read as below, each
   reading taking only what the ones before it give, in this order, so that no verdict depends on
   one that depends on it:
   - A *SYSTEM mark* is an entry of the data root, its name compared as point 4 compares names,
     named `agent.toml`, of any kind and link count, whose owner Administrators can read and is
     SYSTEM, or `agent.toml.setup` or `agent.toml.hygiene-tmp` owned so by SYSTEM, each with a DACL
     that is protected, as stored, as the service writes and adopts each (the Amendment 2026-11-04,
     items 3 and 6, and the Amendment 2026-11-09, item 6, step 5). A configuration the console agent
     rewrote as LocalSystem has the DACL it inherited and is none, and so is one an administrator's
     tool replaced, giving it another owner, or made inherit.
   - An entry of the data root named `logs`, in any case of its ASCII letters, is the service's
     only when it is a directory, not a reparse point, whose owner Administrators can read and is
     SYSTEM or Administrators and whose DACL allows no account but SYSTEM and Administrators, as the
     service's file log requires of it, the service's `logs\` giving Administrators read access
     (`agent/cg-agent/src/service/log_file.rs:33`); any other is foreign.
   - In a data root that holds a SYSTEM mark and a `logs` owned by SYSTEM that the previous reading
     takes for the service's, an entry named `cert.pem`, `key.dat` or `identity.json` that is not
     owned so by SYSTEM with one link is foreign and does not make the data root a console
     installation's. The service, as SYSTEM, creates `logs\` when it opens its file log, before it
     reports `RUNNING` and so before its identity step (the second Amendment 2026-11-01, item 1, and
     the Amendment 2026-11-04, item 3), and no console installation holds such a `logs\`; a console
     installation the migration restricted holds its identity files owned so by SYSTEM, each with
     one link (item 2.4), and one item 2.4 left part-restricted, its `agent.toml` restricted first,
     holds no such `logs\`, so this reading leaves either one a console installation's. So an
     ordinary user who could write the data root of a pending or enrolled host, whose data root an
     administrator opened, does not turn it into a console installation by planting such a name, a
     hard link included: `in-place` moves it, or, where it is another name of a file of the agent's,
     deletes it as that file's other name. A regular file with one link that SYSTEM owns, which
     another account moved in, does, as §2's residual says. The layout of point 4 is then read.
   - Point 4's last sentence reads: the verb reads item 4's count where Administrators can read a
     staging or legacy directory's security. Where they cannot, a staging directory is foreign,
     since item 2.5 creates every staging directory of the product's with a DACL that gives
     Administrators full access; and a legacy directory, whose DACL item 5 restricts to SYSTEM
     alone (`agent/cg-agent/src/service/migration.rs:1712-1721`,
     `agent/cg-agent/src/identity.rs:483`), is the agent's when `<P>` is closed and the data root
     holds a `migration.json` owned so by SYSTEM, as the committed migration's record is (item 3)
     until the purge, which removes the legacy directory before it, removes it; it is foreign
     otherwise. Point 4's "a legacy directory beside a console installation's data root … is
     foreign" stands. `in-place` reads this once it has closed `<P>` (point 5), so on a migrated
     host whose `<P>` an administrator opened, an ordinary user's `agent.legacy`, closed to
     Administrators, is taken for the agent's and kept in `<P>`, which the verb cannot tell from
     the legacy directory a migration with `keep` leaves; the purge leaves it (15), and `legacy`
     then moves it.
   - An entry of the data root named `identity`, in any case of its ASCII letters, is the
     service's only when it is a directory, not a reparse point, whose owner is SYSTEM or
     Administrators or Administrators cannot read it, and the data root holds a SYSTEM mark or
     `<P>` a legacy directory the previous reading takes for the agent's; any other is foreign.
     The service's `identity\` is unusable by the product's routes without them: a start without
     `agent.toml` is code 2 (the Amendment 2026-11-04, item 3), the adoption refuses a data root
     that holds `identity` (the Amendment 2026-11-09, item 6, step 3), and the purge removes the
     configuration first and the legacy directory before `identity\` (the Amendment 2026-11-15,
     point 6).
   - An entry of the data root named `agent.toml.setup`, `server-ca.pem.setup`,
     `setup-attempt.json`, `migration.json`, `agent.toml.hygiene-tmp` or
     `migration.json.rewrite-tmp` is foreign unless it is owned so by SYSTEM or by Administrators,
     as the setup and the service write each (the Amendment 2026-11-09, item 3, the Amendment
     2026-11-10, item 5, item 3, and the Amendment 2026-11-04, item 6). Item 2.2 refuses an
     `agent.toml.hygiene-tmp` for its kind, its links or its owner; this reading makes one it
     refuses for its kind or its owner foreign, and point 3's "deletes … a temporary that item 2.2
     refuses" and point 6's "deletes `agent.toml.hygiene-tmp` that item 2.2 refuses" read, for a
     foreign one, as a move, with its owner and DACL; one it refuses for its links alone keeps point
     6's reading, its own name deleted, or moved when the deletion fails, whatever its other names;
     it holds at most a consumed token (item 2.2). Point 7's refusal of an `agent.toml.setup`,
     `server-ca.pem.setup`, `setup-attempt.json` or `migration.json` "that point 4 does not make
     foreign" is of one this reading does not make foreign.
   - Point 3's rule that it never opens an entry beyond reading its owner, moves it but with `<P>`
     whole, or deletes it holds for an `identity` or `logs` it takes for the service's, and
     point 2's "it leaves by point 3's rule" reads so.

   `in-place` moves each entry these readings make foreign as it moves any foreign entry of `<P>`
   or the data root, whole and unopened beyond its handle (point 6), and `aside` moves `<P>` with
   them (point 7); the planted `agent.migrating` of A1 is such an entry.
2. **A console installation whose agent never enrolled (A2).** Point 6's first sentence reads "For
   the setup's 27 on an installed host, …", without "or a console installation", and its "a console
   installation", where the product service is absent, is point 4's. The first sentences of points 6
   and 7 name the routes the runbook runs `in-place` and `aside` for, and point 7's gains "and the
   setup's 27 on a console installation whose agent never enrolled, or its 28 where an ordinary user
   created `agent.migrating` in that `<P>`"; those routes are no condition the verb reads, while the
   conditions on the product service those sentences state stand; `in-place`'s "when it is absent, a
   console installation" reads "when it is absent, a console installation, or a data root of the
   service's layout that holds a SYSTEM mark", which a host uninstalled without the purge keeps (the
   Amendment 2026-11-15, point 9), so that its directories an administrator opened are repaired
   before the setup is run again; and the runbook also runs `in-place` where an ordinary user
   planted a console installation's name beside a service's `identity`, which the setup reads as 28
   and the service as 5 or 13 (§1): with the product service absent, `aside` acts on any `<P>` its
   refusals leave, as its "Any other `<P>` it moves whole" says, an ordinary user's pre-created
   `<P>`, which point 12 gives it, included. Point 7's refusals, of a data root of the service's
   layout and of a legacy directory, hold only where SYSTEM or Administrators owns `<P>`, as every
   route of the product's that leaves the service's data there leaves it: a `<P>` an ordinary user
   created first, in which the console runbook made its data root, is moved whole whatever that data
   root holds, so that its owner cannot hold `aside` with the administrator's own files renamed.
   Point 7's refusal of "an `agent.toml` or `server-ca.pem` that SYSTEM owns" reads: an
   `agent.toml`, `agent.toml.setup`, `server-ca.pem` or `server-ca.pem.setup` that passes
   `agent.toml`'s policy (the Amendment 2026-11-04, item 3), as the service's adoption and migration
   leave each (the Amendment 2026-11-09, item 6, step 5, and item 2.5). In a console installation
   whose agent never enrolled, the `agent.toml` and `server-ca.pem` an administrator put there fail
   that policy and are no SYSTEM mark, and an entry an ordinary user creates there, but for a hard
   link, is that user's: foreign by §1 or by point 4, or, named `agent.toml` or `server-ca.pem`
   where that name is free, the agent's by point 4 and failing that policy, refusing nothing; or,
   named `cert.pem`, `key.dat` or `identity.json`, it makes the data root a console installation's,
   whose `<P>` point 7 moves too, after closing it and restricting and hashing its files where
   SYSTEM or Administrators own them, which reads the token the configuration may hold into the
   verb's memory. `aside` then moves `<P>` whole; where it neither closes nor restricts it, each
   file keeps its owner and DACL and each directory the entries that let ordinary users create and
   read in it, which those users reach by path in the inputs' directory. The verb cannot tell from
   the product's an object SYSTEM or Administrators owns that another account moved into `<P>` or
   the data root, which it can do from wherever on the volume it may delete that object, or linked
   there, or that an administrator made there, nor a configuration an administrator gave owner
   SYSTEM and a protected DACL; this is the amendment's residual. In a `<P>` that SYSTEM or
   Administrators owns: a file owned so by such an account, named `agent.toml.setup`,
   `server-ca.pem.setup`, `setup-attempt.json` or `migration.json`, a directory it owns named `logs`
   whose DACL §1's second reading admits, or a directory SYSTEM owns, named `agent.legacy` in `<P>`,
   that item 4 counts, refuses `aside`, and a console installation whose agent never enrolled then
   has no route; a regular file with one link that SYSTEM owns, named `cert.pem`, `key.dat` or
   `identity.json` in the data root of a pending or enrolled host whose data root an administrator
   opened, makes that data root a console installation's, which `in-place` refuses (point 6) and
   which takes item 6's route, enrolling anew; and a SYSTEM mark beside a directory SYSTEM owns
   named `logs`, in a console installation's data root, makes that installation's identity files
   foreign, which `in-place` moves, and the migration can no longer run. The threat model's
   Amendment 2026-11-18, on its branch, accepts a directory moved in, and is revised to name these
   (*Effect*). The token the configuration may hold, which every account that could read that file
   could read (`docs/operations/install.md:7`), stays readable to them by the file's path or file
   ID; it is single-use and valid for 15 minutes from its issue (`docs/operations/install.md:303`,
   `:363`); the host is set up with a new one, and one issued less than 15 minutes before stays
   valid on the server until it expires or is used. A data root the purge left at its `identity\`
   step, whose `server-ca.pem` and `logs\` are the service's, is refused by `aside` and is
   `in-place`'s (§3).
3. **The purge's leftover (A3).** By §1, an `identity` in a data root without a SYSTEM mark, in a
   `<P>` without a legacy directory the verb takes for the agent's, is foreign: the state the purge
   leaves when it ends, at its `identity\` step or abnormally, after removing the configuration and
   the legacy directory (the Amendment 2026-11-15, point 6). The purge that ends at its legacy step,
   after which `legacy` moves the legacy directory (point 8), leaves it too, and the purge run
   again, as point 8 says, then removes that `identity\`; no other route of the product's leaves it
   beside a service's `identity\`; an administrator's tool that replaces the configuration, giving
   it another owner, or makes its DACL inherit, which the service then refuses (code 2), does, and
   there too `in-place` takes the enrolled `identity\` for foreign: its plan, which prints it so, is
   the administrator's only guard, and the runbook stops there and purges. With the product service
   stopped, as `in-place` requires, `in-place` moves such an `identity`, and the purge run again
   goes on past it. The verb does not tell an `identity` an ordinary user planted from the service's
   own `identity\` that a purge has not yet removed, and moves either; the service's, its contents
   unread and its DACL, which admits SYSTEM alone, unchanged, then stays in the inputs' directory
   with what the verb keeps (point 2), the private key's machine-sealed copy in it, where the purge
   would have removed it, and its certificate stays valid on its server until it expires or an
   operator deletes its row (R5). A directory with a file open beneath it is not moved (the
   Amendment 2026-11-19, *What surfaced it*). The runbook runs `in-place` on that state only after
   the purge, run again, has ended with that `identity` left, which its entry 1002 names; a purge
   that then exits 0 has removed what was left under `<P>`, not what `in-place` moved, and the
   Amendment 2026-11-15, point 8's "The purge removes the local identity" reads so. A data root that
   holds a SYSTEM mark and no `identity` the service wrote, such as a pending host's whose data root
   an administrator opened, keeps an `identity` an ordinary user planted there closed to
   Administrators as the service's, and the setup, once `in-place` has closed the data root, reads
   the host as enrolled: its route is `in-place`, which closes the data root, then the purge, which
   removes the configuration and ends with that `identity` left, `in-place` again, the purge again,
   and the setup with a new token. In a console installation's data root that holds a SYSTEM mark,
   as one item 2.4 restricted does, such an `identity` stays the service's, and `in-place` refuses
   it (point 6), the host taking item 6's route, as before this amendment. Point 12's "a name left
   in `identity\` or `logs\` keeps its refusal" holds where §1 takes the directory for the
   service's.
4. **The link count (A4).** Point 5's link count of an `identity` §1 takes for the service's, whose
   owner Administrators cannot read, is printed as not read: the verb opens it no further than to
   read its owner (point 3), and that open is denied. Every other entry's link count, and a file's
   names, are read as the Amendment 2026-11-19 reads them, through a handle that holds
   `FILE_READ_ATTRIBUTES`, which the parent's `FILE_LIST_DIRECTORY` grants. The verb's only act on
   such an `identity` is a move of `<P>` whole, which its link count does not bear on.

**Alternatives.** Claude Code discarded, for each point:

- A1: `in-place` refusing (48) a staging directory Administrators cannot read, the console
  installation then taking item 6's route: it enrolls a host anew over a name an ordinary user
  created, where no staging directory of the product's can be in that state.
- A1 to A3, as one: taking an `identity` for the service's only beside an `agent.toml` that passes
  `agent.toml`'s policy with one link. A hard link an ordinary user may make to that file, or an
  administrator's grant on it, would then make the verb move an enrolled host's `identity\`. The
  SYSTEM mark cannot be lost so, but by an administrator's tool that replaces the file or makes its
  DACL inherit, or by an account an administrator let delete in the data root, which could move
  `identity\` itself; and one that an object moved or linked in forges is §2's residual.
- A2: `in-place` taking a console installation whose agent never enrolled, the product service
  absent, closing its directories and giving its files owner Administrators, the setup then
  replacing the configuration: it keeps in place a configuration whose token every account could
  read, which the service's custody refuses (owner other than SYSTEM, code 2) and the setup
  replaces anyway. Restricting its files before every such move was discarded too: it reads into
  the verb's memory a token the host does not use again, and the accounts that could read the
  file before the move are those that can read it after.
- A3: `aside` taking a data root of the service's layout that holds such an `identity`, once the
  setup is uninstalled: it needs a default uninstallation first, and keeps in the inputs'
  directory everything the purge would remove, `server-ca.pem`, `logs\` and `migration.json`, with
  the enrolling account's SID, among it. Reading such an entry as foreign wherever the data root
  was not closed when the verb found it was discarded too: it would move the identity of an
  enrolled host whose data root an administrator had opened.
- A4: an open of an `identity` or `logs` taken for the service's for `FILE_READ_ATTRIBUTES` alone,
  to read its link count: it opens the service's `identity\` beyond what point 3 admits, for a
  number that binds nothing the verb does to it.

**Tests.** install_ac_017 gains, over temporary roots in the local gate and `rust-ci`, as the
Amendment 2026-11-19's *Tests* puts them, the current user standing for SYSTEM and Administrators,
and an entry whose owner Administrators cannot read standing as one whose DACL holds an `OWNER
RIGHTS` entry that grants nothing, so that its owner, the current user, cannot read its owner or
DACL, removed through its parent's grant; an `agent.toml` with an unprotected DACL standing as no
SYSTEM mark: a staging directory so closed in a `<P>` closed as item 2.1 leaves it, beside a console
installation, read as foreign and moved by `in-place`; a legacy directory so closed, in a closed
`<P>` beside a data root of the service's layout, taken for the agent's beside a `migration.json`
the current user owns and foreign without it; an `identity` and a `logs` planted so closed, and as
files, and the six names of §1's sixth reading so closed, each read as foreign and moved by
`in-place` in a data root without a SYSTEM mark, and the `identity` left beside one, and taken for
foreign beside an `agent.toml` with an unprotected DACL; a console installation whose agent never
enrolled with those entries planted in its data root, moved whole by `aside`, and the same data root
refused (48) once its `agent.toml` passes `agent.toml`'s policy; a `cert.pem` planted, as a file
whose owner Administrators cannot read and as a hard link, in a data root that holds a SYSTEM mark
and a `logs` of SYSTEM's stand-in, with and without an `identity`, read as foreign and moved by
`in-place`, and the same beside no `logs`, where the data root reads as a console installation's; an
`agent.toml` with two links staying a SYSTEM mark; a `migration.json` and an `agent.toml.setup`
given a second name staying the agent's, that name deleted where it lies in the data root; a
`cert.pem` that is another name of the service's `server-ca.pem`, deleted as that name; an
`agent.toml.hygiene-tmp` with a second name elsewhere, its own name deleted; a `logs` whose DACL
admits another account read as foreign; a data root of the service's layout with a SYSTEM mark, the
product service absent, its directories closed by `in-place`; an `identity` closed to Administrators
beside a legacy directory taken for the agent's and no SYSTEM mark left; a legacy directory closed
to Administrators beside a `migration.json` owned so by the stand-in, in a `<P>` that is not closed,
read as foreign; and a plan that prints as not read the link count of an `identity` so closed. In
`package-ci`'s `host` job, beside the Amendment 2026-11-19's fixtures, with the test's standard
account as the ordinary user: a console installation whose agent never enrolled, its `agent.toml`
and `server-ca.pem` the runner's Administrator's, with an `identity`, a `logs` and a
`setup-attempt.json` that account planted closed to Administrators, preflight's 27, `aside`, then
preflight past 27.

**Effect.** The Amendment 2026-11-19's points 2 to 7 and 12 read as §1 to §4 say; its points 1 and 8
to 11, its codes and its *Tests* stand, install_ac_017 gaining the tests above. No ADR changes, and
no privilege, environment variable, setting, crate or exit code is added; the verb opens no kind of
entry its points did not. Its moves gain the entries §1 makes foreign, among them a service's
`identity\` that a purge has not removed (§3) and a refused temporary, which join what the verb
keeps in the inputs' directory, the private key's machine-sealed copy among them; the Amendment
2026-11-15, point 8, reads as §3 says. The threat model's Amendment 2026-11-18, approved and waiting
on its branch until the runbook gives the verb, is revised to §1 to §3 before it lands, for Manuel's
approval:

- R17's corrected entry, whose "never the service's `identity\` or what it holds" gains §3's
  exception;
- the threat model's own §1, *Elevation of Privilege*'s *the custody verb*, which states point 3's
  rule unamended and that the verb "deletes only … a refused temporary", which §1 makes a move for a
  foreign one, and which gains a configuration an administrator's tool replaced or made inherit,
  which makes `in-place` take an enrolled `identity\` for foreign (§3);
- the threat model's own §1, *Information Disclosure*'s *what the custody verb keeps*, which gains a
  service's `identity\` that `in-place` moves, the token file of a console installation whose agent
  never enrolled, which `aside` moves, and a refused temporary that `in-place` moves;
- the accepted threat *A directory moved in by another account*, whose "One that holds `identity` …
  keeps `aside` refused" holds of an `identity` §1 takes for the service's, and which gains §2's
  residual: a file, a directory or a hard link of SYSTEM's or Administrators' moved or linked into
  `<P>` or the data root, or made there by an administrator, and its three effects;
- *What the runbook does not repair*, whose planted staging directory is now foreign and moved;
  whose planted `identity` and `logs` in a console installation's data root are foreign and moved
  unless §1's fifth and second readings take them for the service's; whose `agent.legacy` beside a
  data root of the service's layout with no `identity\` is the agent's when item 4 counts it, or
  when Administrators cannot read it, `<P>` is closed and a `migration.json` owned so by SYSTEM is
  beside it, and is foreign and moved otherwise; whose name left in `identity\` or `logs\` after a
  purge reads as §3 says; and which gains the planted `agent.legacy` of §1 and a pending host's
  `identity` planted closed to Administrators, whose route is §3's.

The runbooks' statements that the purge removes the local identity (`docs/operations/install.md`,
`docs/operations/data-protection.md`) are revised with the runbook that gives the verb. Debt #169 is
settled by this text and closes when it lands. The verb, its moves and its readings of items 2.2 and
6, which this text changes, are on Manuel's list (the Amendment 2026-11-19's *Effect*). Claude Code
proposed this text on 2026-11-19, on Manuel's choice of that day that an amendment settle A1 to A4,
drafted on an owner-review branch ("digo que si"). Manuel approved it, at `0610039`, on 2026-11-20,
in chat: "doy mi ok y acepto recomendaciones", which takes each point's proposal over its
alternative, the two readings beyond A1 to A4 (`in-place` for a host uninstalled without the purge,
and the console's names beside a SYSTEM mark) and the residuals §2 and §3 disclose; the threat
model's revision waits for his approval with the runbook. Status stays **Accepted**.

## Amendment 2026-11-20: the console installation is a development layout

**What surfaced it.** Manuel stated on 2026-11-20, in chat, what the product is for: an MVP that
works on client companies' computers as soon as it is installed, tested on machines that simulate
them, installed with `setup.exe` as a client installs it, then sold; no client will ever have a
console installation (the agent set up by hand with the runbook that C10's first commit replaced
with the setup), which exists only on development machines, and those can be formatted; and a
client's updates come through the setup's upgrade (`docs/operations/upgrade.md`), with no automatic
update (§Operational §4). Session 85 read, read-only, what exists only for that installation: the
Amendment 2026-11-05's migration and its residuals, the Amendment 2026-11-18 but for its point 4, which the custody verb applies, and its point 5, which
reads the server, C10's fourth commit (the
migration's runbook, never landed), and the custody verb's mode `executable` serve it alone. The same reading found that its names still reach a host the setup installed: the setup
reads a migration in progress and a console layout before it reads the directories' security
(`agent/cg-agent/src/service/layout.rs:150-158`), so a `%ProgramData%\CyberGuard` an ordinary user
created first, holding a directory `agent.migrating` or a
`cert.pem` in `agent\`, is the setup's 28, not its 27;
and the line of that 28 tells an elevated operator to take the migration route with
`CG_MIGRATE_LEGACY` and `CG_TRUST_ANCHORS` (`agent/cg-setup/src/wizard.rs:75-83`), which on a
`%ProgramData%\CyberGuard` an administrator had opened starts the migration's code as SYSTEM over
planted names, closing the directories before it refuses them.

**Amendment.** A *console installation* is the Amendment 2026-11-05's console layout, a data root
that holds `cert.pem`, `key.dat` or `identity.json` directly; the *staging directory*
`agent.migrating` and the *legacy directory* `agent.legacy` are that amendment's too.

1. **A development layout.** No release of the setup writes a console installation, a staging
   directory or a legacy directory. The product supports the agent the setup installs, and nothing
   else: a console installation exists only on a development host, which is formatted, not migrated,
   before the product is installed on it, and the agent run by hand on an endpoint, the installed
   binary's console mode included, is outside support. On an endpoint the setup installed, those
   names are another account's or an administrator's, never the product's. §Scope's "explicit
   handling of legacy manual installations" reads: their refusal (point 3). §Operational §2's two
   paragraphs on an existing manual installation, from "For an existing manual installation" to
   "never stolen.", are superseded by points 2 and 3: no route migrates it once point 2's code lands. No release carries the setup while the release-tag freeze holds (`docs/security/release-protection.md`), so no client's endpoint has that route; point 2's code lands before the freeze is lifted (the roadmap's *The remaining order to sale*, step 1). Their requirement to disclose that copies
   of the key already made cannot be recalled stays for every installation, with its remedy when a
   compromise is suspected: the purge, then a new installation with a new token (an enrolled host's
   setup refusing a bootstrap, 30), the old agent's certificate staying valid on its server until it
   expires or an operator deletes its row (the Amendment 2026-11-15, point 8, and the Amendment
   2026-11-18, point 5; the threat model's R5), until F4's revocation. install_ac_013 reads: "The
   setup refuses a console layout and a migration in progress (28), and a legacy directory beside a
   data root with no `identity\` (27), before any change; the service's start without arguments
   refuses a staging or legacy directory that counts (code 5) before any change, and the purge a console layout and a migration in
   progress (28; 14); the setup's migration variables and the service's migration argument are
   refused (Amendment 2026-11-20, point 2)." §Risks' "An ordinary user who previously copied a legacy
   DPAPI blob may already have the key" has no subject on an endpoint.
2. **No migration starts or continues.**
   - `cg-setup preflight` refuses a non-empty `--migrate-legacy=` or `--trust-anchors=`, that is a
     non-empty `CG_MIGRATE_LEGACY` or `CG_TRUST_ANCHORS`, with 28 once the platform, the elevation and
     the host's state are read, on every state but an untrusted one, which stays 27 (the Amendment
     2026-11-10, item 2), before it reads any other input or changes anything and before the conflicting
     service (26) and the downgrade (29); the Amendment 2026-11-10, item 2's 24 for a
     migration request whose form is not the service's is 28 too. `cg-setup configure` no longer
     takes a non-empty value of either: such a command line is 40, as any other the verb does not
     admit (the Amendment 2026-11-10, item 9), before it changes anything; in the chain, preflight has
     refused it first. The bundle keeps the two variables,
     empty by default, and the verbs keep their options' names (the Amendment 2026-11-10, item 9), so that
     the chain's command lines do not change; neither variable is an operator input any longer
     (§Data contracts §3; the Amendment 2026-11-09, item 2).
   - The service refuses the start argument `--migrate-legacy=` with code 2 before any change, as the
     Amendment 2026-11-05, item 1, refuses a start argument it does not admit; a
     `--trust-anchor-sha256=` without the adoption's argument stays code 2; the adoption's and the
     purge's start arguments are unchanged.
   - A start of the service without arguments refuses a staging or legacy directory that counts (the
     Amendment 2026-11-05, item 4) with code 5 before any change, its line naming the layout: it
     completes, reverses or continues no migration, and deletes no old copy. The purge's start and the
     adoption's keep their own readings: the purge's 14 for a migration in progress or a console
     layout and its legacy step (the Amendment 2026-11-15, points 4 and 6), and the adoption's code 2
     on a console layout or a migration in progress, any staging directory or a legacy directory with
     no data root, whether it counts or not (the Amendment 2026-11-09, item 6.1), and its refusal of a
     legacy directory that counts beside a data root (by the Amendment 2026-11-05, item 4). Such a directory is owned by SYSTEM
     under `agent.toml`'s policy; on an endpoint only an administrator, SYSTEM, or an object SYSTEM
     owns that another account moved into `<P>` (the Amendment 2026-11-19 (second), §2's residual)
     makes one.

   The migration's route (the Amendment 2026-11-05, items 2.2 to 2.6, 3, 5 and 7, the part of its
   item 4 that completes, reverses or continues a migration, a committed one's old copies included, and its item 6's route, which keeps the files aside,
   removes `<P>` and installs anew), its residuals (the Amendment 2026-11-07 (second), items 1, 2, 3
   and 5) and the Amendment 2026-11-18's points 1 to 3, with its *Tests*' assertions of the routes of those
   points, of the migration's repair lines and of `upgrade.md`'s route to the migration, are superseded
   as contract; its *Tests*' assertion that each block repairing the agent's directories is a `cg-setup
   custody` command stands; that amendment's
   point 5, that no command of the server removes the old agent, stands. Their code stays in the product, unreachable from the setup and from the service's
   start, with the tests that call it directly. The purge's legacy step (the Amendment 2026-11-15,
   point 6) stays: it removes, by the purge's rules, the product's names from a legacy directory
   that counts, which only the objects above make on an endpoint. A development host whose migration
   was interrupted is formatted, as any console installation is.
3. **The readings that stay.** The setup's table (the Amendment 2026-11-09, item 3; the Amendment
   2026-11-10, item 2) keeps reading a migration in progress and a console layout before the
   directories' security and refusing them with 28, and keeps refusing a legacy directory beside a
   data root with no `identity\` with 27; a legacy directory beside `identity\` stays an enrolled
   host's, whose service then refuses it when it counts (point 2). The service's start without arguments keeps the
   Amendment 2026-11-05, item 6's reading: it never migrates, and each refusal it makes on a console
   layout adds a reason that names the layout; that reason no longer says "migrate them before
   removing anything", and says instead that the product neither adopts nor migrates a console
   installation. The purge keeps its 28 and its 14 for a migration in progress or a console
   layout (the Amendment 2026-11-15, points 3 and 4). They detect names another account made. The
   code 28 reads: what the product does not support, a layout no release of the setup writes (a
   console installation on a development host, or its names another account made on an endpoint)
   or a migration asked for; the host unchanged. No refusal line offers the migration or tells the
   operator to set its variables or arguments, the purge's line for a migration in progress
   included: a line for a layout names the layout and says that the product neither adopts nor
   migrates it; a line for a variable or an argument names it and says that the migration is not
   supported; each sends the operator to the installation runbook.
4. **What other text cites from the superseded items.** It stays in force for the text that cites
   it, as if stated there; among it: the Amendment 2026-11-05's definitions of `<P>`, the data root,
   the staging and legacy directories and the console layout; its rules that an object is opened
   without following a reparse point, that a security change applies to the object it names and
   propagates to no child, that an operation that waits on another process, an opportunistic lock included, is
   cancelled after 30 seconds, and that a reason names a path and the failed condition, never a
   file's content or a SID; its item 1's form and
   exact-set rule for `--trust-anchor-sha256=`; its item 2.1's closing of `<P>` and the data root,
   which the adoption applies (the Amendment 2026-11-09, item 6.5); the Amendment 2026-11-07
   (second), item 4's code 5 for a failure that has no other code (the Amendment 2026-11-09, item
   6.6); the Amendment 2026-11-07 (second), item 5's statement of what is in place, which the adoption's
   refusal beside a console layout gives; the purge's reading of a directory's names again before it
   removes it (the Amendment 2026-11-15, point 5); and the Amendment 2026-11-18, point 4's repair of a file with another link,
   which the custody verb applies (the Amendment 2026-11-19, point 6).
5. **The migration's route in other clauses.** Where an amendment says "on every route but a
   migration's", "on any route but a migration's", "on a route other than a migration's", "a setup
   that is not a migration's", "a later preflight that is not a migration's" or "a migration's
   included", whatever its capitalisation, it reads as if that route did not exist ("on every route", "on any route",
   "a setup", "a later preflight"); and so does any clause that names the migration route, or a host
   that took it, as a condition; a clause that applies "on the migration route"
   alone has no subject; and "unless the migration is requested" and "unless the migration route is
   asked" are struck, the refusal they qualify holding whatever is asked (points 2 and 3). The Amendment 2026-11-13's interactive migration, the setup run with `CG_MIGRATE_LEGACY`
   and `CG_TRUST_ANCHORS`, has none either: the setup refuses it (point 2).
6. **The custody verb.** The Amendment 2026-11-19's point 9 (`executable`) is withdrawn: it acts only
   on the console installation's executable, which no release installs; its point 1's modes lose
   `executable`, and its *Tests* lose `executable`'s and the migration's checks. Its other points, `legacy`
   among them, and the Amendment 2026-11-19 (second) stand for the states they name on a host the
   setup installed, the setup's 27, the service's 13, what the purge left and a
   `%ProgramData%\CyberGuard` an ordinary user created first; their uses for item 2.2's repairs and
   item 6's route, which point 2 supersedes, have no subject. They stand so until an amendment restates the verb for a host
   the setup installed, with `show`, `in-place` and `aside`, and `legacy` if that amendment keeps it; that amendment lands before the verb's
   next code, which the roadmap orders after F3 and F4 and before the validation on the machines that
   simulate a client's, and settles which of their branches for a console installation, a staging or
   legacy directory taken for the agent's, `migration.json`, item 2.2's repairs, item 6's route and
   `legacy`, which acts on a legacy directory that counts after a purge's 47, remain. The Amendment 2026-11-19, point 11's release asset stands. Until the verb exists, the
   setup's 27 and 28 leave the endpoint unchanged, the service's 13 and its 5 for a staging or legacy
   directory that counts change nothing at that start, each failing closed, an upgrade the setup made
   before it staying installed, the purge's 47 leaves the product installed with part of
   its data possibly removed, the identity among what may stay, and the installation runbook gives no repair: it warns that a recursive removal can follow a
   junction planted in `%ProgramData%\CyberGuard`, and from point 2's change says not to remove it, or
   what it holds, by hand.
7. **#87's evidence.** The fresh installation's: the service's custody (install_ac_004 and
   install_ac_005, `9053513`), the MSI (`b96918c`) and the setup's chain (`3adfcd2`), with the adoption (`8994b50`)
   that makes the configuration and the anchor SYSTEM's (the Amendment 2026-11-09's *Effect*), their tests
   passing in `rust-ci` and `package-ci`; install_ac_016's run of the setup on an endpoint confirms it,
   and R1 reopens if it does not. §Acceptance criteria's "A contract-only change closes neither #87
   nor #131" reads, for #87: the code above is landed and tested, every part of #87 but the migration's; this
   text closes #87 by taking the migration out of what it asked for, the one part that code does not
   do, and not in that code's place.

**Alternatives.**

- *Remove the migration's code*, most of `agent/cg-agent/src/service/migration.rs`'s 1,804 lines,
  which also hold the start arguments' parse and item 4's reading, and the setup's route, with the about 6,700 lines of install_ac_013's tests: discarded, since no risk
  requires it once point 2 refuses its triggers and its completions, and the deploy tests read that
  file (`deploy/docker/test/install.test.mjs:193-197`).
- *Leave the triggers, or the completion of an interrupted migration*: discarded; the first sends an
  elevated operator, by the 28's line, to start the migration's code as SYSTEM over planted names; the
  second renames, as SYSTEM, a directory that on an endpoint only an administrator, SYSTEM or a
  moved-in object makes.
- *Fold 28 into 27*, or read a `%ProgramData%\CyberGuard` an ordinary user owns as 27 before its
  names: discarded; no release carries the codes yet, but the runbooks, the setup's lines and their
  tests give 28 and 27 their meanings, the second changes the Amendment 2026-11-09, item 3's order,
  and both leave the host as unchanged as 28 does.
- *Remove the bundle's two variables*: discarded for now; it changes the chain's command lines and
  the package's tests, while point 2's refusal already keeps them from acting.

**Tests.** `cg-setup configure` with a non-empty migration variable gives 40 with nothing
changed;
`cg-setup preflight` with one gives 28 on a fresh, a pending, an enrolled and a console-layout host
and on a migration in progress, before any other input is read and with nothing changed, and 27 on an
untrusted path. The service started with `--migrate-legacy=` gives code 2, and started without
arguments beside a staging or legacy directory that counts gives code 5, each before any change. No
refusal line of the setup, the service or the purge offers the migration or tells the operator to set
`CG_MIGRATE_LEGACY`, `CG_TRUST_ANCHORS` or `--migrate-legacy`. The tests of the migration's code that
call it directly stay, as tests of unreachable code; those that start the service or the setup with
migration arguments, or let the service complete an interrupted migration, assert point 2's
refusals. Four of them run only where CLAUDE.md's control §1 confines them, and are seen red first
on a probe pull request, the adoption's service test among them, whose line changes: install_ac_013's service test and `cg-setup`'s service test in `rust-ci`'s
Windows job, and a new case of the setup's host test in `package-ci`'s `bundle` job, the setup run
with a non-empty `CG_MIGRATE_LEGACY`; the adoption's service test, in the same Windows job, asserts
the adoption's line on a console layout as point 3 words it; the migration's route then
has no test that runs it as SYSTEM through the service. The deploy tests that read the installation
and upgrade runbooks assert their revised lines (*Effect*).

**Effect.** No ADR changes, and no privilege, environment variable, setting, crate or exit code is
added, the setup's 28 and 40 and the service's codes 2 and 5 gaining point 2's causes; three
operator inputs are withdrawn: `CG_MIGRATE_LEGACY` and `CG_TRUST_ANCHORS`, kept as bundle
variables that the setup refuses, and the service's start argument `--migrate-legacy=`, which it
refuses. SPEC-002's Amendment 2026-10-27, "Legacy adoption is an explicit
same-machine migration under SPEC-024", reads by scope: there is no legacy adoption, and R1's
"implementation evidence" is point 7's. The runbooks' lines on a console installation, the migration,
the setup's 28 and the purge's 14 (`docs/operations/install.md`, `docs/operations/upgrade.md`'s route
for an agent installed before SPEC-023, `docs/operations/configuration.md` and
`docs/operations/data-protection.md`) are revised with point 2's code, in its pull request: the 28 as
point 3 reads it, no migration, on an endpoint no removal by hand, and R18's lines (the threat
model's R18). The threat model is amended
with this text (its Amendment 2026-11-20 (SPEC-024)), which closes R1 by scope, accepts the copies of
the key outside the product's custody and the unelevated processes of an administrator or of an
account with an administrative privilege, which open R1 held, extends to the setup, the service
and the purge the residual of an object SYSTEM or Administrators owns moved in or made there by an
administrator (the Amendment 2026-11-19 (second), §2), adds R18, and supersedes its Amendment 2026-11-18 (SPEC-024), approved on 2026-11-19 on a branch and never landed; the custody
verb's entries come back with the amendment of point 6. What the *Effect* of the Amendments 2026-11-18,
2026-11-19 and 2026-11-19 (second) says of the threat model's Amendment 2026-11-18 has no subject, that amendment being superseded; the Amendment 2026-11-19 (second), §2's "The threat
model's Amendment 2026-11-18, on its branch, accepts a directory moved in" reads: the threat model's
Amendment 2026-11-20 (SPEC-024) accepts it. From this text's landing until point 2's change, the
runbooks' lines on a console installation still describe the migration, and `install.md` still
names R1 open for it: they are what that change revises, the roadmap's first step, before any
release. The *Decision record*'s "migration and purge
are explicit" reads: the purge is explicit, and there is no migration. Manuel's choices of
2026-11-19 that the Amendment 2026-11-19's *Effect* records for the restriction, hashes and move of
item 6's files and for the legacy directory's move after a purge are settled again by the amendment
of point 6, on his choice of 2026-11-20; until it lands they stand with the points that hold them. Debt #87 closes with R1; #144's destination, SPEC-024's package, is met, its denial of
service staying R17's with #166's repair; #166 keeps the setup's hosts alone; #167's part on the
27 "when the agent never enrolled there" has no subject. C10's fourth commit is not landed; its
fixes for every installation are carried by a change of their own. Claude Code proposed this text on
2026-11-20, on Manuel's choices of that day: the console installation unsupported, the migration's
code kept and its triggers refused, 28 kept and read anew, the custody verb reduced to the setup's
hosts and built after F3 and F4, and the remaining order of the MVP, F3 taking the triage of
incidents and alerts and a read view of `audit_log`, each in the recommended option
("sigo las recomendaciones y lo que tu intuyas que es lo mas beneficiable para que el proyecto sea
lo mejor del mundo, solamente ten en cuenta que todo esto es para vender a empresas y que funcione
perfectamente"). Manuel approved this text, at `5198ce6`, on 2026-11-20, in chat: "ok", which
covers the three threats its threat-model amendment accepts, F3's scope and point 7's reading
of #87. Status stays **Accepted**.

## Amendment 2026-11-30: the renewal's writes of the identity

**What surfaced it.** SPEC-025's agent half, the last part of roadmap step 4. Its §Operational §10
has the agent keep both pairs after a renewal, "with the custody SPEC-024 gives the identity in each
layout", remove the old one once a request under the new one is answered with a `2xx`, remove the
new one when the server answers its certificate with a TLS alert that refuses a certificate, and,
at a start that finds both, present the newer; its renew_ac_104 asks that the swap, interrupted after
each of its steps, leave the next start a matching pair the server accepts; and its *Depends on*
asks for this amendment before the agent half's code. This SPEC writes the identity once: three
files, each created new and never over an existing file (the Amendment 2026-11-04, item 4), an
`identity.json` whose fingerprint is the key's (its item 5; SPEC-002 FR-008), an identity that is
never overwritten (§Operational §2), any subset of the three refused with code 5, and a purge that
removes those three names in `identity\` and leaves any other with 15 (the Amendment 2026-11-15,
points 5 and 6). Nothing here says where a second pair lives, in what order the swap writes it, or
how a start reads what an interrupted swap leaves.

**Amendment.**

1. **The next set.** In installed mode `identity\` holds, beside `cert.pem`, `key.dat` and
   `identity.json`, the *current set*, a renewal's *next set*: `key.dat.next`, `cert.pem.next` and
   `identity.json.next`, each of the form of the file it is named after: the new key sealed with
   machine-scope DPAPI as at enrollment (§Operational §2), the certificate document of the
   renewal's answer, and `identity.json`'s fields for the new key, the `agent_id`, the new key's
   fingerprint, and the answer's `issued_at` and `expires_at`, which are informational (SPEC-025
   §Operational §8). The names are fixed, as the current set's are (the Amendment 2026-11-04, item
   1), and no configuration key names them (SPEC-025 §Operational §12). The setup's readings of the
   data root, its preflight and the adoption read the name `identity` alone, and are unchanged.
2. **Writing the next set.** The renewal's answer passes SPEC-025 §Operational §10's checks and,
   for its certificate, the consistency of the Amendment 2026-11-04, item 5, with the new key and
   the Amendment 2026-11-07's reading of its document; an answer that fails any of them is
   discarded, a failed attempt of SPEC-025 §Operational §9, not code 3, and nothing is written.
   Then, before any request under the new pair, the agent deletes any next file already there
   (item 4's deletion; one it cannot delete is a failed attempt, as below) and writes
   `key.dat.next`, then `cert.pem.next`, then `identity.json.next`, each as the Amendment
   2026-11-04, item 4, writes the current set's: created new, with its final security, owner SYSTEM
   and a protected DACL for SYSTEM alone, and flushed before the next.
   `identity.json.next`, flushed, completes the next set. Until then the new key is held in the
   agent's memory alone, zeroed when it is dropped, and the current set is the agent's identity on
   disk (SPEC-002 NFR-005). A step that fails is a failed attempt of SPEC-025 §Operational §9:
   the agent deletes the next files it wrote as item 4 deletes them, discards the new key and goes
   on with the current set, with no exit; files it cannot delete are read by the next start as item
   5 states.
3. **The promotion.** Once a request under the next set is answered with a `2xx`, which by SPEC-025
   §Operational §3 means the server has made its certificate the agent's, the agent renames
   `key.dat.next` onto `key.dat`, then `cert.pem.next` onto `cert.pem`, then `identity.json.next`
   onto `identity.json`: each a rename within `identity\` that replaces the current file and is
   written through before the next, of a source opened without following a reparse point and
   checked as the Amendment 2026-11-04, item 3, checks the identity's files. A renamed file keeps the
   security descriptor it was created with, so no file is restricted after it is written. The
   current set's old files are removed by being replaced, and only by this step, so the old pair is
   never removed before the server has accepted a request under the new one. A rename that fails
   stops the promotion there, with a `warn` line; the renames that remain are taken after each later
   `2xx` under that set, in the same run or after a start, until no next file remains.
4. **Withdrawing the next set.** When SPEC-025 §Operational §10 has the agent remove the new pair,
   on a TLS alert that refuses its certificate while the current set is the older pair of item 5,
   the agent deletes `identity.json.next`, then `cert.pem.next`, then `key.dat.next`, each opened
   without following a reparse point, checked as the Amendment 2026-11-04, item 3, checks the
   identity's files, and deleted through that handle, and goes on with the current set. A deletion
   that fails stops the withdrawal there, with a `warn` line, so that no `cert.pem.next` or
   `key.dat.next` is deleted while `identity.json.next` remains; the agent does not present the
   next set again in that run, and the next start reads what is left (item 5). The same deletion, of
   the next files there are, precedes item 2's writes and undoes a write of item 2 that fails. A
   TLS alert that refuses the next set's certificate once there is no older pair, a rename of item
   3 having been made, withdraws nothing: it is item 5's code 7 for an agent with one pair.
5. **A start.** The identity step's custody checks (the Amendment 2026-11-04, item 3) cover each of
   the six files that exists, with the same policy, order and code 5, before any of them is read.
   Then:
   - **Without `identity.json.next`, or with one that does not parse**, the next files are a next
     set whose write stopped, since no request is made under a next set before its
     `identity.json.next` is flushed: the start deletes them as item 4 deletes, logging a deletion
     that fails and leaving what it could not delete, and the identity is the current set, read as
     the Amendment 2026-11-04, items 4 and 5, read it.
   - **With an `identity.json.next` that parses**, the identity is the *assembled set*: for each of
     the three names, the next file when it exists, the current file otherwise. It is complete and
     consistent as the Amendment 2026-11-04, item 5, and the Amendment 2026-11-07 state, or the
     start is code 5 with the Amendment 2026-11-04, item 4's repair, and it neither enrolls nor goes
     on with the current set. When the three current files are present and form a consistent set of
     the same `agent_id` whose key is not the assembled set's, that current set is the *older pair*:
     the agent presents the assembled set, and only on a TLS alert that refuses its certificate
     withdraws the next set (item 4) and goes on with the older pair. Otherwise the assembled set is
     the agent's one pair, a handshake that refuses it is SPEC-003 FR-012's code 7, which SPEC-025
     keeps for an agent with one pair, and the renames of item 3 that remain follow its first `2xx`.

   So every state that items 2 to 4 leave, after any of their steps, is read as a matching pair the
   server has accepted or holds as the agent's pending certificate: until `identity.json.next` is
   flushed, the current set, the next files deleted; from then until the first rename, both pairs,
   the next set presented and the current one kept as the older pair; after each rename, the
   assembled set, which is the new pair, while the current files left form no older pair; after the
   last, the current set, which is the new pair; and, during a withdrawal or the undoing of a write,
   both pairs while `identity.json.next` remains, and the current set once it is deleted. A complete
   next set whose files do not match, or an `identity.json.next` beside a `key.dat` the promotion
   has not replaced and no `key.dat.next`, is no state these steps leave, and is code 5.
6. **One writer.** The service writes, renames and deletes these files on its secure path, which
   holds the instance lock from before its identity step (the second Amendment 2026-11-01, item 1),
   as enrollment and the purge do; no other route of the product writes in `identity\`. A console
   start that goes on without the lock, for privilege (that item), deletes no next file at its
   identity step and otherwise reads the identity as item 5 states, before its capture start fails
   with code 9; a console reaches a renewal only once its capture has started, holding the lock, or
   on a platform without capture, which takes no lock and whose one process is the writer.
7. **The purge.** The Amendment 2026-11-15, point 5's names in `identity\` become
   `identity.json.next`, `cert.pem.next`, `key.dat.next`, `cert.pem`, `key.dat` and
   `identity.json`, and its point 6 removes `identity\`'s files in that order, the next set first,
   so that a purge stopped among them leaves a state item 5 reads. Every other name stays as point 5
   leaves it.
8. **The console.** The console, a development layout (the Amendment 2026-11-20), renews with the
   same steps and the same reading at its start. Its next files are named after its configured
   `enrollment.key_path`, `enrollment.cert_path` and `enrollment.identity_path`, with `.next`
   appended, each written and restricted as its enrollment writes its identity (SPEC-002 FR-007),
   and renamed onto its current file; at its start it keeps FR-008's fingerprint check alone (the
   Amendment 2026-11-04, item 5), for the assembled set and the older pair alike: a set is
   consistent there when its key's fingerprint is its `identity.json`'s, and its current set is the
   older pair when it is so consistent, its `identity.json` names the assembled set's `agent_id` and
   its key is not the assembled set's.

**Tests.** Unelevated, over temporary roots, with the current user in SYSTEM's place as
install_ac_005's and the purge's tests run: the next set's writes in their order and with their
security; a failure injected at each write, rename and deletion; each state items 2 to 4 leave after
each of their steps, read by a start as item 5 states (renew_ac_104); the custody checks of the
next files; an `identity.json.next` cut short, deleted with its set; an assembled set that does not
match, code 5; the purge's removal of the next names in
item 7's order, stopped after each; and the console's steps. SPEC-025's renew_ac_103 and
renew_ac_104 assert the swap against the agent's test servers. No test is confined to `rust-ci`'s
Windows job or to `package-ci`.

**Effect.**

- §Operational §2's "never overwrites a valid identity" and the Amendment 2026-11-04, item 4's
  "never over an existing file" hold for enrollment and for every write but item 3's renames, which
  replace the current set's files with the next set once the server has accepted it. §Operational
  §1's "a second identity" does not include a next set, which is the same agent's.
- §Scope's out-of-scope "Certificate renewal, revocation and server enrollment hardening (#88/#89)
  remain F4" and §Risks' "absent F4 renewal" read: renewal is SPEC-025's, and its writes of the
  identity are this amendment's.
- install_ac_006's "preserve agent ID/key fingerprint", install_ac_011's "preserve config, CA, ID and
  key", §Operational §4's repair "without resetting configuration, anchor, agent ID or keys" and the
  Amendment 2026-11-15's reinstallation "verified under the key the first enrollment certified" read
  with "until a renewal": after one, the key is the one the last promotion made the current set's,
  and a restart, a repair, an upgrade or a reinstallation changes it no more than before.
  install_ac_005's "partial/mismatched state fails closed" applies to the current set without a
  next set and to the assembled set; an interrupted renewal's states are read by item 5.
- §Operational §4's "This phase introduces no identity format migration" holds: no existing file
  changes form. While the release-tag freeze holds (`docs/security/release-protection.md`), no
  release is published, so every released agent will read the next set; an older binary that ignored
  it never runs over one, since a downgrade is refused (29).
- SPEC-002 FR-008 holds for each set, each `identity.json`'s fingerprint being its own key's, and
  FR-007's files gain their next names, by scope, as SPEC-025 already amends SPEC-002.
- The Amendment 2026-11-04, item 3's "Another file in `identity\` is neither checked nor read"
  holds for every name but the next set's three, which item 5 checks and reads.
- Code 5 gains item 5's causes: a next file that fails the custody check, and an assembled set that
  is not complete and consistent; no exit code, setting, dependency, privilege or ADR is added.
  Debt #171's opens are those the custody module already makes; `identity\` is SYSTEM's alone, so
  no ordinary user places a mount point there.
- The threat model does not change with this text (Manuel's choice of 2026-11-30): its key-custody
  line holds, the next set being in the same custody as the current one. R5 (`:320`) and the
  certificates' line (`:311`) change with the agent half's code, as the threat model's Amendment
  2026-11-22 (SPEC-025, SPEC-026) says, R5 from the text its Amendment 2026-11-30 (SPEC-026) gives
  it.
- With the change that implements it, the installation runbook's list of what the purge removes
  gains the next names, which `deploy-ci` compares with the code, and the runbooks' lines that this
  release's agent does not renew (`docs/operations/install.md`, `docs/operations/agent-identity.md`,
  `docs/operations/backup-and-restore.md`) are revised.

Manuel approved this amendment's content on 2026-11-30, before its text, in chat, choosing the
recommended options of the question put to him: the next set in `identity\` under SYSTEM's custody,
the start's reading, the promotion by rename and the purge's removal of the next names ("Sí,
redacta así (Recomendado)"), and no threat-model line for the second key at rest ("Sin línea nueva
(Recomendado)"). Claude Code wrote the text under that approval, after its review. Status stays
**Accepted**.

## Amendment 2026-12-03: the custody verb restated for the setup's hosts

**What surfaced it.** The Amendment 2026-11-20, point 6, leaves the Amendment 2026-11-19's verb, but
for `executable`, and the Amendment 2026-11-19 (second) standing for the states they name on a host
the setup installed, until an amendment restates the verb for such a host, with `show`, `in-place`
and `aside`, and `legacy` if it keeps it, before the verb's next code; that amendment settles which
branches remain for a console installation, a staging or legacy directory taken for the agent's,
`migration.json`, item 2.2's repairs, item 6's route and `legacy`, and settles again Manuel's choices
of 2026-11-19 on the restriction, hashes and move of item 6's files and on the legacy directory's
move after a purge. The roadmap orders it as step 5, after F3 and F4, which have landed, and before
the validation on the machines that simulate a client's; debt #166 waits on it. Since those texts,
the identity's next set (the Amendment 2026-11-30) has joined `identity\`, SPEC-026 has given an
admin the revocation of an agent, and debt #171 found that `cg-agent`'s custody module opens paths
with no security quality of service. Session 101 read the texts against the code: no step of the
verb is built but its handle primitives (`agent/cg-setup/src/custody/nt.rs`), and `cg-setup` never
takes the instance lock. On a setup's host no product route makes the subject of a branch for a
console installation, a staging or legacy directory of the agent's, `migration.json`, item 2.2 or
item 6: a console installation is a development layout (the Amendment 2026-11-20, point 1), and
those names on an endpoint are another account's or an administrator's. Its review found too that
the Amendment 2026-11-18, point 4's repair of a file with another link, which gives the file a
protected DACL, would give the service's protection to a file of SYSTEM's that another account
moved in and can write, which the service would then accept as its own.

**Amendment.** Below, *point N* is the Amendment 2026-11-19's, *§N* the Amendment 2026-11-19
(second)'s, *item N* the Amendment 2026-11-05's, and *A* to *J* are this amendment's paragraphs. The
definitions of those amendments stand: `<P>`, the data root, the staging and the legacy directory, a
console installation (a data root that holds `cert.pem`, `key.dat` or `identity.json`), *closed*,
*held*, a *SYSTEM mark*, an entry *owned so* by an account (a regular file), and what
Administrators *cannot read*; and so do their statements of what was read on Windows (the
Amendment 2026-11-19's *What surfaced it*). A *setup's host* is an endpoint whose agent the setup
installed, or on which the setup refused to install it; the verb reads every host as one. A
directory is *in reach* when it is a directory, not a reparse point, whose owner Administrators can
read and is SYSTEM or Administrators, which Administrators can list, and whose DACL their token can
write. An entry is *twice* when its name and another's in the same directory are equal but for
the case of ASCII letters, whatever that directory's case-sensitive lookup and whether or not
either is a product name: point 4's "two entries with one product name are *twice*" reads so, so
that no pair of names keeps `in-place` from turning case-sensitive lookup off. The
Amendment 2026-11-20, point 4, keeps in force the text of a superseded item that these points cite,
item 2.2's refusal of `agent.toml.hygiene-tmp` among it.

- **A. The verb.** Point 1 reads with `<mode>` one of `in-place` and `aside`: `cg-setup custody`
  reads and changes nothing (*show*); `--mode=<mode>` reads what that mode would act on, changes
  nothing and prints its plan (*dry run*); the same with `--plan=<plan>` acts. `legacy` and
  `executable` are no modes: a command line that names either is 40, as any other the verb does not
  admit. The rest of point 1 stands: each option at most once, an empty value counting as not given;
  the platform and the elevation as the other verbs check them (20, 21); no name, path or SID an
  input; no step of the setup's chain running it; and the runbook running every mode after a
  restart, from the session of an administrator other than any account that owned, or could
  change, what it acts on.
- **B. What it trusts.** Point 2 stands, with these readings. It lists no directory of
  `%ProgramFiles%`: point 2's "`%ProgramFiles%\CyberGuard`" among the directories it lists is
  withdrawn. `in-place` and `aside` hold the per-host instance lock (install_ac_009) for the whole
  run, and refuse (48) before any act when another process holds it or the verb cannot take it;
  `show` and a dry run take no lock, and a dry run prints the product service's state. The product
  service is *stopped* when the service control manager reports it `STOPPED` once the verb holds the
  lock, and *absent* when no service of the product's name exists; a service of that name that is not
  the product's is refused (48), as preflight refuses it (26). `in-place` and `aside` act only with
  the product service stopped or absent, and refuse (48) before any act otherwise; the verb never
  starts, stops or changes the service. While the verb holds the lock, a start of the service reads
  the configuration and the directories, which changes nothing, and exits before its file log and
  its identity step (10, or 1 when it cannot take the lock;
  `agent/cg-agent/src/service/windows.rs:373`). `in-place` refuses (29) an installed agent newer
  than the verb, before any act, and refuses (48) a `%ProgramFiles%\CyberGuard` or `Agent` that is a
  reparse point, whose version it then cannot read; `aside`, which acts on no file of the agent's,
  reads no version. A `<P>` that does not exist is no mode's: `show` says so, and `in-place` and
  `aside` refuse it (48).
- **C. How it opens and acts.** Point 3 stands, with these changes.
  - Every open by path of `cg-agent`'s custody module (`agent/cg-agent/src/custody.rs`) and of the
    service's file log (`agent/cg-agent/src/service/log_file.rs`) that does not already do so asks
    for an impersonation level of identification (`SECURITY_SQOS_PRESENT` with
    `SECURITY_IDENTIFICATION`), so that a path whose earlier components pass through a junction an
    ordinary user planted cannot reach a named pipe's server at SYSTEM's level (debt #171). Every
    open the verb makes passes an identification-level quality of service in its object attributes:
    for its open of the inputs' directory by path, whose final path it checks only after the open,
    that is the defence against such a junction; for its opens relative to a held handle, which
    follow no reparse point, it is defence in depth. Its primitives that write an owner are removed.
  - The verb writes no owner of an object it did not create, and no DACL but that of `<P>` and of the
    data root when it closes them (F), through a handle on that object whose file ID is the one it
    holds: point 3's "gives an owner only where SYSTEM or Administrators do not own the object:
    Administrators", point 6's two replacements of an owner, and the Amendment 2026-11-18, point 4's
    owner Administrators and protected DACL for a file with another link are withdrawn, as is point
    3's rule for changing a file's owner or DACL, which has no subject. The objects it creates, its
    new directory in the inputs' directory (point 2) and `<P>` after `aside` (G), are created with
    their owner and DACL given at creation. It turns case-sensitive lookup off on the directories it
    closes (F).
  - It deletes no console executable, and reads the service's `Agent\cg-agent.exe` below
    `%ProgramFiles%\CyberGuard`, through `Agent`, for its presence and version alone, in `in-place`
    (29).
- **D. What it tells apart.** Point 4 and §1 read as they stand, but for these changes.
  - **A staging or legacy directory is foreign.** Point 4's "the staging and the legacy directory are
    the agent's only when they count", its "whatever the next sentence reads" and its last sentence,
    §1's fourth reading, and §1's fifth reading's "or `<P>` a legacy directory the previous reading
    takes for the agent's" are withdrawn: on a setup's host every `agent.migrating` and
    `agent.legacy` is foreign, whatever its owner, its DACL or what it holds. The verb never reads
    item 4's count.
  - **`migration.json` and `migration.json.rewrite-tmp` are foreign**, whatever their owner, since no
    start of the service and no step of the setup writes them (the Amendment 2026-11-20, point 2);
    §1's sixth reading keeps `agent.toml.setup`, `server-ca.pem.setup`, `setup-attempt.json` and
    `agent.toml.hygiene-tmp`. The purge's own reading of these names is unchanged.
  - **An `agent.toml` or `server-ca.pem` another account owns is foreign.** An entry of the data root
    so named, of any kind, whose owner Administrators cannot read or is an account other than SYSTEM
    and Administrators is foreign; point 6's "gives each file of the agent's that another account
    owns, with one name, owner Administrators" has no subject. §1's first reading's `agent.toml` "of
    any kind and link count" reads: a regular file, of any link count; an `agent.toml` of another
    kind is no SYSTEM mark, and is foreign.
  - **A console installation's file another account owns is foreign.** An entry of the data root
    named `cert.pem`, `key.dat` or `identity.json` that is not owned so by SYSTEM or Administrators is
    foreign, beside §1's third reading; a data root is a console installation's only by such an
    entry that is. So a name an ordinary user plants in a data root an administrator opened is
    moved by `in-place`, and does not send the host's `<P>` to `aside`.
  - **What is twice.** An entry twice is read before any other reading of the entries that share
    its name, whatever their owners.
- **E. The plan.** Point 5 and §4 stand, with these readings. A dry run of `in-place` or `aside`
  prints a line for each identity its act would move, an `identity` directory or a console
  installation's `cert.pem`, `key.dat` or `identity.json`, naming it as the service's where §1
  takes it for the service's, and a line for each directory it would move that may hold one: a
  staging or legacy directory, and a `<P>` or data root that Administrators cannot list; so the
  administrator reads that the host will enroll anew, and
  which agent to revoke (H), before typing the plan. `aside`'s plan binds `<P>`'s file ID, kind,
  owner and DACL as stored and, where Administrators can list them, the entries of `<P>` and of its
  data root as point 5 prints a listed entry, with the owner and DACL §1's readings need; it reads
  no file's contents and no file's other names. Where `in-place` must first close a directory,
  its first dry run plans that close alone, as point 5 says, and its next dry run, with both
  closed, plans the rest and prints the lines above and each not-repaired line of F. §4's
  "the verb's only act on such an `identity` is a move of `<P>` whole" holds for an `identity` §1
  takes for the service's; one §1 makes foreign `in-place` moves (F).
- **F. `in-place`.** For a `<P>` in reach, in which no entry is twice, whose entry named `agent`, if
  there is one, is a data root in reach that is not a console installation's and in which no entry
  is twice: the setup's 27 and the service's 13 for
  directories an administrator opened, the setup's 28 or 27, the service's 5 and the purge's 28 and
  46 that a staging or legacy directory gives, a name another account put there, and what a purge left (`cg-setup
  purge`'s 47). It refuses (48) before any act any other `<P>`, which is `aside`'s (G). It closes
  `<P>`, then the data root, each not closed, writing its DACL alone,
  `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`, the DACL the service gives each
  (`agent/cg-agent/src/service/log_file.rs:31`), and turns case-sensitive lookup off on each. Then,
  with both closed and held, it moves each foreign entry of `<P>` and of the data root, a staging or
  legacy directory and an `identity` or `logs` that §1 does not take for the service's included
  (§3), but not another name of a file of the agent's; then, for each file of the agent's with
  another link, it deletes the names that are not the product's where every one of them lies in
  `<P>` or the data root, writing nothing of the file's security, and prints as not repaired a file
  one of whose names lies elsewhere or that two product names share, but for the temporary below,
  which §1's sixth reading deletes whatever its other names; and it deletes an
  `agent.toml.hygiene-tmp` that item 2.2 refuses for its links alone, or moves it when the deletion
  fails. It deletes no name of the agent's files but their other names and that temporary. What an
  administrator's token cannot change it prints as not repaired, and so it prints each file of the
  agent's that stays, the setup's staged files among them, and that the service's own check would
  refuse, for its owner, its DACL or its links (the Amendment 2026-11-04, item 3, and the
  adoption's check of the staged files, the Amendment 2026-11-09, item 6). "Repaired" means the two directories closed and what is
  not the agent's moved out of them: a file of the agent's that stays keeps its own owner and DACL,
  which the service checks at its start (codes 2 and 6) and the setup and the purge read, so that a
  file the verb could not vouch for leaves the host refused, never accepted. A run whose acts are
  all made ends 0 whatever it printed as not repaired: the runbook reads those lines in the dry run
  and, where there is one, stops there and purges, or installs the endpoint anew.
- **G. `aside`.** For every existing `<P>` that `in-place` refuses: a `<P>` that is a link or a file,
  or not in reach; one whose entry named `agent` is a file, a reparse point, or a directory not in
  reach, or is a console installation's data root; and one in which, or in whose data root, an
  entry is twice. These are the setup's 27 and 28, the service's 13 and the purge's 27, 28 and 46
  they give, a `<P>` an ordinary user created first, or re-created after a purge that exited 0,
  among them. It refuses (48) before any act a `<P>` that `in-place` takes. It moves `<P>`, whole and
  unopened beyond its handle, as `CyberGuard` into its new directory, closing nothing, restricting
  nothing and reading no file it holds, whatever its data root holds, a service's `identity\`
  included; a name of a file outside `<P>` stays where it is. Then, under the same lock, it creates
  `<P>` new, owned by Administrators with the DACL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` given at
  its creation, as the setup creates it (`agent/cg-setup/src/staging.rs:78`), failing when the name
  exists: an account that puts an object at that name between the move and that creation makes the
  run 49, and `aside` is run again. Point 7's first two sentences, its closing of `<P>` and the data
  root, its restriction of a console installation's files, its printed sizes and SHA-256, and its
  refusals; and §2's statements of the
  routes and refusals of `aside`, and its reading of a console installation's token into the verb's
  memory, are withdrawn: G gives `aside`'s states, and a `<P>` that holds the agent's data is
  `in-place`'s or, where `in-place` refuses it, moved whole.
- **H. What it keeps, and the old agent.** What `in-place` and `aside` move stays in the inputs'
  directory, as point 2 says, with no removal given (Manuel's choice of 2026-11-19, which stands),
  each object with its own owner and DACL: an account that owns a moved object keeps its owner's
  rights over it there, and can change its DACL, open it by its file ID, and delete or rename what a
  moved directory it owns holds. A service's `identity\` the verb moves, by `in-place` after a purge
  (§3) or with `<P>` by `aside`, may hold the next set beside the current one (the Amendment
  2026-11-30): up to two machine-sealed keys and their certificates, unread, with the DACL that
  admits SYSTEM alone, which any account on the machine can unseal once it can read them. §3's "its
  certificate stays valid on its server until it expires or an operator deletes its row (R5)", the
  Amendment 2026-11-15, point 8's old agent that stays on the server, and the Amendment 2026-11-18,
  point 5's "the old agent stays on the server, which has no command that removes it" read: the
  server accepts that agent until an admin revokes it (SPEC-026, `POST /v1/agents/:id/revoke`), its
  certificate renewing itself before each end for whoever holds its key (the threat model's R5). The
  runbook has an admin revoke on the dashboard's agents page the agent of that host enrolled before
  the repair, where the dry run named an identity the act would move (E) and the server lists such
  an agent, and the host is then set up anew with a new token: on a host whose service stays
  installed, the setup stages the new configuration and the service enrolls a new agent. A moved
  `agent.toml` may hold an enrollment token, which its enrollment consumed; one not yet used stays
  readable to the accounts the file's DACL admits until it expires or an admin withdraws it on the
  tokens page.
- **I. What has no subject, and what stands.** On a setup's host: point 6's "or a console
  installation", its "when it is absent, a console installation" with §2's reading of it, and its
  "with item 6's route for a console installation"; point 6's "item 2.2's repairs", which read: the
  repairs F gives; the Amendment 2026-11-18, point 4's last sentence, item 6's route for a console
  installation; point 8 (`legacy`) and point 9 (`executable`); point 12's readings of items 2.2 and 6,
  its "The service's repair lines keep their words", which are the migration's, a route no start
  reaches (the Amendment 2026-11-20, point 2), its "`legacy` for the legacy directory" and its
  "once the setup is uninstalled", which read: the purge's leftovers in `<P>` and the data root, the
  legacy directory among them, are `in-place`'s (F), and the `<P>` an ordinary user created first
  is `aside`'s (G), with the product service stopped or absent; §2's routes for a console
  installation whose agent never enrolled; and §3's "In a console installation's data root that
  holds a SYSTEM mark, … as before this amendment." Point 10's codes and output, point 11's release
  asset, §1 but for D, and §3 but for H stand, §3's order included: the runbook runs `in-place` on a
  purge's leftover only after the purge, run again, has ended with it left; where the purge ended at
  its legacy step, `in-place` moves the legacy directory and, the configuration being gone, the
  `identity` beside it too, §3's "after which `legacy` moves the legacy directory (point 8)", "as
  point 8 says" and "a legacy directory the verb takes for the agent's" reading so. The service keeps
  item 4's count for its code 5; the verb moves a staging or legacy directory whatever its count.
  §2's residual stands, the verb not telling from the product's an object
  SYSTEM or Administrators owns that another account moved or linked in, or an administrator made,
  with these effects on a setup's host: where §1 takes such an object for the agent's, `in-place`
  keeps it in place and the purge removes it; and a regular file with one link that SYSTEM owns,
  named `cert.pem`, `key.dat` or `identity.json` and moved into a data root an administrator opened,
  makes that data root a console installation's, which `aside` moves whole with the service's
  `identity\`, the host then enrolling anew (H), as its dry run prints (E); its third effect, a
  console installation's identity files made foreign beside a SYSTEM mark and a `logs` of SYSTEM's,
  stands as §1's third reading gives it, the migration it ended having no subject. The Amendment 2026-11-20,
  point 6's interim, the runbook giving no repair, stands until the code of A to G and the runbook
  of J land.
- **J. The runbook.** The installation runbook gives the verb, for each state above, in place of its
  "no repair": it creates the inputs' directory new, owned by Administrators, with its security
  given at its creation and failing when the name exists; verifies the release's
  `cg-setup-X.Y.Z-x86_64-pc-windows-msvc.exe` as it verifies the setup and copies it there; and,
  after a restart, from another administrator's session, stops the product service where it is
  installed and runs `show`, the mode's dry run, and the mode with the plan it printed, then the
  setup or the purge again; with an installed agent newer than the verb (29), it uses that version's
  release. Where `in-place` first closes a directory, it runs the dry run again after that act and
  reads the second one. Before `aside`, the other sessions of the host are signed out, and the
  inputs' directory's volume is checked for room. Where a dry run prints a
  line not repaired, it stops and purges, or installs the endpoint anew; where it names an identity
  the act would move, it has the admin revoke that agent after the act (H). Each of its blocks that repairs the agent's directories is a `cg-setup custody` command
  (the Amendment 2026-11-20, point 2, keeps that assertion of the Amendment 2026-11-18's *Tests*). It
  keeps "do not remove that directory, or anything it holds, by hand", and names the inputs'
  directory in the change record with what the verb moved.

**Tests.** install_ac_017 reads against points 1 to 7 and 10 to 12 as A to J leave them, points 8 and 9
withdrawn. In the local gate and `rust-ci`, as the Amendment 2026-11-19's and the Amendment
2026-11-19 (second)'s *Tests* put them, without their fixtures of a console installation's
restriction and hashes, of the migration's checks, of the `legacy` and `executable` modes, of a
staging or legacy directory or a `migration.json` taken for the agent's, of a console installation
whose agent never enrolled, and of a file's owner or DACL written, and with: `legacy` and `executable`
refused (40); a staging and a legacy directory, each closed to the current user and each counting
under its stand-in for SYSTEM, moved by `in-place`; a `migration.json` owned by the stand-in moved as
foreign; an `agent.toml` owned by a second account the test names, moved as foreign; a `<P>` and a
data root that second account owns, each refused (48) by `in-place` and moved whole by `aside`; a
`<P>` with an entry twice, in a directory whose case-sensitive lookup is on, and a console
installation's data root, its files owned by the stand-in, refused (48) by `in-place` and moved
whole by `aside`, its files unread and unchanged; a `cert.pem` the second account owns moved by
`in-place` as foreign; a `<P>` that does not exist refused (48) by both modes; `<P>` created by `aside` with its owner and
DACL, and the run 49 when the name is taken before that creation; a `<P>` that `in-place` takes
refused (48) by `aside`; the lock held, the product service running and a service of the product's
name that is not the product's, each refused (48); `show` and a dry run taking no lock; an installed
agent newer than the verb refused (29) by `in-place`; a file of the agent's with another link, its
other names deleted and its owner and DACL unchanged; a file two product names share, one with a
name outside, and an `agent.toml` with an unprotected DACL, each printed as not repaired by the dry
run; an `identity\` holding the next set beside the current set,
moved unopened by `in-place` from a purge's leftover, and the dry run's line naming it; no owner, and
no DACL but `<P>`'s and the data root's, written to an existing object by any mode, read from each
object after each act; and a static reading that every `CreateFileW` of `cg-agent`'s custody module
and of the service's file log asks for an identification-level quality of service and every `NtCreateFile` of the verb passes one.
In `package-ci`'s `host` job, under `cg-setup`'s `host-tests` feature, with the test's standard local
account, these fixtures alone: that account's planted `<P>`, preflight's 27, `aside`, then preflight
past 27 with `<P>` Administrators'; a `<P>` of Administrators' that the runner's Administrator opened
to that account, preflight's 27, `in-place`, then preflight past 27; a plan refused after that
account changed what it controls; another process holding `<P>` for deletion; the verb run from a
directory that account can change; a legacy directory moved by `in-place`; and the token's
privileges. In its `bundle` job: a first installation refused with 27, the release build's
`cg-setup.exe` run from the inputs' directory with `aside`, then the setup's 0; and, with the product
installed and its service stopped, a `<P>` that account re-created after a purge that exited 0, the
service's 13, `aside`, then the setup's 0. Each `package-ci` test is seen red first on a probe pull
request (CLAUDE.md, *Compensating controls* §1). The release's dry run checks point 11.

**The threat model's entries.** The threat model is amended with this text, by the change that lands
the runbook of J, as its Amendment 2026-12-03 (SPEC-024); until then its R17 entry and its
statements that the runbook gives no repair stand:

- **§1 Agent, Elevation of Privilege**, add to the entry on the installer's code: *the custody verb.*
  An elevated administrator repairs the product's directories on a setup's host with `cg-setup
  custody` (SPEC-024 Amendments 2026-11-19 and 2026-12-03), the setup's own executable, published as
  a release asset of its own and run from the inputs' directory, which the runbook creates closed
  before it copies the executable into it and which the verb checks and holds; it enables no
  privilege, refuses a token with the backup, restore, take-ownership or security privilege
  enabled, holds the instance lock, and acts only with the product service stopped or absent. It
  takes `%ProgramData%` and `%ProgramFiles%` on the drive the kernel's Windows directory names,
  opens `%ProgramData%\CyberGuard` one name at a time from that drive's root, refusing a reparse
  point above it, and opens every object without following a reparse point, below
  `%ProgramData%\CyberGuard` only by one name it listed, relative to a handle it holds on the
  parent, sharing no deletion. It writes no owner of an object it did not create, and no DACL but
  that of `%ProgramData%\CyberGuard` and its data root, through each one's handle, so that no child
  and no hard link's target is rewritten, and no file of the agent's is given a security it did not
  have; moves what is not the agent's, and with `aside` the whole of `%ProgramData%\CyberGuard`, into
  a directory it creates in the inputs' directory, writing nothing of its security; creates `%ProgramData%\CyberGuard` new, with its security given
  at creation, after `aside` moved it, failing when the name exists; deletes only the other names of
  the agent's files and a refused temporary, nothing recursively; and never opens beyond its owner,
  deletes, or moves but with `%ProgramData%\CyberGuard` whole, an `identity\` or `logs\` it takes for
  the service's. The operator types a mode and the 128-bit plan the verb printed, never a name, a
  path or a SID, and every name, path and DACL it prints is escaped to printable ASCII; the dry run
  names each identity the act would move and each data root it would move unlisted. `cg-agent`'s custody module opens paths with an
  identification-level quality of service (debt #171).
- **§1 Agent, Information Disclosure**, add: *what the custody verb keeps.* What `in-place` and
  `aside` move stays in the inputs' directory, unread, with its own owner and DACL: foreign entries,
  a staging or legacy directory with whatever it holds, a refused temporary, a
  `%ProgramData%\CyberGuard` an ordinary user created first with whatever its data root holds, and a
  service's `identity\` that a purge left or that `aside` moved, which may hold the current and the
  next set: up to two machine-sealed keys, which any account on the machine can unseal once it can
  read them. The accounts the moved objects' DACLs admit, and their owners, who can change those
  DACLs, can open them by path or file ID, and the owner of a moved directory can delete or rename
  what it holds. None of it is erased, and the runbook gives no removal of it: a recursive removal
  would follow the links it holds, and a security an administrator's tool writes to it would reach
  a hard link's target. A key kept there renews its certificate for whoever unseals it until its
  agent is revoked: the runbook has an admin revoke the agent whose identity the verb moved before
  the host is set up anew, so that the server refuses that key (R5, SPEC-026). A moved `agent.toml`
  may hold an enrollment token not yet used, readable to the accounts its DACL admits until it
  expires or an admin withdraws it. The verb prints the owners' SIDs on the administrator's console
  and writes them nowhere.
- **R17, the Amendment 2026-11-20 (SPEC-024)'s correction read.** Its "the installation runbook
  gives no repair of it … its repair is SPEC-024's custody verb, restated for the setup's hosts
  before it is built" reads: the installation runbook repairs it with `cg-setup custody`: `aside`
  moves a `%ProgramData%\CyberGuard` an ordinary user created first, or re-created after a purge
  that exited 0, whole into the inputs' directory, with the product service stopped or absent, and
  creates it again closed in the same run; `in-place` closes one an administrator opened and moves
  what another account put in it. **R17 is closed**, its destination, debt #166, met; its residual
  is accepted: an ordinary user can keep the setup or the service from running until an
  administrator runs the verb, and for as long as a process of that user keeps a file open beneath
  `%ProgramData%\CyberGuard`, or puts an object at its name, a moved tree of their own included,
  before `aside` creates it again, each run then adding what it moved to the inputs' directory and
  using the volume's space, with no bound the verb sets. Each fails closed. The runbook's restart and its signing out of the host's other sessions end
  such processes that a sign-in started; one that starts without a sign-in, or at that user's next
  sign-in, is the endpoint administrator's to remove, as with any account that misuses the host.
- **Threats explicitly accepted in MVP**, add:
  - **Handles opened before the repair.** A handle another account opened before the verb closed a
    directory keeps the access it was granted, on that directory or on a file of the agent's it
    leaves in place, and a file transaction opened before can commit after; a name such a holder
    adds to a file after the verb read its names the verb does not see. The verb's hold refuses a
    handle open for deletion, its plan refuses a change between its dry run and its act, the
    service's own check of each file it reads refuses a file that is not its own, and the restart
    and another administrator's session, which the runbook requires and the verb cannot check, bound
    the rest.
  - **The inputs' directory.** The verb trusts it for its own image and for what it moves; it
    refuses one another account can write, and the runbook creates it new, failing when the name
    exists, with its security given at creation, so that no account holds a handle opened on it
    before. A directory an ordinary user creates first at that name makes the runbook stop.
  - **The raw `cg-setup` asset.** It is not Authenticode-signed (ADR-0022, Open question 1), as the
    setup is not; `SHA256SUMS`, its attestation and its byte-identity with the `cg-setup.exe` the
    setup carries are its checks.
  - **What the runbook does not repair.** An administrator's tool that replaced the configuration,
    giving it another owner, or made its DACL inherit, makes `in-place` take an enrolled
    `identity\` for foreign: its plan prints it so, and the runbook stops there and purges (SPEC-024
    Amendment 2026-11-19 (second), §3). A `%ProgramData%\CyberGuard` or data root an administrator
    gave to another account, or that an administrator's own account owns on a host whose policy
    makes the creator the owner, beside the service's `identity\`, is `aside`'s, which moves the
    identity with it, and the host enrolls anew; so does a data root into which another account
    moved a file of SYSTEM's named as a console installation's. In a data root an administrator
    opened, an `identity` another account put there closed to Administrators, after moving the
    service's away, is taken for the service's and left, which the service and the purge then
    refuse; that host is installed anew. A name left in `identity\` or `logs\` that the verb takes for
    the service's keeps the purge's refusal; a next file of another security keeps the service's
    code 5 and is the purge's; a file another account keeps open beneath what the verb moves keeps
    it in place; a file of the agent's with a name outside `%ProgramData%\CyberGuard`, or in a
    directory the verb moves, a file two product names share, and a file of the agent's the service
    would refuse are printed as not repaired, and the runbook purges or installs the endpoint anew;
    and a reparse point above `%ProgramData%\CyberGuard` is refused. Each leaves the setup, the purge or the service refusing
    the endpoint, failing closed.
  - Manuel's ratification of SPEC-024's Amendment 2026-12-03 is their acceptance.
- The accepted threat *An object moved in by another account* reads with this verb as SPEC-024's
  Amendment 2026-12-03, I, gives its effects.

**Effect.** The Amendment 2026-11-20, point 6's restatement is this text: from its landing the verb's
contract is A to J, and until the verb's code and the runbook of J land, the runbook gives no repair
(I). Points 1 to 3 and 6 to 9,
point 12's clauses I names, the Amendment 2026-11-18, point 4's owner, DACL and last sentence, §1's
fourth reading and the parts of its first, third, fifth and sixth that D names, §2's routes, refusals and reading of the
token, and the parts of §3 and §4 that E, H and I name read as A to J say; point 4 stands as D reads
it, point 5 and §4 as E adds to them; points 10 and 11 stand; both amendments' *Tests* stand without
the fixtures the *Tests* above withdraw, and their `package-ci` fixtures are the ones above. No ADR
changes, and no privilege, environment variable, setting, crate or exit code is added: the verb's
codes stay 48 and 49, `cg-setup`'s alone, and `cg-setup` takes `sha2` at `cg-agent`'s requirement for
the plan, a crate already in the workspace, by a line of its manifest. Debt #171 closes with the code
of C. Debt #166 closes with the runbook of J, and the threat model's R17 with it. The roadmap's step 5
lands the verb whole before step 7: `show`, then `aside`, then `in-place`, each change green and each
`package-ci` test seen red on a probe pull request first, then the runbook with the release's asset
and the threat model's entries. The verb, its modes, its readings and the moves that keep what they
move are on Manuel's list (the Amendment 2026-11-19's *Effect*). He chose on 2026-12-03, in chat,
each in the recommended option, settling again his choices of 2026-11-19 that the Amendment
2026-11-20 reopened: `legacy` folded into `in-place`, a staging or legacy directory on a setup's host
always foreign ("Plegar en in-place (Recomendado)"); the console installation's branches withdrawn,
its restriction and hashes among them, `aside` moving such a `<P>` whole ("Quitarlas; aside lo mueve
(Recomendado)"); `in-place` refusing a foreign owner, with no owner replacement, and `aside` acting
with the service stopped ("Estrechar y relajar (Recomendado)"); and the whole verb built in step 5
("Verbo entero en el paso 5 (Recomendado)"). Within them, Claude Code proposes, for his approval with
this text: `migration.json` foreign; a console installation's file another account owns foreign; an
entry twice read whatever the case-sensitive lookup, and `aside`'s; no file's security written, the
hard-link repair deleting names alone; `aside` creating `<P>` again closed; the identification-level
opens, the file log's among them; the dry run's lines for an identity it would move and for a file
the service would refuse; the revocation of the moved agent in the runbook; `sha2` as a direct
dependency of `cg-setup`, a cryptography crate already in the workspace, as the Amendment
2026-11-19's *Effect*, which he approved, already said; and R17 closed with its residual accepted.
Manuel approved this text, at `babc3ed`, on 2026-12-03, in chat: "Sí, apruebo babc3ed con R17
cerrado con residual", which covers those proposals and the threat model's entries above, R17
closed with its residual accepted among them. Status stays **Accepted**.

## Amendment 2026-12-04: the bundle test's harness built with optimized code

**What surfaced it.** The CI audit of 2026-12-04 measured 40 runs of `package-ci`. The bundle job
took a median of 41.7 minutes, its test step, the Amendment 2026-11-12 (second)'s *Tests*, 37.4. The
test target is built with Cargo's `test` profile, at opt-level 0. Of that time, the five calls of
`canary_hits` took most:

- **What the scan does.** It proves the token is found nowhere but the bootstrap file and the
  configuration. It reads every file of the logs' directory, the temporary folders, the package
  cache, Windows Installer's cache and the data root, and searches each for the token in UTF-8
  and UTF-16LE.
- **Probe pull request #180** (run 47248873060, closed without merging) ran the test target twice
  on each of two runners, in opposite orders. The two builds were:
  - **A**: the build as it is today;
  - **B**: the build with `--config profile.test.package.cg-setup.opt-level=3`.
- **The cost of one scan.** Each call read 8.75 GB, 6.64 GB of it Windows Installer's cache.
  - Under A it ran at 16 to 19 MB/s, 473 to 552 seconds a call.
  - Under B it ran at about 209 MB/s, 55 to 56 seconds a call (132 seconds for the first call on
    a cold page cache), 11 of them `reg query` on the `CurrentVersion\Installer` key.
- **The whole target.** It took 47.9 and 48.9 minutes under A, the scan 39.8 and 40.8 of them,
  and 12.8 and 13.9 minutes under B.
  - All 18 tests passed in all four passes.
  - Both builds reported debug assertions on and integer overflow panicking, read at run time.
  - The SHA-256 of the 26 built setups, MSIs and executables were the same before and after the
    tests.
- **Probe pull request #182** (run 47251173285, closed without merging) checked the detection
  itself. It planted the token's canary where `canary_hits` reads and called it, unchanged, under
  A and under B.
  - **Planted where it must be found:**
    - a file in each of its seven roots, in UTF-8 and UTF-16LE, at offset 0, at an odd offset, at
      the end, as the whole file, four directories deep, and after 64 MiB;
    - a string value in each of its seven registry trees;
    - an event in each of its three logs.
  - **Planted where it must not be found:** a near miss, a canary split by a NUL, UTF-16BE, an
    empty file, a file held with no sharing, a directory denied to Everyone, and a junction to a
    directory outside the roots.
  - **The registry's other value shapes**, one per tree.
  - **Result:** the 32 result lines of A and B are identical. Every case planted to be found was
    found, and none of the others was.
- **Manuel's approval.** He approved this change on 2026-12-04, conditionally on that evidence
  (D5; conditions 2 and 3).

**The amendment.**

1. **The build.** `package-ci`'s bundle job builds and runs the `package_bundle_host` test target with
   `--config profile.test.package.cg-setup.opt-level=3`.
   - This optimizes the code of the `cg-setup` package in that build alone: its library, its
     binaries and its test targets, the scan among them.
   - Its dependencies stay at the `test` profile, and debug assertions and overflow checks stay on.
   - The setups, MSIs and executables the test installs are the release builds the job makes
     first, and the override does not reach them.
2. **What does not change.** `canary_hits`, `holds()`, every assertion and the places scanned stay as
   they are. So do the tests' order, `--test-threads=1`, the venue, the guard and every other
   `cargo test` of the repository, the local gate's and the elevated gate's included. The Amendment
   2026-11-12 (second)'s *Tests* hold as written.
3. **What reverts it.** A bundle test that passes under one build and fails under the other is a
   defect of this amendment, which is reverted while it is diagnosed.

**A residual the probe found.** `reg query /f` does not find the canary in a `REG_BINARY` value,
whether in UTF-16LE or UTF-8 bytes. Probe #182 saw this identically under A and under B, so it
predates this amendment and does not come from it. The *Tests*' registry clause names the keys
without a value type. A scan that reads every value's raw bytes would close it. That change is
reported to Manuel and not decided here.

**Effect.**

- The change that lands after this amendment gives the bundle job's test step the override, and CLAUDE.md's *Environment facts* name the command with it.
- No criterion, test or scope changes.

Status stays **Accepted**.

## Amendment 2026-12-04 (second): the canary's registry scan reads every value's data as stored

**What surfaced it.**

- **The gap.** Probe pull request #182 (run 47251173285, closed without merging) planted the
  token's canary where `canary_hits` reads and called it unchanged (the Amendment 2026-12-04). It
  planted a `REG_BINARY` value in two of the registry keys `canary_hits` reads, and `reg query /f`
  found neither:
  - UTF-16LE bytes, in a subkey of the probe's own under
    `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer`;
  - UTF-8 bytes, in a value of the probe's own in
    `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`.

  `reg query` prints a binary value's data as hexadecimal text, which the canary's text never
  matches. The result was the same under both of the Amendment 2026-12-04's builds, so the gap
  predates that amendment.
- **Where it was recorded.** The Amendment 2026-12-04 recorded it as a residual, "reported to
  Manuel and not decided here".
- **The decision.** On 2026-12-04 Manuel left it to Claude Code ("2 - decidelo tu"), who decided to
  close the gap.
  - Discarded: decoding `reg query`'s hexadecimal text, which depends on the layout of its output.
  - Discarded: replacing `reg query /f`. It matches without regard to case, so a match of the bytes
    alone would find less than it does.

**The amendment.**

1. **The reading.** The *Tests* assert the token found nowhere but the bootstrap file and the staged
   and adopted configuration in the places they name, the registry's keys among them. They name no
   value type, so a key holds the token in none of its values, whatever their type. `canary_hits`
   comes up to that statement. Under each registry key it reads, and under every subkey of that
   key, it reads three things by the registry's own interface, in the 64-bit view as `reg.exe`
   does:
   - each subkey's name;
   - each value's name;
   - each value's data as stored, of every type.

   It applies the same match to each, `holds()`, the canary's UTF-8 or UTF-16LE bytes. A key that
   holds the canary in one of them is a hit, named by its own path, so a hit in a subkey names that
   subkey, not only the key read. The sampler that reads the uninstallation and `RunOnce` keys while
   the setup applies reads them the same way.
2. **What stays.** `reg query /f` stays, in `canary_hits` and in the sampler: the new reading adds
   to it and replaces nothing. The keys, the files' roots, the logs, `holds()` and every assertion
   of the other tests are unchanged.
   - A key that does not exist holds nothing.
   - A key or a value that exists but cannot be read holds no hit, and it is listed for the record,
     as a file that cannot be read is.
3. **The test of the scan itself.** A test of the bundle target plants the canary of its own
   servers under each registry key `canary_hits` reads. It plants in a subkey of its own, and in
   subkeys of that subkey:
   - as `REG_BINARY` data, in UTF-8 bytes;
   - as `REG_BINARY` data, in UTF-16LE bytes;
   - as a value's name;
   - as a subkey's name;
   - and, where it must not be found, as `REG_BINARY` data in UTF-8 and UTF-16LE bytes of a near
     miss, the canary with its last character changed.

   It asserts that `canary_hits` reports each subkey planted to be found, and not the near miss's.
   It removes what it planted on every exit path, the service's key whole when the test created it.
   Like the rest of the target, it runs in `package-ci` alone, and it is seen red first on a probe
   pull request against the scan as it is.

**Effect.**

- The residual the Amendment 2026-12-04 recorded is closed by the change that lands after this
  amendment.
- The Amendment 2026-12-04's point 2 kept `canary_hits` and the bundle test's assertions as they
  were for that amendment's change. This amendment changes `canary_hits` and adds a test, and
  supersedes that point there; that point's build stays.
- The *Tests*' registry clause and its criteria are unchanged: the test asserts more of what they
  already state.

Status stays **Accepted**.

## Amendment 2026-12-04 (third): `cg-setup`'s SCM tests in a rust-ci job of their own

**What surfaced it.** The CI audit of 2026-12-04 measured rust-ci's 39 successful runs from
2026-11-19 to 2026-12-04.

- **The Windows job is the run.** It took a median of 25.6 minutes (p95 28.6), against 2.3 for the
  Linux job, which runs beside it.
- **One step is most of it.** The step that runs `cg-setup`'s SCM tests, under the Amendment
  2026-11-10's *Tests*, took a median of 15.0 minutes (p95 15.4).
  - In one of those runs (47239464610) the step built the target in 9.3 seconds and ran its 41
    tests in 902.7 seconds, one at a time.
  - The tests wait on the service control manager, a 60-second stop deadline among the waits.
- **Why it matters now.** Since the Amendment 2026-12-04, package-ci's bundle job has taken 17.6
  to 29.8 minutes in its 16 successful runs, a median of 21.0. rust-ci's Windows job is now most
  often the longest job of a change that runs both workflows.
  - Five runs of such a change were measured: `8203c9a`'s and `b6dfc87`'s, each on its pull
    request and on its push, and `cb77d3b`'s pull request.
  - rust-ci was the longer workflow in four of them, at 25.4 to 28.1 minutes, against 17.6 to
    22.3 for package-ci.
  - In the fifth, `b6dfc87`'s push, package-ci took 25.2 minutes and rust-ci 24.4.
- **Probe pull request #193** (run 47425351047, closed without landing) ran both layouts in one
  run of rust-ci. A: the Windows job with its step as it is. B: a new job on `windows-latest` that
  runs the same command alone.
  - **The same tests.** Both layouts checked out the same merge commit, `16bef96`, and ran the
    same 42 tests. Each passed in both, and the two lists of names and results are identical.
    The target gained its 42nd test in `200aba6`, after the audit's runs.
  - **The same build and runner.** Both jobs ran on the runner image `windows-2025-vs2026`,
    version 20261129.326.1, and ran the step under PowerShell 7 with the same environment. Both
    built the test executable under the same Cargo hash, `package_setup_service-5ad0f43e1bc90099`,
    so with the same features, profile and dependencies.
  - **A.** The Windows job took 27.5 minutes, of which the step took 15.1. Its build took 10.1
    seconds, from the job's restored cache, and its tests 894.1 seconds. Without the step, the job
    took 12.4 minutes.
  - **B.** The new job took 17.0 minutes. It found no cache to restore: a pull request restores
    only what a push to `main` saved, and no push had run the job. Its build took 1 minute 38
    seconds, and its tests 890.3 seconds.
  - **The run with the change.** These are estimates, not measurements.
    - **rust-ci** would take about 16 to 17 minutes, the new job's time, against 27.5 here
      (about −40 %).
    - **A change that also runs package-ci** would then wait for the bundle job. For the five
      runs above, the longer workflow would have taken 17.6 to 25.2 minutes, a median of 21.1,
      against 25.2 to 28.1, a median of 25.7 (about −18 %).
    - **The cost:** about 2 runner-minutes more a run, for a second Windows runner's checkout,
      toolchain, cache and build.

**The amendment.**

1. **The venue.** `cg-setup`'s SCM tests run in a job of rust-ci of their own, on `windows-latest`.
   These are the `package_setup_service` target, built with `cg-setup`'s test-only `scm-tests`
   feature. The job runs the command they have today, and rust-ci's Windows job no longer runs
   them:

   ```text
   cargo test -p cg-setup --features scm-tests --no-fail-fast --test package_setup_service -- --test-threads=1
   ```

   - **When it runs.** The job has no `needs:` and no `if:`. It runs beside the Windows job, on
     every event, path and commit that rust-ci runs on.
   - **Its runner.** Like the Windows job's, its hosted runner runs its steps as the built-in
     Administrator, under PowerShell 7, and is discarded after the job. The runner is the tests'
     own: they no longer follow the agent's service and SYSTEM tests on one runner.
   - **Its toolchain and cache** follow the Windows job's: the toolchain `rust-toolchain.toml`
     pins, and a Rust cache of the job's own, saved only by a push to `main` whose job succeeded
     and restored everywhere.
   - **Its verdict.** rust-ci fails when any of its jobs fails, this one included.
2. **What does not change.**
   - The tests, their target, their feature and the command.
   - One test at a time, their failure without acting off a GitHub-hosted runner, and the
     services they create and remove.
   - The agent's service and SYSTEM tests (the Amendment 2026-11-01, point 4), which stay in the
     Windows job.
   - rust-ci's triggers, and its clippy steps, which still compile these targets.
   - The local gate and the elevated gate, which neither build nor run them.
3. **Red evidence.** A test of the target that must be seen red first is seen failing on a probe
   pull request, in this job, as the Amendment 2026-11-10's *Tests* ask. The red run comes from a
   step of the job that cannot fail it. CLAUDE.md's control 1 states it.
4. **What reverts it.** A test of the target may fail for the job's runner rather than for the code
   under test, from a state that the Windows job's earlier steps used to leave. That is a defect of
   this amendment. The tests go back to the Windows job's step while it is diagnosed.

**Residuals.**

- **One more job.** A run of rust-ci holds one more Windows runner at a time. The repository is
  public, so the runner's minutes are not billed. The audit measured a peak of 20 concurrent jobs,
  the account's cap, so the job can wait in the queue at such a peak. The jobs' queue times are
  measured after the change lands.
- **Shards.** The 42 tests run one at a time in one job. Splitting them into shards would shorten
  the job further, and is left to a later change, within the cap.
- **The bundle job.** With this change, package-ci's bundle job is the longer job of most changes
  that run both workflows. Shortening it is the next lever, outside this amendment.

**Effect.**

- **The Amendment 2026-11-10's *Tests*** (`:1914`), "rust-ci's Windows job alone": they now name
  this amendment's job, which is rust-ci's and runs on Windows alone. The rest stands.
- **The Amendment 2026-11-12's *Tests*** (`:2260-2261`) read the Amendment 2026-11-10's *Tests*.
  That reading holds with the job named here. Their point stands: those terms do not reach the
  MSI's install test.
- **The Amendment 2026-11-20** (`:4355-4356`): `cg-setup`'s service test runs in this job.
  install_ac_013's service test and the adoption's stay in the Windows job.
- **The Amendment 2026-11-01, point 4, and its *Effect*** (`:686`) are `cg-agent`'s tests:
  unchanged.
- **CLAUDE.md** names where these tests run: in compensating control 1, in two sentences of
  *Environment facts*, and in the *Local pre-commit gate*'s opening paragraph and Windows CI
  bullet. Their wording goes to Manuel with this amendment.
- **`cg-setup`'s own text** names the job too: its README, the `scm-tests` feature's comment in its
  `Cargo.toml`, and the header of the tests' module, `tests/setup_service/mod.rs`. The change
  that moves the step changes them.
- **No ADR changes.** ADR-0010's Amendment 2026-11-03 and ADR-0008's amendment name the agent's
  tests in the Windows job, and those stay there.
- **No criterion, test, scope or command changes.**

Status stays **Accepted**.

## Amendment 2026-12-05: the setup's host test in three shards, with a gate

**What surfaced it.** Since the Amendment 2026-12-04 (third), package-ci's bundle job has been the
longest job of a change to the agent. In the eight runs from `200aba6` to `637ad8c`, all with the
target's 21 tests, the job took 20.6 to 29.8 minutes:

- **The test step:** its 21 scenarios ran one at a time, about 970 seconds by the sum of each
  scenario's median (`median_seconds` in `.github/ci/shards/package_bundle_host.json`).
- **Before the tests:** the job spends about 4.7 minutes on its checkout, toolchain and pins
  (about 1.5 minutes), the four setups' build (110 to 145 seconds), the setup's version matrix (about
  27 seconds) and the test target's build (about 35 seconds).
- **Four scenarios are most of it,** each by its median:
  - the fresh installation, 257 seconds (223 to 739);
  - the wizard's pending configuration, 187;
  - the wizard's installation and cancellation, 124;
  - the failed upgrades, 79.
- **Each scenario starts from a host it checks is clean** and leaves it clean on every exit path
  (`Host`), so none depends on another's state.

**The probes,** pull requests closed without landing:

- **#198** (run 47460863008) ran, on the merge of `5ea897b` into `477e167`, the bundle job as it is (O)
  beside three layouts of its scenarios:
  - **A3**, three shards that each build the setups as the job does;
  - **A2**, the same in two shards;
  - **B3**, one job that builds the setups and passes them, checked by SHA-256, to three shards.
- **#199** (run 47461345310) tested the gate's semantics on GitHub with a stand-in test binary
  (SPEC-027 Amendment 2026-12-05 (second)).

**What the probes showed.**

- **The same scenarios.** In each attempt of #198, the 21 scenarios passed in every layout and in
  their assigned shards, under the same names as O's, and each layout's gate passed.
- **The wall time of each layout, in minutes.** The probe's jobs build cold: no push to `main` had
  saved a cache under their names.

  | Attempt of #198 | O | A3 | A2 | B3 |
  |---|---|---|---|---|
  | 1 | 24.1 | 13.6 | 18.3 | 16.0 |
  | 2 | 19.3 | 14.0 | 16.7 | 17.3 |
  | 3 | 23.9 | 15.4 | 18.7 | 16.1 |

- **Runner-minutes,** attempt by attempt: O used 24.1, 19.3 and 23.9; A3 39.5, 38.4 and 44.2; A2
  34.2, 31.1 and 34.6; and B3 32.0, 34.0 and 33.5.
- **The change itself, PR #202** (run 47463693868), restored the job's cache. Its package-ci took
  13.7 minutes. Its shards took 9.7, 11.8 and 13.4, and its gate 0.2.
  - One runner took 124 seconds to set up .NET, against 22 to 35 seconds elsewhere.
  - In the eight runs above, before the change, package-ci took 20.6 to 29.9 minutes.

**The amendment.**

1. **The venue.** The setup's host test runs in three jobs, the legs of package-ci's `bundle` job's
   matrix, one per shard, each on a hosted `windows-latest` runner of its own, discarded after the job.
   - **Each shard runs the job's steps as they were:** the checkout; the toolchain and a Rust cache
     saved only by a push to `main` whose job succeeded; the pinned .NET SDK; the pins, their hashes
     and the EULA ID; the four setups' build at the fixture version; and the setup's version matrix.
   - **Then its scenarios,** with the job's inputs and the Amendment 2026-12-04's build, through
     `.github/ci/test-shards.mjs` (SPEC-027 Amendment 2026-12-05 (second)), from the command the job
     ran:

     ```text
     cargo test --config 'profile.test.package.cg-setup.opt-level=3' -p cg-setup --features host-tests --no-fail-fast --test package_bundle_host
     ```

     - **The list:** with `-- --list`. Before it runs anything, the shard stops unless every listed
       test is assigned to exactly one shard by `.github/ci/shards/package_bundle_host.json`, and
       every assigned name is a listed test.
     - **The scenarios:** each of the shard's scenarios in a cargo invocation of its own, with
       `-- --exact <name> --test-threads=1`. A scenario passes only on exit 0, one summary of one
       test passed among the target's, and its own name alone.
   - **The fail-fast setting:** `fail-fast: false`, so that every shard runs to its end.
   - **Burn's logs** are kept as before, in one artifact per shard and attempt.
   - **Its runner's account:** before its tests, each shard checks that its token is an elevated
     administrator's and prints its account, and stops otherwise. The tests install the product and
     create services, which needs that token. Until now no job printed the account: the CI line's
     fourth record left it as a weak point of its review (`docs/handoff-ci-line-4.md`, *The review*).
2. **The assignment.** The manifest is versioned and static. Each shard's scenarios are those
   longest processing time first gives, over the medians of the eight runs above, and they run in
   the target's own order.
   - **A test added to the target** stops every shard until the manifest assigns it. A test removed
     from the target stops them too, until the manifest drops it.
   - **The assignment changes** in a change of its own, from measured times.
3. **The gate.** A job `bundle-gate`, named "The setup on the host", the name the single job had,
   runs on `ubuntu-24.04` with `needs` on the shards and `if: always()`. It fails unless:
   - the shards concluded `success`;
   - each left one complete record of this commit, run, attempt, manifest and command;
   - each test of the target passed exactly once, in its assigned shard (SPEC-027 Amendment
     2026-12-05 (second), item 1).

   It reads only its own attempt's records. A re-run of the failed shards alone therefore fails it,
   and only a re-run of every job, or a run of a new commit, can pass it. For the same commit,
   SPEC-027's tool reads such a pass as `RERUN`, which does not let the commit land: a fix lands as
   a new commit.
4. **Each shard builds its own setups.** No job passes them to another, and the release's dry run
   keeps its own clean build. In #198's three attempts, B3 finished 2.4, 3.3 and 0.7 minutes after A3: its shards wait for the build job, and they still build the test target. It saved 4.4 to 10.7 runner-minutes a run. The repository is public, so those minutes are not billed, and B3 adds an artifact that every shard must trust.
5. **What does not change:**
   - the tests, their assertions, their target, their feature and the Amendment 2026-12-04's
     build;
   - the canary's scan, every place it reads and its reading of the registry (the Amendment
     2026-12-04 (second));
   - each test's refusal to act off a GitHub-hosted runner, its `Host` and its clean-up;
   - the setups' build and its checks;
   - package-ci's other jobs, the local gate and the elevated gate.
6. **Red evidence.** A test added to the target is seen failing on a probe pull request, in the
   shard the manifest assigns it to, as the Amendment 2026-11-12's *Tests* ask.
7. **What reverts it.** A scenario that fails in its shard for a reason of the shard, not of the
   code under test, is a defect of this amendment. For example, it may need a state that another
   scenario used to leave on the one runner. The scenarios go back to one job while it is
   diagnosed.

**What the shards change in how the scenarios run.**

- **Each scenario runs in a test process of its own,** where the job ran all 21 in one.
- **Scenarios of different shards run on different runners.** A scenario's own sequence runs on
  one runner, as before: installation, upgrade, repair, uninstallation, reinstallation.
- **The first canary scan of each runner reads its 8.75 GB cold.** On the one runner only the fresh
  installation paid that. In #198, the two wizard scenarios, each the first scan of its shard in A3 and B3, took 189 to 288 seconds, against 93 to 189 on the one runner. In PR #202 they took 216 and 271 seconds.
- **Each shard tests the setups it built itself from the commit,** with the same commands. Probe
  #198 recorded whether two shards' builds have the same bytes. Two builds of one commit never have the same bytes. Each build of the setup takes a new `CgBuildId` (`deploy/windows/bundle/CyberGuardSetup.wixproj`), which names its packages' cache folders, so that a second build of a version replaces the first, as the target tests. A shard's four setups come from one job's builds, as they did in the single job. A build shared by B3 would not be the release's either, since the release builds its own.

**Residuals.**

- **More runners.** A run holds three Windows runners for the setup's test where it held one, and an
  Ubuntu runner for the gate. During the probes of 2026-12-05 the account ran up to 25 jobs at once,
  18 of them on Windows, and no job of those runs waited more than 13 seconds to start. GitHub's
  documented cap is 20, and a busier hour may queue a shard. In PR #202 package-ci used 47.2 runner-minutes, against 35.4 to 39.6 in the runs of `cb77d3b`, `b6dfc87` and `637ad8c`. Each shard repeats the setup, the build and the version matrix, about 5 minutes.
- **The cache.** The three shards share the job's Rust cache key. On a push to `main` whose key is
  new, the first shard to save it keeps it, and the cache service refuses the others' saves with a
  warning that does not fail them.
- **The timeouts.** Each shard has `timeout-minutes: 40`, and the gate 10. Each shard's timeout
  comes to twice its measured p95 once about ten runs are measured. package-ci's budget in
  CLAUDE.md stays 90 minutes until then, by owner review.

**Effect.**

- **The Amendment 2026-11-12 (second)'s *Tests* and the later amendments** that name package-ci's
  `bundle` job: their test now runs in that job's shards, and their terms stand.
- **CLAUDE.md** states these facts in *Environment facts* and in the *Local pre-commit gate*'s
  *Windows package* and *CI tools* bullets. The change that splits the job updates them.
- **No ADR changes,** for the reason the SPEC-027 Amendment 2026-12-05 (second), item 4, gives.
- **No criterion, test assertion or test target changes.** The command's form and the venue change
  as item 1 states: each scenario in a process of its own, on one of three runners.

Status stays **Accepted**.

## Amendment 2026-12-05 (second): `cg-setup`'s SCM tests in two shards, with a gate

**What surfaced it.** The Amendment 2026-12-05 shortens package-ci's bundle job to about the
longest of its three shards. rust-ci's job for `cg-setup`'s SCM tests, the Amendment 2026-12-04
(third)'s, is then the longest job of a change to the agent:

- it took 16.7 minutes on `637ad8c`'s push (no cache) and 15.8 on probe #201 (its cache restored);
- its 42 tests ran one at a time, 890 seconds in each of three runs;
- the tests wait on the service control manager. Nine of them, each 48 to 162 seconds, make up most
  of the 890: the stop's 75-second bound, the 60-second deadlines, and the observer's windows.

**Probe pull request #201** (run 47463110430, closed without landing) ran the job as it is beside the
target's tests in two shards, on the merge of `ef0b04b` into `c69af78`, in three attempts:

| Attempt of #201 | The job | Shard 1 | Shard 2 | The tests' seconds, the job / the shards |
|---|---|---|---|---|
| 1 | 15.8 | 9.8 | 9.9 | 890 / 912 |
| 2 | 15.9 | 9.4 | 9.6 | 891 / 905 |
| 3 | 15.7 | 9.8 | 9.8 | 889 / 908 |

- **The same tests.** In each attempt the 42 tests passed in the job and in the shards, under the
  same names, and the gate passed.
- **The shards built cold.** No push to `main` had saved a cache under the probe's job name; the
  job restored its own.

**The amendment.**

1. **The venue.** The job `check-windows-setup-scm` runs `cg-setup`'s SCM tests in two shards, one
   per leg of a matrix, each on a hosted `windows-latest` runner of its own, discarded after the job.
   - **Each shard** checks out the commit and checks that its token is an elevated administrator's,
     printing its account, and stops otherwise. It then installs the toolchain, with the job's Rust
     cache, saved only by a push to `main` whose job succeeded.
   - **Then its tests,** through `.github/ci/test-shards.mjs` (SPEC-027 Amendment 2026-12-05
     (second)), from the job's command without its libtest options:

     ```text
     cargo test -p cg-setup --features scm-tests --no-fail-fast --test package_setup_service
     ```

     - The list, with `-- --list`, is checked against `.github/ci/shards/package_setup_service.json`.
     - Each of the shard's tests runs in a cargo invocation of its own, with
       `-- --exact <name> --test-threads=1`. The target's own harness selects as libtest does, and
       prints libtest's report, but `running 1 tests` for one test.
   - **The fail-fast setting:** `fail-fast: false`.
2. **The assignment.** It is versioned and static. Longest processing time first over the tests'
   medians in runs 47454698297, 47451872881 and 47425351047 gives two shards of about 446
   seconds each (`median_seconds` in the manifest). Each shard keeps the target's own order. A test added to or removed from the target
   stops every shard until the manifest says so.
3. **The gate.** A job `check-windows-setup-scm-gate`, named "cg-setup's SCM tests (windows)", the
   name the single job had, runs on `ubuntu-24.04` with `needs` on the shards and `if: always()`.
   It fails unless:
   - the shards succeeded;
   - each left one complete record of this commit, run, attempt, manifest and command;
   - each test passed exactly once, in its assigned shard.

   This is the gate of the Amendment 2026-12-05, item 3, for this target. A re-run of the failed
   shard alone leaves the other without a record for the new attempt, so the gate fails.
4. **What does not change:**
   - the tests, their assertions, their feature and the services they create and delete;
   - each test's refusal to act off a GitHub-hosted runner or beside a service named
     `CyberGuardAgent`;
   - the contractual bounds the tests assert: the stop's 75 seconds and the observer's windows;
   - the agent's service and SYSTEM tests in the Windows job;
   - rust-ci's other jobs, and its triggers, whose path filters gain the runner and the manifest;
   - the local and the elevated gates.
5. **Red evidence.** A test added to the target is seen failing on a probe pull request, in the
   shard the manifest assigns it to. CLAUDE.md's control 1 places that evidence in rust-ci's
   Windows jobs; these shards are such jobs.
6. **What reverts it.** A test may fail in its shard for a reason of the shard, not of the code
   under test. That is a defect of this amendment, and the tests go back to the single job of the
   Amendment 2026-12-04 (third) while it is diagnosed.

**What the shards change in how the tests run.**

- **Each test runs in a process of its own,** where the job ran all 42 in one.
- **Each test has a process ID of its own.** Its services are named `CgSetupTest-<process id>-<n>`,
  as before, so a test's services stay distinct from another's. If a test leaked a service, a later
  test whose process reused that ID could meet its name. That test's creation would then fail and stop it. It
  would not act on the other test's service.
- **Probe #201's shards ran the 42 tests in 905 to 912 seconds in all,** against the job's 889 to
  891, 0.3 to 0.5 seconds more each for its own process.

**The runner's account.** Probe #201's shards printed it. The CI line's fourth record had left it
unread, as a weak point of its review of the Amendment 2026-12-04 (third) (`docs/handoff-ci-line-4.md`,
*The review*):

- the account `runneradmin`, whose SID ends in 500, the built-in Administrator;
- `BUILTIN\Administrators` enabled;
- the high mandatory level, `S-1-16-12288`.

**Residuals.**

- **One more Windows runner** a run, and an Ubuntu one for the gate.
- **The cache.** The two shards share the job's Rust cache key. On a push to `main` whose key is
  new, the first to save it keeps it, and the cache service refuses the other's save with a warning
  that does not fail it.
- **The timeouts.** Each shard's timeout is 30 minutes and the gate's 10. rust-ci's budget in
  CLAUDE.md stays until about ten runs are measured, by owner review.

**Effect.**

- **The Amendment 2026-12-04 (third)'s venue stands,** a rust-ci job of their own, now in two
  shards. Its point 2 stands, but for each test's own process; point 3 is restated by point 5
  here; point 4 stands.
- **CLAUDE.md's *Environment facts*** names the shards and the gate, and its *Local pre-commit
  gate*'s *Windows CI jobs* bullet names the shards. The change that splits the job updates both.
- **`cg-setup`'s own text** (its `Cargo.toml`'s feature comment and its tests' module header)
  says the tests run in a rust-ci job of their own. That stays true.
- **No ADR changes,** for the reason the SPEC-027 Amendment 2026-12-05 (second), item 4, gives.
- **No criterion, test assertion or test target changes.** The command's form and the venue change
  as item 1 states: each test in a process of its own, on one of two runners.

Status stays **Accepted**.

## Amendment 2026-12-05 (third): the release's checks beyond point 2 (#162)

**What surfaced it.** Session 72 recorded what the Amendment 2026-11-14's point 2 does not read, as
debt #162 (`docs/handoff-session-72.md`, the review's *Recorded, not blocking*):

- payloads outside a container;
- a second string table;
- an `MsiEmbeddedUI` or `MsiEmbeddedChainer` table;
- a downloaded package;
- the engine and `wixstdba.exe` against the nuget content.

The job order it also named was settled by the Amendment 2026-11-17, point 2. A check of the release
that refuses more than point 2 states narrows what it accepts, so it is stated here first. The
build has none of these cases today. Read on 2026-12-05, on the release build at `1.2.3` that
Session 105's local gate made of `cb77d3b`:

- **The setup's manifest** (Burn's `manifest.xml`, extracted with the pinned `wix`) has:
  - one `Container`, `WixAttachedContainer`, `Attached="yes"`;
  - four package payloads, the MSI and three `cg-setup.exe`, each `Packaging="embedded"` in it;
  - under `UX`, six payloads with no `Container`: `thm.xml`, `thm.wxl`, `logo.png`, `wixstdba.exe`
    (the `UX`'s `PrimaryPayloadId`), `BootstrapperApplicationData.xml` and
    `BootstrapperExtensionData.xml`.
  - No element has a `DownloadUrl`.
- **The engine.** The setup's PE sections `.text`, `.rdata`, `.data`, `.pdata`, `.didat`,
  `.fptable` and `.reloc`, in that order and of those sizes, are byte-identical to the pinned `wix`
  package's x64 `burn.exe` (`tools/net8.0/any/x64/burn.exe`, the same file as `WixToolset.Sdk`'s
  x64 ones). `.wixburn`, the bundle's data, and `.rsrc`, its resources, differ, as they must. After
  the sections come the attached containers.
- **The `UX`'s files.**
  - `wixstdba.exe` is byte-identical to the entry `wix-ir/wixstdba.exe-1`, the x64 one of three, of
    the library the pinned `WixToolset.BootstrapperApplications.wixext` embeds in its DLL, a zip
    archive. `logo.png` is identical to its `wix-ir/logo.png`.
  - `thm.xml` and `thm.wxl` are identical to `deploy/windows/bundle/theme/CyberGuardTheme.xml` and
    `CyberGuardTheme.wxl`.
  - The two data files are the binder's output.
- **The MSI's tables** are neither `MsiEmbeddedUI` nor `MsiEmbeddedChainer`.
- **The version resources.** The raw executable's, the `cg-setup.exe` asset's and the setup's each
  hold one string table: `040904B0`, `040904B0` and `04090000`. The readers check the first table
  only.

**Amendment.** Point 2's checks gain the following. Each is a check line of the job, run before it
attests, and none installs anything.

1. **One string table.** The raw executable's, the `cg-setup.exe` asset's and the setup's version
   resources each hold exactly one string table, whose strings point 2 checks.
2. **No embedded UI or chainer.** The MSI has no `MsiEmbeddedUI` and no `MsiEmbeddedChainer` table,
   or each is empty. These are two other ways Windows Installer runs code of the package,
   besides the custom actions #158 refused.
3. **Every package payload in the attached container.**
   - The manifest has one `Container`, attached.
   - Each payload outside `UX` is `Packaging="embedded"` in that container.
   - No `Container` and no `Payload` has a `DownloadUrl`.
   - The payloads outside `UX` are the MSI, once, byte-identical to the MSI asset, and copies of
     the `cg-setup.exe` built, each byte-identical to it. Point 2's payload comparisons read every
     payload, not only those with a container.
4. **The `UX`, closed.**
   - Its payloads are exactly six: `wixstdba.exe`, its primary payload, `thm.xml`, `thm.wxl`,
     `logo.png`, `BootstrapperApplicationData.xml` and `BootstrapperExtensionData.xml`.
   - `wixstdba.exe` is byte-identical to the x64 `wixstdba.exe` of the pinned
     `WixToolset.BootstrapperApplications.wixext`: among its embedded library's entries named
     `wix-ir/wixstdba.exe` or `wix-ir/wixstdba.exe-<n>`, the one PE image for x64.
   - `logo.png` is byte-identical to that library's `wix-ir/logo.png`.
   - `thm.xml` and `thm.wxl` are byte-identical to the repository's theme files the build read.
   - A seventh `UX` payload, a DLL for one, would sit beside `wixstdba.exe` when it runs, where
     it could be loaded.
5. **The engine.** The setup's section table names the pinned `wix` package's x64 `burn.exe`'s
   sections, in its order.
   - Each section but `.wixburn` and `.rsrc` has that `burn.exe`'s raw size and is
     byte-identical to its.
   - The entry point is that `burn.exe`'s. So are each compared section's virtual size and
     characteristics, the virtual address of each section before `.rsrc`, and every data
     directory that points before `.rsrc`. Read on the build above, only `.rsrc`'s virtual size and
     the resource directory's size differ.
   - Setup resources that outgrow `burn.exe`'s `.rsrc` move `.reloc` and the image's size, which
     these lines allow: a longer version string or copyright line is the setup's own change.
   - A WiX release that lays the engine out otherwise fails these lines, by design: its pin is a
     reviewed change. Authenticode, when it comes (ADR-0022 Open question 1), adds a security
     directory and a checksum, and its change amends this point.
   - The setup's resources stay checked by point 2's version and copyright lines.
6. **Where the pinned files are read.** The two packages are read from the folder the build's
   restores and `pins/verify-pins.mjs` used: the user's default nuget global packages folder.
   - The build removes `NUGET_PACKAGES` from its steps' environment (the Amendment 2026-11-14,
     point 1, `SCRUBBED_VARIABLES`), so its restores, `pins/Pins.csproj`'s for both packages and
     `dotnet tool restore`'s for the `wix` tool, write there, and the verification hashes that
     folder. The checks ignore `NUGET_PACKAGES` likewise.
   - A run of the check alone, as the local matrix runs it, takes the folder as an option, which
     the local gate passes: the folder its own restore used.
   - A package not found there fails the check.

**Tests.** Each check is seen refusing a case made for it locally before its code lands (CLAUDE.md's
control §1).

- The readers' tests, `deploy/windows/test/release-windows.test.mjs`, take built and synthetic
  inputs: a manifest with an external payload, one with a `DownloadUrl`, and one with a seventh
  `UX` payload; a version resource with a second string table; a theme file or `logo.png` changed; a second MSI payload; a pinned package missing from the folder; a check run with `NUGET_PACKAGES` set, which reads the default folder;
  a zip library without an x64
  `wixstdba.exe`.
- `deploy/windows/test/release-check-matrix.mjs` gains cases made from built files, and its count
  of check lines and its header move with the checks:
  - a copy of the setup with one byte of `.text` changed, refused by the engine's line alone;
  - a copy of the MSI with an `MsiEmbeddedUI` table added through `msi.dll`;
  - a copy of the raw executable whose version resource gains a second string table.
- Package-ci's release job, the dry run, runs the checks on the hosted runner.

**Effect.**

- Point 2's list grows by this amendment's checks.
- **Residuals.** The checks read what the manifest lists and the engine's code and headers. They
  leave the contents of `.wixburn` and of `.rsrc`, beyond point 2's version and copyright lines,
  an entry of the attached container that the manifest does not list, which Burn does not
  extract, and bytes after the attached container, which Burn does not read.
- The `UX`'s two data files are compared with nothing: the binder writes them from
  `Bundle.wxs`, and they hold the standard bootstrapper application's data, not code.
- The release's assets, their names and their contents do not change, and nothing is added to
  the setup, the MSI or the delivery.
- No dependency is added. The library, a zip archive inside the extension's DLL, is read with Node's `zlib`, through a zip reader the script
  gains, and the engine through the script's PE reader, extended to the section table.
- The freeze and Authenticode stay as they are. Packaging is on Manuel's list, as the Amendment
  2026-11-14 says of its points: this lands with his approval of the text, which he gave on
  2026-12-05, in chat: "Ratificó todo".

## Amendment 2026-12-05 (SPEC-029): the Windows notices and the setup's source

**Status.** Proposed by Claude Code on 2026-12-05, with SPEC-029: packaging and the licences' readings are Manuel's. Ratified by Manuel on 2026-12-05, in chat: "Ratificó todo".

**What surfaced it.** Debt #130 and Manuel's posture of 2026-12-05, with his choice of the same day for MS-RL's "source code to that file", "Fuente completo".

**The amendment.**

- The Amendment 2026-11-14, point 2: the MSI's `File` table holds two files, `cg-agent.exe` and `THIRD-PARTY-NOTICES.txt`, the latter byte-identical to the release's notices asset (SPEC-029 §Data contracts §1, notices_ac_002).
- Point 3: the source archive also holds `cyberguard-X.Y.Z/`, the tree of the tag's commit, checked against its tree ID (SPEC-029 §Data contracts §2, item 5).
- Point 4: its five open readings are read the most demanding way, as SPEC-029 §Data contracts §2 states each.
- Points 1, 5 and 6, as the Amendment 2026-11-19, point 11, counts them: the agent job makes and attests a sixth Windows asset, `cyberguard-agent-X.Y.Z-x64-third-party-notices.txt`; `SHA256SUMS` covers eight payload assets, nine with SPEC-023's image sources (SPEC-029 §Data contracts §4); and point 6's static test holds them.
- The setup carries the notices file inside its MSI, and the theme's `Install` page names it (`thm.wxl`); the `UX` of the Amendment 2026-12-05 (third) on the release's checks keeps its six payloads.

**Effect on other sections.** The MSI's other checks, the setup's chain and its unattended runs are unchanged.

## Amendment 2026-12-08: a file-system filter's hold of the 30-second cancellation

**Status.** Proposed by Claude Code on 2026-12-08 for debt #191, with the threat model's Amendment
2026-12-08 (SPEC-024), whose accepted threat it adds. Ratified by Manuel on 2026-12-08, in chat, at
`ead55b7`: "Sí, apruebo ead55b7".

**What surfaced it.**

- **The debt.** Debt #190's diagnosis (Session 114) found that Microsoft Defender's real-time
  protection can make `CancelSynchronousIo`, the call that cancels an operation still waiting after
  its 30 seconds, block for about 9.2 seconds on the migration's rename in install_ac_013's tests.
  The service's purge and adoption and the custody verb cancel the same way (`cg-agent`'s
  `custody::bounded`, `cg-setup`'s `custody::nt`), so it was not known whether the Amendment
  2026-11-05's "cancelled after 30 seconds" held for them: debt #191.
- **The reading.** On 2026-12-08 Session 115 read which objects those paths wait on and who can
  hold an opportunistic lock on them. It measured each shape with a probe of its own, outside the
  repository, unelevated, on Windows 11 with Defender's real-time protection on, asking for the
  cancellation after 1 second:
  1. **Who reaches them.** An ordinary user can open a directory or a file whose own DACL grants
     it nothing, in a directory it may list, with `NtCreateFile` for `FILE_READ_ATTRIBUTES` alone.
     Through that handle it takes a read or a read-handle opportunistic lock, and on a file a batch
     one too. `%ProgramData%` lets every user list it, so this reaches `<P>` itself, closed or not.
     Nothing beneath a closed `<P>` is reached so (`STATUS_ACCESS_DENIED`), and the setup creates
     `<P>` and the data root closed.
  2. **What such a lock makes wait.** A read-handle lock on a directory, taken through a handle for
     its attributes alone, makes a security change, a rename and a deletion of that directory wait.
     An open of it, and the creation or deletion of an entry in it, do not wait.
  3. **Which cancellations a filter held.** The probe renamed or moved a directory 60 times, while
     another handle held one of its entries, written just before, under a read-handle lock. In 11
     of the 60 the cancellation was held for 8.99 to 9.02 seconds, though the holder still held its
     lock when each hold ended, and each of the 11 then failed with an access denial, not as
     cancelled.
     With the entry 3 seconds old, 0 of 15 were held; under concurrent writes of other files, 0 of
     10. The probe also ran 50 operations of the shapes the service's live paths wait in, each under
     a read-handle lock, the directories' locks taken through a handle for attributes alone:
     - a file renamed under its own lock, 20;
     - a file's deletion, 10;
     - a directory's security change, 10;
     - an empty directory's deletion, 10.

     None of the 50 was held: each ended cancelled at the first cancellation. Session 114's one
     wait of about 20 seconds was not reproduced.
  4. **Which paths have that shape.** The service's purge renames nothing, and its adoption renames
     two files. The migration's renames of directories run only in its tests since the Amendment
     2026-11-20, point 2. The custody verb moves `<P>` whole (`aside`) and moves foreign entries,
     which may be directories. An ordinary user who created such a directory can write an entry in
     it just before the move and hold that entry under a read-handle lock.

**The amendment.**

1. **What "cancelled after 30 seconds" states.** This item reads the Amendment 2026-11-05's
   sentence and every text that applies it: the Amendment 2026-11-15, point 4, for the purge; the
   Amendment 2026-11-19, point 3, for the custody verb; and the Amendment 2026-11-20, item 4. An
   operation that Windows makes wait on another process runs on a thread of its own, and is
   cancelled when 30 seconds have passed: the thread that started it then asks Windows to cancel
   that thread's I/O, and asks again every 100 milliseconds for 5 seconds; an operation those
   requests do not end is left to its thread. A file-system filter can hold one of those requests,
   the call itself not returning, and the product sets no bound on a request so held: no further
   request is made, and the operation is not left to its thread, until the call returns. With
   Defender's real-time protection the measured hold of a request was about 9 seconds, and only
   for the rename or move of a directory one of whose entries was just written and is held under
   another process's read-handle lock.
2. **How such an operation fails.**
   - One a request ended fails as one the object's sharing refuses.
   - One left to its thread fails as in use, whether it acted unknown: `cg-agent`'s line says that
     the object is in use by another process, and the custody verb's that the call did not finish,
     48 before any act and 49 after one (point 3).
   - One that ended otherwise while a request was held, with the access denial measured above
     among those ends, fails with the status it ended with, and its line is the one that operation
     gives for that status. A move of the custody verb's that so ends is 49, its line saying that
     the entry cannot be moved, with the NT status.
3. **What bounds a longer hold.** A step whose cancellation request a filter holds longer lasts as
   long as the filter holds it. The bounds that already end a wait for any long step end the wait
   for it, not the held request:
   - the setup observes a start for up to 60 seconds (the Amendment 2026-11-09, item 5);
   - the setup waits up to 300 seconds for a purge start's `STOPPED` (the Amendment 2026-11-15,
     point 3.5);
   - the service's stop keeps its 60-second deadline (§Operational §3);
   - the custody verb, an operator's command, waits.
4. **Tests.** install_ac_013's tests bound how long a cancelled wait took by ten times their
   1-second wait, and their harness waits for a start or a pass to return for twenty times that
   wait. The first bound gains one held request, of up to 15 seconds, and the harness's wait gains
   two (debt #190). No test asserts that a filter holds a request or does not: the host's filters
   decide it.

**Effect.**

- The texts item 1 names read with it. No exit code, line, setting, dependency, privilege, ADR or
  product code changes.
- The threat model's §1 gains the filter's hold, and its accepted threats gain a filter that holds
  longer (its Amendment 2026-12-08 (SPEC-024)).
- Debt #191 is closed by this amendment, with that accepted threat as its residual. Debt #190
  closes with item 4's change to the tests, which lands after this amendment.

Status stays **Accepted**.

## Amendment 2026-12-24: which control stopped the service, and an entry Windows did not take

**Status.** Claude Code's, inside the accepted ADRs. The service accepts the same controls, depends on
the same services and writes the same entries.

**What surfaced it.** The hardware lab of 2026-12-20, whose experiment E6 reached a real `SHUTDOWN`, one of
the service paths of debt #145, and found the two defects below. CLAUDE.md *Delivery priorities
(2026-12-15)* holds this SPEC's amendments except for a defect the lab finds in it.

- The agent's file log says `shutdown signal received` for a `STOP` and for a `SHUTDOWN` alike, so it
  does not tell an operator who stopped the service from a Windows that was shutting down.
- E6 shut Windows down five times, and one of the stops left its entry 1001 in the Application log. Of
  the other four, one left no end in the file log either. The agent does not check whether Windows took
  an entry, so its own log says nothing about the others. The second Amendment 2026-11-01, item 4,
  lists 1001 without that limit.

**The amendment.**

1. **The control.** When the service begins its stop, the file log has one `info` line,
   `service stop requested`, whose `control` is `stop` or `shutdown`: the first of the two
   that the SCM sent. The control handler still only signals; the line is written by the task that ends
   the work, before the stop's other lines. A stop the service begins itself because its file log keeps
   failing to write (code 13) has no such line.
2. **An entry not written.** For each entry it could not write, because the source did not open or
   Windows refused the entry, the file log has one `warn` line, `Application log entry not written`,
   with the entry's `event_id` and the `win32_code`. While the file log is not open, before `RUNNING`
   or after code 13, nothing says it. The stop's outcome, its code and its time do not depend on it.
3. **The entries at a shutdown of Windows.** Windows can end the Event Log service before the agent's
   stop ends. Entries 1001 to 1003 are then best effort, and their absence is not evidence of a failed
   stop: the stop is read from the file log. Windows can end the agent too before its stop does, and
   that log then has no end of it. This reads the second Amendment 2026-11-01, item 4.

**Acceptance criteria.**

- **install_ac_018.** The line of point 1 names `stop` after a `STOP` and `shutdown` after a
  `SHUTDOWN`, comes once, before `shutdown signal received` where the stop logs that line (a stop
  during the enrollment logs none), and stays the first control's when a second one follows;
  a stop the file log's failure began writes none. The real `STOP` is asserted in rust-ci's Windows
  job, with install_ac_007's service test; no job shuts Windows down, so the rest is asserted on the
  code between the handler and the work.
- **install_ac_019.** With a source that did not open, writing an entry leaves the `warn` of point 2
  with the entry's id and the code that opening it gave, and writing it does not fail the caller.

**Considered and left out.** A dependency of the service on `EventLog`, and accepting
`PRESHUTDOWN`, would each give the entries more time at a shutdown. Both change what the package
installs or what the service accepts, and are Manuel's.

**Effect.** Two log lines. No exit code, entry, control, setting, privilege or dependency changes. This
amendment is a document change: until the code that implements it lands, the agent logs as before.

Status stays **Accepted**.

## Amendment 2026-12-25: the service is told of a shutdown before the others

**Status.** Ratified by Manuel on 2026-12-25 ("Doy si a todo y sigo tus recomendaciones en lo demás").
What the service accepts is his (Amendment 2026-12-24, *Considered
and left out*); he deferred it to this batch on 2026-12-24 (debt #207).

**What surfaced it.** The lab's experiment E6. At a shutdown Windows gives every service together
`WaitToKillServiceTimeout`, 5 seconds on both PCs of the lab, while this service's stop may take 60:
what it had not sent or recorded by then is lost, and one shutdown left no end in the log at all.
A service that accepts `PRESHUTDOWN` is told first, and the shutdown waits for it up to a time of its
own: 10 seconds since Windows 10 version 1703 unless the service sets another (Microsoft,
*SERVICE_PRESHUTDOWN_INFO*).

**The amendment.**

1. **The controls.** Once `RUNNING`, the service accepts `STOP`, `SHUTDOWN` and `PRESHUTDOWN`
   (§Operational §3). A `PRESHUTDOWN` begins the same stop, in the same order. Windows sends no
   `SHUTDOWN` to a service that stopped at its `PRESHUTDOWN`; one that comes because the stop did not
   end changes nothing.
2. **Its time.** From a `PRESHUTDOWN` the stop has 9 seconds in all, 8 of them for the run, in place
   of 60 and 58, so that the service reports its outcome before Windows goes on. The final request
   gets what is left of the 8. A stop that does not end is code 12 and entry 1003, whose text names
   the 9 seconds. A `STOP` keeps its 60.
3. **Windows' default stands.** The setup sets no time-out, so the package installs what it installed
   and no repair or upgrade has a setting to keep. A shutdown or a restart of the computer can take up
   to 10 seconds more than today, when the server does not answer; with a server that answers, the
   time of one request.
4. **The control's name.** The line `service stop requested` (Amendment 2026-12-24, point 1) has a
   third value of `control`, `preshutdown`.

A shutdown with Windows' fast startup hibernates the services instead of stopping them, so none of
this applies to it and the agent goes on when the computer starts.

**Acceptance criteria.**

- **install_ac_018**, amended: the line names `preshutdown` after a `PRESHUTDOWN`, and stays the first
  control's when a `SHUTDOWN` follows.
- **install_ac_020.** `RUNNING` accepts the three controls, read from the SCM in rust-ci's Windows job.
  A stop begun by `PRESHUTDOWN` ends within 9 seconds with a server that never answers, and reports
  code 12 under the default request timeout, 10 seconds. Only Windows can send that control, so the stop is asserted on the code behind the
  handler, and on a real machine: E6's restart, `shutdown /s` and Start menu shutdown, each repeated
  with the server up and with it unreachable, with the time each took.

**Discarded.** A longer time of the service's own, such as 60 seconds: it would make every shutdown
without a server a minute longer, and the setup would have to set it. A dependency on `EventLog`, as
the Amendment 2026-12-24 says.

**Effect.** §Operational §3's "accepts STOP and SHUTDOWN" and the second Amendment 2026-11-01, item 3's
"`STOP` and `SHUTDOWN` and no other control" and its deadline read as points 1 and 2; the tests that
assert that pair change with the code. The entries at a shutdown stay best effort. Debt #207 closes with the
code and the readings on the machine.

## Amendment 2026-12-25 (second): the command key, the local release and the isolation at an uninstallation

**Status.** Ratified by Manuel on 2026-12-25 ("Doy si a todo y sigo tus recomendaciones en lo demás").
The command key's input is a deployment contract, his; he chose its
route on 2026-12-16 ("La da el instalador (Recomendado)", ADR-0023 Open question 1). It lands with
SPEC-037.

**What surfaced it.** ADR-0023 asks three things of this SPEC: a setup input for the server's command
key, which an agent that v1 installed receives with its upgrade; a verb that lifts an isolation on the
host; and an uninstallation that leaves none. No route of the setup gives an enrolled endpoint an
input today: a bootstrap file is refused there (30), the dialog does not show, and the adoption
refuses a host with an identity.

**The amendment.**

1. **The input.** The setup takes the bundle variable `CG_COMMAND_KEY`, not persisted, on every route:
   an installation, an upgrade and the installed setup's rerun. Its value is empty, which leaves the
   endpoint as it is; the server's public key as `command-key.js` prints it, 43 characters of
   base64url that decode to a valid Ed25519 public key (SPEC-037 §Data contracts §6); or `none`, which
   removes the pin. Any other is 24 before anything changes. The key is public, so the command line
   may carry it. The bootstrap file keeps its five keys.
2. **The wizard** gains one field, *Command key (optional)*, on the routes that show it, with the same
   check. The dialog says that without it the endpoint takes no order from the server.
3. **Its way to the agent.** Preflight writes the value in `setup-attempt.json`, whose record gains
   the member `command_key`. Configure passes it to the service as the start argument
   `--command-key=<value>`, after the adoption's when there are any, and alone on an enrolled or a
   pending endpoint. During `START_PENDING`, with the instance lock held and after any adoption, the
   service writes it as SYSTEM to `response.json` (SPEC-037 §Operational §7), and then starts as any
   other start does:
   - the key it already has changes nothing;
   - another key replaces it, and the last sequence and the accepted orders, which were the older
     key's, go with it;
   - `none` removes the pin and keeps the rest with the id of the key it belongs to, so that the same
     key given again takes no order twice;
   - a change is a `warn` line with the two ids, once the file log is open;
   - an isolation in force stays, whatever the key.

   With a purge's argument, given twice, or of another form, it is code 2. A write that fails is code
   5. Only the holders of the service's start right, SYSTEM and Administrators, can pass it. No
   message from the server ever changes the pin.
4. **The file.** `response.json` and its temporary `response.json.rewrite-tmp` join the data root's
   names. The purge removes them, after `agent.toml` and before the identity; the custody verb counts
   them as the product's; a default uninstallation keeps them with the rest. The service refuses, with
   code 2, an `agent.toml` with a `[response]` table, which only a console run reads (SPEC-037
   §Operational §7).
5. **The local release.** `cg-agent.exe` gains `--release-isolation`, alone on its command line
   (SPEC-037 §Operational §9): 0 when nothing of the product's filters is left, 9 without elevation,
   and the new code 16 when Windows refuses, with its Win32 code on the error stream.
6. **The uninstallation.** The purge step removes the isolation's filters, whatever `CG_PURGE` is, when
   both hold: its `--action=` is 4, Burn's uninstallation; and the agent's executable in place has
   this setup's own version. `cg-setup` calls the filtering platform itself. So an isolated host stays
   isolated in every other run of the step: its installation, which has no `--action=`; Burn's
   rollback of it when an upgrade's configure fails, whose action is 6; an administrator's own
   `cg-setup purge` without an action; and the uninstallation of a setup that an upgrade replaced,
   which finds the newer executable. A removal that fails is the new code 50, before
   anything else changes: it stops the uninstallation with the product installed, so that no host is
   left cut and without an agent. The runbook then gives point 5's verb.
7. **What runs none of our code.** A removal of the MSI by `msiexec`, an uninstallation with
   `-unsafeuninstall`, whose action is not 4, or one that fails after the service is gone, leaves the filters until the next start of Windows, which no longer enforces the
   filters of a provider whose service does not exist (SPEC-037 §Operational §5). The runbook says to
   release first, or to restart.

**Acceptance criteria.**

- **install_ac_021 (the key's routes).** In rust-ci's SCM tests: a start with `--command-key=` pins
  the key on a fresh, a pending and an enrolled endpoint, with the identity and `agent.toml`
  unchanged; the same key again writes nothing; another replaces it and clears the sequence; `none`
  removes it, and the first key given again after `none` finds the last sequence it had; each
  malformed form is code 2 and changes nothing. In `package-ci`'s bundle job: a setup
  with `CG_COMMAND_KEY` leaves the agent sending that key's id, on an installation and on an upgrade;
  without it an upgrade keeps the pin; a malformed value is 24 with nothing changed.
- **install_ac_022 (the verb).** Its codes 0 and 9, and its refusal of any other option beside it,
  on every host; its removal and 16 with SPEC-037's response_ac_009.
- **install_ac_023 (the uninstallation).** In `package-ci`'s bundle job, on filters of the product's
  provider that a test adds with a condition no traffic meets, so that the runner keeps its network:
  an uninstallation leaves none; an upgrade leaves them all, and so does one whose configure fails;
  one whose removal is made to fail exits 50 with the product installed and running.

**Discarded.** The key in the bootstrap file: an enrolled endpoint takes none, so an upgrade would
need a second route. A staged file, as the anchor's: the adoption refuses an enrolled endpoint, and a
public key needs no custody on its way. Removing the filters on every run of the purge step: an
upgrade would release an isolated host.

**Effect.** §Data contracts §2's layout and §3's operator inputs gain the file and the variable. The
Amendment 2026-11-09, item 2's variables and item 6's start arguments, the Amendment 2026-11-10's
record, the Amendment 2026-11-15, point 3's "Not given, it reads nothing under `<P>`" (still true: the
filters are not under `<P>`) and point 5's names, and the Amendment 2026-11-16, point 1's exit 0 read
with points 1 to 6. A second build of the same version, which only a developer installs, releases the
host. §Context's "it adds no sensor or remote command channel" is a record of F2: the channel is
SPEC-037's. No account, privilege, dependency or service setting changes.

## Amendment 2026-12-25 (third): the command key and the isolation, in the cases the text left open

**Status.** Claude Code's, inside the two amendments Manuel ratified that day. No input, code, route or privilege is added.

**What surfaced it.** The implementation of the second Amendment 2026-12-25 and of the first.

**The amendment.** The points are the second Amendment's, unless said.

1. **The record (point 3).** `setup-attempt.json` stays at format 1, and `command_key` is in it only when a key was given. A record without it is the one earlier setups write and read.
2. **Its way to a running service (point 3).** Preflight stops the service, as on every route, and Configure's own start carries the argument. If another program started the service in between, that start is refused and Configure exits 41, so a key that did not arrive never passes for one that did.
3. **The start with a key (point 3)** takes the instance lock, reads the layout of the data directories and checks them, and only then writes the key: 1 or 10 of the lock, 13 of the directories and 5 of a migration's leave `response.json` as it was, and so does code 2 for a console installation's layout. What the start reads after it, the configuration (2), the anchor (6) and the identity (5), can still stop it with the key already written, which harms nothing: the key is the one the operator gave. A `response.json` that is not SYSTEM's alone is replaced by one with the key given; with `none` it is left, since the agent already takes no key from it.
4. **The wizard (point 2).** The field's label is *Command key (optional, CG_COMMAND_KEY)*, with what `none` does, in the form of the dialog's others. A pending host's choice to keep its configuration takes the key too. A value typed wins over `CG_COMMAND_KEY`; an empty field leaves the variable's.
5. **The order of 24 (point 1).** It comes with the inputs: what the state of the host refuses comes before it (22, 27, 28, 30), and 26 and 29 after. Nothing has changed at any of them.
6. **The custody verb (point 4)** reads `response.json` as it reads the identity: an administrator cannot read its owner, so it is the agent's beside a mark of SYSTEM's and foreign without one.
7. **The uninstallation (point 6).**
   - An agent's executable that is missing, or whose version cannot be read, does not meet the condition: nothing is lifted and no 50 is answered, and an isolated host stays cut until Windows restarts (point 7). Refusing instead would leave a damaged product that can be neither repaired nor removed.
   - When the condition holds, code 50 is also the answer when the filtering platform cannot be opened, with its service, the Base Filtering Engine, stopped. It then stops the uninstallation of an isolated host or not, since nothing can say whether filters are left.
   - The filters go first, while the agent still runs. An `isolate` obeyed between that and the removal of the service leaves the host cut until Windows restarts, which is how an uninstallation that meets the condition and fails after the service is gone (point 7) can still leave filters; a purge refused or cut short after it (26, 27, 28, 31, 40, 46 or 47) leaves the product installed and the host released, which the agent reports as `released_locally`.
8. **A `SHUTDOWN` with no `PRESHUTDOWN` before it** (the first Amendment 2026-12-25), which can reach a service that became `RUNNING` between the two, keeps the 60 and 58 seconds; Windows ends it at its own time.

**Effect.** install_ac_021 and install_ac_023 assert points 1 to 7 where a test can hold them. The runbook has point 7's cases. Status stays **Accepted**.

## Amendment 2026-12-26: WSL is given back at an uninstallation, and what `msiexec` leaves

**Status.** Proposed by Claude Code and ratified by Manuel on 2026-12-26 ("Si"). It amends by scope the
second Amendment 2026-12-25, points 5 to 7, and the third, point 7. It lands with SPEC-037's
Amendment 2026-12-26.

**What surfaced it.** The lab's experiment E15 found that an isolation does not cut WSL with mirrored
networking. From SPEC-037's Amendment 2026-12-26 on, an isolation also turns WSL off, with the policy
value `AllowWSL`, and records what was there. The setup lifts an isolation at an uninstallation, so it
has to give that back too. CLAUDE.md *Delivery priorities (2026-12-15)* holds this SPEC's amendments
except for a defect the lab finds in it. This defect is the isolation's, and the setup performs its
end: Manuel's "Si" is also to this text not being held.

**The amendment.**

1. **The uninstallation's step** (the second Amendment, point 6). Under the same two conditions, it
   removes the filters and then gives WSL back as SPEC-037 says (its Amendment 2026-12-26, point 5):
   only where the value is still our 0, from the record in `HKLM\SOFTWARE\CyberGuard\Agent\Isolation`,
   which then goes. `cg-setup` does it itself, and starts no process.
   - **No record means nothing to do.** A host that was never isolated has none, so WSL does not stop
     its uninstallation, unless Windows does not let the setup read whether there is one.
   - **It does not depend on finding filters.** A step that finds none and finds a record gives WSL
     back: an earlier try, or a release, may have removed the filters alone.
   - **Code 50** is also the answer when WSL cannot be given back, or when Windows does not let the
     setup read whether there is a record. The uninstallation stops with the product installed, and
     its line says that the filters are gone and WSL is still off. The step's "nothing else was
     changed" (`agent/cg-setup/src/verbs.rs:307-314`) is for the filters' refusal alone. Run again,
     it tries again, and ends 50 again while the record is there. An agent that runs tries too, at
     each reading.
2. **Every other run of the step** leaves WSL as it leaves the filters: an installation, an upgrade, a
   repair, their rollbacks, and an administrator's own `cg-setup purge`.
3. **The local release** (point 5): `--release-isolation` exits 0 when neither a filter nor a record is
   left, and 16 when Windows refuses either. Its line says which.
4. **What runs none of our code** (point 7): a removal by `msiexec`, `-unsafeuninstall`, and an
   uninstallation that fails after the service is gone; one whose step does not meet the two
   conditions, and one during which the agent obeys an `isolate` after the step (both, the third
   Amendment, point 7). So does an uninstallation, or a local release, that comes while a 0 the agent
   wrote is still on its way: it lands after them, with no record (SPEC-037's Amendment 2026-12-26,
   *What it still does not cover*). Windows stops enforcing the filters at its next start. It goes on obeying the
   value, which names no service. **WSL stays off, for every user, until one of these:**
   - An administrator runs the runbook's command, which removes the value and the record together. A
     record left behind would make an agent installed later take a 0 that someone else wrote for ours.
     The runbook says to look first at the record: where it says that the value was 0 before, or where
     the organization turns WSL off by a policy, only the record goes.
   - The agent is installed again, and the host is released, by an order or with the verb. The filters
     are still there after a restart, though Windows does not enforce them (SPEC-037's second Amendment
     2026-12-25, point 9), so the agent does not take the isolation for ended by itself.
   - The agent is installed again and uninstalled with its setup.
5. **A rollback to an agent older than this amendment** leaves the same, when the isolation was ordered
   during the upgrade that failed: that agent releases the filters and does not know the record. The
   same command ends it.

**Acceptance criteria.**

- **install_ac_022 (the verb)** gains, with SPEC-037's response_ac_009: 0 only with no record left, and
  16 with its line when WSL alone is left.
- **install_ac_023 (the uninstallation)** gains:
  - in `cg-setup`'s tests, on keys of the test's own and never the computer's policy: a record with no
    filter is given back; without a record nothing is read as a failure; a value that cannot be given
    back, and a record that cannot be read, are 50, with the line of point 1, and no purge runs; no
    other run of the step touches it;
  - in `package-ci`'s bundle job, on the runner's own policy: an uninstallation leaves neither value
    nor record, and gives back a former 1; an upgrade, and one whose configure fails, leave both; one
    whose giving back is made to fail exits 50 with the product installed, and 0 when it is run again
    with the cause gone.
- **On the lab machine:** SPEC-037's E15, step 6, `msiexec` and the runbook's command.

**Discarded.** An uninstallation that goes on when WSL cannot be given back, with a line in the log:
nobody reads that line, and the product that could mend it is gone. A step of the MSI's own, which
`msiexec` would run too: the package would gain a custom action that runs elevated, for a removal that
the runbook already asks not to do on an isolated host.

**Effect.** The runbooks change with the code: `install.md`, *Release an isolated endpoint on the host*,
*An endpoint that is isolated* and code 50 (`docs/operations/install.md:819-825`, `:966-979` and
`:1005`), and `response.md`, *An isolated host whose agent was removed*
(`docs/operations/response.md:251-258`). No code, input, service setting, account or privilege is
added, and the MSI installs what it installed. Until SPEC-037's code lands, the setup does as before.

Status stays **Accepted**.

## References

- [ADR-0008](../adr/0008-etw-crate-selection.md) — the startup reclaim of the agent's ETW session; its Amendment 2026-11-02 makes it depend on the instance lock.
- [ADR-0010](../adr/0010-agent-privilege-model-mvp.md) — packaging supersession and privilege baseline; its Amendment 2026-11-02 refuses tokens that control ETW outside its model.
- [ADR-0022](../adr/0022-single-node-production-deployment.md) — deployment, F2 and release limits.
- [SPEC-002](SPEC-002-agent-enrollment.md) — identity and accompanying custody amendment.
- [SPEC-017](SPEC-017-agent-capture-normal-run-path.md) — existing secure runtime and shutdown ordering.
- [SPEC-023](SPEC-023-production-deployment.md) — server TLS, trust distribution and release.
- [Release protection](../security/release-protection.md) — active version-tag freeze.
- [FireGiant: About the WiX Toolset](https://docs.firegiant.com/wix/) — the lifecycle table: consumer security fixes for v5 end on 2026-02-05 and for v6 on 2027-02-05.
- [FireGiant: Open Source Maintenance Fee](https://docs.firegiant.com/wix/osmf/) — OSMF EULA v1.1, EULA ID `wix7`, the US$10,000 threshold and how acceptance is given.
- [nuget.org: the `wix` 7.0.1 package's licence](https://www.nuget.org/packages/wix/7.0.1/License) — the OSMF EULA v1.1's text: §1 the fee, §2 its payment, §3 the source under MS-RL, §4 the Binary Release and its redistribution under MS-RL.
- [Microsoft: ProductVersion](https://learn.microsoft.com/en-us/windows/win32/msi/productversion) — three fields and numeric limits.
- [Microsoft: service state transitions](https://learn.microsoft.com/en-us/windows/win32/services/service-status-transitions) — SCM status protocol.
- [Microsoft: machine-scope DPAPI](https://learn.microsoft.com/en-us/windows/win32/seccrypto/example-c-program-using-cryptprotectdata) — a readable blob is decryptable by other local users.
