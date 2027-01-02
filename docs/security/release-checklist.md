# First release checklist

**Status:** written at commit `39e98c4` (`main`, 2026-12-15). Each line's state is its state at
that commit, and changes as the work does: the session that moves an item updates its line and
names the evidence. Lines marked **[Owner]** wait for Manuel's decision, and lines marked
**[Counsel]** for his lawyer's reading. No release has been published, and this document grants no
permission to publish one: that is Manuel's explicit approval alone
(`docs/security/release-protection.md:51-56`).

This list gathers, for the first public release, what the accepted documents already require and
where the evidence of each item lives. It adds no requirement of its own: each line cites its
source. The order to sale it follows is the roadmap's *The remaining order to sale*, steps 6 to 9
(`docs/product/roadmap.md:598-806`).

States: **Done** (the evidence exists), **Open** (work remains), **Owner** (waits on a decision
of Manuel's), **Per release** (done for the release's own commit and run, not before).

## 1. What the release contains

| ID | Item | Required by | Evidence lives in | State |
|---|---|---|---|---|
| RC-01 | F2, F3 and F4 landed: the agent's installer and service (SPEC-024), the dashboard's pages (SPEC-026), the agents' certificate renewal (SPEC-025) | `docs/adr/0022-single-node-production-deployment.md:69`; `docs/security/release-protection.md:3-4`, `:43` | `docs/product/roadmap.md` §F and *The remaining order to sale*; the handoffs it names | Code landed; F2's endpoint validation is step 7 (RC-04) |
| RC-02 | Step 6, release preparation: the protection of `main` (debt #181); the release sizing on SPEC-023's Linux baseline (debts #187, #188); #125, #130, #113, #162 and #42, closed | `docs/product/roadmap.md:701-784` | `docs/debts.md` (open and closed rows); the sizing note `docs/product/sizing-note.md` | Open: #181 (`docs/debts.md`, *Open debts*); #187 and #188 wait for E1 |
| RC-03 | The threat model's risks that no delegation accepts are accepted or controlled: R6 and R7 accepted for the first release, R10 closed | `docs/product/roadmap.md:868-883` | `docs/security/threat-model.md:903-985` | Done |
| RC-04 | Step 7's exit: every row of *What step 7 must show* has its evidence (install_ac_003, 006, 007, 008 and 016; debts #59, #145, #50 and #167; SPEC-024's Open questions 4 and 5; the setup's readings with a real elevation prompt; R18; the ACL policy and service-account readings; #61; E13) | `docs/product/validation-plan.md:17-36` | The handoff of each campaign step (`docs/product/validation-plan.md:519-539`) | Open: the lab waits on Manuel's preparation checks (`docs/handoff-session-121.md:319-330`) |
| RC-05 | The release's version: a tag `v<major>.<minor>.<patch>` within MSI's limits, checked before any job pushes, attests or publishes | `.github/workflows/release.yml:20-23`, `:32-58`; SPEC-024 install_ac_015 (`docs/specs/SPEC-024-agent-installer-service.md:347`) | The release run's `version` job | Per release |
| RC-30 | Something reads the command line and the user of a process before a release captures them: a rule of roadmap §B3, or the AI's triage in a version whose AI has passed (RC-31) | `docs/specs/SPEC-021-agent-process-command-line-and-user.md` §Operational §8; `docs/specs/SPEC-040-command-line-rules.md` §Operational §3; `docs/security/release-protection.md` (*Before a release captures command lines*) | The publishing change, which names the rule or the triage and the commit that landed it | Open: the capture is on `main`, and nothing that a client uses reads the user's SID: the triage passed on 2026-12-31 and no client turns it on yet; Manuel decides before the release (SPEC-040 *Open questions* 5). Met for the command line alone: 23 rules read it (`rules/windows/`) |
| RC-31 | Whether this version's AI has passed its evaluation: `services/ai/evaluation.json` is there, reaches the bar and names the tag's own question set and one digest of its own filter, checker, list, message and rating. It holds the AI and not the release: a version whose AI has not passed is released with its AI off. When it has passed, the vendors' terms are read again before the release | `docs/specs/SPEC-039-ai-triage.md` §Operational §13; `docs/adr/0024-ai-analyst-on-hosted-models.md` §9 and *Consequences* | The record in the tagged tree, or its absence; the sender's line at its start | Per release. Passed on 2026-12-31, for `cloudflare/clef-2`; before a release that carries the record, SPEC-039's triage_ac_021 (the pace and the disk) is written in the sizing note |

## 2. Gates on the commit to be tagged

| ID | Item | Required by | Evidence lives in | State |
|---|---|---|---|---|
| RC-06 | CI `ALL GREEN` for the commit | `CLAUDE.md:84` (*CI monitoring*) | The verdict tool's report in the session's ledger and handoff | Per release |
| RC-07 | Every change of the tagged tree to the capture or detection paths landed with a green elevated gate, run on its tree or carried to it under the rule of evidence validity | `CLAUDE.md:296` (*Compensating controls* §4), `:415`, `:443`, `:447-473` (*Elevated gate evidence validity*) | The handoff of each such change, with the gate's literal output | Per release |
| RC-08 | `dependency-audit` green on the commit, its weekly run included | `docs/security/dependency-review.md:11-40` | The workflow's run on the commit | Per release |
| RC-09 | The release's dry runs green: `deploy-ci` builds the images with their SBOM and provenance attestations and the bundle; `package-ci` builds and checks the Windows assets; neither pushes nor attests | `.github/workflows/release.yml:16-17`; `docs/specs/SPEC-023-production-deployment.md:279`, `:333` (deploy_ac_019's dry-run half) | The two workflows' runs on the commit | Per release |
| RC-10 | Licences: the production pnpm dependencies, the agent's runtime crates and the NuGet pins pass the allowlist; the report `licences-<version>.md` is a release asset | `docs/specs/SPEC-023-production-deployment.md:278`; `.github/workflows/release.yml:60-96` | The release run's `licences` job and its asset | Per release |
| RC-11 | Third-party notices and corresponding source: notices_ac_001 to notices_ac_008 | `docs/specs/SPEC-029-third-party-notices-and-sources.md:124-135` | `package-ci` and `deploy-ci` runs; the release assets `cyberguard-agent-<version>-x64-third-party-notices.txt`, `wix-<release>-source.tar.gz` and `cyberguard-image-sources-<version>.tar` | Code done (debt #130 closed); per release |
| RC-12 | **[Counsel]** A lawyer reads the notices and MS-RL's readings before the first sale | `docs/specs/SPEC-029-third-party-notices-and-sources.md:51`; `docs/product/roadmap.md:879-880` | A written opinion kept by the owner | Owner |

## 3. Decisions and purchases before publication

| ID | Item | Required by | Evidence lives in | State |
|---|---|---|---|---|
| RC-13 | **[Owner]** Authenticode: the certificate bought and the setup, the MSI and the executables signed. The release workflow has no signing step today; adding one is a change under SPEC-024 and the threat model. Step 7 then runs E2's installation, E4's SmartScreen reading and E13's WDAC again with the signed setup | `docs/adr/0022-single-node-production-deployment.md:167`; `docs/product/roadmap.md:878-879`; `docs/product/validation-plan.md:535-536` | The purchase record; the amendment and its code; the step-7 handoff | Owner: decided to buy before the release, not bought |
| RC-14 | **[Owner]** An SBOM of the Windows assets, or the recorded decision not to publish one. The images' SBOM attestations exist | `docs/product/roadmap.md:706`; `docs/specs/SPEC-029-third-party-notices-and-sources.md:54`; `docs/specs/SPEC-024-agent-installer-service.md:2867` | The decision in a handoff, or the change that publishes it | Owner |
| RC-15 | **[Owner]** The security contact works: `contacto@cyberguard.es` read, with cover; the commitments of `SECURITY.md` confirmed | `SECURITY.md:16-18`; `docs/product/roadmap.md:880-881` | The owner's confirmation | Open |
| RC-16 | **[Owner]** The explicit approval of the release, naming the version and the commit | `docs/adr/0022-single-node-production-deployment.md:69`; `docs/security/release-protection.md:51-52` | Manuel's words, quoted with their date in the handoff and in the publishing change | Owner |

## 4. Publication

| ID | Item | Required by | Evidence lives in | State |
|---|---|---|---|---|
| RC-17 | The tag freeze re-read, and the smallest deliberate change that permits this tag made; no standing bypass | `docs/security/release-protection.md:51-56` | The publishing change, with the ruleset read back through the REST API | Per release |
| RC-18 | The tag pushed and every job of `release.yml` green: version, licences, agent, agent-linux, images, bundle, publish | `.github/workflows/release.yml:33-394` | The run's URL in the handoff | Per release |
| RC-19 | The release carries the eleven payload assets and `SHA256SUMS` | `.github/workflows/release.yml:382-390` | The GitHub Release | Per release |
| RC-20 | deploy_ac_019's release half: `gh attestation verify` on each image, on the bundle and on the agent's executable, recorded in the handoff; the installation runbook's checks, which also verify the setup, pass | `docs/specs/SPEC-023-production-deployment.md:333`; `docs/operations/install.md:92-107`; `docs/security/release-protection.md:47-48` | The handoff, with the commands' literal output | Per release |
| RC-21 | Each image package on GHCR set to public, once, by the repository's owner | `docs/specs/SPEC-023-production-deployment.md:280` | The packages' settings | Owner, once |
| RC-22 | The release policy that replaces the freeze still refuses the update and deletion of version tags | `docs/security/release-protection.md:54-55` | The ruleset read back | Per release |
| RC-23 | `SECURITY.md`'s *Supported Versions* table names the release | `SECURITY.md:22-28` | The commit that updates it | Per release |

## 5. After publication

| ID | Item | Required by | Evidence lives in | State |
|---|---|---|---|---|
| RC-24 | deploy_ac_020: the timed installation from the published bundle to an enrolled agent the dashboard shows, under 30 minutes on a fresh host; delivers MVP criterion 7 | `docs/specs/SPEC-023-production-deployment.md:296`, `:334`, `:338` | The handoff, with the time | Open |
| RC-25 | deploy_ac_021's endpoint steps, validated elevated | `docs/specs/SPEC-023-production-deployment.md:335`; `docs/security/release-protection.md:44-45` | The handoff | Open |

## 6. Before the sale

| ID | Item | Required by | Evidence lives in | State |
|---|---|---|---|---|
| RC-26 | The client-simulation run | `docs/product/roadmap.md:803` | Its handoff | Open |
| RC-27 | **[Owner]** A penetration test, by a tester the owner chooses, and the disposition of each finding | `docs/product/roadmap.md:803`, `:882-883` | The report and the dispositions | Owner |
| RC-28 | **[Owner] [Counsel]** The buyer's documents reviewed: [data-inventory.md](data-inventory.md), [security-overview.md](security-overview.md), [product-incident-response.md](product-incident-response.md), the data-processing statement and the erasure and retention position | `docs/product/roadmap.md:803-806` | The reviewed versions | Open: drafts at this commit |
| RC-29 | **[Owner] [Counsel]** The commercial licence and terms. The repository stays Apache-2.0 until then | `docs/product/roadmap.md:882-883`; `docs/specs/SPEC-029-third-party-notices-and-sources.md:52` | The signed terms | Owner |

## Known gaps a buyer will ask about

Not release gates in the accepted documents, but open at this commit and named in
[security-overview.md](security-overview.md#open-risks-and-open-work): the CA inside ingest
(debt #99, before general availability), the CA's replacement (debt #173), the agent's own clock
on the events' time (R9), the plain-HTTP leg between the dashboard and the api (R13), and no
signed mirror of the audit log. Debt #59 (the agent on Windows 10 and Server 2019) and the reading
of R18 are step 7's, a gate (RC-04); R18 itself stays open after its reading.
