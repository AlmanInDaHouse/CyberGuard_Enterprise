# ADR-0016: Forensic evidence hash-chain — per-event SHA-256 chain over the canonicalized drill output, dedicated Ed25519 root signature

- Status: Accepted
- Date: 2026-06-06
- Last updated: 2026-12-15
- Deciders: Manuel (project owner), Claude (architecture advisor), Claude Code (implementation)

## Context

The product promise is *"… an exportable forensic report on the first incident"* (`docs/product/blueprint.md:33`), and the blueprint specifies an **evidence hash-chain** to make that report *"auditable"* — a Merkle-style per-evidence SHA-256 chain with an Ed25519 root signature (`docs/product/blueprint.md:527-535`):

```text
evidence_n.hash = SHA-256(evidence_n.content)
chain_n         = SHA-256(chain_{n-1} || evidence_n.hash || timestamp_n)
root_signature  = Ed25519_sign(server_key, chain_N)
```

A READ-ONLY design audit (this session) established the repo-grounded facts that constrain the model, **before** its implementing SPEC specifies the mechanics:

- **"Auditable" is not yet honest in code.** No hashing of stored content exists; tamper-evidence rests only on append-only tables + the agent's transport-layer Ed25519 signing (verified server-side, then **discarded, never persisted**). Forensic escalón 1 (drill / timeline — SPEC-010, ADR-0015) and escalón 2 (incident severity — SPEC-011) are delivered; this is **escalón 3**.
- **The drill output is a deterministic content set, decoupled from storage non-determinism.** The SPEC-010 drill resolves an incident → its alerts' `source_events` → the raw `cges_events`, reading ClickHouse with `FINAL` (`services/api/src/read/queries.ts:358`) — which collapses the `ReplacingMergeTree(arrived_at)` at-least-once duplicates — and de-duplicating the event ids in TS with a `Set` (`services/api/src/read/queries.ts:265`). So the **set of rows for an incident is deterministic in content**, independent of ClickHouse merge timing.
- **But the drill's row ORDER is not yet a total order.** The drill query is `ORDER BY time ASC` with **no secondary tiebreaker** (`services/api/src/read/queries.ts:262`): events sharing the same `time` have a non-deterministic relative order. A reproducible chain needs a total order — this ADR therefore requires the co-located **SPEC-010 amendment** (in this same diff) that adds `event_id` as the tiebreaker.
- **No incident-closure lifecycle exists.** The `incidents` table has a `status` column with terminal-ish enum values (`services/ingest/src/db/migrations/0005_incidents.ts:32-33`, `… 'resolved', 'false_positive'`), but there is **no embarked production transition** that sets it (the detection upsert preserves `status`; the api is read-only) and **no `closed_at` column** (AUSENTE, confirmed). So an *"on incident close"* trigger has nothing to bind to.
- **The only server-side Ed25519 key is the ingest CA.** `services/ingest/src/ca.ts:12` (`ALG = { name: "Ed25519" }`) generates a self-signed Ed25519 root, stored in the single-row `ca` table (`private_key bytea NOT NULL`, `services/ingest/src/db/migrations/0001_initial.ts:10,13`), **encrypted at rest** with pgcrypto `pgp_sym_encrypt(…, passphrase)` (`services/ingest/src/ca.ts:85-88`). It lives in **`services/ingest`** (the agent-mTLS boundary) and exists to **sign X.509 certs** (`services/ingest/src/cert.ts:75,122`). The forensic read runs in **`services/api`** (the human boundary, ADR-0014 §3), which has no Ed25519 key today.
- **Threat-model boundary — tamper-evidence is *relative to the event store at snapshot time*, under a no-rewrite assumption.** The chain attests that the evidence is *what the system resolved for this incident at snapshot time*; that guarantee assumes a given `event_id` is not re-written after ingest. `cges_events` is a `ReplacingMergeTree(arrived_at)`, so `FINAL` (`queries.ts:358`) + the TS `Set` dedup (`queries.ts:265`) give **read-determinism today** — but a **re-ingest of the same `event_id` with a later `arrived_at`** would change the drill's content, and therefore its hash, by **RMT mechanics, not by malicious tampering**. The hash-chain still detects after-the-fact alteration of a *captured* snapshot; what it does **not** by itself guarantee is **write-once immutability of the underlying store**. That **strong (write-once) immutability is left as an OPEN QUESTION** for the implementing SPEC or a later forensic escalón — this ADR does not resolve it.

This ADR fixes the **chain model + the evidence definition** (escalón 3 recorte parts (a) + (c)). It deliberately excludes **(b) physical at-rest / MinIO persistence** of evidence and reports (see §Out of scope).

## Decision

### 1. The unit of evidence is the canonicalized drill output, not raw storage rows

The evidence is the **SPEC-010 drill output** — `EventTimeline = { incident_id, events: TimelineEvent[] }` (`services/api/src/read/types.ts:57-67` + the runtime shape constructed at `services/api/src/read/queries.ts:368`, empty-case `:350`) — **canonicalized**, NOT the raw ClickHouse rows.

**Why the drill output, not raw rows:** the drill already produces a **deterministic content set** decoupled from `ReplacingMergeTree` non-determinism (`FINAL` at `queries.ts:358` + the TS `Set` dedup at `queries.ts:265`). Hashing the canonicalized drill projection means the evidence is **reproducible from the same read** and **survives ClickHouse merges** — a hash over raw storage rows would couple the evidence to merge timing and duplicate-collapse state. The drill is also the artifact a human/auditor actually sees (the timeline), so the hashed thing *is* the presented evidence.

### 2. Canonicalization = total order `(time, event_id)` + JCS-style serialization

- **Total order.** The evidence events are ordered by `(time ASC, event_id ASC)` — `event_id` is the secondary tiebreaker that makes the order total. The SPEC-010 drill is amended to carry this order (the co-located amendment in this diff records the contract change; the `queries.ts` edit lands with the implementing SPEC).
- **Serialization reuses SPEC-003's JCS discipline.** Each evidence piece is serialized to the **JCS** (RFC 8785) canonical form before hashing — the same canonicalization discipline already used for the agent envelope signature (SPEC-003; `services/ingest/src/jcs.ts:12,15`). No new canonical format is invented. JCS gives byte-for-byte reproducibility across runs and languages.

### 3. Per-event chain; `n` = one timeline event; root signature over the head

The chain follows the blueprint scheme verbatim (`blueprint.md:527-535`), with **`n` indexing the timeline events in the total order of §2**:

- `evidence_n` = the `n`-th `TimelineEvent` (canonicalized per §2).
- `evidence_n.hash = SHA-256(canonical(evidence_n))`.
- `chain_n = SHA-256(chain_{n-1} || evidence_n.hash || timestamp_n)` — the chain **accumulates per event**.
- `root_signature = Ed25519_sign(forensic_key, chain_N)` — signed over the head `chain_N` (the last accumulated link).

The genesis (`chain_0`) seed and the exact `||` concatenation/encoding of `timestamp_n` are **mechanics for the implementing SPEC**, not re-fixed here; this ADR fixes the recurrence and that `n` is per-event.

### 4. Trigger = on-demand forensic snapshot, NOT on incident close (documented blueprint deviation)

The chain is computed **on demand**, when a forensic snapshot is requested — **not** on incident close.

This is a **documented deviation from the blueprint**: `blueprint.md:535` frames tamper-evidence as *"… since the incident was **closed**."* That phrasing is superseded here by *"… as of **snapshot time**."* **Rationale (repo-grounded):** there is no incident-closure lifecycle in production — `status` exists (`0005_incidents.ts:32-33`) but has no embarked transition and there is no `closed_at` (AUSENTE, §Context). An on-close trigger has nothing to fire on. The **snapshot is the tamper-evidence boundary**: the chain attests *"this is the evidence as the system resolved it at snapshot time"*, which an append-only event store makes meaningful regardless of incident lifecycle.

### 5. Root signature uses a DEDICATED forensic Ed25519 key in `services/api`, never the ingest CA

A **new, dedicated Ed25519 keypair** signs `chain_N`, **owned by `services/api`** (where the forensic read runs):

- **Not** the ingest CA key (`services/ingest/src/ca.ts`). The CA key exists to **issue X.509 certs** in the **agent-mTLS** boundary; evidence attestation is a **different purpose** in the **human** boundary (ADR-0014 §3). Reusing the CA key would conflate two purposes and **cross a trust boundary** the threat model keeps separate.
- **Key-at-rest mirrors the `ca.ts` pgcrypto pattern.** The forensic private key is stored encrypted in the **api Postgres** via `pgp_sym_encrypt(…, passphrase)`, single-row table, decrypt-on-load — a 1:1 mirror of the ingest CA persistence (`services/ingest/src/ca.ts:85-88`, `:101`). The api gains its **first** signing key; it is not the CA.

### 6. Verification + auditor-facing public-key exposure

Verification (the operational meaning of *"auditable"*): re-fetch the drill, **re-canonicalize** (total order + JCS, §2), **recompute** the chain (§3), and **Ed25519-verify** `chain_N` against the **forensic public key**.

The forensic **public key is published for external auditors** — the report (and/or a public read endpoint) embeds the `forensic_pubkey` + `root_signature` so a third party can verify tamper-evidence **without trusting the server**. This ADR fixes that the pubkey is exposed; the implementing SPEC fixes the exact surface (endpoint vs. embedded-in-report).

## Alternatives considered

- **Hash the raw ClickHouse rows.** Rejected: non-deterministic without canonicalization, and couples the evidence to `ReplacingMergeTree` merge/duplicate state — the opposite of the `FINAL`+`Set` determinism the drill already buys (`queries.ts:251,259`).
- **Reuse the ingest CA Ed25519 key for `root_signature`.** Rejected: conflates cert-issuance with evidence-attestation and crosses the ADR-0014 human/agent boundary (the CA lives in `services/ingest`; the forensic read lives in `services/api`).
- **Trigger on incident close.** Rejected: no closure lifecycle exists (no transition, no `closed_at`; §Context). On-demand snapshot is the available, well-defined boundary.

## Consequences

### Positive

- **Makes *"auditable"* honest in code.** A third party can verify tamper-evidence with the published forensic public key — the blueprint scheme (`:527-535`) is finally consumed.
- **Deterministic and storage-decoupled.** Hashing the canonicalized drill output (total order + JCS) over the `FINAL`/`Set`-deterministic content set yields reproducible evidence independent of ClickHouse merges.
- **Reuses existing disciplines.** JCS canonicalization (SPEC-003 / `jcs.ts`); pgcrypto key-at-rest (`ca.ts:85-88`). No new canonical format and no new secret-storage primitive are invented.

### Negative

- **New key material + a new at-rest secret in `services/api`** (the forensic Ed25519 key) — a new operational surface and a passphrase to manage, mirroring the ingest CA's.
- **The SPEC-010 drill contract changes** — the row order gains an `event_id` tiebreaker (the co-located amendment). This is an **observable change to row order** for same-`time` events, even though the response **shape is unchanged**.

### Neutral

- **Does NOT implement physical at-rest / MinIO persistence** of evidence or reports (escalón 3 recorte part (b), explicitly excluded). ADR-0003's MinIO home is **untouched** (it remains zero-consumer).
- **Does NOT add an incident-closure lifecycle** (`closed_at`, status transitions) — the on-demand snapshot replaces the on-close trigger.
- **Does NOT render the report** (PDF / HTML); that remains a later forensic step.

## Compliance

- The canonical form MUST be a **total order `(time, event_id)`** + **JCS (RFC 8785)** serialization — byte-for-byte reproducible. No ad-hoc serialization.
- The forensic signing key MUST be a **dedicated `services/api`-owned Ed25519 key**, encrypted at rest with pgcrypto, and MUST NOT be the ingest CA key.
- The **forensic public key MUST be exposed** for external verification (the auditor-facing half of *"auditable"*).
- The chain MUST follow the `blueprint.md:527-535` recurrence (per-event SHA-256, chained with `timestamp_n`, Ed25519 over `chain_N`).
- The api MUST NOT reach into `services/ingest` for key material or signing (ADR-0014 boundary).

## Out of scope

Each deferred item names its destination:

- **(b) Physical at-rest / MinIO persistence** of evidence blobs and rendered reports — ADR-0003 homes these in MinIO (zero consumer today). A later forensic-persistence increment.
- **PDF / HTML render** of the report (timeline + MITRE + severity + the chain/signature) — a later forensic-render SPEC.
- **Incident-closure lifecycle** (`closed_at`, embarked status transitions, triage-writes) — orthogonal; the on-demand snapshot does not require it.
- **Trust distribution / out-of-band anchoring of the forensic public key.** The root signature (§Decision 5) proves **integrity under a given key**; resistance to a **compromised server** (an out-of-band channel by which an auditor obtains the *authentic* forensic public key independent of the server, closing the re-sign attack) is a **deployment-contract decision, deferred** — tracked as an Open question in [SPEC-012](../specs/SPEC-012-forensic-evidence-hashchain.md) §Open questions.
- **The exact mechanics** — endpoint(s), `chain_0` genesis seed, `timestamp_n` encoding, the forensic-key table schema, and the pubkey-exposure surface — belong to this ADR's **implementing SPEC** (forthcoming).

## Landing checklist (atomic on flip to Accepted)

When this ADR is ratified Proposed→Accepted, the same commit:

1. Flips the status header to `Accepted`.
2. Adds the catalog row to `docs/adr/README.md`.
3. Adds these dependency edges to `docs/adr/README.md` §Dependencies:
   - `ADR-0016 → ADR-0014` (introduces a dedicated forensic signing key in the **human** boundary; does NOT reuse the ingest CA, preserving the trust-boundary split).
   - `ADR-0016 → ADR-0003` (consumes the evidence definition; explicitly does **not** use the MinIO at-rest home — recorte part (b)).
   - `ADR-0016 → SPEC-010` (the drill output is the evidence unit; requires its `(time, event_id)` total-order amendment).
   - `ADR-0016 → SPEC-011` / `SPEC-007` (the incident the evidence is scoped to: its grouped alerts and aggregated severity).
   - `ADR-0016 → SPEC-003` (reuses the JCS canonicalization discipline; does not amend it).

## Amendment 2026-10-19: the forensic public key's trust anchor

**What surfaced it.** §Out of scope deferred "Trust distribution / out-of-band anchoring of the forensic public key" as a deployment-contract decision, and SPEC-012's Open question 1 kept it open until "the client operating model is defined, **or** the render / export escalón lands" (`docs/specs/SPEC-012-forensic-evidence-hashchain.md:120`). The export and the report have landed (SPEC-012, SPEC-013), and roadmap §F decides the deployment contract (roadmap Part (b) §3, "the highest-weight live decision"). Today the public key reaches an auditor only inside the export and the report it would vouch for (`services/api/src/forensic/export.ts`), so a server that re-signed the evidence with a key of its own would embed the matching key, and the signature would verify against itself.

**The amendment.**

1. **The anchor is the key's fingerprint, recorded outside CyberGuard at installation.** The fingerprint is the SHA-256 of the 32 bytes of the forensic public key, in lowercase hexadecimal, written `sha256:<hex>`. Once the api's first start has generated the key (`ensureForensicKey`, at boot), the installation prints the key and its fingerprint with a command of the api image, which reads the key from the api's database, never from an export, and computes the fingerprint. The operator records the fingerprint where CyberGuard cannot write: the installation's change record, signed by whoever performed it, and a copy handed to the function that audits the deployment.
2. **Verification starts from the record.** The product ships a verifier, a command that runs inside the api image or anywhere Node runs. It takes an export and a recorded fingerprint, refuses to verify without one, refuses an export whose embedded key's fingerprint is not the recorded one, and only then recomputes the chain and checks the signature (§6). The export and the report carry the fingerprint beside the key, as a convenience a reader compares with the record.
3. **No public endpoint publishes the key; the authenticated export carries it, with its fingerprint, for the verifier to check against the recorded one.** §6's option of a public read endpoint is not taken: a key the server serves is the server vouching for itself, which is what the anchor avoids.
4. **What it guarantees.** An export signed by any key but the recorded one fails verification. So a server compromised after the record cannot substitute its own key unseen. It does not protect against the theft of the key itself: the private key lives on the server, encrypted in Postgres with a passphrase from the same host's environment file (ADR-0022 §5). A compromise that takes both can sign as the server, and exports signed after it are not distinguishable from earlier ones. An HSM or a trusted timestamp would close that, and neither is in the MVP.
5. **A replaced key is anchored again.** The MVP does not rotate the key. A key the api generates again, for instance after a restore that lost the `forensic_key` row, has a new fingerprint, which the operator records in the same way; exports signed before stay verifiable under the earlier record.

**Effect.** §6: an auditor verifies "without trusting the server" as item 4 bounds it. §Compliance: the public key is exposed, in the export and the report and by the command of item 1. §Out of scope: the trust-distribution bullet is resolved by this amendment; the other bullets stand. SPEC-012's Open question 1 is resolved by SPEC-023, which amends SPEC-012 by scope and specifies the commands. Proposed by Claude Code on 2026-10-19 under Manuel's delegation (ADR-0022 §Decision record), and ratified by Manuel on 2026-10-23 with ADR-0022, in chat: "Sí, ratifico". Status stays `Accepted`.

## Amendment 2026-12-05 (SPEC-028): the forensic key sealed by the api

**Status.** Proposed by Claude Code on 2026-12-05, and ratified by Manuel on 2026-12-05, in chat: "Ratificó todo"; it lands with SPEC-028.

**What surfaced it.** pgcrypto encrypts the forensic key with a passphrase the api sends to Postgres as a SQL parameter. An attacker who obtains Postgres's superuser without the environment file can read that passphrase, and so the key. That is the threat model's R10, as its Amendment 2026-12-05 reads it. Manuel decided on 2026-12-05 to control it before the first release (ADR-0022's Amendment 2026-12-05 (SPEC-028)).

**The amendment.**

- §5's bullet "Key-at-rest mirrors the `ca.ts` pgcrypto pattern" reads: the forensic private key is stored in the api's Postgres, single-row table, sealed by the api in its own process under a key it derives from its passphrase, and opened at load (SPEC-028). The api sends Postgres neither the passphrase nor the key.
- §Compliance's "encrypted at rest with pgcrypto" reads "sealed at rest by the api, in its process (SPEC-028)".
- At load, the api checks that the opened private key is the half of the stored public key, and does not start when it is not.

**Effect on other sections.**

- §Consequences' "pgcrypto key-at-rest (`ca.ts:85-88`)" among the disciplines reused reads: the sealing SPEC-028 states for the CA's key and the forensic key alike.
- §Context and the landing checklist are records and stand.
- The Amendment 2026-10-19's item 4 stands: the private key still lives on the server, stored in Postgres, under a key from the same host's environment file. A compromise that takes both the database and that file can still sign.

## Amendment 2026-12-15: connections and logons in the evidence, and `class_uid` in its unit

**Status.** Proposed by Claude Code on 2026-12-15, on two of Manuel's decisions of that day, in
chat. On the rules of v1, "P1-P11 + red/logon (Recomendado)": besides the process rules P1 to P11,
v1 has the single-event rules N5 over network connections (class 4001) and L4, L5, L6 and L7 over
logons (class 3002). On people data and evidence, "a1+b1+c1 (Recomendado)": by c1, `class_uid`
enters the drill's row and the sealed forensic unit, additively, by an amendment to this ADR. Ratified by Manuel on 2026-12-15 ("sí, ratifico todo, adelante con el código"). Status stays `Accepted`.

**What surfaced it.** §1 makes the evidence the drill's `TimelineEvent`, whose members are those of
a process event and carry no class (`services/api/src/read/types.ts:63-73`). Every rule so far is
a process rule, so every event an alert cites is of class 1007. ADR-0018 §9 lets the drill read
without a class filter only while that holds: "Before a rule cites an event of another class, the
drill's row must carry `class_uid`", which ADR-0019 §7 repeats for logons. ADR-0019 §9 adds: "The
first rule that cites a logon also reconciles this retention with the evidence an alert seals
(ADR-0016)." N5 and L4 to L7 are such rules. Since ADR-0019's Amendment 2026-10-19 every class has
a time-to-live by arrival (SPEC-023 §Operational §9), so the reconciliation concerns process events
too.

**The amendment.**

1. **Alerts cite events of classes 1007, 4001 and 3002.** An incident's timeline may mix them, in
   §2's total order `(time, event_id)` whatever their class.
2. **`class_uid` enters the unit.** Every row of the drill, a process event's included, carries
   its `class_uid`, and so does the evidence unit of §1, which is that row. The members of classes
   4001 and 3002 that the amendment of SPEC-010 adds for these rules enter on the same terms. Each
   change is additive: no member is removed, renamed or re-encoded, and none changes its meaning.
   The drill reads a row's class-specific columns by its `class_uid`, as ADR-0018 §9 and ADR-0019
   §7 require of every reader, and that SPEC states the value a member takes in a row whose class
   does not fill it.
3. **The chain is unchanged.** §2's canonical form, JCS over the row as the export carries it, and
   its order; §3's `chain_0`, recurrence and signature over `chain_N`; the key, its anchor (the
   Amendment 2026-10-19) and its sealing (the Amendment 2026-12-05 (SPEC-028)).
4. **An earlier export verifies unchanged.** The verifier (SPEC-023 §Operational §11) hashes each
   event as the export carries it, with the members it holds, and does not project it onto a list
   of fields (`services/api/src/cli/verify-export.ts:69`, `services/api/src/forensic/canonical.ts:24-25`).
   An export written before this amendment holds rows without `class_uid`; its chain head was
   computed over those rows, and the verifier computes the same head from them, under the same
   recorded fingerprint. What made that true becomes a requirement: the verifier hashes each
   event's members as carried, adding none and dropping none, and requires neither `class_uid` nor
   any member this amendment adds. The amendment of SPEC-010 carries a criterion for it: an export
   written before it, kept as a fixture, verifies with the verifier of its code. A report is not
   read by the verifier (`docs/operations/forensic-verification.md`, *What the export and the
   report carry*): its file's SHA-256 is compared with its `forensic.report` row's `report_sha256`,
   and its printed chain head with that row's `chain_root`, which this amendment changes for no
   report already sent.
   - **What changes.** An export or a report of an incident made after this amendment seals rows
     that carry `class_uid`, so its chain head differs from that of an earlier export of the same
     incident, even when the store holds the same events. They are two snapshots (§4), each with its
     own audit row; an auditor compares each document with its own row, never one's head with the
     other's.
5. **A logon's user in the sealed unit.** A row of class 3002 in an export or a report carries the
   logon's user name and domain. Both documents go to an admin or an analyst alone (SPEC-009's
   third Amendment 2026-10-15), the roles that see the name (ADR-0015 Amendment 2026-12-15, item
   4). The drill, which every role reads, gives a viewer the user's uid alone; the drill seals
   nothing, so what it withholds from a viewer changes no seal.
6. **Retention and the seal (ADR-0019 §9).** A row is deleted the period the operator sets for its
   class after its arrival, 365 days by default (ADR-0019 Amendment 2026-10-19; SPEC-023
   §Operational §9). An alert's citation does not extend a row's life: v1 has no legal hold.
   - **What the seal holds.** An export or a report made before the deletion carries the rows it
     sealed, a logon's user name and domain among them, and verifies after the deletion: the
     verifier reads the export alone. The product keeps no copy of either (§Out of scope, (b)). The
     copy is in the custody of whoever saved it, outside the product's retention, as the threat
     model's R11 states (its Amendment 2026-12-15).
   - **What a re-export shows after the time-to-live.** The alerts, which Postgres keeps without a
     period, still cite the deleted ids. The drill returns the rows ClickHouse still holds, and the
     deleted ones are absent; the new seal attests the store at its snapshot (§4), so its chain
     covers fewer events, and an earlier export, where one was kept, still verifies. The timeline
     states, beside its events and outside the chain, how many of the ids its alerts cite the store
     did not return: a new member of §1's `EventTimeline`, beside `incident_id` and `events`, which
     the amendment of SPEC-010 adds and names, additively, as a change to the drill's answer and to
     the export that carries it. Outside the chain, like
     `forensic_pubkey_sha256`, it vouches for nothing: it tells a reader that cited events are
     missing, which the retention most often explains, not which they were.

**Not chosen.**

- A legal hold, which keeps the cited rows past their period or copies them out of ClickHouse:
  it keeps data about people past the period the operator's data-protection officer set, and needs
  a store for evidence, which (b) defers with MinIO. Its place is that later increment.
- A unit per class, or a canonical form with a version: either makes the verifier choose how to
  hash a row, where item 4 lets it hash what it reads.
- No `class_uid`, the class inferred from the members a row fills: the drill could not read
  `activity_id`, whose values belong to their class (ADR-0018 §9).

**Effect on other sections.**

- §1: the unit is the drill's row with item 2's members, and `EventTimeline` gains item 6's count
  of the cited ids the store did not return, outside the chain; "the runtime shape constructed at
  `services/api/src/read/queries.ts:368`" and the other anchors of §1 are records and stand.
- §2, §3, §4, §5 and §6: unchanged.
- §Compliance gains: the verifier hashes each event's members as the export carries them, and
  requires none that this amendment adds (item 4); a change to the unit is additive (item 2).
- §Out of scope: (b) stands, and is also where a legal hold would be decided (*Not chosen*).
- §Context, *Alternatives considered* and the landing checklist are records and stand.
- ADR-0018 §9 and ADR-0019 §7: their condition is met by item 2, with the code that lands the
  amendment of SPEC-010, before any rule over class 4001 or 3002 is loaded. ADR-0019 §9's last
  sentence on the reconciliation is answered by item 6.
- The Amendment 2026-10-19's item 4 and the Amendment 2026-12-05 (SPEC-028) stand.
- The threat model follows by its Amendment 2026-12-15.

## References

- [Blueprint](../product/blueprint.md) — `:33` (the *"auditable forensic report"* promise), `:527-535` (the evidence hash-chain scheme this ADR implements; `:535` the *"since the incident was closed"* phrasing this ADR supersedes with *"as of snapshot time"*).
- [SPEC-010](../specs/SPEC-010-forensic-event-drill.md) / [ADR-0015](0015-readonly-clickhouse-reader-in-api.md) — escalón 1, the drill whose canonicalized output is the evidence unit; the co-located total-order amendment.
- [SPEC-011](../specs/SPEC-011-incident-severity.md) / [SPEC-007](../specs/SPEC-007-incident-grouping-mvp.md) — escalón 2 + incident grouping, the incident scope of the evidence.
- [SPEC-003](../specs/SPEC-003-mtls-signed-envelope.md) — the JCS canonicalization + Ed25519 signing discipline reused (`services/ingest/src/jcs.ts:12,15`).
- [ADR-0014](0014-human-authentication-model.md) — the human/agent boundary this ADR preserves by NOT reusing the ingest CA key for forensic signing.
- [ADR-0003](0003-polyglot-storage.md) — homes forensic artifacts in MinIO; explicitly **not** consumed for at-rest here (recorte part (b)).
- `services/ingest/src/ca.ts:12` (the ingest CA Ed25519, NOT reused) / `:85-88` (the pgcrypto key-at-rest pattern the forensic key mirrors); `services/ingest/src/db/migrations/0001_initial.ts:10,13` (the `ca` table / encrypted `private_key` precedent).
- `services/api/src/read/queries.ts:265` (TS `Set` dedup), `:358` (`FINAL`), `:361` (the `time`-only order amended to a total order); `types.ts:57-67` (`TimelineEvent` — the evidence shape).
- `services/ingest/src/db/migrations/0005_incidents.ts:32-33` (`status` exists; no closure transition / `closed_at` → the on-demand-snapshot rationale).
