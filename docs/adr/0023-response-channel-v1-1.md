# ADR-0023: The v1.1 response channel — signed commands in the heartbeat's answer to isolate a host, release it and kill a process

- Status: Accepted — ratified by Manuel on 2026-12-16 ("Apruebo adr--0023")
- Date: 2026-12-16
- Last updated: 2026-12-26
- Deciders: Manuel (project owner; ratifies), Claude Code (drafts)

**Owned by Manuel.** The whole ADR is on his list (CLAUDE.md, *Decision authority*): it changes the security posture, since the server comes to order an agent that runs as LocalSystem, and a trust boundary, since the agent comes to act on what reaches it from the server. Its Open questions are his. Ratified by Manuel on 2026-12-16 ("Apruebo adr--0023"), with its three questions answered.

## Context

1. **Manuel's decision of 2026-12-15**, question 1: "B ahora, C en v1.1 (Recomendado)". Real response, isolating a host or killing a process over a channel from the server to the agent, is v1.1's; its ADR is drafted now and its code comes after the lab, roadmap step 7 (`docs/product/validation-plan.md`). For v1 the accepted *Containment is not performed* stands (`docs/security/threat-model.md:269`, restated by its Amendment 2026-12-15).
2. **The agent only pushes.** One route, `POST /v1/agents/heartbeat`, carries heartbeats and events. Its answer is `{ "status": "ok" }` (`services/ingest/src/routes/heartbeat.ts:408`), and the agent reads an answer's body only for a refusal's `error` (`agent/cg-agent/src/delivery.rs:735-747`). A POST leaves at least once per heartbeat tick, 30 s by default (`agent/cg-agent/src/config.rs:151-152`), and, while events flow, within 5 s of the oldest one buffered (`delivery.rs:64-66`). By ADR-0004 §Out of scope the agent initiates no traffic beyond the server, and the threat model's §1 has the agent communicate "outbound only" (`threat-model.md:41`).
3. **mTLS does not say who may order.** Ingest terminates the agents' TLS in its own process, which also holds the CA's private key (R6, `threat-model.md:321`). Whoever holds that key can pose as the server to every agent whose trust anchor is ingest's CA, an accepted risk (`threat-model.md:312`). A command that TLS alone authenticates is therefore a command any compromise of ingest can send. The api already holds a key that ingest cannot read, the forensic key (ADR-0016 §5; R3, `threat-model.md:318`), sealed at rest (SPEC-028).
4. **The agent's rights.** The product runs the agent as a Windows service under LocalSystem (SPEC-024 §Data contracts §3), which ADR-0010 permits. That token can already add Windows Filtering Platform (WFP) filters and terminate unprotected processes. ADR-0010 §Compliance forbids the agent to elevate, request privileges or change its security context at runtime.
5. **The policy in place.** ADR-0005 classes isolating an endpoint and killing a process as semi-reversible: a rule's alert may trigger them without a human, and an ML signal alone waits for a rule or a human (`docs/adr/0005-detection-rules-and-ml-in-parallel.md:37-45`). ADR-0021 §3 has the loader refuse a live `agent.isolate`, and its A4 defers live containment to its own ADR. The threat model's §1 counts "no remote code execution capability" among the agent's mitigations (`threat-model.md:52`).
6. **Human authentication.** Three roles, admin, analyst and viewer (ADR-0014 §4); a TOTP code is checked at login and refused when already accepted within its time step (SPEC-008 §Operational §1, `docs/specs/SPEC-008-auth-core.md:125`).

## Decision

### 1. The channel: commands in the answer to the agent's own POST

The agent pulls; nothing listens on the endpoint and no connection is added.

- **Down.** A `2xx` answer to any POST of the agent's carries `commands`: the orders for the agent that the request authenticated that are neither completed nor expired, in sequence order, up to a bound the SPEC sets. The member is absent when none waits. An agent older than v1.1 ignores it, and the api refuses orders for such an agent (§4).
- **Up.** Each envelope's signed body gains `command_results`, each with the order's id, its outcome and the time, sent in every POST until a `2xx` answers one that carried it (at least once, ADR-0009 §1); ingest records the first and ignores repeats. The body also carries the host's isolation state, the id of the command key the agent pinned (§2), and the last sequence it accepted.
- **Latency.** An order reaches its agent within one heartbeat interval, 30 s by default, sooner while events flow.

### 2. Authenticity: a command key apart from TLS, pinned by the agent

Each command is signed by the api's **command key**, an Ed25519 key the api generates at its first start, kept in the api's schema and sealed at rest by SPEC-028's construction under one of its existing passphrases with a context of its own (SPEC-028 §1), so that no environment variable is added. Ingest's roles cannot read it, as they cannot read the forensic key; they read orders and write their outcomes, never insert an order, by grants the SPEC states in R3's model (`threat-model.md:318`). Ingest relays commands and cannot make one.

| Field | Meaning |
|---|---|
| `command_id` | A UUIDv7, the order's id. |
| `org_id`, `agent_id` | The org and the agent the order is for. |
| `sequence` | Per agent, increasing, assigned by the api when it signs, above both its own counter and the last sequence the agent reported, so that a restored database does not issue below the agent's mark. |
| `action` | `isolate`, `release` or `kill` (§3). |
| `params` | For `kill` alone: `pid`, `created_time` and `image_path`. |
| `issued_at`, `expires_at` | The api's clock; `expires_at` at most 15 minutes after `issued_at`. |
| `key_id`, `signature` | The key's fingerprint, and Ed25519 by that key over the JCS form of the other fields (SPEC-003's discipline). |

The agent pins the key's public part at enrollment (from where: Open question 1) and replaces it only by a rotation that the pinned key signs, whose form is the SPEC's. An agent with no pinned key refuses every command. Before acting, the agent checks, in this order, and refuses on the first failure, doing nothing:

1. the signature verifies under the pinned key;
2. `agent_id` is its own;
3. `issued_at` is no more than 5 minutes ahead of its clock, ADR-0004's tolerance, and `expires_at` has not passed;
4. `command_id` was never accepted, and `sequence` is greater than the last one accepted;
5. `action` is in the closed list and its `params` are well formed.

It records the id and the sequence as accepted, in its data directory under SYSTEM's custody (SPEC-024), before it acts: an order acts at most once, and one a crash cuts short is reported `interrupted`. The api checks the org: it orders only for agents of the session's org, and ingest delivers only to the agent the request authenticated.

What this stops: a compromised ingest, a holder of the CA's key, or anyone posing as the server can withhold, delay, replay or reorder commands, never make one. A replay fails step 4; of two orders delivered out of order, the earlier is refused as stale, so the later intent wins; withholding is a refusal of service, which such an attacker can already cause. What it does not stop: a compromised api, which holds the key (§Consequences).

### 3. The actions

| Action | What the agent does | Outcomes |
|---|---|---|
| `isolate` | Adds, in one WFP transaction, persistent filters of its own provider that block every inbound and outbound connection, IPv4 and IPv6, connections already open included, at layers the SPEC pins. They permit only: the agent's own process to the addresses of its heartbeat target's host, on that target's port, the target being `server.heartbeat_url`, else `server.url` (`agent/cg-agent/src/config.rs:53-55`), which carries heartbeats, events, renewals and commands; enrollment's `server.url`, where it differs, is not permitted; DNS to the resolvers the host had when isolated, so that the target's host name resolves again if its address changes, the agent then moving its permits to the new addresses of that name alone; DHCP; loopback. The Base Filtering Engine restores them at each boot, whether or not the agent starts, until they are released; the SPEC covers the boot's start before that engine runs. | `done`; `already` when isolated; `failed` when the transaction fails, which leaves no filter. |
| `release` | Removes every filter of its provider. | `done`; `already` when not isolated; `failed`. |
| `kill` | Opens the process by `pid`; on that handle, checks that its creation time is `created_time` and its image path, in Win32 form (SPEC-017 capture_ac_012), is `image_path`; terminates it through the same handle, which keeps the pid from being reused between the check and the act. It kills that process alone, not its children. | `done`; `not_found` when no process has the pid, or the one that has it fails either check; `protected` for the agent's own process, pid 0 or 4, or a process the system marks critical, whose end stops the host; `denied` when Windows refuses, a protected process among them. |

Every outcome is reported, a refusal of §2 as `refused` with its step. A refusal for the signature points to a forged order: the agent logs it at `error`, and the dashboard shows it on the host. A kill is ordered from a process's Launch, which carries the three values; a Launch without a creation time, a process that started before the agent's session, or with its image path in device form, whose translation failed (SPEC-017 Amendment 2026-10-09), offers no kill.

**Local release.** An elevated administrator on the endpoint releases the host with the agent's executable, whose verb is the SPEC's; the agent reports `released_locally` at its next POST. Uninstalling the agent (SPEC-024's reverse) removes the filters too. This gives an administrator nothing they lack, since they can remove the filters themselves.

**Within its rights.** The agent acts with the token it runs with: it enables no privilege, changes no security context, starts no process and runs nothing it receives; `params` are typed values, never code, a command line or a path to run (ADR-0010 §Compliance). No dependency is added to `cg-agent`: `ed25519-dalek` verifies, and `windows-sys` 0.59 gains its `Win32_NetworkManagement_WindowsFilteringPlatform` feature.

### 4. Who may order, and the record

- **A human.** An admin or an analyst orders from the dashboard: `isolate` and `release` on one or several hosts, `kill` on a process's Launch. Each submission needs a fresh TOTP code, which the api checks with SPEC-008's replay rule, `release` included, so that a stolen session alone cannot lift a containment; a submission on several hosts makes one order per host. A remote `release` reaches only an agent that reaches the server (§5). A viewer orders nothing. The api checks the role, the code, and that the agent reports a pinned key and a version that carries the channel; it then signs, and writes the order and its `audit_log` row in one transaction. A trigger that ingest's owner role holds keeps each order and its outcome in the owner's history, whether or not the api writes its audit row, as SPEC-031 does for suppressions. The orderer's identity stays on the server: no command names a person.
- **A playbook.** A step `agent.isolate` may be `live` only in a playbook that an admin has enabled for live containment: a state per playbook, off by default, changed by an admin with a reason and audited, as SPEC-031's rule state is. A live step signs nothing: it records a proposal to isolate the incident's agent, which an analyst or an admin confirms as a human order above, with its TOTP code. That confirmation is the `human.approve` that ADR-0021 deferred. Playbooks order no `kill` and no `release`. Whether a playbook may isolate without a human is Open question 3.
- **The outcome.** Each order ends with one outcome, set once: the agent's report, or `expired` when it passes its expiry unreported. The dashboard shows each host's isolation state as the agent last reported it.

### 5. Failure modes

| Case | What happens |
|---|---|
| The agent is offline when the order is made | The order expires, `expired`; the analyst orders again. |
| The server is unreachable while the host is isolated | The host stays isolated: fail closed. A local release lifts it, or the release of Open question 2 if Manuel chooses one. |
| The agent crashes while the host is isolated | The filters hold. The service control manager restarts the agent after 60, 120 and 300 s (`agent/cg-setup/src/scm.rs:456-458`), which reconnects through its permits. An agent that stops with an error is not restarted, since the setup clears the failure-actions flag (`scm.rs:458`) and the agent reports `STOPPED` with its code (`agent/cg-agent/src/service/mod.rs:11-12`): the next boot starts it, or a local release lifts the isolation. |
| The server's address changes | The DNS permit resolves its name again; if the resolvers change too, a local release. |
| The agent is revoked while its host is isolated | Its requests are refused with `403` (ADR-0004 Amendment 2026-11-20, item 5), so no order reaches it: release before revoking, or release locally. |
| The server's database is restored from a backup | Orders made since the backup are lost; their outcomes arrive for ids the server no longer holds, which it logs. The agent's reported isolation state and last sequence keep the dashboard true and the next sequence above the agent's mark. |
| The endpoint's clock is off by more than 5 minutes | ADR-0004 already refuses its envelopes, so no order reaches it. |
| A WFP transaction fails | No filter is left; `failed`. |

**Where no remote release exists, by design.** A remote `release` travels the agent's own path to the server. While that path is gone, only a local release or an uninstall lifts the isolation: the server unreachable, the agent revoked, the server's address moved behind resolvers that changed too, the agent stopped with an error until the next boot. Open question 2's release is the only one without that path.

## Alternatives considered

### A1 — A long-lived connection from the agent (WebSocket, an HTTP/2 stream)

Orders in under a second. But it is a second transport, a connection held per agent through proxies and their idle timeouts, and state per agent in ingest. Rejected for v1.1; reopened if the lab or a buyer shows that one heartbeat interval is too slow.

### A2 — A listener on the endpoint

The server connects in. It opens a port on every endpoint, a new attack surface, needs a route through NAT and host firewalls, and ends ADR-0004's outbound-only posture. Rejected.

### A3 — A separate poll route, `GET /v1/agents/commands`

One more request per agent per interval, for what the existing POST's answer already carries. Rejected.

### A4 — mTLS alone, no signature on the command

Anything that terminates the agents' TLS or holds the CA's key, ingest's process today (R6), could order every agent. ADR-0004 rejected the same shortcut for events (its A2). Rejected.

### A5 — The command key in ingest

Ingest faces the internet and already holds the CA's key; a defect in its parsers would reach both. Rejected, as ADR-0016 §5 kept the forensic key out of it.

### A6 — A signer outside the api, or keys the operators hold (an HSM, WebAuthn)

They would keep a compromised api from ordering. Each is a new component or a new authentication factor, Manuel's to open. Deferred (§Consequences).

### A7 — Filters bound to the agent's process (a dynamic WFP session)

Windows removes them when the agent's process ends, so a crash or a stop of the agent ends the isolation. Rejected: an isolation must survive the agent and a reboot.

### A8 — Windows Firewall rules

Group policy can override the firewall's rules or turn a profile off, so the isolation would depend on the host's firewall configuration. Filters of the agent's own WFP provider apply whatever that configuration is. Rejected.

## Consequences

### Positive

- Live containment with no inbound port, no new connection, no new dependency of `cg-agent` and, as drafted, no new environment variable.
- Neither ingest, nor the CA's key, nor a captured answer can make the agent act; each act is bound to one agent, done at most once, within 15 minutes of its order.
- Every order is recorded with its orderer, its outcome reported by the agent, and kept in the owner's history.
- A kill cannot reach a process that reused the pid.

### Negative

- **A compromised api orders.** It holds the command key, so it can isolate any host and kill any process of its org, bypassing the TOTP check; the owner's history keeps each order. This goes beyond the accepted rights of a compromised api (threat model, Amendment 2026-11-20 (SPEC-026)): it acts on endpoints. Reopened with A6.
- An admin's or an analyst's password, session and TOTP device together isolate hosts and kill processes.
- Isolating a host others depend on, a domain controller or a file server, stops their service; the product does not know a host's role.
- A process on an isolated host can still send data inside DNS names through the host's resolvers.
- An isolation the server cannot lift (§5, *Where no remote release exists*) waits for an administrator on site, unless Open question 2 adds a release.
- Isolation does not hold against an elevated local administrator, the usual position of an attacker on a compromised host: they can release it with the agent's verb or remove the filters. It contains the host's network, not its administrator.
- SPEC-008's replay rule accepts one TOTP code per user per time step, so a user's submissions, the first after a login included, are a step apart; a submission on several hosts eases a bulk isolation.
- An order waits up to one heartbeat interval.
- An order's row keeps a process's image path, which can hold a person's name, in Postgres without a period, with R19's records.
- The code touches `delivery.rs` and `heartbeat.ts`, on the elevated gate's paths, so it runs that gate. Its isolation tests cut a host's network, which on a hosted runner would cut the job itself: where they run is the SPEC's.

### Neutral

- v1's playbook and SOAR's dry-run default are unchanged; ADR-0005 would allow more automation than v1.1 uses.
- The agent still opens every connection it uses, so the threat model's "outbound only" holds; its mitigation "no remote code execution capability" holds too, beside a closed set of acts the server can order.

## Compliance

- ADR-0004 is amended in place with this ADR: the heartbeat's answer carries `commands`, and the envelope's body `command_results`, the isolation state, the pinned key's id and the last accepted sequence.
- ADR-0021 §3 is amended with it: a live `agent.isolate` loads only under §4, and proposes rather than acts.
- ADR-0005 holds: the actions are semi-reversible, and every live one has a human; no destructive action exists.
- ADR-0009 holds for results, delivered at least once; acts are at most once.
- ADR-0010 is unchanged: no privilege is added or enabled, and no security context changes.
- The threat model is amended with this ADR before its status is `Accepted`: §1's trust boundary and Elevation of Privilege, §2, §3 and §5, with the residuals of §Consequences as accepted risks or new R-items, as Manuel decides.
- SPECs it amends, with the SPEC that implements it: SPEC-028 §1 gains the command key's row, a context of its own under an existing passphrase; SPEC-024 gains the local-release verb and a reverse that removes the filters; SPEC-022 gains the per-playbook live-containment state and the proposal. SPEC-031's owner-history trigger is reused unchanged.
- A SPEC implements it after ratification, and its code lands after the lab (§Context 1). An agent without a pinned key, or older than v1.1, takes no order.
- Uninstalling the agent removes its filters.

## Out of scope

Each item has its destination in brackets.

- Other acts: quarantining a file, collecting files, running a script, disabling an account [each its own ADR; running code received from the server is not planned].
- A signer outside the api, or operator-held keys [A6].
- Killing by command line [B2 and B3, parked by Manuel on 2026-12-15].
- Agents on Linux and macOS [their platform's ADR].
- An isolation that allows more than the server, such as a remediation share [a later SPEC].

## Open questions

Each is Manuel's; the SPEC follows the answer. Questions 2 and 3 were answered on 2026-12-16, before
ratification; question 1 at it.

1. **Where the agent gets the command key's public part** (key distribution, a deployment contract).
   **Answered (a)** by Manuel on 2026-12-16 ("La da el instalador (Recomendado)"):
   - (a) with its trust anchor, as an input of the setup that the operator copies from the server, out of ingest's reach; agents installed by v1 receive it with the v1.1 upgrade. A new setup parameter. **Recommended:** no compromise of ingest can then plant a key, which is the property §2 exists for.
   - (b) in the enrollment answer, and for agents enrolled by v1 in their first renewal's answer after v1.1. No new input; but a compromised ingest plants a key of its own in every agent that enrolls or first renews during the compromise, which it can then command.
2. **A release when the server stays unreachable.** **Answered (a)** by Manuel on 2026-12-16 ("1- no",
   to "if the server stops answering, is the isolated host released by itself after some hours?").
   - (a) none: the host stays isolated until a local release. **Recommended:** an isolation follows a suspected compromise, and an attacker who can cut the agent's path to the server should not lift it by waiting.
   - (b) after N hours without an answer, the agent releases itself and reports it. N is a setting of the deployment: a new environment variable of the api, which signs it into each `isolate` command, a field §2's table then gains.
3. **A playbook that isolates without a human.** **Answered (a)** by Manuel on 2026-12-16. He first
   answered "2 -si"; told that (b) gives ingest a key of its own, so that a compromised ingest
   could isolate any host, he chose "No, que confirme una persona (Recomendado)".
   - (a) no, as §4 drafts it: a playbook proposes and a human confirms. **Recommended** for v1.1: anyone who can write events can cause a trigger (threat model §5, Spoofing), and the lab has not yet measured the High rules' false positives.
   - (b) yes, in playbooks an admin enabled: ingest, where SOAR runs, then holds a key of its own that the agent pins beside the api's and accepts for `isolate` alone, a scope per key that §2 then gains, so a compromised ingest can isolate any host, though never kill.
4. **The deployment contract.** As drafted, v1.1 adds no environment variable and no setting a client operator sets. It adds a setup parameter under 1(a), and an environment variable under 2(b).

## Decision record

Drafted by Claude Code on 2026-12-16 on Manuel's decision of 2026-12-15 (question 1, "B ahora, C en v1.1 (Recomendado)"). Ratified by Manuel on 2026-12-16 ("Apruebo adr--0023"). The threat model's amendment for this channel is written with v1.1's SPEC and ratified by
him before its code. The load-bearing decisions, each with the alternatives it discards:

- §1, the answer to the agent's own POST (A1, A2, A3);
- §2, a command key in the api, pinned by the agent, with expiry, id and sequence (A4, A5, A6);
- §3, persistent filters of the agent's own WFP provider, and a kill bound by creation time and image path on one handle (A7, A8);
- §4, a fresh TOTP code on every order, and playbooks that propose;
- §5, fail closed while the server is unreachable.

## Amendment 2026-12-25: what the contract found

**Status.** Ratified by Manuel on 2026-12-25 ("Doy si a todo y sigo tus recomendaciones en lo demás"). Items 4 and 5 were choices put to him, answered as Claude Code recommended; the others correct this ADR where the code, a measurement or Windows' documentation says otherwise. The decision is unchanged: the channel, the key apart from TLS, the three acts, a person behind each order.

**What surfaced it.** Writing SPEC-037, which implements this ADR: its reading of the code, and the measurements of 2026-12-25 (SPEC-037 §Context 3).

**The amendment.**

1. **The process's identity** (§3, `kill`). `created_time` is the process's creation time as the kernel records it, a new member of the Launch (ADR-0011's Amendment 2026-12-25), not the Launch's `process.created_time`, which is the event's own time and never equal. The image compared is the native name Windows keeps from the process's start, translated to Win32 form as the agent translates a Launch's: the name Windows gives directly in Win32 form follows a rename of the file, with which a program would escape its end. §3's last sentence on a Launch "without a creation time" reads: a Launch without the new member, which an older agent sent, offers no kill. A process that started before the agent has no Launch at all.
2. **What is never ended, and one outcome more** (§3, `kill`). `protected` also covers `lsass.exe` in the system directory: Windows does not mark it critical and restarts when it ends. `failed` joins the outcomes, for a process that Windows did not finish ending within 5 seconds and for an error that is no refusal.
3. **The filters** (§3, `isolate`). Connections already open pass no more traffic, and are not closed. The provider names the agent's service: Windows enforces its filters at each boot whether or not the agent starts, while the service exists and starts automatically. An administrator who disables the service therefore lifts the isolation at the next boot, which §Consequences already grants an administrator; in exchange, no removal of the product leaves a host isolated for good. "Uninstalling the agent removes its filters" (§3, §Compliance) holds for an uninstallation by the setup; a removal of the MSI by `msiexec` leaves them until the next start of Windows. ICMPv6's neighbour discovery is permitted with DHCP, without which no IPv6 address is reached. The agent connects to the addresses it recorded when its server's name does not resolve.
4. **The first answer** (§5, *The server is unreachable while the host is isolated*). An isolation is confirmed by the first answer of the server to a request sent under it. When none comes in 5 minutes, the agent lifts it and says so. Once confirmed, it holds as §5 says, however long the server is silent. Open question 2's answer stands for every confirmed isolation. **Why:** a host that reaches the server through another program, a VPN client the usual one, is cut from it by its own isolation, and only someone at the host could lift it. What it gives an attacker who controls the path is the power to undo an isolation in its first 5 minutes, and such an attacker could already withhold the order.
5. **No rotation of the pinned key over the channel** (§2). In v1.1 the pinned key signs no replacement. A new key reaches an endpoint as the first did, by its setup. **Why:** a rotation the old key signs helps whoever stole that key as much as it helps us, and lets them take every agent away.
6. **Where commands travel** (§1). In any answer of the heartbeat route given after the agent's request was authenticated, a `500` or `503` of a store included, not in a `2xx` alone; and not in the renewal's answer nor in the one to the agent's last request before it stops.
7. **An order that expires** (§4). `expired` is how an order with no report reads once its time has passed, and is not stored. A report that comes later, from an agent that acted in time and lost its connection, is then the order's one outcome. And the server sends an order until it knows its outcome, so §2's check 4 does not refuse, nor report, an order whose signature and agent pass and whose id the agent already accepted: it ignores it.
8. **The record** (§4, §Compliance). SPEC-031's history cannot take an order: its checks admit rules and suppressions alone. The orders' own table is the owner's history, written once.
9. **Four facts corrected.** §Consequences' "one TOTP code per user per time step": the api refuses a code already used, not a time step, and accepts the codes of the step before, the current one and the next, so submissions need not be a step apart. §3's *Within its rights*: `windows-sys` gains `Win32_System_Rpc` and the features that read the host's resolvers besides the filtering platform's; still no crate. And §4's fresh code stops a stolen analyst's session but not an admin's, which can make a user and complete its invitation: SPEC-037 asks for the code in those acts too (its Open question 3, which Manuel answered with this amendment). And LocalSystem holds the debug privilege enabled without asking: the agent enables none, and a process's own access list does not stop its end.
10. **Two amendments this ADR announced and that were not written.** ADR-0004's is written with this one. ADR-0021's comes with the SPEC of a playbook's proposal, which follows SPEC-037; until then the loader refuses a live `agent.isolate`, and §4's *A playbook* is not built.

**Effect on other sections.** §Consequences' *A compromised api orders* gains that ingest can lie about an order's outcome and a host's state, which pass through it (the threat model's Amendment 2026-12-25). Status stays `Accepted`.

## Amendment 2026-12-26: WSL is turned off while the isolation lasts

**Status.** Proposed by Claude Code and ratified by Manuel on 2026-12-26 ("Si"). That WSL is turned off is his decision of the same day ("Apagarlo (Recomendado)"), told what it costs. This text adds a means to §3's isolation, answers A8, and makes an exception to the Amendment 2026-12-25, item 3.

**What surfaced it.** E15 on 2026-12-26 (`docs/product/validation-plan.md`, *Results of the lab of 2026-12-26*). An isolated host's WSL kept its network when it used mirrored networking, which any user of the host can choose for their own distributions. An attacker with that user's rights can too.

**The amendment.**

1. **§3, `isolate`, gains WSL's own policy beside the filters.** Once the filters are in force, the agent sets `AllowWSL` to 0, Microsoft's policy that turns WSL off for every user of a computer ([WSL's settings](https://learn.microsoft.com/en-us/windows/wsl/intune)). WSL's service then ends what runs and refuses what would start: read on two hosted runners, where an open connection ended at once and WSL's machine in under a second, and nothing had to restart for WSL to work again (SPEC-037's Amendment 2026-12-26).
   - The filters come first and do not depend on it. When it fails, the host is as isolated as today, and reads `partial`.
   - Every distribution is turned off, one that the filters already cut too: any user can change its network, and one rule for all is what can be checked.
   - The agent keeps the value that was there, and gives it back at each end of the isolation: `release`, the undo of the first 5 minutes, the local release and the uninstallation. There it undoes a 0 alone, and leaves any other value that someone wrote meanwhile.
   - Where the server runs on the host itself or on a machine behind it, or Windows does not say, WSL is left alone, since it could be where the server is, and the host reads `partial` unless WSL was off already.
2. **A8 stands, and does not decide against this.** A8 rejects the firewall's rules because a policy can override them, and the isolation would then depend on the host's configuration. The same is true of `AllowWSL`: a management policy, or an administrator, can write 1 again. Two things differ. The isolation does not rest on it: the filters carry it, whatever becomes of the value. And the agent reads the value, and whether WSL's machine ended, each time it reads its filters, so a value that was overridden shows as `partial` at the next reading.
3. **§3, *Within its rights*, holds, with two acts more.** The agent writes a setting of Windows that is not the product's, which it did not do before. It is one fixed value, and no order carries it. And it reads the names of the processes that run, and whose a machine of WSL's is, to see whether it ended; it keeps and sends none. No privilege, process or crate is added: `windows-sys` gains the functions for the registry and for listing processes.
4. **The exception to the Amendment 2026-12-25, item 3.** It says that no removal of the product leaves a host isolated for good. That holds for the host's network. It does not for WSL: a value in the registry names no service, while the filters' provider does, so nothing in Windows ends it with the product. After a removal of the MSI by `msiexec`, or any other that runs none of our code, the host has its network back at the next start of Windows, and **WSL stays off until an administrator removes the value**, with the command the runbook gives, or an agent installed again gives it back, when it is released or uninstalled with its setup. An uninstallation by the setup gives it back, except in the cases of SPEC-024's Amendment 2026-12-26, point 4.

**What a user of the host loses.** More than an isolation takes today, which is the network alone:

- every program that runs in any of their Linux systems, with what it had not saved to a file, and the same for the other users of the host. The files stay;
- Docker Desktop and its containers, when it runs on WSL;
- WSL itself until the release, and after it they start their distributions again by hand.

**What the investigation loses:** what an attacker had in that machine's memory. Its disk stays. Whoever needs the memory takes it before the isolation, with the network still open. The form of an isolation says all this before it is confirmed.

**Discarded.**

- **Two rules in the firewall Windows has for WSL.** On PE they cut mirrored WSL's new connections and not one already open. They would keep the user's work and leave an attacker's session alive.
- **Forbidding mirrored networking alone,** another policy of WSL's. WSL's service ends what runs for `AllowWSL` alone (2.6.3, `src/windows/service/exe/ServiceMain.cpp:75-88`), so a mirrored machine that runs would go on.
- **`wsl --shutdown`.** WSL refuses LocalSystem (2.6.3, `src/windows/service/exe/LxssUserSessionFactory.cpp:213-215`), the agent starts no process, and any user could start WSL again.
- **Saying so and no more,** as today: the form asks the person to turn it off by hand, on a host they may not reach.

**Effect on other sections.** §Consequences, *Negative*, gains the losses above and item 4. "Uninstalling the agent removes its filters" (§Compliance) gains: and gives WSL back. The threat model's R21 and accepted threats change with this amendment. Until SPEC-037's code lands, an isolation does not touch WSL. Status stays `Accepted`.

## References

- [ADR-0004](0004-agent-server-protocol.md) — the protocol, its tolerance of 5 minutes, revocation; amended in place with this ADR.
- [ADR-0005](0005-detection-rules-and-ml-in-parallel.md) — the action policy by reversibility.
- [ADR-0009](0009-event-delivery-and-buffer.md) — at-least-once delivery, which the results follow.
- [ADR-0010](0010-agent-privilege-model-mvp.md) — the agent's privileges, unchanged.
- [ADR-0014](0014-human-authentication-model.md) — roles and TOTP.
- [ADR-0016](0016-forensic-evidence-hash-chain.md) — a signing key in the api, never in ingest (§5).
- [ADR-0021](0021-soar-mvp-playbook-executor.md) — containment in dry-run (§3) and its deferral (A4); amended with this ADR.
- [SPEC-008](../specs/SPEC-008-auth-core.md), [SPEC-022](../specs/SPEC-022-soar-mvp-playbooks.md), [SPEC-024](../specs/SPEC-024-agent-installer-service.md), [SPEC-028](../specs/SPEC-028-secrets-sealed-in-the-services.md), [SPEC-031](../specs/SPEC-031-alert-suppressions-and-rule-state.md) — TOTP replay, playbook actions, the service and its custody, sealed keys, the owner's history.
- [Threat model](../security/threat-model.md) — §1, R6, R19 and the accepted *Containment is not performed*; amended with this ADR.
