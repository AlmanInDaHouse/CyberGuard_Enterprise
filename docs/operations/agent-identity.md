# Agent identities

This document is for the operator of the server. It covers what the server holds of each enrolled agent, how ingest's log shows that it refuses one, the alerts for an agent that stops, an agent's revocation and what undoing one means, an agent's identity copied to another endpoint, a restore's effect on the agents, and the compromise of ingest's CA (SPEC-025). It holds for the agents of Windows endpoints and of Linux servers alike, but where it says which. A command runs as root in the bundle's directory ([README.md](README.md)).

## What the server holds of an agent

An enrollment ([install.md](install.md#enroll-the-first-agent), or [linux-agent.md](linux-agent.md#install-enroll-and-start) for a Linux server) gives the endpoint a new agent: an id the server assigns, a key the endpoint generates and keeps, and a certificate that ingest's CA signs for that key, which lasts 90 days, or less when the CA ends sooner. Ingest keeps the agent's row in Postgres:

- its id, its org, its public key, its certificate and the certificate's end;
- the token that enrolled it, by the identifier `issue-token` printed or the dashboard's tokens page lists ([install.md](install.md#on-the-server-the-trust-anchor-and-a-token));
- the host name, platform and agent version the endpoint last sent, which the endpoint chooses ([data-protection.md](data-protection.md#postgres)); and, apart, the platform it enrolled as: `windows`, `linux` or, for any other text, `other`. Nothing changes that one later, and it decides which events ingest takes from the agent: from `windows`, processes, connections and logons; from `linux`, logons by SSH and uses of sudo; and from `other`, none, and its heartbeats alone. When the endpoint now sends another platform than that one, the agents page and the agent's own show both, with *enrolled as* beside the second;
- a pending certificate: one ingest issued at a renewal and the agent has not yet used;
- its revocation, with its time and reason, once it is revoked;
- its copy flag ([A copied identity](#a-copied-identity)), and the start of its process as its last heartbeats gave it; and what the agent last said of the orders it takes: the id of the command key its endpoint was given, the last order it accepted, whether its host is isolated and since when, and when it last refused an order for its signature ([response.md](response.md));
- what the endpoint last said of itself, a server or a workstation, and of the agent's leaving: a stop of the service, a shutdown or a suspend; and how its last silence of 5 minutes or more ended ([An agent that stops reporting](#an-agent-that-stops-reporting)).

Ingest accepts an agent's request only under the agent's certificate or its pending one, each compared with the row byte for byte. A certificate the CA signed that the row does not hold is refused, an older one of the agent's included. The first accepted request under the pending certificate makes it the agent's, and ingest logs `agent certificate promoted` with both certificates' serial numbers. A renewal is a request of the agent's, under its key and the new one, in the last 45 days of its certificate. The agent asks for one, at most once an hour, when the certificate it presents has 45 days left or fewer, and logs `agent certificate renewed` when it keeps the answer ([install.md](install.md#check-that-the-agent-reports)). It keeps its older certificate and key until a request under the new ones is accepted, and goes back to them, logging `the renewed certificate was refused; going on with the older one` with the reason, if the server's handshake refuses the new certificate or ingest refuses it as `agent_superseded` ([A restore of the server](#a-restore-of-the-server)).

## Reading a refusal

Ingest logs each heartbeat it refuses as `heartbeat rejected`, and each renewal it refuses as `renewal rejected`, with the `reason`, the `response_status` and, once the request is read, the `agent_id` it named. Three reasons concern the agent itself:

| `reason` | Status | What it means |
|---|---|---|
| `unknown_agent` | 401 | No agent of that id, or a client certificate that names another. An endpoint enrolled after the backup a restored server came from gives it ([A restore of the server](#a-restore-of-the-server)). |
| `agent_revoked` | 403 | The agent is revoked ([Revoking an agent](#revoking-an-agent)). |
| `agent_superseded` | 403 | The request presents a certificate of the agent's that is neither its certificate nor its pending one: a copy of the endpoint ([A copied identity](#a-copied-identity)), an endpoint or a server restored from a backup taken before a renewal, or a certificate signed with the CA's key outside a renewal ([The compromise of ingest's CA](#the-compromise-of-ingests-ca)). |

The other reasons are a malformed request, an event that the platform the agent enrolled as may not send (`event_not_of_platform`, with the event's class and that platform; the answer says `invalid_request`), the envelope's own checks of its time, its nonce and its signature, a pending certificate's promotion the database did not record, and a renewal's own refusals: a renewal not yet due, a second one within 10 minutes, and a new key's signature that does not verify. Ingest logs a refused enrollment as `enroll rejected`, with its reason, `rate_limited` among them ([install.md](install.md#on-the-server-the-trust-anchor-and-a-token)), a store it cannot reach as `backend unavailable`, and, as `agent platform differs from its enrollment`, an agent that starts to say, in a heartbeat ingest takes, another platform than the one it enrolled as, whose events are still judged by the one it enrolled as. On the endpoint, the agent logs a refused heartbeat as `signed envelope rejected by server`, with the status and the `reason` the answer names, and keeps running; after the retries it drops that batch's events ([install.md](install.md#check-that-the-agent-reports)). A renewed certificate refused as `agent_superseded` while the agent keeps its older one is the exception: the agent goes back to the older one, as above, and sends the batch again under it. No refused heartbeat stops it. An agent that could not renew is refused at its certificate's end, and its service stops with code 7 ([install.md](install.md#the-agents-exit-codes); on a Linux server, [linux-agent.md](linux-agent.md#when-it-ends-with-a-code)).

This command prints ingest's lines of these refusals and of refused enrollments, of the copy signals and of the promotions that the container logs still hold:

```sh
docker compose logs --no-color ingest | grep -F -e 'heartbeat rejected' -e 'renewal rejected' -e 'enroll rejected' -e 'agent duplicate suspected' -e 'agent certificate promoted'
```

The container logs keep five files of 10 MB for each container ([data-protection.md](data-protection.md#container-logs)); a longer record is the installation's log shipping ([configuration.md](configuration.md#logs)).

## An agent that stops reporting

Ingest raises two alerts of its own when an agent goes silent (SPEC-036). Each opens an incident, announced by the email and the webhook as any other is. No rule file holds them, so neither can be turned off or suppressed.

| Alert | What it means | What to do |
|---|---|---|
| `cg.agent_stopped`, High: *Agent stopped while the computer was on* | The agent's service was told to stop, or ended itself, and was not back in 5 minutes; or the agent came back after 5 minutes or more as another process, on a system that had not restarted, whatever it had said before. | Ask who stopped it: maintenance, an uninstallation, an upgrade that took more than 5 minutes. If nobody did, treat the computer as attacked: stopping the agent takes administrative rights on it. Read what the agent sent before its silence, and start the service again. |
| `cg.agent_silent`, Medium: *Agent stopped reporting* | The agent said nothing for 15 minutes and gave no reason, on a server that is not marked otherwise, on a computer marked as always on, or on any computer with an alert of a detection rule, of Medium or higher and not suppressed, in the hour before. | Check that the computer is on and reaches the server, then its service with `sc.exe query CyberGuardAgent` and the agent's log ([install.md](install.md#check-that-the-agent-reports)), or on a Linux server with `systemctl status cg-agent` ([linux-agent.md](linux-agent.md#see-that-it-works)). When the computer is on, reaches the server and has no agent running, its process was ended: treat it as a stopped one. |

- **Several at once** give one alert and one incident for all, with their number in the title: at least 5 agents, and a tenth of those heard from in the last day, silent within 2 minutes of each other. Look first at what they share: a site's network or power for *stopped reporting at once*, and a deployment tool, or an attacker with rights on all of them, for *were stopped at once*.
- **A computer that is shut down, restarted or put to sleep** says so and raises nothing, unless its return shows that the agent was stopped meanwhile: then `cg.agent_stopped`, as above. What it says can be lost on the way, and a computer that loses its power or its network says nothing, nor does a Linux server that is suspended: one that is always on then raises `cg.agent_silent`. A workstation that is not marked as always on and goes silent alone, with no such alert in the hour before, raises nothing.
- **A daily summary by email** lists the computers that are away, those that raised nothing among them. Without the relay no email goes out, and only the dashboard shows them. At the first scan after 06:00 UTC, with the relay set, ingest sends `CG_NOTIFY_RECIPIENT` one email for each org that has something new to list: computers that are not always on and have said nothing for an hour or more; always-on ones that were shut down or put to sleep an hour ago or more and are not back; and any computer not heard from for 7 days. Each silence is listed once in each part, 50 lines at most, and what does not fit waits for the next day's. A send that fails is logged as `silence summary send failed`, with its `code`, and is not repeated: the next day's email lists the computers still away.
- **On the dashboard**, the agents page says in words whether each agent is reporting, asleep, shut down, stopped, silent without a goodbye or never heard, and since when. An agent's own page lists its last 20 silences and how each ended, and the incident of a silence lists its agents, one or many. An admin and an analyst see all three.
- **Mark a computer as always on, or as not**, on its agent's page: under **Presence**, an admin chooses **Change**. Mark as always on a client Windows that works as a server, so that its silence raises an alert, and as not always on a server that is turned off on purpose, so that it raises none. An agent of an earlier version does not say what its computer is: mark its server until you upgrade it. The mark changes nothing for an agent that was stopped, a silence after an alert of a detection rule, or several at once. The audit log keeps each change as `agent.always_on`, with the mark before and after.
- **An incident of `cg.agent_silent` closes itself**, as `resolved`, 15 minutes after the last of its agents is back with no restart seen, its own or the system's, as after a network failure, if nobody had taken it. The 15 minutes let the server read what the agents kept meanwhile. It stays open when a computer restarted, when an agent did, when an agent of an earlier version came back, which does not say, and when a detection rule raised an alert of Medium or higher, not suppressed, in the hour before the silence or during it: find out why.
- **Revoke an agent before you uninstall it**, and before you retire its computer ([Revoking an agent](#revoking-an-agent)). An uninstallation stops the service, which raises `cg.agent_stopped` 5 minutes later; so does the removal of a Linux server's package. A revoked agent raises nothing.

Ingest raises neither for a while after it starts, or after a store it needs has failed, 5 minutes for a stopped agent and 15 for a silent one, since every agent looks silent then; the daily summary waits 15 too. An alert for an agent that came back does not wait. While ingest is down it raises nothing, and nothing says that it is down: watch the server itself. Two lines of its log say that a silence may go unseen:

- `silence_scan_failed`: a scan could not read or write Postgres, with the error's `code`. The next one runs a minute later.
- `silence_scan_agent_skipped`: an agent's alert could not be written in three scans in a row, and is not tried again until ingest restarts. The lines `silence_scan_agent_failed` before it give the code.

## Revoking an agent

A revocation is kept on the agent's row: its time, which the database sets, and a reason of 1 to 500 code points. Ingest refuses every heartbeat and renewal of a revoked agent with `403 agent_revoked`, and stores none of its events. The agent's row and the events it delivered before stay on the server. On the endpoint the agent keeps running, logs each refusal and drops its events after the retries. It cannot renew, so it stops at its certificate's end, with code 7. A revocation refuses every endpoint that holds the agent's key, the original included. A revoked agent takes no order either, and a host that was isolated stays isolated: release it from the dashboard before you revoke its agent, or afterwards on the host itself ([response.md](response.md#release-on-the-host-itself)).

An admin revokes an agent on the dashboard's agents page, **Agents** in its navigation:

1. Find the agent's row: the list shows each agent's host name, the latest enrolled first, and the **Token id** filter shows the agents a token enrolled.
2. Choose **Revoke** on its row, and write the reason, of 1 to 500 code points: a text of the operator's, which the page shows to every admin and analyst of the org, and which can name a person ([data-protection.md](data-protection.md#postgres)).
3. Choose **Confirm revocation**. The page shows the agent as revoked, with the time and the reason.

The api writes the revocation and an `agent.revoke` row in the audit log, which names the admin and the agent and holds no reason, in the same transaction (SPEC-026). An analyst sees the agents and their revocations, and cannot revoke. This document gives no step in the database.

## Undoing a revocation

Nothing in the product undoes a revocation. Once a revocation is set, the database refuses any change to it. Ingest's runtime role has no right to write one; the api's writes one, by its route for an admin, and cannot change it. The database's owner role for ingest, `cg_ingest_owner`, holds the trigger that refuses the change, and could disable it; this document gives no such step. An agent revoked by mistake stays revoked. Its endpoint is purged and enrolled anew with a new token, as [install.md](install.md#the-setups-result) says after its table, or a Linux server enrolled again, as [linux-agent.md](linux-agent.md#enroll-a-server-again) says, which gives it a new agent. The revoked agent's row and its events stay on the server.

## A copied identity

A copy of an enrolled endpoint's disk carries the agent's key ([install.md](install.md#the-windows-endpoint)), and so does, on a Linux server, a copy of the agent's files alone ([linux-agent.md](linux-agent.md#a-server-that-is-retired-copied-or-restored)), and the server cannot tell the copy from the original. Ingest flags the agent when it sees either of two signs, and logs `agent duplicate suspected` with the agent's id and the `signal`:

- `superseded_certificate`: a request presents a certificate of the agent's that is neither its certificate nor its pending one ([Reading a refusal](#reading-a-refusal)): once either holder has renewed, the other's requests present one;
- `interleaved_process`: two processes take turns as the agent, by the start that each heartbeat gives, its time less its process's uptime.

The flag is set once, with its first signal and its time. A later signal changes neither and logs nothing, and neither running service clears it. No alert is written, no request is refused for the flag, and nothing revokes the agent. A flag is a sign, not proof: a virtual machine reverted to a snapshot, a step of the endpoint's clock and its correction of more than 2 minutes each, and an endpoint restored from its own backup or snapshot taken before a renewal raise one too, as a server restored from a backup taken before a renewal does ([A restore of the server](#a-restore-of-the-server)). The dashboard's agents page shows the flag on the agent's row, as **Copy suspected** with its signal and its time, to an admin or an analyst; the log line carries it, and the api's inventory of the agents, `GET /v1/agents`, as `duplicate_signal` and `duplicate_signal_at`.

The remedy is the revocation ([Revoking an agent](#revoking-an-agent)), which refuses every endpoint that holds the agent's key. Then each endpoint that held it is purged and enrolled anew with a new token, as [install.md](install.md#the-setups-result) says after its table, or as [linux-agent.md](linux-agent.md#enroll-a-server-again) says of a Linux server, and each has an agent of its own. An endpoint is imaged, as a template or for a deployment tool, before its setup runs, never after, and a Linux server before its enrollment.

## A restore of the server

A restore ([backup-and-restore.md](backup-and-restore.md#after-a-restore)) brings back the agents' rows as they were at the backup:

- An agent enrolled before the backup, whose certificate has not changed since, is accepted with no new enrollment.
- An agent that renewed its certificate after the backup has, in the restored row, the certificate it had at the backup and no pending one. Ingest refuses its newer certificate with `403 agent_superseded`, and flags it as a copy ([A copied identity](#a-copied-identity)).
  - An agent that had no request under its newer certificate accepted before the restore, so that it still keeps its older one, goes back to the older one and logs `the renewed certificate was refused; going on with the older one`. When that older certificate is the one the restored row holds, ingest accepts the agent again with no new enrollment, and the agent renews from it when its schedule says. The flag stays: read the agent's log and its row, and decide.
  - Any other, one whose first request under its newer certificate ingest had accepted before the restore, or one that renewed twice since the backup, is refused under every certificate it holds and cannot renew. It stays so until it is revoked ([Revoking an agent](#revoking-an-agent)) and its endpoint purged and enrolled anew. Until it is revoked, a copy of the endpoint that holds the restored row's certificate is accepted.
- An agent enrolled after the backup has no row: ingest refuses it as `unknown_agent`, and its endpoint is enrolled anew.
- A revocation made after the backup is not in the restored database, and is to be made again. Neither is a copy flag raised after it, nor a use or a withdrawal of a token.

## The compromise of ingest's CA

Ingest's CA signs the agents' certificates and, unless the operator provides ingest's certificate and key, ingest's own server certificate. Its certificate is the agents' trust anchor, `server-ca.pem` ([install.md](install.md#on-the-server-the-trust-anchor-and-a-token)), except with an operator-provided pair, where the anchor is the CA that issued that pair ([configuration.md](configuration.md#placing-or-replacing-the-operators-pair)). The CA's private key is in Postgres, encrypted under `CG_INGEST_CA_PASSPHRASE` of `.env`, and in ingest's memory. Whoever holds a backup, or the Postgres database, together with `.env`, and whoever is root on the host or can use its Docker daemon, can hold the key.

A holder of the key can:

- sign a server certificate, for a name of `CG_AGENT_SERVER_NAMES`, that the agents anchored on `server-ca.pem` trust. From a position on their network path, it receives their enrollments' tokens, their heartbeats and their events, and answers them as the server. With an operator-provided pair, the agents trust no certificate ingest's CA signs as the server's.
- sign agent certificates, which ingest refuses: a certificate that the agent's row does not hold is `agent_superseded`, and flags the agent. The key alone takes over no enrolled agent.

The product has no rotation of its CA: ingest generates it at its first start, a restore brings back the backed-up one, and no command replaces it. A compromise of the CA's key is a compromise of the server, and its remedy is a new installation, with every endpoint enrolled anew:

1. Keep the compromised installation for the investigation. Stop it in its directory with `docker compose stop`, which removes no volume, and keep its volumes, its backups and its `.env`, apart from the new installation. Its endpoints keep running: the events they capture wait in their buffers, and the oldest are dropped once the buffers are full ([backup-and-restore.md](backup-and-restore.md#after-a-restore)).
2. Install the server anew from the release's bundle, as [install.md](install.md) does, on a host the compromise did not reach, with a `.env` that `setup.sh` fills anew, so that every secret is new and ingest generates a new CA. Do not copy the compromised installation's `.env` into it, nor restore its backups: the dump holds the CA's key, and that `.env` the passphrase that opens it.
3. Record the new installation's fingerprints, the CA's and the forensic key's, as [install.md](install.md#on-the-server-the-trust-anchor-and-a-token) and [its forensic key's section](install.md#record-the-forensic-keys-fingerprint) record them, and its command key as [its own section](install.md#record-the-command-key) does, and create its users again.
4. Enroll every endpoint anew: purge it ([install.md](install.md#the-purge)), then run the setup with the new installation's `server-ca.pem`, its fingerprints and a new token, as [install.md](install.md#the-setups-result) says after its table. On a Linux server, put the new `server-ca.pem` and an `agent.toml` with its fingerprint in place, and enroll it again ([linux-agent.md](linux-agent.md#enroll-a-server-again)). An endpoint not yet purged that reaches the new installation stops: its agent refuses the new server's certificate, code 6, or the new server refuses the agent's, code 7 ([install.md](install.md#the-agents-exit-codes)).

The compromised installation's events, alerts, incidents and audit log stay in it and in its backups; nothing in the product moves them to the new one. A forensic export its key signed stays verifiable under the fingerprint recorded for it ([forensic-verification.md](forensic-verification.md)).
