# Data-processing agreement (GDPR Art. 28): draft skeleton

**Status:** DRAFT for counsel. Not legal advice and not a decision of the owner. Written at
commit `63cab32` (`main`, 2026-12-18); each statement about the product cites the repository at
that commit, those on the command line and the user of a process restated with SPEC-021's code and those on the
AI triage with SPEC-039's, and a later commit can make one untrue. Bracketed text `[...]` is a placeholder; where
options are listed, none is chosen. The facts about data come from
[`docs/security/data-inventory.md`](../security/data-inventory.md), whose own status line names
the commit it was written at; where the two differ, the code wins.

## Decisions for the owner / counsel

1. Whether the vendor offers any service that reaches customer data (remote support, receipt of
   logs or backups, a managed service), and so whether this agreement is needed at all (§0).
2. The support access model: screen-sharing with the customer's operator, an account on the
   customer's dashboard, or files the customer sends (§2); each changes what the vendor processes.
3. Sub-processors, if any (ticketing, email, file transfer, hosting for a managed service), and
   whether authorisation is general or specific (§6).
4. Transfers outside the EEA, if any sub-processor or support location requires them (§7).
5. The breach-notification period to the customer (§8), the audit regime and its cost (§10).
6. Liability under this agreement and its relation to the licence's caps (§12).
7. Whether 365 days by default, and no period for the Postgres records about people, are
   acceptable defaults to document to customers (`docs/security/data-inventory.md:293-295`).

## 0. When this agreement applies

CyberGuard is self-hosted. The customer runs the server on a Linux host it operates
(`docs/adr/0022-single-node-production-deployment.md:27-29`); the agent sends only to the server
it is configured for (`docs/adr/0004-agent-server-protocol.md:98`); the product sends nothing to
the vendor and gives the vendor no access to an installation
(`docs/security/data-inventory.md:25-49`). In that deployment the customer is the controller and,
on the facts of the product alone, **the vendor processes no customer personal data and is not a
processor**: licensing software is not processing. [Counsel to confirm.]

This agreement covers the cases in which the vendor does process personal data on the customer's
behalf:

- **Support with access**: the vendor sees the dashboard, a host's shell, or files the customer
  sends: container logs, which hold client IP addresses and request lines
  (`docs/security/data-inventory.md:402`), the audit log, a backup, which holds every record
  (`docs/security/data-inventory.md:413-420`), or a forensic export, which holds the events it
  seals, user names included (`docs/security/threat-model.md:326`).
- **A managed service** [not offered at this commit]: the vendor operates the server for the
  customer.

If neither occurs, this agreement is [not signed / signed and dormant].

**The AI triage does not change this.** It is off as installed, and at this commit it cannot be turned on: its
evaluation has not passed (`docs/specs/SPEC-039-ai-triage.md`, §Operational §13). In a version where it can, a
customer that turns it on sends filtered texts to a model vendor of its own choice, under its own account, key and
contract (`docs/security/data-inventory.md`, *What leaves for the AI*). Nothing of it reaches the vendor of
CyberGuard. That model vendor is the customer's processor, by an agreement between those two, and not a
sub-processor of this one. [Counsel to confirm, and to say whether the customer is told so in writing.]

## 1. Parties and roles

- **Controller**: [customer legal name, address, DPO contact].
- **Processor**: [vendor legal name, address, tax id], contact `contacto@cyberguard.es`
  [plus a privacy contact].
- The controller decides the purposes and means of the processing in its installation, including
  the retention periods it sets (`docs/operations/data-protection.md:3`).

## 2. Subject matter, duration, nature and purpose (Art. 28(3))

- **Subject matter**: [support of the CyberGuard installation / operation of a managed
  installation].
- **Duration**: the term of [the support contract], plus the time to return or delete data (§9).
- **Nature**: [viewing; receiving and storing files for diagnosis; operating the installation].
- **Purpose**: diagnosing and fixing faults and security issues of the CyberGuard product at the
  controller's request; [operating the service].
- Categories of data and data subjects: Annex 1.

## 3. Instructions

The processor processes the data only on the controller's documented instructions, including on
transfers (Art. 28(3)(a)), and informs the controller if an instruction infringes data-protection
law. Default instruction: [access only for the ticket opened, only the data needed, deleted when
the ticket closes].

## 4. Confidentiality

Persons authorised by the processor are bound to confidentiality (Art. 28(3)(b)). [The vendor is
a sole developer at this commit; counsel to word the clause for that and for future staff.]

## 5. Security of processing (Art. 32)

The processor applies the measures of Annex 2 to its own handling of the data. The product's own
measures, which protect the data inside the controller's installation, are the controller's to
configure and are described in [`docs/security/security-overview.md`](../security/security-overview.md).

## 6. Sub-processors

[Option A: no sub-processor. Option B: general written authorisation, with the list in Annex 3
and [30] days' notice of a change, during which the controller may object (Art. 28(2), (4)).]

The vendor of a model that the controller connects to the AI triage is not one of them (§0).

## 7. Transfers outside the EEA

[None / under Standard Contractual Clauses (Commission Decision (EU) 2021/914) / an adequacy
decision.] [Counsel: if release distribution or support tooling is on a non-EEA provider, whether
any personal data is transferred.]

## 8. Personal-data breaches

The processor notifies the controller without undue delay after becoming aware of a breach of the
data it processes (Art. 33(2)), and in any case within [24 / 48] hours, through [channel], with
the information Art. 33(3) lists as far as it has it. The controller decides on notifying its
supervisory authority and the people concerned (Arts. 33, 34;
`docs/security/product-incident-response.md:262-269`).

## 9. Assistance, return and deletion

- The processor assists the controller with data subjects' requests (Art. 28(3)(e)) and with
  Arts. 32 to 36 (Art. 28(3)(f)). [Product fact for the controller: the bundle has no command or
  route that exports or deletes one person's data (`docs/operations/data-protection.md:377`);
  the one lever is a shorter period for a whole class, at least 7 days
  (`docs/operations/data-protection.md:379`).]
- At the end of the services, the processor [deletes / returns and deletes] the data it holds,
  within [30] days, and certifies it, unless law requires storage (Art. 28(3)(g)).

## 10. Records, information and audits

The processor keeps a record of processing activities (Art. 30(2)), makes available the
information needed to demonstrate compliance, and allows audits [on [30] days' notice, at most
[once a year], at the controller's cost, or by a report of an independent auditor]
(Art. 28(3)(h)).

## 11. Term

This agreement lasts as long as the processor processes data for the controller.

## 12. Liability and precedence

[Liability as in the main agreement / separately capped / uncapped for data-protection breaches:
owner and counsel.] In a conflict about personal data, this agreement prevails over the main
agreement.

## Annex 1. Categories of data subjects and personal data

Source: [`docs/security/data-inventory.md`](../security/data-inventory.md), at the commit its
status names. Special categories (Art. 9) are not intended; the product does not collect file
contents, keystrokes or screenshots (`docs/security/data-inventory.md:313-333`). It does collect the
command line of each process, free text that whoever starts it writes.
[Counsel: whether a command line, a process image path or a host name could reveal one, and how that
is handled.]

| Data subjects | Personal data | Where kept, retention as built |
|---|---|---|
| People who use the controller's Windows endpoints (staff, contractors, others) | Logons (Security log events 4624, 4625): account SID, user name and domain, logon type, authentication package, source IP address and workstation name, failure codes, elevated token; service and machine accounts left out, and a failed logon's name withheld unless the account exists (`agent/cg-agent/src/logon/mod.rs:155-158`, `:194-206`) | ClickHouse, 365 days after arrival by default, 7 to 3650 settable (`services/ingest/src/db/clickhouse-bootstrap.ts:11-21`) |
| The same | Process starts and ends: name, image path (which can hold a user name), ids, times, exit code (`docs/security/data-inventory.md:116-156`) | ClickHouse, 365 days by default |
| The same | Of a process start, its command line, which can name people, documents and addresses, and can hold a secret the agent's list does not know, and the SID of the account it runs as (`docs/operations/data-protection.md`, *The command line and the user of a process*) | ClickHouse, 365 days, not settable; an encrypted backup can hold one up to about 730 days after its arrival |
| The same, and the remote parties of their connections | TCP connections: source and destination IP addresses and ports, direction, local process (`docs/security/data-inventory.md:159-184`) | ClickHouse, 365 days by default |
| People who use the controller's Windows endpoints | When an endpoint was on or away, which can say when its user was at it: the agent's regular reports; what it says as it leaves (a stop of its service, a shutdown or a suspend); its last silence; and the silences kept, with when each began and ended and how (`docs/security/data-inventory.md:239`, `:241-242`, `:366`) | ClickHouse, the reports, 30 days by default; Postgres, what it last said and its last silence, no period; a silence kept, 30 days after it ended or the agent was revoked, or no period when it raised an alert |
| People whose name a host name carries | The endpoint's host name, platform and agent version (`docs/security/data-inventory.md:235-247`) | Postgres, no period; when the operator has set up email, the daily summary of silent computers, each by its host name, with since when and what its agent said, to the operator's mailbox |
| The above, through derived records | Alerts' matched attributes (image paths, addresses, a logon's SID and source address), suppressions' conditions, explorer searches' audit rows, and the image path of a process an operator ordered ended (R19, `docs/security/threat-model.md:1221-1229`, `:1400-1401`) | Postgres, no period |
| People who use the controller's Windows endpoints, in an installation that turned the AI triage on | The names, SIDs, addresses, host names and pieces of command lines that the placeholders of each text sent stand for, kept on the controller's server; the mark of each event (`docs/security/data-inventory.md`, *What leaves for the AI*) | Postgres, 365 days when rated medium or high, 30 otherwise, or the class's period if shorter |
| The controller's CyberGuard users (operators) | Email, role, status, times; Argon2id password hash; sealed TOTP secret; audit log rows with client IP address; sessions; sign-in counters by email and IP (`docs/security/data-inventory.md:387-408`); the orders each gave to an endpoint's agent, with their reason (`docs/security/data-inventory.md`, *Orders to the agents*) | Postgres, no period; Valkey, minutes to 24 hours |
| The notification recipient | Email address (`docs/security/data-inventory.md:401`) | `.env`, as set |
| Anyone whose address reaches the server | Client IP addresses in the container logs (`docs/security/data-inventory.md:402`) | Five files of 10 MB per container |

Backups hold every Postgres record and every event (`docs/security/data-inventory.md:413-420`).

## Annex 2. The processor's technical and organisational measures

[To be written by the owner for its own environment: device encryption, MFA on accounts, access
only during a ticket, no copies outside [location], deletion at ticket close, secure transfer
channel for files, logging of access, staff confidentiality, incident procedure.]

## Annex 3. Sub-processors

| Name | Service | Location | Data | Safeguard |
|---|---|---|---|---|
| [none] | | | | |
