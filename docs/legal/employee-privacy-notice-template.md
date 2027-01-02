# Staff privacy notice for endpoint security monitoring: template

**Status:** DRAFT template for the customer and its counsel. Not legal advice and not a decision
of the owner. Written at commit `63cab32` (`main`, 2026-12-18); the description of what CyberGuard
collects cites the repository at that commit, and what it says of the orders to a device is restated
with SPEC-037's code, of a device that stops reporting with SPEC-036's, of a program's command line and
account with SPEC-021's and SPEC-041's, of the AI triage with SPEC-039's, and of a Linux server with SPEC-043's; a later release can change it: the customer
re-reads [`docs/security/data-inventory.md`](../security/data-inventory.md) at the release it
installs. The customer is the controller and issues this notice in its own name
(`docs/operations/data-protection.md:3`); the vendor supplies the product facts only. Text in
`[...]` is the customer's to fill or choose.

## Decisions for the owner / counsel

Also for each customer's counsel.

1. The legal basis the customer relies on: legitimate interest in network and information
   security (GDPR Art. 6(1)(f), Recital 49), a legal obligation (Art. 6(1)(c), for example NIS2
   or sector rules), or both; consent is generally not a valid basis in employment. To confirm.
2. Whether Art. 13 (data collected from the person) or Art. 14 (collected from their device's
   logs) governs, and how non-staff users of the devices and remote parties are informed.
3. Spain, to confirm: LOPDGDD Art. 87 (privacy and the use of digital devices at work: criteria
   for use set with the participation of workers' representatives, and workers informed); Art. 88
   (digital disconnection); Art. 89 and Art. 90 (video, sound and geolocation: the product
   collects none of these, but counsel to confirm they are not engaged); Art. 91 (collective
   agreements may add guarantees); and the Workers' Statute, Art. 20.3, Art. 20 bis and Art. 64
   (information to, and report of, the works council before control systems are introduced).
4. Whether a data-protection impact assessment (Art. 35) is required for systematic monitoring of
   staff devices, under the Spanish supervisory authority's (AEPD) list. To confirm.
5. The retention periods the customer sets, and whether it accepts the records the product keeps
   without a period (§6).
6. How the customer answers access and erasure requests, given the product's limits (§8).
7. Whether the vendor gives the customer a Spanish-language version of this template.
8. The AI triage, only if the customer turns it on, which it is not to do yet
   (`docs/operations/ai-triage.md`, *Before it is turned on*): the impact assessment,
   the agreement with the model's vendor, what staff and their representatives are told of it (in Spain,
   the Workers' Statute, Art. 64.4(d), on algorithms and AI systems, to confirm), and the paragraphs of
   §5 and §7 that speak of it.

---

## [Customer name]: information on the security monitoring of [company] devices

**Controller:** [legal name, tax id, address]. **Data protection officer:** [name or role, email].

### 1. What this is

[Customer] uses CyberGuard Enterprise, a security monitoring system, to detect and investigate
cyber attacks on its Windows computers and servers[, and on its Linux servers]. A program, the CyberGuard agent, runs on
[the devices listed in §3] and sends security events to a server that [Customer] operates on its
own infrastructure. The supplier of the software does not receive these events
(`docs/adr/0004-agent-server-protocol.md:98`; `docs/security/data-inventory.md:25-47`).

### 2. Purposes

- Detecting attacks and misuse: rules raise alerts on suspicious combinations of programs,
  of what a program was started with, of network connections and of sign-ins.
- Investigating and responding to security incidents, including preserving evidence and, where it is
  enabled, cutting an attacked device off the network or ending a harmful program on it (§4).
- [Complying with [legal or sector obligation].]

[Customer] does not use this system to measure productivity or performance, [to monitor the
content of communications,] or [other purposes excluded]. [Counsel: state only what the customer
commits to.]

### 3. Which devices

[All Windows devices owned by [Customer] / the devices listed in [policy]]. [The Linux servers: [list].] [State whether
personal devices are excluded; the agent is installed by an administrator on each device.]

### 4. What is collected

When you use a monitored Windows device, the agent records[ (for a Linux server, see below)]:

- **Sign-ins to the device**, successful and failed: your account's identifier (SID), user name
  and domain, the type of sign-in, the method, and for a sign-in over the network the source
  address and computer name. Successful sign-ins by system and service accounts are left out, and when a
  sign-in fails for an account that does not exist, the typed name is not kept, in case it was a
  password (`agent/cg-agent/src/logon/mod.rs:155-158`, `:194-206`). Whether sign-ins are recorded
  at all depends on the device's Windows audit settings (`docs/security/data-inventory.md:88-90`).
- **Programs started and stopped**: the program's name and its location on disk, which can include
  your user name (for example a profile folder), its parent program, times and exit code
  (`docs/security/data-inventory.md:120-160`).
- **What each program was started with**: its command line, the text that you, a shortcut or another
  program gave it when it started, up to its first 1024 characters, and the identifier (SID) of the
  account it ran as. A command line can name documents, folders, addresses and people. Before it leaves
  the device, the agent hides the passwords and other secrets it recognises in it. It does not
  recognise all of them, so do not type a password on a command line
  (`docs/operations/data-protection.md`, *The command line and the user of a process*).
- **Network connections** the device opens or accepts: the two IP addresses and ports, the
  direction and the program that made it. Not the content, the amount of data, the websites or
  addresses visited by name, or DNS queries (`docs/security/data-inventory.md:163-188`).
- **The device's name**, which may include your name if the device is named after you
  (`docs/security/data-inventory.md:271-283`).
- **That the device is on, and when it leaves**: the agent reports regularly while the device is on,
  and says when the device shuts down, restarts or goes to sleep (some laptops say so when their
  screen turns off) and when the agent itself is stopped. This can show when you were using the
  device. It does not say who was at it
  (`docs/security/data-inventory.md:277-278`, `:283-287`).

**Not collected** (`docs/security/data-inventory.md:349-375`): the content of files, documents,
email or chat; browser history, or web addresses other than one a program was started with;
keystrokes, clipboard, screenshots, screen, camera or microphone recordings; location; file activity;
installed software or settings. The system cannot open your files, see your screen, or run programs or commands on your device
(`docs/security/security-overview.md`, *Privilege model*).

**On a Linux server.** [Keep this paragraph only if the agent is on one of §3.] If you have an account on
a Linux server of §3, the agent there records your logons by SSH and your uses of sudo, accepted or
refused: your account's name and number, the time, for SSH the address you came from and the method (a
key, a password), and for sudo the account that you turned into. When one is refused it records one word
that says why, and when the account does not exist, the name that was typed is not kept, in case it was a
password. The accounts of services are recorded too, and so is the address of whoever tries to enter and
is refused. It also records the server's name, that it is on, and when it shuts down or the agent is
stopped. No rule raises an alert on a logon there: they are kept for an investigation. It does not
record the command given to sudo, its directory or its terminal, the fingerprint of your key, the
programs you run, the files you open, the connections you make, or the rest of the server's journal
(`docs/security/data-inventory.md`, *A logon of a Linux server*). From this system nobody can cut that
server off the network or end a program on it.

**What the security staff can do on your device.** [Keep this paragraph only if [Customer] enables it
on the devices of §3: an endpoint takes no order until its administrator gives the agent the server's
key (`docs/operations/response.md`).] In a security incident, an authorised member of [Customer]'s
security staff can cut your device off the network until they restore it, which stops your calls,
remote sessions and shared files, and can end a program that is running, so that what you had not
saved in it is lost. The system does neither by itself. Each order is recorded with who gave it, when
and why, and nobody can delete that record in the current version.

### 5. Who can see it

- [Customer]'s security staff with an account on the system, in three roles; a viewer does not see
  sign-in user names (`docs/security/data-inventory.md:332-347`). Each search is recorded in an
  audit log.
- Of these, only the analysts and the administrators of the system can see what a program was started
  with, its command line, when they ask for it while they look into an alert, an incident or an event.
  Each time is recorded in the audit log, with who asked and when
  (`docs/operations/data-protection.md`, *Who reads them*).
- [Customer]'s server administrators, who can read all stored data. No page of the system shows the
  accounts programs ran as: only its automatic detection and these administrators can read them
  (`docs/security/data-inventory.md:332-347`).
- Evidence packages and reports that authorised staff export for an investigation, which may be
  given to [legal advisers, insurers, law enforcement, courts] where needed.
- Notifications of incidents sent by email to [recipient] and to [a messaging or ticketing
  service]: in their supplied form these carry the incident's title, severity and device identifier, not your name,
  addresses or program paths (`docs/security/data-inventory.md:406-407`).
- [Where [Customer] has set up email for the system:] a daily email to [recipient] that lists the
  devices that have stopped reporting, each with its name, which may include yours, since when, and
  whether it had said that it was shutting down, going to sleep or being stopped
  (`docs/security/data-inventory.md:406`).
- [Service providers that operate or support the system for [Customer], under a data-processing
  agreement.]
- [Keep only if [Customer] has turned on the AI triage, which is off as installed and is not to
  be turned on yet:] [name of the model's vendor, its country], which receives, for each new kind of act on the
  devices, a description made of common technical words, short numbers and placeholders. Your name, your
  account, the device's name and addresses are replaced before it leaves (for example, `<user-1>`), and a
  description with anything else in it is not sent. It still says what kind of programs are used and at
  what part of the day (`docs/security/data-inventory.md`, *What leaves for the AI*). Authorised security
  staff can ask for a copy of what was sent with the names put back, for one event at a time; each request
  is recorded.

[Transfers outside the EEA: none / describe.]

### 6. How long it is kept

- Sign-ins, programs and connections: [365 days] after they reach the server, then deleted
  automatically (default 365 days, settable from 7 to 3650 by [Customer];
  `services/ingest/src/db/clickhouse-bootstrap.ts:11-21`).
- The command line of a program and the account it ran as: 365 days after they reach the server, or
  sooner if [Customer] keeps the record of programs for less. This limit cannot be made longer
  (`docs/operations/data-protection.md`, *How long they are kept*).
- Alerts and investigation records that cite an event, and an order to end a program, keep some of its
  details (for example an address or a program path) after the event itself is deleted, with no automatic deletion in the
  current version (`docs/security/data-inventory.md:315-323`). [Customer's period and how it is
  applied.]
- That a device was on: its regular reports, [30 days] after they reach the server (default 30
  days, settable from 7 to 3650 by [Customer]). Of what it said as it left, and of the last time it
  stopped reporting for 5 minutes or more, only the latest, with no automatic deletion in the current
  version (`docs/security/data-inventory.md:277-278`).
- On the device itself, the agent's log also notes when the device went to sleep and came back. Only
  its administrators can read it, and its oldest entries go when it reaches its size limit, not after
  a set time (`docs/security/data-inventory.md:384`).
- [Only if [Customer] has turned on the AI triage:] each description that was sent, with the names it stood
  for and its result: 30 days after the event reached the server, or 365 when it was rated medium or high,
  and never longer than the event's own period (`docs/security/data-inventory.md`, *What leaves for the AI*).
- The times a device stopped reporting without saying why, for 15 minutes or more; those of 5 or
  more after the agent was stopped; and those of 5 or more after which the agent had started again
  while its system had not: when each began and ended, and how. One that raised no alert is deleted 30
  days after it ended, or after the device was withdrawn from the system; one that raised an alert is
  kept with it, with no automatic deletion in the current version. No other shutdown or sleep that the
  device announced is in this list (`docs/security/data-inventory.md:402`).
- Backups: [period set by [Customer]; at most 365 days each]. A backup holds what the server held on
  its day, so a command line can stay in an encrypted backup up to about 730 days after it reached the
  server.

### 7. Automated processing

Detection rules flag events automatically. An alert is reviewed by security staff before any
action about a person is taken; no decision with legal or similarly significant effect is made
by the system alone (GDPR Art. 22). [Counsel to confirm the wording against the customer's
procedures.]

[Only if [Customer] has turned on the AI triage:] An artificial-intelligence model also marks each new kind
of act on the devices as low, medium or high, to help the security staff decide what to look at first. The mark
is about the act and not about you. It does not score or rank people, it is not used to evaluate your work,
and nothing happens because of it alone.

### 8. Your rights

You can ask for access to your data, its rectification or erasure, restriction of processing,
and object to processing based on legitimate interest, by writing to [contact]. Some rights may be
limited where data is needed to investigate an incident or defend legal claims. [Internal note
for the customer, delete before issuing: the product cannot export or delete one person's events;
the only lever is a shorter period for a whole class (`docs/operations/data-protection.md:398-400`).
Decide how requests are answered before issuing this notice.]

You may complain to the Agencia Española de Protección de Datos (<https://www.aepd.es>) [or the authority
of your country].

### 9. Workers' representatives

[Customer] [informed / consulted] [the works council / staff delegates] on [date], as
[LOPDGDD Art. 87 and the Workers' Statute] require. [Counsel to confirm.]

[Date of this notice; version.]
