# ADR-0024: The AI analyst — hosted models under the client's own keys, a reader with no way out and a sender that sees no event

- Status: Accepted — ratified by Manuel on 2026-12-26 ("A la segunda respuesta, digo que sí")
- Date: 2026-12-26
- Last updated: 2026-12-31
- Deciders: Manuel (project owner; ratifies), Claude Code (proposal and implementation)

**Owned by Manuel.** The whole ADR is on his list (CLAUDE.md, *Decision authority*): a new component, new trust boundaries, what data about people leaves the client's server, new secrets and configuration of the deployment, and the end of a rejection that ADR-0002 made. Its Open questions were his, and he answered them with the ADR.

## Context

1. **Manuel's decisions.** On 2026-12-25 he chose hosted models over a local one, brought the AI analyst forward, and settled that each client uses its own account and key; that the names of users, computers and internal addresses are replaced in what leaves; that a second, stricter filter reads every text of an event first; that Jev or Clef triages, behind one interface, chosen by a measurement; that Mistral 5 investigates what the triage rates high, in preview too; and that a person sends any report to an authority (`docs/product/roadmap.md`, *The order to the AI-native SOC*). On 2026-12-26 he answered the rest:
   - it is off until two keys are turned: "Apagada, con dos llaves (Recomendado)";
   - Clef is used through an API under the client's own account: "Del cliente, y le ayudamos (Recomendado)"; a client that lets nothing out keeps the rules, or points the address at a Clef of its own;
   - the spending has no ceiling: "Sin tope, solo avisos";
   - it reads the case alone, and its detail is for analysts and admins: "Solo el caso; detalle para analistas (Recomendado)";
   - its answers and the copy of what was sent are kept 365 days, and what the triage rates low 30: "365 días; 30 lo que sale bajo (Recomendado)";
   - it is a component of its own: "Una pieza aparte (Recomendado)".
2. **What the repository says today.** ADR-0002's A4 rejects hosted AI APIs because they "violate the *self-deployable* promise of the product", and gives `services/ml/` to Python; its §Consequences leave room for "a hosted alternative under a future ADR". ADR-0005 places models in `services/ml/`, pinned, "no silent updates". ADR-0022 §3 gives a route out to the proxy and to ingest alone. ADR-0020 §4 lets no surface show a command line until its SPEC says who sees it. The data inventory says that nothing sends a command line or a SID to an AI model (`docs/security/data-inventory.md:148`). No code of any AI exists.
3. **What the vendors' own pages said on 2026-12-26.**

   | | Where it runs | What it keeps | Training | Price per million tokens |
   |---|---|---|---|---|
   | Clef-flash at OVHcloud | "in Datacentres located in the European Union", in its contract | "Inputs and Outputs: no storage"; call logs without content, 1 year | None, in its contract | 0.04 USD in |
   | Clef and Clef-2 at TensorX (Ireland) | the EEA and the United Kingdom, in its DPA | nothing beyond the request, in its terms and DPA | none stated | 0.24 USD in |
   | Jev (TypeSafe) | the United States; "EU and APAC" added by automatic routing not before 2027-01-16, with no EU lock | no fixed period; zero retention on request | none on personal data without consent | 0.042 USD in |
   | Mistral 5 Flash and Nano | the EU endpoint covers the EU and EFTA; no page says which models it serves | public preview: zero retention does not apply | **Mistral may train on inputs and outputs, and no opt-out applies** (terms §4.3) | Flash 0.21 in, 0.60 out |
   | Mistral Large 4 | as above | 30 days, or none if Mistral grants zero retention | an opt-out in the account | 0.70 in, 2.10 out |

   Jev's acceptable use policy also forbids an input that "contains viruses, malware, malicious code", with no exception for defence. OVHcloud serves the small Clef alone.
4. **How much there is to rate.** In the lab of 2026-12-20 one computer in ordinary use made about 1,336 events an hour, of which 310 were distinct in the first hour, and 47 in another hour. Rating each distinct event once per org and day, more often than §1 does, would cost, at 0.04 USD a million tokens and some 380 tokens a call, the questions included, about 6 to 20 USD a month for 50 computers and 60 to 200 for 500. **This is an estimate from two hours of one computer**: nobody has measured a day, or how much two computers share.
5. **The events are written by whoever acts on the computer, an attacker included.** The maker of Jev says that text written to steer the model "can move the answer" (<https://docs.typesafe.ai/model-jaggedness.md>). In published tests, text posing as another role hid 68 % of malicious logs, made for the test, from a simple classifier (<https://arxiv.org/html/2605.24421v1>), and five AI agents that triaged 1,247 alerts of one attack missed at least 40 % of the attack's (<https://arxiv.org/html/2610.10608v1>).
6. **The law, for counsel to confirm.** Who sells the assistant under its own name is its provider under the AI Act (Regulation (EU) 2024/1689); a text it writes must be marked as made by AI (article 50). A system that watches or evaluates workers is high-risk (Annex III, 4(b)); the Commission's draft guidance leaves out one used purely to protect property. A client that sends events to a vendor makes that vendor its processor, and will very probably need an impact assessment (the Spanish authority's list for article 35(4) of the GDPR).

## Decision

### 1. Two functions, one after the other

- **The triage** rates each *distinct* new event of the classes detection reads (1007, 4001, 3002): low, medium or high, with a probability. It asks a decision model several narrow questions in one call, and code of the product's combines the answers (what each question asks, and the weights, are the SPEC's, from the evaluation of §9). The same act, rated in the last 30 days, is not sent again. What makes two acts the same is decided in the server from the event itself, its users, computers and addresses left out, and **never from the filtered text**: two unknown programs can give the same text, and a low rating of the harmless one would then cover the other.
- **The investigator** takes a case and explains it: what happened, how sure it is, which events show it, and what a person could do next. A case is an event the triage rated high, an incident that a rule opened at High or Critical, or one an analyst asks for. It works through a closed list of read-only questions about the org's events and alerts: the same computer around the event, and the same program on other computers. It never reads the users of the dashboard, the audit log, the settings or any secret.

The triage is built first, with its SPEC; the investigator follows with its own. A chat in which a person types questions is not in this ADR: what a person writes would leave as typed, so it needs a contract of its own.

### 2. A service of its own, in two processes

`services/ai/`, in TypeScript, one image, `ai`, run as two containers and one migration one-shot:

| | `ai`, the reader | `ai-out`, the sender |
|---|---|---|
| What it does | Reads new events with a cursor of its own, filters them, asks the sender, stores the answers | Holds the vendors' keys; checks and sends; checks the answer's form and returns it |
| Networks | `data` and `ai-link`, both internal: **no route to the internet** | `ai-link` and `ai-net`, the only one of the two with a way out; **no route to the stores** |
| Rights | ClickHouse: a user of its own, read-only, on a view of its own. PostgreSQL: a schema of its own, `ai`; `SELECT` on the alerts, incidents, rules and agents it needs | None |
| Secrets | Its two stores' passwords | The vendors' keys |

- **The part that reads the events cannot reach the internet, and the part that reaches the internet never sees an event.** It sees filtered text alone, and refuses to send any that is not (§4). The questions and instructions are files of its image, named by an id: the reader cannot send text of its own as if it were an instruction. In an investigation the sender keeps the conversation, so that nothing comes back from the reader posing as the model's words.
- Neither publishes a port. Both are hardened as ADR-0022 §6 asks. The sender opens connections to the two addresses the operator configured and to no other: HTTPS, with the certificate checked and no redirect followed. It sends at most a number of texts an hour, which the SPEC sets, and writes each one's size, function and time in its own log on the host, which does not pass through the reader.
- Neither has the CA's key, the forensic key or the command key, and neither can write in the schemas of ingest or the api. In the schema `ai`, ingest and the api read the results they need, and the api adds the switches, the prices and the amounts of §7, and what an analyst asks for; the reader reads those and cannot write them. The SPEC lists each grant.
- Detection does not wait for it. A slow or fallen vendor delays the AI's marks and nothing else.

### 3. Off until two keys are turned

1. **The operator's key.** The client's technician writes the address, the model and the API key of each function in the bundle's `.env`, as with the mail relay. Without them neither container starts, and the installation has no new way out. The variables, all empty as installed, with the values §8 recommends written beside them in `.env.example`: `CG_AI_TRIAGE_URL`, `CG_AI_TRIAGE_MODEL`, `CG_AI_TRIAGE_KEY`, `CG_AI_TRIAGE_CA_FILE` (for a Clef of the client's own, behind a private CA), and `CG_AI_INVESTIGATOR_URL`, `CG_AI_INVESTIGATOR_MODEL` and `CG_AI_INVESTIGATOR_KEY`.
2. **The admin's key.** An admin turns each function on in the dashboard, with a fresh TOTP code, on a form that names the recipient, the model, what leaves and what the vendor may do with it. The act is recorded in the audit log, with the version of that text.

If the address or the model later changes, or an upgrade sends a new kind of data, the function goes off until an admin confirms again: the consent was for that recipient and that data. Turning a function off needs no code and takes effect at once; what waited is dropped.

### 4. What leaves: the second filter

**What leaves is made of the words of a public list that ships with the product, of placeholders the filter makes, and of numbers of up to three digits. Nothing else.** The filter does not look for secrets: it lets through what it knows, and describes the rest.

- **The list** holds the names of Windows' own programs, commands, switches and folders, of common software, of file extensions, of top-level domains, of about 200 well-known public domains and of well-known ports. It holds no names of people, no common password, and no word with which someone could write a sentence to the model. It is a file of the repository, which a client can read whole.
- **The placeholders.** `<user-1>`, `<host-1>`, `<sid-1 …>`, `<address-1 private>`: numbered inside each event, so that the same act of two people gives the same text. Every address is replaced, public ones too, with its kind. An unknown program, text or domain is described: its length in steps, its kind of characters, whether it looks random, its ending, and the word of the list it resembles, if any.
- **What the field already is** passes as it is: a protocol, a type of logon, a status code, a port that is a service's.
- **What the server knows and the event does not say** goes as words of a fixed set: whether the same act was seen before in this org (never, on this computer, on a few, on many), and the part of the day (working hours, night, weekend). They tell the model what is rare here without naming it, and those words are in the list too.
- What PowerShell would decode and run is decoded on the server and goes through the same filter.
- **The sender checks it again** with a function that knows the list and the form of the placeholders and nothing of the filter: a text with anything else in it is not sent, and neither is one over the SPEC's length, nor one whose command line the agent had to cut or could not read. **An event refused for any of these is shown as not rated, with why, and never as low**, and counted: otherwise a line made to break the filter, or padded until it is cut, would switch the triage off for itself.
- **The way back.** The map from each placeholder to what it stands for stays in the schema `ai`, and only the reader reads it. The reader puts the real names back in an investigation, and in a copy of what was sent when someone asks for it, which it deletes an hour later; the api gets the text already put back, never the map.

An attacker still chooses which words of the list appear and in what order, so a word passes only where it means something: a switch after its own program, a folder inside a path, one letter as a drive before its path. Without that, a sentence can be spelled with switches and drive letters, as the attack on the prototype showed. What remains possible is measured (§9), and the model is told that the line is data.

A prototype of this filter was built and attacked before this ADR; what it measured is in *Evidence*.

### 5. What comes back, and what it may do

- **An answer is text of a third party.** The sender accepts only the JSON the SPEC defines, within bounds. The dashboard shows what a model wrote as plain text, with no link, image or markup, under the words "Generated by AI", and in the data with a mark a program can read.
- **An event the investigator cites must be one it was given.** A citation that is not is removed, and the answer says so.
- **ADR-0005 holds whole.** Neither function isolates, ends a process, closes, silences or lowers anything. **A low rating never hides an alert of a rule**, and the dashboard says so beside the mark.
- **An alert of the AI's own.** When the investigator concludes that an event no rule saw is an attack, with a certainty above the SPEC's threshold, ingest raises an alert with `cg_detection_source = ml`, its title made of the product's own words, with the confidence, the model and the id of the investigation, which holds the filtered text that ADR-0005 asks for (the table already takes the value and the model's id, `services/ingest/src/db/migrations/0002_alerts.ts:31`, `:47`). How it groups, how it is marked on every page that lists alerts and how it is suppressed are the SPEC's, since today each of these goes by a rule's id. A version whose evaluation has not reached the higher bar of §9 marks and explains, and raises no alert.
- **It judges acts, not people.** No answer ranks or scores a person, and the terms of the product forbid using it to evaluate workers.

### 6. What is kept, and who sees it

- **Kept:** each answer, with the exact filtered text that was sent, to whom, the model that answered and when; and the map. 365 days from the arrival of the oldest event it holds, 30 when the rating was low, or the shortest of the operator's periods for the classes of the events it holds, whichever comes first, and then deleted by the service. The map holds pieces of command lines, and so never outlives them (ADR-0020 §2). A backup is as ADR-0020's Amendment 2026-12-25 says, and a restore applies these periods to the schema `ai` too.
- **Seen:** the triage's mark by whoever sees the alert or the event, a viewer included. The investigation, and the copy of what was sent, by an analyst or an admin: they hold names of users and pieces of command lines. Each copy is asked for one by one, within a rate the SPEC sets, and recorded in the audit log and in the schema `ai`.

### 7. The spending: notices, no ceiling

Manuel's choice of 2026-12-26, against the recommendation of a monthly ceiling. The dashboard shows the tokens and the estimated cost of the day and the month, from the price the admin writes beside each function. When the month passes an amount the admin set, an email goes to the addresses that already receive the incidents, sent by ingest, which has the relay. Nothing stops when it is passed.

What bounds the cost all the same: the same act is rated once in 30 days, an investigation takes a bounded number of steps, and an investigation of the same case is not repeated on its own. What does not: someone who makes a computer produce acts that are all different makes the client pay for each. The form that turns the AI on says that Mistral's account can have a limit of its own and OVHcloud's cannot.

### 8. The vendors

- **The triage** speaks the *System One* API, which Jev, Clef and the servers a client can run by itself share. The default is Clef-flash at OVHcloud, whose contract writes both the EU and no storage. Berget (Sweden) writes the same, and serves that model as a preview. Which model stays is decided by the measurement of §9.
- **Jev's address is refused by the service** until this ADR is amended: today its processing is not in the EU and its terms forbid what we would send.
- **The investigator** speaks Mistral's chat API at its EU endpoint. The default is Mistral 5 Flash, Manuel's choice, in preview included. **While it is in preview, Mistral may keep what it receives and train on it**, under a licence that does not end; the names are replaced and the filter of §4 applies, and the form that turns it on says it in those words. The same setting takes Mistral Large 4, for a client whose data-protection officer refuses that and to whom Mistral grants zero retention.
- **A hosted model can change without notice**, which ADR-0005 forbids for a local one. Each answer keeps the model's name as the vendor returned it; a version is asked for by its fixed name where the vendor has one; and a fixed set of invented events is rated every day. When its answers move beyond the SPEC's limit, the function stops raising alerts of its own, and the dashboard and an email say so.

### 9. Measured before it is trusted

No version of a function is released before an evaluation over events whose truth is known: the attacks of the detection simulator, ordinary hours of real computers, and texts written to deceive it. The SPEC sets two bars: one to be released at all, marking and explaining, and a higher one to raise alerts of its own. The evaluation is a tool of the repository, outside the shipped service, and runs with accounts of ours; CI, which has no key, runs the service against recorded answers. The evaluation compares Clef-flash, Clef and, on invented events alone, Jev. Over the simulator's events, which name nobody, it is also run without the filter, so that the price of the filter is known.

### 10. When something fails

| Case | What happens |
|---|---|
| The vendor does not answer, or answers with an error | The events wait, up to a bound and a day; then they are left unrated and counted. The dashboard says since when. The rules, the alerts and the emails go on. |
| The key is refused, or the vendor's account has no credit | The function stops asking, says so on the dashboard and by email, and tries again each hour. |
| More distinct acts than the vendor takes (OVHcloud: 400 requests a minute) | The newest first; what is left out is counted and shown. |
| The reader or the sender stops | Nothing else does. The cursor resumes where it was. |
| An event breaks the filter, its text is refused or too long, or its command line was cut or not read | It is shown as not rated and counted, and what made it so is a warning on its computer's page. |

## Evidence: the filter's prototype

Built on 2026-12-26 in JavaScript, outside the repository, and attacked twice by an agent that had not written it. The first attack found eight ways through and the second five that mattered; each was closed in the rule itself, with a test that fails on the version before. **The last version has not been attacked again.** The SPEC writes the rules, and the product's code brings these cases as its first tests.

| What was tried | Result |
|---|---|
| Texts with anything but the list's words, placeholders and short numbers, in 600,000 invented hostile events | 0 |
| Secrets planted in those events that left | 0 |
| The first filter's 1,107 examples, as typed, as if that filter did not exist | In 2 a stretch that it hides leaves whole, `reset` and `start`, no secret; in 12 a part of one |
| 315 names of people, in eleven places of an event | 0 leave |
| 76 names of companies | 3 leave, by the public address the list holds for them |
| One letter changed where it matters: taken for the same act | 0 of 22,074 |
| Examples of the 46 rules that keep what the rule looks at | 148 of 148, but the list holds the names the rules look for, so a tool under another name is not measured |
| Programs whose name the model reads, in an hour of ordinary use | 127 of 216; of the rest it reads a description |
| Different acts in the first hour of ordinary use | 158, where §Context 4's count of the same hour, by another key that kept each address, gave 310; the lab's hours hold no command line, with which there will be more |
| The list | 15,192 words |

**What it costs.** Four of the 46 rules count several events (a burst of failed logons, a sweep), which one event cannot show: the triage does not see them, and the rules still do. A command line the agent cut, at 1,024 characters, is not rated, and how many there are in an hour is not measured. A word of the list used as a password leaves where nothing says it is one.

## Alternatives considered

### A1 — A module of ingest

It already reads every field and has a way out. But it holds the CA's private key and the agents' listeners (R6), and it awaits its outbound calls inside the detection cycle, so a slow model would delay alerts. Rejected; Manuel's choice.

### A2 — A module of the api

It holds the roles and the pages. It has no way out by design (ADR-0022 §3) and signs the orders that isolate a computer and end a process (ADR-0023). Rejected; Manuel's choice.

### A3 — One container, not two

Simpler by one container. But the code that parses the internet's answers would then hold every event, command lines included, and a way to send them. Rejected: the split costs one more process of the same image and removes the worst case.

### A4 — A local model in the bundle, as the Blueprint planned

Nothing would leave. It needs a graphics card in every client's server, about 4,700 EUR for the small Clef and about 18,000 for a Mistral that investigates, the card alone; and the one decision model found with figures on a processor alone is, by its maker's word, close to chance before it is trained for the task. Rejected as the default; a client can run its own Clef and point the triage at it.

### A5 — One account of the vendor's, ours, for every client

Easier for the client. It would make the seller the processor of every client's data and of one key that opens them all. Rejected; Manuel's choice.

### A6 — Hide what looks secret, and send the rest

SPEC-021's list does that on the endpoint, and says which forms it misses. Used here, each miss would leave the client's network. Rejected; Manuel's decision of 2026-12-25.

### A7 — The names of unknown domains and programs in clear

The models would judge better. But a domain or a program's name can name a client, a person or a project, and nothing can tell which. Rejected for now: Open question 1, answered.

### A8 — Rate the alerts alone, as most products do

Cheaper and quieter. It would never find what no rule sees, which is what the triage is for. Rejected; Manuel's choice of 2026-12-25.

## Consequences

### Positive

- The product gains a reading of every distinct event and an explanation of each serious case, with no hardware to buy for the client.
- What can leave is a closed language that a data-protection officer can read in an afternoon and a test can check on every build.
- An attacker has technical words, each in its place, to deceive the model with, and not a language; and an answer of the model cannot act.
- A client whose technician never writes a key has no new way out and no container running.

### Negative

- **Events leave the client's server,** filtered. "Nothing leaves" stops being true for a client that turns it on, and every document that says it changes with the code (*Effect on other documents*).
- **The filter costs intelligence.** The model does not see the name of an unknown program or domain. *Evidence* shows what is lost.
- **Mistral 5 in preview may train on what it receives.** Some clients will refuse it.
- With no ceiling, a flood of different acts costs money.
- Two more containers, a schema, three accounts of the stores and seven variables to install, upgrade, restore and test.
- A compromised api reads more than today: the investigations, with names and pieces of command lines, and copies of what was sent, one by one.
- The quality depends on models that others change.
- Four vendors' terms to read again before each release.

### Neutral

- `services/ml/` stays reserved for what runs locally: the baselines of UEBA (roadmap, *The order to the AI-native SOC*, 4).
- The first release that captures command lines may be the one where the triage reads them (SPEC-021 §Operational §8), if the evaluation passes; debt #209 goes first.

## Compliance

- A SPEC that adds a field, a class or a kind of text to what leaves amends this ADR.
- A word enters the list by a change to its file, with its source; the check of §4 and the tests of the list run in CI and block it.
- Of what ships, no code but the sender's holds a vendor's key or a route to a vendor. The evaluation of §9 does not ship, and never touches a client's data.
- Every surface that shows an answer marks it as generated by AI.

## Effect on other documents

Each is amended with this ADR, on Manuel's same "sí", or by its SPEC where it says so:

- **ADR-0002**: A4's rejection of hosted AI APIs, and the language of `services/ai/`.
- **ADR-0005**, *ML model governance* and *Harness obligation*: where models live, what pinning means for a hosted one, and where its scenarios run.
- **ADR-0015** and **ADR-0020** §4: a third reader of ClickHouse's events, through a view of its own that has the command line; and who sees it.
- **ADR-0022** §1, §3, §4, §5 and §7: the containers, the networks, the rights, the secrets and the image.
- **ADR-0017**, by the SPEC: the new emails, of the spending, of a key refused and of a model that changed.
- **The threat model**: the two new boundaries, and what is accepted.
- **With the code**: the data inventory, the security overview, the data-protection runbook, the drafts of the licence, of the data-processing agreement and of the notice to employees; and SPEC-023's, SPEC-028's and SPEC-029's lists.

## Open questions

Manuel answered the three with his "sí" of 2026-12-26, each as it was recommended to him.

1. **Unknown domains: described, or in clear?** **Decided: described, as drafted.** The model then knows that a program was sent to a domain ending in `.xyz`, of 9 to 16 characters, that resembles `microsoft.com`, and not which one. In clear it would judge links better, and the domain of a client, a doctor or a lawyer would leave too. Reopen: the mail inspection, whose SPEC needs it most, with the evaluation's numbers.
2. **May the AI raise an alert by itself once it passes the evaluation?** **Decided: yes, as ADR-0005 has it and §5 drafts.** Otherwise what no rule sees is only a mark that nobody may look at.
3. **Two processes in place of one?** **Decided: yes, as drafted** (§2, A3). It is one container more than the one agreed on 2026-12-26.

## Amendment 2026-12-26 (SPEC-038 and SPEC-039): the words of the list, a cut line, and what is deleted and by whom

**Status.** Proposed by Claude Code on 2026-12-26, with SPEC-038 and SPEC-039. Manuel answered that day. Points 1 to 3, as recommended to him: "si a las 3". Point 4, against the recommendation to delete at once: "yo digo que no , se borra dentro de un tiempo y con aviso, asi no se pierden cosas importantes". The 30 days, the two emails and point 5 were Claude Code's proposal inside that answer; Manuel ratified it the same day ("Sigo tu recomendación").

**What surfaced it.** The two SPECs turn §1, §4 and §6 into contracts, and some sentences did not hold. The programs, commands and folders of Windows have ordinary words for names, and some are common passwords or people's names. The sender sees no event, so it cannot know that a command line was cut. §1 and §6 clash for a class of event that the operator keeps for less than 30 days. And §6 has the service delete what it kept, but with no key the service does not run.

**The amendment.**

1. **§4, the list.** "about 200 well-known public domains" reads "well-known public domains, 367 in the prototype's list". "It holds no names of people, no common password, and no word with which someone could write a sentence to the model" reads: it holds none of these but those that an exception names, each with where it passes and the reason. The exceptions are a file beside the list, which a client can read whole too. The list's build stops for such a word with no exception, and for an exception that nothing needs.
2. **§4, a line that was cut or not read.** The filter refuses it, in the reader, and not the sender: an event whose command line the agent had to cut or could not read gives no text, so there is nothing to send. The sender still refuses a text with anything else in it than the list's words, placeholders and short numbers, and one over the SPEC's length. The event is shown as not rated, with why, and counted, as §4 and §10 say. What is lost is a second check: a compromised reader could send the text of such a line, as it could send any words of the list (the threat model's R27).
3. **§1, once in 30 days.** "The same act, rated in the last 30 days, is not sent again" holds while its rating is kept. When the operator keeps the class of the event for less than 30 days, §6 deletes the rating at the end of that period, and the act is then sent, and paid, again.
4. **§6, when the operator removes the key.** What was kept stays 30 days from the first start of the stack with no key, and is then deleted, answers, texts, maps and copies. What has to go sooner by §6 goes sooner. The dashboard says so while it runs, with the day, and an email says it at the removal and another 7 days before the deletion. A start with the key back stops it, and nothing is lost by a key left out by mistake.
5. **Who deletes.** §6's "and then deleted by the service" reads "and then deleted by one function of the schema `ai`, which ingest runs every minute, with the AI on or off". In §4, the copy that the reader makes, "which it deletes an hour later", is deleted by that function, within a minute of its hour. In §2, ingest, besides reading in the schema `ai` the results it needs, may run that function. So no deletion waits for the AI's containers or for somebody to restart the stack. The reader deletes nothing.
6. **ADR-0017, in *Effect on other documents*.** "the new emails, of the spending, of a key refused and of a model that changed" gains "of a key removed and of a deletion that nears".

**Effect.** The rest of §1, §2, §4 and §6 stands. *Evidence* is a record of the prototype and does not change. ADR-0022 and the threat model have an amendment each, of the same date. ADR-0015 needs none, since no right on ClickHouse changes. ADR-0017 needs none now: its amendment comes with the code of the emails, and covers the five. ADR-0020's Amendment 2026-12-26 stands: the map is deleted at the ends it states, or sooner. Status stays `Accepted`.

## Amendment 2026-12-29 (SPEC-038): which of Windows' own groups a line names

**Status.** Proposed by Claude Code and accepted by Manuel on 2026-12-29: "si a las 3", one of the three being that the filter may say which group of Windows a SID is.

**What surfaced it.** The attack on the filter of that day. §1 leaves an event's users out of what makes two acts the same, and §4 gives a SID as `<sid-1 ...>` with its kind. SPEC-038 read both for every SID, a group's too. So to add a member to Users and to Administrators, by SID, was one act with one text, and a low rating of the first covered the second for 30 days: what §1 forbids for two unknown programs.

**The amendment.**

1. **§1.** What is left out of an act is who a user is. A SID that every Windows or every domain has alike, as those of Administrators, Everyone or Domain Admins, names a group and nobody, and the act keeps it as the event has it.
2. **§4, the placeholders.** For such a SID the placeholder says which group it is, by a name of a fixed set that SPEC-038 lists. An account's SID says its kind alone, as before, the built-in accounts' too.

**Effect.** It is a kind of text more in what leaves, so `data_version` goes up and an admin confirms again (§3). No text has left with the one before. SPEC-038's Amendment 2026-12-29, point 13, has the set. Nothing else changes. Status stays `Accepted`.

## Amendment 2026-12-31 (ADR-0025): the triage rates the events of Windows

**Status.** Proposed by Claude Code on 2026-12-31, with ADR-0025, and ratified by Manuel the same day ("Sí, a las 8", the eight being ADR-0025's Open questions).

**What surfaced it.** ADR-0025 brings the first events that are not of Windows, and they are of class 3002, which the triage rates. Its evaluation (§9) was over events of Windows alone.

**The amendment.** §1, the triage: "each *distinct* new event of the classes detection reads (1007, 4001, 3002)" reads: each distinct new event of those classes that comes from Windows. An event of Linux is not sent and is shown as *not rated*, with why, and never as low. Its computer's page does not warn of it, since the reason says nothing against the computer.

**Effect.** §10's last row, whose warning is for an event that breaks the filter, is refused, is too long, or has a command line that was cut or not read, stands for those. The filter, the questions and the evaluation do not change, and no new kind of data leaves. This amendment is of the triage: the investigator (§1, second bullet) is not built, and what it reads is left as it stands. Status stays `Accepted`.

## References

- [ADR-0002](0002-language-per-component.md), [ADR-0005](0005-detection-rules-and-ml-in-parallel.md), [ADR-0014](0014-human-authentication-model.md), [ADR-0015](0015-readonly-clickhouse-reader-in-api.md), [ADR-0020](0020-process-command-line-and-user.md), [ADR-0022](0022-single-node-production-deployment.md), [ADR-0023](0023-response-channel-v1-1.md)
- [SPEC-021](../specs/SPEC-021-agent-process-command-line-and-user.md) — the first filter, on the endpoint, and what it misses.
- [Threat model](../security/threat-model.md) — R6; its Amendment 2026-12-26.
- [Roadmap](../product/roadmap.md) — *The order to the AI-native SOC*.
- OVHcloud, Public Cloud's specific conditions, appendix 10, 2026-11-19: <https://contract.eu.ovhapis.com/1.0/pdf/Conditions_particulieres_OVH_Stack-we.pdf>
- TensorX: <https://tensorx.ai/terms-of-service/>, <https://tensorx.ai/dpa/>, <https://tensorx.ai/models>
- TypeSafe: <https://typesafe.ai/enterprise>, <https://typesafe.ai/blog/jev-1-16>, <https://typesafe.ai/legal/acceptable-use-policy>, <https://docs.typesafe.ai/models.md>
- Mistral: <https://legal.mistral.ai/terms/commercial-terms-of-service>, <https://docs.mistral.ai/admin/monitor-comply/zero-data-retention>, <https://docs.mistral.ai/inference/regional-inference>, <https://docs.mistral.ai/inference/pricing>
- Cloudflare, *Clef decision models*: <https://blog.cloudflare.com/clef-decision-models/>
- The AI Act: <https://publications.europa.eu/resource/celex/02024R1689-20260727>
