# ADR-0025: The Linux agent — a service with no privilege that reads SSH and sudo in the journal, and says that it is alive

- Status: Accepted — ratified by Manuel on 2026-12-31 ("Sí, a las 8", its eight Open questions)
- Date: 2026-12-31
- Last updated: 2027-01-01
- Deciders: Manuel (project owner; ratifies), Claude Code (proposal and implementation)

**Owned by Manuel.** The whole ADR is on his list (CLAUDE.md, *Decision authority*): a new collector, the agent's privileges, what data about people it collects, where its key lives and how it is packaged. Its Open questions were his, and he answered them with the ADR. ADR-0008 leaves other platforms to an ADR of their own (`docs/adr/0008-etw-crate-selection.md:109`): this is Linux's. ADR-0019 leaves capture off Windows out of its scope (`docs/adr/0019-cges-authentication-v0-1.md:185`), and asks for an amendment or a successor for any other event, set of accounts or field (`:174`): that amendment comes with this ADR (*Effect on other documents*).

**It decides the first agent alone, and that changes the order he had confirmed on 2026-12-31** (Context 1). Starts of programs and connections, which need a program inside the kernel, wait for a test on a throwaway machine and for an ADR of their own (§10), and his servers get this agent before that. With his answer to Open question 1 he made that change.

## Context

1. **Manuel's decision of 2026-12-31:** CyberGuard watches three virtual servers of his own, all with Linux (`docs/product/roadmap.md`, *On servers of his own*). **The order he confirmed first,** that day, was CyberGuard's own server; then a first Linux agent, with starts of programs, connections and logons by SSH; then the three servers, one at a time (that section at `9dad7df6`, lines 963 to 965). With this ADR he changed it for §11's. This agent is for Ubuntu LTS, 24.04 and 26.04, on x86-64, on virtual machines with a kernel of their own. Their stock kernels are 6.8 and 7.0; both carry the kernel's type information (BTF), and both systems use version 2 of control groups.
2. **What of the agent is portable today** (`agent/cg-agent/src/`):

   | Part | On Linux | Where |
   |---|---|---|
   | Enrollment, identity, renewal, mTLS, envelope, signature, delivery and its retries | Work in a debug build. The installed service's custody of its files is Windows' | `identity.rs:490-501`, `identity/sets.rs:113`, `:159` |
   | A logon as the agent sends it | The type and its place in the ring have no platform condition. Its decoding is of Windows' two events | `logon/mod.rs:91-115`, `:134-139`; `etw/types.rs:140-143` |
   | Capture | None: a release build stops | `etw/session_stub.rs:14-20` |
   | The key at rest | In plain text, for tests: a release build stops | `secure_storage.rs:16-21`, `:184-219` |
   | The service | Windows' alone. Elsewhere only Ctrl+C is a clean stop, not systemd's SIGTERM | `service/mod.rs:619-629`, `shutdown.rs:8-13` |
   | What the body says of the computer (`host_state`) | Windows alone sends it | `host_state.rs:79-82` |
   | The response channel | Every body carries its state, and each order would end `not_installed` | `delivery.rs:976-977`, `response/mod.rs:220-257` |
   | The package | The release's are Windows' | `.github/workflows/release.yml:341-344` |

3. **What the server lacks** to tell a Linux event from one of Windows is SPEC-042's. Without it, a person who enters by SSH from the Internet raises the rule of a Remote Desktop logon, at High (run on 2026-12-31: SPEC-042 *Context* 2).
4. **What the two programs write in the journal,** read on 2026-12-31 on a virtual machine of each system, made for it: Ubuntu 24.04.5, with OpenSSH 9.6p1 and classic sudo 1.9.15p5, and Ubuntu 26.04.1, with OpenSSH 10.2p1, sudo-rs 0.2.13 and classic sudo 1.9.17p2. SSH was as each system brings it, at its default level of detail, with passwords allowed. OpenSSH's lines were the same on both, and so were classic sudo's:

   | Program | Accepted | Refused |
   |---|---|---|
   | OpenSSH's server | One line: the method, the account, the address and, for a key, its fingerprint | **A password:** the same line with *Failed*, and with *invalid user* when the account does not exist. **A key never writes *Failed*.** If the account does not exist there is *Invalid user*, with the name and the address and no method. If it exists there is only the end of the connection, *Connection closed by authenticating user*, which whoever leaves without trying writes too. Somebody who spends all the tries of one connection, six by default, leaves *maximum authentication attempts exceeded* |
   | sudo, the classic one: 24.04's, and `sudo.ws` in 26.04 | One line: who, the terminal, the directory, the target account and the command | The same line, with the reason in front. **A target account that does not exist is in it as it was typed** |
   | sudo-rs, [26.04's default](https://documentation.ubuntu.com/release-notes/26.04/summary-for-lts-users/) | The same form | **Nothing,** for somebody whom the rules do not let use it, for a command that they do not give, and for a target account that does not exist. A wrong password leaves a line of the system's own login library (PAM), with no target in it |

   - **The words *invalid user* do not mean that the account is absent.** They are written too of one that exists and that the configuration keeps out (`DenyUsers`), after a line of its own that says why.
   - **Which of OpenSSH's programs writes.** It is one program in 24.04 (`sshd`), two since 9.8 ([`sshd-session`](https://www.openssh.org/txt/release-9.8)) and three since 10.0 ([`sshd-auth`](https://www.openssh.org/txt/release-10.0)), whose notes say that some lines may now come from the third. In 26.04 none did: every line of the table was `sshd-session`'s, and of some 1,500 lines `sshd-auth` wrote none.
   - **An accepted use of sudo leaves a line of PAM too,** in the three sudos: the caller's number, the name and the number of the account it turns into, and nothing that anybody typed.
5. **What the journal says of who wrote a line.** Its fields that begin with `_` ["cannot be altered by client code"](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html). In `auth.log` any local user can write a line that looks like `sshd`'s. But the two fields that matter here are not equally firm, as the same two machines showed that day:
   - **The user** (`_UID`) comes from the kernel with each line, **and in no try was it false.** For OpenSSH's lines of the table it is root. For sudo it is whoever called it, **in classic sudo as in sudo-rs:** the journal is given the user who started the program, and not the one that the program acts as.
   - **The program's path** (`_EXE`) is read when the journal gets to the line, and is kept for up to a second ([journald, version 255](https://github.com/systemd/systemd/blob/v255/src/journal/journald-context.c), lines 59 and 572 to 588). **It helps and does not prove:**
     - *It is there* in every *Accepted*, *Failed* and *Invalid user* of SSH and in every accepted use of sudo, with the processors idle and busy, and in every refusal after a wrong password.
     - *It is missing* when the program ends at once. Of 720 refusals by classic sudo of somebody not in its rules, of an account that does not exist or for want of a password, 408 had none.
     - *It can be made wrong.* A user who writes any line and turns into sudo within that second hides the path of sudo's own line: 200 times of 200, in the three sudos. One who loads a library of its own in sudo writes a false line with sudo's true path, every time.
   - **A flood is cut.** Of 90,000 lines written in two seconds the journal kept some 32,500 to 34,800, and lost sudo's own line after them every time. It says so in a line of its own only when the same session writes again half a minute later, and not always then. If the session ends first, nobody is told.
6. **Who may read it.** [The group `systemd-journal`](https://www.freedesktop.org/software/systemd/man/latest/systemd-journald.service.html) reads the whole journal, the lines of every other program among them. No capability is needed, as both machines confirmed.

## Decision

### 1. One service that does two things

| It does | It does not |
|---|---|
| It says every 30 seconds that it is alive, and why it leaves when it does | It takes no orders: it does not isolate the server and ends no program |
| It tells who entered by SSH and who used sudo, and who was refused when those programs write it (Context 4) | It sees no program start, no connection and no file |

It is the same `cg-agent`, in the same workspace (ADR-0002 Rule 2), with a source of its own for Linux. It needs no new language, no program in the kernel and no new third-party dependency. The Blueprint foresaw this agent by eBPF, as an optional second target (`docs/product/blueprint.md:671`), in a crate apart (`:827`), today a folder with a README. The eBPF is §10's; the crate stays empty, since what enrolls, signs and delivers is `cg-agent`'s already (Context 2).

### 2. How it reads the journal

- **Through `journalctl`,** at a fixed path and with fixed arguments, live, from the moment the agent starts. It asks only for the lines that come from the programs below, or that say they do, so those of others are not handed to it. On both machines it was handed every line it needed and none that it had not asked for, each within 0.3 seconds. As on Windows, what happens while it is stopped is not recovered (ADR-0019 §8).
- **A line counts by what the journal says of its author, never by the name that the line gives itself.** The user proves it, and the path helps (Context 5):

  | Program | The user that the kernel gave is | Its path is |
  |---|---|---|
  | OpenSSH's, one to three by its version | root | the distribution's |
  | sudo, classic or sudo-rs | whoever used it. **The event takes the person from there, and not from the text,** so that a user who forges a line can only speak of itself | the distribution's. **A refusal with no path counts too:** most of classic sudo's that end at once have none, and it speaks of its author alone |

- **The text is hostile.** The account that somebody tries by SSH, the one that somebody asks sudo for and the directory from which it is run are words that an attacker chooses.
  - *A refusal of SSH* is read from its end, where the address is.
  - *An acceptance* is read from its start. Its account exists, and after the address come the fingerprint and, for a certificate, a text chosen by whoever signed it.
  - *In a line of sudo* the target account stands between the directory and the command, both chosen by whoever types. A long line comes in parts, and the target can be in a later one. A line that can be read in two ways goes with its target as not known.
- **A line that says that it is `sshd`'s or `sudo`'s, and that does not pass that table, is counted and never sent as an event.** The agent's own log gives the count. The own line of a sudo whose path somebody hid (Context 5) ends there. PAM's lines of the same use kept their path with classic sudo, 400 of 400 on each system, and did not with sudo-rs, in uses that ended at once.

### 3. What it sends, and what data about people that is

One event of class 3002 for each logon by SSH and each use of sudo, accepted or refused, in the form of SPEC-042 §Data contracts §4.

| Sent | Why | Whose data |
|---|---|---|
| The account's name, and its number when it is known. **When the account does not exist, the name is withheld,** since people type passwords there (ADR-0019 §5) | Who | The people with an account on the server |
| The address it came from, for SSH | From where | The same, and whoever tries to enter |
| The method (a key, a password) and the time | How and when | |
| The account that sudo turns into, **when the server has it. Any other is withheld,** since what is typed there is any text, a password by mistake among it, and sudo writes it all the same (Context 4) | Whether somebody became root | |
| For a refusal, one word of four | Why | |

**The agent looks an account up in `/etc/passwd`,** which every account of the server may read, to know its number, its name or whether it is there. It asks no directory (LDAP, SSSD), which takes libraries of the system's that its executable does not use (§7). So somebody whose account is in a directory is told by half: by the name from SSH, whose lines have it, and by the number from sudo, classic or sudo-rs, where the person is the kernel's user id (§2). And a directory's account that somebody turns into is withheld.

**Whether the account of a refused SSH try exists** takes both the list and the line, since *invalid user* is written of accounts that are there too (Context 4). The name is sent when the account is in `/etc/passwd`, whatever the line calls it, and when the line does not say *invalid user*, which is how one of a directory is known. It is withheld when the account is not in the list and the line says *invalid user*. A directory's account that the configuration keeps out is then withheld as well: that is the side to be wrong on, since the other could keep a password. No directory was tried.

**Never sent:** the command given to sudo, which can hold a password; its directory and terminal; the fingerprint of the key; the source port; the line itself; any other line of the journal. The command stands in the same line as the rest, so it does pass through the agent's memory, and is dropped there.

All accounts are reported, those of services too: a service's account that uses sudo is what an attack looks like. The rows keep the period of logons, 365 days unless the operator sets another (ADR-0022 §10). A viewer reads the number and neither of the two names, as with Windows' logons (ADR-0015, Amendment 2026-12-15, item 4).

### 4. That it is alive

- The heartbeat is every other agent's, with the server's name in it. It carries `host_state` with the kind `server` and the seconds since the system started. So SPEC-036's alerts work from the first day with nothing to set: 15 minutes of silence raise one, and an agent that was stopped raises one at 5.
- systemd's stop ends in a goodbye that says `stop`, and a shutdown of the system in one that says `shutdown`. The signal is the same for both. systemd says which it is to whoever asks: [`is-system-running`](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html) answers `stopping` while the system shuts down.
  - *Read on both systems on 2026-12-31,* with a script in the agent's place, its account and §5's unit: the answer was right 36 times of 36, in 12 stops or restarts of the unit and 24 shutdowns, and the goodbye went out every time. In a shutdown the answer took 0.6 seconds at most on 24.04 and 1.2 on 26.04.
  - **The unit signals the agent alone (`KillMode=mixed`).** With systemd's default the program that asks is ended too, and the answer was lost in 4 of 12 shutdowns on 24.04 and 2 of 3 on 26.04.
  - **When it cannot tell, it says `stop`.** A restart that takes over 5 minutes then raises an alert that nobody needed. A stop told as a shutdown would raise none for as long as the agent stayed away, and one only if it came back, after 5 minutes or more (SPEC-036, Amendment 2026-12-25 §2, lines 1, 2 and 7).
- It announces no suspend. A server that is suspended is silent, and raises that alert.

### 5. An account of its own, with no right but one

- It runs as an account that is only its own, which nobody signs in as, **with no capability at all**. The one thing it is given is the group that reads the journal.
- Its unit takes away the rest: no new privileges, the system read-only but for its own folder, no home folders, no devices, no other program's memory.
- **Tried on both systems on 2026-12-31,** with a script in the agent's place: with no capability, that group is enough to read the journal live. Without it `journalctl` ends at once with an error, so the agent can tell. The account could read neither `/etc/shadow` nor the home folders, and could write neither in `/etc` nor in `/usr`.
- **What that is worth.** Whoever finds a fault in the agent gets the journal and the agent's key, and not the server. **What it is not:** the journal holds what every service writes, and some write what they should not. The agent asks for a part of it and could read it all.

### 6. The key is a file that only the agent reads

A file with mode `0600` in a folder `0700`, on the server's disk, not encrypted.

- **It protects from** another ordinary account of the server, and from a program in a container that does not share that folder.
- **It does not protect from** root; whoever may give orders to Docker, which is the same as root; a backup, a snapshot or an image of the disk; whoever hosts the machine; whoever takes over the agent's own process. Any of them can copy the key and speak as that server until it is revoked.
- **Encrypting it would not change that.** systemd can, and on a machine with no TPM the key that opens it [stays on the same disk](https://www.freedesktop.org/software/systemd/man/latest/systemd-creds.html), readable by root. It would look like protection and is not presented as such. On Windows a copy of the whole disk carries the key too (the threat model's R18).
- **What limits the damage:** each server has a key of its own, which opens nothing on the other servers nor in the dashboard; it is renewed; a revocation stops it at once; and a copy used beside the original is marked (ADR-0004, Amendment 2026-11-20, items 5 and 8).

### 7. The package

- **A `.deb` for x86-64:** one executable that carries its libraries inside and uses none of the system's, its unit, its account and an example of the configuration. A release carries it with its SHA-256 and an attestation, as its other pieces (ADR-0022 §7). Until there is a release it is built from a full commit SHA of `main`, as the server's images are.
- **Building it so takes two things more:** the target `x86_64-unknown-linux-musl` of the Rust toolchain, and a C compiler for it, since part of `ring`, which the agent uses already for TLS, is in C (`agent/cg-agent/Cargo.toml:160-161`, `Cargo.lock:2087-2092`). Both are where it is built, a container or a runner, and not on the server. **It was built so on 2026-12-31,** from `9dad7df6` and in debug: one static executable of 18 MB, or 8.5 with a release's optimisations, that starts on both systems. It was asked for its version and its help and for nothing else. A release build stops only at the two errors of Context 2, which the agent's code for Linux takes away.
- **Installed, upgraded and removed by hand.** An upgrade stops the agent for seconds and keeps its key. A removal keeps the key and the configuration; a purge deletes them. There is no repository of packages and nothing updates by itself.
- The server is upgraded before the agents, as always.

### 8. No orders

It sends no state of a response channel and pins no command key, so the api answers `no_channel` and the dashboard offers no order (`services/api/src/response/channel.ts:17`). An order it was sent all the same would be ignored.

### 9. On a server in use

- **It is stopped at once** with `systemctl stop` on its unit. Nothing stays behind in the kernel and nothing has to be restarted. The dashboard shows it, and an alert says so 5 minutes later.
- **It cannot take the server with it.** The unit has a ceiling of memory and of processor, and is the first that the kernel ends when memory runs out. The events that wait for a server out of reach are bounded so that they fit under that ceiling; the oldest are dropped and counted. The values are the agent's SPEC's, after a measurement of the agent. `journalctl` was measured on 2026-12-31: 21 MB of memory on 24.04 and 13 on 26.04, about 1 of them its own and the rest the journal's files, and with the script beside it some 2 thousandths of a second of processor in a minute at rest.
- **It changes nothing of the server:** no audit rule, no kernel setting, no firewall, no setting of SSH, of sudo or of the journal.
- **Who has root can blind it:** stop it, end it, freeze it or cut its way out. Each leaves it silent, which is an alert. **Who has root can also do it without one:** take the key and announce a shutdown that did not happen, or leave the agent alive with nothing to read, by the journal's own settings for example. What it sent before is out of their reach.

### 10. What waits for an ADR of its own: programs and connections

What an attack on a web application does is start a program. The journal does not show it. A small program inside the kernel (eBPF) does, and unlike the kernel's audit it never makes the others wait. That agent would hold rights that this one does not, so it is decided with facts: a test on a throwaway machine with each of the two kernels, as ADR-0008 was made from one (`docs/spikes/2026-05-23-etw-process-events.md`). The test has to prove, or refute:

| # | What | Why |
|---|---|---|
| 1 | **It works with no `CAP_SYS_PTRACE`.** The program's path comes from the kernel's side, by a task iterator | [That capability](https://man7.org/linux/man-pages/man7/capabilities.7.html) lets its holder write in the memory of any process, which is close to root. systemd's usual list of allowed calls [does not stop it](https://github.com/systemd/systemd/blob/v255/src/shared/seccomp-util.c) (lines 571 to 592 and 894). `ptrace`, `process_vm_writev` and `pidfd_getfd` are denied in any case |
| 2 | **It attaches by BTF tracepoints and `fentry` alone** | Ubuntu's kernels ask full administrator's rights (`CAP_SYS_ADMIN`) for the call that the older ways use. That was read in 26.04's source and not tried |
| 3 | **It keeps no visitor of a web page.** Accepted connections only on a closed list of ports, those of databases and of administration; outgoing ones only to public addresses; none between containers | Leaving out ports 80 and 443 is not enough: a port that Docker publishes reaches the container under another number, and the visitor's address would be kept |
| 4 | **Its memory is bounded by bytes** | The ring holds 65,536 events (`agent/cg-agent/src/lib.rs:642`), and with command lines that can pass 200 MB when the server is out of reach, by arithmetic |
| 5 | **The part in C is small and its licence is dual, BSD and GPL,** with no file generated from a kernel | The kernel refuses those helpers to other licences, Apache's among them ([license.h](https://github.com/torvalds/linux/blob/v6.8/include/linux/license.h)). It is a fifth language for the repository, which ADR-0002 bounds to four |
| 6 | **Its cost,** an hour with it and an hour without: processor, memory, events lost | Nobody has measured it |
| 7 | **The parent of a shell that a web server's worker starts** is known | The workers are copies that start no program, and the server's lookup would find nothing |

That ADR also decides whether those rights go to a second process, so that the part that talks to the network keeps none.

### 11. The order

| Step | What is seen with it | What it waits for |
|---|---|---|
| 1. The server knows the platform of each event (SPEC-042, part A) | Nothing new | The elevated gate |
| 2. It takes a Linux logon and keeps it from the AI (part B), and shows it (part C) | Nothing new | This ADR; the elevated gate for B |
| 3. The agent's SPEC, on what was read on a machine of each system (below) | Nothing | This ADR |
| 4. The agent and its `.deb`, on one server | That the server is alive, an alert when it is not, and who enters | Steps 1 to 3 |
| 5. The first rules over those logons | An alert when somebody gets in after trying | Open question 8 |
| 6. The other servers, one at a time | All of them | Step 4, quiet for a week |
| 7. The test of §10, then its ADR | | Step 4 |

**What the first text of this ADR took from sources was read on 2026-12-31,** on the two machines of Context 4, and what they said is in Context 4 to 6 and in §2, §4, §5, §7 and §9. It corrected that text in five things: classic sudo is not root for the journal; most of its refusals that end at once have no path; a refused key of an account that exists never says *Failed*; an acceptance by SSH is not read from its end; and the unit has to signal the agent alone.

**The journal names the user of the three sudos, so the events of all are sent.** Going back to classic sudo on 26.04 would gain its refusals and nothing else.

**What was not read, and when it will be:**

| What | When |
|---|---|
| How many refused logons a server on the Internet has in a day | Step 4, on CyberGuard's own server, before the others |
| The agent itself under its unit, where a script stood in for it | Step 4, by the tests of its SPEC |
| A journal of gigabytes, and days of following it | Step 4 |
| An account of a directory; SSH without PAM or with a method of questions (`keyboard-interactive`); several wrong passwords in one connection; a line of `sshd-auth` when it fails; a container whose root is given the journal's socket, and would be root for the journal | The agent's SPEC tests each, or says that it is a limit |

**What the agent's SPEC decides,** inside §2 and §3: whether an accepted use of sudo is read from its own line or from PAM's, which has no text that anybody typed and is harder to hide (§2); whether *Connection closed by authenticating user* is told, as a refusal whose reason is not known; how a try that writes two lines counts once, as a wrong password at an account that does not exist does; and where the agent's own log goes.

## Alternatives considered

### A1 — Everything in one ADR, eBPF included

The first draft of this one. It would delay the first useful thing until the longest step, and ask for a yes to rights that nobody had tried: two of its claims were wrong when they were checked against the kernel's source. Rejected.

### A2 — Run as root

One line less in the unit and nothing to measure about groups. A fault in the agent would then be a fault in the whole server. Rejected.

### A3 — `/var/log/auth.log`

Any local user can write a false line in it. Rejected.

### A4 — The kernel's own audit records

They hold the logons too, from the kernel's channel. Reading them needs a capability (`CAP_AUDIT_READ`), and sudo's hold the whole command. Rejected for the first agent.

### A5 — The journal through its library

No second process. It ties the executable to a library of each distribution. Rejected while `journalctl` serves.

### A6 — Falco, Tetragon or auditd installed beside it

A second product to install, update and trust on each server, and what CyberGuard sees would depend on it. Rejected.

### A7 — The key in the kernel's keyring or sealed by systemd, or a repository of packages

The keyring, which the Blueprint names (`docs/product/blueprint.md:220`), is [in the kernel's memory](https://man7.org/linux/man-pages/man7/keyrings.7.html): a restart of the system would lose the key, which would need a file all the same. Sealing protects from nobody who has the disk, without a TPM (§6). The repository updates by itself and is another signing key to guard, for three servers. The first is rejected, and the other two for now: Open questions 4 and 5.

## Consequences

### Positive

- A server that goes silent is told in minutes, and who enters and who becomes root is on the page, with an agent that holds no right over the server.
- No new language, no new third-party dependency and no program in the kernel.
- What is asked later, for programs and connections, is asked with measurements.

### Negative

- **It does not see what an attack on a web page does.** Somebody who gets in through the application, without SSH or sudo, is not seen by this version.
- **With sudo-rs, somebody who tries sudo and is not allowed leaves no trace** that this agent can read, and neither does somebody who asks it for an account that does not exist (Context 4).
- **A refused key of an account that exists is not told as a refusal,** unless every try of the connection is spent. So on a server that takes keys alone, tries at `root` or at any other real account are hardly seen, and tries at names that do not exist are.
- **A local user can hide its own use of sudo, of any of the three** (Context 5): by the trick of the path, which with classic sudo leaves PAM's line in sight, or by writing so many lines that the journal drops the next ones, which it does not always say. It can also forge a use, that speaks of itself.
- Somebody whose account is in a directory (LDAP, SSSD) is told by half (§3).
- The build gains a target and a C compiler for it (§7).
- `sshd` inside a container does not usually write in the server's journal, and is then not seen.
- A server on the Internet has refused logons all day. Each is a row, with an address, for 365 days. How many is not measured.
- Logons while the agent is stopped are lost.

### Neutral

- Windows' agent does not change. Parts A and B of SPEC-042 touch paths of the elevated gate, so Manuel runs it.
- None of the 69 rules runs over a Linux event (SPEC-042).

## Compliance

- The agent on Linux MUST run with an empty capability set, and MUST stop with a clear line when it cannot read the journal. It never goes on with less without saying so (ADR-0010 §1).
- It MUST send nothing of a logon that §3 does not name. Of the server it sends what every agent's request says of itself and of its computer, the server's name among it, and §4's state, and it MUST send no more. It MUST NOT write an account, an address or a line of the journal in its own log.
- It MUST change no setting of the server.
- No document, test or message of this repository names a server, a domain or an address of the owner's.

## Out of scope

Programs and connections (§10); isolation and the end of a program on Linux (ADR-0023); what the AI's investigator, which is not built, may read of a Linux server (ADR-0024 §1); files; other processors, distributions without `.deb` and systems without systemd; Kubernetes; a buffer on disk (ADR-0009); logons that happened while it was stopped.

## Effect on other documents

Each is amended with this ADR, on the same yes, by a dated section of its own that says no more than this:

| Document | What it says today | What it says with this |
|---|---|---|
| ADR-0004 §Enrollment, step 3 (`docs/adr/0004-agent-server-protocol.md:31`) | The key is in storage that the system protects, and Linux's is deferred | On Linux it is a file that the agent's account alone reads, with §6's limits |
| ADR-0004, Amendment 2026-12-25, the second | The body says how long Windows has been running | The system, on Linux |
| ADR-0010 §1 and §Compliance | An elevated user or LocalSystem; the lack of it is found at the first ETW session | On Linux, §5's account, and the journal in place of the session |
| ADR-0015, Amendment 2026-12-15, item 4 | A viewer reads neither a logon's name nor its domain | Nor the account that sudo turned into |
| ADR-0019 §1 to §5, §Compliance and §Out of scope | The Security log, Windows' two events, its accounts and its fields; no capture off Windows | For Linux, §2 and §3 here |
| ADR-0022 §7 | The release carries the agent for Windows | And the `.deb`, with its SHA-256 and attestation |
| ADR-0024 §1 | The triage rates each distinct event of the three classes | Of Windows. One of Linux reads *not rated*, with why, and its computer's page does not warn of it |
| The threat model, §1 | The key's storage on Linux is deferred | §5, §6 and the Negative list above |

**The roadmap changes too, on the same yes.** *On servers of his own* had the order that he had confirmed first (Context 1). It has §11's now: the server; this agent, on CyberGuard's own server and then on the three, one at a time; the test of §10 and its ADR; and then programs and connections.

**The Blueprint does not change.** Where it foresees the key in Linux's keyring (`docs/product/blueprint.md:220`), an agent by eBPF (`:671`) and a crate apart (`:827`), this ADR holds, as an accepted one does over it (`docs/product/roadmap.md:993-996`).

ADR-0002, 0008, 0011, 0018, 0020 and 0023 do not change. ADR-0012 does not either: that a rule reads the events of its own platform is added by SPEC-042, and no sentence of it says otherwise. With the code change the data inventory, the data-protection document, the security overview, the notice to the staff, the installation guide, SPEC-029 with its check of licences, which reads the agent's crates for Windows alone (`.github/scripts/check-licences.mjs:27`), and `agent/crates/cg-agent-linux/README.md`, which expects auditd, eBPF and the keyring.

## Open questions

Each was Manuel's. He answered the eight on 2026-12-31, each as it was recommended to him ("Sí, a las 8"). They stand below as they were put to him, but for what was read on the two machines later that day (*Read* and *Tried on 2026-12-31*, and what questions 7 and 8 say of it). That changed no recommendation, and he was told of it.

1. **May the order he confirmed on 2026-12-31 change?** In that one the first agent has the starts of programs and the connections already, and the three servers come after it. In this one the first agent has neither, goes on the servers, and the rest comes after a test (§10, §11). Recommended: yes. *Yes:* in a few steps the servers are alive on the page with who enters, and an attack through a web page is not seen until later. *No:* that order stands, nothing is watched on them until the longest part is done, and this ADR is written again with §10 inside.
2. **May it keep who enters by SSH, from which address, and who uses sudo and as whom?** Recommended: yes, without the command. *Yes:* they are data about people, so the notices come before the agent on a server that other people use. *Read on 2026-12-31:* the command stands in the same line, so the agent reads it and drops it there, on the server. *No:* the agent only says that the server is alive.
3. **An account of its own with no right but reading the journal?** Recommended: yes (§5). *Tried on 2026-12-31:* it is enough, on both systems. *No:* it would run as root, and a fault in it would give away the server.
4. **The key in a file that root can read?** Recommended: yes, said as it is (§6). *No:* there is no agent on a machine without a TPM. Reopen: machines that have one.
5. **A `.deb` for x86-64, upgraded by hand?** Recommended: yes. *No:* a repository of packages, which updates by itself, and one more signing key to guard. Reopen: more than ten servers, or one without `apt`.
6. **The AI's triage leaves Linux out, and says so?** Recommended: yes. *Yes:* the exam it passed keeps its worth. *No:* a new list, new questions and a new exam before the first Linux event.
7. **The first machine: CyberGuard's own server?** Recommended: yes. *Yes:* it runs CyberGuard and nothing else, so no service that other people use is at stake. It is not empty: by then it holds the events of the Windows computers of the roadmap's first step, which this agent has no right to read. Its limit is that whoever takes that server also silences its agent. *No:* one of the servers in use, on which nothing has been tried.
8. **The first two rules: somebody who enters by SSH after failing several times, and root who enters from the Internet?** Recommended: yes, after a week of real logons, with a SPEC of their own. **The first one sees less than it seems, as was read on 2026-12-31.** A wrong password is told, and so is a try at an account that does not exist. A refused key of an account that exists is not (Context 4). On a server that takes keys alone it is left, almost, with whoever tries names that do not exist before getting in. The second one loses nothing. *No:* the logons are on the page and raise nothing by themselves. A burst of failures alone raises nothing in either case, since a server on the Internet has them all day.

## Amendment 2027-01-01 (SPEC-043): from which side a refusal of SSH is read

Ratified by Manuel on 2027-01-01 ("sí, corrige esa frase del diseño").

**What surfaced it.** §2 says that a refusal of SSH "is read from its end, where the address is". The code of the reader, and OpenSSH's source for 9.6 and 10.2, showed two things that Context 4 did not have. OpenSSH gives the journal 500 bytes of a line and cuts the rest. And a refused key's line ends with a text of the key's, or of the client's with `hostbased`. So whoever makes a certificate long enough chooses how the line of its refusal ends, and read from the end that line says a false address. It was seen in a test with a made line, and not tried on a machine.

**Decision.** The address of a refusal is read from the end only where the account's name is anybody's to write: a try at an account that does not exist, and a password or an answer to a question. Elsewhere the account exists, its name holds no address, and the line is read from its start, as an acceptance is. What makes no whole form that way is counted and gives no event. The rest of §2 stands: who wrote a line is still proved by its user and its path, and every text is still hostile.

**Effect.** No data that §3 does not name is sent, and no right changes. SPEC-043's Amendment 2027-01-01, item 4, has the rules form by form.

## References

- [ADR-0002](0002-language-per-component.md), [ADR-0004](0004-agent-server-protocol.md), [ADR-0008](0008-etw-crate-selection.md), [ADR-0009](0009-event-delivery-and-buffer.md), [ADR-0010](0010-agent-privilege-model-mvp.md), [ADR-0012](0012-normalize-before-correlate-pipeline.md), [ADR-0015](0015-readonly-clickhouse-reader-in-api.md), [ADR-0019](0019-cges-authentication-v0-1.md), [ADR-0022](0022-single-node-production-deployment.md), [ADR-0023](0023-response-channel-v1-1.md), [ADR-0024](0024-ai-analyst-on-hosted-models.md).
- [SPEC-036](../specs/SPEC-036-agent-silence-alert.md) — the silent agent. [SPEC-042](../specs/SPEC-042-event-platform.md) — the server's half.
- [Threat model](../security/threat-model.md) — §1, R5, R18. [Roadmap](../product/roadmap.md) — *On servers of his own*. [Blueprint](../product/blueprint.md) — §15, Phase 3.
- The pages and sources linked above, and the two machines of Context 4, read on 2026-12-31.
