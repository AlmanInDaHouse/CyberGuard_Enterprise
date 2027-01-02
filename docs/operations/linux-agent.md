# The agent on a Linux server

This document is for the operator who puts CyberGuard's agent on a Linux server, upgrades it and takes it away (SPEC-043, ADR-0025). It asks that you know Linux, and not CyberGuard. *The server* below is the one that gets the agent; the one that receives what it sends is the CyberGuard server, which [install.md](install.md) installs. A Windows computer gets its agent by other steps, in [install.md](install.md#enroll-the-first-agent). `<version>` is the package's version.

No release has shipped yet ([The package](#the-package) says what to use meanwhile), and these steps have not yet been followed from beginning to end on a server (SPEC-043 linux_ac_014).

## What it tells, and what it does not

The agent is a service, `cg-agent`. Every 30 seconds it says that its server is alive, and it tells who enters by SSH and who uses sudo, as those programs write it in the system's journal. It runs as an account of its own, which nobody signs in as and which is given one thing: the group that reads the journal.

| It tells | It does not tell |
|---|---|
| That the server is alive and, when the agent leaves, why: it was stopped, or the system shuts down. | What programs do. No start of a program, no connection and no file is seen, so somebody who gets in through a web application, without SSH or sudo, is not seen either. |
| Each logon by SSH: the account and its number, the address it came from, the method and the time. | What was done after entering. |
| Each use of sudo: who, when, and the account they turned into. | The command given to sudo. It is never sent. |
| Those that were refused, when the program writes it, with one reason of four: no such account, a wrong password or key, not allowed, or not known. | Other ways to enter or to become another account: the console, `su`, `pkexec` and `run0`. |

- **No logon raises an alert in this version.** No rule reads the logons of Linux, and the AI's triage leaves them out. They are on the page, for whoever looks. What raises an alert is the agent's silence ([below](#what-raises-an-alert)).
- **It takes no order.** From the dashboard nobody can isolate a Linux server or end a program on it.
- **It changes no setting of the server:** not of SSH, of sudo, of the journal, of the firewall or of the kernel.

What else it does not see is in [Its limits](#its-limits). Read them before you count on it.

## First, tell the people who enter

What the agent sends is data about people: who entered, from where, when, and who became whom. On a server that other people use, they are told before the agent is on it (ADR-0025, Open question 2).

They are told by your organisation's privacy notice, which the organisation writes and answers for. The [template](../legal/employee-privacy-notice-template.md) gives its form and was written for Windows computers. Of a Linux server, what is collected is this:

- **Your logons by SSH and your uses of sudo, accepted or refused:** your account's name and number, the time, for SSH the address you came from and the method (a key, a password), and for sudo the account that you turned into. The accounts of services are reported too.
- **When one is refused, one word that says why.** When the account does not exist, the name that was typed is not kept, since people type passwords there.
- **The server's name, and that it is on,** every 30 seconds.
- **Not collected:** the command given to sudo, its directory and its terminal; the fingerprint of your key; the programs you run, the files you open and the connections you make; and the rest of the server's journal.

Whoever tries to enter by SSH and is refused leaves an address too, with an account on the server or without one. How long all of it is kept, 365 days unless your organisation sets another period, and who reads it are in [data-protection.md](data-protection.md#the-logons-of-a-linux-server), which the data protection officer reads for the record of processing before the first server has an agent.

## What the server needs

- Ubuntu 24.04 LTS or 26.04 LTS on x86-64, with a kernel of its own: a physical or a virtual machine, and not a container. The package needs systemd 255 or later, which both have, and no other package.
- OpenSSH and sudo as Ubuntu packages them, whichever of its sudos is in use. A line of one that is installed in another place is counted and not told.
- `pam_unix` in sudo's sessions, and SSH at its default level of detail or a higher one, both as Ubuntu brings them. Without the first, an accepted use of sudo is not told, and the agent's log says so.
- An account that may use sudo, and bash, whose `read` the third command below uses.
- A route to the CyberGuard server's two ports for agents, 8444 to enroll and 8443 for the rest unless its `.env` sets others, on a name of its `CG_AGENT_SERVER_NAMES` ([install.md](install.md#names-ports-and-the-firewall)). Nothing connects to the agent, and it opens no port.
- A clock kept in time by NTP: the CyberGuard server refuses a request whose time is more than 5 minutes from its own.
- A CyberGuard server of the agent's version or a later one. Upgrade it first ([upgrade.md](upgrade.md#upgrading-to-a-newer-release)).

Put the agent first on a server where a mistake hurts nobody, such as the CyberGuard server itself, and on those in use when it has been quiet there for a week. Whoever takes the CyberGuard server also silences the agent on it.

## The package

A release carries the package, `cyberguard-agent_<version>_amd64.deb`, with its line in `SHA256SUMS` and an attestation of how it was built. Download both from the repository's releases page, `https://github.com/AlmanInDaHouse/CyberGuard_Enterprise/releases`, on a computer that has the GitHub CLI, and check them there:

```sh
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify cyberguard-agent_<version>_amd64.deb --repo AlmanInDaHouse/CyberGuard_Enterprise
```

`sha256sum` prints `OK` beside the package. `gh` checks the attestation that the release's workflow made for that file, since a checksum alone does not say who made it. Stop if either fails.

**Until there is a release,** build the package from a full commit SHA of `main`, on a machine with Docker, as [deploy/linux](../../deploy/linux/README.md) says. Its version is then `0.0.0~<the commit's date>.<its SHA>`, which `apt` takes as older than any release and than any later commit. It has no attestation: write its SHA-256 down where it was built.

Carry the package to the server, into a directory that only you and root can write, and check there that it is the same file:

```sh
echo '<its SHA-256>  cyberguard-agent_<version>_amd64.deb' | sha256sum --check
```

It prints the package's name and `OK`. Every command below runs in that directory.

## The configuration

Two files, both prepared in that directory. Neither holds a secret, and the same two serve every server that reports to the same CyberGuard server.

**`agent.toml`**, with these three keys and no other. The agent refuses a file that lacks one or has one more:

```toml
[server]
url = "https://cyberguard.example.org:8444"
heartbeat_url = "https://cyberguard.example.org:8443"

[setup]
trust_anchor_sha256 = ["sha256:<64 hexadecimal digits>"]
```

- `url` is where the agent enrolls and `heartbeat_url` where it sends the rest. In both, the name or address is one of `CG_AGENT_SERVER_NAMES`.
- `trust_anchor_sha256` is the fingerprint of the trust anchor, in lowercase.

The server's name is the one it calls itself, which the agent reads at each start. The package leaves an example of the file in `/usr/share/cyberguard-agent/agent.toml`.

**`server-ca.pem`**, the trust anchor: the certificate by which the agent knows the CyberGuard server. Export it there as [install.md](install.md#on-the-server-the-trust-anchor-and-a-token) says, and copy it.

**The fingerprint comes from the installation's change record,** where it was written when the CyberGuard server was installed, and not from the copy of `server-ca.pem`. It is there to show a file that was changed on its way: read from the same file, it would show nothing. When the operator gave the CyberGuard server a certificate of its own, the list has one fingerprint for each certificate of the anchor ([install.md](install.md#the-trust-anchors-fingerprints)).

## Install, enroll and start

The third command asks for an enrollment token. Have it issued last, since one for a single use lasts 15 minutes: an admin issues it on the dashboard's **Tokens** page, or the operator of the CyberGuard server with its command ([install.md](install.md#on-the-server-the-trust-anchor-and-a-token)).

Then, in bash:

```sh
sudo apt install ./cyberguard-agent_<version>_amd64.deb
sudo install -m 0644 agent.toml server-ca.pem /etc/cyberguard/
read -rsp 'Enrollment token: ' T; printf '%s' "$T" | sudo -u cg-agent cg-agent --enroll; unset T
sudo systemctl enable --now cg-agent
```

1. **The first installs.** It makes the account `cg-agent` and its folder, `/var/lib/cg-agent`, and starts nothing.
2. **The second puts the two files in place,** root's, so that nobody else can change them.
3. **The third enrolls.** Paste the token when it asks, and press Enter: the screen does not show it. It stays out of the shell's history and of the list of processes, and the agent writes it nowhere. The two files are checked before the token is sent, so a mistake in them does not spend it. It ends with `cg-agent: enrolled as` and an id. Any other line is in [the table of codes](#when-it-ends-with-a-code), and says what to do before the fourth command.
4. **The fourth starts the agent,** now and at each start of the system. It ends with an error when the agent does not start.

Write in the change record the agent's id, the token's identifier (never the token), the package's version and its SHA-256.

## See that it works

### On the server

```sh
systemctl status cg-agent
sudo journalctl -u cg-agent -o cat -n 20
```

The first says `active (running)`. In the second the agent's own lines are JSON, one to a line, with their text in `message`:

- `agent starting`, with the version (`agent.version`), the id of the enrollment (`agent.id`) and the server's name.
- `reading the journal`, once it has seen that it can.
- `signed heartbeat sent`, at once and then at least every 30 seconds, with `response_status` 200.

When the last one does not come:

| Instead there is | What it means |
|---|---|
| `secure heartbeat retry` | The CyberGuard server does not answer on `heartbeat_url`, or answers with an error of its own. The agent goes on trying and keeps what it has to tell; past 8,192 logons, the oldest go. |
| `signed envelope rejected by server`, with `response_status` 422 | The two clocks are more than 5 minutes apart. |
| The same with 403 or 401 | The agent is revoked, its identity is used elsewhere or is older than the server's record, or the CyberGuard server does not know it. The line's `reason` says which ([agent-identity.md](agent-identity.md#reading-a-refusal)). |

Other lines worth a look:

| Line | What it means |
|---|---|
| `lines of the journal that gave no event` | Once a minute at most, when it grows. `not_sshds_nor_sudos` counts lines that say they are SSH's or sudo's and do not prove it: any user can write one, and SSH leaves some. `not_read` counts those that it could not read: if it grows after an update of SSH or sudo, logons may be going untold, so tell whoever supports your installation. |
| `uses of sudo were not told` | sudo wrote more accepted uses than the agent could tell, and `uses` says how many. The line gives the three causes: sudo's sessions lack `pam_unix`, a user hid sudo's path, or a user loaded a library in sudo that writes its line. If it is not the first, somebody did it on purpose: find out who. |
| `captured events dropped` | The CyberGuard server was out of reach for so long that the oldest logons were lost, and it counts them. |
| `journalctl ended; it is started again` | It goes on from the last line it read, and no logon is lost. |
| `the list of accounts cannot be read; the events name nobody` | `/etc/passwd` could not be read. Meanwhile the logons go without a name. |

No line has an account, an address that somebody came from or a piece of the journal.

### On the page

1. On the dashboard, **Agents** (an admin or an analyst) lists the server by the name it calls itself: **Reporting**, platform `linux`, **Server**, with the version. **Takes no orders**, with *Its agent's version cannot take orders, or it has not connected yet*, is right for a Linux server.
2. Enter the server in another SSH session and run `sudo true` there.
3. On **Events**, choose this agent, **Logon** and *Last 15 minutes*, and search. There are two new rows within seconds: **SSH**, **Accepted**, with the address and the method; and **sudo**, **Accepted**, with the account that it turned into. An admin and an analyst read the names, and a viewer the account's number alone.

A refused logon can take a little over two minutes to arrive, since the agent waits for the end of its connection to know how it ended. Its time is that of the try.

What happened before the agent started is not told.

## When it ends with a code

```sh
systemctl show -p ActiveState,SubState,ExecMainStatus cg-agent
sudo journalctl -u cg-agent -o cat -n 20
```

`ExecMainStatus` is the code, and the last lines say why. `systemctl status` puts a name of systemd's own beside some codes, such as `5/NOTINSTALLED`: it does not speak of this agent, and the number does. `--enroll` prints its one line, and the table has it by how it begins.

systemd starts the agent again each minute after 1, 10 and 17. After 2, 5, 6, 7, 8, 9 and 11 it waits for you: put right what the table says, and then `sudo systemctl start cg-agent`. 3 and 4 are `--enroll`'s alone.

| Code | The line begins | What happened | What to do |
|---|---|---|---|
| 0 | `cg-agent: the service stopped cleanly` | It was stopped. | Nothing. |
| 1 | `cg-agent: cannot read`, or another that is not below | The system gave an error that has no code of its own. | If it goes on, look at what the line names. |
| 2 | `cg-agent: invalid config` | `/etc/cyberguard` or one of its two files is missing, is a link, is not root's or can be written by others; or a key is missing, is one too many or has another form; or the certificates of `server-ca.pem` are not exactly those of the fingerprints. The line says which, and repeats nothing of the file. | Correct your copy and run the second command again. If the folder itself is at fault, `sudo install -d -o root -g root -m 0755 /etc/cyberguard` comes first. If the fingerprints do not match, export `server-ca.pem` again and compare with the change record: never take the fingerprint from the file to make them match. |
| 2 | `cg-agent: this server is not enrolled` | There is no identity yet. | The third command, and then the fourth. |
| 2 | `cg-agent: a terminal would show the enrollment token`, `cg-agent: no enrollment token on standard input`, or `cg-agent: what standard input holds is not an enrollment token` | `--enroll` was not given the token. | Run the third command whole, in bash. |
| 2 | `cg-agent: it runs with --service` | `cg-agent` was run with another option, or with none. | The commands of this document are the only ones it has. |
| 3 | `cg-agent: enrollment failed:`, but for 4's | The CyberGuard server refused the token: it expired, was used or was withdrawn. With `status 429` in the line, ten enrollments from this address were refused within 15 minutes. | Issue another token and run the third command again; after a 429, once 15 minutes have passed. |
| 4 | `cg-agent: enrollment failed: server unreachable` | The CyberGuard server does not answer on `url`. | Check the name, the port and the firewalls between the two, and run the third command again. If it then says that the token was used, the first answer was lost on its way: issue another token, and revoke the agent that the first one left on **Agents**, which never reported. |
| 5 | `cg-agent: identity error: this server is enrolled already` | It has an identity, and nothing was sent. | Nothing, if you did not mean to enroll it again. If you did, [Enroll a server again](#enroll-a-server-again). |
| 5 | `cg-agent: identity error:`, any other | A file or folder of the agent's is not its own alone, or its identity is not whole or does not match. The line names which. | An enrollment that was cut short leaves it so. Otherwise only root and the agent can change them, so find out who did. Then [enroll the server again](#enroll-a-server-again). If the line names `/var/lib/cg-agent` itself, or something in it outside `identity`, [purge](#purge-it) the agent and install it anew. |
| 6 | `cg-agent: tls: server certificate verification failed:` or `cg-agent: tls: client configuration failed:` | What answered is not the CyberGuard server of the anchor: its certificate is of another CA, has expired, or does not name the host of the URL. In an enrollment, the token was not sent. | Check that the URL's name is one of `CG_AGENT_SERVER_NAMES` and, if the operator gave the CyberGuard server its certificate, that it has not expired. If the CyberGuard server was installed anew, it has another anchor: put the new file and its fingerprint in place, and [enroll again](#enroll-a-server-again). If it is none of these, somebody may be in its place: do not change the anchor until you know. |
| 7 | `cg-agent: tls: server rejected client certificate` | The agent's certificate is no longer good: the agent was away for so long that it expired, or the CyberGuard server was installed anew. | [Enroll the server again](#enroll-a-server-again). |
| 8 | `cg-agent: signing failed:` | The agent could not sign what it sends. | Start it again. If it comes back, keep the line for whoever supports your installation. |
| 9 | `cg-agent: --enroll must not run as root` | The third command was run without its `sudo -u cg-agent`. | Run it as it is written. |
| 9 | `cg-agent: the service must not run as root`, `cg-agent: the service must hold no capability` or `cg-agent: the journal cannot be read:` | Something changed the unit, which gives the agent its account, no capability and the group `systemd-journal`. | `systemctl cat cg-agent` shows the unit with whatever was added to it. Take away what was added. |
| 10 | `cg-agent: another CyberGuard agent instance is running on this host` | Another one holds the agent's folder. An `--enroll` while the service runs says the same. | If it was `--enroll`, the server is enrolled and running. If it was the service, find the other `cg-agent` and ask who started it. |
| 11 | `cg-agent: --service requires a start by systemd` | Somebody ran `cg-agent --service` by hand. | `sudo systemctl start cg-agent`. |
| 12 | `cg-agent: the service stop could not end within its 10 s deadline` | It was told to stop, and the CyberGuard server did not answer in time. What it had not delivered is lost, and the line counts it when it can. | Nothing on this server. The CyberGuard server may not know that it was stopped, and then raises the alert of a silence. |
| 17 | `cg-agent: journalctl has not answered in 10 seconds` | The journal was slow, as it can be while the system starts. | Wait a minute. If it goes on, look at the journal's own service: `systemctl status systemd-journald`. |
| 17 | `cg-agent: journalctl ended 5 times within 5 minutes` | The agent cannot go on reading the journal, and does not stay as if it could. | The same. **No alert tells you of this one:** the agent is back each minute and says that it is alive before it ends again, so its silence never reaches the 5 minutes of an alert. |

When the agent ends after it has been running, its line is inside `message`, after `cg-agent: the service stopped with code <n>:`.

## What raises an alert

The CyberGuard server raises these two by itself, and no setting of the agent changes them ([agent-identity.md](agent-identity.md#an-agent-that-stops-reporting)). A Linux server counts as always on, unless an admin marks it otherwise on its page.

| What happens | Alert |
|---|---|
| The system restarts or shuts down. The agent says so as it leaves. | None, and **none if it never comes back**. |
| The agent is stopped, by `systemctl stop` or by its removal, or ends itself and says so, and is not back in 5 minutes. | *Agent stopped while the computer was on*, High. |
| The agent comes back after 5 minutes or more, started again on a system that had not restarted, whatever it had said. | The same. |
| The server loses its power or its network or is suspended, or the agent ends or is frozen with no word. | *Agent stopped reporting*, Medium, after 15 minutes. |
| The agent is upgraded, or its process dies and systemd starts it again a minute later. | None: it is back long before. |
| The agent is revoked. | None, from then on. |
| Somebody enters, or tries to. | None in this version. |

- **After a restart of a server, look at its page.** The last thing that the agent said was that the system was shutting down. If the system does not come back, or the agent does not start with it, no alert says so. With emails set on the CyberGuard server, the daily summary lists a server that said it was shutting down and is not back an hour later.
- When the agent cannot tell a stop from a shutdown it says that it was stopped, so a restart of more than 5 minutes can raise an alert that nobody needed.
- A server that is turned off on purpose, time after time, can be marked as not always on: its silence alone then raises nothing.

## Upgrade the agent

Upgrade the CyberGuard server first ([upgrade.md](upgrade.md#upgrading-to-a-newer-release)). Then get the newer package and check it as [above](#the-package), and install it over the other:

```sh
sudo apt install ./cyberguard-agent_<version>_amd64.deb
```

It keeps the identity and the two files of `/etc/cyberguard`, and asks nothing. If the agent was running it is stopped for seconds and started again, as the same agent. If it was stopped it stays stopped. Logons of those seconds are not told.

Check it as [See that it works](#see-that-it-works) says: `agent starting` names the newer version, and `agent.id` is the same. Nothing upgrades it by itself, and this document gives no way back to an older version.

## Take the agent away

**Revoke it first,** on the dashboard's **Agents** page ([agent-identity.md](agent-identity.md#revoking-an-agent)). Otherwise its silence raises the alert of a stopped agent 5 minutes later. Nothing undoes a revocation: a server that is to have an agent again is [enrolled again](#enroll-a-server-again). If you only take the package away for a moment, do not revoke it, and expect that alert.

### Remove it

```sh
sudo apt remove cyberguard-agent
```

It stops the agent, and the system no longer starts it. The identity in `/var/lib/cg-agent` and the two files in `/etc/cyberguard` stay, so a later installation goes on as the same agent, unless it was revoked.

### Purge it

```sh
sudo apt purge cyberguard-agent
```

It does the same and deletes `/etc/cyberguard` and `/var/lib/cg-agent`, the agent's key with them. What stays:

- the account `cg-agent`, which has no login, so that no other account gets its number;
- the agent's lines in the journal, until the journal drops them, and what `apt`, `dpkg` and systemd keep of any package;
- your own copies of the package and of the two files;
- the agent's folder in any backup, snapshot or image of the disk. Deleting a file erases it from none of them;
- on the CyberGuard server, the agent's row and everything it sent ([data-protection.md](data-protection.md#erasure)).

## Enroll a server again

It is for a server whose identity expired, was revoked, is damaged or is shared with a copy. The CyberGuard server takes it for a new agent, with a new id, and what the old one sent stays under the old one.

1. Revoke the old agent on **Agents**, if it is not revoked.
2. Delete the old identity:

   ```sh
   sudo systemctl stop cg-agent
   sudo rm -r /var/lib/cg-agent/identity
   ```

3. Issue a new token, and run the third and the fourth command of [Install, enroll and start](#install-enroll-and-start).

## A server that is retired, copied or restored

The agent's identity is a key in `/var/lib/cg-agent/identity`, in clear. Whoever has those files can speak as that server until the agent is revoked. So:

- **A server that is retired.** Revoke its agent before you turn the server off for good. After that, its key on a disk, a snapshot or a backup opens nothing. If the machine goes on with another use, purge the agent too.
- **A server that is copied,** by an image, a template or a clone. Make the image before the enrollment: it may carry the package and the two files of `/etc/cyberguard`, and never the identity. Two servers with one identity are one agent for the CyberGuard server, which marks it with **Copy suspected** on **Agents** and stops neither. If it has happened, [enroll each of them again](#enroll-a-server-again).
- **A server that is restored,** from a backup or a snapshot. If its certificate was renewed since, which happens about every 45 days, it is refused with 403: [enroll it again](#enroll-a-server-again). Otherwise it goes on, and can be marked as a copy.
- **Its backups.** You may leave `/var/lib/cg-agent/identity` out of them: no copy then has the key, and a restored server is enrolled again.

## Its limits

**What is not seen:**

- **An attack on a web application.** What it starts, opens and connects to is not seen.
- **With sudo-rs, the sudo that Ubuntu 26.04 brings by default, whoever is not allowed to use it leaves no trace** that the agent can read. Neither does somebody who asks it for an account that does not exist. A wrong password does.
- **Some tries with a key at an account that exists.** SSH writes the same line for a refused key and for somebody who leaves without trying, so the agent tells both as refused, with the reason not known. Some of those lines do not prove who wrote them, and are only counted. On a server that takes keys alone, that line is almost the only sign of the tries at `root`.
- **SSH inside a container,** which does not usually write in the server's journal.
- **What happens while the agent is stopped.** It is lost.
- **Some of what a flood hides.** The journal drops lines when too many come at once, and does not always say so.

**What is told by half, or can be wrong:**

- **Accounts of a directory** (LDAP, SSSD). The agent reads `/etc/passwd` and asks no directory. Such an account goes by its name in SSH and by its number in sudo, and not by both. When somebody turns into one, its name is withheld. No directory was tried: each use of sudo may read as refused before it reads as accepted.
- **A user can hide or invent its own use of sudo.** A false one speaks of that user alone. A false logon by SSH would take root.
- **SSH with `UseDNS yes`.** Some refusals have a name where the address goes. They are counted and not told.
- **An account whose name is not ASCII** is not found in the list, because SSH writes it in another form.
- **A use of sudo can be told twice** after a restart of the agent, on a system whose level of log leaves out systemd's own messages.
- **A refused use of sudo can name a false account as the one asked for,** when the journal dropped the rest of a long line. Who asked is still true.
- **Somebody who changes the account's name in the middle of an SSH connection,** and leaves, may not be told.
- SSH without PAM, and a line of `sshd-auth` when it fails, were not tried.

**Who can go around it:**

- **Root.** Whoever has root can stop the agent, freeze it or cut its way out, and each leaves a silence, which is an alert. They can also take its key and announce a shutdown that did not happen, or leave it alive with nothing to read, and then there is no alert. What it sent before is out of their reach.
- **Whoever may give orders to Docker on the server,** which is the same as being root, whoever hosts the machine, and whoever holds a copy of its disk: each can read the agent's key and speak as that server until the agent is revoked. It is not encrypted, because on a machine with no TPM the key that opened it would be on the same disk. Each server has a key of its own, which opens nothing on another server nor on the dashboard.
- **Whoever finds a fault in the agent** gets its key and the whole journal, which holds what every service of the server writes, and not the server.
- **Whoever is root in a container that was given the journal's socket,** who may pass for the server's root in the journal. It was not tried.

**What it costs:**

- A server on the Internet is tried all day by strangers. Each try that is told is a row with an address, kept as long as any logon.
- The agent's log is some 2,900 lines a day in the journal, one for each heartbeat.
- Its unit sets a ceiling on its memory and its processor, and it is the first that the system ends when memory runs out. `sudo systemctl stop cg-agent` stops it within 10 seconds, and nothing of it stays at work in the system.
