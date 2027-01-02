# The agent on a Linux server

This document is for the operator who puts CyberGuard's agent on a Linux server, upgrades it and takes it away (SPEC-043, ADR-0025). It asks that you know Linux, and not CyberGuard. Below, *the server* is the one that gets the agent, and *the CyberGuard server* the one that receives what it sends, which [install.md](install.md) installs. `<version>` is the package's version.

No release has shipped yet ([The package](#the-package) says what to use meanwhile), and these steps have not yet been followed from beginning to end on a server (SPEC-043 linux_ac_014).

## What it tells, and what it does not

The agent is a service, `cg-agent`. Every 30 seconds it says that its server is alive, and it tells who enters by SSH and who uses sudo, as those programs write it in the system's journal. It runs as an account of its own, which nobody signs in as and which is given one right: to read the journal.

| It tells | It does not tell |
|---|---|
| That the server is alive and, when the agent leaves, why: it was stopped, or the system shuts down. | What programs do: no start of a program, no connection and no file. Somebody who gets in through a web application is not seen. |
| Each logon by SSH: the account and its number, the address, the method and the time. | What was done after entering. |
| Each use of sudo: who, when, and the account they turned into. | The command, which is never sent. |
| Those refused, when the program writes it, and why: no such account, a wrong password or key, not allowed, or not known. | Other ways to enter or to become another account: the console, `su`, `pkexec`, `run0`. |

- **No logon raises an alert in this version.** The logons are on the page, for whoever looks. What raises an alert is the agent's silence ([below](#what-raises-an-alert)).
- **It takes no order.** From the dashboard nobody can isolate a Linux server or end a program on it.
- **It changes no setting of the server:** not of SSH, sudo, the journal, the firewall or the kernel.

Read [its limits](#its-limits) before you count on it.

## First, tell the people who enter

What the agent sends is data about people: who entered, from where, when, and who became whom. On a server that other people use, they are told before the agent is on it (ADR-0025, Open question 2).

- **Everyone with an account on it** gets your organisation's privacy notice. The [template](../legal/employee-privacy-notice-template.md) has a paragraph for a Linux server, in its *What is collected*: keep it.
- **The data protection officer** reads [what is kept, for how long and who reads it](data-protection.md#the-logons-of-a-linux-server), for the record of processing. Strangers who try to enter by SSH leave their address in it too.

## What the server needs

- Ubuntu 24.04 LTS or 26.04 LTS on x86-64, on a physical or a virtual machine and not in a container. The package needs systemd 255.4 or later, which both have, and no other package.
- OpenSSH and sudo as Ubuntu brings them, whichever of its sudos is in use, with SSH at its default level of detail or a higher one and `pam_unix` in sudo's sessions.
- An account that may use sudo, and bash.
- A route to the CyberGuard server's two ports for agents, 8444 and 8443 unless its `.env` sets others, by a name of its `CG_AGENT_SERVER_NAMES` ([install.md](install.md#names-ports-and-the-firewall)). The agent opens no port.
- A clock kept in time by NTP: the CyberGuard server refuses a request whose time is more than 5 minutes from its own.
- A CyberGuard server of the agent's version or a later one. Upgrade it first ([upgrade.md](upgrade.md#upgrading-to-a-newer-release)).

Put it first where a mistake hurts nobody, such as the CyberGuard server itself, and on the servers in use after a quiet week there.

## The package

A release carries the package, `cyberguard-agent_<version>_amd64.deb`, its line in `SHA256SUMS`, and an attestation. Download both files from `https://github.com/AlmanInDaHouse/CyberGuard_Enterprise/releases` on a computer that has the GitHub CLI, and check them there:

```sh
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify cyberguard-agent_<version>_amd64.deb --repo AlmanInDaHouse/CyberGuard_Enterprise
```

`sha256sum` prints `OK` beside the package, and `gh` checks the attestation that the release's workflow made for it, since a checksum alone does not say who made it. Stop if either fails.

**Until there is a release,** build the package from a full commit SHA of `main`, on a machine with Docker, as [deploy/linux](../../deploy/linux/README.md) says. Its version is then `0.0.0~<the commit's date>.<its SHA>`, older for `apt` than any release and than any later commit. It has no attestation: write its SHA-256 down where it was built.

Carry the package to the server, into a directory that only you and root can write, and check that it is the same file:

```sh
echo '<its SHA-256>  cyberguard-agent_<version>_amd64.deb' | sha256sum --check
```

It prints the package's name and `OK`. Every command below runs in that directory.

## The configuration

Put two files in that directory. Neither holds a secret, and the same two serve every server that reports to the same CyberGuard server.

**`agent.toml`** has these three keys, all required, and no other:

```toml
[server]
url = "https://cyberguard.example.org:8444"
heartbeat_url = "https://cyberguard.example.org:8443"

[setup]
trust_anchor_sha256 = ["sha256:<64 hexadecimal digits>"]
```

- `url` is where the agent enrolls and `heartbeat_url` where it sends the rest, both by a name of `CG_AGENT_SERVER_NAMES`.
- `trust_anchor_sha256` is the fingerprint of the file below, in lowercase.

The package leaves an example in `/usr/share/cyberguard-agent/agent.toml`.

**`server-ca.pem`** is the trust anchor, the certificate by which the agent knows the CyberGuard server. Export it there as [install.md](install.md#on-the-server-the-trust-anchor-and-a-token) says, and copy it.

**Take the fingerprint from the installation's change record,** and not from the copy of `server-ca.pem`: it is what shows that the copy was not changed on its way. When the CyberGuard server has a certificate that its operator provided, the list has one fingerprint for each certificate of the anchor ([install.md](install.md#the-trust-anchors-fingerprints)).

## Install, enroll and start

The third command asks for an enrollment token. Have it issued last, since one for a single use lasts 15 minutes: an admin issues it on the dashboard's **Tokens** page, or the CyberGuard server's operator with a command ([install.md](install.md#on-the-server-the-trust-anchor-and-a-token)). In bash:

```sh
sudo apt install ./cyberguard-agent_<version>_amd64.deb
sudo install -m 0644 agent.toml server-ca.pem /etc/cyberguard/
read -rsp 'Enrollment token: ' T; printf '%s' "$T" | sudo -u cg-agent cg-agent --enroll; unset T
sudo systemctl enable --now cg-agent
```

1. **The first installs,** makes the account `cg-agent` and its folder, `/var/lib/cg-agent`, and starts nothing.
2. **The second puts the two files in place,** root's, so that nobody else can change them.
3. **The third enrolls.** Paste the token and press Enter: the screen does not show it, and it stays in no file, no history and no list of processes. A mistake in the two files ends it before the token is sent. It succeeds with `cg-agent: enrolled as` and an id. Look any other line up in [the table of codes](#when-it-ends-with-a-code) before you go on.
4. **The fourth starts the agent,** now and with the system. It ends with an error when the agent does not start.

Write in the change record the agent's id, the token's identifier (never the token), the package's version and its SHA-256.

## See that it works

### On the server

```sh
systemctl status cg-agent
sudo journalctl -u cg-agent -o cat -n 20
```

The first says `active (running)`. In the second, the agent's lines are JSON, with their text in `message`: `agent starting`, with its version and its id; `reading the journal`; and `signed heartbeat sent`, at once and then at least every 30 seconds, with `response_status` 200.

| Line | What it means |
|---|---|
| `secure heartbeat retry` | The CyberGuard server does not answer on `heartbeat_url`, or answers with an error. The agent goes on trying, and keeps the last 8,192 logons for it. |
| `signed envelope rejected by server`, `response_status` 422 | The two clocks are more than 5 minutes apart. |
| The same, 403 or 401 | The agent is revoked, its identity is older than the server's record or in use elsewhere, or the CyberGuard server does not know it. `reason` says which ([agent-identity.md](agent-identity.md#reading-a-refusal)). |
| `captured events dropped` | Logons were lost, and the line counts them: the CyberGuard server was away for so long that the oldest went, or it refused what it was sent, which the lines of above then say. |
| `uses of sudo were not told` | sudo wrote more accepted uses than the agent could tell. Either `pam_unix` is not in sudo's sessions, or a user hid what sudo writes or imitated it: then find out who. |
| `lines of the journal that gave no event` | Ordinary, since any user can write a line that says it is sudo's, and SSH leaves some. But if `not_read` grows after an update of SSH or sudo, logons may be going untold: tell whoever supports your installation. |
| `journalctl ended; it is started again` | It goes on from the last line that it read, and no logon is lost. |
| `the list of accounts cannot be read; the events name nobody` | `/etc/passwd` cannot be read. Meanwhile the logons go without a name. |

No line has an account, an address that somebody came from or a piece of the journal.

### On the page

1. On the dashboard, **Agents** (an admin or an analyst) lists the server by the name it calls itself: **Reporting**, platform `linux`, **Server**. It says **Takes no orders**, *The agent of a Linux server takes no orders*, which is right.
2. Enter the server in another SSH session, and run `sudo true` there.
3. On **Events**, choose this agent, **Logon** and *Last 15 minutes*, and search. Within seconds there are two more rows, **SSH** and **sudo**, both **Accepted**, among those of what you did there before. An admin and an analyst read the names, and a viewer the account's number alone.

A refused logon can take a little over two minutes to arrive, since the agent waits for the end of its connection. What happened before the agent started is not told.

## When it ends with a code

```sh
systemctl show -p ActiveState,SubState,ExecMainStatus cg-agent
sudo journalctl -u cg-agent -o cat -n 20
```

`ExecMainStatus` is the code, and the last lines say why. In `systemctl status`, pass over the word beside the number, as in `5/NOTINSTALLED`: it is systemd's, and does not speak of this agent. `--enroll` prints one line, which the table has by how it begins.

**systemd tries again each minute after 1, 10 and 17.** After 2, 5, 6, 7, 8, 9, 11 and 18 it waits for you: put right what the table says, and then `sudo systemctl start cg-agent`.

| Code | The line begins with `cg-agent:` and | What happened | What to do |
|---|---|---|---|
| 0 | `the service stopped cleanly` | It was stopped. | Nothing. |
| 1 | `cannot read`, or another that is not below | An error of the system's. | If it goes on, look at what the line names. |
| 2 | `invalid config` | `/etc/cyberguard` or one of its two files is missing, is a link, is not root's or can be written by others; a key is missing, is one too many or is wrong; or `server-ca.pem` is not that of the fingerprints. The line says which. | Correct your copy and run the second command again; if the folder is at fault, `sudo install -d -o root -g root -m 0755 /etc/cyberguard` first. If the fingerprints do not match, export `server-ca.pem` again: never take the fingerprint from the file to make them match. |
| 2 | `this server is not enrolled` | It has no identity. | The third command, and then the fourth. |
| 2 | `a terminal would show the enrollment token`, `no enrollment token`, or `what standard input holds is not` | `--enroll` was not given the token. | Run the third command whole, in bash. |
| 2 | `it runs with --service` | `cg-agent` was run with another option or with none. | It has no other use than this document's. |
| 3 | `enrollment failed:`, but for 4's | The token expired, was used or was withdrawn. With `status 429`, ten enrollments from this address were refused within 15 minutes. | Issue another token and run the third command again; after a 429, 15 minutes later. |
| 4 | `enrollment failed: server unreachable` | The CyberGuard server does not answer on `url`. | Check the name, the port and the firewalls, and run the third command again. If it then says that the token was used, issue another, and revoke on **Agents** the one that reads *Never reported*. |
| 5 | `identity error: this server is enrolled already` | It has an identity. Nothing was sent. | Nothing, unless you mean to [enroll it again](#enroll-a-server-again). |
| 5 | `identity error:`, any other | The identity is not whole, as after an enrollment that was cut short, or somebody changed the owner or the mode of the agent's files. The line names which. | If no enrollment was cut short, find out who changed them: only root and the agent can. Then [enroll it again](#enroll-a-server-again) or, if the line names something outside `/var/lib/cg-agent/identity`, [purge](#purge-it) the agent and install it anew. |
| 6 | `tls: server certificate verification failed:` or `tls: client configuration failed:` | What answered is not the CyberGuard server of the anchor, or its certificate expired or does not name the URL's host. An enrollment did not send the token. | Check the name in the URL, and the date of a certificate that the operator provided. If the CyberGuard server was installed anew, put its new file and fingerprint in place and [enroll again](#enroll-a-server-again). Otherwise somebody may be in its place: do not change the anchor until you know. |
| 7 | `tls: server rejected client certificate` | The agent's certificate expired while it was away, or the CyberGuard server was installed anew. | [Enroll it again](#enroll-a-server-again). |
| 8 | `signing failed:` | The agent could not sign what it sends. | Start it again. If it comes back, keep the line for whoever supports your installation. |
| 9 | `--enroll must not run as root` | The third command lacked its `sudo -u cg-agent`. | Run it as it is written. |
| 9 | `the service must not run as root`, `the service must hold no capability` or `the journal cannot be read:` | Somebody changed the unit, which gives the agent its account, no capability and the group `systemd-journal`. | `systemctl cat cg-agent` shows what was added to it: take it away. |
| 10 | `another CyberGuard agent instance is running on this host` | Another agent runs here. `--enroll` says it too while the service runs, and sends nothing. | After `--enroll`, nothing: the server is enrolled and running. Otherwise find the other `cg-agent`, and who started it. |
| 11 | `--service requires a start by systemd` | Somebody ran `cg-agent --service` by hand. | `sudo systemctl start cg-agent`. |
| 12 | `the service stop could not end within its 10 s deadline` | It was stopped while the CyberGuard server did not answer. What it had not delivered is lost. | Nothing. The alert may be that of a silence, and not that of a stop. |
| 17 | `journalctl has not answered in 10 seconds` | The journal was slow at the start, as it can be while the system starts. | Wait a minute. If it goes on, look at the journal's service: `systemctl status systemd-journald`. |
| 18 | `journalctl ended 5 times within 5 minutes` | The agent could not go on reading the journal. It says that it stops, so the alert of a stopped agent comes 5 minutes later. | Put the journal right, and start the agent. |

When the agent ends after it has been running, its line is inside `message`, after `the service stopped with code <n>:`.

## What raises an alert

The CyberGuard server raises these by itself ([agent-identity.md](agent-identity.md#an-agent-that-stops-reporting)):

| What happens | Alert |
|---|---|
| The agent is stopped or removed, or can no longer read the journal (18), and is not back in 5 minutes. | *Agent stopped while the computer was on*, High. |
| The agent comes back after 5 minutes or more, started again on a system that had not restarted. | The same. |
| The server loses its power or its network or is suspended, or the agent ends or is frozen with no word. | *Agent stopped reporting*, Medium, after 15 minutes. |
| The system restarts or shuts down. | None, and **none if it never comes back**. |
| The agent is upgraded, or its process dies and systemd starts it a minute later. | None. |
| The agent is revoked. | None, from then on. |
| Somebody enters, or tries to. | None in this version. |

- **After a restart of the server, look at its page.** The agent's last word was that the system was shutting down, so if the system does not come back, or the agent does not start with it, no alert says so. The daily summary lists it an hour later, if the CyberGuard server sends emails.
- A restart of more than 5 minutes can raise the first alert, when the agent could not tell it from a stop.
- A server that is turned off on purpose can be marked as not always on, on its page: its silence alone then raises nothing.

## Upgrade the agent

Upgrade the CyberGuard server first ([upgrade.md](upgrade.md#upgrading-to-a-newer-release)). Get the newer package, check it as [above](#the-package), and install it over the other:

```sh
sudo apt install ./cyberguard-agent_<version>_amd64.deb
```

It keeps the identity and the configuration, and asks nothing. A running agent is stopped for seconds, whose logons are not told, and started again as the same agent; a stopped one stays stopped. Check that `agent starting` names the newer version ([See that it works](#see-that-it-works)). When `apt` prints `Job for cg-agent.service failed`, the newer package is installed and its agent did not start: [the table of codes](#when-it-ends-with-a-code) says why.

Nothing upgrades it by itself, and this document gives no way back to an older version.

## Take the agent away

**Revoke it first,** on the dashboard's **Agents** page ([agent-identity.md](agent-identity.md#revoking-an-agent)), or the alert of a stopped agent comes 5 minutes later. Nothing undoes a revocation: if you take the package away only for a moment, do not revoke it, and expect that alert.

### Remove it

```sh
sudo apt remove cyberguard-agent
```

It stops the agent, which no longer starts with the system, and keeps `/var/lib/cg-agent` and `/etc/cyberguard`, so a later installation goes on as the same agent, unless it was revoked, once you start it with `sudo systemctl enable --now cg-agent`.

### Purge it

```sh
sudo apt purge cyberguard-agent
```

It also deletes those two folders, with the agent's key. What stays:

- the account `cg-agent`, which has no login, so that no other account gets its number;
- the agent's lines in the journal, until the journal drops them, and what `apt`, `dpkg` and systemd keep of any package;
- your copies of the package and of the two files, and the agent's folder in any backup, snapshot or image of the disk;
- on the CyberGuard server, the agent's row and everything it sent ([data-protection.md](data-protection.md#erasure)).

## Enroll a server again

It is for an identity that expired, was revoked, is damaged or is shared with a copy. The CyberGuard server takes it for a new agent, and what the old one sent stays under the old one.

1. Revoke the old agent on **Agents**, if it is not revoked.
2. Delete the old identity:

   ```sh
   sudo systemctl stop cg-agent
   sudo rm -r /var/lib/cg-agent/identity
   ```

3. Issue a new token, and run the third and the fourth command of [Install, enroll and start](#install-enroll-and-start).

## A server that is retired, copied or restored

Whoever has the files of `/var/lib/cg-agent/identity`, where the key is in clear, can speak as that server until its agent is revoked. So:

- **Retired.** Revoke the agent before you turn the server off for good: its key then opens nothing, on a disk, a snapshot or a backup. Purge the agent if the machine goes on with another use.
- **Copied,** by an image, a template or a clone. Make the image before the enrollment: it may carry the package and the configuration, and never the identity. Two servers with one identity are one agent for the CyberGuard server, which marks it **Copy suspected** and stops neither. [Enroll each of them again](#enroll-a-server-again).
- **Restored,** from a backup or a snapshot. If its certificate was renewed since, as happens about every 45 days, it is refused with 403: [enroll it again](#enroll-a-server-again). Otherwise it goes on, and may be marked as a copy.
- **Backups.** You may leave `/var/lib/cg-agent/identity` out of them. No copy then has the key, and a restored server is enrolled again.

## Its limits

**What is not seen:**

- **An attack on a web application,** nor what it starts, opens or connects to.
- **With sudo-rs, which Ubuntu 26.04 brings by default, whoever is not allowed to use sudo,** or asks it for an account that does not exist. A wrong password is seen.
- **Some tries with a key at an account that exists.** SSH writes the same for a refused key and for somebody who leaves without trying, so both are told as refused, *reason not known*, and some are only counted. On a server that takes keys alone, that is almost the only sign of the tries at `root`.
- **SSH inside a container,** which does not usually write in the server's journal, or an SSH or a sudo that Ubuntu did not package.
- **What happens while the agent is stopped,** and some of what a flood of lines makes the journal drop.

**What is told by half, or can be wrong:**

- **Accounts of a directory** (LDAP, SSSD). They go by their name in SSH and by their number in sudo, and one that somebody turns into is withheld. None was tried: each use of sudo may read as refused before it reads as accepted.
- **A user can hide or invent its own use of sudo,** and a false one speaks of that user alone. A false logon by SSH would take root.
- **A refused use of sudo** can name a false account as the one asked for, when the journal dropped the rest of a long line.
- **SSH with `UseDNS yes`:** some refusals have a name where the address goes, and are counted and not told.
- **An account whose name is not ASCII** is not found in the server's list, because SSH writes it in another form.
- **Somebody who changes the account's name in the middle of an SSH connection,** and leaves, may not be told.
- SSH without PAM, and a line of `sshd-auth` when it fails, were not tried.

**Who can go around it:**

- **Root,** and whoever may give orders to Docker on the server, which is the same. They can stop the agent or cut its way out, which is an alert; or take its key and announce a shutdown that did not happen, or leave it alive with nothing to read, which is none. What it sent before is out of their reach, except on the CyberGuard server itself.
- **Whoever hosts the machine or holds a copy of its disk** can read the key. It is not encrypted, because on a machine with no TPM the key that opened it would be on the same disk. It opens nothing on another server nor on the dashboard.
- **Whoever finds a fault in the agent** gets its key and the whole journal, which holds what every service of the server writes, and not the server.
- **Whoever is root in a container that was given the journal's socket** may pass for the server's root in the journal. It was not tried.

**What it costs:** a row for each try of a stranger on a server on the Internet, kept as long as any logon; and some 2,900 lines a day in the journal. Its unit sets a ceiling on its memory and its processor, and it is the first that the system ends when memory runs out. If it gets in the way, `sudo systemctl stop cg-agent` stops it within 10 seconds, and nothing has to be restarted.
