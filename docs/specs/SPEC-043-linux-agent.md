# SPEC-043: The Linux agent

- **ID:** SPEC-043
- **Title:** The Linux agent: a service that says that its server is alive and tells who enters by SSH and who uses sudo
- **Status:** Accepted. Manuel gave his yes to the code of Linux on 2026-12-31 ("Y tienes mi sí para programarlo. Todo lo de Linux"), with ADR-0025, and on 2027-01-01 to the three points of the operator's side that are his, as recommended: Open questions 1 to 3 (Decision record 13)
- **Depends on:**
  - ADR-0025 (what it does, what data about people it sends, its account, its key, its package) and SPEC-042, whose parts A and B are on the server before this agent sends anything to it.
  - SPEC-001, SPEC-002, SPEC-003, SPEC-017, SPEC-025 and SPEC-036 (the heartbeat, the enrollment, the signature, the delivery, the renewal, the goodbye); SPEC-020 (a logon); SPEC-024 (the bootstrap file's keys, the fingerprints, the exit codes); SPEC-029 (the notices).
- **Authors:** Claude Code (drafts), Manuel (owner)

## Context

Read at `94695965`.

1. **ADR-0025 decides the agent and this SPEC builds it.** What OpenSSH and sudo write, who the journal says that wrote it and what a unit may do were read on two virtual machines (its Context 4 to 6), and are not repeated here.
2. **What the code lacks on Linux.** A release build stops at two errors (`agent/cg-agent/src/etw/session_stub.rs:14-20`, `agent/cg-agent/src/secure_storage.rs:16-21`). SIGTERM is not heard (`agent/cg-agent/src/shutdown.rs:8-13`), though SPEC-001 asks for it (`docs/specs/SPEC-001-agent-heartbeat.md:175`). The token is taken out of the configuration by writing that file again (`agent/cg-agent/src/identity.rs:276-299`), which an account with no right in `/etc` cannot do. Only Windows' service creates the identity's files restricted, at an enrollment as in a renewal; the rest write them first (`agent/cg-agent/src/identity.rs:249-268`, `agent/cg-agent/src/identity/sets.rs:385-404`). Every body carries the state of a response channel (`agent/cg-agent/src/delivery.rs:976-977`), and ADR-0025 §8 wants none.
3. **What was tried for this SPEC on 2026-12-31,** in a container of 24.04 and one of 26.04, each with a systemd, a journal and an SSH server of its own, removed since. Both gave the same but where it says:

   | Tried | Seen |
   |---|---|
   | A message of 60 MB under sudo's name, which any local user can write | 24.04's journal keeps it, and with `--all` `journalctl` ended when it met it under a ceiling of 64 MB. 26.04's refuses it. **Without `--all`,** a message of 4,096 bytes or more came as `null` on both, and the reader went on |
   | `journalctl` ended by force, and another started from the last line's cursor; and one ended before its first line, and another started from the line of §Operational §1's check 5 | The 30 lines written meanwhile came, each once, and none from before. That line was systemd's own *Starting*, a moment old |
   | SSH with questions (`keyboard-interactive`), six wrong answers at an account that exists | Six lines `error: PAM: Authentication failure for …`. From the fourth on, a *Failed* beside each |
   | An account that has expired | With its right password, *Failed* and then `fatal: Access denied for user …`. With its key, that second line alone, which has no address |
   | A refusal of classic sudo from a long directory named `x ; USER=nobody ; COMMAND=x y` | **The first part of the line, read alone, says that the target was `nobody`.** It was root, which was in the third part. With a byte that is not text in the directory, the message comes as a list of numbers |
   | A token given on standard input through the three sudos | It arrives, and is in no list of processes |
   | A package with §Operational §7's unit and a script in the agent's place: installed, enrolled, upgraded, removed, purged; and the container turned off | As §Operational §5 and §8 say, with no other file of the system changed. The upgrade stopped it for less than a second |

## Scope

**In scope,** in three parts, each a pull request that leaves the product whole. No agent is given to a server before the three have landed.

| Part | What | Paths of the elevated gate |
|---|---|---|
| **A** | The agent for Linux with no journal yet: its release build, the service, the enrollment, the identity's files and their renewal, the heartbeats, the goodbye, the form of its logon | **Yes: one run, on its head** (§Operational §10) |
| **B** | The journal: `journalctl`, the lines, the accounts | None |
| **C** | The unit, the account, the `.deb`, the release's assets, the guide, and the tests on real systems, those of part A's service among them | None |

**Out of scope:** what ADR-0025 leaves out; the server's half, which is SPEC-042's; the first rules (ADR-0025 Open question 8). **Other ways to become another account** (`su`, `pkexec`, `run0`) and logons at the console are not read: ADR-0025 names SSH and sudo.

## Data contracts

### §1 Its files and names

The package is `cyberguard-agent`, the unit `cg-agent.service`, and the account `cg-agent`, of the system, with a group of its own and no login.

| What | Where | Owner and mode |
|---|---|---|
| The executable | `/usr/bin/cg-agent` | root, `0755` |
| The configuration (§2), and the server's `server-ca.pem` | `/etc/cyberguard/agent.toml`, `/etc/cyberguard/server-ca.pem` | root, `0644`: they hold no secret |
| Its state, with a lock | `/var/lib/cg-agent/`, `/var/lib/cg-agent/identity/` | `cg-agent`, `0700` |
| `cert.pem`, `key.dat`, `identity.json`, and their `.next` in a renewal | `/var/lib/cg-agent/identity/` | `cg-agent`, `0600`, created so |
| The unit; the account, for `systemd-sysusers` | `/usr/lib/systemd/system/cg-agent.service`; `/usr/lib/sysusers.d/cyberguard-agent.conf` | root, `0644` |
| An example of the configuration; the notices | `/usr/share/cyberguard-agent/agent.toml`; `/usr/share/doc/cyberguard-agent/copyright` | root, `0644` |

`key.dat` is the key's 32 bytes after a line that says that it is not encrypted (ADR-0025 §6). **A renewal** writes, renames and deletes in `identity/`, and a start reads what one left there, by the steps of SPEC-024 Amendment 2026-11-30, items 2 to 5, with this owner and mode for SYSTEM's, and a link where they speak of a reparse point.

### §2 The configuration

Three keys, all required and no other admitted. They are three of the five of the setup's bootstrap file (SPEC-024 Amendment 2026-11-09, item 2), by the same names; the anchor's path is fixed, and the token is never in a file:

```toml
[server]
url = "https://cyberguard.example.org:8444"
heartbeat_url = "https://cyberguard.example.org:8443"

[setup]
trust_anchor_sha256 = ["sha256:<64 hexadecimal digits>"]
```

One file serves every server that reports to the same CyberGuard. The host's name is the system's own, read at the start. The rest has the values it has by default on Windows.

### §3 What is asked of the journal

```text
/usr/bin/journalctl --quiet --no-pager --follow --lines=0 --output=json
  --output-fields=MESSAGE,_UID,_EXE,_PID,SYSLOG_IDENTIFIER,_SOURCE_REALTIME_TIMESTAMP
  _EXE=<each path of §4> + SYSLOG_IDENTIFIER=<sshd, sshd-session, sshd-auth, sudo, sudo-rs, sudo.ws>
```

- No shell, no input, its errors to nowhere, and an environment with `LC_ALL=C.UTF-8` alone.
- **Never `--all`** (Context 3), nor `--system`: a line of sudo is its user's, and the journal may keep it in that user's file.
- The time of an event is `_SOURCE_REALTIME_TIMESTAMP`, or the journal's own when the line has none.
- A message that comes as numbers is read as those bytes, with what is not UTF-8 replaced. One that is `null`, or more than one, is not read.

### §4 Whose line counts

By ADR-0025 §2's table, with these values. **A line that says that it is `sshd`'s or `sudo`'s and that fails here is counted, whatever it says, and gives no event** (ADR-0025 §2).

| Program | `_EXE` is | `_UID` is |
|---|---|---|
| SSH | `/usr/sbin/sshd`, `/usr/lib/openssh/sshd-session` or `/usr/lib/openssh/sshd-auth` | 0 |
| sudo | `/usr/bin/sudo`, `/usr/bin/sudo.ws` or `/usr/lib/cargo/bin/sudo`. For a refusal, also none, with one of sudo's names in `SYSLOG_IDENTIFIER` | The person |

### §5 The lines that are events

`<n>` is an account, `<a>` an address, `<p>` a port, `<m>` a method. A form is matched whole. **A refusal takes the last address of the line, and an acceptance the first.** The words are SPEC-042's (§Data contracts §4); §6 may change them and withhold the name. *Try*, *notice* and *end* say when it is told (§Operational §4); the others are told at once.

| | The text | What it gives |
|---|---|---|
| S1 | `Accepted <m> for <n> from <a> port <p> ssh2`, and anything after | An accepted logon, by `<m>` |
| S2 | `Failed <m> for [invalid user ]<n> from <a> port <p> ssh2`, alone or with a colon and a key's type and fingerprint; `<m>` is not `none` | *Try:* `wrong_credential`, by `<m>` |
| S3 | `error: PAM: Authentication failure for <n> from <a>`, `<n>` without `illegal user` | *Try:* `wrong_credential`, by `keyboard-interactive/pam` |
| S4 | `Invalid user <n> from <a> port <p>` | *Notice:* `no_such_account` |
| S5 | `User <n> [from <a> ]not allowed because …` | *Notice:* `not_allowed` |
| S6 | `fatal: Access denied for user <n> by PAM account configuration [preauth]` | *End:* `not_allowed` |
| S7 | `error: maximum authentication attempts exceeded for [invalid user ]<n> from <a> port <p> ssh2 [preauth]` | *End:* `wrong_credential` |
| S8 | `Connection closed by`, `Connection reset by` or `Disconnected from`, then `authenticating user <n> <a> port <p> [preauth]` | *End:* `unknown` |
| U1 | `pam_unix(sudo:session): session opened for user <n>(uid=<number>) by …`, or with `sudo-i` | An accepted use; `<n>` is the target |
| U2 | `pam_unix(sudo:auth): authentication failure; …`, or with `sudo-i` | A refused use: `wrong_credential`, the target not known |
| U3 | `<n> : <reason> ;` and the rest, of classic sudo | A refused use, by its reason, up to 2 seconds later |

- **The method of S4 to S8 is `-`,** since those lines name none.
- **U3's reasons.** `user NOT in sudoers`, `user NOT authorized on host` and `command not allowed` are `not_allowed`. `unknown user …` is `unknown`, with its target withheld. `a password is required` and any other are `unknown`. `… incorrect password attempt` gives nothing: U2 has told it.
- **U3's target** is the `USER=` of the line when there is exactly one, and no line of the same process says `(command continued)` within the 2 seconds. Otherwise it is not known.
- **An accepted use is read from PAM's line and not from sudo's own,** which has a field (`TTY=`, `PWD=`) in the reason's place and gives nothing.
- **The later parts of a long line** (`(command continued)` in the reason's place with classic sudo, a line that begins with `[...]` with sudo-rs) are never events: they only take U3's target away.
- Every other line that passes §4 is not an event and is not counted, but for sudo's own accepted ones, which §Operational §9 compares. One that begins as a form of the table and does not match it whole is counted as not read.

### §6 The account, and what is withheld

`/etc/passwd` is read again whenever it has changed. When it cannot be read the log says so, and an event names nobody: the account and sudo's target go as `-`, SSH's number too, and a refusal of the first two rows is `unknown`, since the list is what tells them apart.

| The line of SSH | In the list | Name sent | Number | Outcome of a refusal |
|---|---|---|---|---|
| S4, or with *invalid user* | yes | the name | its own | `not_allowed` |
| S4, or with *invalid user* | no | `<withheld>` | `-` | `no_such_account` |
| any other | yes | the name | its own | the form's |
| any other | no, as a directory's | the name | `-` | the form's |

- A name of more than 256 characters, or with a control character, goes as `-` when it would be sent.
- **sudo:** the person is `_UID`, and never a name in the text. The name is the first of the list with that number, or `-`. The target is sent when the list has it (by its number when it is written `#<number>`), and is `<withheld>` when it does not.

## Operational

### §1 The start

`cg-agent --service` runs as the service, on Linux as on Windows, and there takes no other argument. In this order, with one line on standard error for each refusal, which the journal keeps:

| | It checks | Code |
|---|---|---|
| 1 | systemd started it (`SYSTEMD_EXEC_PID` is its own number); it is not root, and holds no capability | 11; 9 |
| 2 | `/etc/cyberguard` and its two files are root's, are not links, and nobody else can write them. §2's form. The anchor's certificates are exactly those of the fingerprints | 2 |
| 3 | Its folder, and `identity/` when it is there, are its own, `0700`, and each file in them its own, `0600`, with one link. No other agent holds the lock | 5; 10 |
| 4 | It is enrolled, and the parts of its identity match (as SPEC-024 Amendment 2026-11-04, item 5) | 2 with no identity; 5 |
| 5 | It can read the journal: `journalctl` gives one line of root (`--lines=1 _UID=0`). It ends without one; or it has not answered in 10 seconds, as in a slow start of the system, and then systemd tries again in a minute | 9; 17 |

Then it starts §Data contracts §3's command, tells systemd that it is ready and sends its first heartbeat. Until part B there is no check 5, and its log says that it sends heartbeats alone. The console's run stays for development: it captures nothing and says so.

### §2 The enrollment, from the operator's side

With the package's SHA-256 checked and the two files ready, four commands:

```sh
sudo apt install ./cyberguard-agent_<version>_amd64.deb
sudo install -m 0644 agent.toml server-ca.pem /etc/cyberguard/
read -rsp 'Enrollment token: ' T; printf '%s' "$T" | sudo -u cg-agent cg-agent --enroll; unset T
sudo systemctl enable --now cg-agent
```

- **The token comes on standard input alone.** `read` keeps it off the screen and the history, and `printf`, which the shell does itself, off the list of processes. `--enroll` writes it nowhere.
- **`--enroll`** refuses root with 9 and makes checks 2 and 3, so a fault does not spend the token. With a terminal as its input, where the token would be shown, or an empty one, it ends with 2. It enrolls as SPEC-002 says and with its codes (3, the token is refused; 4, no answer; 6, by SPEC-023, a server that is not the anchor's), over TLS, trusting that anchor alone. Once the answer is checked it makes `identity/` if it is not there, writes the identity and prints its id. On a server that is enrolled it ends with 5 and sends nothing: to enroll again, `identity/` is deleted by hand first.
- The last command ends with an error when the start fails, since the service is ready only after §1.

### §3 The reader

- **When `journalctl` ends by itself** the agent starts it again a second later, from the cursor of the last line it read, or of check 5's when it had read none (`--after-cursor`, without `--lines`), so nothing written meanwhile is lost. The log gives its exit code and never what it printed.
- **At the fifth end within five minutes** the agent says goodbye with `stop` and ends with a new code, 17. systemd starts it again a minute later. It never goes on without reading.
- **Bounds.** A line of more than 256 KiB is dropped to its end and counted. The queue holds 8,192 events, and the request on its way 1,024 more. None is above 2.5 KiB, by the lengths of SPEC-042's form, so together they are never above 23 MiB. When the queue is full its oldest goes and is counted, as today (`agent/cg-agent/src/etw/ring.rs:103-126`).

### §4 One try, one event

An SSH connection is the lines of root with one `_PID`. It ends with S6 or with a `Connection closed by`, `Connection reset by`, `Disconnected from` or `Disconnecting`, whatever the path of that line.

1. **A try is held** until the next line of its process, or 2 seconds. A *Failed* right after an S3 is the same try. An S6 right after a *Failed* is the same try too, and makes it `not_allowed`: somebody had the right password of a closed account. Several tries in one connection are several events.
2. **A notice is held** until its connection ends or 130 seconds, ten more than OpenSSH gives by default to log in. It is told if there was no try and no *Accepted*, and dropped if there was. The first one counts, and takes its address, when it has none, from the line that ends the connection.
3. **An end** is told if its connection had neither a try nor a notice.
4. An event keeps the time of its own line. At most 1,024 connections are followed, and the oldest is told to make room. At a stop, what is held is told.

**So whoever leaves without trying is told as a refusal whose reason is not known,** as a refused key of an account that exists is: the program writes the same for both. On a server that takes keys alone it is almost the only sign of the tries at `root`. Some of those lines have no path (on the machines of ADR-0025, 31 of 120 on 24.04 and 9 of 120 on 26.04), and those are only counted (ADR-0025 §2).

### §5 The goodbye

On SIGTERM or SIGINT, once:

1. It asks `/usr/bin/systemctl is-system-running`, and gives it 3 seconds. The word `stopping` is a `shutdown`; any other word, an error or no answer is a `stop`. The exit code is not looked at, since it is not 0 for a system that is `degraded`. Heartbeats and lines go on meanwhile.
2. It ends `journalctl`, tells what is held, and sends SPEC-017's final request with the reason, within 10 seconds of the signal. Should the time run out it ends with 12, as on Windows.

Every limit of this SPEC is measured on the clock that does not step.

### §6 What its requests say

- `host_state` has the kind `server`, and two counts of `/proc/uptime`, which goes on while a machine is suspended. `leaving` is §5's, and never `suspend`.
- **There is no `command_state`,** and an order in an answer is passed over. The rest is every other agent's.

### §7 The unit

The values marked † are what was tried with a script, and wait for linux_ac_011, which measures the real agent.

| Lines | Why |
|---|---|
| `Wants=network-online.target`; `After=network-online.target dbus.service systemd-journald.service` | At a shutdown it is stopped before the network and before what answers §5's question |
| `Type=notify`, `ExecStart=/usr/bin/cg-agent --service`, `TimeoutStartSec=30` | `systemctl start` fails when §1 does |
| `User=cg-agent`, `Group=cg-agent`, `SupplementaryGroups=systemd-journal` | **The unit alone gives the group:** the account does not have it outside |
| `CapabilityBoundingSet=` and `AmbientCapabilities=`, empty; `NoNewPrivileges=yes` | No capability, and no way to get one |
| `StateDirectory=cg-agent`, `StateDirectoryMode=0700`, `UMask=0077` | Its folder |
| `ProtectSystem=strict`; `ProtectProc=invisible`; `ProtectHome`, `PrivateTmp` and `PrivateDevices`, `yes` | It writes in its folder alone, and sees no home folder, device or other program. Not `ProcSubset=pid`, which hides `/proc/uptime` |
| `ProtectClock`, `ProtectControlGroups`, `ProtectHostname`, `ProtectKernelLogs`, `ProtectKernelModules`, `ProtectKernelTunables`, `RestrictNamespaces`, `RestrictRealtime`, `RestrictSUIDSGID`, `RemoveIPC`, `LockPersonality` and `MemoryDenyWriteExecute`, `yes`; `KeyringMode=private` | What it never needs |
| `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `SystemCallArchitectures=native`, `SystemCallFilter=@system-service`, `SystemCallFilter=~@privileged` | The same |
| `KillMode=mixed`, `TimeoutStopSec=15` | The signal reaches the agent alone (ADR-0025 §4), which has 10 seconds |
| `Restart=on-failure`, `RestartSec=60`, `StartLimitIntervalSec=0`, `RestartPreventExitStatus=2 5 6 7 8 9 11` | It comes back within the 5 minutes that raise an alert. What a person has to put right is not tried again. A lock that another holds (10) is, since it may be let go. |
| `MemoryMax=128M`†, `CPUQuota=20%`†, `TasksMax=64`†, `OOMScoreAdjust=900`, `MemorySwapMax=0`, `LimitCORE=0` | ADR-0025 §9; and the key goes to no swap and no core file |
| `SyslogIdentifier=cg-agent`; `WantedBy=multi-user.target` | §9; it starts with the system |

**How they are set.** `MemoryMax` is the smallest of 64, 128 and 256 MB that is at least twice the highest peak measured; if none is, the queue is made smaller. The other two stay if linux_ac_011 passes with them.

### §8 The package

- **An installation** makes the account and its folder and starts nothing. It brings no `agent.toml`, so an upgrade never asks what to do with one.
- **An upgrade** keeps the identity and the configuration, restarts the agent if it was running, and leaves it stopped if it was not. It is back long before an alert.
- **A removal** stops and disables it, and keeps the identity and the configuration. The agent is revoked first, as on Windows, or its silence raises an alert.
- **A purge** deletes `/etc/cyberguard` and `/var/lib/cg-agent`. The account stays, as is usual in Debian, so that no other gets its number.
- It needs systemd 255 or later and no other package. **Besides the files of §Data contracts §1** it changes the system's lists of accounts and groups, by its own lines, and their copies; systemd's link to the unit, while it is enabled; and what `apt`, `dpkg` and systemd keep of any package or service. Nothing else.
- **Its version** is a release's `X.Y.Z`, or for one built from a commit `0.0.0~<the commit's date>.<its SHA>`, which `apt` takes as older than any release and than any later commit.

### §9 Its log

The journal, under `cg-agent`, as JSON lines at `info`, and nowhere else. Each heartbeat is a line, some 2,900 a day. **Never** an account, an address, or a line of the journal or a part of one, at any level (ADR-0025 §Compliance).

At most once a minute, when they grow, it counts the lines that failed §Data contracts §4, those not read, those too long, and the events dropped. When sudo's own accepted lines outnumber PAM's sessions in two of those checks in a row, it says how many uses were not told, and its two causes: `pam_unix` is not in sudo's sessions, or PAM's lines came without their path, as sudo-rs's do when somebody hides it (ADR-0025 §2), and are in the first of those counts.

### §10 Landing

1. **All of it waits for SPEC-042's parts A and B on `main`:** the server refuses this agent's logons without B, and linux_ac_005 compares with its examples.
2. **Part A touches the gate's paths, and Manuel runs it once, on its head:** both suites, the agent's and ingest's. If another change on those paths waits for its run, both go on one branch with one run. What changes there:

   | Files | The change | Does Windows compile it? |
   |---|---|---|
   | `etw/session_stub.rs` | Its error is for other systems, not for Linux | No |
   | `etw/types.rs`, `cges/emit.rs`, `delivery.rs` | One more kind of event, with its form on the wire | No: for Linux alone |
   | `response/`, and the line of `delivery.rs` that writes `command_state` | A run can have no channel, and then no state | **Yes,** and there it always has one |

   `logon/`, `envelope.rs`, `paths.rs` and the secure path of `lib.rs` do not change. The service gives that path a queue that it fills itself, and a stop with its reason, as it already takes them (`agent/cg-agent/src/lib.rs:240-241`, `:336-343`).
3. **Parts B and C touch none of them:** their code is in `agent/cg-agent/src/linux/` and `deploy/linux/`. What reads the lines gives a type of its own, which the new kind of event of point 2 holds on Linux. So it is compiled for Windows too, in its tests alone, and that kind is not.
4. **The build.** One recipe makes the executable and the package on any machine with Docker, in CI and in the release: a container with the pinned Rust toolchain, its target `x86_64-unknown-linux-musl` and a C compiler for it. `rust-ci` builds the executable from part A on, and `package-ci` the package from part C on; each gains the recipe's folder and `deploy/linux/` in its path filters.
5. **The release** gains the `.deb` and its notices, attested and in `SHA256SUMS`: eleven payload assets, where there are nine.
6. **The notices (SPEC-029).** The package's `copyright` holds CyberGuard's licence and notice, those of each crate the agent takes for this target, and those of what the toolchain puts in, Rust's own library and musl among them. The licence check reads this target too. Read on 2026-12-31: 180 crates, of which three are not among Windows', and its list admits them all.

## Security considerations

- **Text that an attacker chooses** is what this agent reads all day. It decides nothing before §Data contracts §4, never goes to a shell or to the log, and leaves the server only as a name that the list of accounts has, or that OpenSSH says exists.
- **A line can only speak of its author,** or of whom root says (ADR-0025 §2). But a local user can write refused uses of sudo of its own as fast as the journal takes them, and each is an event. With the server out of reach they can push others out of the queue, which the log counts.
- **The configuration is root's and the state is the agent's.** Neither account writes in the other's folder: root makes the agent's at the installation, and after that only deletes there.
- **The token** is on no disk of the server. Whoever is root while it is typed can see it.
- **What the agent holds** is the group of the journal and its own key. The command given to sudo passes through its memory, and is dropped there.

## Acceptance criteria

**[U]** unit tests in `src/linux/`, in `cargo test --all` on both of `rust-ci`'s systems; **[L]** tests on Linux alone, where the test gives the folders, the process's user and capabilities, and scripts for `journalctl` and `systemctl`; **[B]** the builds of `rust-ci` and `package-ci`; **[M]** machines (*Harness*), under the unit, in `package-ci`, all of it with part C; **[E]** the elevated gate; **[H]** by hand.

- **linux_ac_001 (it is built) [B], part A.** The release build for this target is one static executable that uses no library of the system and says its version. The one for macOS still stops.
- **linux_ac_002 (what it refuses at the start) [L] part A, [M] part C.** Each check of §1, one fault at a time, ends with its code and sends nothing: a fourth key; a file of the configuration that its group can write, or that is a link; an anchor with one more certificate than its fingerprints; an identity file `0640`, or with a second link; a second agent; a capability; root. *`linux_ac_002_start.rs`*
- **linux_ac_003 (the enrollment and the renewal) [L] part A, [M] part C.** The token on standard input enrolls once, and the files are as §Data contracts §1 says from the moment they exist. Root, a second `--enroll`, a terminal, an empty input and a server that refuses the token write nothing and end with their codes. The token is in no file, argument, environment or line of the log. A renewal stopped after each of its steps leaves the next start a pair that matches, [L] alone. *`linux_ac_003_enroll.rs`*
- **linux_ac_004 (the goodbye) [L] part A, [M] part C.** `stopping` says `shutdown`. `running`, `degraded`, nothing, an error and an answer that takes a minute say `stop`, the last after 3 seconds. The process ends within 10 seconds of the signal, also with a server that does not answer. [M]: a stop of the unit says one word and turning the system off the other. *`linux_ac_004_goodbye.rs`*
- **linux_ac_005 (what it sends) [L], part A.** Each body has `host_state` with `server` and no `command_state`, and an order in an answer changes nothing. A logon of each service, as the agent writes it, is member by member CGES's example of SPEC-042. *`linux_ac_005_wire.rs`*
- **linux_ac_006 (each form, and whose it is) [U], part B.** Each row of §Data contracts §5, from lines captured on both systems, gives exactly its event; ten lines that are not events give none. Each again with another user, another path and no path: an event only where §Data contracts §4 says, and counted elsewhere.
- **linux_ac_007 (hostile lines) [U], part B.** None gives a name or an address that is not true, and none stops the reader: a name that holds `from 192.0.2.9 port 1 ssh2`; one that begins with `invalid user`; a certificate whose text imitates an address; the directory of Context 3, whole and in parts; an accepted use whose command is so long that it comes in parts, with a `;` in each; two `USER=`; a message of numbers, `null`, twice, or with a line break; a line cut at each of its bytes; 100,000 made at random from the pieces of the forms.
- **linux_ac_008 (one try, one event) [U], part B.** Each sequence of §Operational §4, on a clock that the test moves: those of Context 3; a wrong password at an account that does not exist; three passwords in one connection; a connection whose end never comes; the 1,025th.
- **linux_ac_009 (the names) [U], part B.** The four rows of §Data contracts §6 and sudo's, with an account made and one deleted while it runs, and with a list that cannot be read. A password typed as an account's name, and one typed as sudo's target, are in no event and no line of the log.
- **linux_ac_010 (the reader) [L], part B.** A child that ends is started again from the last cursor, or from check 5's when it gave no line, and none is lost or told twice. At the fifth end the agent says goodbye and ends with 17. Check 5: a `journalctl` that ends with no line ends the start with 9, and one that does not answer with 17. A line of 1 MB is passed over. With the queue full, one more event pushes the oldest out, and the log counts one. *`linux_ac_010_reader.rs`*
- **linux_ac_011 (on real systems, under its unit) [M], part C.** With the real `sshd` and the three sudos, each case of §5 that the system can write arrives at a test server as its event, and nothing else does. The process holds no capability; without the group it ends with 9; it leaves no `journalctl` behind. **Measured there:** the unit's peak of memory with the server out of reach, 8,192 events waiting and a message of 60 MB written; under a second of processor in five minutes at rest; 10,000 lines read in under a minute. *`linux_ac_011_machine.rs`*
- **linux_ac_012 (the package) [M], [B], part C.** §Operational §8, with an upgrade while it runs and one while it is stopped, a second installation that goes on with the same identity, and a purge after which only the account is left. Nothing is new or changed but what §Operational §8 names. Its `copyright` names every crate of the licence check's list for this target with its texts, and a crate with none fails the build. *`linux_ac_012_package.rs`*
- **linux_ac_013 (Windows as before) [E], part A.** The agent's and ingest's suites pass elevated with no expected value changed, and each body of the real agent has its `command_state`. *The tests that exist.*
- **linux_ac_014 (a machine from nothing) [H], part C.** On a throwaway virtual machine of each system, with a CyberGuard server: the guide followed to the letter; a logon and a use of sudo seen on the page; a reboot, a shutdown and the power button, none of which raises an alert; the agent stopped, which raises one at 5 minutes; an upgrade and a purge; and a day of following a journal of more than a gigabyte, with the unit's memory at its end.

## Harness

- **Where [M] runs.** GitHub's hosted `ubuntu-24.04` and `ubuntu-26.04` are virtual machines with systemd 255 and 259 and `sudo` without a password (its documentation, and its list of what each image has, read on 2026-12-31). The package is installed on the runner itself. Those lists have no OpenSSH server, so the test installs it. **No run was made there.** A runner cannot be turned off, so linux_ac_004's shutdown is of a container on it with a systemd of its own, as it was tried (Context 3).
- They install a package and make accounts, so they are behind a feature of their own, as `scm-tests` is (`agent/cg-agent/Cargo.toml:18-24`), and fail without acting anywhere but on a GitHub runner or in such a container. **On the development computer they run in that container,** where they are seen failing before the code. The test server is that of the agent's own tests (`agent/cg-agent/tests/common/`).
- Captured lines keep their form and lose their names: accounts and fingerprints are made up, and addresses are of the documentation ranges.
- Two tests change: `install_ac_007_service_cli.rs`, whose line names Windows' service manager on any system, and `silent_ac_016_host_state.rs`, which expects no `host_state` off Windows.

## Risks

| Risk | Mitigation |
|---|---|
| An update of OpenSSH, sudo or PAM changes a line, and its logons are not told | Most changes leave the beginning as it was, so the line is counted as not read and the log says it. `package-ci` gains a weekly run of [M] on the systems' updates |
| A server on the Internet fills the table | ADR-0025 §11 measures it on the first server, before the others |
| §Operational §4 joins or splits a try wrongly on a server with settings of its own | One event more or less, with the right account and address |

**Limits, tried nowhere:** an account of a directory (LDAP, SSSD), whose every use of sudo may read as refused before it reads as accepted; SSH without PAM; a line of `sshd-auth` when it fails; root of a container that is given the journal's socket.

## Open questions

| # | Question | Who decides | Reopen |
|---|---|---|---|
| 1 | **The configuration file, its place and its three keys** (§Data contracts §2). ADR-0025 gave an example of a configuration and not what is in it. Recommended: yes, since they are the setup's own keys and one file serves every server. *No:* they go as arguments of `--enroll`, which leaves no file to look at | **Manuel:** what the operator sets | Answered: yes (2027-01-01) |
| 2 | **The token typed at the enrollment and kept nowhere** (§Operational §2). Recommended: yes. *No:* a file that root writes and deletes, which suits an installation without a person and can be left behind | **Manuel:** a credential | Answered: yes (2027-01-01); again with ten servers or more |
| 3 | **The anchor is copied by hand, and its fingerprint is required** (§Data contracts §2), as on Windows. Recommended: yes. *No:* the file is trusted as it comes, and one changed on its way sends the token to somebody else | **Manuel:** the trust anchor | Answered: yes (2027-01-01) |
| 4 | A ceiling on the refused uses of sudo of one user in a minute | Claude Code, by an amendment | One is seen to abuse it |
| 5 | An account of a directory; and `su`, `pkexec` and `run0` | Claude Code the first; Manuel the second, which is what is watched | A server has them |

## Decision record

1. **Three parts, with every change on the gate's paths in the first.** *Discarded:* one for each subject, which asks for two or three runs.
2. **The code of Linux in a folder of its own, which fills the queue that the secure path already takes.** *Discarded:* a second source inside `lib.rs`, which changes what Windows runs; and counting the queue's bytes, which changes the ring that Windows uses. A number of events of a known size bounds them too.
3. **An accepted sudo is read from PAM's line** (ADR-0025 §11). It has the target's name and number, no text that anybody typed, one form in the three sudos and never a second part. *Discarded:* sudo's own, which can be read in two ways; and both, joined, for a server without `pam_unix`, which the log tells instead.
4. **A wrong password at sudo is read from PAM's line too,** with its target not known: sudo-rs writes no other. *Discarded:* classic sudo's own, which has the target and would be a second event of the same try.
5. ***Connection closed by authenticating user* is told, as `unknown`** (ADR-0025 §11, which leaves it to this SPEC). So a refused key of an account that exists, which its *Negative* list gives as not told, is told without saying that it was a key. *Discarded:* leaving it out, which hides nearly every try at `root` on a server that takes keys alone.
6. **A notice waits for the end of its connection.** *Discarded:* telling it at once and passing over the first *Failed*, which loses the method of most tries.
7. **A refusal of sudo waits 2 seconds for the rest of its line.** *Discarded:* reading the first part alone, which gave a false target; and sending no target, which loses whom somebody wanted to be.
8. **`journalctl` without `--all`, started again from its last line.** *Discarded:* with it, as the script of ADR-0025's machines had it, when one long message of any local user could end the reader; from the present, which loses what came between; and from an hour (`--since`), which a step of the clock moves.
9. **The enrollment is a command of its own, run as the agent's account.** *Discarded:* the token in the configuration, as on Windows, which that account cannot take out; systemd's credentials, which leave a file; and the enrollment by root, which would write inside a folder that is the agent's.
10. **`Type=notify`,** which takes no library. *Discarded:* `exec`, with which the operator's last command says yes to an agent that ends a moment later.
11. **One restart each minute.** *Discarded:* Windows' 60, 120 and 300 seconds, the last of which is an alert.
12. **A guide of its own,** `docs/operations/linux-agent.md`. *Discarded:* more sections in `install.md`, whose blocks the tests of two workflows read.
13. **Manuel's answers to Open questions 1 to 3** (2027-01-01: "Doy sí a mi agente de Linux"), asked as three points with a yes recommended: the configuration file with its three keys, the token typed once and kept nowhere, and the anchor copied by hand with its fingerprint. *Discarded:* what each row gives as its *No*.

## Effect on other documents

- **By scope:** SPEC-001 §Failure modes (SIGTERM is heard); SPEC-002 FR-001, FR-002, FR-013, FR-014 and AC-012 (on Linux the service does not enroll, `--enroll` ends once it has written the identity, and the token is in no file), and its §Scope, FR-007, FR-008, §Default paths and §Key storage at rest (on Linux the key is not encrypted, and its place and its guard are §Data contracts §1's: ADR-0025 §6, which amended ADR-0004); SPEC-017 capture_ac_009 (the console's alone); SPEC-020 §Scope (a second source, whose form is SPEC-042's); SPEC-023 §Operational §12, SPEC-024 Amendments 2026-11-14, point 5, 2026-11-19, point 11, and 2026-12-05 (SPEC-029), and SPEC-029's own count (the release's assets, and the tests that count them); SPEC-024's `--service` and codes (17, and what 9 and 11 mean here), and SPEC-025 §Operational §10 with SPEC-024 Amendment 2026-11-30 (the custody of a renewal on Linux); SPEC-029 §Data contracts §1 (the notices of the `.deb`); SPEC-036 Amendment 2026-12-25 §1 (`host_state` on Linux).
- **No ADR changes** beyond what ADR-0025 brought. Neither do SPEC-042 nor SPEC-037, by which an agent that has no channel sends no state of one.
- **With part A:** `docs/engineering/agent-operations.md` (the local build for Linux). **With part C:** `docs/operations/linux-agent.md`, new, with the notices to people first (ADR-0025 Open question 2); `docs/operations/README.md`, `install.md` (a link to it: it is the guide of Linux that ADR-0025 names), `upgrade.md`, `agent-identity.md` and `data-protection.md`; `docs/security/data-inventory.md` and `security-overview.md`; `agent/crates/cg-agent-linux/README.md`; `deploy/README.md`; the roadmap.

## Amendment 2027-01-01: what the code found

Part A, and the half of part B that reads lines, were written before this amendment; that half was tried again on the lines captured for Context 3 and for ADR-0025. Where the two texts differ, this one holds. Items 1 to 7 are the reader's, and 8 to 10 part A's.

1. **One more form, S9:** `error: PAM: User account has expired for <n> from <a>`, `<n>` without `illegal user`. It is a *try*, `not_allowed`, by `keyboard-interactive/pam`, and a *Failed* right after it is the same try, as after S3. Both systems wrote it for the right password of an expired account given by questions, and then `fatal: monitor_read: unpermitted request 104`, with no other line that is a form: somebody had the password of a closed account and nothing said so. OpenSSH writes that line with whatever reason PAM gives; with any but this one and S3's it is counted as not read.
2. **Two lines that an SSH session leaves at its end fail §Data contracts §4,** since OpenSSH writes them once it is no longer root: `Received disconnect from …` and `Disconnected from user …`, of another user than root, with the path of one of its programs or, when the journal has none, one of its names (of the 480 captured, 200 had no path). They are still counted (ADR-0025 §2), in a count of their own. That count makes no line of the log by itself, and the log gives it beside the others: otherwise the first count of §Operational §9 would grow with every session of a server in use, and mean nothing. A user can write such lines too, and they give no event.
3. **§Operational §9 has a third cause.** A user who loads a library into sudo makes it write its own accepted line, with sudo's true path and that user's number, and no session of PAM's. So any user can set off that line of the log, which then says three causes. That line gives no event, since an accepted use is read from PAM's. Such a user can write PAM's text too, and then the use is told: it speaks of that user alone, and ADR-0025 says so (§Consequences, *Negative*).
4. **OpenSSH gives the journal 500 bytes of a line and cuts the rest** (its source, read for 9.6 and 10.2). So whoever chooses a long enough text of a line can choose how it ends, and "a refusal takes the last address of the line" (§Data contracts §5) is not enough. **ADR-0025 §2 said that a refusal is read from its end, and its Amendment 2027-01-01 corrects it.** None of these rules tells a false address. What they leave out is counted, or its connection has told another try:
   - **The address is the one after the last ` from ` only where the name is anybody's to write:** S4, and S2 by `password` or `keyboard-interactive`. In S3, S5, S9 and the S7 of an account that exists the name has no ` from ` in it, so the address is the one after the first.
   - *S2 by any other method* ends with a text of the key's or, with `hostbased`, of the client's. OpenSSH writes it at `VERBOSE`, and by default once a connection has spent half of its tries, or for an account that does not exist. Its address is the one after the first ` from ` too, and with anything more behind the line makes no form.
   - *S7 with `invalid user`* gives nothing and is not counted: S4 tells that connection or, for an account that the configuration keeps out, S5.
   - *In S2, S3, S4, S7 and S9* a name of more than 400 bytes makes no form. OpenSSH writes at most a hundred bytes of a name, each as four at most, or as five in S7, which is escaped twice.
5. **Three bounds that were not said.** At most 1,024 refusals of sudo wait for the rest of their line, and the oldest is told to make room; one that is told before its two seconds, for that or at a stop, has its target as not known, but for an `unknown user`, whose target stays withheld. A connection is over 130 seconds after its last line, when what it holds has been told, and a line that comes later with its number of process begins another.
6. **What arrived is read before what is due is told,** so that an agent that was held up does not tell a target that the next line takes away.
7. **linux_ac_007, "a line cut at each of its bytes",** is the journal's line. A text cut in the middle can still be whole, as S3's can, which ends with its address.
8. **§Operational §10, point 2:** the change touches `cges/mod.rs` too, which names what `cges/emit.rs` adds, for Linux alone, and a comment of `envelope.rs`, which said that `host_state` is Windows' alone.
9. **The console's run is a debug build's alone.** §Operational §1 keeps it for development, and a release executable would have shipped it: with no anchor it speaks plain HTTP, it takes a token from a file, it lets root run it, and it restricts the key's file after writing it. On Linux, a release's `cg-agent` takes `--service`, `--enroll`, `--version` and `--help`; with none of them, or with any other option, it reads nothing, says so in one line and ends with 2. In a debug build the console keeps the `command_state` that it has today (§Operational §6 is the service's), since the tests of the response channel run there.
10. **linux_ac_003, "write nothing":** a refused `--enroll` can leave its lock, an empty file in the agent's folder, which check 3 makes before the token is read.

**Limits, which change nothing here.** *Disconnecting authenticating user …* alone, which a change of the user's name in the middle of a connection writes, tells nothing. With `UseDNS yes` S3, S5 and S9 may have a name in the address's place, and are then counted as not read. An account whose name is not ASCII is written by OpenSSH in another form, so the list does not have it. The three are read in its source and were not tried. Should the journal drop the later part of a refusal of sudo, its first part alone may say a false target: it is a refused use of the user who wrote it.

## Amendment 2027-01-02: the journal, followed

What the whole of part B found, on systems of 24.04 and 26.04 with systemd. Where the two texts differ, this one holds.

1. **Check 5 asks two questions, and the `journalctl` that follows starts after the answer of the second.** The first is the one it had: a line of root's, which shows that the journal can be read. The second is the journal's last line, whoever's it is (`--lines=1` and no match), of which only the cursor is taken. The 10 seconds are for both, and no line in either is a 9. The first `journalctl` that follows has `--after-cursor` with that cursor, where §Data contracts §3 has `--lines=0`. With that one, what was written between check 5 and the moment when `journalctl` was in its place was told by nobody, though systemd had already heard that the service was ready. So every `journalctl` that follows starts in the same way, §Operational §3's restart is no case apart, and "check 5's" there is the cursor of the second question. Nothing written before that question is told (ADR-0025 §2). Root's line would not do in its place: it can be older than the start, and a use of sudo later than it would be told though the agent was stopped then, or told twice. **It needs systemd 255.4,** which 24.04 has, where §Operational §8 says 255: that one passes over the first line that it would give after a cursor, even when the cursor's line is none of those asked for (its source, `journalctl.c`, read for 255 and 255.4).
2. **When a `journalctl` ends, each refusal of sudo that waits loses its target:** when it is told, at its two seconds, the target is not known, but for an `unknown user`, whose target stays withheld, as in Amendment 2027-01-01's item 5. The next `journalctl` may not be there in time to give the rest of its line, and the first part alone can say a false target. So before the agent tells a refusal that is due it looks whether its `journalctl` has ended, as it looks for what has arrived (the same amendment's item 6). At a stop each that waits loses it too. **So does one that is due when half a pipe or more had arrived at once, or a line not yet whole:** the agent was held up, `journalctl` may be behind, and the rest of the refusal with it.
3. **When the fifth end within five minutes is what stops the agent, it ends with a code of its own, 18, and systemd does not start it again:** `RestartPreventExitStatus` (§Operational §7) gains 18. §Operational §3 had 17 and a start a minute later. Each start sends a heartbeat, so an agent that can never read the journal would have been back every minute, and its silence would never have come to the 5 minutes of an alert: a server that nobody watches, with nobody told. To come back more slowly would raise an alert each time. So it is one more of what a person has to put right: its goodbye says `stop`, the alert comes 5 minutes later, and `systemctl start` starts it. It is 18 even if the goodbye gets no answer in time; §Operational §5's 12 is for a stop that a signal began. A fault of the agent's own in what reads the journal is none of these: it ends with 1 and a line of its own, and systemd starts it again. **17 is check 5's alone,** when the journal has not answered in 10 seconds: nothing has been sent then, and systemd tries again each minute.
4. **Two things that no text said.** An address of IPv4 that OpenSSH writes as one of IPv6 is told as IPv4's, and the zone of one of IPv6 is taken off. A list of accounts with nobody in it is one that cannot be read (§Data contracts §6), since somebody may be writing it.
5. **`--enroll` beside an agent that runs ends with 10,** and not with §Operational §2's 5, since the lock is taken before the identity is looked at. Nothing is sent in either case.
6. **What follows from these.** linux_ac_010 has 18 for the fifth end, and the second question's cursor where it says check 5's; linux_ac_011 sees a line written just after a start arrive. §Effect on other documents has 18 among the codes.

## Amendment 2027-01-02 (second): the package, and what it costs

What the package found, on systems of 24.04 and 26.04 with systemd. Where the texts differ, this one holds.

1. **An installation also makes `/etc/cyberguard`,** root's, `0755`, with nothing in it: the second command of §Operational §2 puts the operator's two files there. The account has no folder of its own (its home is `/`), so that no other program leaves in the agent's a file that check 3 would refuse.
2. **An upgrade whose agent does not start again is an upgrade all the same.** `apt` shows systemd's line that the start failed, the package stays installed, and the journal says why, as at any start. Otherwise a fault in the configuration would leave the server's packages half configured.
3. **A version from a commit has the commit's date to the second,** in UTC, and its whole SHA: `0.0.0~20270102093011.<40 digits>`. With the day alone, two commits of one day would be ordered by their SHA.
4. **The † values.** `MemoryMax=256M`; `CPUQuota=20%` and `TasksMax=64` stay. The highest peak was 69.3 MiB, on 24.04: some 12 with the queue full, and the rest is the message of 60 MB, which `journalctl` holds whole though it writes `null` for it. The longest message that 24.04's journal keeps by default is just under 128 MiB, and with it `journalctl` alone took 121: with a ceiling of 128 any local user could have ended the agent. 26.04's journal refuses the message, and the peak there was 12.3 MiB. At rest both took some 0.3 seconds of processor in five minutes, and 10,000 lines were told in 9.
5. **What the toolchain puts in the executable** (§Operational §10, point 6) is Rust's own library, musl, LLVM's libunwind, and GCC's `crtbegin` and `crtend`, which are under GPL-3.0-or-later with GCC's runtime exception. The texts of musl and libunwind are in the repository for the version that the toolchain has, and a toolchain with another fails the build until its text is read.
6. **The weekly run is of the whole of `package-ci`,** since the gate of its Windows shards fails when they do not run (SPEC-024 Amendment 2026-12-05).
7. **The machine that is turned off** (Harness) is a container of `systemd-nspawn` that starts from the files of the system where the tests run, on a runner as on the development computer. The development computer's own container has a mark, `/etc/cyberguard-test-machine`, without which the tests act in none.
8. **The release's two assets** are `cyberguard-agent_X.Y.Z_amd64.deb` and `cyberguard-agent-X.Y.Z-amd64-third-party-notices.txt`, which is the package's `copyright`, byte for byte.
9. **The page's words** (SPEC-037 §Operational §10, by scope). An agent that enrolled as `linux` and has no channel reads *The agent of a Linux server takes no orders.*, in the list, on its page, in the form and in the answer, where the words of an old agent of Windows would send the reader to upgrade it.

## References

- [ADR-0025](../adr/0025-linux-agent.md), and the documents named above in [the ADR catalog](../adr/README.md) and [the SPEC catalog](README.md).
- [journalctl](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html), [the journal's JSON](https://systemd.io/JOURNAL_EXPORT_FORMATS/) and [systemd.exec](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html). [GitHub's runners](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) and [their images](https://github.com/actions/runner-images).
- [Threat model](../security/threat-model.md). [Roadmap](../product/roadmap.md), *On servers of his own*.
