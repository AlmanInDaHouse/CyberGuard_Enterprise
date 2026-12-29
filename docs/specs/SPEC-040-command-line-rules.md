# SPEC-040: Detection over the command line: the evaluator's line field and twenty-three rules (roadmap §B3)

- **ID:** SPEC-040
- **Title:** Detection over the command line: the evaluator's line field and twenty-three rules
- **Status:** Accepted
- **Depends on:**
  - Manuel's decisions of 2026-12-29, in chat: the rules over the command line go before the evaluation of
    the AI's triage, and the ten threats they cover (roadmap Part (b) §9; *Decision record* 1).
  - SPEC-021 (§Data contracts §1, what the agent hides, and §6, the read-model's five fields), with the amendment
    that closes debt #209, which lands before this SPEC's code.
  - SPEC-015, SPEC-016 and SPEC-030 (the evaluator, the loader's contract, the authoring constraints, the
    fixtures and the scenarios), which this SPEC widens **by scope**; SPEC-018; SPEC-031; SPEC-035.
  - ADR-0005 §Harness obligation; ADR-0020 §2 (the markers) and §4 (no alert, incident or other row of detection holds a line; the AI's
    own schema may hold pieces of one, ADR-0020's Amendment 2026-12-26).
- **Authors:** Claude Code (drafts), Manuel (owner; chose the threats)

## Context

1. **The line arrives and no rule reads it.** A normalized Launch carries `commandLine`, null when it is
   empty or not known, and three markers (`services/ingest/src/detect/types.ts`). The loader refuses
   `CommandLine` and `User` (`refuseField`, `services/ingest/src/detect/engine.ts`).
2. **A line is text its author chooses.** Windows' programs accept one command written in many ways: other
   capitals, quotes and carets inside a word, several blanks, `/` or a long dash for `-`. A rule that looks
   for the text as typed is passed by with one more blank.
3. **A line can be incomplete in three ways** (ADR-0020 §2). A value was *hidden*; its end was *cut* at 1024
   UTF-16 units; or it is *not known*, and then the field is empty with `kernelRecordUnavailable` true.
4. **The lab's hours hold no line.** The export of ordinary use that is left, of 2026-12-20, has 2,090
   process events, none with a command line, since the agent of that day did not capture them. Of the lab of
   2026-12-26, whose agent did, counts alone were kept. §Operational §4 says
   what stands in their place.

## Scope

### In scope

1. The field `CommandLine` in `process_creation` rules, how it is read (§Data contracts §1), its two
   modifiers (§2), and what a hidden, cut or unknown line does to a rule (§3).
2. Twenty-three rules, C1 to C23, over the ten threats (§4), written by us and not copied from Sigma's.
3. Their fixtures, a file of ordinary lines that no rule may match, two scenarios each (§5), and a harmless
   trigger in the lab's simulator for each rule that can have one (§6).

### Out of scope

- **Rules over the user.** `User` stays refused. Manuel's scope of 2026-12-29 names the command line, and no
  threat of the ten needs the SID. That half of roadmap §B3 stays open there, and is not dropped. **Reopen:** a
  rule that needs to tell SYSTEM from a person.
- **Regular expressions.** A hostile line could make one run for seconds. **Reopen:** a rule §2 cannot write.
- Correlations over class 1007 (SPEC-034 §Data contracts §2); decoding base64; a suppression by the line's
  text (*Open questions* 2); who sees a line, which is SPEC-041's.

## Data contracts

### §1 How a rule reads the line

`CommandLine` joins `process_creation`'s fields with a type of its own, `line`. A rule's value is compared with
the **folded line**, made once for each event, in this order:

1. The characters `"`, `'`, `` ` `` and `^` are removed, and so are the seven curly quotes SPEC-021 names (U+2018
   to U+201B, U+201C to U+201E).
2. Every run of blank characters (Unicode's `White_Space`, and the controls U+0000 to U+001F) becomes one space.
3. The en dash, the em dash and the horizontal bar, which PowerShell takes for `-`, become `-`.
4. One space is put before the text and one after it.
5. A `/` that follows a space becomes `-`: `/add` reads `-add` after that space. A `/` anywhere else stays, as in `https://`.
6. The text is lowercased, as a rule's values are.

So `-add` with a space at each side is a whole word, and it is found in `net user bob x /ADD`, in `net  user bob x "/add"` and in
`n^et user bob x /a^dd`. So too, `cmd /c` reads `cmd -c`, and a rule writes it so. A line of which nothing but
blanks is left is absent. The folded line lives while the event is evaluated and goes nowhere else.

A value of `CommandLine` that could never be found, or not as written, is **refused at load**: one that holds a
character step 1 removes, a blank other than a single space, two spaces in a row, one of step 3's dashes, or a
`/` after a space or at its start. The loader's other rules on a string value stand (no wildcard, not empty, no
`\\`). A value has at least two characters that are not spaces, and one with only two has a space at each end, as
` -e ` has. The name of another computer starts with two
backslashes, and a value that ends in one tells it: `sc`, a space and one backslash.

### §2 The modifiers

| Written as | Matches |
|---|---|
| `CommandLine\|contains` | one of the values is in the folded line |
| `CommandLine\|contains\|all` | every one of the values is, in any order; at least two of them |

Every other key with `all`, or with more than one modifier, is refused as today, `CommandLine|all` among them.
Exact match, `startswith`, `endswith` and `exists` are refused on `CommandLine`: the start of a line is its
program, which `Image` tells better, and that a line exists or not says nothing of what was run.
A block may hold the field once for each modifier, both to be met.

### §3 A line hidden, cut or not known

| The line | What a rule does |
|---|---|
| **Hidden:** the agent put `<redacted>` in place of a secret | It is read as it arrived. The program, the switches and every other command stay, so a rule sees them; of a program that takes a secret by its place some other words can go too, and so can what follows the header of a private key (SPEC-021 §Data contracts §1, R4 and R3). A rule's value may not hold `redacted`, which somebody can type |
| **Cut** at 1024 units | What arrived is read. A match in it stands, and so does a `not` over what does not appear in it: a doubt raises the alert. What lies past the cut reaches nobody and matches nothing |
| **Not known,** or empty | `CommandLine` is absent and each of its matchers is false. **No rule that reads the line fires on such an event,** whatever else it tests. The rules over `Image` and `ParentImage` see it as before |

The loader makes sure of the last row, beside the check of SPEC-030 §5. For a rule with a `CommandLine` matcher,
with every block that holds one false, the condition must be false for every assignment of the other blocks, of
which there may be eight. A rule that would fire without having read a line is refused, naming the condition.

The markers are no fields of a rule. The view of SPEC-041 shows them beside the line.

### §4 The rules

Amends SPEC-035 §Data contracts §1 by scope: 46 rules, numbered from 0, and these twenty-three, **69**. All are
`process_creation`.

| # | `id` (`rule.`…) | Threat | `level` → `severity_id` | Score | Tactics | Techniques | Scenarios |
|---|---|---|---|---|---|---|---|
| 46 (C1) | `pasted_command_from_explorer` | 1 | high → 4 | 0.8 | execution | T1204.004, T1059.001 | SC092, SC093 |
| 47 (C2) | `powershell_encoded_command` | 2 | medium → 3 | 0.6 | defense-evasion, execution | T1027.010, T1059.001 | SC094, SC095 |
| 48 (C3) | `powershell_hidden_window` | 2 | medium → 3 | 0.5 | defense-evasion, execution | T1564.003, T1059.001 | SC096, SC097 |
| 49 (C4) | `powershell_downloads_and_runs` | 2, 3 | high → 4 | 0.75 | execution, command-and-control | T1059.001, T1105 | SC098, SC099 |
| 50 (C5) | `powershell_runs_decoded_text` | 2 | high → 4 | 0.7 | defense-evasion, execution | T1140, T1620 | SC100, SC101 |
| 51 (C6) | `windows_tool_downloads_file` | 3 | medium → 3 | 0.6 | command-and-control | T1105, T1197 | SC102, SC103 |
| 52 (C7) | `signed_tool_runs_remote_content` | 3 | high → 4 | 0.75 | defense-evasion, execution | T1218.005, T1218.007, T1218.010, T1218.011 | SC104, SC105 |
| 53 (C8) | `recovery_deleted_or_disabled` | 4 | high → 4 | 0.85 | impact | T1490 | SC106, SC107 |
| 54 (C9) | `antivirus_turned_off` | 5 | high → 4 | 0.75 | defense-evasion | T1562.001 | SC108, SC109 |
| 55 (C10) | `antivirus_exclusion_added` | 5 | medium → 3 | 0.55 | defense-evasion | T1562.001 | SC110, SC111 |
| 56 (C11) | `firewall_turned_off` | 5 | high → 4 | 0.7 | defense-evasion | T1562.004 | SC112, SC113 |
| 57 (C12) | `event_logs_cleared_or_disabled` | 5 | high → 4 | 0.75 | defense-evasion | T1070.001, T1562.002 | SC114, SC115 |
| 58 (C13) | `credential_memory_dump_command` | 6 | high → 4 | 0.9 | credential-access | T1003.001 | SC116, SC117 |
| 59 (C14) | `credential_store_copied` | 6 | high → 4 | 0.85 | credential-access | T1003.002, T1003.003 | SC118, SC119 |
| 60 (C15) | `scheduled_task_runs_script` | 7 | medium → 3 | 0.6 | persistence, execution | T1053.005 | SC120, SC121 |
| 61 (C16) | `service_runs_shell_or_user_file` | 7 | medium → 3 | 0.65 | persistence, privilege-escalation | T1543.003 | SC122, SC123 |
| 62 (C17) | `autostart_registry_value_set` | 7 | medium → 3 | 0.55 | persistence | T1547.001, T1547.004, T1546.012 | SC124, SC125 |
| 63 (C18) | `account_created_from_command_line` | 8 | medium → 3 | 0.55 | persistence | T1136.001, T1136.002 | SC126, SC127 |
| 64 (C19) | `account_added_to_administrators` | 8 | medium → 3 | 0.65 | persistence, privilege-escalation | T1098.007 | SC128, SC129 |
| 65 (C20) | `command_run_on_another_computer` | 9 | medium → 3 | 0.6 | lateral-movement, execution | T1021.002, T1021.006, T1047, T1569.002 | SC130, SC131 |
| 66 (C21) | `admin_share_used` | 9 | medium → 3 | 0.5 | lateral-movement | T1021.002 | SC132, SC133 |
| 67 (C22) | `data_sent_from_command_line` | 10 | medium → 3 | 0.55 | exfiltration | T1048, T1567.002 | SC134, SC135 |
| 68 (C23) | `tunnel_opened_from_command_line` | 10 | medium → 3 | 0.6 | command-and-control | T1572, T1090.001 | SC136, SC137 |

The threats are Manuel's ten, in his order: (1) commands a deception has the user paste; (2) hidden or encoded
PowerShell; (3) downloads with Windows' own tools; (4) backups deleted; (5) antivirus, firewall or logs turned off;
(6) theft of the system's passwords; (7) persistence by tasks, services or start-up; (8) users or administrators
created; (9) movement to other computers; (10) data taken out, or tunnels.

What each matches, and what ordinary use raises it:

| Rule | Matches | Left out, or an expected false alarm |
|---|---|---|
| C1 | File Explorer (`explorer.exe`, the Run dialog's parent) starting a shell, a terminal, a script host, `mshta`, `msiexec`, `curl`, `certutil`, `bitsadmin`, `rundll32` or `regsvr32`, whose line brings an address of the internet or runs text (`iex`, an encoded command, a decoded one). For `cmd`, an address counts beside a tool that fetches or runs | Opening a console or a script file with a double click brings neither. A shortcut an administrator made to run a remote script raises it |
| C2 | PowerShell started with the switch for an encoded command, in any of the short forms it accepts; or any program, with that switch and base64 of UTF-16 text | Management agents (Intune, SCCM, Ansible, some backup products) start PowerShell so: `medium`, and a suppression by the parent's image. A script run with `-File` that has a switch `-e` or `-ec` of its own raises it: to leave `-File` out would let anybody silence the rule with that word |
| C3 | PowerShell with a hidden window, `conhost --headless` among the ways, and in the same line no policy or no profile (`bypass`, `unrestricted`, `-nop`) | Vendors' updaters and logon scripts hide their window: the second condition leaves most out. Windows' own task that removes an unused SMB 1 meets both, and raises it once where SMB 1 is installed |
| C4 | PowerShell whose line both downloads (`downloadstring`, `invoke-webrequest`, `iwr`, `curl` and the like) and runs what came (`iex`, `invoke-expression`, `start-process`, a scriptblock) | Install one-liners of developer tools (Chocolatey, Scoop) do exactly that: named in the file |
| C5 | PowerShell that decodes base64, expands compressed text or loads an assembly from bytes, and runs it | Rare outside management agents |
| C6 | `certutil`, `bitsadmin`, `curl`, `desktopimgdownldr` and similar tools of Windows, or PowerShell's BITS, fetching a file from an address into a program, a script or an archive | A script that downloads an installer with `curl`; `certutil` that checks a certificate or a revocation list is left out |
| C7 | `mshta` given an address; `mshta` or `rundll32` given `javascript:`, `vbscript:` or, for `mshta`, `about:` text; `regsvr32` given a scriptlet from an address or a share; `rundll32` given a DLL of another computer, or an address with a function that installs or runs; `msiexec` whose package, patch or transform is an address | `rundll32` with an address and no such function is left out: Windows opens links and WebDAV folders so all day. A deployment that gives `msiexec` a vendor's address, or a ClickOnce program of the intranet, raises it |
| C8 | Shadow copies, the backup catalogue or every backup version deleted, shadow storage shrunk to one of the small sizes in use, System Restore turned off for a drive, or the repair at start-up turned off, by any tool | A technician who frees space, or a backup script that deletes the copy it made. Listing, creating or enlarging, and deleting old versions while some are kept, are left out |
| C9 | One of Microsoft Defender's protections turned off, tamper protection among them, its default action for a threat set to allow, its definitions removed, its service, driver or process stopped, deleted or disabled, its policy value written, or its Windows feature removed | Installing another antivirus does it through Windows and not by a line, but a server's guide may remove the feature by one |
| C10 | A folder, a process, an extension or an address excluded from Defender or from its attack surface rules, or a threat allowed by its number | Installers of databases, games and developer tools add their folder |
| C11 | Windows' firewall turned off for a profile, or its default for what comes in set to allow; its service, its driver or the filtering engine stopped, deleted or disabled | An administrator who tests a connection. One rule added is left out |
| C12 | An event log cleared, disabled or shrunk; the log's service or trace sessions stopped or disabled; the audit policy cleared, or the successes of a category turned off; the change journal deleted | A maintenance script. Reading or exporting a log is left out |
| C13 | The memory of `lsass` written to a file by a dump tool that names it, the dump of any process by its number with `comsvcs`, RdrLeakDiag or a dump function of PowerShell, Windows' crash dumps turned on for `lsass`, or the words of the known credential tools whatever the program's name | Microsoft's support may ask for such a dump |
| C14 | The hives `SAM`, `SECURITY` or `SYSTEM` saved, or `ntds.dit` copied, exported or taken from a shadow copy | A domain controller's backup by `ntdsutil` |
| C15 | A task created or changed that runs a shell, a script host or a program in a folder the user can write; a job of PowerShell registered so; a task's action given as `/tr:`, which the agent hides whole | Updaters' tasks name a program under Program Files |
| C16 | A service created or changed, by `sc`, PowerShell, `wmic`, `nssm` or its registry values, to run a shell or a program in a folder the user can write; a service's failure command | The same |
| C17 | A value written in the Run keys, in Winlogon's `Shell`, `Userinit` or `Taskman`, a debugger or an exit monitor for a program, by a line | Installers write the Run key through the system and not by a line; some deployment scripts use `reg add` |
| C18 | A local or domain account created by `net`, `net1`, `dsadd` or PowerShell, ADSI included | An administrator or a deployment. Its password travels hidden |
| C19 | An account added to the administrators' group, by its name in English, Spanish, French, German, Italian or Portuguese or by its SID, or to Domain or Enterprise Admins | The same. Hyper-V's administrators' group matches too in three of those languages |
| C20 | A process, a service or a task started on another computer: `wmic` with a node, `psexec` with a name, `winrs`, `winrm invoke`, PowerShell remoting with a computer's name, `schtasks` or `sc` with one | Administrators' own work: `medium` |
| C21 | A disk's or Windows' administrative share of a computer named in a line that connects, copies or runs | The same; the share `IPC$` alone is left out |
| C22 | A file sent to an address, a cloud store or a server by `curl`, `wget`, `rclone`, `bitsadmin`, `certreq`, `tftp`, `scp`, a PuTTY or WinSCP tool, or PowerShell | A backup script that uploads; a developer's `curl` that posts a file to a program of the same computer |
| C23 | A port sent on or a tunnel opened: `ssh` or `plink` with a forward, `netsh interface portproxy add`, `socat`, and the tunnel tools' own words whatever the program's name | Developers who forward a port; an editor that works on another computer over `ssh`, at each connection: a suppression by the parent's image |

The words each rule looks for are in its file, and the file's `description` says what passes it by. **Constraints,**
with SPEC-030 §7's:

- A rule tests the words that **do the act,** not a tool's name alone, and names `Image` only where the words would
  mean something else in another program. A renamed program then does not pass by.
- **An exclusion does not read the line,** since whoever writes the line can write the exclusion into it. The one
  exception: words that, wherever they stand, make the command another one that does not do the act. The file
  then says why.
- Text in a line of `cmd /c` or `powershell -c` gives its alert and so does the program it starts, when both lines
  hold the words: two alerts of one rule in one incident when the two programs have two names, and one when they have the same. C15 and C16 leave a shell's own line out, since a line of `cmd` names `cmd.exe` itself and every wrapped installer would
  raise them: the program it starts has a line of its own. PowerShell's stays where the act is a command of PowerShell itself, which
  starts no program.
- `high` is for an act whose ordinary use is rare and is told in the table; an act that administrators do in their
  ordinary work is `medium`. No rule is `critical`.

### §5 Fixtures, ordinary lines and scenarios

- **A `process_creation` case may hold `CommandLine`,** a string or null; null, or its absence, is a line not known.
  The fixture of a rule that reads the line has at least three positive and four negative cases. Among the positive,
  one written with the tricks of §1 (blanks, quotes or carets, another dash or slash). Among the negative: one with
  `CommandLine: null`; one near miss that differs from a positive in one key; and one ordinary use of the same tool.
  And one positive case
  holds `<redacted>`, as the agent's own hiding writes the line.
- **`rules/tests/ordinary-command-lines.json`** holds at least 150 lines of ordinary programs, each with its image,
  its parent and where such a line comes from: Windows and its updates, Office, browsers and their updaters,
  printing, antivirus and backup products, remote support, developer tools, management agents and an
  administrator's console. They are written by us from the products' public documentation. No line, name or
  address comes from the lab or from a real computer. A test runs the 69 rules over them. A line that a rule matches
  as §4's last column expects is marked with that rule's id, and a rule may have three such at most.
- **Scenarios.** `process_command_line` may stand in a scenario's process event. Each rule has a positive scenario
  that raises it alone among the 69 and its nearest benign case, which raises nothing.
- Addresses are private or of the documentation ranges, domains are `example` ones, and accounts and computers have
  made-up names.

### §6 The simulator

`harness/lab/detection-sim/` gains one trigger for each of the rules that can have one. **Nothing the line names is
done.** A trigger is one of these:

- a copy of `hostname.exe` under the name the rule asks for, with the line as its arguments: it prints an error or a
  name and ends, whatever the line says;
- where that name outside Windows' folders is `rule.system_binary_masquerading`'s (`powershell.exe`, `mshta.exe`
  and others), Windows' own program, told to do nothing before it reads the rest: PowerShell with a text that begins
  with `exit 0;` or is only that, or `cmd /d /c rem` with the words after it;
- with a parent, as the chains of today, whose parent is a copy of `cmd.exe`: the line then holds none of the
  characters `cmd` acts on (`&`, `|`, `<`, `>`, `^`, `%`).

The lines stand in a data file beside the script, `lines.json`, and not in the script, and the simulator's README names it among what is copied to the endpoint. A trigger that raises an older rule too, by its image or its parent, names that rule in the table. A rule that no
harmless trigger can raise is recorded with its reason, as today. The AI's evaluation (SPEC-039 §Operational §13) can
take its cases from the same file.

## Operational

1. **The cycle, the alert and the suppressions do not change.** The alert's subject is the process's name; its
   matched attributes are those of today (SPEC-031 §Data contracts §3). The line enters no `dedup_key`, alert,
   incident, notification, playbook record or log (SPEC-021 §Data contracts §6), and a rule's refusal at load
   quotes the rule's value and never a line.
2. **Cost.** The line is folded once for each Launch, when a loaded rule reads it, in time linear in its length. The
   69 rules over a batch of 1000 Launches whose lines have the 4096 units the server accepts take less than one second
   on the development host. A batch made only of the slowest kind of line may take longer on a loaded machine, and the test
   bounds it at five.
3. **The release.** From these rules on, something reads the command line. The condition of
   [the release-protection rule](../security/release-protection.md) is about two fields, and nothing but the triage, off
   today, reads the user's SID. So it is met for the line and stays open for the SID: *Open questions* 5. The data-protection document says
   what the line is used for.
4. **False alarms.** §5's ordinary lines are the check in CI. The hours of the lab have no lines (*Context* 4), so how
   often each rule raises an alert in real use is **not measured** when this SPEC lands. The next measurement on a real computer (`services/ingest/bench/measure/measure-alerts.test.ts`, with the consent of whoever
   uses it), its counts alone, goes to the validation plan, and a level or a word that it shows wrong is an amendment.
5. **Landing and gates.** The local gate of `ts-ci`'s `services/ingest` and `services/ai`, the simulator's own test,
   which no workflow runs (`node --test harness/lab/detection-sim/verify.test.mjs`), and the elevated gate
   (compensating control 4), whose `detect_ac_001` runs the 69 rules over a real capture.

## Security considerations

- **What passes by,** and each rule's file says so for its own: a command typed at a prompt that is open already, which
  starts no process; a command built from variables or from pieces (`$a+$b`, `%comspec:~0,3%`); a script's text in a
  file; what lies past 1024 units; a program whose creator rewrites its arguments (argument spoofing); an alias or an
  API that needs no such line.
- **What is hidden can still be used to hide:** a payload written as a secret's value, or as a word of a program that
  takes a secret by its place, reads `<redacted>`. The words that
  introduce it stay, and debt #209's three forms, which hid a second command, are closed by SPEC-021's amendment before
  this SPEC's code lands.
- A line is data. The evaluator looks for text in it and runs, decodes and opens nothing.
- **A viewer** sees which rule fired, and its title tells the kind of command. The line is SPEC-041's.

## Acceptance criteria

Under `services/ingest/test/` in `ts-ci`, but the last two.

- **cmdrule_ac_001 (folding).** Each step of §1 and their order, with a line that needs all of them; blanks at both
  ends; a `/` inside an address stays; an empty line, one of blanks and one of quotes alone read as absent.
- **cmdrule_ac_002 (modifiers).** `contains` is the OR of its values and `contains|all` their AND, in any order; both
  in one block are both met; matching ignores case.
- **cmdrule_ac_003 (refusals at load).** Each value and each modifier that §1, §2 and §3 refuse, one value under `all`,
  `all` on another field, `User`, and more than eight other blocks: each names the construct.
- **cmdrule_ac_004 (hidden, cut, not known).** The table of §3, on events: a hidden secret beside the words; a match
  before the cut, words that would stand after it, and a `not` over a cut line; and a Launch with no line, on which no
  rule of the 23 fires, for each of them in turn with the image and the parent of its own positive case.
- **cmdrule_ac_005 (the loader's check).** A condition that can be true with every line block false is refused: an `or`
  with a block over `Image`, and a `not` over a line block.
- **cmdrule_ac_006 (nothing leaves the cycle).** With an alert of a line rule stored, neither the line nor a piece of
  it, a marked word, is in any table of Postgres that ingest writes nor in any log line, a failed cycle's included. The
  triage, off here, has its own schema and rules (ADR-0024 §6).
- **cmdrule_ac_007 (the rule set).** The 69 rules load with §4's values. The rules of before raise the same alerts on
  the scenarios of before.
- **cmdrule_ac_008 (fixtures).** §5's minimums, read by the test, and every case as it says.
- **cmdrule_ac_009 (ordinary lines).** §5's file: its minimum, its sources, no line matched but the marked ones.
- **cmdrule_ac_010 (scenarios).** One positive and one benign for each rule, run against the 69 through ClickHouse and
  Postgres.
- **cmdrule_ac_011 (cost).** §Operational §2's figure, on lines written to be slow among them.
- **cmdrule_ac_012 (the simulator; run locally).** `verify.test.mjs`: each of the 23 has a trigger or a reason; the
  trigger's image, parent and line match its rule and no other of the 69 but those its entry names; every new trigger
  is of one of §6's three forms, its characters among them; no line stands in the script.
- **cmdrule_ac_013 (elevated).** In `detect_ac_001`'s run, a process started with a harmless line that holds the words
  of one rule raises that rule's alert, once, from the agent's own capture.

## Risks

| Risk | Mitigation |
|---|---|
| False alarms in a real fleet are not measured | `medium` where an administrator does the act; ordinary lines in CI; suppressions by image and by parent; §Operational §4 |
| Management agents start PowerShell with encoded commands all day | C2 is `medium`; one suppression by the parent's image removes each agent |
| A rule reads words that a later version of the agent hides | The fixture of a rule over a program that takes a secret holds a line with `<redacted>`; an amendment of SPEC-021's list reads them |
| The antivirus reacts to the simulator's lines, or to the files that hold them | Nothing the line names is done; the simulator records what Defender did (E14) and never changes it; a file it reacts to is changed, and never excluded |

## Open questions

1. **Levels and scores** are estimates. The first measurement on real use, an hour on 2026-12-29 with no alert
   (`docs/product/validation-plan.md`, *Results of 2026-12-29*), changes none of them. **Reopen:** one over an
   administrator's work, or a pilot.
2. **A suppression by the line's text.** It would keep pieces of a line in Postgres past their 365 days (ADR-0020 §4).
   Until then a false alarm is suppressed by image, parent, computer or rule. **Reopen:** a rule whose false alarm no
   other condition tells apart.
3. **How many lines a computer sends not known or cut.** The counts are the agent's log's today. **Reopen:** the first
   deployment where they are more than one in a hundred.
4. **What the agent hides after `/tr:` and `/s:` of `schtasks`.** By SPEC-021's R4 the action of a task, or the name of a computer,
   joined to its switch by `:` is hidden whole. C15 and C20 fire by the switch, but nobody reads the action. The list is Manuel's
   to change. **Reopen:** his yes to that amendment of SPEC-021.
5. **The SID that nothing reads.** Before the first release that captures it, Manuel decides: the triage, passed, reads it;
   a rule or a page gives it a use; or the agent does not send it. **Reopen:** the release's plan.

## Decision record

1. **The threats** are Manuel's, 2026-12-29: "órdenes que un engaño hace pegar al usuario; PowerShell oculto o
   codificado; descargas con herramientas de Windows; borrado de copias de seguridad; apagar el antivirus, el
   cortafuegos o los registros; robo de contraseñas del sistema; persistencia por tareas, servicios o arranque; crear
   usuarios o administradores; movimiento a otros equipos; y sacar datos o abrir túneles". So is the order, before the
   AI's evaluation, "porque una regla nueva obliga a repetir el examen". The rules, their words and levels are Claude
   Code's.
2. **The line is folded, and a rule writes one form.** Discarded: Sigma's `windash` and a list of variants in each
   rule, which the next variant passes by; and matching the text as it arrived.
3. **An unknown line fires nothing, and a cut one is read as it is.** Discarded: a third truth value, *unknown*, that
   spreads through a condition. It would let whoever pads a line past the cut turn every `not` into silence.
4. **No regular expression, no `exists`, no marker as a field.** Discarded for want of a rule that needs them, and the
   first also for its time on a hostile line.
5. **`high` for ten rules,** though the lab has not measured them (SPEC-034 §Open questions 2 kept rules from `high`
   for that): a line shows the act itself, and the ordinary use of those ten that §4's table names is rare in an office. Whether it is rare
   enough is what *Open questions* 1 waits for.
6. **Tests first, without a red commit,** as SPEC-035 Decision record 10.

## Effect on other documents

- **SPEC-015** §Out of scope and its Amendment 2026-10-12, **SPEC-016** §Out of scope, **SPEC-021** §Data contracts §6
  ("No rule reads them") and **SPEC-030** §3 and §4: `CommandLine` is a field, by this SPEC; `User` stays out.
- **SPEC-030** §8 and **SPEC-035** §1: the fixtures' key, and 69 rules.
- **SPEC-038** §Acceptance criteria, aifilter_ac_008, which asks that the filtered text of each matching example keep
  what the rule reads: it holds for the 46 rules it was written over. For these 23, its test reads their lines too, and
  names the rules of which the filter's list drops a word, exactly those. The list gains the two programs that C6 names in `Image`,
  and no word of a line. The AI's
  evaluation reads that table, since what the filter drops the model does not see.
- `rules/windows/README.md`, `rules/tests/README.md`, `harness/scenarios/README.md`, `harness/lab/detection-sim/README.md`,
  the root `README.md`, `docs/operations/data-protection.md`, `docs/security/data-inventory.md`,
  `docs/security/release-protection.md`, the older rules' descriptions that say a line is not visible, and
  `docs/product/roadmap.md` §B3, with the code.

## References

[ADR-0020](../adr/0020-process-command-line-and-user.md), [SPEC-021](SPEC-021-agent-process-command-line-and-user.md),
[SPEC-030](SPEC-030-detection-network-logon-and-process-pack.md), [SPEC-035](SPEC-035-detection-wave-a-rules.md),
[roadmap](../product/roadmap.md) §B3 and Part (b) §9, [ATT&CK](https://attack.mitre.org/).
