# SPEC-021: The command line and the user of a process (roadmap §B2)

- **ID:** SPEC-021
- **Title:** The command line and the user of a process: the kernel's process events joined to Kernel-Process, secrets replaced on the agent, carried to detection's read-model
- **Status:** Accepted
- **Depends on:**
  - ADR-0020 with its Amendments 2026-10-23, 2026-11-03 and 2026-12-25: the source, the replacement of secrets, the user's field, the markers, the retention, the backups and the builds covered. This SPEC decides what ADR-0020 leaves to it (*Decision record*). What it may not decide, Manuel decided (*Open questions*).
  - The amendments of 2026-10-13 that landed with ADR-0020: ADR-0006, ADR-0009, ADR-0011, ADR-0012, ADR-0019 and the threat model.
  - Manuel's decisions of 2026-12-25: roadmap §B2 is reopened, before the AI's triage, and his answers to *Open questions* 1, 2, 3, 5 and 6.
  - SPEC-005, SPEC-017, SPEC-019 and SPEC-020 (the capture and its delivery); SPEC-018 and SPEC-030 (the read-model); SPEC-023 and SPEC-032 (ClickHouse's users, retention, backups); SPEC-024's first Amendment 2026-12-25 (the time a stop has); SPEC-036's Amendment 2026-12-25 (the request before a suspend); SPEC-037 (the kernel's creation time, and the api's read of an event for a kill).
  - It amends **by scope** the SPECs that *Effect on other documents* lists.
- **Authors:** Claude Code (drafts), Manuel (owner)

## Context

1. **The two fields exist and are always empty.** The agent reads `CommandLine` and `UserSID` from Kernel-Process's ProcessStart (`dispatch_callback`, `agent/cg-agent/src/etw/session.rs`), which has neither. The server requires both as strings (`CgesProcessSchema`, `services/ingest/src/schemas.ts`) and stores them in `process_command_line` and `subject_user_sid`. Detection does not read them (`readNewEvents`, `services/ingest/src/detect/read-model.ts`), and the evaluator refuses a rule over `CommandLine` or `User` (`refuseField`, `services/ingest/src/detect/engine.ts`).
2. **ADR-0020 decided the source.** Kernel-Process stays the source of the event and its path. A second session, opened through ferrisetw 1.2's `KernelTrace`, reads the kernel's process events and gives each Launch its command line and its user's SID. In this SPEC a *kernel record* is a process start (opcode 1) of that second session.
3. **What was measured of the pair** on Manuel's machine on 2026-10-13 (gate 2, `docs/handoff-session-37.md`, *Progress*):
   - The two sessions opened in that order. A query and a stop by name worked on the second. A second open of its name failed with `AlreadyExist`. No event was lost.
   - 425 of 425 kernel records matched their Launch by PID and timestamp, the two timestamps at most 0.01 ms apart. 28 PIDs were seen at more than one start.
   - A kernel record reached its callback between 358 ms before and 965 ms after its Launch. At most 62 kernel records and 52 Launches waited at once.
   - The source cuts a line at **1024 UTF-16 code units**. A surrogate pair cut in two ends as U+FFFD.
   - A start's line had 61 characters at the median, and 1998 JSON bytes at most.
4. **What was measured of the kernel's creation time** (SPEC-037 §Context 3; a runner, build 26100): in 61 starts of 61 the `CreateTime` of a Launch's payload was the process's creation time, and the Launch's timestamp came 60 to 204 µs after it. A Launch carries that time as `process.cg_kernel_created_time`. A kernel record has no creation time: Windows' own description of its fields (`root\wmi`, `Process_V0_TypeGroup1` to `Process_V4_TypeGroup1`, read on build 26300 on 2026-12-25) names none.

## Scope

### In scope

1. The second session of the agent and the join of its records to the Launches (§Operational §1 to §4).
2. The replacement of secrets by the closed list of §Data contracts §1, and the three markers (§2).
3. The wire, the server's validation and a bound on a batch's bytes (§Data contracts §2, §3).
4. The store, its 365 days, and the CGES schemas (§Data contracts §4, §5).
5. Detection's read-model carries the five fields for class 1007; no rule reads them (§Data contracts §6).
6. The api cannot read them: its ClickHouse user is narrowed to the columns its queries read (§Data contracts §7).
7. No log holds the line or the SID, a restored backup brings back neither past its 365 days, and the data-protection document says what is kept (§Operational §5, §6).
8. Debts: #52, the line per record leaves both callbacks (§Operational §1); #53, the line of an event dropped for an empty name gains its `activity_id` and `event_id`, in the same files; #54, the engine's message (§Data contracts §6) and `rules/windows/README.md`; #56, `alert.json`'s words on `event_id`, with the CGES change of §Data contracts §5; #62, SPEC-005's row (*Effect on other documents*); #64, the helper's names. #58, the `schema_version` the wire does not carry, is not closed: its entry gets another destination.

### Out of scope

Each with its destination in brackets.

- Any rule over the command line or the user [roadmap §B3; which rules is Manuel's, ADR-0020 §Out of scope].
- **Sending a command line or a user to an AI model** [the AI's ADR, Manuel's to ratify; roadmap, *The order to the AI-native SOC*]. Nothing in this SPEC allows it. A command line names people in free text, so that contract says what of it may leave the server, and for whom. Before any text of an event leaves, a second and much stricter filter lets through only what is known to be harmless (Manuel, 2026-12-25; *Decision record*). That contract specifies it.
- The parent stamped by the agent from its own process table [its own contract inside §B2, ADR-0020 §5].
- A drill, report, explorer or dashboard view that shows the line or the SID [the SPEC of that surface, which first says who sees them: ADR-0020 §4, ADR-0015's Amendment 2026-12-15, item 3]; ending a process by its command line [ADR-0023 *Out of scope*].
- The user in the alerts' `dedup_key`, the incidents' `grouping_key` or an alert's matched attributes [a retention for alerts and incidents: ADR-0020 Open questions 3].
- An operator's setting for the two columns' retention or for the pattern list [the deployment contract, on the reopen condition of *Open questions* 3].
- A second read of a line past 1024 units [ADR-0020 Open questions 1].
- The kernel's end and rundown records [not used: ADR-0020 §1; a Terminate's whole name comes from the agent's cache, ADR-0011's Amendment 2026-12-24].

## Data contracts

### §1 What is hidden in a command line

The agent applies these rules to every command line on the drain path, when the Launch is rendered, before it is serialized (ADR-0020 §2). They are the closed list of patterns that ADR-0020 asks for. They use the standard library alone. A prototype of them, in JavaScript and not in the repository, passes the vectors of cmdline_ac_001; the measurements below are its.

**They err toward hiding, and stop at a command's end.** The first draft named the place of each secret. A review on 2026-12-25 found everyday lines that kept their password in clear under it. So a secret's name now counts wherever it stands in the line, and in a program that takes a password by its position only what is known to be harmless stays. Something hidden for nothing costs detection a word. A secret left in clear is kept 365 days. The other side counts as much: whoever writes a command line could use a rule to hide an attack. Two attacks on the list, on the same day, found such lines and more leaks. *What no rule hides* is their answer.

**Terms.**

- *Unit:* a UTF-16 code unit. *Mark:* the text `<redacted>`, ten units. Where a limit counts a line's units, a mark counts as one.
- *Blank:* a character up to U+0020. *Wide blank:* U+00A0, U+1680, U+2000 to U+200B, U+202F, U+205F, U+3000 or U+FEFF. It ends a word in a script of PowerShell alone.
- *Quote:* `"`, `'` or `` ` ``, and the curly ones: U+2018 to U+201B are one kind, and U+201C to U+201E another.
- *Operator:* `;`, `&` or `|`.
- *Name:* a run of ASCII letters, digits, `_`, `-`, `.` and characters from U+0080 on that are no wide blank and no quote.
- *Switch:* a dash, two dashes or `/`, then one letter, then letters and hyphens, 40 in all at most, to the end of the word or to its first `:` or `=`. What follows that `:` or `=` is the switch's value. A single digit or `?` alone in place of the letters makes a switch too (`-6`, `/?`). A dash is `-`, U+2013, U+2014 or U+2015, as PowerShell reads them.
- *Address:* a word that is, whole, a web address (letters, digits, `+` or `-` before a `://`, and no blank or quote), a file's path, or a path of the registry. A file's path begins with a drive (`C:\`), `\\`, `.\`, `..\`, `~\` or `%NAME%\`, with either slash; a registry's with `HKLM\`, `HKLM:`, `HKCU\`, `HKCU:` or `HKEY_`. Neither holds a `"`, `<`, `>`, `|` or `;`, but for a mark. A `*` or a `?` may stand in one: `C:\inetpub\*.config`.
- Names, programs and switches match ignoring case, unless a row says *as written*.

#### How the line is read

1. **Words,** as the C runtime of a Windows program reads them. A blank outside quotes ends a word. An even number of backslashes before a `"` is half of them, and the quote counts; an odd number is half of them and a literal quote. Two `"` inside quotes are a literal one. A `'` or a curly quote opens quotes too: at a word's start; after an unquoted `=`, `:`, `(`, `,`, `{`, `[` or `<`; after a first letter `N`, `@` or `$`; or after a switch of one or two letters (`-p'a b'`). The next one of its kind closes them, unless it is a `'` that is doubled. A quote that nothing closes runs to the end. The first word may be a path with blanks and no quotes, as Windows finds a program: from a drive or `\\` to the first `.exe`, `.com`, `.cmd`, `.bat`, `.ps1` or `.vbs` before a blank, a `"` or the end, when no quote, `<`, `>`, `|`, `*`, `?` or second `:`, and no blank with a dash or a `/` after it, comes first.
2. **Scripts.** Some of the line is the script of a shell: what follows `/c`, `/k` or `/r` of `cmd`; `-c`, `-lc` or `-ic` of `bash`, `sh`, `zsh`, `dash`, `ksh` or `ash`; `-Command` or a short form of it of `powershell` or `pwsh`, or, for `powershell`, its first word that is no switch and no switch's value; and what is quoted after `ssh`, `plink` or `wsl`. In a script an operator ends the command though no blank stands by it, but for the `&` of `2>&1`, and but for `;` in `cmd`. A `<` or a `>` starts a word. The character that takes away the meaning of the next one, `^` in `cmd` and `` ` `` in PowerShell, is dropped. Right before a line break, LF or CR LF, it takes that away, and so does the last of an odd number of `\` in a script of sh, outside `'`: the command goes on in the next line, and so does the word when no blank stands between. In PowerShell the two are a blank after a closing quote or bracket; and right after a switch such as `-x`, or after a word when the break is a CR LF, the command ends. Which operators stand outside quotes is for the shell to say, not for the program it starts: `cmd` knows the `"` alone, whatever comes before it, and PowerShell the `"`, the `'` and its `` ` ``. So nobody hides a second command behind a `'` or a `\"` that only a program reads as a quote. What is quoted inside a script is no script itself, but where one of the switches above says so.
3. **Commands.** Outside a script, a command ends at a word whose last unquoted character is an operator, at an unquoted `&&` or `||`, and at a line break. A *program* is any word that names it: its last path segment, taken after the word's last unquoted operator, `(` or `{`, or after the `=` of `$x=`, without quotes, closing brackets and `.exe`, `.com`, `.cmd` or `.bat`. Its words are those after it, to the end of its command.
4. **Read again.** These parts are read as lines of their own, by the same rules:
   - what a word held in quotes, when a blank or a quote is left in it, unless it is a file's path whole, with no `*`, `?`, `=` or second `:`, no switch and nothing after a program's ending, and no script;
   - the script of a `cmd` that is not itself inside a script of PowerShell or sh: the rest of the line as `cmd` takes it, without the quote it opens with and the one that ends the line. Both stay when the first closes before a blank (`"C:\a b\c.exe" d`). When the next quote is written `\"`, the script is a quoted word like any other;
   - a command with lists, `'a','b'` or `@('a','b')`: each item is a word, blanks and all;
   - a program that another one starts, with its arguments. `Start-Process`, `saps` and PowerShell's `start` take it as their first word that is no switch and no switch's value, or after `-FilePath`; `New-Object` as its first such word, or after `-TypeName`; any other command with an `-ArgumentList` is itself the program. The arguments follow `-ArgumentList`, a short form of it or `-Args`, or are the next word after the program of a `Start-Process`: a text, or a list with quotes or without them;
   - the argument of `-EncodedCommand` or a short form of it: the UTF-16 text that its base64 holds, a script of PowerShell.

   Parts are read again up to six times, one inside another; a script of `cmd` counts as no deeper than its `cmd`. What lies deeper stays as it is.

Every character keeps its place in the line as delivered. A `\"` is two units of it, and a character of an encoded script is the base64 characters that hold its bits. So a value found at any depth is hidden in the line itself. The quotes that the reading took away stay: a value with one in its middle leaves two marks.

**`-EncodedCommand` is decoded for the search alone.** The decoded script is thrown away. What is sent is the line's own base64, with a mark in place of the characters that hold a secret. The other choice was to send the base64 whole and say that it may hold a secret. Base64 is not encryption: whoever reads the row reads the password. And a warning on every encoded command says nothing, since most hold no secret. The rest of the script stays, because an encoded PowerShell is one of the lines detection most needs. After a mark the base64 starts at any point of a character, so whoever decodes it later has to find where the next one begins.

#### What no rule hides

- **What comes after an operator.** A rule that hides the words after a name, a program or a switch ends with their command: `cmd /c "net user bob Hunter2 /add&second.exe c d /e"` keeps `&second.exe c d /e`. In a line that no shell reads, an operator inside a word runs nothing: it is a character of the word, which is hidden whole, and a rule that hides words by their position ends there. There is one limit: in a line with more than 256 marks, one or two units between two of them can go (*How it is replaced, and the bound*).
- **The program's own path,** the first word of a reading: `"C:\Program Files\KeePass Password Safe 2\KeePass.exe"`.
- **A switch's name.** Its value may go.
- **A whole address** where only its place, a short switch or a user's switch would make it a secret: `tool.exe /s /n /u /i:http://h.example/x.txt file.dll`. So a search for passwords keeps the path it searches: `findstr /s /i password C:\inetpub\*.config`. A secret inside an address is R1's or R2's.
- **A harmless value,** brackets apart: `*`, `-`, `true`, `false`, `yes`, `no`, `y`, `n`, `none`, `null`, `clear`, `$true`, `$false`, `$null`, `basic`, `digest`, `kerberos`, `negotiate` or `ntlm`; 0 or 1, however it is written (`0x1`, `00000000`); what begins with `id=`; `*.` and an extension of at most five characters; and the cmdlets `ConvertTo-SecureString`, `Get-Credential`, `Read-Host`, `Get-Content`, `Import-Clixml` and `New-Object`.
- **The data of a DWORD or a QWORD,** a number in a command with `/t REG_DWORD`, `/t REG_QWORD`, or `-Type` or `-PropertyType` and `DWord` or `QWord`: `reg add HKLM\SYSTEM\A /v MaximumPasswordAge /t REG_DWORD /d 30 /f`.
- **What a script computes** for a variable or a switch: `$token = (irm http://h.example/t)`.
- **What a mark covers already.** A value that begins with a mark ends with it.

#### What is hidden

Every reading goes through the five rules.

| Rule | It hides | As typed | As sent |
|---|---|---|---|
| R1 | the value after a secret's name | `docker run --env=DB_PASSWORD=Hunter2 img` | `docker run --env=DB_PASSWORD=<redacted> img` |
| R1, a header | what an HTTP header carries, its scheme kept | `curl -H "Authorization: Bearer Hunter2" https://h.example/` | `curl -H "Authorization: Bearer <redacted>" https://h.example/` |
| R1, a command that sets a secret | the words after it | `rabbitmqctl change_password bob Hunter2` | `rabbitmqctl change_password bob <redacted>` |
| R2 | the secret in a URL or in `user:secret@host` | `git clone https://bob:Hunter2@h.example/r.git` | `git clone https://bob:<redacted>@h.example/r.git` |
| R3 | a token known by its shape | `tool ghp_Hunter2Hunter2Hunter2` | `tool <redacted>` |
| R4, only what is listed stays | the other words of a program that takes a secret by position | `net use \\srv\share /user:d\u Hunter2` | `net use \\srv\share /user:d\u <redacted>` |
| R4, a short switch | what follows it | `"C:\Program Files\MySQL\bin\mysql.exe" -pHunter2` | `"C:\Program Files\MySQL\bin\mysql.exe" -p<redacted>` |
| R4, so many words after another | the next ones | `bitsadmin /setcredentials j SERVER BASIC bob Hunter2` | `bitsadmin /setcredentials j SERVER BASIC bob <redacted>` |
| R4, an argument by its number | that argument | `powershell -c "$n.MapNetworkDrive('Z:','\\h\s',$false,'bob','Hunter2')"` | `powershell -c "$n.MapNetworkDrive('Z:','\\h\s',$false,'bob','<redacted>')"` |
| R4, a part of a word | that part | `sqlplus system/Hunter2@orcl` | `sqlplus system/<redacted>@orcl` |
| R4, a name in one place and its value in another | the value | `reg add HKLM\A /v DefaultPassword /d Hunter2` | `reg add HKLM\A /v DefaultPassword /d <redacted>` |
| R4, through a pipe | what is written into a program that reads a secret | `cmd /c "echo Hunter2 \| docker login --password-stdin"` | `cmd /c "echo <redacted> \| docker login --password-stdin"` |
| R5 | `user:secret`, and `-p` beside a user, of any program | `anytool -u bob -p Hunter2` | `anytool -u bob -p <redacted>` |

**R1. Names.** A name is a secret's when, in lower case and without its `_`, `-` and `.`:

- it holds `password`, `passwd`, `passphrase`, `passcode`, `passwort`, `kennwort`, `contrasena`, `contraseña`, `motdepasse`, `secret`, `token`, `credential`, `apikey`, `accesskey`, `privatekey`, `accountkey`, `sharedkey`, `masterkey`, `encryptionkey`, `signingkey`, `authkey`, `sessionkey`, `productkey`, `licensekey`, `keymaterial` or `pskvalue`. It is not when what follows the last of them says something else: `file`, `filename`, `path`, `dir`, `directory`, `folder`, `location`, `stdin`, `fromstdin`, `fd`, `env`, `envvar`, `prompt`, `policy`, `type`, `name`, `url`, `uri`, `endpoint`, `neverexpires`, `required`, `req`, `chg`, `expired`, `expires`, `expiry`, `expiration`, `age`, `maxage`, `minage`, `length`, `minlength`, `history`, `ttl`, `lifetime`, `helper`, `provider`, `store`, `manager`, `broker`, `audience`, `issuer`, `scope`, `format`, `version`, `handle`, `binding`, `count`, `limit`, `size`, `arn`, `command` or `less`. Nor when it ends in `stdin`, `file`, `path` or `env`;
- or it ends, digits apart, in `pass`, `pwd`, `pw` or `psk`, and not in `bypass`, `compass`, `trespass`, `overpass`, `underpass` or `surpass`;
- or its last component, digits apart, is `sig`, `signature`, `sas`, `pin`, `tpmandpin`, `otp`, `clave`, `bearer`, `auth`, `passw`, `passwo` or `passwor`. A component starts after a `_`, `-` or `.`, or where a capital follows a small letter;
- or it is `hashes`;
- or, before a `=` or `:` alone, it ends in `key`, digits apart, `community`, `cookie`, `authconfig`, `deploycode`, `dcode`, `ntlm`, `nthash`, `rc4`, `aes128` or `aes256`, or its last component is `pat`. It does not count when it ends in `hotkey`, `monkey`, `donkey`, `turkey`, `publickey`, `primarykey`, `foreignkey`, `partitionkey`, `sortkey` or `newkey`, nor when the value is an address or a file that ends in `.pem`, `.key`, `.pfx`, `.p12`, `.ppk`, `.crt`, `.cer`, `.der`, `.jks`, `.pub`, `.json` or `.txt`. A switch that ends in `key` takes the next word too, on the same terms, unless that word is a secret's name.

`pspasswd`, `pspasswd64`, `htpasswd`, `chpasswd` and `setcredentials` are no secret's names.

**R1. Where the value stands.**

- After a `=` or `:`, in the same word or the next. `==`, `=>`, `:=`, `+=` and `??=` count as one sign. Quotes, backslashes, `]`, `)`, `}` and blanks may stand between the name and the sign. When the sign ends the word, the value is the next word, but after `"password="` there is none. The `:` of `::` or `://` is no sign, nor is the one after a URL's user, which is R2's, nor the one between two paths: `-v c:\secrets:/run/secrets`.
- In the next word, when the name is a whole switch: `-n`, `--n` or `/n`, also after a `=` (`"REDIS_ARGS=--requirepass Hunter2"`). Not after `-Credential`, whose next word is a user. A wide blank after the switch counts as its sign.
- In the next word too, without a dash, when the name ends the word, alone in it or after a quote, `:` or `/`. The name then has no hyphen and ends in one of the first nine words above, or has a `_` and ends in one of the others; or it is `pass` or ends in `authtoken`. So `password Hunter2` and `aws_secret_access_key Hunter2`. Not the first word of a reading: `"Password Operators"` is a group.
- In the words after it, up to the next switch, when any of these names, without a dash, follows the word `set`, `sv` or `Set-Variable`: `npm config set _auth Hunter2`.
- In the words after it, up to the next switch, when `set`, `change`, `reset`, `add` or `update` and one of the first words above make the name: `change_password`, `add-authtoken`, `setapikey`. The first of two or more stays, a user. A lone one stays when a later switch names a secret: `set-password root --password=Hunter2`.
- None of the next-word forms holds for a name whose first component is `no`, `ask`, `prompt`, `skip`, `without`, `disable`, `enable`, `show`, `hide`, `get`, `print` or `list`, or that begins with `nopass` or `askpass`.
- After a comma, between quotes: `'DB_PASSWORD','Hunter2'`.
- After `<name>`, up to the next `<`: `<password>Hunter2</password>`.
- An object is no value: after `"auth":` in `{"auth":{"password":"Hunter2"}}`, the names inside it count.
- In the brackets that follow the name, or that follow `]::new`, or that open the next word when the name is no switch, to the bracket that closes them in the same command: `SetPassword('Hunter2')`. When none does, to the end of the word, or of the next one when nothing is left of it. A switch in them stays. So does the first of several arguments, a user, when the name ends in `credential` or `auth`, or before `::new`.
- A variable of PowerShell, `$name`, `${name}` or `$env:name`, takes a text in quotes or a word alone. What follows a `=` and is a command, brackets with one, or a call such as `[X]::Y()` is computed, and stays.

**R1. Where the value ends.** Quotes around it stay.

- In quotes, at the quote that closes them. Text joined to that quote is hidden too, as an unquoted value that ends at any blank, unless a closing bracket, a `>`, a `/>`, or a `,` with a quote, a bracket, a `$`, a blank or nothing after it comes right after the quote.
- Without quotes, at the end of the word, or before that at the first of these:
  - the quote that closes one opened before the name;
  - `&&` or `||`, or a `&` or `|` with a blank or nothing after it;
  - `;` with a blank, nothing, a secret's name and its `=`, or a connection string's key and its `=` after it. The keys, blanks, `_` and `-` apart, are `server`, `datasource`, `address`, `addr`, `networkaddress`, `database`, `initialcatalog`, `dbname`, `userid`, `uid`, `user`, `username`, `trustedconnection`, `integratedsecurity`, `encrypt`, `trustservercertificate`, `port`, `host`, `hostname`, `driver`, `dsn`, `provider`, `connectiontimeout`, `connecttimeout`, `timeout`, `commandtimeout`, `pooling`, `maxpoolsize`, `minpoolsize`, `applicationname`, `app`, `multipleactiveresultsets`, `persistsecurityinfo`, `sslmode`, `charset`, `endpoint`, `endpointsuffix`, `accountname`, `defaultendpointsprotocol`, `blobendpoint`, `sharedaccesskeyname`, `entitypath`, `deviceid`, `role`, `schema`, `warehouse`, `account` and `domain`;
  - `&` and a name with its `=`, when the secret's name came after a `?` or a `&`;
  - `,` and a name with its `=` or `:`;
  - a blank. But where the name opens a quoted word or follows a `;` in one, a blank belongs to the value (`"Password=Hunter 2;Database=app"`), unless an operator, a `<` or `>`, a switch, or a name or key with its `=` comes after it. In a script a blank always ends it.
- The next word is hidden whole, up to a `&&`, a `||` or a quote that opens on a blank. Its own quotes, the operators that end its command and the brackets after a quote stay. After the word `set`, a value that reaches the end of its word runs to the end of the command or to a switch.
- Not hidden: an empty value, a next word that is a switch, and what *What no rule hides* lists.

**R1. Headers.** `Authorization`, `Proxy-Authorization`, `Cookie` and `Set-Cookie` carry their value to the end of the word, or to the quote that closes it or one opened before. In the middle of a script and outside quotes, the value ends at a blank. The operators that end its command stay. A scheme before it stays: `Basic`, `Bearer`, `Digest`, `NTLM`, `Negotiate`, `Token`, `ApiKey`, `SharedKey`, `SharedAccessSignature` or `AWS4-HMAC-SHA256`.

**R2. URLs.** The authority is what follows `scheme://`, up to the next `/`, `?`, `#`, blank, closing quote or operator that ends its command.

- With an `@` in it, what stands between its first `:` and its last `@` is hidden. When that is nothing, the user is. With no `:` before the `@`, the user is hidden for `http` and `https`, where a user alone is a token, and for another scheme when it has 20 units or more.
- With no `@` in it, what follows a `:` that is no port is hidden, up to the last `@` of the URL if there is one: a password may hold a `/`, a `?` or a `#`. A port is one to five digits, nothing, or `*`.
- In a word with no scheme that is no switch, `user:secret@host` hides the secret, unless the user is `mailto`, `sip`, `sips` or `smtp`, or a `\`, a `/`, or a port and a `/` follow the `:`.
- In four addresses whose path is itself the secret, the run of letters, digits, `-` and `_` that holds it: at `hooks.slack.com`, after `/services/` and two parts more; at `discord.com` and `discordapp.com`, after `/api/webhooks/` and one; at `api.telegram.org`, after `/bot`, the bot's number and its `:`.

**R3. Shapes.** Where no letter or digit comes before it, but for those of a `%20` or a `\n`, and not in a switch's name:

- a prefix and at least so many letters, digits, `-` and `_`: `eyJ` 10 (a JSON web token); `AKIA`, `ASIA`, `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`, `glpat-`, `sk-`, `pypi-` and `ya29.` 16; `xoxa-`, `xoxb-`, `xoxe-`, `xoxo-`, `xoxp-`, `xoxr-`, `xoxs-`, `xapp-`, `sk_live_`, `sk_test_`, `rk_live_` and `AGE-SECRET-KEY-` 10; `hvs.` 20; `AIza`, `npm_`, `hf_` and `SG.` 30. Dots count too after `eyJ`, `ya29.`, `hvs.` and `SG.`;
- a private key: from the end of its `-----BEGIN … PRIVATE KEY-----`, or `KEY BLOCK-----`, up to `-----END`, as far as the characters can be a key's: letters, digits, blanks, `+`, `/`, `=`, `\`, `:`, `,` and `-`;
- the run of base64 characters after the word `Bearer`, and one of 16 or more after the word `Basic`.

**R4. Programs of which only what is listed stays.** In all of them, brackets, redirections, switches without a value and what *What no rule hides* lists stay. A word whose quote nothing closes does not. Every other word is hidden, and so is every other switch's value. An address counts among the first words. The rule ends after a word that holds an operator or a mark.

| Program | Stays |
|---|---|
| `net use`, `net1 use` | a drive, `LPTn`, `COMn`, with their `:` or without it, `\\host\share` and below, an `http` or `https` share; the values of `/user`, `/u` and `/persistent` |
| `net user`, `net1 user` | the first word, the account; the values of `/active`, `/countrycode`, `/expires`, `/homedir`, `/passwordchg`, `/passwordreq`, `/logonpasswordchg`, `/profilepath`, `/scriptpath`, `/times` and `/workstations` |
| `cmdkey` | the values of `/add`, `/generic`, `/delete`, `/list` and `/user` |
| `schtasks` | the word after `/tn`, `/tr`, `/sc`, `/mo`, `/d`, `/m`, `/i`, `/st`, `/et`, `/ri`, `/du`, `/sd`, `/ed`, `/ru`, `/s`, `/u`, `/xml`, `/ec`, `/delay`, `/rl`, `/fo` and `/id` |
| `pspasswd`, `pspasswd64` | `\\host`, the word after `-u`, the first other word; the word after `-p` is the next table's |
| `ConvertTo-SecureString` | nothing more; its words end at a closing bracket |
| `NetworkCredential` and `PSCredential`, their namespace before them or not | the first word, the user; their words end at a closing bracket |
| `autologon`, `autologon64` | the first two words |
| `rasdial` | the first two words; the values of `/domain`, `/phone`, `/phonebook` and `/callback` |
| `htpasswd` | the first two words |
| `openssl passwd` | the word after `-salt` and `-in` |
| `vault login` | the values of `-method`, `-address`, `-namespace` and `-path` |
| `smbclient` | `//host/share`; the word after `-U`, `-W`, `-c`, `-I`, `-L`, `-D`, `-n`, `-p`, `-s`, `-m`, `-t` and `-O` |

**R4. Programs with a short switch for the secret.** The next word is hidden as in R1, and the switch's own value after a `:` or `=`. *Attached* means that what follows the letter is hidden too, as in `-pHunter2`. *Attached alone* means that the next word stays: there the switch asks for the password. Switches with two dashes are R1's.

| Program | Switch |
|---|---|
| `psexec`, `pskill`, `pslist`, `psinfo`, `psservice` and their `64` forms, `paexec`, `psloggedon`, `psfile`, `pssuspend`, `psshutdown`, `psgetsid`, `pspasswd`, `pspasswd64`, `cpau`; `systeminfo`, `tasklist`, `taskkill`, `driverquery`, `getmac`, `gpresult`, `openfiles`, `eventcreate`, `takeown`, `waitfor`, `certutil`, `signtool`, `wevtutil`, `winrm`, `winrs`; `rdesktop`, `xfreerdp`, `wfreerdp`, `veracrypt`, `truecrypt` | `p` |
| `sshpass`, before its first word that is no switch | `p` as written, attached |
| any program whose name begins with `mysql` or `mariadb`; `mongo`, `mongosh`, `mongodump`, `mongorestore`, `mongoexport`, `mongoimport`; and with the word `login`, `docker`, `podman`, `nerdctl`, `helm`, `oc`, `az`, `cf`, `ibmcloud` | `p` as written, attached |
| `sqlcmd`, `osql`, `isql`, `bcp` | `P`, `z`, `Z` as written, attached |
| `7z`, `7za`, `7zr`, `7zz`, `7zg`, `rar`, `unrar`, `winrar` | `p`, `hp`, attached alone |
| `zip`, `unzip` | `P` as written, attached |
| any program whose name begins with `snmp` | `c`, `A`, `X` as written, attached |
| `ssh-keygen` | `N`, `P` as written |
| `openssl` | `k`, `K` as written |
| `redis-cli` | `a` as written |
| `ldapsearch`, `ldapmodify`, `ldapadd`, `ldapdelete`, `ldapwhoami` | `w` as written |
| `ldappasswd` | `w`, `s`, `a` as written |
| `vmrun` | `gp`, `vp` as written |
| `pvk2pfx` | `pi`, `po` |
| `netdom` | `pd`, `po`, `pt` |
| `manage-bde` | `rp` |
| `sqlpackage` | `sp`, `tp` |
| `az`, `gh`, `gcloud`, with the word `secret` or `secrets` | `b` as written |

**R4. The rest.**

- *Words after another,* up to the next switch: `bitsadmin /setcredentials`, all but four; `ldifde -b` and `csvde -b`, all but two; `logman -u` and `nssm … ObjectName`, all but one; `az`, `gh` and `aws` after `--value`, `az` and `gh` after `--body`, `slmgr /ipk`, `rclone obscure` and `redis-cli … AUTH`, all; `nuget push` and `rabbitmqctl add_user`, all but one; MinIO's `mc`, after `set` all but three and after `add` all but two. The rule ends after a word that holds an operator or a mark.
- *An argument by its number:* the fifth of `MapNetworkDrive(`; the eighth of `Change(`, the method of a Windows service, and of wmic's `call change`.
- *A part of a word:* `smbclient` and `rpcclient`, after a `%`; `lftp -u`, after the `,`; `sqlplus`, `sqlldr`, `exp`, `imp`, `expdp`, `impdp` and `rman`, from the first `/` to the last `@` or the end; `vault`, after the `=` of each pair; `kubectl` and `oc`, after the `=` of a `--from-literal` pair.
- *A name and its value apart,* when the name, or the last name of the word, is a secret's: `reg` with `/v` and `/d`; any program with `-Name`, `-Key` or `-Path` and `-Value`, and in a command with a cmdlet that begins with `Set-`, `New-` or `Add-`, or with `sp`, `sv`, `si` or `ni`, the short forms of `-Name` and `-Value`; `setx`, by its first word; and `setx /p`.
- *SQL:* the word after `BY`, when `IDENTIFIED` stands at most four words before it.
- *A pipe:* what a command writes into the one after a `|`, or gives it with `<<<`. A command writes the words of an `echo`, `printf`, `Write-Output` or `Write-Host`, of an `echo.X` or `echo(X`, or of a `set /p =X`, each one of them inside brackets; or, but in a script of `cmd` or sh, a text in quotes alone, also after a `$x =`. It is hidden whole when the reader is `ConvertTo-SecureString`, `sudo`, `chpasswd`, `passwd`, `openssl` or `runas`, or has a switch that ends in `-stdin`, or one with two dashes and a secret's name. It is hidden when it is one word for any other reader but these, which take text: a cmdlet that begins with `Add-`, `Convert`, `Export-`, `ForEach-`, `Format-`, `Get-`, `Group-`, `Import-`, `Invoke-`, `Join-`, `Measure-`, `New-`, `Out-`, `Select-`, `Set-`, `Sort-`, `Split-`, `Start-`, `Tee-`, `Test-`, `Where-` or `Write-`, and `cmd`, `powershell`, `pwsh`, `bash`, `sh`, `zsh`, `dash`, `ksh`, `python`, `python3`, `py`, `perl`, `ruby`, `node`, `php`, `iex`, `foreach`, `%`, `where`, `?`, `select`, `sort`, `group`, `measure`, `tee`, `sls`, `more`, `find`, `findstr`, `grep`, `egrep`, `sed`, `awk`, `head`, `tail`, `cut`, `tr`, `wc`, `xargs`, `cat`, `jq`, `sqlcmd`, `sqlplus`, `mysql`, `psql`, `sqlite3`, `diskpart`, and `base64` with `-d`. A `^|` that stands alone counts as a pipe.

**R5. Any program.**

- In the value of a switch `u`, `user`, `username`, `proxy-user`, `creds` or `credential`, or in the word after it, `user:secret` hides the secret. It does not when that word is a switch or an address, or only digits follow the `:`. A `.\bob`, with no other slash before its `:`, is a user of the computer and no address here: `anytool -u .\bob -p Hunter2`.
- For `curl` digits are hidden too, and so is a user with nothing after its `:`. `curl` also takes `-u` and `-U` attached or at the end of a cluster (`-sSu`). It hides what follows the last `:` of `-E`, `--cert` and `--proxy-cert`, and the whole word after `--cookie` and after `-b`, alone or at the end of a cluster.
- In a command with one of those user switches and a user after it, `-p` or `/p`, in either case, hides its value or the next word. What is attached to it is hidden too, unless the word is another switch, such as `-path`. A port stays: up to five digits, or digits with `:`, `.`, `,` or `-`, and an optional `/tcp` or `/udp`. `curl`, whose `-p` is no password, does not count here.

**A line that may have been cut.** When the line counts 1024 units, its last value may have lost its end. Every rule above that runs to the end of the line hides it already. Four more things are hidden then, at the very end of the line:

- the rest of a URL, from the `:` of its authority when that authority is still open or its `:` has no port, or from the start of an open authority with no `:`;
- a token of R3 with fewer characters than its shape asks;
- the arguments in brackets that nothing closes, to the end of the line;
- what is written through a pipe, when the last word of the line belongs to its reader, whose name or switch the cut may have taken.

#### How it is replaced, and the bound

1. The agent takes the line's first 1024 units, a mark counted as one, and leaves out half of a surrogate pair at that point. The source gives no more.
2. **One pass.** The rules look at the whole line. The spans they find, and every mark already there, are merged where they overlap or touch. While more than 256 are left, the two with the least between them become one, with what stands between them, two units at most. Each becomes a mark.
3. **Again.** The passes repeat until one changes nothing, eight at most. What the last one gives is sent. No line becomes one mark for not settling.

`cg_cmd_line_redacted` is true when any pass hid something.

**The size.** The result has at most **3328** units, 1024 + 9 × 256. *Proof.* Count each mark as one unit. Step 1 leaves at most 1024. A pass puts one mark in place of at least one unit, so the count never grows. The result has at most 256 marks, and each is nine units longer than it counts. The bound is reached: 256 values of one unit in a line of 1024.

**What goes between two marks.** Two units at most. That is too short for a switch with the blank before it, for an address, and for an operator with a command and a blank after it. *Proof.* Count each mark as one unit. When the last two are joined, 257 are left, with 256 gaps between them and at most 767 units for all the gaps. With three units in each there would be 768. So the least of them has two at most, and those joined before it had no more. The last pass on the list had 64 marks, with which up to 14 units could go: a short second command between two marks that somebody typed.

**Twice is the same as once,** for a line that settled: one in which a pass changed nothing before the eighth ended. *Proof.* Every span that pass found was a mark already. Taken again, the line counts no more units than the first did. So nothing of it is left out, and it may be called cut only if the first was. Being cut only adds spans; it does not change how the line is read. The second time therefore finds the same spans or some of them, and all are marks.

**The passes.** A value that begins with a mark is not hidden again, and the quotes stay where they were, so the second pass reads the line as the first did, almost always. Every vector settled in two passes at most. Of 200 000 generated lines of hostile text, 100 096 settled in the first pass, 97 464 in the second, 2 423 in the third, 16 in the fourth and one in the fifth; none needed a sixth. (These and the counts of *What stays* are four runs of 50 000, with the prototype's seeds 90212, 90213, 90214 and 472196400.) A line that did not settle would be sent as the eighth pass left it.

**The time.** At each depth a unit is read once at most: a word goes to one part, and the words before a `/c` end where its script begins. So a pass reads at most seven units for each unit of the line, one at each depth and a mark counted as one, and eight passes at most 56. No rule looks outside its own reading, which has at most 1024 units, and none goes back to try a second way to match: from each unit it walks the reading a fixed number of times at most. The worst case is thus a constant. In the prototype the most was 8.8 units read for each unit, all passes together. The slowest of 3 782 lines of 1024 units made of repeated pieces took 15 ms in one run and 11 ms in another, in JavaScript.

#### What stays

What *What no rule hides* lists stays by rule, and a mark stands where something was hidden. Two kinds of generated lines measure it.

- 200 000 lines with one secret each, 43 769 of them cut at 1024 units. No piece of a secret was left in any. The 132 970 that were neither cut nor encoded came out with the secret hidden and nothing else.
- 50 000 scripts of `cmd` and PowerShell with a second command after an operator, with blanks or without. In 43 693 it follows such a line. In 6 307 it stands between two of many marks that somebody typed. The second command came out whole in all of them.

They hold only the forms their author thought of (*Risks*).

These are hidden though they are no secret. That is the price:

- the word after `password` in a sentence or a search, when it is no whole address: `findstr password hosts.txt`;
- a user, alone after a command that sets a password: `python C:\app\manage.py changepassword bob`;
- a database's name after a bare `-p`: `mysql -u root -p app`;
- a `-p` that is no password, beside a `-u` or in a program that `psexec` starts: `wsl journalctl -u sshd -p err`, `psexec -s \\h netstat -p tcp`;
- the name of a secret: `--secret-id db-login`;
- the value of any name that ends in `key`: `aws ec2 describe-tags --filters Key=Name,Values=web`;
- one word that an `echo` writes into a program: `cmd /c echo start| tool.exe -x`;
- a directory in a variable called `PWD`.

So whoever starts a process can still hide some text: what he writes as a secret's value, or as one of the words of a program that takes a secret by position. Each time the mark and the marker show it, and what *What no rule hides* lists stays (*Security considerations*).

#### What is not hidden

The threat model accepts it (its Amendment 2026-10-13), and the list grows by amendment. Each command below stands in a vector, so that a change in any of them is seen.

- **A password by position in a program R4 does not name:** `C:\Tools\backup.exe bob Hunter2`, `isql dsn sa Hunter2`, `db2 connect to d user bob using Hunter2`, `poetry config http-basic.foo bob Hunter2`, `cargo login Hunter2abc`.
- **A short switch of a program R4 does not name,** with no user beside it: `gitlab-runner register -n -u https://h.example -r Hunter2`, `influx -t Hunter2 bucket list`, `http -a bob:Hunter2 h.example`, `esxcli system account set -i bob -p Hunter2`, `agent-auth.exe -m h -P Hunter2`, `vsce publish -p Hunter2`, `dtutil /file a.dtsx /decrypt Hunter2`, `dotnet nuget push a.nupkg -k Hunter2`.
- **A secret under a name that says nothing:** `$s = 'Hunter2'`, `sonar-scanner -Dsonar.login=Hunter2abc`, `setup.exe ActivationId={Hunter2} -t Hunter2`. The same holds for a name in the wrong place: an SNMP community that is the name of a registry value.
- **A token in the path of an address** R2 does not name: `curl https://h.example/hook/Hunter2Hunter2Hunter2`.
- **The rest of a password with a blank, typed without quotes:** `tool --password Hunter 2` hides `Hunter`. The same holds where another end of a value stands inside the password: a `&&`, a `||`, a `;` before a blank, and, in a script, any operator that the shell itself would read.
- **A password that reads as something else:** a switch, a dash or a slash and then only letters (`tool --password -Hunter`); a harmless value (`tool --password none`); an address, where its place alone tells it (`net use \\srv\share C:\Hunter2`); a short number after `-p` in a program R4 does not name, which reads as a port (`anytool -u bob -p 4321`).
- **A name apart from its value** in a form R1 and R4 do not know: `nscp web password --set Hunter2`, `tool "password Hunter2"`, whose first word is the name, and `tool --password-command "cmd /c echo Hunter2"`.
- **Several words that an `echo` writes** into a program that is not known to read a secret: `cmd /c "(echo open h.example& echo user bob Hunter2) | ftp -n"`.
- **What a shell would still put together:** a value in pieces (`$password = -join ('Hun','ter2')`), words that commas separate for `cmd` (`cmd /c net,user,bob,Hunter2,/add`), a here-string of PowerShell, a program and its arguments in a call (`[Diagnostics.Process]::Start('net','user bob Hunter2')`), a value that a second pair of brackets computes (`ConvertTo-SecureString($('Hunter2')) -AsPlainText`), quotes tripled inside quotes, and what is quoted more than six times over.
- **A sign that is no `=` or `:`,** such as the wide U+FF1D.
- **A value that a comment parts from its name:** `'Hunter2'` in the line after `$password = # note`, or a list of PowerShell with a comment after its `@(`. The same holds for the SQL of a here-document of sh whose value stands in the line below its name.
- **Encodings other than `-EncodedCommand`:** `FromBase64String('SHVudGVyMg==')`, hexadecimal, a compressed script. Nor is the base64 read when a `:` joins it to that switch.
- **A password written to a file or given to a stored procedure:** `echo Hunter2>pw.txt`, `EXEC sp_addlogin 'bob','Hunter2'`.
- **A secret whose key would have come after the 1024 units:** `echo Hunter2 |` cut before the program that reads it. What lies past the 1024 units reaches nobody.

### §2 The wire

The Process Activity (1007) element of SPEC-017 §Data contracts, from an agent that implements this SPEC:

- **`process.command_line`** (string, as today). On a Launch, the line after §1, or `""` when the Launch went without its kernel record or the record's line was empty. On a Terminate, `""`. At most 4096 UTF-16 code units, which the agent never reaches: §1 bounds a line at **3328**.
- **`process.user`**: `{ "uid": "<SID>" }`, the kernel record's `UserSID` in string form (`S-1-…`). Present on a Launch joined to a record whose SID is not empty, absent otherwise. No name or domain (ADR-0020 §3).
- **`process.subject_user_sid`**: no longer sent.
- **`process.cg_cmd_line_redacted`**, **`process.cg_cmd_line_possibly_truncated`**, **`process.cg_kernel_record_unavailable`** (booleans), always sent, all three false on a Terminate. On a Launch the first is §1's. The second is true when the line as delivered, before §1, is 1024 UTF-16 code units or longer. The third is true when the Launch was sent without its kernel record (§Operational §3).
- **`process.cg_kernel_created_time`** (SPEC-037 §Data contracts §5) does not change. It comes from the Launch's own payload and not from a kernel record, so a Launch without its record still has it and its process can still be ended by an order.

The server (`services/ingest/src/schemas.ts`):

- accepts `process.subject_user_sid`, optional, from an older agent, and stores nothing of it: the column `subject_user_sid` is written `''` (ADR-0020 §3);
- accepts `process.user` as an object whose `uid` is a string of 1 to 256 characters matching `S-1-` followed by decimal fields separated by `-`; other members of `user` are not stored;
- accepts the three markers as optional booleans; an element without one stores it at its column's default (§4), so an older agent's Launch reads as unknown, not empty;
- refuses, with SPEC-017's `400 invalid_request`, an element whose `command_line` is longer than 4096 UTF-16 code units, whose `user` lacks a valid `uid`, or whose marker is not a boolean.

### §3 The batch's size

SPEC-017 §Operational §2 caps a POST at 1024 events, and the server takes a body of 4 MiB (its §7). A POST now also takes its events, oldest first, only while the sum of their rendered elements' JSON bytes stays within **3 MiB** (3 145 728 bytes). The event that would pass it stays at the ring's head for the next POST. No event is dropped or cut for size.

- An element is under 256 KiB: a line of 4096 units, an image path of at most 32 767 and a name of at most 255, each at six bytes a unit at worst, and the short members. So a POST always takes its first event.
- The rest of the body has 1 MiB: the envelope, `command_state`, at most 16 `command_results` (SPEC-037 §Data contracts §2) and `host_state` (SPEC-036's Amendment 2026-12-25), a few KiB together.

The server's limit does not change. This answers SPEC-017 Open questions 3.

### §4 The store

In `cges_events`, by idempotent ALTERs of ingest's bootstrap (`services/ingest/src/db/clickhouse-bootstrap.ts`), as SPEC-037 added `process_kernel_created_time`. No Postgres migration.

| Column | Type and default | Time-to-live |
|---|---|---|
| `process_command_line` (exists) | `String DEFAULT ''` | `toDateTime(arrived_at) + toIntervalDay(365)`, added by `MODIFY COLUMN` |
| `process_user_uid` | `String DEFAULT ''` | the same |
| `process_cmd_line_redacted` | `Bool DEFAULT false` | none |
| `process_cmd_line_possibly_truncated` | `Bool DEFAULT false` | none |
| `process_kernel_record_unavailable` | `Bool DEFAULT true` | none |

- The `MODIFY COLUMN` runs only when the column's definition lacks that time-to-live, with `materialize_ttl_after_modify = 0`: every value this project's agents have stored is `''`, so no part is rewritten. A row with another value, which only a forged request can have left, keeps it no longer than the row. A second bootstrap changes nothing. The table's own time-to-live (`retentionTtl`, SPEC-023 §Operational §9) and its comparison do not change.
- The 365 days hold whatever period the operator sets for class 1007 (`CG_RETENTION_PROCESS_DAYS`): a shorter one deletes the row first; a longer one keeps the row and its markers, with the line and the SID reset to `''`. ClickHouse applies a time-to-live at its merges, so a value may outlive its 365 days by the time a merge takes (ADR-0020 §2).
- `subject_user_sid` stays, `''` and unread (ADR-0020 §3).
- **`cges_quarantine`** keeps an element ClickHouse refused, whole, as base64 (SPEC-017's second Amendment 2026-12-08), a 1007 element's line and SID in it. Its rule for class 1007 becomes the shorter of the class's period and 365 days. Its other rules do not change. So where the operator keeps class 1007 longer than 365 days, the quarantine's time-to-live differs from `cges_events`' in that one rule. SPEC-017's capture_ac_024 asks that the two be the same, and is amended by scope (*Effect on other documents*).

### §5 CGES schemas

- `schemas/cges/v0.1/objects/user.json` requires a non-empty `name` or a non-empty `uid` (an `anyOf` whose second branch gives `uid` `minLength` 1), in place of `required: ["name"]`. Every document valid before stays valid (ADR-0020 §3).
- `classes/3002_authentication.json` requires its `user`'s `name`, non-empty, in the class itself.
- `objects/process.json` documents the three markers as optional booleans, meaningful on the `process` of a class 1007 event alone, and absent from `parent_process` and from 4001's `actor.process`, which reach the object through `$ref`. `cmd_line`'s description states §1 and the 1024 units.
- An example of a Launch with `user.uid` and the three markers joins `examples/`. `schema_version` stays 0.1.0 (ADR-0006's Amendment 2026-10-13).

### §6 Detection's read-model

- The forward read (`readNewEvents`; SPEC-018 §Operational §1, SPEC-030 §Data contracts §1) also selects `process_command_line`, `process_user_uid` and the three markers.
- A normalized event of class 1007 gains `commandLine` and `processUserUid` (each `string | null`, null for `''`) and the booleans `cmdLineRedacted`, `cmdLinePossiblyTruncated` and `kernelRecordUnavailable`. Events of classes 4001 and 3002 do not carry them. They live in the cycle's memory alone (ADR-0020 §4).
- No rule reads them, the 46 of today included. The evaluator still refuses `CommandLine` and `User`, now with `field "<field>" in block "<block>" is not in the rule vocabulary; rules over the command line and the user are roadmap §B3`.
- They enter no `dedup_key`, incident key, matched attribute (`matchFields`, `services/ingest/src/detect/controls.ts`), cited event, notification, playbook record, order, audit row or log line. Nothing kept in Postgres holds them (ADR-0020 §4).
- **A failed pass.** Today the driver logs a failed pass with the error's whole text (`detect_driver_pass_error`, `services/ingest/src/detect/driver.ts`). The forward read now brings command lines and SIDs, and the error of an answer that cannot be parsed can quote it. The line keeps its name and carries the error's name, code and type, never its message, as the line of a failed insert does (SPEC-020 §Operational §7). A lost connection keeps its code, which is what the operator needs.

### §7 The api's ClickHouse user

- `cg_api` has `SELECT` on the whole of `cyberguard.cges_events` (`deploy/docker/clickhouse/initdb/10-users.sh`; SPEC-032 §Data contracts §7). It becomes a `SELECT` on the columns the api's queries read, named one by one, without `process_command_line`, `process_user_uid`, `subject_user_sid` and the three markers. A compromised api then reads no command line (ADR-0020's Amendment 2026-10-23).
- The queries are the drill's (`services/api/src/read/queries.ts`), an alert's logon name (`detection/service.ts`), the explorer's (`explore/query.ts`) and the kill's (`readLaunch`, `response/launch.ts`). The last reads `process_kernel_created_time`, which no route answers and which is among the columns named.
- An order of a kill keeps the process's pid, creation time and image in Postgres, without a period (SPEC-037 §Operational §11). It gains neither the line nor the SID.
- The row policy, `readonly = 2` and the settings profile do not change. A new installation gets the grant from `10-users.sh`; an installed one from a step of `docs/operations/upgrade.md`'s *Steps a release adds*, run before the new api starts. The dev stack's shared user is unchanged (ADR-0020 §Consequences).
- **The cost.** Until now a new column was readable at once, as SPEC-037's was. From here on, a release whose api reads a new column adds it to the grant, with a step in its upgrade.

## Operational

### 1. The sessions

Amends SPEC-017 §Operational §1 and §4, SPEC-019 §Operational §1 and SPEC-020 §Operational §6 by scope.

- **Names.** `CGAgent-KernelProcess` (unchanged: Kernel-Process and Kernel-Network) and `CGAgent-KernelTrace` (the kernel's process class). Each is a constant in `agent/cg-agent/src/etw/mod.rs`, used by ferrisetw's builder and by the side-channel helper alike (ADR-0008 §Compliance).
- **Order.** The agent opens `CGAgent-KernelProcess`, then `CGAgent-KernelTrace`, then the Security log subscription (`open_platform_capture`, `agent/cg-agent/src/lib.rs`), then enters the delivery loop. Under the instance lock a start reclaims a zombie session of either name (ADR-0008's Amendment 2026-11-02).
- **Failure.** If `CGAgent-KernelTrace` cannot open, the agent stops `CGAgent-KernelProcess` and exits, with one line on stderr and at `error`:
  - for a privilege failure (Win32 error 5 or 1314; without the lock also 183, ADR-0010's Amendment 2026-11-02), exit **9** and `cg-agent: insufficient privilege to open the kernel process ETW session; run as elevated user or LocalSystem`;
  - for any other, exit **1** and `cg-agent: kernel process ETW session open failed: <code> <message>`.

  If the subscription cannot open, both sessions are stopped. After any failed start no session the agent created is left (SPEC-017's Amendment 2026-10-13, debt #60). A start without the lock stops no session it did not create.
- **Stop.** The subscription first, as today; then `CGAgent-KernelProcess`, waiting for its thread; then `CGAgent-KernelTrace`, waiting for its thread, so that the last Launches still find their records.
- **The stop's time.** Today the wait for a session's thread is at most 5 seconds (`PUMP_JOIN_TIMEOUT`). The two waits share those 5 seconds, and the second session is stopped even when the first wait used them all. With 5 for each, the waits alone could take 10, and a stop that a `PRESHUTDOWN` began has 9 seconds in all, 8 of them for the run and its final request (SPEC-024's first Amendment 2026-12-25). The stop also waits, before the sessions, for the subscription's thread and the hygiene thread, as today, and for the purge's (§2). Each ends the step it is in, and none has a bound of its own. What they take comes out of the same 8 seconds.
- **Hygiene.** The `events_lost` poll covers both sessions by name. Every 60 s the hygiene pass logs at `warn`, as counts alone, an increase of the kernel records dropped (§2) and of the Launches sent without theirs.
- The second session's callback keeps the process starts and returns at once on every other record. It writes no line per record, and the first session's no longer does (debt #52).

### 2. The join

- **The table.** At most **1024** entries, keyed by PID. An entry is a kernel record's line and SID, or a Launch's slot. A slot is a set-once cell the Launch carries into the ring; it is empty, filled (a line and a SID) or closed (no record).
- **The match.** A kernel record and a Launch match when their PIDs are equal and their ETW timestamps differ by at most **1 ms**; among several candidates, the nearest. The callback that arrives second removes the entry and fills the slot. A kernel record whose Launch's slot is already closed is dropped and counted: at once when the entry is still in the table, or at its own bound when it is not, since the agent keeps no memory of closed slots.
- **Not the kernel's creation time.** It is no better key for this join. A kernel record has none (*Context* 4), so its only time is its own timestamp. The Launch's timestamp is at most 0.01 ms from it, and the Launch's `CreateTime` 60 to 204 µs before. PID and timestamp stay, as ADR-0020 §1 decided.
- **The bound.** An entry leaves the table **2000 ms** after its arrival, by a purge that runs at least every 250 ms on a thread of its own, whether or not a batch is formed or delivered (ADR-0020 §1): a Launch's entry closes its slot, a kernel record's is dropped and counted. A full table evicts its oldest entry on the same terms. The purge's thread starts before the second session opens. If it cannot start, the second session counts as one that cannot open (§1, exit 1), since without it no bound holds. The callbacks keep to ADR-0009's Amendment 2026-10-13: no I/O, no wait, and no lock beyond the ring's, the cache's and the table's.
- **The clock.** The bound is measured on the monotonic clock, which on Windows counts the time asleep (Microsoft, *Acquiring high-resolution time stamps*). So a Launch that still waited when the computer went to sleep may go unknown when it wakes.

### 3. The batch's wait

Amends SPEC-017 §Operational §2 by scope.

- A Launch's wait ends when its slot is filled or closed, when **2000 ms** have passed since its dispatch, or when the capture has stopped (§4). A wait that ends with the slot empty closes it.
- Every POST, whatever made it due, carries the longest run of the ring's oldest events, within 1024 and 3 MiB, that ends before the first Launch whose wait has not ended. Events keep their order across POSTs.
- **What makes a POST due does not change:** 1024 events buffered; the oldest one 5000 ms old; a heartbeat tick; an order's report (SPEC-037 §Operational §4); a suspend or, with Modern Standby, the display turned off (SPEC-036's Amendment 2026-12-25). The first two form no POST while the run is empty. The others go at once, with no events if need be.
- **No POST waits for a slot.** The request before a suspend holds Windows at most 1.5 seconds, less than a slot's bound. With none in flight it carries the run that is ready, and what waited stays in the ring for the next one.
- Once its wait has ended, a Launch leaves with the next POST that is due: with the loop idle, at most 5000 ms after the oldest buffered event entered the ring, plus the 100 ms poll. While a POST is in flight or backing off nothing bounds it, as for any event today.
- A Launch renders as §Data contracts §2 states: a filled slot gives the line after §1, the SID and `cg_kernel_record_unavailable` false; a closed one, `""`, no `user` and `cg_kernel_record_unavailable` true.

### 4. Shutdown

Once both sessions are stopped, no record can arrive, and every wait ends. The final `going_offline` POST does not change (SPEC-017 §Operational §4). It is one request, and it carries the batch in flight or else the next batch.

- **With no batch in flight,** it carries the ring's oldest events, within 1024 and 3 MiB. No Launch waits any more, so one still empty goes as unknown.
- **With a batch in flight,** or one that waits for its retry, it carries that batch as it was. What the ring holds is lost, the Launches that waited among it, and the agent logs how many events were.

A stop whose deadline cuts the teardown sends no final POST, as today, and may leave either session, which the next start under the lock reclaims.

### 5. Output

- **The agent** writes no command line, before or after §1, and no user SID to its log, stdout, stderr or any file (ADR-0020 §Compliance); its anomaly and hygiene lines count. Memory it frees is not cleared, and Windows may page it out or dump it (ADR-0020's Amendment 2026-11-03).
- **Ingest** writes neither to its log at any level: not for an accepted POST, a refused one or an insert ClickHouse refuses, and not for a detection pass that fails (§Data contracts §6). Its answers name no value.
- **ClickHouse.** Ingest sends `log_queries = 0` with its inserts into `cges_events` and `cges_quarantine`, so `system.query_log` holds no entry, and no exception text, of them. The bundle's server configuration (`deploy/docker/clickhouse/config.d/cyberguard.xml`, whose system log tables keep seven days) takes the settings that keep a refused insert's row text out of `system.text_log` and the server's own log, those cmdline_ac_012 shows to be needed. If none does, *Open questions* 4 applies. `system.errors` keeps the last message of each error in memory, and a refused insert's may quote its row; cmdline_ac_012 reads that table too.

### 6. Retention, backups and the data-protection document

- The two columns keep 365 days from arrival, and the quarantine keeps a 1007 element at most as long (§Data contracts §4). Unless *Open questions* 4 ends otherwise, the backups are the one copy left, under the two rules of ADR-0020's Amendment 2026-12-25.
- **A backup is kept at most 365 days,** whatever retention the operator sets for the events. Where every period of `.env` is shorter, the longest of them stays the limit, as SPEC-023 §Operational §10 says. Nothing in the bundle deletes a backup, today or with this SPEC: it is the operator's, and `backup-and-restore.md` and `data-protection.md` say it.
- **A restore applies the 365 days before a service reads the stores.** After `RESTORE DATABASE`, and while ingest, the api and the dashboard are stopped, `restore.sh`:
  1. runs the migration one-shots, whose ClickHouse bootstrap gives the restored tables the time-to-live of §Data contracts §4, in an archive written before this SPEC's code too;
  2. runs `ALTER TABLE cges_events MATERIALIZE TTL` and `ALTER TABLE cges_quarantine MATERIALIZE TTL`, and waits until `system.mutations` shows both done;
  3. starts the services only then. If a mutation fails, `restore.sh` says so and starts none. What it had restored is then not to be started: as after any other failure of a restore, the operator discards the new stack's volumes and restores again.

  The step also applies the tables' other periods, those of `.env`, at once and not at ClickHouse's next merge. It rewrites the parts that hold expired values, so a restore takes longer.
- A ClickHouse archive that a script could not delete from the backup disk is a copy in clear that no period reaches. The script names it, and the operator removes it (`backup-and-restore.md`).
- A line can so stay in an encrypted archive up to about 730 days after its arrival, and whoever holds the archive and its passphrase can read it. `data-protection.md` says it in these words.
- `docs/operations/data-protection.md` gains the line and the SID: where they are kept and for how long, which secrets are replaced and which are not, that detection reads them in memory, that no route returns them, that the api's ClickHouse user cannot read them, that no order or alert holds them, that ingest's user, the administrator and whoever holds a backup and its passphrase can, the two rules of the backups, and the purpose they are kept for: detection's rules over the two fields (roadmap §B3) and the AI's triage.

### 7. Upgrade order

The server is upgraded before the agents (SPEC-019 §Operational §9). An older server requires `subject_user_sid` and answers `400` to the new agent, which drops the batch after `max_retries` attempts (SPEC-017 §Operational §3). The new server accepts an older agent's elements, whose Launches read as unknown. The grant of §Data contracts §7 is applied before the new api starts.

### 8. Landing and gates

- The code starts from a `main` that holds SPEC-036's, which changes `delivery.rs`, `envelope.rs`, `lib.rs`, `schemas.ts` and `heartbeat.ts` too.
- One branch and one pull request (CLAUDE.md, *Batched elevated gate*). Workflows: `rust-ci`, `ts-ci`, `schema-validation`, `deploy-ci`, `package-ci` and `markdown-lint`. `ci-tools` and `dependency-audit` run on workflow files and on manifests, which nothing here changes.
- **The elevated gate** applies: the change touches `agent/cg-agent/src/etw/`, `cges/`, `delivery.rs`, the secure path in `lib.rs`, `heartbeat.ts`, `schemas.ts`, `services/ingest/src/detect/` and the schema of `cges_events` (compensating control 4).
- **A fresh-context reviewer** applies: data about people, a wire format and `cg-agent` code that runs elevated (compensating control 5).
- Each reader of the session's name learns the second: the marquee helper (`AGENT_ETW_SESSIONS`, `services/ingest/test/helpers/marquee-agent.ts`), the lab's kit (`$script:CgSession`, `harness/lab/endpoint/common.ps1`) and the ladder's instrument (`services/ingest/bench/measure/`).
- **No release ships the capture before something reads the two fields:** a rule of roadmap §B3, or the AI's triage (Manuel, *Open questions* 1). The code lands on `main`, where the version tags are frozen (`docs/security/release-protection.md`), which gains this condition with it. A release wanted before then has to leave the second session out, which is a decision to take then.

## Security considerations

- **No data beyond ADR-0020.** The kernel record's image name and parent are not sent.
- **Secrets.** What §1's list does not name travels to the client's own server and is kept there 365 days. So §1 is no filter for a service outside that server: the second one of the *Decision record* is. The unreplaced line lives in the ETW buffers, in the join table for at most its bound, and in its Launch's slot until the Launch is rendered or dropped from the ring. An outage of the server delays that without a limit in time; the ring's 65 536 events bound only how many lines wait. None of it survives the agent (ADR-0009 §3).
- **Shaping against detection** (the threat model's Amendment 2026-10-13): a payload where a pattern marks a secret, text past 1024 units, a burst past the table's 1024 entries; each is marked on the event. §Data contracts §1's rules can hide text that is written as a secret's value, or as one of the words of a program that takes a secret by position. They end with that command, and leave the program, the names of its switches, an address in such a place and every other command (*What no rule hides*, which states the one limit: two units between two marks, past 256 of them). A line is never hidden whole because its rules do not settle. The mark, the marker and the image path, which comes from Kernel-Process, stay too. Argument spoofing is not marked.
- **Text an attacker writes.** Whoever starts a process chooses its command line. Detection only carries it. A reader that interprets it, an AI model among them, must take it as data and never as an instruction (roadmap, *The order to the AI-native SOC*).
- **The second session** takes one of the at most eight system-logger slots Windows offers (ADR-0020 Open questions 2). Another elevated process can read it by its name, or open its own, which the threat model accepts.

## Acceptance criteria

Each is a test seen failing first against the tree without the code (compensating control 1). Agent tests are under `agent/cg-agent/tests/`, server tests under `services/ingest/test/` unless named. Test output prints counts and the tests' own probe values, never another process's command line or SID.

- **cmdline_ac_001 (what is hidden;** `cmdline_ac_001_redaction.rs`), in two parts.
  - *The vectors.* They are a fixture of the repository, `agent/cg-agent/tests/fixtures/redaction_vectors.json`: a list of objects with `group`, `line`, `expected` and `redacted`. Each line renders as its `expected`, with `cg_cmd_line_redacted` as its `redacted`. The file lands with the code and holds at least the 634 vectors that the prototype of §Data contracts §1 passes, 235 of which come out unchanged. They are the examples of §1, the lines of the review, of the two attacks and of the last reading of 2026-12-25, ordinary lines and Windows' own, lines cut at 1024 units, the lines hidden for nothing and the lines known not to be hidden. Every secret in it is invented. **The vectors hold no attack tool's text:** no credential dumper, no deletion of shadow copies, no script fetched from an address and run. So an antivirus has nothing to react to in the fixture. On 2026-12-25 Microsoft Defender blocked processes whose own command line quoted such text as a test. Where a rule hid too much of such a line, its vector is a neutral one of the same shape: `tool.exe /s /n /u /i:http://h.example/x.txt file.dll`.
  - *The generator.* It has a fixed seed and no new dependency, and makes 100 000 lines of each of the first two kinds and 25 000 of the third. Hostile text, made of the rules' own words, quotes, backslashes and marks, some of it after a program's path that holds a secret's name: none panics, all settle within the eight passes, applying the rules to a result changes nothing, and the path stays. Scripts of `cmd` and PowerShell with a second command after an operator, behind a known form or between two of many typed marks: the second command is whole in the result. Known forms, each with an invented secret of its own, unique and of eight characters or more, in every quoting and wrapper of §1's reading, some cut at 1024 units: no word of the secret is in the result, nor, in a cut line, the first four characters of one at its end.
- **cmdline_ac_002 (the limit's unit and the bound;** `cmdline_ac_002_truncation.rs`). `cg_cmd_line_possibly_truncated` is false at 1023 UTF-16 code units and true at 1024, for ASCII, for `é` and for U+1F600 pairs, and for a line ending in U+FFFD; it is computed before §1. A line of 1024 units with 256 values of one unit renders as exactly 3328 units. With one value more, the two nearest marks become one, and the end of the line stays; so it does after 257 marks that somebody typed. A second command between two marks stays, in a line with 65 marks and in one with 300. None of the 225 000 generated lines exceeds 3328 units, and in none do the passes read more than 56 units for each unit of the line, a mark counted as one, which the test build counts.
- **cmdline_ac_003 (the join;** `cmdline_ac_003_join.rs`, synthetic records, an injected clock). A kernel record first and a Launch first each join; 1 ms apart joins, 1.1 ms does not; two starts of one PID join their own Launches; the 1025th entry evicts the oldest; an entry leaves by 2250 ms after its arrival with no batch formed, and at the first purge after the clock jumps ahead by an hour; a kernel record matching an entry whose slot the drain closed is dropped and counted at once, and one arriving after its Launch's entry left is dropped and counted by its own bound.
- **cmdline_ac_004 (the wait and the order;** `cmdline_ac_004_batch_wait.rs`, TLS mock). A Launch at the ring's head holds its POST until its slot fills, then is sent joined. Without a record it is sent unknown, not before 2000 ms after its dispatch and, with the loop idle, in the first POST due after that. No later event, of any class, is sent before it. A tick, an order's report and a suspend meanwhile each send at once the run before it, or no events, and the Launch goes in a later POST. At a stop with no batch in flight, a waiting Launch is sent unknown in the final POST at once. At a stop with a batch in flight, the final POST is that batch, byte for byte, the Launch is not sent, and the count of events lost includes it.
- **cmdline_ac_005 (render and wire;** `cmdline_ac_005_render.rs`). A joined Launch carries its replaced line, `user.uid` and the three markers, and no `subject_user_sid`; a joined Launch with an empty SID carries no `user`; an unknown Launch carries `""`, no `user`, `cg_kernel_record_unavailable` true and its `cg_kernel_created_time`; a Terminate carries `""`, no `user` and three false markers; a resent element is byte-identical.
- **cmdline_ac_006 (bytes;** `cmdline_ac_006_batch_bytes.rs` and `capture-ac-011` amended). 1024 Launches with the longest line, path and name form POSTs whose elements stay within 3 MiB, in order, none dropped; the ingest test accepts the largest such POST with 16 `command_results`, `command_state` and `host_state`.
- **cmdline_ac_007 (the agent's output;** `cmdline_ac_007_output.rs`). At `RUST_LOG=trace`, synthetic records whose line and SID hold marker strings go through capture, join, render and delivery, and neither marker appears in stdout, stderr or the log.
- **cmdline_ac_008 (a failed start;** `capture_ac_001_startup_failure.rs` amended). Unelevated on Windows, from a host where no session of either name runs, the open fails, the binary exits 9 with SPEC-005's line, and no session the agent created is left. It is developer-local, as today: `rust-ci`'s Windows job is elevated, and on a host whose unelevated token holds `SeSystemProfilePrivilege` the binary ends with 1 before it enrolls (`docs/engineering/agent-operations.md`, *Environment facts*).
- **cmdline_ac_009 (validation;** `cmdline-ac-009-validation.test.ts`). The new element is stored with its five values; an older agent's element (with `subject_user_sid`, without `user` and markers) is stored with `subject_user_sid` `''`, `process_user_uid` `''` and the markers false, false, true; each refusal of §Data contracts §2 answers 400 and stores nothing.
- **cmdline_ac_010 (store and retention;** `cmdline-ac-010-storage.test.ts`). The columns of §Data contracts §4 exist with their types, defaults and time-to-live on a new table and on one created without them; a row written before reads the defaults; a second bootstrap leaves the create statement unchanged. In a throwaway database with every retention period at 3650 days, after `OPTIMIZE TABLE … FINAL`: a 1007 row 366 days old remains with `''` line and SID and its markers, one 364 days old keeps both; a 1007 quarantine row 366 days old is gone and a 4001 one stays. With those periods the quarantine's time-to-live is `cges_events`' but for class 1007, which has 365 days; with 30 days for class 1007 the two are the same (capture_ac_024 as amended).
- **cmdline_ac_011 (detection;** `cmdline-ac-011-read-model.test.ts`). The read projects the five values on class 1007 events alone, `''` as null; a rule with `CommandLine` or `User` is refused at load with §Data contracts §6's message; a cycle that raises an alert from a Launch whose line and SID hold markers leaves neither marker in any text column of any Postgres table.
- **cmdline_ac_012 (server output;** `cmdline-ac-012-output.test.ts`, and a `deploy/docker/test/` case). At ingest's most verbose level, an accepted POST, a refused POST and an insert ClickHouse refuses (as SPEC-017's second Amendment 2026-12-08 forces one), each carrying markers in the line and the SID, leave neither marker in ingest's output nor in `system.query_log`; in the bundle, neither in `system.text_log`, `system.errors` nor the server's log. A detection pass whose read gets rows with the markers and then an answer it cannot parse fails, logs `detect_driver_pass_error` with the error's name, and leaves neither marker in the output.
- **cmdline_ac_013 (the api's user;** `deploy/docker/test/stack.test.mjs` and `upgrade.test.mjs`, and `services/api/test/explore-ac-010-readonly-user.test.ts` amended). As `cg_api`, a `SELECT` of each excluded column fails for access, and every query of the api succeeds, a kill's read of `process_kernel_created_time` included; the upgrade step turns an installed stack's grant into the new one.
- **cmdline_ac_014 (schemas;** `schema-validation`). `user.json` accepts `{uid}` and `{name}` and refuses `{}`, `{"name": ""}` and `{"uid": ""}`; a 3002 user without `name` is refused; the new example validates.
- **cmdline_ac_015 (real ETW;** `cmdline_ac_015_real_etw.rs`, `#[ignore]`, in `rust-ci`'s Windows job and the elevated gate; ADR-0020 §6). Both sessions open, `CGAgent-KernelProcess` first; a probe's Launch carries its command line joined and a SID equal to the test process's own; a probe for each row of the table under §Data contracts §1's *What is hidden*, R1 to R5, carries its fake value replaced and the redacted marker (ADR-0020 §Compliance's secret of each pattern; the forms inside a row are cmdline_ac_001's vectors). Each is a harmless process of the test that gets the row's line as its own arguments, and nothing runs that line as a command; a probe of 3000 units carries the truncated marker; every Launch of the run is joined non-empty, joined empty or unknown, and the test prints the three counts and the largest distance between a joined pair's timestamps; after the stop no session the agent created is left. With `CGAgent-KernelTrace` held by the test and no lock, the open fails as a privilege failure (183, ADR-0010's Amendment 2026-11-02), `CGAgent-KernelProcess` is stopped and the test's own session is still running.
- **cmdline_ac_016 (marquees;** elevated, run by Manuel). The eight that launch the agent pass with both sessions: SPEC-005's, `detect_ac_001`, `net_ac_010`, `auth_ac_013`, `response_ac_012`, `silent_ac_018` (on `main` since SPEC-036's code), `ac-001-marquee` and `mtls-ac-016-marquee`. No session of either name is left after the run.
- **cmdline_ac_017 (the second session's exit;** `cmdline_ac_017_kernel_session_exit.rs`). A start failure of `CGAgent-KernelTrace` with Win32 error 5 or 1314 maps to exit 9 and §Operational §1's first line, and any other code to exit 1 and its second, both through `AgentError`, as capture_ac_001 and auth_ac_011 assert theirs. 183 maps to 9 without the lock and to 1 with it.
- **cmdline_ac_018 (the subscription fails after both sessions;** `#[ignore]`d, real ETW). The capture's startup, its subscription opener replaced by one that fails (a seam of the test build, reachable from no configuration), stops both sessions before it returns the failure, and no session the agent created is left.
- **cmdline_ac_019 (the stop's time;** `cmdline_ac_019_stop_time.rs`, and `install_ac_020` as it is). With two session threads that never end (stand-ins), the stop of both returns within 5 seconds and the margin of the test's clock, and the run still makes its final request inside the 8 seconds of a `PRESHUTDOWN`. The stand-ins say nothing of the other threads' waits (§Operational §1), which the reading on a real machine covers (*Risks*).
- **cmdline_ac_020 (a restored backup;** `deploy/docker/test/`). In a stack whose periods are 3650 days: an archive that holds a 1007 row 366 days old with a line and a SID, one 364 days old, and a 1007 quarantine row 366 days old is restored by `restore.sh`. When the services start, the first row has `''` in both columns and keeps its markers, the second keeps both, and the quarantine row is gone. An archive whose tables lack the time-to-live of §Data contracts §4 ends the same. With a mutation that cannot end well, `restore.sh` exits with its message and no service runs.

## Test scenarios

No detection scenario changes: no rule reads the new fields (roadmap §B3).

## Risks

| Risk | Mitigation |
|---|---|
| A secret in a form the rules do not know leaves the host | Accepted by the threat model; §Data contracts §1 says which forms are known, each with a vector; the list grows by amendment; no text of an event leaves the client's server on the strength of this list alone (*Decision record*) |
| The generated lines hold only the forms their author thought of, so they cannot show that no other leaks | Two attacks on the list and a last reading by readers who had not written it, on 2026-12-25; the rules hide what is in doubt; the reviewer with a fresh context (§Operational §8) tries lines of its own before the code lands |
| The rules hide text that a rule of §B3 would read, or that somebody wrote to be hidden | *What no rule hides* lists what always stays; ordinary lines are vectors that come out unchanged, and each line that a rule hid too much of is one; the marker shows what was hidden |
| Another product holds the system-logger slots and the agent cannot start | Exit 1 with its line (ADR-0020 A9, Open questions 2); the server then sees a silent agent, as SPEC-036 judges one |
| A burst past 1024 waiting entries, a record later than 2000 ms after its Launch, or a suspend in between, sends Launches unknown | Gate 2's worst was 62 and 965 ms; the hygiene counts and the marker show it |
| A Launch without its record holds the events behind it for 2000 ms before they may leave | The run then leaves with the next POST that is due (§Operational §3); the order kept is SPEC-017's contract |
| The agent's code in Rust differs from the prototype, which is not in the repository | The text of §Data contracts §1 and the vectors are the contract, and both kinds of generated lines run in the agent's own tests |
| Whether ClickHouse writes a refused insert's row text into `system.text_log` or its server log was not checked | cmdline_ac_012 measures it; *Open questions* 4 |
| Whether a `FINAL` read under a grant by columns needs a column its query does not name was not checked | cmdline_ac_013 runs every query of the api under the grant |
| Whether a ClickHouse `RESTORE` applies the column time-to-live to restored parts at once was not checked | `restore.sh` applies it in any case, before a service starts (§Operational §6); cmdline_ac_020 |
| The second session under load, across a sleep and as LocalSystem was not measured: gate 2 ran elevated and at about 150 starts a second, and the lab's ladder (E12, no event lost up to about 4,880 a second) ran with the first session alone | cmdline_ac_015's counts; the ladder, a sleep and a shutdown read again on a real machine with the installed service, before the release |
| Untested on Windows 10 and on Windows Server 2019 | Debt #59 |

## Open questions

Each was put to Manuel. On 2026-12-25, in chat, after he saw what the list hides and what it does not, he answered 1, 2, 3, 5 and 6: "si a las cinco y si expreso ala 4 y 5". His 4 and 5 are this list's 6 and 5. Only 4 is open.

1. **The purpose, and the release.** *Decided.* The two fields are kept for detection's rules over them (roadmap §B3) and for the AI's triage. No release for a customer collects them before one of the two reads them, since until then the data about people would be kept for no purpose served (ADR-0020 §Consequences; GDPR Art. 5(1)(b)). §Operational §8 holds the condition. Roadmap §B2 had been reopened that day ("La 3 sigo tu recomendación. Sigo tu recomendación.", read as his answers to the third and the fourth of four questions, the fourth being this one), and October's condition to reopen it, a text from outside Claude Code, lifted: "Sí, rehaz eso. Quita la condición de octubre y sigue escribiendo tú."
2. **The closed list.** *Ratified as §Data contracts §1 has it,* which ADR-0020 §2 makes his to do. It is R1 to R5, another list than the P1 to P6 he had answered "si" to on 2026-10-13, whose text is not in the repository (`docs/handoff-session-37.md`, *Progress*). It was written again on 2026-12-25, after a review found everyday lines whose password the first one left in clear, `net use` with the user first among them, and closed with one last pass ("1- si hazlo") and the corrections of what a last reading of it found: the password of a user written `.\bob`, the path a search for passwords goes through, and a short second command between two of many marks. With those in it, he read ten lines it hides, six kinds it does not, and that it hides some words that are no secret. A form found from here on goes to *What is not hidden* or waits for an amendment.
3. **The 365 days as a constant.** *Decided:* 365 days and the list are constants, with no operator setting in the first release (ADR-0020's Amendment 2026-12-25). **Reopen:** a data-protection officer asks for a shorter period or a pattern.
4. **Row text in ClickHouse's own log.** *Open.* If cmdline_ac_012 shows a refused insert's text in `system.text_log` or the server's log with no setting that removes it, accepting it or lowering the server's log level is the deployment contract, Manuel's. **Recommendation:** decide on the measurement.
5. **The threat model.** *Decided:* one amendment, which lands with the code and corrects the four sentences this SPEC makes untrue. Its Amendment 2026-10-13 says of §8 that a compromised api reads the command lines, which ends with §Data contracts §7. Its sentence on accepted threats says that a positional password travels as typed, which holds from now on only for the forms of §Data contracts §1's *What is not hidden*. Its sentence that no copy outlives the 365 days, "a backup included", reads as ADR-0020's Amendment 2026-12-25 has it. Its Amendment 2026-10-15 says that roadmap §B2 is parked and the two fields are not captured.
6. **Backups against the 365 days.** *Decided:* a backup is kept at most 365 days, and a restore applies the 365 days before a service starts (§Operational §6). ADR-0020's Amendment 2026-12-25 says so and what it accepts. Discarded: leaving ADR-0020's sentence and disclosing that backups do not meet it, in which a restored store may show expired lines until ClickHouse's next merge.

ADR-0020's Open questions 1 to 4 are unchanged.

## Decision record

Claude Code's, inside ADR-0020, each with what it discarded.

1. **`CGAgent-KernelTrace`, a second constant beside the first.** Discarded: a name derived from the first at run time, which ADR-0008 §Compliance's one place for the literal reads against.
2. **The Security log subscription after both sessions.** Discarded: between them, which widens the gap whose Launches have no record.
3. **Match by PID and timestamp within 1 ms, nearest first.** Discarded: 0.01 ms, gate 2's maximum with no margin under load; the PID alone, which 28 reused PIDs in gate 2 defeat; the kernel's creation time (§Operational §2).
4. **1024 entries, 2000 ms for both bounds, a purge every 250 ms.** Discarded: the 60 s hygiene tick, which would hold an unreplaced line about 30 times the bound; a purge on insert alone, which leaves the last entries when starts stop; a purge on the hygiene thread, which an agent runs without when it cannot start it.
5. **The POST as an in-order run before the first waiting Launch.** Discarded: sending later events past it, which breaks SPEC-017's order; sleeping the delivery loop, which would also hold a tick, an order's report and the request before a suspend.
6. **3 MiB of events per POST, the server unchanged.** Discarded: a larger server limit, which grows every request's memory; cutting lines, which loses text the source already kept.
7. **Rules that hide what is in doubt: names anywhere, and only what is known to be harmless in a program that takes a secret by position.** Discarded: the first draft's list of positions, which the review showed to miss everyday lines; hiding every argument of every program, which leaves detection nothing; `-p` for every program, which hides ports.
8. **The truncation marker before replacement, in UTF-16 units.** Discarded: after it, where `<redacted>` changes the length.
9. **The user omitted when unknown; markers always sent; absent markers read unknown at the server.** Discarded: an empty `uid`, which CGES's relaxed `user.json` refuses.
10. **4096 units for a line and 256 characters for a SID at the server.** Discarded: no bound, which lets a forged element grow a row without limit inside the 4 MiB body.
11. **The column time-to-live with `materialize_ttl_after_modify = 0`, applied only when absent.** Discarded: materialising it, which rewrites every part for values all `''`.
12. **Quarantined 1007 elements kept at most 365 days.** Discarded: replacing their line and SID in the quarantine, which alters the refused element it keeps for diagnosis.
13. **`log_queries = 0` on ingest's inserts.** Discarded: a masking rule alone, which cannot recognise a fragment of a command line.
14. **`processUserUid` on the normalized event.** Discarded: `userUid`, the name of a logon's field, which SPEC-031's attributes could pick up by name.
15. **One bound of 5 seconds for both sessions' threads.** Discarded: 5 for each, which can take a shutdown's 8 seconds and lose the final request; stopping both at once, which would close the second session under the last Launches.
16. **A grant by columns, the kill's among them.** Discarded: a view without the two columns, which every query of the api would have to name in place of the table.
17. **`-EncodedCommand` decoded for the search, and a mark on the base64 that holds the secret.** Discarded: a warning without decoding, which sends the password in base64 and says the same of every encoded command; a mark on the whole argument, which hides the script from detection.
18. **Up to eight passes, of which the last is sent, and at most 256 marks, the nearest joined.** Discarded: one mark for a whole line that does not settle, and a last mark that runs to the end, with either of which whoever writes a line could hide all of it; one pass, after which a second could find something else; 64 marks, a smaller bound (1600 units) with which up to 14 units between two marks could go; no limit of marks, whose bound rested on an argument about the densest line (3755 units in the first draft).
19. **The final request as SPEC-017 has it.** Discarded: a second request for the Launches that wait behind a batch in flight, for which a shutdown has no time.
20. **A failed pass logged without its message.** Discarded: the message with the line cut out of it, which has to recognise a fragment of a command line.
21. **A list of what no rule hides, as firm as the list of what is hidden.** Discarded: hiding all that is in doubt, with which `password=x&` before a command hid the command.
22. **A script read by its own shell's quotes and operators.** Discarded: one reading for every line, the C runtime's, to which `net use ...&second.exe` is one command and a `'` before an `&` hides what follows.
23. **Few general rules before more names of programs:** what an `echo` of one word writes into any program, a command whose name sets a secret, a name after `set`. Discarded: a row for each program the attacks named; the ones that no general rule takes, and that are not everyday, are in *What is not hidden*.

Manuel's, of 2026-12-25, in chat:

- **The list closes with one last pass** ("1- si hazlo"), **and is ratified as §Data contracts §1 has it,** after that pass and the corrections of the last reading of it (*Open questions* 2).
- **No release collects command lines before a rule or the AI's triage reads them; 365 days and the list are constants; the backups' two rules, with ADR-0020's amendment; the threat model's four sentences** (*Open questions* 1, 3, 6 and 5; "si a las cinco y si expreso ala 4 y 5").
- **A second filter before any service outside the client's server.** Before any text of an event goes to one, an AI model's among them, a second and much stricter filter lets through only what is known to be harmless. It works the other way round from §Data contracts §1, which hides what it knows to be a secret and lets the rest pass. It is specified with the AI step (roadmap, *The order to the AI-native SOC*), not here.

## Effect on other documents

Once this SPEC is `Accepted`, each is amended by scope where it differs; its text stays and keeps `Accepted`.

- **ADR-0020:** its Amendment 2026-12-25, ratified and landed with this SPEC.
- **SPEC-005** §Failure modes' privilege row: the refusal can come at `StartTraceW` or at `EnableTraceEx2` (debt #62); and two rows for the second session (§Operational §1 of this SPEC).
- **SPEC-006** §Operational §4 and **SPEC-007** §Operational §3: the two columns are filled by agents that implement this SPEC; no rule reads them, and the incident key gains no user (ADR-0020 §4).
- **SPEC-010** §Out of scope and **SPEC-032** *Out of scope*: the drill and the explorer still name neither; a surface that does states its access.
- **SPEC-015** §Out of scope and its Amendment 2026-10-12: the refusal's message (§Data contracts §6).
- **SPEC-017** §Data contracts' event element, §Operational §1, §2 and §6, and Open questions 3, answered by §Data contracts §3. Its §Operational §4 stops two sessions; its final request does not change. Its second Amendment 2026-12-08: item 4's time-to-live of `cges_quarantine` and capture_ac_024 except class 1007, whose rule there is the shorter of its period and 365 days; and its statement that the isolation's failed inserts stay in the query log for seven days ends with `log_queries = 0`.
- **SPEC-018** §Operational §1 and **SPEC-030** §Data contracts §1 and §2: the projection and the normalized 1007 event.
- **SPEC-019** §Operational §1: the agent runs two sessions; Kernel-Network stays in the first.
- **SPEC-020** §Operational §6: the subscription opens after both sessions.
- **SPEC-023** §Operational §9, as that amendment of SPEC-017 left it, and deploy_ac_011's test, which reads the quarantine's rules too (`deploy/docker/test/stack.test.mjs`): the same exception for class 1007. **SPEC-023** §Operational §4 and **SPEC-032** §Data contracts §7: `cg_api`'s columns. SPEC-023 §Operational §10: a backup's 365 days, and the restore's step (§Operational §6).
- **SPEC-036**'s request before a suspend and **SPEC-037**'s report carry, as every POST does, only the events before the first Launch that waits (§Operational §3). When they go does not change. **SPEC-024**'s first Amendment 2026-12-25 does not change.
- **With the code**, each sentence that says the two fields are empty, not collected or parked: `docs/operations/data-protection.md`, `upgrade.md` and `backup-and-restore.md`, `docs/security/data-inventory.md`, the threat model (*Open questions* 5), `docs/legal/`'s drafts (the data-processing agreement, the staff privacy notice and the vulnerability handling), `docs/debts.md`'s destinations, `rules/windows/README.md`, `office_spawns_script_host.yml`'s comment, the comments of `read-model.ts` and `services/api/src/read/types.ts`, and the CGES READMEs.

## Amendment 2026-12-25: what its code settled

**What surfaced it.** The code, its tests, and a comparison of the agent's rules with the prototype of §Data contracts §1 on 717 500 generated lines. Nothing here changes what the list hides by its text, which Manuel ratified, nor any other answer of his. Each point says which sentence it reads or corrects.

**§Data contracts §1, the rules.**

1. **The text holds, and the prototype did not always follow it.** In seven places the agent does what the text says and the prototype did something else. 15 vectors hold them, 12 of which the prototype fails. The fixture has 1107 vectors, 428 of them with nothing hidden; 457 are of points 2 to 4.
   - An operator or a bracket is no word after a command whose name sets a secret, so the secret of `cmd /c "ngrok config add-authtoken Hunter2abc & second.exe"` goes.
   - After a header's scheme in the next word, the credential goes for `Basic`, `Digest`, `NTLM` and `Negotiate` too: `tool --authorization Basic Hunter2`.
   - `&&` and `||` end a command only when both characters are unquoted.
   - The program that reads a pipe has a secret's switch only with two dashes and the name as written.
   - Of two `-ArgumentList` in a command, the last one's value is read.
   - A name whose first component says that there is no secret (`no`, `ask`, `get` and the others of its row) takes no next word in any form, `--no-key` among them. Here the agent hides less than the prototype did.
   - A `'` opens quotes after a short switch with a slash or two dashes too.
2. **Readings of the text.** The first word's path with blanks ends at a line break too, and a `'` may stand in it. A `'` and a curly quote open quotes after an unquoted wide blank too. "A command ends at a word whose last unquoted character is an operator" asks that the word's last character be an unquoted operator: `a&"b"` ends none. In PowerShell, the bracket that closes a block can go with the words after a command like `rabbitmqctl add_user`: one more thing hidden for nothing. Line breaks were read wrongly, by the prototype too: the word before one did not count as the last of its command, so a rule that looks at the next word or runs to the end of its command hid the next line, and one that `^`, `\` or `` ` `` takes away ended the command. Each shell now says which of them end a command, by its own quotes, comments and here-documents; PowerShell reads on after a comma, after the `=` of a variable, inside `(` and between the items of `@(`, and ends a line at a CR alone too. In a text that no shell reads, such as SQL, JSON or what `python -c` runs, a line break ends no command, and a value in quotes goes when it stands in the line below its name. In quotes a line break is part of the word, but a value without quotes of its own, and a private key, end at one after which more than one word stands; and what a here-document of sh gives to `docker login --password-stdin` is not hidden, as a here-string of PowerShell may not be.
3. **Lists with blanks, and where a command ends,** which the prototype got wrong too. A list is read with blanks beside its brackets and its commas, and when it is joined to its switch: `-ArgumentList @( 'user' , 'bob' , 'Hunter2' )`, `-ArgumentList:'user', 'bob', 'Hunter2'`; and so is the value after a quoted name, a blank and a comma. The word after a scheme goes only in the same command, so `cmd /c "tool --authorization Basic& second.exe"` hides none of the second one. In PowerShell a quote inside `<# #>` opens nothing, nor does a `'` after `--%`, a curly quote and a straight one of its kind close each other, and `` ` `` takes nothing's meaning away between curly single ones.
4. **What still hides a second command.** Three forms of PowerShell, each in a vector, after a command that takes a secret by position: a statement right after the `}` of a block (`if(1){net user bob x} second.exe`); a `;` in quotes that PowerShell's own command line takes away (`powershell -c net user bob "x;second.exe"`); and the line after a comment that touches `2>&1` and ends in a comma or an open bracket. PowerShell's own parser started a second command in 35 852 of 135 000 generated scripts, and the rules hid it in three of those. What is hidden there leaves its mark and the marker, and a program started that way has a Launch and a line of its own; a command of PowerShell itself has none. It is debt #209, to be closed before a rule reads command lines.
5. **A cut line with a typed mark.** The rules that hide what stands at a cut (a line of 1024 units) count a mark as one unit. A line of 1024 delivered units in which somebody typed `<redacted>` counts fewer, so those rules do not run on it, while `cg_cmd_line_possibly_truncated` is true. A secret whose key would have come after the cut can then stay, as in the last form of *What is not hidden*. The rule stays: the proof that a second application changes nothing rests on it.
6. **Figures.** "235 of which come out unchanged" are vectors with nothing hidden; one of them loses half of a surrogate pair at its end. The most units read for each unit was 9.0 in a later run, against the bound of 56. A value that may run over lines looks at the lines after it, once for each name in the word and at most the line's 1024 units each time; the count of units read does not hold that. The slowest line took about 6 ms in a release build and the median 0.17 ms, so a batch of 1024 lines written to be slow would hold the delivery loop for about 6 seconds, which whoever can start 1024 processes can cause.

**§Data contracts §2 to §6.**

- "Stores nothing of it", of an older agent's `subject_user_sid` and of the other members of `user`, is of `cges_events`. An element ClickHouse refuses is kept whole in `cges_quarantine`, those members in it, for at most the 365 days of §4.
- §6's five fields are read by the forward read alone. The window read of a correlation leaves them out and gives a normalized event their defaults: no correlation is over class 1007 (SPEC-034 §Data contracts §2), and the change that allows one adds them to that read.
- `process_user_uid` gets its time-to-live by the `MODIFY COLUMN` of `process_command_line` too, where a table has the column without it.
- **A change of the retention's periods no longer waits for the stored parts to be rewritten** (`alter_sync = 0` on the bootstrap's `MODIFY TTL`; SPEC-023 §Operational §9 by scope). The rewrite starts as before. A request's time is 30 seconds, and on a large table the one-shot failed at it, which a restore whose archive has other periods than `.env` now meets.

**§Data contracts §7.** Neither `FINAL` nor the row policy needs a column that its query does not name. The grant names the 31 columns that the api's queries read.

**A grant by columns was not enough, so the api reads a view, against §7's words.** ClickHouse adds the text of two settings to a query as a condition, `additional_table_filters` and `parallel_replicas_custom_key`, and does not check the columns they name against the grant. `readonly = 2` lets a user send settings. So a compromised api could ask whether a command line equals a text, or begins with one, and read it by asking again. The first review of the code supposed it, and a test confirmed both. Fixing the two (`CONST`) in the profile of `cg_api` stops them in the query's own settings alone. In a subquery, a `WITH`, the first branch of a `UNION` or a `view()`, the new analyzer of the pinned version, 24.8.14.39, applies them without checking the profile.

ClickHouse does check them on the way into a view of another user: a query's settings pass into it under that user's profile, wherever the query wrote them. So the bundle has:

- A database, `cyberguard_api`, with one view, `cges_events`: the 31 columns, each of the table's type, and `SQL SECURITY DEFINER`.
- The view's user, `cg_api_view`, as whom nobody signs in (`HOST NONE`). The `SELECT` on those columns of the table, the row policy `cg_api_event_classes` and the profile `cg_api_view_limits`, which fixes the two settings, are this user's.
- `cg_api` with `SELECT` on the view, and no right on `cyberguard`. It keeps `readonly = 2` (ADR-0015's Amendment 2026-12-15), and its profile is SPEC-032's. A `SELECT` of an excluded column fails on the view because it has no such column, and on the table for access.

ClickHouse ignores the keyword `FINAL` on a view, without an error, and an event delivered twice came back twice. The api's three reads that use it, the drill's, an alert's logon name and a kill's, now send the setting `final` too, which reaches the table.

cmdline_ac_013 gives each setting that takes a text, 54 of 1091 in the pinned version, a condition over an excluded column, once true and once false, in 12 places of a query and four modes: 5376 questions, and no answer depends on the column. With the two settings fixed in the profile of `cg_api` instead, 40 of the 2688 pairs differed. A user with the grant on the table is told in every place, so the questions do ask. A later version's third setting is seen there. On 3 000 000 rows the api's statements gave the same answers through the view, read the same rows and took about the same time.

Discarded:

- The two settings fixed in the profile of `cg_api` alone, for the reason above.
- The old analyzer fixed there too, which does check a subquery's settings: `SETTINGS allow_experimental_analyzer = DEFAULT` brings the new one back, unchecked.
- `readonly = 1`: it refuses a query's own settings, those the api needs to send among them, and not a subquery's.
- A table of their own for the excluded columns: a second insert for each batch, and a join in detection.

**§Operational §1 to §3.**

- A record of a process start that cannot be read, without its PID or its command line, is counted with the kernel records dropped, and its Launch goes as unknown.
- The purge's thread stops before the sessions, as §1 orders, so during a stop an entry can outlive its 2000 ms by the time the stop takes. The table is emptied when both sessions have stopped.
- "After any failed start no session the agent created is left" has one exception, without the instance lock alone: a session that Windows created and could not open for a reason other than privilege. ADR-0008's Amendment 2026-11-02 lets a start without the lock stop a session only after a privilege failure. An agent run that way is refused for privilege at its first session, before this can happen.
- While more than 1024 events wait, each Launch at the ring's head that gets its record makes a POST due, so a backlog can leave in several small ones.

**§Operational §5, and *Open questions* 4, which this answers.** Measured on the bundle's ClickHouse with 36 refused inserts: settings do keep the row's text out, so nothing is left for Manuel to accept. Both are needed. Two `query_masking_rules` clean the two messages that quote a row, a constraint's and a value's that does not parse, in the server's own log, `system.errors`, `system.query_log` and the answer. `system.text_log` keeps a message's arguments in columns no rule reaches (`value1` to `value10`), so it takes fatal lines alone; the errors stay, masked, in the server's log at `warning`. Another version of ClickHouse is to be measured again.

**§Operational §6.** `MATERIALIZE TTL` rewrote every part, with or without expired values in it. The restore takes longer by that, and needs free disk of about the size of the two tables. A mutation counts as failed after six readings in a row, five seconds apart, that show a failure. Its reason can quote a stored row, so `restore.sh` prints the error's number and name alone. When the script cannot delete the clear archive it still applies the 365 days, names the archive and starts nothing.

**Acceptance criteria.** cmdline_ac_001's generator makes 100 000 lines of hostile text, 100 000 scripts and 25 000 known forms; the two bounds cmdline_ac_002 asks of those lines are asserted there. cmdline_ac_007 logs at `trace` through the agent's own `log.level`, since the agent reads no `RUST_LOG`. cmdline_ac_012's bundle case reads `system.text_log`'s `value` columns too.

**Effect on other documents, added:** ADR-0015, SPEC-023 and SPEC-032, by their amendments of 2026-12-25, for the api's view. SPEC-030 and SPEC-035, where they say that the command line is not captured: it is captured, and no rule or correlation reads it. `docs/operations/install.md` (the messages of exit 9), `configuration.md` (the period of class 1007), `docs/product/sizing-note.md` and `validation-plan.md` (the second session), and `docs/engineering/agent-operations.md` (the elevated gate's tests).

Status stays `Accepted`. Claude Code's, under CLAUDE.md, *Decision authority*.

## Amendment 2026-12-29: where a command of PowerShell ends

**What surfaced it.** Debt #209, due before the first rule over the command line (roadmap §B3): the three forms of the Amendment 2026-12-25, §Data contracts §1, 4, in which a rule that hides words by their position went past the end of its command and hid the next one. A command of PowerShell itself has no line of its own, so nothing else would show it. The three were closed first; then one round of attack on the same property, "no text of a second command is hidden, unless it is itself a secret the list names", found the points marked *(found)*.

**What changes in what is hidden.** R1 to R5 and their tables stay word for word. Where their commands end does not, and with it what a line shows:

- *It shows now, and was hidden:* the command that follows one with a secret, in the forms of 1 to 4 below; the name of a command in brackets that gives a value (5); and a bracket, a quote or a comment's sign that a mark used to take with it (6).
- *It shows now, and can be a piece of a password:* what stands after a `;`, a `|` or a line break of the password's own, in quotes that PowerShell does not get, as in `"Hun;ter 2"`, unless it is such a word as the next point names. PowerShell runs it as a command, and nothing tells it from one. *What is not hidden* says so already of an operator that the shell itself would read. PowerShell accepts such a line and starts its first command with the piece before the sign.
- *It stays hidden, though it stands after an operator,* against the first point of *What no rule hides*: one word with a digit in those quotes, as in `"Hun;ter2"` (*A password with a sign in it*).

**§Data contracts §1, *How the line is read*, 2 and 3: where a command ends.**

1. **A bracket that closes ends the commands that began inside it.** It is a `)` or a `}` that PowerShell sees as one: not in quotes, in a comment, in a here-string, after `--%` or in the name of `${name}`. A word ends with it, so `x}second.exe` is two. After the block of an `if` another statement comes; after brackets inside a command, the command around them goes on. So `if(1){net user bob Hunter2} second.exe a` and `second.exe (net user bob Hunter2) a` keep `second.exe a`, and in `net user (gc u.txt) Hunter2` the password still goes. This holds only in a script in which each bracket that closes has one to close. PowerShell runs nothing of any other, and it is read as before, so `{ net user bob Hun}ter2 }` still hides the whole password. One that opens and never closes ends nothing, in a cut line and in any other: the two are read alike, so that a second application still changes nothing.
2. **Quotes that PowerShell's command line takes away keep nothing from it.** `powershell -c net user bob "Hunter2;second.exe a"` gives PowerShell a `;` outside quotes. In such quotes an operator, a line break and a bracket that closes now end the command, and what is hidden before them ends there. A `&` ends nothing for `powershell`, to which it is an error, and does for `pwsh`. A script in one pair of quotes, `-c "a;b"`, was right already. When a bracket of the script has none to pair with, those in such quotes that hold no blank count for none, since they may be a password's: `"Hun(ter2"`. In a script of `cmd` the same holds for the PowerShell that it starts, and an unquoted `;` ends a command there too *(found)*.
3. **A comment that touches a redirection is one.** After `2>&1#` PowerShell reads a comment to the end of the line, so a comma or a bracket in it opens nothing. In the same way, a `#` right after `$name` begins a comment in an expression and not in an argument *(found)*.
4. **More ends of the same kind** *(found)*. In `cmd`, the `)` before an `else` or a `do`: `if 1==2 (net user bob Hunter2) else second.exe a`. The name after `function`, `filter` or `workflow` starts no program, where PowerShell reads one of these at a statement's beginning: `function rasdial {second.exe a b c}`. As an argument, a path or the next command of a pipe it is a word like any other, and in `docker exec filter net user bob Hunter2` the password goes. A quote in `<# #>`, and one inside the `$( )` of a text in quotes, opens or closes nothing outside. A variable before a bracket in such a text, `$$(`, `$?(` or `$^(`, begins no `$( )`. When nothing closes one of a script, which a password may hold, the whole script is read as if none of its texts had any: PowerShell runs nothing of it.

**The same, 4 (*Read again*).** The word of 2 stays whole, and what it holds in quotes is read again, as before. The script is also read once as PowerShell gets it, its words joined without those quotes, so that a secret goes though the words of its command stand in different ones. This is done when those quotes hold an operator, a bracket or a line break that counts for PowerShell, or when they hold a blank and a bracket closes somewhere in the script. It takes one of the six depths: in such a script the parts are read again up to five times, one inside another, and no more. At the deepest level it is not done. A PowerShell inside a script that is read so already is a program of that script, and has no second reading of its own. So a unit is still read once at each of seven depths at most, and the bound of 56 and its proof stay.

**What no rule hides, two points more.**

- *Point 5.* **The name of a command in brackets that gives a value** *(found)*: `net user bob $(second.exe a)` leaves `$(second.exe` and hides `a`, as before. The name of a command is text of another command and no secret. Its arguments may be one, `(echo Hunter2)`, and stay hidden. `(Hunter2)` alone goes whole.
- *Point 6.* **What parts two commands,** so that the next pass reads the line as this one did: a bracket as in 1, and the signs with which a comment, a here-string or `--%` begins and ends; not a `#` in the middle of a word, which may be a secret's. In quotes that PowerShell does not get this holds, for its own quotes too, only where they hold another sign of 2: `"it's"` goes whole. Two exceptions: the word that goes whole though a sign is in it (next paragraph), and a line with more than 256 marks, where one or two units between two of them can go (*How it is replaced, and the bound*, 2).

**A password with a sign in it.** In quotes that are taken away, a sign may be one of the password's own: `powershell .\a.ps1 -Password "Hun;ter2"`. PowerShell ends the command there and the line fails, but the password is in it. So when all that follows the sign, a bracket that closes among them, in those quotes is one word of letters, digits and `!#*+?@_~^` with a digit in it, the word goes whole; the rule that hid it ends with it, and what comes after the quotes stays. Of the 2005 commands of a Windows PowerShell 5.1 one has such a name, `TabExpansion2`, which completes what is typed. A program that starts so has a line of its own, and a function or an alias that the line defines shows where it does. At the very end of a line that was cut, such a word goes without a digit too, since the cut may have taken it. What is joined to the quotes is of the word: `"Hun;ter2"x`.

**Superseded in the Amendment 2026-12-25, §Data contracts §1.** In 2: "In PowerShell, the bracket that closes a block can go with the words after a command like `rabbitmqctl add_user`", which 6 ends; and "In quotes a line break is part of the word", which does not hold in quotes that PowerShell does not get. All of 4, whose three forms are closed. Their vectors' group, "what still hides a second command", is gone from the fixture: the three stand with what is right in the groups of 1 to 3.

**Figures.** The fixture has 1286 vectors, 453 with nothing hidden: the three just named changed, and 179 are new. 20 earlier ones changed, each by a bracket or a comment's or a here-string's sign that now stays; no secret shows in them that was hidden. PowerShell's own parser read 32 000 generated scripts, half of them word by word with quotes that are taken away. Of 222 354 words of harmless commands, 388 of them inside one that takes a secret, the rules hid 19 965 before and 30 now, 24 of these in scripts with such quotes. 39 secrets that were hidden now show: 31 in scripts that PowerShell refuses, and 8 after a `--%` in the same line, where PowerShell starts nothing and the words are text for the program before it. The most units read for each unit of a line was 6.5 there. A second comparison took the known forms of cmdline_ac_001 with any sign in their secret: 48 000 lines, 36 175 of them accepted by PowerShell's parser. Before, the whole secret was hidden in 44 392. A piece of one shows now that did not in 560 lines, 266 of them accepted: in each of these the password has a `;`, a `|` or, for `pwsh`, a `&` in quotes that PowerShell does not get, and what follows it is no word with a digit. None is a line of `cmd` alone. That a second application changes nothing holds as before.

**What is still open.**

- **The arguments of a command in brackets** (5): `net user bob $(second.exe a b)` hides `a b`. They cannot be told from a secret. The name, the switches, a whole address and the marker stay.
- **An expression in the place of a secret,** `net user bob ([X]::Y('a'))`, goes, but for its quotes and brackets: it is no command to PowerShell.
- **Quotes that are taken away and begin or end in the middle of a text of PowerShell,** as in `'a'"b}'`. A mark can take one of the text's quotes, and the next pass then reads what follows as before this amendment.
- **A shell that PowerShell or `sh` starts,** `powershell -c "powershell -c net user bob 'x;second.exe a'"`, and what `ssh` and `wsl` pass on in quotes: the outer line hides the second command. The inner PowerShell or `sh` has a line of its own, which does not; what `ssh` and `wsl` pass on runs outside this Windows.
- **`$( )` and `( )` in a script of `sh`:** the words after them can still go. What `sh` starts there has a line of its own.
- **A script with a bracket that closes none** is read as before (1). PowerShell runs none.

Status stays `Accepted`. Ratified by Manuel on 2026-12-29 ("sí a la #209"): it changes what the list he ratified on 2026-12-25 hides.

## References

- [ADR-0020](../adr/0020-process-command-line-and-user.md), [ADR-0006](../adr/0006-cges-ocsf-alignment.md), [ADR-0008](../adr/0008-etw-crate-selection.md), [ADR-0009](../adr/0009-event-delivery-and-buffer.md), [ADR-0010](../adr/0010-agent-privilege-model-mvp.md), [ADR-0011](../adr/0011-cges-process-activity-v0-1.md), [ADR-0012](../adr/0012-normalize-before-correlate-pipeline.md), [ADR-0015](../adr/0015-readonly-clickhouse-reader-in-api.md), [ADR-0019](../adr/0019-cges-authentication-v0-1.md).
- [SPEC-005](SPEC-005-agent-process-telemetry-windows-etw.md), [SPEC-017](SPEC-017-agent-capture-normal-run-path.md), [SPEC-019](SPEC-019-agent-network-telemetry-windows-etw.md), [SPEC-020](SPEC-020-agent-logon-telemetry-windows-security-log.md), [SPEC-018](SPEC-018-detection-read-model-arrival-cursor.md), [SPEC-030](SPEC-030-detection-network-logon-and-process-pack.md), [SPEC-023](SPEC-023-production-deployment.md), [SPEC-024](SPEC-024-agent-installer-service.md), [SPEC-032](SPEC-032-event-explorer.md), [SPEC-036](SPEC-036-agent-silence-alert.md), [SPEC-037](SPEC-037-response-channel.md).
- [handoff-37](../handoff-session-37.md) — gate 2, the "si" to the first list, P1 to P6; [validation plan](../product/validation-plan.md) — E12; [roadmap](../product/roadmap.md) §B2, §B3 and *The order to the AI-native SOC*; [threat model](../security/threat-model.md), its Amendment 2026-10-13.
- Microsoft Learn, [Configuring and Starting a SystemTraceProvider Session](https://learn.microsoft.com/en-us/windows/win32/etw/configuring-and-starting-a-systemtraceprovider-session) and [Acquiring high-resolution time stamps](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps).
