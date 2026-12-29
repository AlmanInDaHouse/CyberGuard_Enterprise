/**
 * The words of the forbidden list (`sources/forbidden.ts`) that the list keeps, each with its only
 * place and its reason (SPEC-038 §Data contracts §1, ADR-0024 §4). The build stops for a forbidden
 * word that is neither here nor in `sources/left-out.json`, and for one of these that nothing needs.
 */
export interface Exception {
  /** The kind of the list, with its tool: `after net`. One group stands for every tool of `takes`. */
  kind: string;
  /** Where the word may stand. */
  where: string;
  /** In lower case, without the signs that lead it. */
  words: string[];
  why: string;
}

const group = (kind: string, where: string, words: string | string[], why: string): Exception => ({
  kind,
  where,
  words: typeof words === "string" ? words.split(/\s+/).filter(Boolean) : words,
  why,
});

export const EXCEPTIONS: readonly Exception[] = [
  group(
    "path",
    "a path's part",
    "windows system temp tasks media public programs",
    "folders the rules name, or that hold them: `exec_from_suspicious_folder`, `exec_from_startup_folder`, `staged_payload_execution`, `system_binary_masquerading`",
  ),
  group(
    "path",
    "a path's part",
    "microsoft office root documents locallow installer update application google explorer default user music code tools network word outlook samsung amazon spotify en",
    "folders of Windows, of a profile and of common software, without which every ordinary path reads as unknown",
  ),
  group(
    "path",
    "a registry path's part",
    "software sam security policies startupapproved safeboot open command print",
    "the keys where persistence, a stolen SAM and a stolen file association are seen",
  ),
  group(
    "path",
    "a path's part",
    ["keepass password safe 2"],
    "the folder of KeePass, the name of a program",
  ),
  group(
    "switch",
    "after its dash or slash, any program",
    "command file en con",
    "PowerShell's own command line: an encoded or hidden PowerShell is told by it, a renamed one too",
  ),
  group(
    "operator",
    "in PowerShell, with a value before it",
    "in is as and or not",
    "its operators; two never stand side by side",
  ),
  group(
    "switch",
    "after its dash or slash, any program",
    "user username password token key del start stop install service update server output",
    "what a remote-access tool nobody knows is installed with. A switch that names a secret has its value hidden, a listed word too",
  ),
  group(
    "takes",
    "after its dash or slash, after the program that takes it",
    "all change update login in out data on off",
    "`vssadmin … /all`, `schtasks /change`, `openssl -in`, `curl --data`",
  ),
  group(
    "param",
    "after the PowerShell command that takes it",
    "user username password key all confirm credential file command update service server start stop",
    "the parameters of PowerShell's own commands",
  ),
  group(
    "takes",
    "after its dash or slash, after the program that takes it",
    "output",
    "`curl --output`: the file it brings is kept, and `windows_tool_downloads_file` reads it",
  ),
  group(
    "switch",
    "after its dash or slash, any program",
    "write",
    "`--fork --write`, by which `credential_memory_dump_command` knows a tool that dumps `lsass` under any name",
  ),
  group(
    "takes",
    "after its dash or slash, after the program that takes it",
    "domain_trusts all_trusts trusted_domains",
    "`nltest`'s discovery of a domain: the name of the switch is Windows' own and holds *trust*",
  ),
  group(
    "command",
    "the place of a command",
    "at del if for start where more explorer cat",
    "programs of Windows that a chain of commands names without `.exe`",
  ),
  group(
    "bare",
    "anywhere",
    "safetykatz",
    "`credential_theft_tool` names the program; its name holds *safe*",
  ),
  group(
    "after net",
    "after `net`",
    "user use start stop administrators usuarios server yes no",
    "`net user … /add`, `net localgroup Administrators … /add`, `net stop`: the words are the command",
  ),
  group("after sc", "after `sc`", "start stop", "`sc stop WinDefend`"),
  group(
    "after sc",
    "after `sc`",
    "failure command",
    "`sc failure … command= …`: a service that runs a command when it fails",
  ),
  group(
    "after nssm",
    "after `nssm`",
    "install application",
    "`nssm install`, `nssm set … Application`: any program made a service",
  ),
  group(
    "after reg",
    "after `reg`",
    "start",
    "`/v Start /d 4`: how a service is turned off for good",
  ),
  group("after logman", "after `logman`", "stop", "`logman stop EventLog-Security`"),
  group(
    "after schtasks",
    "after `schtasks`",
    "highest system",
    "a task that runs as SYSTEM with the highest privileges",
  ),
  group(
    "after vssadmin",
    "after `vssadmin`",
    "shadow",
    "`create shadow` comes before a copy of the directory's database",
  ),
  group("after wbadmin", "after `wbadmin`", "get start stop", "its verbs"),
  group(
    "after bcdedit",
    "after `bcdedit`",
    "default no yes on off",
    "`recoveryenabled no` is the act itself",
  ),
  group(
    "after bcdedit",
    "after `bcdedit`",
    "ignoreallfailures",
    "`bootstatuspolicy ignoreallfailures`: the repair at start-up turned off, as `recoveryenabled no` does",
  ),
  group("after wmic", "after `wmic`", "get service where", "its verbs"),
  group(
    "after netsh",
    "after `netsh`",
    "on off in out allow any public private key start stop program exception no yes",
    "a firewall turned off or opened: `state off`, `action=allow`",
  ),
  group(
    "after netsh",
    "after `netsh`",
    "allowinbound",
    "`firewallpolicy allowinbound`: what comes in is let through",
  ),
  group("after certutil", "after `certutil`", "root", "a certificate added to the root store"),
  group(
    "after wevtutil",
    "after `wevtutil`",
    "security system application",
    "the log that is cleared",
  ),
  group(
    "after icacls",
    "after `icacls`",
    "todos usuarios administrators system",
    "who gets the right",
  ),
  group(
    "after mshta",
    "after `mshta`",
    "close about",
    "an inline script's `window.close` and `about:`",
  ),
  group(
    "after powershell",
    "after `powershell`",
    "bypass stop administrators highest system if return",
    "`-ExecutionPolicy Bypass`, a task's principal and the script's own words",
  ),
  group(
    "after powershell",
    "after `powershell`",
    "start",
    "`-Name Start -Value 4`: how a service is turned off for good",
  ),
  group(
    "after powershell",
    "after a command of PowerShell's that takes the parameter, the two as one entry",
    [
      "defaultinboundaction allow",
      "defaultinboundaction:allow",
      "lowthreatdefaultaction allow",
      "moderatethreatdefaultaction allow",
      "highthreatdefaultaction allow",
      "severethreatdefaultaction allow",
      "unknownthreatdefaultaction allow",
      "threatiddefaultaction_actions allow",
    ],
    "the firewall and Defender told to let through: `firewall_turned_off`, `antivirus_turned_off`, `antivirus_exclusion_added`",
  ),
  group(
    "after powershell",
    "after `powershell`",
    "user",
    "ADSI's `Create('User', …)`: an account made",
  ),
  group("after dsadd", "after `dsadd`", "user", "`dsadd user`: an account of the domain made"),
  group("after winscp", "after `winscp`", "open", "`open sftp://…`: where the files are sent"),
  group("after cmd", "after `cmd`", "if in on off for start del else", "cmd's own words"),
  group("after docker", "after `docker`", "up start stop login", "its verbs"),
  group("after msiexec", "after `msiexec`", "all", "`ADDLOCAL=ALL`"),
  group(
    "member",
    "after a `.` or `::`",
    "start open write close content keys default document username",
    "methods and properties of .NET and COM: `Process.Start`, `Document.ActiveView`",
  ),
  group("member", "after a `.` or `::`", "stop", "`(Get-Service WinDefend).Stop()`"),
  group("variable", "after its `$`", "true false", "`-Confirm:$false`, `$true` as a value"),
  group(
    "environment",
    "between `%`",
    "username",
    "`%USERNAME%`, the variable's name and not the user's",
  ),
  group("scheme", "before `://`", "file", "the scheme of a file's address"),
  group(
    "letter",
    "after its dash or slash",
    "a i",
    "every letter is a switch of some program; an event has six at most, in their order, and they spell no word",
  ),
  group(
    "files",
    "a file's name, with its ending",
    "at.exe change.exe explorer.exe label.exe more.com print.exe where.exe write.exe",
    "programs of Windows: with its ending the name is the file's",
  ),
  group(
    "files",
    "a file's name, with its ending",
    "es.dll security.dll system.dll",
    "libraries of Windows, which a program loads or `rundll32` runs",
  ),
  group(
    "files",
    "a file's name, with its ending",
    "outlook.exe",
    "the Office rules name it as the parent",
  ),
  group(
    "files",
    "a file's name, with its ending",
    "code.exe go.exe spotify.exe ninja.exe make.exe kitty.exe everything.exe",
    "programs of common software; the name without its ending does not pass",
  ),
  group(
    "files",
    "a file's name, with its ending",
    "server.js",
    "the file that a program of Node's is most often started from",
  ),
  group(
    "domain",
    "as a domain",
    `microsoft.com windows.com office.com outlook.com hotmail.com windows.net core.windows.net
    blob.core.windows.net file.core.windows.net time.windows.com`,
    "Microsoft's own: Windows, its updates, its mail and its cloud, which every computer reaches",
  ),
  group(
    "domain",
    "as a domain",
    `google.com youtube.com gmail.com android.com drive.google.com docs.google.com sites.google.com
    time.google.com`,
    "Google's own, for its browser, its mail and the files it holds",
  ),
  group(
    "domain",
    "as a domain",
    "amazon.com amazon.es aws.amazon.com",
    "Amazon's shop and its cloud",
  ),
  group(
    "domain",
    "as a domain",
    `facebook.com facebook.net instagram.com twitter.com linkedin.com medium.com yahoo.com apple.com
    samsung.com paypal.com ebay.com ebay.es netflix.com spotify.com`,
    "well-known companies, whose name is also a password people choose: a domain made to look like one is told by it",
  ),
  group(
    "domain",
    "as a domain",
    "file.io we.tl files.catbox.moe temp.sh media.discordapp.net files.slack.com",
    "public places from which a file is fetched, or to which one is taken",
  ),
  group(
    "domain",
    "as a domain",
    "is.gd",
    "a public service that shortens an address, and hides where it leads",
  ),
  group("domain", "as a domain", "any.run", "a public service that runs suspicious files"),
  group("domain", "as a domain", "one.one.one.one", "the name of Cloudflare's public DNS"),
  group(
    "domain",
    "as a domain",
    "example.com example.org example.net",
    "reserved for examples, which the tests use",
  ),
  group(
    "tld",
    "inside `<domain tld=>`",
    "ai al am as at be by de do es in is it la li me my no si so to us",
    "the ending of a country's domains: which country is a sign, and none stands as a word",
  ),
  group(
    "tld",
    "inside `<domain tld=>`",
    `info cat app page cloud media company team network software games game work wang kim red
    blue pink black green ninja school university doctor music events gold baby family dog house tools computer love sexy sex
    berlin london paris madrid barcelona`,
    "a public ending of domains: the cheap ones are a sign, and none stands as a word",
  ),
  group(
    "tld",
    "inside `<domain tld=>`",
    "internal home private test example invalid",
    "an ending of names inside a network or reserved, which says that the domain is not a public one",
  ),
  group(
    "extension",
    "after a name, or inside `<path extension=>`",
    "cat application go one ai key data temp old a so",
    "a file's ending: what kind of file it is",
  ),
];
