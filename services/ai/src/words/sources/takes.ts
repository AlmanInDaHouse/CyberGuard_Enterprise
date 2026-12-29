// Switches that read as ordinary words, each with the programs that take it: they pass only after one of
// them. A row of such words anywhere would be a sentence. What stays in lists.mjs's SWITCHES and is not
// here passes after any program, a renamed one among them, and no word of it is a verdict.
const w = (text: string) => text.split(/\s+/).filter(Boolean);

export const TAKES = Object.fromEntries(
  Object.entries({
    net: `/add /delete /active /domain /domains /persistent /expires /times /passwordchg /passwordreq /fullname /comment
    /homedir /scriptpath /workstations /maxpwage /minpwage /minpwlen /lockoutthreshold /smartcard /all /ad`,
    schtasks:
      "/create /query /run /end /change /delete /xml /disable /enable -create -change -run -tn -tr",
    whoami: "/all /priv /groups /upn /fqdn /logonid",
    runas: "/netonly /profile /noprofile /env /smartcard",
    bcdedit:
      "/set /enum /deletevalue /copy /export /import /default /timeout /store /delete /create /debug",
    reg: "/reg",
    msiexec:
      "/package /update /log /promptrestart /forcerestart /ju /jm /ihttp /ihttps -package -update",
    bitsadmin:
      "/create /reset /cancel /complete /resume /list /transfer /setcredentials /setpriority",
    icacls: "/reset /grant /deny /remove /setowner /findsid /restore /save /verify /inheritance",
    cmdkey: "/list /generic /delete /add /smartcard",
    nltest:
      "/dsgetdc /dclist /domain_trusts /all_trusts /trusted_domains /sc_query /whowill /finduser /dcname /parentdomain",
    gpupdate: "/force /target /wait /logoff",
    gpresult: "/scope",
    wmic: "/node /format /namespace /append /value /privileges /failfast",
    certutil:
      "-addstore -delstore -importpfx -exportpfx -verifystore -dump -ping -config -store -all /all /urlcache /split /verifyctl",
    ipconfig: "/all /release /renew /flushdns /registerdns /displaydns",
    robocopy: "/move /purge /copyall",
    shutdown: "/shutdown /restart /logoff /hibernate /hybrid /firmware /abort",
    explorer: "/select /root /separate",
    vssadmin: "/all /maxsize",
    wbadmin: "-keepVersions",
    reagentc: "/disable",
    esentutl: "/vss",
    dism: "/Disable-Feature /FeatureName",
    mpcmdrun: "-RemoveDefinitions -All",
    wevtutil: "/enabled /maxsize /ms",
    auditpol: "/clear /remove",
    logman: "-ets",
    winrs: "/remote -remote",
    winrm: "/remote -remote",
    dsmod: "-addmbr",
    rdrleakdiag: "/fullmemdmp",
    desktopimgdownldr: "/lockscreenurl",
    procdump: "/ma /mm /mp /accepteula",
    psexec: "/accepteula",
    paexec: "/accepteula",
    certreq: "-Post /Post",
    powershell: `-DumpCreds /NoProfile /nop /enc /enco /encod /encoded /encodedc /encodedcommand --ec --enc --encodedcommand
    /wi /win /wind /windo /window /windowst /windowsty /windowstyl /windowstyle`,
    tasklist: "/all",
    driverquery: "/all",
    csc: "/target /out /reference /unsafe /optimize /noconfig /fullpaths /nologo /platform /debug",
    msbuild: "/property /target /verbosity",
    openssl: "-in -out -text -accept -connect -days -export -login -all -key -cipher",
    installutil: "/uninstall /unregister /register",
    git: `--author --pretty --oneline --stat --cached --staged --amend --rebase --branch --depth --tags --prune --all --global
    --show --list --name --mode --search --remove --source --exact --include --exclude`,
    docker: `--name --namespace --container --image --rm --detach --interactive --tty --env --volume --mount --network --publish
    --privileged --entrypoint --workdir --restart --label --tag --format --pull --push --platform --all --filter`,
    npm: "--save --production --global --workspace --mode --watch --prefix --build --run --all --registry --filter --recursive",
    cargo: "--release --target --features --locked --offline --workspace --all --build",
    winget: "--exact --source --scope --id --manifest --search --list --all --query --name",
    kubectl: "--namespace --container --image --all --show --watch --name",
    aws: "--name --value --type --region --bucket --recursive --acl --profile --query --include --exclude",
    az: "--id --subscription --query --name --all",
    rclone: "--include --exclude --progress --stats --recursive --interactive",
    curl: `--head --include --resolve --negotiate --ntlm --anyauth --basic --insecure --location --header --request --data --form
    --compressed --retry --fail --referer --cookie --output --data-ascii
    -LO -kO -fO -JO -OL -OJ -OJL -OLJ -Os -sLO -fLO -kLO -JLO -sSO -LsO -fsO -ksO -sfO -LfO -skO -LkO -sSLO -fsSLO -fsSL
    -sT -kT -skT -ksT -sST`,
    ssh: "--mode -NR -NL -ND -NfR -fNR -fND -fNL -NTR -NTD -NTL -D1080 -scp -sftp",
    python: "--target --list",
    "manage-bde":
      "-status -add -remove -protectors -lock -unlock -on -off -pause -resume -forcedismount -recoverypassword -recoverykey -startupkey -tpm",
    nuget: "-source -apikey -outputdirectory",
    netdom: "/domain /add /delete /reboot",
    cipher: "/w",
    anydesk: "--plain --play --remove --status",
    rustdesk: "--remove --status",
    cloudflared: "--name --no-autoupdate",
    ngrok: "--region --label --log",
    chrome: "--app --mode --annotation --database --release --profile",
    psql: "--list --set",
    tailscale: "--login --reset",
  }).map(([k, v]) => [k, w(v)]),
);

/** Switches that a program above takes and that pass after any other as well: they say what is done. */
export const ANYWHERE = w("/add /delete /create /domain --user --type --log --region -connect");

/** Switches of the hand-made list that no program here needs and that read as words: they pass nowhere. */
export const NOWHERE =
  w(`/safe /tamper /notify /complete /all -all /end /value /append /import /export /default /output /active /domains
  -start -stop -remove -add -delete -install -uninstall -login -accept -target -targets -register -unregister
  --yes --no --all --allow --deny --show --search --list --status --remove --play --plain --wait --id --exact --source --scope --name
  --raw --text --print --mode --save --run --build --release --format --filter --query --profile --label --tag --author`);

/** A name's beginnings, from `shortest` on: PowerShell takes any that is one parameter's alone. */
const cut = (name: string, shortest: string): string[] =>
  Array.from({ length: name.length - shortest.length }, (_, k) =>
    name.slice(0, shortest.length + k),
  );
const EXCLUSIONS = [
  ...cut("ExclusionPath", "ExclusionPa"),
  ...cut("ExclusionProcess", "ExclusionPr"),
  ...cut("ExclusionExtension", "ExclusionE"),
  ...cut("ExclusionIpAddress", "ExclusionI"),
];
const BY_NUMBER = w("ThreatIDDefaultAction_Ids ThreatIDDefaultAction_Actions");
const OF_A_COMPUTER = w("Comp Compu HostName");
/**
 * Parameters of gathered commands that the gathering does not bring: those with a `_`, those that the
 * registry's provider adds while a command runs, those of a later PowerShell, and the short forms of the few
 * that the rules read.
 */
export const PARAMS_MORE: Readonly<Record<string, readonly string[]>> = {
  "Set-ItemProperty": ["Type"],
  "New-ItemProperty": ["Type"],
  "Add-MpPreference": [...BY_NUMBER, ...EXCLUSIONS],
  "Set-MpPreference": [
    ...BY_NUMBER,
    ...EXCLUSIONS,
    ...cut("DisableRealtimeMonitoring", "DisableRea"),
  ],
  "Invoke-WebRequest": ["Form"],
  "Invoke-RestMethod": ["Form"],
  "Invoke-Command": OF_A_COMPUTER,
  "New-PSSession": OF_A_COMPUTER,
  "Enter-PSSession": OF_A_COMPUTER,
  "Invoke-WmiMethod": OF_A_COMPUTER,
  "Invoke-CimMethod": OF_A_COMPUTER,
};

/** Commands of modules this computer's Windows does not hold: what they take, by hand. */
export const PARAMS_BY_HAND = {
  "^(?:Get|Set|New|Add|Remove|Unlock|Enable|Disable|Reset)-AD": `Identity Filter LDAPFilter Properties SearchBase SearchScope Server Credential
    ResultSetSize Members Name SamAccountName AccountPassword NewPassword Enabled PassThru Path TrustedForDelegation
    ServicePrincipalNames MemberOf Recursive Force Reset`,
  "^(?:Install|Find|Save|Update)-(?:Module|PackageProvider|Script)$": `Name Scope Repository AllowClobber MinimumVersion RequiredVersion Force
    SkipPublisherCheck Path`,
  "^(?:Get|New|Set|Add|Search)-(?:Mailbox|Inbox|Management)": `Identity Mailbox FilePath Name ForwardTo ForwardSmtpAddress
    DeliverToMailboxAndForward AccessRights User Role SearchQuery TargetMailbox`,
  "^Import-PSSession$": "Session AllowClobber DisableNameChecking",
  "^Remove-Service$": "Name InputObject",
  "^(?:Uninstall|Remove)-WindowsFeature$":
    "Name Restart Remove IncludeManagementTools ComputerName",
  "^Remove-WB(?:BackupSet|Catalog)$": "KeepVersions DeleteOldest BackupTarget Force",
  "^(?:Get|New)-GP": "Name All Domain Server Target LinkEnabled Enforced ReportType Path Guid",
};
