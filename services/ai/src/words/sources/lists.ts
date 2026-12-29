// The short hand-made lists. All of it is public: names of software, switches of its tools, public
// domains. A blank separates entries; a `_` inside a folder's or a phrase's name stands for a blank.
// What the rules over the command line read (SPEC-040) is in the list of its tool: rules.ts stops the build
// for a word of theirs that no list has. Where one says yes or no to the model (`Allow` after PowerShell), it
// stands there with the name it is given to, as one entry: alone it does not pass.
const w = (text: string) => text.split(/\s+/).filter(Boolean);
const spaced = (text: string) => w(text).map((x) => x.replaceAll("_", " "));

/** Program names of common software, without `.exe`. */
export const COMMON_PROGRAMS = w(`
winword excel powerpnt outlook onenote onenotem msaccess mspub visio winproj lync teams ms-teams msteams OneDrive
OneDriveStandaloneUpdater FileCoAuth OfficeClickToRun OfficeC2RClient msedge msedgewebview2 MicrosoftEdgeUpdate
elevation_service identity_helper cookie_exporter notification_helper pwahelper chrome GoogleUpdate GoogleCrashHandler
GoogleCrashHandler64 updater firefox pingsender plugin-container maintenanceservice brave opera vivaldi iexplore
AcroRd32 Acrobat AcroCEF RdrCEF AdobeARM armsvc AdobeCollabSync FoxitReader FoxitPDFReader SumatraPDF 7z 7zFM 7zG
7za WinRAR rar unrar winzip32 winzip64 vlc notepad++ Code code-tunnel devenv ServiceHub node npm pnpm yarn npx
python python3 pythonw py pip conda java javaw javac gradle mvn dotnet nuget go cargo rustc rustup git git-bash
git-remote-https sh zsh ssh ssh-agent ssh-add ssh-keygen scp sftp sshd putty plink pscp psftp winscp filezilla
docker dockerd com.docker.backend Docker_Desktop kubectl helm terraform aws az gcloud gh vagrant packer ansible
VBoxManage VirtualBox VBoxHeadless vmware vmware-vmx vmtoolsd vmrun qemu-img slack Discord zoom Zoom CptHost
Telegram WhatsApp Signal Skype spotify steam steamwebhelper Dropbox DropboxUpdate googledrivesync GoogleDriveFS
Box megasync rclone winget scoop choco msbuild cmake ninja cl link nmake gcc g++ make perl ruby php php-cgi
httpd nginx tomcat9 w3wp iisexpress appcmd sqlservr sqlagent sqlcmd sqlwriter sqlbrowser osql bcp ssms mysql
mysqld mysqldump mariadb psql postgres pg_dump mongod mongo mongosh redis-server redis-cli oracle sqlplus tnslsnr
clickhouse MsMpEng NisSrv MpCmdRun MpDefenderCoreService MsSense SenseIR SenseCncProxy SenseNdr mssense
SecurityHealthUI AvastSvc avgsvc bdagent ekrn egui mcshield mfemms ccSvcHst SentinelAgent CSFalconService
CSFalconContainer CylanceSvc SophosHealth SavService cb RepMgr xagt TmListen ntrtscan QualysAgent TaniumClient
cg-agent cg-setup sysmon sysmon64 procexp procexp64 procmon procmon64 autoruns autorunsc tcpview PsExec PsExec64
PsExesvc PAExec psinfo pslist pskill psloggedon psservice pspasswd sdelete sdelete64 handle strings sigcheck
accesschk procdump procdump64 livekd wireshark tshark dumpcap nmap ncat nc nc64 netcat putty kitty mobaxterm
teamviewer teamviewer_service AnyDesk rustdesk mstsc msrdc rdcman tvnserver winvnc vncviewer LogMeIn g2mcomm
bomgar-scc ScreenConnect.WindowsClient ScreenConnect.ClientService NinjaRMMAgent AteraAgent SplashtopStreamer
Everything ShareX Greenshot obs64 audacity gimp-2.10 inkscape blender AutoHotkey Sideloadly wps et wpp soffice
soffice.bin swriter scalc simpress thunderbird mailspring Postman insomnia figma_agent Figma Notion 1Password
Bitwarden KeePass KeePassXC LastPass NordVPN openvpn openvpn-gui wireguard FortiClient FortiTray GlobalProtect
PanGPA PanGPS vpnui vpnagent csc_ui CiscoCollabHost ZSATray ZSATunnel cloudflared ngrok tailscale tailscaled
igfxEM igfxCUIService nvcontainer NVDisplay.Container nvsphelper64 NvTelemetryContainer RtkAudUService64
RAVCpl64 RtkNGUI64 IntelCpHDCPSvc jhi_service LMS atiesrxx atieclxx AMDRSServ RadeonSoftware DellSupportAssist
SupportAssistAgent DellUpdate HPSupportAssistant LenovoVantage-(GenericMessagingAddin) ImController AsusUpdate
MSOSYNC SDXHelper msoia msotd olk ShellExperienceHost StartMenuExperienceHost SearchHost SearchApp SearchUI
TextInputHost LockApp Widgets WidgetService PhoneExperienceHost CrossDeviceService CrossDeviceResume YourPhone
WindowsTerminal wt OpenConsole pwsh Microsoft.Photos Photos CalculatorApp Calculator SystemSettings WinStore.App
HxOutlook HxTsr HxCalendarAppImm GameBar GameBarFTServer Video.UI Music.UI Cortana backgroundTaskHost MoUsoCoreWorker
MusNotification MusNotifyIcon UsoClient TiWorker TrustedInstaller sedlauncher WaaSMedicAgent CompPkgSrv dllhost
MicrosoftSecurityApp WmiApSrv wbemcons mofcomp wordpad mspaint SnippingTool PaintStudio.View write msxsl
VBCSCompiler PerfWatson2 vstest.console testhost cvtres mscorsvw ngen RegAsm RegSvcs InstallUtil dfsvc
CollectGuestLogs WaAppAgent WindowsAzureGuestAgent amazon-ssm-agent gc_worker AzureConnectedMachineAgent himds
dcdiag netdom repadmin dsget dsadd dsmod dsrm csvde ldifde iisreset quser qwinsta rwinsta query logoff tskill tscon dfsutil
mc wget curl jq fzf rg tar gzip unzip zip openssl gpg gpg-agent makensis setup-x86_64 unins000 uninst
MicrosoftEdgeWebview2Setup OfficeSetup vcredist_x64 vc_redist.x64 MSTeamsSetup`);
/**
 * Programs of Windows' own optional features, Hyper-V and the Windows Subsystem for Linux, which a clean medium
 * leaves off and many computers have.
 */
export const OPTIONAL_PROGRAMS = w("bash wslconfig vmcompute vmwp hcsdiag hnsdiag");

/** Programs of Windows and aliases that are plain English: only at the place of a command. */
export const COMMAND_WORDS = new Set(
  w(`
at calc change choice clip compact comp consent control convert cipher expand explorer find finger format help label
locator mode more print recover relog replace route sort subst timeout tree where services verifier narrator magnify
dialer fondue shutdown start set history kill measure mount move select sleep type write group man clear compare
cat erase copy del dir echo diff tee ps rm mv cp ls cd rd md ren if for call exit pause path title ver vol date time
defrag user query link code go box signal make handle strings everything code notion photos camera calculator widgets
music video updater setup oracle php ruby perl et cb cl py nc sh rar mc lms steam opera brave zoom slack visio
updater shellhost ngen psr sfc fc sc hh bore reg net arp ping msg ftp tar wsl osk ism alg cmp foreach while
reset logoff`),
);

/** cmd's own words, at the place of a command. */
export const CMD_WORDS =
  w(`echo dir type del copy move ren rename md mkdir rd rmdir set if for call exit pause cls path title
pushd popd mklink assoc ftype ver vol start erase date time setlocal endlocal shift verify break prompt color`);

/** Switches of Windows' tools and of common software, as typed. Every single letter is added by the script. */
export const SWITCHES = w(`
/add /delete /del /active /domain /domains /user /savecred /netonly /profile /noprofile /env /smartcard /all /quiet /q /s /f
/im /pid /t /tn /tr /sc /mo /ru /rp /rl /st /et /sd /ed /xml /create /query /run /end /change /change /fo /fi /nh /v /svc
/priv /groups /upn /fqdn /logonid /set /enum /deletevalue /copy /export /import /default /timeout /store /bcd
/i /x /qn /qb /qr /qf /quiet /passive /norestart /forcerestart /promptrestart /l*v /lv /package /update /uninstall /fa
/transfer /addfile /setnotifycmdline /resume /complete /cancel /list /setcredentials /setpriority /download /upload
/reset /grant /deny /remove /inheritance /inheritance:r /setowner /findsid /restore /save /verify /c /l /r /a
/dsgetdc /dclist /domain_trusts /all_trusts /trusted_domains /sc_query /whowill /finduser /dcname /parentdomain
/force /target /scope /h /z /user: /node /format /namespace /output /append /value /privileges /failfast
/node: /format: /user: /password: /download /decode /encode /flushdns /release /renew /registerdns /displaydns
/mir /copyall /xo /xf /xd /np /nfl /ndl /njh /njs /mt /sec /secfix /move /purge /zb /b /e /w /r /y /d /k /o /p /u /n
/generic /pass /list /tcp /udp /persistent /persistent:yes /persistent:no /expires /times /passwordchg /passwordreq
/fullname /comment /comment: /homedir /scriptpath /workstations /maxpwage /minpwage /minpwlen /lockoutthreshold
/embedding /automation /safe /regserver /unregserver /processid /prefetch /prefetch:1 /prefetch:2 /prefetch:3
/prefetch:4 /prefetch:5 /prefetch:6 /prefetch:7 /prefetch:8 /factory /select /select, /root /root, /separate
/shutdown /restart /logoff /hibernate /hybrid /firmware /abort /s4u /it /np /rh /ri /du /ec /delay /disable /enable
/target: /out /out: /reference /reference: /unsafe /optimize /noconfig /fullpaths /nologo /p: /property /m /verbosity
/tamper /install /uninstall /silent /verysilent /suppressmsgboxes /sp- /log /dir /nocancel /norun /launch /installservice
/service /start /stop /console /debug /minimized /background /onboot /autorun /tray /startup /update /updateinstalled
-Password -UserName -ComputerName -AsPlainText
-u -p -s -i -d -h -c -accepteula -nobanner -ma -mm -mp -r -nologo -urlcache -split -verifyctl -verifystore -decode
-decodehex -encode -encodehex -addstore -delstore -importpfx -exportpfx -hashfile -dump -ping -config -generatesstfromwu
-embedding -forcev1 -forcev2 -servername -automation -localserver -background -startup -upload -k -s -w -n -a -t -o -f -e
-dc -ac -gpo -sc -b -z -all -tcp -connect -lp -lvp -nlvp -lvnp -nv -ssh -pw -batch -hostkey -agent -noagent -nc -l
-delete -setacl -add -start -stop -install -uninstall -remove -console -noninteractive -version -help -v -vv -x -y
-encodedcommand -encodedarguments -command -commandwithargs -file -executionpolicy -noexit -noprofile -nologo -windowstyle
-inputformat -outputformat -psconsolefile -sta -mta -configurationname -custompipename -settingsfile -workingdirectory
-interactive -login -cp -jar -classpath -xmx -xms -ea -m -modulepath -target -targets -target: -register -unregister
-force -recurse -quiet -silent -hidden -filter -searchbase -sl -accept -crlf -subj -newkey -nodes -keyout -days -x509
-in -out -aes-256-cbc -pbkdf2 -md -inkey -export -pubin -pubout -text -noout -s_client -cipher -tls1_2
--version --help --verbose --quiet --silent --debug --force --yes --no --all --output --input --file --config --log
--log-level --log-file --config-path --data-dir --port --host --hostname --server --address --url --uri --proxy --user
--username --password --password-stdin --password-file --token --token-url --key --cert --cacert --insecure --location
--header --request --data --data-binary --data-raw --data-urlencode --form --upload-file --remote-name --compressed
--connect-timeout --max-time --retry --fail --show-error --user-agent --referer --cookie --cookie-jar --socks5
--socks5-hostname --tlsv1.2 --head --include --resolve --negotiate --ntlm --anyauth --basic
--type --lang --user-data-dir --profile-directory --app-id --app --headless --disable-gpu --no-sandbox --incognito
--inprivate --new-window --remote-debugging-port --remote-debugging-pipe --remote-debugging-address --load-extension
--disable-extensions --enable-automation --enable-features --disable-features --field-trial-handle --mojo-platform-channel-handle
--utility-sub-type --service-sandbox-type --variations-seed-version --gpu-preferences --start-stack-profiler
--metrics-shmem-handle --metrics-client-id --renderer-client-id --time-ticks-at-unix-epoch --launch-time-ticks
--device-scale-factor --num-raster-threads --enable-main-frame-before-activation --extension-process --monitor-self
--monitor-self-annotation --monitor-self-argument --annotation --initial-client-data --database --metrics-dir
--crash-server-url --no-startup-window --win-session-start --from-installer --system-level --single-argument
--standard-schemes --secure-schemes --cors-schemes --fetch-schemes --streaming-schemes --code-cache-schemes
--bypasscsp-schemes --service-worker-schemes --noerrdialogs --edge-webview-custom-scheme --webview-exe-name
--webview-exe-version --embedded-browser-webview --embedded-browser-webview-dpi-awareness --shared-files
--ignore-certificate-errors --allow-running-insecure-content --disable-web-security --window-position --window-size
--hide-crash-restore-bubble --restore-last-session --check-for-update-interval --max-warnings --mode --watch --prefix
--global --save-dev --production --frozen-lockfile --filter --recursive --workspace --save --registry --no-audit
--grep --reporter --run --build --release --target --features --manifest-path --no-default-features --locked --offline
--branch --depth --tags --prune --all --author --pretty --oneline --stat --cached --staged --amend --no-verify --rebase
--name --namespace --container --image --rm --detach --interactive --tty --env --env-file --volume --mount --network
--publish --privileged --entrypoint --workdir --restart --label --tag --format --no-cache --pull --push --platform
--dry-run --transfers --checkers --multi-thread-streams --bwlimit --exclude --include --max-age --min-age --max-size
--no-check-certificate --ignore-existing --progress --stats --fast-list --drive-shared-with-me --auto-confirm
--install --uninstall --update --upgrade --start --stop --status --service --daemon --background --minimized --hidden
--tray --startup --autostart --autorun --autologin --processStart --process-start-args --squirrel-install
--squirrel-updated --squirrel-obsolete --squirrel-uninstall --squirrel-firstrun --updated --get-id --start-service
--with-password --set-password --remove --plain --play --tunnel --tun --socks --listen --remote --local --reverse
--interface --bind --allow --deny --region --bucket --recursive --acl --profile --query --subscription --resource-group
--exec --shell --login --wait --id --exact --source --scope --accept-package-agreements --accept-source-agreements
--disable-interactivity --manifest --list --search --show --json --csv --xml --yaml --raw --stdin --stdout
--no-warn-script-location --user-agent-product --enable-logging --v --vmodule --disk-cache-dir --mute-audio
--autoplay-policy --origin-trial-disabled-features --ppapi-flash-path --js-flags --seatbelt-client --string-annotations
--pseudonymization-salt-handle --trace-process-track-uuid --skip-read-main-dll --field-trial-handle --reads-from-sync
--no-pre-read-main-dll --pdf-upsell-enabled --instant-process --always-read-main-dll --message-loop-type-ui
--no-appcompat-clear --video-capture-use-gpu-memory-buffer --enable-dinosaur-easter-egg-alt-images --unsafely-disable-devtools-self-xss-warnings
-mt -mc -pn --post-file --body-file --drive-chunk-size --authtoken --remote-addr --accept-server-license-terms
--write --fork --shtinkering --elevate-handle --seclogon-leak-local --seclogon-leak-remote --seclogon-duplicate --silent-process-exit`);

/** Words that mean something to one program: legal only in a field where that program was named. */
export const AFTER: Record<string, string[]> = {
  net: spaced(`user use group localgroup view share start stop accounts session sessions time config statistics file computer
    workstation server Administrators Administradores Domain_Admins Enterprise_Admins Schema_Admins Domain_Controllers
    Domain_Computers Domain_Users Backup_Operators Account_Operators Server_Operators Print_Operators Users Usuarios
    Remote_Desktop_Users Remote_Management_Users Usuarios_de_escritorio_remoto unlimited yes no
    Administrateurs Administratoren Admins._del_Dominio Admins_du_domaine Organisations-Admins Administradores_de_empresas
    Administrateurs_de_l'entreprise Windows_Defender_Service Windows_Defender_Antivirus_Service
    Microsoft_Defender_Antivirus_Service Windows_Defender_Firewall Windows_Firewall Base_Filtering_Engine Windows_Event_Log`),
  reg: w(
    `add query delete save export import load copy unload restore compare flags REG_SZ REG_DWORD REG_BINARY REG_MULTI_SZ
    REG_EXPAND_SZ REG_QWORD REG_NONE Debugger Shell Userinit EnableLUA ConsentPromptBehaviorAdmin UseLogonCredential
    DisableAntiSpyware DisableRealtimeMonitoring DisableBehaviorMonitoring DisableTaskMgr DisableRegistryTools DisableCMD
    fDenyTSConnections AppInit_DLLs LoadAppInit_DLLs DefaultPassword DefaultUserName AutoAdminLogon RunAsPPL
    LocalAccountTokenFilterPolicy DisableRestrictedAdmin NoLMHash LmCompatibilityLevel SMB1 ImagePath ServiceDll Start
    DelegateExecute EnableScriptBlockLogging EnableModuleLogging EnableTranscripting ExecutionPolicy ProxyEnable ProxyServer
    AutoConfigURL SecurityHealth OneDrive MaximumPasswordAge NoAutoUpdate DisableLockWorkstation StubPath Notification_Packages
    Security_Packages Authentication_Packages ServerLevelPluginDll UserInitMprLogonScript Taskman MonitorProcess
    DisableAntiVirus DisableOnAccessProtection DisableScanOnRealtimeEnable DisableIOAVProtection DisableScriptScanning
    TamperProtection EnableFirewall Enabled FailureCommand`.replaceAll(
      "Notification_Packages",
      "NotificationPackages",
    ),
  ),
  sc: w(`create config start stop query queryex delete failure failureflag description sdset sdshow qc qdescription qfailure
    sidtype privs binPath type obj error depend group tag DisplayName auto demand disabled boot own share kernel filesys
    interact delayed-auto LocalSystem LocalService NetworkService reset actions reboot run command`),
  nssm: w("install set Application"),
  fltmc: w("unload WdFilter"),
  logman: w("stop delete EventLog-Security EventLog-System EventLog-Application"),
  auditpol: w("/success:disable /failure:disable"),
  schtasks: w(
    "daily weekly monthly once onstart onlogon onidle onevent minute hourly limited highest SYSTEM LIST CSV TABLE",
  ),
  vssadmin: w(`delete list create resize shadows shadowstorage providers volumes writers shadow
    320MB 321MB 350MB 400MB 401MB 402MB 450MB 500MB 512MB 600MB 700MB 800MB 900MB 1GB 1% 2% 3%`),
  diskshadow: w("delete shadows"),
  wbadmin: w(
    "delete get start stop enable disable catalog systemstatebackup backup versions status systemstaterecovery recovery",
  ),
  bcdedit:
    w(`default current bootmgr globalsettings bootstatuspolicy ignoreallfailures recoveryenabled no yes off on safeboot
    minimal testsigning nointegritychecks hypervisorlaunchtype auto bootmenupolicy legacy standard disabledynamictick`).concat(
      "recoveryenabled false",
    ),
  wmic: w(`process call create shadowcopy delete get list brief full caption commandline name os path computersystem useraccount
    service product startup logicaldisk bios csproduct node alias qfe nic nicconfig terminate uninstall like where set
    processid parentprocessid executablepath version size freespace domain username sid status state startmode pathname
    startservice stopservice change ntdomain desktop environment group netuse share volume datafile antivirusproduct
    Win32_Process Win32_Service Win32_ShadowCopy Win32_OperatingSystem Win32_ComputerSystem Win32_Product
    __EventFilter CommandLineEventConsumer ActiveScriptEventConsumer __FilterToConsumerBinding PasswordExpires
    MSFT_MpPreference add ExclusionPath ExclusionProcess ExclusionExtension ExclusionIpAddress DisableRealtimeMonitoring
    ChangeStartMode Disabled ClearEventLog shadowstorage MaxSpace 335544320 420478976 Win32_ScheduledJob SetStringValue DisableRealtimeMonitoring=TRUE`).concat(
    "call change",
  ),
  winrm: w("invoke Create wmicimv2/Win32_Process"),
  netsh:
    w(`advfirewall firewall add delete set show rule allprofiles currentprofile state on off interface portproxy v4tov4
    v4tov6 v6tov4 listenport listenaddress connectport connectaddress wlan profiles profile key clear name dir in out action
    allow block protocol tcp udp localport remoteport localip remoteip program enable yes no any domain private public
    winhttp proxy trace start stop capture http sslcert urlacl opmode mode exception disable ipv4 ipv6 address dns
    dynamicport helper dll import export reset firewallpolicy blockinbound allowoutbound portopening source tcpip ip
    winsock catalog group description service maxsize tracefile persistent domainprofile privateprofile publicprofile
    adv allp currentp domainp privatep publicp ad allowinbound`),
  certutil: w("MD5 SHA1 SHA256 SHA384 SHA512 root my ca"),
  bitsadmin: w("download upload foreground basic ntlm negotiate server proxy"),
  wevtutil:
    spaced(`cl qe sl gl el ep gp epl um im clear-log query-events set-log get-log enum-logs export-log Security System
    Application Setup Windows_PowerShell Microsoft-Windows-PowerShell/Operational Microsoft-Windows-Sysmon/Operational
    Microsoft-Windows-TaskScheduler/Operational Microsoft-Windows-TerminalServices-LocalSessionManager/Operational text true false /e:false /enabled:false`),
  fsutil:
    w(`usn deletejournal createjournal queryjournal readjournal behavior set query disabledeletenotify file createnew
    setzerodata dirty fsinfo drives volume hardlink reparsepoint delete list create disable8dot3 disablelastaccess
    queryfileid quota sparse setCaseSensitiveInfo enable diskfree`),
  icacls:
    w(`Everyone Todos Users Usuarios Administrators Administradores SYSTEM Authenticated grant deny remove perm F M RX R W D
    OI CI IO NP`),
  takeown: w("Y S N"),
  rundll32:
    w(`Control_RunDLL Control_RunDLLAsUser ShellExec_RunDLL ShellExec_RunDLLA OpenAs_RunDLL MiniDump DllRegisterServer
    DllUnregisterServer DllInstall DllGetClassObject DllMain FileProtocolHandler OpenURL OpenURLA LaunchINFSection
    LaunchApplication RunHTMLApplication PrintUIEntry PrintUIEntryEx SetupInfObjectInstallAction InstallHinfSection
    LaunchUIW PcaPatchSdbTask PcaWallpaperAppDetect NetFxControl StartW Start Main Entry EntryPoint LockWorkStation
    SHCreateLocalServerRunDll ProcessIdleTasks UpdatePerUserSystemParameters RouteTheCall RegisterOCX DllEntry CPlApplet
    #24 #+24 full comsvcs dfshim ShOpenVerbApplication advpack GenerateTelemetry CleanupTemporaryState generatefilelist
    SetSuspendState javascript vbscript`),
  mimikatz: w("privilege::debug token::elevate"),
  pypykatz: w("live"),
  mshta:
    w(`vbscript javascript about Execute CreateObject Run Exec close window eval WScript.Shell Shell.Application GetObject
    ActiveXObject document self`),
  regsvr32: w("scrobj"),
  odbcconf: w("REGSVR INSTALLDRIVER CONFIGSYSDSN"),
  powershell: [
    // The groups of a domain's administrators, by the names of more languages than one.
    ...spaced(`Domain_Admins Enterprise_Admins Admins._del_Dominio Admins_du_domaine Organisations-Admins
    Administradores_de_empresas Administrateurs_de_l'entreprise`),
    ...[
      "-DefaultInboundAction Allow",
      "-DefaultInboundAction:Allow",
      ...[
        "-LowThreatDefaultAction",
        "-ModerateThreatDefaultAction",
        "-HighThreatDefaultAction",
        "-SevereThreatDefaultAction",
        "-UnknownThreatDefaultAction",
        "-ThreatIDDefaultAction_Actions",
      ].flatMap((x) => [`${x} Allow`, `${x} NoAction`]),
      "-FeatureName Windows-Defender",
      ...["Uninstall-WindowsFeature", "Remove-WindowsFeature"].flatMap((x) => [
        `${x} -Name Windows-Defender`,
        `${x} Windows-Defender`,
      ]),
      "-Enabled False",
      "-Enabled:False",
      "-LogName Security",
      "-LogName Application",
      "-MethodName Change",
    ],
    // What the rules read as the value of a parameter, as an entry of a table or as a text that names a member.
    ...w(`Administrateurs Administratoren group User h hid hidd hidde Stopped Registry Upload Add Set Create
    64KB 128KB 256KB 512KB 1MB 320MB 401MB MSFT_MpPreference ExclusionPath ExclusionProcess ExclusionExtension
    ExclusionIpAddress PathName Win32_ShadowStorage MaxSpace 335544320 420478976 Win32_ScheduledJob ClearEventLog StopService ChangeStartMode SetStringValue DownloadString DownloadFile DownloadData
    Invoke-Mimikatz Out-Minidump`),
    ...w(
      `Hidden Minimized Maximized Normal Bypass Unrestricted RemoteSigned AllSigned Restricted Undefined
    SilentlyContinue Continue Stop Inquire Process CurrentUser LocalMachine UserPolicy MachinePolicy utf8 ascii unicode
    bigendianunicode utf7 utf32 oem Text XML Json Administrators Administradores Automatic Manual Disabled Boot
    AtLogOn AtStartup Daily Once Highest Limited SYSTEM String DWord QWord Binary MultiString ExpandString
    Win32_Process Win32_Service Win32_ShadowCopy Win32_OperatingSystem Win32_ComputerSystem Win32_Product Win32_UserAccount
    Win32_LogicalDisk Win32_BIOS Win32_NetworkAdapterConfiguration AntiVirusProduct root/SecurityCenter2 root\\subscription
    __EventFilter CommandLineEventConsumer ActiveScriptEventConsumer __FilterToConsumerBinding Tls Tls11 Tls12 Tls13
    GET POST PUT Name Id Count Length Path FullName Handle ProcessName CPU Status DisplayName UserName Exclusive
    Public Static NonPublic Instance return function param try catch finally while foreach for if else elseif switch
    in begin process end filter throw break continue using class enum trap exit do until bool int string byte char object
    void array hashtable xml regex switch ref scriptblock pscustomobject datetime wmi wmiclass adsi adsisearcher ptr intptr
    byte[] string[] object[] BasicParsing Body Headers`.replaceAll(
        "root\\\\subscription",
        "subscription",
      ),
    ),
  ],
  cmd: [
    ...w(`if exist defined errorlevel in off on nul con equ neq gtr lss else enabledelayedexpansion enableextensions
    delims tokens usebackq skip eol am pm`),
    // What `echo` gives to a tool named after it.
    ...spaced("delete_shadows"),
  ],
  svchost: [], // Windows' service groups and services: build.ts
  docker:
    w(`run build login logout pull push exec ps images compose up down logs rm rmi stop start inspect cp save load tag
    network volume create system prune context buildx`),
  git: w(`clone pull push commit status log fetch checkout switch branch merge rebase add diff show config remote submodule stash
    reset tag init rev-parse ls-files ls-remote cat-file for-each-ref worktree credential-manager git-upload-pack
    git-receive-pack upload-pack receive-pack origin main HEAD core.quotepath core.fsmonitor core.autocrlf credential.helper
    manager color.ui true false rev-list update-index symbolic-ref`),
  npm: w("run install ci build start exec publish audit prefix cache list ls config view init"),
  node: w("run install build start dist node_modules index.js server.js cli.js tsserver.js"),
  kubectl:
    w(`get apply delete describe logs exec port-forward create edit pod pods secret secrets service services node nodes
    deployment deployments namespace namespaces configmap ingress yaml json wide app`),
  ssh: w(
    "StrictHostKeyChecking UserKnownHostsFile ServerAliveInterval no yes git-upload-pack git-receive-pack uptime RemoteForward LocalForward DynamicForward",
  ),
  msbuild: w(
    "Configuration Release Debug Platform Build Rebuild Clean Restore x64 x86 AnyCPU minimal quiet normal detailed",
  ),
  msiexec: w("REBOOT ReallySuppress ALLUSERS TARGETDIR INSTALLDIR ADDLOCAL ALL TRANSFORMS Global"),
  chrome:
    w(`renderer gpu-process utility crashpad-handler ppapi zygote network.mojom.NetworkService storage.mojom.StorageService
    audio.mojom.AudioService data_decoder.mojom.DataDecoderService unzip.mojom.Unzipper chrome.mojom.ProfileImport
    chrome.mojom.UtilWin chrome.mojom.UtilReadIcon video_capture.mojom.VideoCaptureService node.mojom.NodeService
    patch.mojom.FilePatcher quarantine.mojom.Quarantine edge_search_indexer.mojom.SearchIndexerInterfaceBroker
    edge_collections.mojom.CollectionsDataManager entity_extraction_service.mojom.Extractor asset_store.mojom.AssetStoreService
    webnn none service utility cdm audio video_capture asset_store_service entity_extraction tunnel
    es es-ES es-419 en en-US en-GB ca gl eu fr de it pt-PT pt-BR Default new prefer_stub_path vscode-webview vscode-file`),
  rclone:
    w(`copy sync move config mount serve ls lsd lsf cat delete purge create remote mega s3 drive dropbox onedrive sftp ftp
    webdav pcloud b2 copyto moveto bisync rcat gdrive`),
  ngrok: w("http tcp tls start authtoken config"),
  cloudflared: [
    ...w("tunnel run access rdp tcp service install"),
    ...spaced("access_tcp access_rdp access_ssh"),
  ],
  ntdsutil: w("ac i ntds ifm create full activate instance quit snapshot roles files"),
  dsquery: w("user group computer server site ou subnet contact"),
  dsadd: w("user"),
  dsmod: [
    ...w("group CN CN=Administrators"),
    ...spaced("Domain_Admins Enterprise_Admins Admins._del_Dominio Admins_du_domaine"),
  ],
  winscp: w("open put synchronize remote"),
  tftp: w("put"),
  chisel: w("client R socks"),
  devtunnel: w("host"),
  bore: w("local"),
  nltest: w("all"),
  curl: w(`GET POST PUT DELETE HEAD PATCH Content-Type Authorization User-Agent Accept Host Cookie Bearer Basic
    application/json text/plain text/html application/x-www-form-urlencoded application/octet-stream multipart/form-data`),
  openssl: w(
    "s_client s_server req x509 enc dgst genrsa rsa pkcs12 rand passwd ecparam verify aes-256-cbc sha256 connect",
  ),
  taskkill: w("IMAGENAME PID STATUS USERNAME eq ne"),
  tasklist: w("IMAGENAME PID STATUS USERNAME eq ne CSV LIST TABLE"),
  dism: w(`Online Get-Features Enable-Feature Disable-Feature FeatureName All Image Cleanup-Image RestoreHealth ScanHealth
    StartComponentCleanup /FeatureName:Windows-Defender`),
  MpCmdRun:
    w(`SignatureUpdate Scan GetFiles RemoveDefinitions SpyNetServiceDss RestorePrivileges RestrictPrivileges AccessKey
    Reinvoke DynamicSignatures DownloadFile`),
  explorer: w("shell AppsFolder Startup select"),
  winget: w(
    "install uninstall upgrade list search show source msstore winget export import settings",
  ),
  python: w("http.server pip venv install SimpleHTTPServer base64 import exec"),
  java: w("org.gradle.launcher.daemon.bootstrap.GradleDaemon"),
};

/**
 * Tools that read as another does. The last ones are no tools: each is a word that one tool alone has, and it
 * tells that tool whatever the program is named, so that what follows it is read as that tool's.
 */
export const SAME_AFTER: Record<string, string> = {
  net1: "net",
  pwsh: "powershell",
  powershell_ise: "powershell",
  msedge: "chrome",
  msedgewebview2: "chrome",
  code: "chrome",
  teams: "chrome",
  "ms-teams": "chrome",
  discord: "chrome",
  slack: "chrome",
  brave: "chrome",
  opera: "chrome",
  chromium: "chrome",
  adb: "ssh",
  scp: "ssh",
  pscp: "ssh",
  pscp64: "ssh",
  plink: "ssh",
  nssm64: "nssm",
  procdump64: "procdump",
  psexec64: "psexec",
  "winrm.vbs": "winrm",
  "code-tunnel": "chrome",
  podman: "docker",
  nerdctl: "docker",
  pnpm: "npm",
  npx: "npm",
  yarn: "npm",
  wget: "curl",
  pythonw: "python",
  python3: "python",
  py: "python",
  oc: "kubectl",
  javaw: "java",
  advfirewall: "netsh",
  portproxy: "netsh",
  opmode: "netsh",
  binpath: "sc",
  recoveryenabled: "bcdedit",
  bootstatuspolicy: "bcdedit",
  shadowcopy: "wmic",
  shadowstorage: "vssadmin",
  systemstatebackup: "wbadmin",
  deletejournal: "fsutil",
  ntds: "ntdsutil",
  sekurlsa: "mimikatz",
  lsadump: "mimikatz",
};

/** .NET and COM names, and members of them, that scripts use. */
export const TYPES = w(`
Net.WebClient System.Net.WebClient Net.Http.HttpClient System.Net.Http.HttpClient Net.WebRequest System.Net.WebRequest
Net.HttpWebRequest System.Net.HttpWebRequest Net.Sockets.TcpClient System.Net.Sockets.TcpClient Net.Sockets.TcpListener
System.Net.Sockets.TcpListener Net.Sockets.UdpClient Net.ServicePointManager System.Net.ServicePointManager
Net.SecurityProtocolType System.Net.SecurityProtocolType Net.NetworkCredential System.Net.NetworkCredential
Net.CredentialCache System.Net.CredentialCache Net.Mail.MailMessage Net.Mail.SmtpClient System.Net.Mail.SmtpClient
System.Net.Dns Net.Dns System.Net.IPAddress IO.File System.IO.File IO.Path System.IO.Path IO.MemoryStream System.IO.MemoryStream
IO.StreamReader System.IO.StreamReader IO.StreamWriter System.IO.StreamWriter IO.Compression.GzipStream
System.IO.Compression.GzipStream IO.Compression.DeflateStream System.IO.Compression.DeflateStream
IO.Compression.CompressionMode System.IO.Compression.CompressionMode System.IO.Compression.ZipFile IO.Compression.ZipFile
System.IO.Directory IO.Directory System.IO.FileStream System.Convert Text.Encoding System.Text.Encoding System.Text.StringBuilder
Reflection.Assembly System.Reflection.Assembly Reflection.BindingFlags System.Reflection.BindingFlags
System.Reflection.Emit.AssemblyBuilderAccess Runtime.InteropServices.Marshal System.Runtime.InteropServices.Marshal
System.Runtime.InteropServices.DllImport DllImport System.Diagnostics.Process Diagnostics.Process
System.Diagnostics.ProcessStartInfo System.Diagnostics.Eventing.EventProvider System.Management.Automation
System.Management.Automation.PSCredential System.Management.Automation.PSObject System.Security.Cryptography.AesManaged
Security.Cryptography.AesManaged System.Security.Cryptography.ProtectedData Security.Cryptography.ProtectedData
System.Security.Cryptography.SHA256 System.Security.Cryptography.MD5CryptoServiceProvider
System.Security.Principal.WindowsIdentity Security.Principal.WindowsIdentity Security.Principal.WindowsPrincipal
Security.Principal.WindowsBuiltInRole System.Windows.Forms System.Windows.Forms.SendKeys System.Windows.Forms.Clipboard
System.Drawing System.Drawing.Bitmap System.DirectoryServices.DirectorySearcher System.DirectoryServices.DirectoryEntry
System.DirectoryServices.ActiveDirectory.Domain System.DirectoryServices.ActiveDirectory.Forest
System.Threading.Thread Threading.Thread System.Random System.Environment Environment System.Activator Activator
System.Collections.ArrayList System.Collections.Generic.List System.Object System.String System.Byte System.Uri System.Xml.XmlDocument
Xml.XmlDocument System.Web System.Data.SqlClient.SqlConnection Data.SqlClient.SqlConnection
WScript.Shell WScript.Network Shell.Application Scripting.FileSystemObject MSXML2.XMLHTTP MSXML2.ServerXMLHTTP
Microsoft.XMLHTTP WinHttp.WinHttpRequest.5.1 ADODB.Stream Excel.Application Word.Application Outlook.Application
MMC20.Application InternetExplorer.Application Schedule.Service Microsoft.Update.Session WbemScripting.SWbemLocator
PSCredential PSObject IntPtr Convert Microsoft.CredentialManager Microsoft.Win32.Registry Microsoft.Win32.RegistryKey
System.AppDomain AppDomain CurrentDomain System.IO.Compression.BrotliStream IO.Compression.BrotliStream
System.Diagnostics.Eventing.Reader.EventLogSession
hello.example`).filter((x) => x !== "hello.example");

export const MEMBERS = w(`
DownloadString DownloadFile DownloadData DownloadStringTaskAsync DownloadFileAsync UploadString UploadFile UploadData UploadValues
OpenRead OpenWrite GetResponse GetResponseStream GetRequestStream ReadToEnd ReadAllText ReadAllBytes ReadAllLines ReadLine
WriteAllText WriteAllBytes WriteAllLines WriteLine Write Read Flush Close Dispose Open Create Delete Copy Move Exists
FromBase64String ToBase64String FromBase64CharArray GetString GetBytes GetEncoding ToCharArray ToString ToArray ToByte ToInt32
ToInt16 ToChar Join Split Replace Substring Trim TrimEnd TrimStart Reverse IndexOf Contains StartsWith EndsWith Format Insert
Remove ToLower ToUpper PadLeft PadRight Length Count Load LoadFile LoadFrom LoadWithPartialName GetType GetTypes GetMethod
GetMethods GetField GetFields GetProperty GetProperties GetConstructor SetValue GetValue Invoke InvokeMember InvokeCommand
InvokeScript InvokeExpression EntryPoint CreateInstance CreateObject CreateThread CreateDecryptor CreateEncryptor
DefineDynamicAssembly DefineDynamicModule DefineType CreateType GetDelegateForFunctionPointer GetProcAddress GetModuleHandle
VirtualAlloc AllocHGlobal PtrToStringAuto PtrToStringBSTR SecureStringToBSTR WriteByte ReadByte Start Kill WaitForExit
StandardOutput StandardInput StandardError RedirectStandardOutput RedirectStandardInput UseShellExecute CreateNoWindow
FileName Arguments WindowStyle StartInfo ShellExecute Exec Run RegWrite RegRead RegDelete SpecialFolders ExpandEnvironmentStrings
MapNetworkDrive AddPrinterConnection SaveToFile CopyFile DeleteFile CreateTextFile OpenTextFile GetFolder GetFile
UTF8 ASCII Unicode Default UTF32 BigEndianUnicode SecurityProtocol ServerCertificateValidationCallback Tls12 Tls13
Headers Add UserAgent Proxy Credentials DefaultNetworkCredentials DefaultCredentials DefaultWebProxy GetSystemWebProxy
UseDefaultCredentials Encoding Name FullName Id Path Value Values Keys Item Items Content StatusCode Status Send SetRequestHeader
responseText responseBody ResponseBody Position Size Mode Type Decompress Compress AcceptTcpClient GetStream AddDays Now
UserName GetCurrent IsInRole Protect Unprotect GetCurrentDomain GetCurrentForest FindAll FindOne PropertiesToLoad Filter
ConnectServer ExecQuery Create ExecuteShellCommand Document ActiveView Navigate GetFolderPath GetEnvironmentVariable
SetEnvironmentVariable MachineName UserDomainName CPU Handles WorkingSet64 ProcessName NewLine Exit Sleep Next SendWait GetText SetText CopyFromScreen Save
Connect Connected Available Handle MainModule Modules FileVersion LastWriteTime CreationTime Attributes
Clear ClearLog IsEnabled SaveChanges ClearEventLog Stop StopService ChangeStartMode Terminate SetStringValue
MaxSpace GetProcessById GetByteArrayAsync Debug`);

export const VARIABLES =
  w(`$true $false $null $_ $args $error $host $home $input $matches $myinvocation $pshome $psscriptroot
$pscommandpath $pwd $profile $executioncontext $psversiontable $lastexitcode $this $env:temp $env:tmp $env:appdata
$env:localappdata $env:userprofile $env:username $env:userdomain $env:computername $env:public $env:windir $env:systemroot
$env:systemdrive $env:programdata $env:programfiles $env:allusersprofile $env:path $env:psmodulepath $env:comspec
$env:homepath $env:homedrive $env:logonserver $env:processor_architecture $log`);

/** Environment variables between percent signs that are no known root. */
export const ENVIRONMENT =
  w(`APPDATA LOCALAPPDATA COMSPEC SYSTEMDRIVE HOMEDRIVE HOMEPATH USERNAME USERDOMAIN COMPUTERNAME PATH
PATHEXT LOGONSERVER COMMONPROGRAMFILES PROCESSOR_ARCHITECTURE NUMBER_OF_PROCESSORS OS CD RANDOM ERRORLEVEL SESSIONNAME
ONEDRIVE PSMODULEPATH COMMONPROGRAMFILES(X86)`);

/** Parts of a path: Windows' own folders, those of a profile, and those of common software. */
export const FOLDERS = [
  // Here a `_` is a `_`.
  ...w("GAC_MSIL GAC_32 GAC_64 NativeImages_v4.0.30319_64 NativeImages_v4.0.30319_32 node_modules"),
  ...spaced(`
Windows System32 SysWOW64 SysArm32 System WinSxS Temp Tasks Fonts Debug Help Tracing Media Cursors AddIns Repair Prefetch Logs
Installer SoftwareDistribution Download servicing assembly Microsoft.NET Framework Framework64 v2.0.50727 v3.5 v4.0.30319 drivers DriverStore FileRepository etc
spool PRINTERS config systemprofile RegBack wbem WindowsPowerShell PowerShell v1.0 Modules OpenSSH inetsrv Dism oobe Sysprep
GroupPolicy Machine User Scripts Startup Shutdown Logon Logoff catroot catroot2 winevt CodeIntegrity Panther Minidump
LiveKernelReports ServiceProfiles LocalService NetworkService ServiceState SystemApps ImmersiveControlPanel PrintDialog
WebManagement Web Wallpaper Boot EFI Recovery INF Registration Speech IME en-US es-ES SystemResources ShellExperiences
SystemTemp WaaS Provisioning PLA Performance Policies Security Setup
Users Public Default All_Users Default_User defaultuser0 AppData Local LocalLow Roaming Desktop Documents Downloads Pictures
Music Videos Favorites Contacts Links Searches Saved_Games OneDrive Start_Menu Programs Recent SendTo Templates Cookies
NetHood PrintHood INetCache Content.Outlook Content.IE5 IE Low Temporary_Internet_Files History Explorer Quick_Launch
User_Pinned TaskBar StartMenu WindowsApps Packages LocalState LocalCache AC TempState RoamingState Roaming ConnectedDevicesPlatform
CrashDumps Crashpad D3DSCache Temp Microsoft_Edge_Update
Program_Files Program_Files_(x86) ProgramData PerfLogs $Recycle.Bin System_Volume_Information Config.Msi MSOCache Documents_and_Settings
Microsoft Microsoft_Office root Office16 Office15 Office14 Office12 Office19 VFS ProgramFilesCommonX64 ProgramFilesCommonX86 SystemX86
ClickToRun Updates Common_Files microsoft_shared Microsoft_Shared OFFICE16 Windows_Defender Windows_Defender_Advanced_Threat_Protection
Platform Definition_Updates Backup Quarantine Windows_NT Accessories Windows_Mail Windows_Media_Player Windows_Photo_Viewer
Windows_Security Windows_Sidebar Windows_Portable_Devices Internet_Explorer WindowsPowerShell PackageManagement Reference_Assemblies
MSBuild Edge EdgeWebView EdgeUpdate EdgeCore Application Installer Teams current Teams_Installer OneDrive Update OneNote Skype
Skype_for_Desktop Microsoft_Visual_Studio 2017 2019 2022 Community Professional Enterprise BuildTools Common7 IDE Tools MSVC
Microsoft_VS_Code Code bin resources app out extensions Microsoft_SQL_Server MSSQL MSSQL15.MSSQLSERVER MSSQL16.MSSQLSERVER Binn
Microsoft_SQL_Server_Management_Studio_20 Client_SDK ODBC Windows_Kits 10 11 Debuggers x64 x86 arm64 Azure Azure_Data_Studio
Windows_Azure AzureAD Intune Microsoft_Intune_Management_Extension Windows_Performance_Toolkit Search Crypto RSA MachineKeys
Google Chrome GoogleUpdater Update User_Data Profile_1 Default Extensions Cache Drive_File_Stream Mozilla_Firefox Mozilla Firefox
Mozilla_Maintenance_Service Profiles BraveSoftware Brave-Browser Opera Vivaldi
Adobe Acrobat Acrobat_DC Acrobat_Reader_DC Acrobat_Reader Reader ARM 1.0 AcroCEF Adobe_Creative_Cloud Adobe_Sync Foxit_Software Foxit_PDF_Reader
SumatraPDF 7-Zip WinRAR WinZip VideoLAN VLC Notepad++ Git cmd mingw64 usr libexec git-core nodejs npm .bin Python
Python39 Python310 Python311 Python312 Python313 Python314 Scripts Lib site-packages Java jdk jre lib Eclipse_Adoptium JetBrains Toolbox Docker
cli-plugins WSL lxss Oracle VirtualBox VMware VMware_Tools VMware_Workstation Hyper-V Slack Discord Zoom Telegram_Desktop WhatsApp Spotify
Steam steamapps common Dropbox Client TeamViewer AnyDesk RustDesk LogMeIn ScreenConnect PuTTY WinSCP FileZilla_FTP_Client OpenVPN
WireGuard Fortinet FortiClient Palo_Alto_Networks GlobalProtect Cisco Cisco_Secure_Client Cisco_AnyConnect_Secure_Mobility_Client Zscaler
Tailscale Cloudflare NVIDIA_Corporation NvContainer Display.NvContainer Intel AMD Realtek Audio HDA Dell SupportAssistAgent HP Lenovo Vantage
ASUS Acer Logitech LogiOptionsPlus Samsung Synaptics Waves Dolby CrowdStrike SentinelOne Sophos ESET ESET_Security Bitdefender Kaspersky_Lab
McAfee Symantec Trend_Micro Malwarebytes Avast_Software AVG Qualys Tanium Splunk SplunkUniversalForwarder Elastic Zabbix_Agent
Zabbix_Agent_2 CyberGuard Veeam Acronis Backup_Exec Nmap Wireshark Npcap Sysinternals SysinternalsSuite LibreOffice program GIMP_2 Inkscape
Blender_Foundation KeePass_Password_Safe_2 KeePassXC 1Password Bitwarden Figma Notion Postman Amazon SSM AWSCLIV2 Google_Cloud_SDK
inetpub wwwroot logs history ftproot xampp htdocs apache24 nginx php tomcat webapps mysql data PostgreSQL MariaDB_10.11 MongoDB
ProgramFilesX64 ProgramFilesX86 src dist build target release debug .ssh .aws .azure .kube .docker .git .vscode .nuget .cargo .rustup
DavWWWRoot SYSVOL NETLOGON Device CdRom0 GLOBALROOT HarddiskVolumeShadowCopy1 HarddiskVolumeShadowCopy2 HarddiskVolumeShadowCopy3
shell Classes DISPLAY Sysnative cimv2`),
];

/** Parts of a registry's path. */
export const REGISTRY = [
  // Here a `_` is a `_`.
  ...w("HKEY_LOCAL_MACHINE HKEY_CURRENT_USER HKEY_CLASSES_ROOT HKEY_USERS HKEY_CURRENT_CONFIG"),
  ...spaced(`
HKLM HKCU HKCR HKU HKCC
SOFTWARE SYSTEM SAM SECURITY HARDWARE Classes WOW6432Node Microsoft Windows Windows_NT CurrentVersion Run RunOnce RunOnceEx RunServices
RunServicesOnce Policies Explorer Advanced Shell_Folders User_Shell_Folders StartupApproved Winlogon Notify Image_File_Execution_Options
SilentProcessExit AppCompatFlags Layers Custom InstalledSDB Uninstall App_Paths Browser_Helper_Objects ShellServiceObjectDelayLoad
Shell Open Command ms-settings mscfile exefile txtfile CLSID InprocServer32 LocalServer32 TreatAs ProgID Interface TypeLib
CurrentControlSet ControlSet001 ControlSet002 Control Services Enum Lsa OSConfig SecurityProviders WDigest SCHANNEL Terminal_Server
WinStations RDP-Tcp Session_Manager Memory_Management KnownDLLs AppCertDlls Environment Print Monitors Providers NetworkProvider Order
SafeBoot Minimal Network Parameters Tcpip LanmanServer LanmanWorkstation Netlogon EventLog Security Application System WinDefend
Windows_Defender Real-Time_Protection Exclusions Paths Processes Extensions Spynet Features Windows_Firewall StandardProfile
DomainProfile PublicProfile PowerShell ScriptBlockLogging ModuleLogging Transcription ShellIds Microsoft.PowerShell
Internet_Settings Zones ZoneMap Internet_Explorer Main TypedURLs Office 16.0 15.0 14.0 Word Excel PowerPoint Outlook
Trusted_Documents AccessVBOM Schedule TaskCache Tree Tasks Installer Products UserData Active_Setup Installed_Components
Command_Processor AutoRun Console Control_Panel Desktop Keyboard_Layout Preload Volatile_Environment SystemCertificates ROOT Certificates
Cryptography OID Netsh Winmgmt W32Time TimeProviders Fax Themes Accessibility TabletTip Uninstall ProfileList NetworkList
WindowsUpdate AU DeviceGuard CredentialGuard EventTranscriptKey Autologger Terminal_Server_Client Default PuTTY Sessions
AppModel AppX PackageRepository Search OneDrive Edge Google Chrome Mozilla Adobe
Windows_Error_Reporting LocalDumps Channels EventLog-Security EventLog-System EventLog-Application MiniNt
SharedAccess FirewallPolicy PrivateProfile WindowsFirewall mpssvc BFE mpsdrv PortProxy v4tov4 v4tov6 v6tov4 v6tov6
Sense WdNisSvc WdFilter WdNisDrv WdBoot`),
];

export const EXTENSIONS = w(`
exe dll sys com scr pif cpl msc ocx drv efi mui tsp ax acm bat cmd ps1 psm1 psd1 ps1xml pssc cdxml vbs vbe js jse wsf wsh wsc sct hta
msi msp mst msix msixbundle appx appxbundle appinstaller cab inf cat reg lnk url scf library-ms search-ms settingcontent-ms chm hlp
gadget application appref-ms jar class war py pyc pyw pyd rb pl php asp aspx ashx asmx jsp cgi sh bash zsh fish lua go rs c h cpp hpp cs
vb fs java kt swift ts tsx jsx mjs cjs css scss html htm xhtml mht mhtml xml xsl xslt xsd json jsonl yaml yml toml ini cfg conf config
env properties txt log md rst csv tsv rtf doc docx docm dot dotx dotm xls xlsx xlsm xlsb xlt xltx xltm xla xlam xll csv ppt pptx pptm pps
ppsx ppsm pot potx potm ppa ppam pub vsd vsdx one onepkg mdb accdb accde accdr odt ods odp pdf xps oxps epub djvu ps eps
zip rar 7z gz tgz bz2 xz tar zst lz lzh arj ace iso img vhd vhdx vmdk ova ovf wim esd dmg pkg deb rpm apk
jpg jpeg png gif bmp tif tiff ico svg webp heic raw psd ai cdr mp3 wav wma ogg flac m4a aac mp4 avi mkv mov wmv webm mpg mpeg flv srt
eml msg pst ost mbox ics vcf vcard sql db sqlite sqlite3 mdf ldf bak bkf dbf dump dmp mdmp hdmp etl evtx evt pcap pcapng hiv hive dit
pfx p12 pem crt cer der key p7b p7s csr crl jks kdbx kdb ppk asc gpg pgp sig rdp rdg vnc ovpn vbox nvram bin dat data tmp temp cache old
bk orig part crdownload download lock pid idx pak pdb lib obj o a so manifest resx resources sln csproj vbproj vcxproj proj targets props
nupkg nuspec csx ipynb dockerfile tf tfvars hcl gradle lic torrent swf fla theme themepack deskthemepack`);

export const DOMAINS = w(`
microsoft.com windows.com windowsupdate.com office.com office365.com microsoftonline.com live.com outlook.com hotmail.com msn.com
bing.com skype.com sharepoint.com onedrive.com azure.com azurewebsites.net azureedge.net windows.net core.windows.net
blob.core.windows.net file.core.windows.net cloudapp.net cloudapp.azure.com trafficmanager.net msedge.net msftconnecttest.com
msftncsi.com visualstudio.com vsassets.io nuget.org powershellgallery.com aka.ms msecnd.net s-microsoft.com microsoftstore.com
digicert.com verisign.com globalsign.com letsencrypt.org sectigo.com entrust.net godaddy.com usertrust.com comodoca.com
google.com googleapis.com gstatic.com googleusercontent.com googlevideo.com youtube.com ytimg.com gmail.com doubleclick.net
google-analytics.com googletagmanager.com googlesyndication.com android.com chrome.com chromium.org withgoogle.com goo.gl
drive.google.com docs.google.com sites.google.com storage.googleapis.com firebaseapp.com web.app appspot.com run.app gvt1.com gvt2.com
github.com githubusercontent.com raw.githubusercontent.com objects.githubusercontent.com gist.github.com
gist.githubusercontent.com codeload.github.com api.github.com github.io githubassets.com gitlab.com gitlab.io bitbucket.org
sourceforge.net npmjs.org npmjs.com registry.npmjs.org yarnpkg.com pypi.org pythonhosted.org python.org nodejs.org rust-lang.org
crates.io golang.org maven.org rubygems.org packagist.org docker.com docker.io quay.io ghcr.io gcr.io kubernetes.io debian.org
ubuntu.com fedoraproject.org archlinux.org kernel.org apache.org mozilla.org mozilla.net firefox.com jsdelivr.net unpkg.com
cdnjs.cloudflare.com cloudflare.com cloudflare-dns.com workers.dev pages.dev r2.dev trycloudflare.com cloudfront.net amazonaws.com
s3.amazonaws.com amazon.com amazon.es aws.amazon.com awsstatic.com elasticbeanstalk.com execute-api.amazonaws.com akamai.net akamaiedge.net
akamaihd.net akamaized.net fastly.net fastly.com edgekey.net edgesuite.net digitaloceanspaces.com ondigitalocean.app herokuapp.com
netlify.app vercel.app onrender.com fly.dev glitch.me repl.co replit.dev surge.sh
pastebin.com paste.ee hastebin.com ghostbin.com rentry.co controlc.com dpaste.com privatebin.net justpaste.it
transfer.sh file.io gofile.io anonfiles.com mega.nz mega.co.nz mediafire.com wetransfer.com we.tl sendspace.com zippyshare.com
catbox.moe files.catbox.moe litter.catbox.moe temp.sh bashupload.com ufile.io dropbox.com dropboxusercontent.com dl.dropboxusercontent.com
box.com discord.com discordapp.com cdn.discordapp.com media.discordapp.net discord.gg telegram.org api.telegram.org t.me slack.com
hooks.slack.com files.slack.com zoom.us webex.com whatsapp.com whatsapp.net signal.org
ngrok.io ngrok.app ngrok-free.app ngrok.com serveo.net localhost.run loca.lt localtunnel.me duckdns.org no-ip.com no-ip.org ddns.net
dyndns.org hopto.org zapto.org sytes.net myftp.org servehttp.com nip.io sslip.io interact.sh oast.fun oast.live oast.pro oast.me oast.site
burpcollaborator.net requestbin.com webhook.site pipedream.net beeceptor.com
bit.ly tinyurl.com t.co is.gd cutt.ly rebrand.ly ow.ly shorturl.at tiny.cc rb.gy
ipify.org api.ipify.org ifconfig.me ifconfig.co icanhazip.com ipinfo.io ip-api.com checkip.amazonaws.com checkip.dyndns.org
whatismyip.com wtfismyip.com ipecho.net myip.opendns.com
facebook.com fbcdn.net facebook.net instagram.com twitter.com x.com linkedin.com licdn.com pinterest.com reddit.com redd.it tiktok.com
tiktokcdn.com wikipedia.org wikimedia.org stackoverflow.com stackexchange.com medium.com wordpress.com wordpress.org blogspot.com
wix.com wixsite.com weebly.com squarespace.com yahoo.com yimg.com aol.com duckduckgo.com baidu.com yandex.ru yandex.com mail.ru vk.com
qq.com apple.com icloud.com itunes.com mzstatic.com adobe.com adobe.io typekit.net oracle.com java.com ibm.com vmware.com cisco.com
dell.com hp.com lenovo.com intel.com nvidia.com amd.com samsung.com paypal.com stripe.com shopify.com ebay.com ebay.es netflix.com nflxvideo.net
spotify.com scdn.co steampowered.com steamstatic.com teamviewer.com anydesk.com rustdesk.com splashtop.com logmein.com screenconnect.com
virustotal.com any.run hybrid-analysis.com malwarebytes.com kaspersky.com eset.com crowdstrike.com sentinelone.com sophos.com
elastic.co splunk.com zabbix.com grafana.com datadoghq.com sentry.io newrelic.com openai.com anthropic.com
agenciatributaria.gob.es seg-social.gob.es sede.agenciatributaria.gob.es dgt.es correos.es bbva.es bancosantander.es caixabank.es
bankinter.com sabadell.com ing.es incibe.es ccn-cert.cni.es aepd.es boe.es policia.es ntp.org pool.ntp.org time.windows.com time.google.com
opendns.com quad9.net dns.google one.one.one.one letsencrypt.org example.com example.org example.net`);

const CC =
  w(`ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo br bs bt bw by bz ca cc cd cf cg ch
ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg er es et eu fi fj fk fm fo fr ga gd ge gf gg gh gi gl gm gn gp gq gr gs
gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly
ma mc md me mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps
pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sk sl sm sn so sr ss st su sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz
ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw`);
export const TLDS = [
  ...CC,
  ...w(`com net org edu gov mil int arpa info biz name pro mobi asia cat coop aero museum jobs tel travel post xxx
app dev page web cloud online site website space tech store shop live life world today news media digital agency company group team email
network systems solutions services support software host hosting domains link click download stream video games game bet casino poker loan
finance money bank credit cash capital fund insurance work works xyz top club vip win bid trade party review science date racing
men icu buzz rest cyou monster cfd sbs quest lol fun mom beauty hair skin makeup autos boats homes yachts zip mov foo bar
wang ltd ink kim red blue pink black green rocks ninja guru expert center zone city land global international foundation institute academy
school education university health care doctor clinic dental hospital legal law lawyer attorney consulting management marketing
design studio photo photos pictures gallery art music film show theater events tickets tours travel holiday flights hotel restaurant bar
pizza cafe wine beer recipes fashion clothing shoes jewelry gold diamonds gift gifts toys baby family kids dog pet farm garden
house property properties estate apartments rent rentals construction builders repair plumbing energy solar auto car cars bike taxi
express delivery supply supplies parts equipment tools industries engineering computer codes dev directory guide wiki blog chat social
community forum dating singles love sexy porn adult sex cam mba phd bio eco earth green swiss berlin london paris amsterdam madrid barcelona
moscow tokyo nyc miami vegas africa gal eus scot wales bzh local lan internal corp home intranet private localdomain onion test example
invalid localhost bit`),
];

/** Numbers of more than three digits that say something by themselves: ports and Windows' own. */
export const NUMBERS =
  w(`20 21 22 23 25 53 67 68 69 80 88 110 123 135 137 138 139 143 161 162 179 389 443 445 464 465 500 514 515 548 554 587 593 631 636 853 873 902 989 990 993 995
1080 1194 1337 1433 1434 1521 1701 1723 1883 1900 2049 2222 2375 2376 3000 3128 3268 3269 3306 3389 3478 4444
4445 4500 5000 5001 5040 5060 5061 5222 5353 5355 5357 5432 5555 5601 5672 5900 5901 5938 5984 5985 5986 6379 6443 6667 6697 7000 7070 7680
8000 8008 8080 8081 8088 8118 8123 8443 8530 8531 8554 8834 8883 8888 9000 9001 9030 9050 9051 9090 9091 9092 9100 9150 9200 9300 9389
9418 9999 10000 10050 10051 11211 11434 15672 17500 21116 25565 27017 31337 47001 49152 50000 50050 50051 51820 1033 3082 1252
65001 4096 2048 1024 8192 1500 4624 4625 4688
8444 1000 1280 1366 1440 1600 1920 2160 2560 3600 3840 7200 15000 20000 30000 60000 86400 100000 300000 600000 604800 16384 32768 65535 65536 1048576
1052672`);

/** NTSTATUS codes of a failed logon, and a few of Windows' own numbers in hexadecimal. */
export const CODES =
  w(`0xc0000001 0xc0000005 0xc0000022 0xc000005e 0xc0000064 0xc000006a 0xc000006d 0xc000006e 0xc000006f 0xc0000070
0xc0000071 0xc0000072 0xc00000dc 0xc0000133 0xc000015b 0xc000018c 0xc0000192 0xc0000193 0xc0000224 0xc0000225 0xc0000234 0xc00002ee
0xc0000371 0xc0000413 0xc0000388 0x0 0x1 0x2 0x4 0xffffffff 0x00000000 0x00000001 0x00000004`);

export const SCHEMES =
  w(`http https ftp ftps sftp ssh file ldap ldaps smb ws wss tcp udp rdp telnet ms-msdt search-ms ms-settings
ms-officecmd ms-excel ms-word ms-powerpoint ms-appinstaller mailto vscode postgres postgresql mysql mongodb mongodb+srv redis rediss amqp
amqps mssql jdbc git s3 gs zoommtg msteams steam WinNT scp davs socks5 rtcp relay relay+tls`);

export const SHARES = w("ADMIN$ C$ D$ E$ F$ IPC$ PRINT$ SYSVOL NETLOGON");

/**
 * What an archive's program and a remote tool put before a name they make up, and Windows before the number of
 * a shadow copy. The rules read the first five.
 */
export const PREFIXES = w(
  "7zO Rar$EX Temp1_ PAExec- __ MSI chocolatey- npm- vscode- HarddiskVolumeShadowCopy",
);

/** Commands of the directory's module, of the server's and of mail's, which a client's Windows does not hold. */
export const DIRECTORY =
  w(`Get-ADUser Get-ADComputer Get-ADGroup Get-ADGroupMember Get-ADPrincipalGroupMembership Get-ADDomain
Get-ADDomainController Get-ADForest Get-ADTrust Get-ADObject Get-ADOrganizationalUnit Get-ADServiceAccount Get-ADReplicationSite
Get-ADDefaultDomainPasswordPolicy Get-ADFineGrainedPasswordPolicy Get-GPO Get-GPOReport Get-ADRootDSE New-ADUser New-ADGroup
New-ADComputer New-ADServiceAccount New-GPO New-GPLink Set-ADUser Set-ADComputer Set-ADObject Set-ADAccountPassword
Set-ADAccountControl Add-ADGroupMember Add-ADComputerServiceAccount Remove-ADUser Remove-ADGroupMember Remove-ADComputer
Unlock-ADAccount Enable-ADAccount Disable-ADAccount Reset-ADServiceAccountPassword Install-ADDSForest Install-ADDSDomainController
Get-Mailbox New-MailboxExportRequest New-InboxRule Set-Mailbox Add-MailboxPermission Search-Mailbox New-ManagementRoleAssignment
Install-Module Install-PackageProvider Find-Module Save-Module Update-Module Import-PSSession Install-Script
Add-ADPrincipalGroupMembership Remove-Service Uninstall-WindowsFeature Remove-WindowsFeature Remove-WBBackupSet Remove-WBCatalog`);

/** Aliases that the gathering did not bring and the rules read, or that stand beside one of them: what each is. */
export const ALIASES: Record<string, string> = {
  algm: "Add-LocalGroupMember",
  nlu: "New-LocalUser",
  gcim: "Get-CimInstance",
  icim: "Invoke-CimMethod",
  rcim: "Remove-CimInstance",
  iwmi: "Invoke-WmiMethod",
  rwmi: "Remove-WmiObject",
};

/**
 * Technical words with no verdict in them that pass anywhere in a line. From `javascript` on, each is one that a
 * rule reads whatever the program is, or that tells its tool (`SAME_AFTER`): none is a word of a sentence.
 */
export const BARE =
  w(`x86 x64 arm64 amd64 win32 win64 utf-8 utf8 sha256 sha1 md5 base64 localhost iex iwr irm wmi winrm rdp smb ssh ftp http https
tcp udp dns dhcp ldap ntlm kerberos lsass sam ntds uac amsi etw wsman psremoting nul javascript vbscript
RunHTMLApplication TCP-LISTEN TCP4-LISTEN MiniDump lsa sekurlsa lsadump logonpasswords privilege advfirewall portproxy opmode
binPath recoveryenabled bootstatuspolicy shadowcopy shadowstorage systemstatebackup usn deletejournal`);

/** What the rules of `rules/windows/` name and nothing above brings. A new rule's names are added here. */
export const RULE_PROGRAMS = w(`
eraser diskshadow sqldumper createdump ntdsutil dumpit mimikatz safetykatz sharpkatz nanodump dumpert outflank-dumpert rubeus
kekeo lazagne sharpdpapi sharpchrome chisel frpc sharphound adfind seatbelt sharpview masscan nbtscan netscan advanced_ip_scanner
dsquery remcomsvc csexecsvc client32 rutserv rfusclient meshagent aa_v3 supremo ieexec imewdbld
nssm nssm64 socat bore devtunnel pscp64 tftp pypykatz wmic`);
/** Files that the rules over the command line name. */
export const RULE_FILES = w("ntds.dit winscp.com frpc.toml frpc.ini id_rsa id_ed25519");
export const RULE_FOLDERS = w("systemroot");
