//! cmdline_ac_001 (SPEC-021 §Data contracts §1): what is hidden in a command
//! line, by the vectors of `fixtures/redaction_vectors.json` and by lines that
//! a generator makes from a fixed seed: 100 000 of hostile text, 100 000
//! scripts with a second command after an operator, a line break or a block,
//! and a third in half of them, and 25 000 known forms, each with a secret of
//! its own and some over two lines.
//!
//! [`render`] also holds every generated line to the two bounds that
//! cmdline_ac_002 states of them: 3328 units, and 56 units read for each unit
//! of the line.
//!
//! Every secret here is invented, and no line is the text of an attack tool.

use std::ops::AddAssign;
use std::thread;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use cg_agent::cges::redact::{render_command_line, render_counted};
use serde_json::Value;

const MARK: &str = "<redacted>";
/// Units the source delivers of a line.
const LIMIT: usize = 1024;
/// Units a rendered line has at most: 1024 + 9 × 256.
const BOUND: usize = 3328;
/// Units read for each unit of a line at most: seven depths, eight passes.
const READ_BOUND: usize = 56;

fn units(text: &str) -> usize {
    text.encode_utf16().count()
}

// --- The vectors ---------------------------------------------------------------------------

#[test]
fn cmdline_ac_001_the_vectors() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/redaction_vectors.json"
    );
    let text = std::fs::read_to_string(path).expect("the vectors' file");
    let vectors: Vec<Value> = serde_json::from_str(&text).expect("a list of vectors");
    let field = |vector: &Value, name: &str| -> String {
        vector[name].as_str().expect("a text").to_string()
    };
    let mut plain = 0;
    let mut wrong = Vec::new();
    for vector in &vectors {
        let (line, expected) = (field(vector, "line"), field(vector, "expected"));
        let redacted = vector["redacted"].as_bool().expect("a boolean");
        plain += usize::from(!redacted);
        let out = render_command_line(&line);
        if out.text != expected || out.redacted != redacted {
            wrong.push(format!(
                "[{}] redacted {}\n  in   {line}\n  want {expected}\n  got  {}",
                field(vector, "group"),
                out.redacted,
                out.text
            ));
        }
    }
    println!(
        "{} vectors, {plain} of them with nothing to hide",
        vectors.len()
    );
    assert!(
        wrong.is_empty(),
        "{} of {} vectors failed\n{}",
        wrong.len(),
        vectors.len(),
        wrong.join("\n")
    );
    assert!(vectors.len() >= 1286, "only {} vectors", vectors.len());
    assert!(plain >= 453, "only {plain} with nothing to hide");
}

// --- The generator -------------------------------------------------------------------------

/// A linear congruential generator: the same lines at every run.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from((self.0 >> 33) % n as u64).expect("below n")
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    fn pick<T: Copy>(&mut self, list: &[T]) -> T {
        list[self.below(list.len())]
    }
}

const SEED: u64 = 20_261_225;
const THREADS: usize = 4;

/// What a run of generated lines counted, for the test's own output.
#[derive(Default)]
struct Tally {
    lines: usize,
    /// Lines in which something was hidden.
    hidden: usize,
    /// Lines of a second sort, which each test names.
    others: usize,
    passes: usize,
    /// Units read for each unit of a line, in tenths, at most.
    read: usize,
    longest: usize,
}

impl AddAssign for Tally {
    fn add_assign(&mut self, other: Self) {
        self.lines += other.lines;
        self.hidden += other.hidden;
        self.others += other.others;
        self.passes = self.passes.max(other.passes);
        self.read = self.read.max(other.read);
        self.longest = self.longest.max(other.longest);
    }
}

/// `total` lines made and checked by `one`, on some threads, each with a seed
/// of its own.
fn generate(total: usize, seed: u64, one: fn(&mut Random, &mut Tally)) -> Tally {
    let mut all = Tally::default();
    thread::scope(|scope| {
        let runs: Vec<_> = (0..THREADS)
            .map(|k| {
                scope.spawn(move || {
                    let first = SEED ^ (seed << 8) ^ k as u64;
                    let mut random = Random(first.wrapping_mul(0x9e37_79b9_7f4a_7c15));
                    let mut tally = Tally::default();
                    while tally.lines < total / THREADS {
                        one(&mut random, &mut tally);
                    }
                    tally
                })
            })
            .collect();
        for run in runs {
            all += run.join().expect("a line broke a rule");
        }
    });
    println!(
        "{} lines, {} with something hidden, {} of the second sort; at most {} passes, \
         {}.{} units read for each and {} units in a result",
        all.lines,
        all.hidden,
        all.others,
        all.passes,
        all.read / 10,
        all.read % 10,
        all.longest
    );
    all
}

/// The line as the agent sends it, held to the bounds that hold for all.
fn render(line: &str, tally: &mut Tally) -> String {
    let (out, effort) = render_counted(line);
    let length = units(&out.text);
    assert!(length <= BOUND, "{length} units\n  in   {line}");
    assert!(effort.settled, "eight passes did not settle\n  in   {line}");
    assert!(
        effort.units_read <= READ_BOUND * effort.units,
        "{} units read of {}\n  in   {line}",
        effort.units_read,
        effort.units
    );
    assert!(
        out.redacted || out.text == line || units(line) >= LIMIT,
        "changed without the marker\n  in   {line}\n  out  {}",
        out.text
    );
    tally.lines += 1;
    tally.hidden += usize::from(out.redacted);
    tally.passes = tally.passes.max(effort.passes);
    tally.longest = tally.longest.max(length);
    tally.read = tally.read.max(effort.units_read * 10 / effort.units.max(1));
    out.text
}

// --- Hostile text --------------------------------------------------------------------------

/// Programs whose own path holds a secret's name.
const PROGRAMS: &[&str] = &[
    r"C:\Program Files\my password safe\token secret.exe ",
    r#""C:\a b\pass word 1.exe" "#,
    r"C:\token\password.exe ",
    r"\\srv\secret share\a.cmd ",
];

/// Half of a surrogate pair reaches the agent as U+FFFD.
fn any_unit(random: &mut Random) -> char {
    let x = u32::try_from(random.below(0x1_0000)).expect("16 bits");
    char::from_u32(x).unwrap_or(char::REPLACEMENT_CHARACTER)
}

/// The first `n` units of a text.
fn cut(text: &str, n: usize) -> String {
    String::from_utf16_lossy(&text.encode_utf16().take(n).collect::<Vec<_>>())
}

/// A line of shells, most of them inside one of cmd, with quotes that the
/// command line of one takes away.
fn shells_line(random: &mut Random) -> String {
    let mut line = String::from(random.pick(&["cmd /c ", "cmd /c ", "cmd /c \"", ""]));
    let shell = random.pick(&["pwsh -c ", "powershell -c ", "powershell "]);
    let between = 1 + random.below(8);
    while units(&line) < LIMIT {
        if random.one_in(between) {
            line.push_str(random.pick(SHELLS));
        } else {
            line.push_str(shell);
        }
    }
    cut(&line, 200 + random.below(LIMIT - 199))
}

/// What stands between the shells of a line.
const SHELLS: &[&str] = &[
    "\"a;b c\" ",
    "\"a b\" ",
    "\"",
    "\\\"",
    "cmd /c ",
    "bash -c ",
    "& ",
    ";",
    "\n",
    "if(1){",
    "} ",
    "(a ",
    ") ",
    "net user b c ",
    "--password ",
    "-enc ",
];

/// A line of the rules' own words, quotes, backslashes and marks, and the
/// program's path that some of them begin with.
fn hostile_line(random: &mut Random) -> (String, &'static str) {
    let kind = random.below(21);
    if kind == 20 {
        return (shells_line(random), "");
    }
    let length = match kind {
        0 => 900 + random.below(1400),
        1 | 2 => 200 + random.below(824),
        _ => random.below(160),
    };
    // Some lines repeat a few pieces, others take any.
    let few: Vec<&str> = (0..3).map(|_| random.pick(PIECES)).chain([" "]).collect();
    let pieces = if kind == 1 { &few[..] } else { PIECES };
    let program = if random.one_in(5) {
        random.pick(PROGRAMS)
    } else {
        ""
    };
    let mut text = String::new();
    let mut count = 0;
    while count < length {
        if random.one_in(20) {
            text.push(any_unit(random));
            count += 1;
        } else {
            let piece = random.pick(pieces);
            text.push_str(piece);
            count += units(piece);
        }
    }
    let line = format!("{program}{text}");
    let whole = kind == 0;
    (if whole { line } else { cut(&line, LIMIT) }, program)
}

#[test]
fn cmdline_ac_001_hostile_text() {
    let tally = generate(100_000, 1, |random, tally| {
        let (line, program) = hostile_line(random);
        let out = render(&line, tally);
        assert!(
            out.starts_with(program.trim_end()),
            "the program's path went\n  in   {line}\n  out  {out}"
        );
        let again = render_command_line(&out).text;
        assert_eq!(again, out, "a second time changes it\n  in   {line}");
    });
    assert!(
        tally.hidden >= tally.lines / 3,
        "too few lines reach a rule: {}",
        tally.hidden
    );
}

// --- Known forms ---------------------------------------------------------------------------

/// A word of a secret: eight to twelve characters, found nowhere else.
fn word(random: &mut Random) -> String {
    let mut word = String::from(char::from(random.pick(b"ABCDEFGHJKMNPQRSTVWXYZ")));
    for _ in 0..5 + random.below(5) {
        let digit = random.one_in(3);
        let from: &[u8] = if digit {
            b"0123456789"
        } else {
            b"bcdfghjkmnpqrstvwxyz"
        };
        word.push(char::from(random.pick(from)));
    }
    word + "7Q"
}

/// What a secret may hold between two of its words, by how it is written: a
/// blank ends one without quotes.
const BARE: &[&str] = &[
    "", "", "", "!", "#", "$", "%", "*", "+", ".", "?", "@", "_", "~", "=", "[", "]", "{", "}",
    "(", ")", "-", "/", "\\",
];
const QUOTED: &[&str] = &[QUOTE, " ", " ", "&", "|", ";", ",", "<", ">", ":", "^"];
const IN_DATA: &[&str] = &[
    "", "", "", "!", "#", "$", "%", "*", "+", ".", "?", "@", "_", "~", "[", "]", "{", "}", "(",
    ")", "-", "/", " ",
];
/// Stands for a quote, written as the quotes around the secret ask.
const QUOTE: &str = "\"";

/// How a line is written: `COMMANDS`, `DATA` or `STATEMENTS`.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Command,
    Data,
    Statement,
}

/// What hostile text is made of.
const PIECES: &[&str] = &[
    "password",
    "pass",
    "pwd",
    "token",
    "secret",
    "apikey",
    "Authorization",
    "Bearer",
    "Basic",
    "cookie",
    "net",
    "net.exe",
    "use",
    "user",
    "cmd",
    "/c",
    "/k",
    "powershell",
    "-Command",
    "-c",
    "-enc",
    "mysql",
    "-p",
    "-P",
    "/p",
    "-u",
    "/u",
    "-pw",
    "--password",
    "--token",
    "curl",
    "sshpass",
    "psexec",
    "schtasks",
    "/rp",
    "reg",
    "add",
    "/v",
    "/d",
    "ConvertTo-SecureString",
    "-AsPlainText",
    "PSCredential",
    "echo",
    "docker",
    "login",
    "--password-stdin",
    "set",
    "setx",
    "vault",
    "sqlplus",
    "a/b@c",
    "bitsadmin",
    "/setcredentials",
    "identified",
    "by",
    "https://",
    "u:p@h",
    "://",
    "@",
    ":",
    "=",
    "==",
    "=>",
    ";",
    "&",
    "&&",
    "|",
    "||",
    ",",
    "(",
    ")",
    "{",
    "}",
    "[",
    "]",
    "<",
    ">",
    r#"""#,
    r#"""#,
    r#"""#,
    "'",
    "'",
    "`",
    r"\",
    r"\",
    r#"\""#,
    r#"\\""#,
    r#""""#,
    "''",
    " ",
    " ",
    " ",
    " ",
    "\t",
    "\n",
    "\n",
    "\r\n",
    "\r",
    "^\n",
    "\\\n",
    "`\n",
    "# ",
    "<# ",
    " #>",
    "--% ",
    "<<x\n",
    "@'\n",
    "\n'@",
    "\u{a0}",
    "\u{e9}",
    "\u{1f600}",
    "\u{fffd}",
    "$",
    "%",
    "*",
    "^",
    "N'",
    "@'",
    "$(",
    "<redacted>",
    "<redacted",
    "redacted>",
    "-----BEGIN PRIVATE KEY-----",
    "-----END",
    "eyJhbGciOiJub25lIn0",
    "ghp_",
    "AKIA",
    "JABwAGEAcwBzAHcAbwByAGQAPQAnAEgAdQBuAHQAZQByADIAJwA=",
    "Hunter2",
    "x",
    "1",
    "8080",
    "8080:80",
    r"C:\",
    r"\\srv\share",
    "/",
    "-",
    "--",
    "/user:",
    ".",
    "_",
    "Server=",
    "Password=",
    "Database=",
    "kubectl",
    "--from-literal=",
    "werfault",
    "-Name",
    "-Value",
    "Start-Process",
    "New-Object",
    "-ArgumentList",
    "user,bob,x",
    "'a','b'",
    "@(",
    "@{",
    "::new(",
    "MapNetworkDrive(",
    "$x=",
    "$env:TOKEN",
    "change_password",
    "rabbitmqctl",
    "wsl",
    "bash",
    "<<<",
    "^|",
    "^&",
    "echo.",
    "set /p =",
    ">nul",
    "2>&1",
    "http://h.example/x",
    "REG_DWORD",
    "/t",
    "SetPassword(",
    "hooks.slack.com/services/a/b/c",
    "https://api.telegram.org/bot1:",
    r"C:\a b\c.exe",
    "smbclient",
    "wmic",
    "call",
    "change",
];
/// Commands with a secret at `#`.
const COMMANDS: &[&str] = &[
    r"net use \\srv\share # /user:d\u",
    r"net use \\srv\share /user:d\u #",
    r#"net use Z: "\\srv\my share" #"#,
    "net user bob # /add",
    r#"net user "John Doe" # /add"#,
    r"psexec \\h -u U -p # cmd",
    "schtasks /create /tn x /tr c.cmd /ru u /rp #",
    "cmdkey /generic:h /user:u /pass:#",
    "wmic /node:h /user:u /password:# os get name",
    "sc config s obj= u password= #",
    "tool --password # --x",
    "tool --password=# --x",
    "tool --client-secret # --x",
    "tool -ApiKey:# -x",
    "tool /password # /x",
    "mysql -u root -p# db",
    r#""C:\Program Files\MySQL\mysql.exe" -u root -p# db"#,
    "sqlcmd -S h -U sa -P # -Q x",
    "sqlcmd -S h -U sa -P# -Q x",
    "sshpass -p # ssh h",
    "curl -u admin:# https://h.example/",
    "curl --user admin:# https://h.example/",
    "plink -pw # h",
    "7z a -p# a.7z d",
    "docker login -u u -p # h",
    "msbuild a.sln /p:Password=# /m",
    "docker run --env=DB_PASSWORD=# img",
    "setx DB_PASSWORD #",
    r"reg add HKLM\S\Winlogon /v DefaultPassword /t REG_SZ /d # /f",
    "anytool -u bob -p # --run",
    "rasdial vpn bob #",
    "openssl pkcs12 -in a -passin pass:# -nodes",
    r"pspasswd \\h bob #",
    "bitsadmin /setcredentials j SERVER BASIC bob #",
    "netdom join h /userd:u /passwordd:#",
    "az login -u app -p # --tenant t",
    "az keyvault secret set --name n --value #",
    "aws configure set aws_secret_access_key # --profile p",
    "redis-cli -h h -a # ping",
    "keytool -list -storepass # -v",
    "xfreerdp /v:h /u:bob /p:# /cert:ignore",
    "lftp -u bob,# h",
    "smbclient //h/s -U bob%# -c ls",
    "gcloud sql x --password=# --quiet",
    "kubectl create secret generic s --from-literal=k=#",
    "vault kv put kv/app k=#",
    "msiexec /i a.msi ADMIN_PASSWORD=# /qn",
    r"nssm set s ObjectName d\u #",
    "taskkill /s h /u u /p # /im a.exe",
    "plink -ssh -l u -pw # h uptime",
    "cmdkey /add:h /user:u /pass #",
    "app --contrase\u{f1}a # --x",
    "ssh-keygen -t ed25519 -N # -f k",
    "tool --my-key # --x",
    "autologon bob corp # /accepteula",
    "nuget push a.nupkg # -Source https://h.example/v3",
    "nuget setapikey # -Source https://h.example/v3",
    "npm config set _auth #",
    "ngrok config add-authtoken #",
    "msiexec /i a.msi SKEY=# /qn",
    "cscript ospp.vbs /inpkey:#",
    "netdom join h /ud:u /pd:#",
    "snmpwalk -v2c -c # h",
    "sqlpackage /a:Export /su:sa /sp:# /tf:a.bacpac",
    "rabbitmqctl change_password bob #",
    "rabbitmqctl add_user bob #",
    "mc alias set m https://h.example bob #",
    "smbclient //h/s # -U bob",
    "redis-cli -h h AUTH #",
    "manage-bde -unlock D: -rp #",
    "aws ssm put-parameter --name /db/password --value # --type x",
    r"anytool -u .\bob -p # --run",
    r"curl -u .\bob:# https://h.example/",
    "curl https://h.example/ -H X-Api-Key:#",
];
/// Commands whose own quotes hold the secret, at the first `@`.
const DATA: &[&str] = &[
    r#"tool "<a><password>@</password></a>" --x"#,
    r#"app.exe "Server=db;Password=@;Database=app" --x"#,
    r#"app.exe "Server=db;User Id=sa;Pwd=@;Encrypt=true""#,
    r#"app.exe "password=@" --x"#,
    r#"psql "host=h password=@ dbname=app""#,
    r#"curl -H "X-Api-Key: @" https://h.example/"#,
    r#"curl -H "Authorization: Bearer @" https://h.example/"#,
    r#"curl -H "Authorization: @" https://h.example/"#,
    r#"curl -H "Cookie: @" https://h.example/"#,
    r#"curl -d "{\"user\":\"u\",\"password\":\"@\"}" https://h.example/"#,
    r#"curl -d "user=u&password=@&x=1" https://h.example/"#,
    "git clone https://u:@@h.example/r.git",
    "psql postgresql://u:@@h.example:5432/app",
    r#"winscp.com /command "open sftp://u:@@h.example/" exit"#,
    r#"sqlcmd -S h -Q "ALTER LOGIN sa WITH PASSWORD = '@'""#,
    r#"mysql -e "CREATE USER 'a' IDENTIFIED BY '@'""#,
    // The same over lines.
    "curl -d \"{\n \\\"user\\\": \\\"u\\\",\n \\\"password\\\":\n  \\\"@\\\"\n}\" https://h.example/",
    "sqlcmd -S h -Q \"ALTER LOGIN sa\r\n WITH PASSWORD =\r\n '@'\"",
    "mysql -e \"CREATE USER 'a'\n IDENTIFIED BY\n '@'\"",
    "python -c \"import x\nx.login('u', password=\n '@')\"",
];
/// Statements of PowerShell with a secret at `#`.
const STATEMENTS: &[&str] = &[
    "$password=#; foo",
    "$password = #; foo",
    "$env:PGPASSWORD=#; psql",
    "New-LocalUser bob -Password (ConvertTo-SecureString # -AsPlainText -Force)",
    "ConvertTo-SecureString -String # -AsPlainText -Force",
    "$c = New-Object PSCredential('u', (ConvertTo-SecureString # -AsPlainText -Force))",
    "New-Object Net.NetworkCredential('u', #)",
    "New-Object Net.NetworkCredential ('u', #)",
    "New-Object Net.NetworkCredential -ArgumentList 'u', #",
    "[Environment]::SetEnvironmentVariable('API_TOKEN', #)",
    "[Environment]::SetEnvironmentVariable( 'API_TOKEN' , # )",
    "Connect-X -Server h -Credential u -Password # -Force",
    "@{ user = 'u'; password = # }",
    "Invoke-RestMethod h -Headers @{ Authorization = # }",
    "& tool @('-u','bob','-p',#)",
    "& tool @('--password',#,'--x')",
    "& tool @( '--password' , # , '--x' )",
    "Start-Process net -ArgumentList 'user','bob',#",
    "Start-Process net -ArgumentList @( 'user', 'bob', # ) -Wait",
    "Start-Process net -ArgumentList:'user' , 'bob' , #",
    "Start-Process net.exe -Verb RunAs -ArgumentList 'user','bob',#",
    "$p = # | ConvertTo-SecureString -AsPlainText -Force",
    r"$n.MapNetworkDrive('Z:','\\h\s',$false,'bob',#)",
    "& net.exe @('user','bob',#,'/add')",
    r"Set-ItemProperty -Path HKLM:\S -Name DefaultPassword -Value #",
];

/// One of the known forms, with its quotes, and the place of the secret in it.
struct Form {
    kind: Kind,
    template: String,
    /// The quote around the secret, or nothing.
    quote: &'static str,
}

impl Form {
    fn any(random: &mut Random) -> Form {
        let (kind, list, quotes): (_, _, &[&str]) = match random.below(4) {
            0 => (Kind::Statement, STATEMENTS, &["'", "\""]),
            1 => (Kind::Data, DATA, &[""]),
            _ => (Kind::Command, COMMANDS, &["", "", "\""]),
        };
        Form {
            kind,
            template: random.pick(list).to_string(),
            quote: random.pick(quotes),
        }
    }

    /// The form over two lines: `lines`, a line break and what takes it away,
    /// after one of its blanks outside quotes.
    fn break_after_a_blank(&mut self, random: &mut Random, lines: &str) {
        if !self.template.contains(' ') {
            return;
        }
        let mut in_quotes = false;
        let is_free = |c: char| {
            in_quotes ^= c == '"' || c == '\'';
            c == ' ' && !in_quotes
        };
        let blanks: Vec<usize> = self.template.match_indices(is_free).map(|x| x.0).collect();
        self.template.insert_str(random.pick(&blanks) + 1, lines);
    }

    /// The form with `secret` where its `#` or its first `@` stands.
    fn with(&self, secret: &str) -> String {
        let place = if self.kind == Kind::Data { "@" } else { "#" };
        self.template.replacen(place, secret, 1)
    }

    fn quoted(&self, secret: &str) -> String {
        let quote = match (self.quote, self.kind) {
            ("'", _) => "''",
            (_, Kind::Statement) => "'",
            _ => "\\\"",
        };
        format!("{0}{1}{0}", self.quote, secret.replace(QUOTE, quote))
    }

    /// The signs that a secret may hold here.
    fn signs(&self) -> Vec<&'static str> {
        match self.kind {
            // A blank ends an address, and a value of libpq.
            Kind::Data if self.template.contains("://u:@") || self.template.contains("dbname") => {
                IN_DATA.iter().copied().filter(|x| *x != " ").collect()
            }
            Kind::Data => IN_DATA.to_vec(),
            _ if self.quote.is_empty() => BARE.to_vec(),
            _ => BARE.iter().chain(QUOTED).copied().collect(),
        }
    }
}

/// One or two words, with a sign between them.
fn secret(random: &mut Random, signs: &[&str]) -> (String, Vec<String>) {
    let mut words = vec![word(random)];
    let mut text = words[0].clone();
    if random.one_in(2) {
        words.push(word(random));
        text = format!("{text}{}{}", random.pick(signs), words[1]);
    }
    (text, words)
}

/// What a command is passed to another program in, or nothing.
#[derive(Clone, Copy, PartialEq)]
enum Wrap {
    Alone,
    AfterPowerShell,
    CmdRaw,
    CmdBare,
    CmdEscaped,
    CmdTwice,
    PowerShell,
    Ssh,
    CmdInPowerShell,
    PowerShellInCmd,
    Bash,
    Encoded,
    Task,
    Service,
    Wmic,
}

const WRAPS: &[Wrap] = &[
    Wrap::Alone,
    Wrap::CmdRaw,
    Wrap::CmdBare,
    Wrap::CmdEscaped,
    Wrap::CmdTwice,
    Wrap::PowerShell,
    Wrap::Ssh,
    Wrap::CmdInPowerShell,
    Wrap::PowerShellInCmd,
    Wrap::Bash,
    Wrap::Encoded,
    Wrap::Task,
    Wrap::Service,
    Wrap::Wmic,
];
/// Those of a form over lines: cmd reads the first line of its script alone.
const LINES_WRAPS: &[Wrap] = &[
    Wrap::Alone,
    Wrap::PowerShell,
    Wrap::Ssh,
    Wrap::Bash,
    Wrap::Encoded,
    Wrap::Task,
];
const STATEMENT_WRAPS: &[Wrap] = &[
    Wrap::AfterPowerShell,
    Wrap::PowerShell,
    Wrap::PowerShellInCmd,
    Wrap::Encoded,
];

impl Wrap {
    fn around(self, s: &str) -> String {
        match self {
            Wrap::Alone => s.to_string(),
            Wrap::AfterPowerShell => format!("powershell {s}"),
            Wrap::CmdRaw => format!("cmd.exe /c \"{s}\""),
            Wrap::CmdBare => format!("cmd /d /c {s}"),
            Wrap::CmdEscaped => format!("cmd /c {}", escaped(s)),
            Wrap::CmdTwice => format!(r#"cmd /s /c ""C:\Program Files\a\b.exe" & {s}""#),
            Wrap::PowerShell => format!("powershell -NoP -Command {}", escaped(s)),
            Wrap::Ssh => format!("ssh h.example {}", escaped(s)),
            Wrap::CmdInPowerShell => {
                format!("powershell -c {}", escaped(&Wrap::CmdEscaped.around(s)))
            }
            Wrap::PowerShellInCmd => format!("cmd /c \"powershell -Command {}\"", escaped(s)),
            Wrap::Bash => format!("bash -lc {}", escaped(s)),
            Wrap::Encoded => format!("{ENCODED}{}", STANDARD.encode(utf16le(s))),
            Wrap::Task => format!("schtasks /create /tn x /tr {} /sc once", escaped(s)),
            Wrap::Service => format!(
                "sc create s binPath= {} start= auto",
                escaped(&format!("cmd /c {s}"))
            ),
            Wrap::Wmic => format!("wmic process call create {}", escaped(s)),
        }
    }

    /// What the shell that reads the form takes away with a line break after it.
    fn escape(self) -> Option<&'static str> {
        match self {
            Wrap::CmdRaw | Wrap::CmdBare | Wrap::CmdEscaped | Wrap::CmdTwice => Some("^"),
            Wrap::CmdInPowerShell => Some("^"),
            Wrap::Ssh | Wrap::Bash => Some("\\"),
            Wrap::PowerShell | Wrap::AfterPowerShell => Some("`"),
            Wrap::PowerShellInCmd | Wrap::Encoded => Some("`"),
            Wrap::Alone | Wrap::Task | Wrap::Service | Wrap::Wmic => None,
        }
    }

    /// One shell's quotes inside another's do not keep an operator from the
    /// outer one: no line with a secret that holds one works.
    fn allows(self, sign: &str, template: &str) -> bool {
        if !matches!(self, Wrap::CmdInPowerShell | Wrap::PowerShellInCmd) {
            return true;
        }
        let operator = ["&", "|", ";"].contains(&sign);
        !operator && (sign != " " || !template.contains(['&', '|', ';']))
    }
}

const ENCODED: &str = "powershell -enc ";

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// An argument in quotes, as the C runtime of a Windows program reads one.
fn escaped(s: &str) -> String {
    let mut out = String::from("\"");
    let mut slashes = 0;
    for c in s.chars() {
        if c == '"' {
            out.push_str(&"\\".repeat(slashes + 1));
        }
        slashes = if c == '\\' { slashes + 1 } else { 0 };
        out.push(c);
    }
    out + &"\\".repeat(slashes) + "\""
}

/// What stands in the base64 of a result between its marks, read from each
/// place at which a character may begin.
fn readable(out: &str) -> String {
    let base64 = &out[ENCODED.len()..];
    let mut text = String::new();
    for piece in base64.split(MARK) {
        let piece = piece.trim_end_matches('=');
        for skipped in 0..8.min(piece.len()) {
            // Eight characters hold three units, so each of them may begin one.
            let whole = (piece.len() - skipped) / 8 * 8;
            let bytes = STANDARD_NO_PAD
                .decode(&piece[skipped..skipped + whole])
                .expect("base64");
            for odd in 0..2 {
                let units: Vec<u16> = bytes[odd.min(bytes.len())..]
                    .chunks_exact(2)
                    .map(|b| u16::from_le_bytes([b[0], b[1]]))
                    .collect();
                text.push_str(&String::from_utf16_lossy(&units));
                text.push('\n');
            }
        }
    }
    text
}

/// The line cut by the source inside the secret or after it: a long path of a
/// program in front brings it to 1024 units.
fn cut_line(random: &mut Random, line: &str, first: &str) -> Option<String> {
    let line: Vec<char> = line.chars().collect();
    let first: Vec<char> = first.chars().collect();
    let at = line.windows(first.len()).position(|x| x == first)?;
    let kept = at + 4 + random.below(line.len() - at - 4);
    let path = "d".repeat((LIMIT - 8).checked_sub(kept)?);
    let text: String = line[..kept].iter().collect();
    Some(format!("C:\\{path}.exe {text}"))
}

#[test]
fn cmdline_ac_001_no_piece_of_a_secret() {
    let tally = generate(25_000, 2, |random, tally| {
        let mut form = Form::any(random);
        let wrap = random.pick(match form.kind {
            Kind::Statement => STATEMENT_WRAPS,
            _ if form.template.contains('\n') => LINES_WRAPS,
            _ => WRAPS,
        });
        let mut signs = form.signs();
        signs.retain(|sign| wrap.allows(sign, &form.template));
        let (mut secret, words) = secret(random, &signs);
        let mut hidden = MARK.to_string();
        // A " outside a script is not PowerShell's, to which a ' in it opens another text.
        let is_whole = wrap != Wrap::AfterPowerShell || form.quote == "'";
        let escape = wrap.escape().filter(|_| is_whole && random.one_in(3));
        if let Some(escape) = escape {
            let lines = format!("{escape}{}", random.pick(BREAKS));
            let is_bare =
                form.kind == Kind::Command && form.quote.is_empty() && wrap != Wrap::Encoded;
            // PowerShell's ` is no part of a switch, and in a word it goes with the CR alone.
            let joins = escape != "`" || (lines == "`\n" && form.template.contains(" #"));
            if is_bare && joins && random.one_in(4) {
                // In the middle of the secret, where it stays as quotes do.
                secret = format!("{}{lines}{}", words[0], words[words.len() - 1]);
                hidden = format!("{MARK}{lines}{MARK}");
            } else {
                // A " right after cmd's ^ is none for cmd.
                let has_blank = random.one_in(2) || (escape == "^" && !is_bare);
                let blank = if has_blank { " " } else { "" };
                form.break_after_a_blank(random, &(lines + blank));
            }
        }
        let line = wrap.around(&form.with(&form.quoted(&secret)));
        if units(&line) >= LIMIT {
            return;
        }
        // What tells the secret of `$p = 'X' | …` comes after it: a vector holds that line cut.
        let may_cut = wrap != Wrap::Encoded && !form.template.starts_with("$p ");
        // After that path, ssh is an argument, and what it passes on is no script.
        let may_cut = may_cut && !(wrap == Wrap::Ssh && escape.is_some());
        let is_cut = may_cut && random.one_in(4);
        if is_cut {
            let line = cut_line(random, &line, &words[0]).expect("the secret stands in the line");
            assert_eq!(units(&line), LIMIT);
            let out = render(&line, tally);
            tally.others += 1;
            for word in &words {
                assert!(!out.contains(word), "{word}\n  in   {line}\n  out  {out}");
                assert!(
                    (4..word.len()).all(|n| !out.ends_with(&word[..n])),
                    "the start of {word}\n  in   {line}\n  out  {out}"
                );
            }
            return;
        }
        let out = render(&line, tally);
        if wrap == Wrap::Encoded {
            let text = readable(&out);
            assert!(out.contains(MARK), "\n  in   {line}\n  out  {out}");
            for word in &words {
                assert!(!text.contains(word), "{word}\n  in   {line}\n  out  {out}");
            }
            return;
        }
        // The secret goes, and nothing else does.
        let best = wrap.around(&form.with(&format!("{0}{hidden}{0}", form.quote)));
        assert_eq!(out, best, "\n  in   {line}");
    });
    assert!(tally.others > 0, "no line was cut");
}

// --- A second command after an operator or a line break ------------------------------------

/// A quote that is a character for a program, and closes the word for cmd.
const ANOTHER_WORD: &str = r#" "x\"&"#;
/// A comment with a quote and a bracket, which end with its line.
const COMMENT: &str = " # it's 'so (\n";
/// The same right after a redirection of PowerShell.
const TOUCHING: &str = " 2>&1# it's 'so (,\n";

const SECOND: &str = r"second.exe c d /e http://h.example/x.txt C:\t\y.txt";
const THIRD: &str = "third.exe f g.txt";
const BREAKS: &[&str] = &["\n", "\r\n"];

/// A script with one of the known forms, an operator or a line break and a
/// second command, and a third in the next line of some: the script, what must
/// stay at its end, and the words of the secret that no one may read in the
/// result.
fn script(random: &mut Random) -> (String, String, Vec<String>) {
    let form = Form::any(random);
    let has_lines = form.template.contains('\n');
    let by_line = has_lines || random.one_in(3);
    let (wraps, operators): (&[Wrap], &[&str]) = match form.kind {
        _ if by_line => (
            match form.kind {
                Kind::Statement => &[Wrap::PowerShell],
                _ if has_lines => &[Wrap::PowerShell, Wrap::Bash, Wrap::Ssh],
                _ => &[
                    Wrap::Alone,
                    Wrap::CmdRaw,
                    Wrap::CmdBare,
                    Wrap::CmdEscaped,
                    Wrap::PowerShell,
                    Wrap::Bash,
                    Wrap::Ssh,
                ],
            },
            &["\n", "\r\n", " \n ", "\n\n\t", COMMENT],
        ),
        Kind::Statement => (
            &[Wrap::PowerShell],
            &[";", "; ", " ; ", "|", " | ", " <# it's (; #>; "],
        ),
        _ => (
            &[Wrap::CmdRaw, Wrap::CmdBare, Wrap::CmdEscaped],
            &[
                "&",
                " & ",
                "&&",
                " && ",
                "|",
                " | ",
                "||",
                r#"&"C:\a b\x.exe"&"#,
            ],
        ),
    };
    let wrap = random.pick(wraps);
    let mut operators = operators.to_vec();
    if wrap == Wrap::Alone {
        // No shell reads the line, and it has no comments.
        operators.pop();
    }
    if wrap == Wrap::PowerShell && by_line {
        operators.push(TOUCHING);
    }
    if wrap == Wrap::CmdBare && !by_line {
        // A ' that nothing closes, and cmd's " after a backslash, stay quotes to a program alone.
        operators.extend([" '&", "'&", ANOTHER_WORD]);
    }
    let signs = ["", "", "!", "#", "$", "+", ".", "_", "~", "-"];
    let (secret, mut words) = secret(random, &signs);
    let mut first = form.with(&format!("{0}{secret}{0}", form.quote));
    if form.kind == Kind::Command && random.one_in(4) {
        // Up to its secret: the second command does not hold it.
        first = form.template.split('#').take(1).collect();
        if random.one_in(2) {
            first.truncate(first.trim_end().len());
        }
        words.clear();
    }
    let operator = random.pick(&operators);
    let mut rest = SECOND.to_string();
    if random.one_in(2) {
        rest = format!("{SECOND}{}{THIRD}", random.pick(BREAKS));
    }
    if [ANOTHER_WORD, COMMENT, TOUCHING].contains(&operator) {
        // With a second word after `add-authtoken`, the first one is a user and stays.
        words.clear();
    }
    let line = wrap.around(&format!("{first}{operator}{rest}"));
    (line, rest, words)
}

/// A script of PowerShell with one of the known forms and a second command, right
/// after the block that holds the first, or in quotes that the command line
/// takes away: the script, its end and the secret's words, as [`script`] does.
fn block_or_quotes(random: &mut Random) -> (String, String, Vec<String>) {
    let mut form = Form::any(random);
    let (secret, words) = secret(random, &["", "", "!", "+", "_", "~", "-"]);
    if random.one_in(2) {
        let first = form.with(&format!("{0}{secret}{0}", form.quote));
        let (opens, closes) = random.pick(&[
            ("if(1){", "}"),
            ("if(1){ ", " } "),
            ("if($x){foreach($i in 1){", "}}"),
            ("& {", "} "),
            ("switch(1){1{", "}2{x.exe}}"),
            ("tool.exe (1) {", "} -x "),
        ]);
        let rest = format!("{closes}{SECOND}");
        let line = Wrap::PowerShell.around(&format!("{opens}{first}{rest}"));
        return (line, rest, words);
    }
    while form.kind != Kind::Command {
        form = Form::any(random);
    }
    let first = form.template.split('#').next().unwrap_or_default();
    let operator = random.pick(&[";", "; ", "|", "\n", "\r\n"]);
    let shell = random.pick(&["powershell -c ", "powershell ", "cmd /c powershell -c "]);
    let shell = if operator.contains('\n') {
        "powershell -c "
    } else {
        shell
    };
    let line = format!("{shell}{first}\"{secret}{operator}{SECOND}\"");
    (line, SECOND.to_string(), words)
}

/// Marks that somebody typed, near each other or not, and what stands after
/// the last but one: a second command and the last mark.
fn between_marks(random: &mut Random) -> (String, String) {
    let gap = 1 + random.below(12);
    let most = 200 + random.below(650);
    let mut line = String::from("cmd /c rem ");
    let mut count = 0;
    while count < most {
        let between = "a".repeat(random.below(gap));
        line = line + MARK + " " + &between;
        count += 2 + between.len();
    }
    let end = [
        random.pick(&["&", "&&", " & ", "|"]),
        random.pick(&["x.exe /go", "x /a", "ab", "x"]),
        random.pick(&[" ", "&", " & "]),
    ];
    let end = MARK.to_string() + &end.concat() + MARK;
    (line + &end, end)
}

#[test]
fn cmdline_ac_001_a_second_command_stays() {
    let tally = generate(100_000, 3, |random, tally| {
        if random.one_in(20) {
            let (line, end) = between_marks(random);
            let out = render(&line, tally);
            tally.others += 1;
            assert!(out.ends_with(&end), "\n  in   {line}\n  out  {out}");
            return;
        }
        let (line, rest, words) = if random.one_in(4) {
            block_or_quotes(random)
        } else {
            script(random)
        };
        if units(&line) >= LIMIT {
            return;
        }
        let out = render(&line, tally);
        let end = out.strip_suffix('"').unwrap_or(&out);
        assert!(end.ends_with(&rest), "\n  in   {line}\n  out  {out}");
        for word in &words {
            assert!(!out.contains(word), "{word}\n  in   {line}\n  out  {out}");
        }
    });
    assert!(tally.others > 0, "no line has marks that somebody typed");
}
