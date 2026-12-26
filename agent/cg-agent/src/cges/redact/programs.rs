//! The programs that take a secret by its position or by a short switch: the
//! tables of SPEC-021 §Data contracts §1, R4. `rule_programs` applies them.

use super::shapes::{is_device, is_drive, is_network_share, is_slashed_share, is_web_share};

/// *Programs of which only what is listed stays.*
pub(super) struct Listed {
    pub programs: &'static [&'static str],
    /// The word that must come first, switches apart.
    pub first: Option<&'static str>,
    /// How many of the first words stay, a whole address among them.
    pub words: usize,
    /// What stays wherever it is.
    pub shapes: &'static [fn(&[u16]) -> bool],
    /// The switches whose value after a `:` or `=` stays.
    pub values: &'static [&'static str],
    /// The switches whose next word stays.
    pub next_words: &'static [&'static str],
    /// Its words end at a closing bracket.
    pub in_brackets: bool,
}

const NOTHING: Listed = Listed {
    programs: &[],
    first: None,
    words: 0,
    shapes: &[],
    values: &[],
    next_words: &[],
    in_brackets: false,
};

pub(super) const LISTED: &[Listed] = &[
    Listed {
        programs: &["net", "net1"],
        first: Some("use"),
        shapes: &[is_drive, is_device, is_network_share, is_web_share],
        values: &["user", "u", "persistent"],
        ..NOTHING
    },
    Listed {
        programs: &["net", "net1"],
        first: Some("user"),
        words: 1,
        values: &[
            "active",
            "countrycode",
            "expires",
            "homedir",
            "passwordchg",
            "passwordreq",
            "logonpasswordchg",
            "profilepath",
            "scriptpath",
            "times",
            "workstations",
        ],
        ..NOTHING
    },
    Listed {
        programs: &["cmdkey"],
        values: &["add", "generic", "delete", "list", "user"],
        ..NOTHING
    },
    Listed {
        programs: &["schtasks"],
        next_words: &[
            "tn", "tr", "sc", "mo", "d", "m", "i", "st", "et", "ri", "du", "sd", "ed", "ru", "s",
            "u", "xml", "ec", "delay", "rl", "fo", "id",
        ],
        ..NOTHING
    },
    Listed {
        // The word after -p is the switches' to hide.
        programs: &["pspasswd", "pspasswd64"],
        words: 1,
        shapes: &[is_network_share],
        next_words: &["u", "p"],
        ..NOTHING
    },
    Listed {
        programs: &["convertto-securestring"],
        in_brackets: true,
        ..NOTHING
    },
    Listed {
        programs: &[
            "networkcredential",
            "net.networkcredential",
            "system.net.networkcredential",
            "pscredential",
            "management.automation.pscredential",
            "system.management.automation.pscredential",
        ],
        words: 1,
        in_brackets: true,
        ..NOTHING
    },
    Listed {
        programs: &["autologon", "autologon64"],
        words: 2,
        ..NOTHING
    },
    Listed {
        programs: &["rasdial"],
        words: 2,
        values: &["domain", "phone", "phonebook", "callback"],
        ..NOTHING
    },
    Listed {
        programs: &["htpasswd"],
        words: 2,
        ..NOTHING
    },
    Listed {
        programs: &["openssl"],
        first: Some("passwd"),
        next_words: &["salt", "in"],
        ..NOTHING
    },
    Listed {
        programs: &["vault"],
        first: Some("login"),
        values: &["method", "address", "namespace", "path"],
        ..NOTHING
    },
    Listed {
        programs: &["smbclient"],
        shapes: &[is_slashed_share],
        next_words: &["u", "w", "c", "i", "l", "d", "n", "p", "s", "m", "t", "o"],
        ..NOTHING
    },
];

/// *Programs with a short switch for the secret.* The next word is hidden, and
/// the switch's own value after a `:` or `=`.
pub(super) struct Short {
    pub programs: &'static [&'static str],
    /// A program whose name begins with one of these counts too.
    pub beginnings: &'static [&'static str],
    /// One of these words must follow, when there are any.
    pub with: &'static [&'static str],
    pub switches: &'static [&'static str],
    /// The switches count in either case, and not only as written.
    pub any_case: bool,
    /// What follows the letter in its word is hidden too: `-pHunter2`.
    pub attached: bool,
    /// Alone, the switch asks for the password, and the next word stays.
    pub asks: bool,
    /// The program's switches end at its first word that is none.
    pub leading: bool,
}

const NO_SWITCH: Short = Short {
    programs: &[],
    beginnings: &[],
    with: &[],
    switches: &[],
    any_case: false,
    attached: false,
    asks: false,
    leading: false,
};

pub(super) const SHORT: &[Short] = &[
    Short {
        programs: &[
            // Sysinternals and its kin.
            "psexec",
            "psexec64",
            "paexec",
            "pskill",
            "pskill64",
            "pslist",
            "pslist64",
            "psinfo",
            "psinfo64",
            "psservice",
            "psservice64",
            "psloggedon",
            "psfile",
            "pssuspend",
            "psshutdown",
            "psgetsid",
            "pspasswd",
            "pspasswd64",
            "cpau",
            // Windows' own.
            "systeminfo",
            "tasklist",
            "taskkill",
            "driverquery",
            "getmac",
            "gpresult",
            "openfiles",
            "eventcreate",
            "takeown",
            "waitfor",
            "certutil",
            "signtool",
            "wevtutil",
            "winrm",
            "winrs",
            // Remote desktops and disks.
            "rdesktop",
            "xfreerdp",
            "wfreerdp",
            "veracrypt",
            "truecrypt",
        ],
        switches: &["p"],
        any_case: true,
        ..NO_SWITCH
    },
    Short {
        programs: &["sshpass"],
        switches: &["p"],
        attached: true,
        leading: true,
        ..NO_SWITCH
    },
    Short {
        programs: &[
            "mongo",
            "mongosh",
            "mongodump",
            "mongorestore",
            "mongoexport",
            "mongoimport",
        ],
        beginnings: &["mysql", "mariadb"],
        switches: &["p"],
        attached: true,
        ..NO_SWITCH
    },
    Short {
        programs: &[
            "docker", "podman", "nerdctl", "helm", "oc", "az", "cf", "ibmcloud",
        ],
        with: &["login"],
        switches: &["p"],
        attached: true,
        ..NO_SWITCH
    },
    Short {
        programs: &["sqlcmd", "osql", "isql", "bcp"],
        switches: &["P", "z", "Z"],
        attached: true,
        ..NO_SWITCH
    },
    Short {
        programs: &["7z", "7za", "7zr", "7zz", "7zg", "rar", "unrar", "winrar"],
        switches: &["p", "hp"],
        any_case: true,
        attached: true,
        asks: true,
        ..NO_SWITCH
    },
    Short {
        programs: &["zip", "unzip"],
        switches: &["P"],
        attached: true,
        ..NO_SWITCH
    },
    Short {
        beginnings: &["snmp"],
        switches: &["c", "A", "X"],
        attached: true,
        ..NO_SWITCH
    },
    Short {
        programs: &["ssh-keygen"],
        switches: &["N", "P"],
        ..NO_SWITCH
    },
    Short {
        programs: &["openssl"],
        switches: &["k", "K"],
        ..NO_SWITCH
    },
    Short {
        programs: &["redis-cli"],
        switches: &["a"],
        ..NO_SWITCH
    },
    Short {
        programs: &[
            "ldapsearch",
            "ldapmodify",
            "ldapadd",
            "ldapdelete",
            "ldapwhoami",
        ],
        switches: &["w"],
        ..NO_SWITCH
    },
    Short {
        programs: &["ldappasswd"],
        switches: &["w", "s", "a"],
        ..NO_SWITCH
    },
    Short {
        programs: &["vmrun"],
        switches: &["gp", "vp"],
        ..NO_SWITCH
    },
    Short {
        programs: &["pvk2pfx"],
        switches: &["pi", "po"],
        any_case: true,
        ..NO_SWITCH
    },
    Short {
        programs: &["netdom"],
        switches: &["pd", "po", "pt"],
        any_case: true,
        ..NO_SWITCH
    },
    Short {
        programs: &["manage-bde"],
        switches: &["rp"],
        any_case: true,
        ..NO_SWITCH
    },
    Short {
        programs: &["sqlpackage"],
        switches: &["sp", "tp"],
        any_case: true,
        ..NO_SWITCH
    },
    Short {
        programs: &["az", "gh", "gcloud"],
        with: &["secret", "secrets"],
        switches: &["b"],
        ..NO_SWITCH
    },
];

/// *Words after another*, all but the first `kept`, up to the next switch.
pub(super) struct After {
    pub programs: &'static [&'static str],
    /// A switch, by its name alone, when `is_switch`.
    pub word: &'static str,
    pub is_switch: bool,
    pub kept: usize,
}

const fn after(programs: &'static [&'static str], word: &'static str, kept: usize) -> After {
    After {
        programs,
        word,
        is_switch: false,
        kept,
    }
}

const fn after_switch(programs: &'static [&'static str], word: &'static str, kept: usize) -> After {
    After {
        programs,
        word,
        is_switch: true,
        kept,
    }
}

pub(super) const AFTER: &[After] = &[
    after_switch(&["bitsadmin"], "setcredentials", 4),
    after_switch(&["ldifde", "csvde"], "b", 2),
    after_switch(&["logman"], "u", 1),
    after(&["nssm"], "objectname", 1),
    after_switch(&["az", "gh", "aws"], "value", 0),
    after_switch(&["az", "gh"], "body", 0),
    after_switch(&["slmgr", "slmgr.vbs"], "ipk", 0),
    after(&["rclone"], "obscure", 0),
    after(&["redis-cli"], "auth", 0),
    after(&["nuget"], "push", 1),
    after(&["rabbitmqctl"], "add_user", 1),
    after(&["mc"], "set", 3),
    after(&["mc"], "add", 2),
];

/// *An argument by its number*, counted from one.
pub(super) const CALLS: &[(&str, usize)] = &[("mapnetworkdrive(", 5), ("change(", 8)];
/// The same of `wmic service … call change , , , , , ,"user","X"`.
pub(super) const WMIC_CHANGE: usize = 8;

/// *A part of a word.*
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Part {
    /// After a `%`: `bob%X`.
    Percent,
    /// After the `,` of the word that follows `-u`: `-u bob,X`.
    Comma,
    /// From the first `/` to the last `@` or the end: `system/X@orcl`.
    Slash,
    /// After the `=` of each pair: `password=X`.
    Pair,
    /// After the `=` of a `--from-literal` pair.
    Literal,
}

pub(super) fn part_of(program: &str) -> Option<Part> {
    match program {
        "smbclient" | "rpcclient" => Some(Part::Percent),
        "lftp" => Some(Part::Comma),
        "sqlplus" | "sqlldr" | "exp" | "imp" | "expdp" | "impdp" | "rman" => Some(Part::Slash),
        "vault" => Some(Part::Pair),
        "kubectl" | "oc" => Some(Part::Literal),
        _ => None,
    }
}

/// Types of the registry whose data is a number.
pub(super) const NUMBERS: &[&str] = &["reg_dword", "reg_qword", "dword", "qword"];

/// Whether a program is a command of PowerShell that sets a property or a
/// variable, whose `-Name` and `-Value` may be short.
pub(super) fn sets_a_property(program: &str) -> bool {
    matches!(program, "sp" | "sv" | "si" | "ni")
        || ["set-", "new-", "add-"]
            .iter()
            .any(|x| program.starts_with(x))
}

/// *A pipe*: commands that write their words.
pub(super) const WRITERS: &[&str] = &["echo", "write-output", "write-host", "printf"];

/// Programs that read a secret, whatever it is.
pub(super) const READ_A_SECRET: &[&str] = &[
    "convertto-securestring",
    "sudo",
    "chpasswd",
    "passwd",
    "openssl",
    "runas",
];

/// Programs that read a text or a script, and no secret.
pub(super) const READ_A_TEXT: &[&str] = &[
    "cmd",
    "powershell",
    "pwsh",
    "bash",
    "sh",
    "zsh",
    "dash",
    "ksh",
    "python",
    "python3",
    "py",
    "perl",
    "ruby",
    "node",
    "php",
    "iex",
    "foreach",
    "%",
    "where",
    "?",
    "select",
    "sort",
    "group",
    "measure",
    "tee",
    "sls",
    "more",
    "find",
    "findstr",
    "grep",
    "egrep",
    "sed",
    "awk",
    "head",
    "tail",
    "cut",
    "tr",
    "wc",
    "xargs",
    "cat",
    "jq",
    "sqlcmd",
    "sqlplus",
    "mysql",
    "psql",
    "sqlite3",
    "diskpart",
];

/// How the names of PowerShell's own commands begin, which read a text too.
pub(super) const CMDLETS: &[&str] = &[
    "add-", "convert", "export-", "foreach-", "format-", "get-", "group-", "import-", "invoke-",
    "join-", "measure-", "new-", "out-", "select-", "set-", "sort-", "split-", "start-", "tee-",
    "test-", "where-", "write-",
];

/// R5: the switches of any program that take a user, or `user:secret`.
pub(super) const USER_SWITCHES: &[&str] =
    &["u", "user", "username", "proxy-user", "creds", "credential"];
