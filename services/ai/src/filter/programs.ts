/**
 * What a switch or a key says of the value that follows it: that it is a secret, an account or a
 * version (SPEC-038 §Requirements F5). By its own name, or by the program that takes it.
 */

/**
 * Programs whose own switch takes an account. After any other, what follows `-u` or `--user` is read as
 * the rest is: a module, a target or a branch is no person. PowerShell's commands say it by their
 * parameters.
 */
const ACCOUNT_OF: Readonly<Record<string, string>> = {
  net: "/user /u",
  logman: "-u",
  pspasswd: "-u",
  psservice: "-u",
  pskill: "-u",
  pslist: "-u",
  psinfo: "-u",
  psloglist: "-u",
  psshutdown: "-u",
  pssuspend: "-u",
  psgetsid: "-u",
  runas: "/user",
  cmdkey: "/user",
  wmic: "/user",
  nltest: "/user",
  wbadmin: "-user",
  schtasks: "/ru /u",
  psexec: "-u",
  psexec64: "-u",
  paexec: "-u",
  winrs: "-u -username /u /username",
  tasklist: "/u",
  taskkill: "/u",
  systeminfo: "/u",
  driverquery: "/u",
  getmac: "/u",
  eventcreate: "/u",
  gpresult: "/u /user",
  wevtutil: "/u",
  repadmin: "/u",
  dsquery: "-u",
  dsget: "-u",
  dsadd: "-u",
  dsmod: "-u",
  curl: "-u --user --proxy-user",
  wget: "--user",
  sqlcmd: "-u",
  osql: "-u",
  bcp: "-u",
  mysql: "-u --user",
  mysqldump: "-u --user",
  psql: "-u --username",
  mongo: "-u --username",
  mongosh: "-u --username",
  "redis-cli": "--user",
  docker: "-u --username",
  az: "-u --username",
  svn: "--username",
};

/** Programs whose own switch takes a secret under a name that does not say so. */
const SECRET_OF: Readonly<Record<string, string>> = {
  "7z": "-p",
  "7za": "-p",
  "7zg": "-p",
  rar: "-p -hp",
  winrar: "-p -hp",
  certutil: "-p",
  openssl: "-k",
  chisel: "--auth",
  frpc: "-t",
  bore: "-s",
  psexec: "-p",
  psexec64: "-p",
  paexec: "-p",
  sqlcmd: "-p",
  osql: "-p",
  bcp: "-p",
  winrs: "-p /p",
  schtasks: "/rp /p",
  tasklist: "/p",
  taskkill: "/p",
  systeminfo: "/p",
  driverquery: "/p",
  getmac: "/p",
  eventcreate: "/p",
  gpresult: "/p",
  netdom: "/pd /po /passwordd /passwordo",
  mysqldump: "-p",
  mongo: "-p",
  mongosh: "-p",
  csvde: "-b",
  ldifde: "-b",
  ldapsearch: "-w",
  docker: "-p",
  az: "-p",
  sshpass: "-p",
  "redis-cli": "-a",
  "convertto-securestring": "-st -str -stri -strin -string",
};

/** The endings of a file that Windows runs. */
export const RUNNABLE = /\.(?:exe|com|bat|cmd|ps1|vbs|js|scr|msi|dll|cpl|pif)$/i;
/** Verbs of cmd's that do something with what follows them. */
export const VERBS: ReadonlySet<string> = new Set(
  "start call del erase rd rmdir md mkdir copy move ren rename type echo mklink assoc ftype pushd for if".split(
    " ",
  ),
);

/** Tools for which a hyphen and a slash lead one switch: Windows' own and those of its administrators. */
const TWO_LEADS: ReadonlySet<string> = new Set(
  `net logman pspasswd psservice pskill pslist psinfo psloglist psshutdown pssuspend psgetsid runas cmdkey wmic nltest
  wbadmin schtasks psexec psexec64 paexec winrs tasklist taskkill systeminfo driverquery getmac eventcreate gpresult
  wevtutil repadmin dsquery dsget dsadd dsmod sqlcmd osql bcp netdom csvde ldifde certutil`.split(
    /\s+/,
  ),
);
const oneLead = (name: string): string => name.replace(/^\/(?=[a-z])/, "-");

const switchesOf = (
  of: Readonly<Record<string, string>>,
): ((programs: Iterable<string>, name: string) => boolean) => {
  const by = new Map(
    Object.entries(of).map(([tool, list]) => [
      tool,
      new Set(list.split(" ").map((x) => (TWO_LEADS.has(tool) ? oneLead(x) : x))),
    ]),
  );
  return (programs, name) => {
    for (const p of programs)
      if (by.get(p)?.has(TWO_LEADS.has(p) ? oneLead(name) : name) === true) return true;
    return false;
  };
};
/** Whether a switch, in lower case, takes an account in one of `programs`. */
export const takesAccount = switchesOf(ACCOUNT_OF);
/** Whether it takes a secret there. */
export const takesSecret = switchesOf(SECRET_OF);

export const USER_SWITCH: ReadonlySet<string> = new Set([
  "/user",
  "/ru",
  "/u",
  "-u",
  "-user",
  "--user",
  "-username",
  "--username",
  "-credential",
]);

const pieces = (name: string): string[] =>
  name
    .normalize("NFD")
    .replace(/\p{M}/gu, "")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z]+/)
    .filter(Boolean);
const SECRET_LAST: ReadonlySet<string> = new Set([
  "password",
  "passwd",
  "pass",
  "passphrase",
  "passcode",
  "pwd",
  "pw",
  "psw",
  "secret",
  "token",
  "clave",
  "contrasena",
  "contrasenia",
  "contrasenya",
  "senha",
  "authorization",
  "bearer",
  "passwort",
  "kennwort",
  "pin",
]);

export function namesSecret(name: string): boolean {
  const p = pieces(name);
  return (
    p.length > 0 &&
    (SECRET_LAST.has(p.at(-1) as string) ||
      /(?:password|passwd|passphrase|(?<!by|com)pass|secret(?:value|string|text)?|pwd|token|(?:api|access|private|account|shared|auth|encryption|secret)key)$/.test(
        p.join(""),
      ))
  );
}
/** Whether such a name asks for the secret or does without it: what a blank parts from it is none. */
export function asksForSecret(name: string): boolean {
  const [first = "", ...more] = pieces(name);
  return more.length > 0 && /^(?:no|without|ask|prompt|show|require)$/.test(first);
}

export const namesVersion = (name: string): boolean =>
  /^(?:version|ver)$/.test(pieces(name).at(-1) ?? "");
