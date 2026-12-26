// The checks of P1.7 (docs/product/validation-plan.md:870-872) for S's scripts, on the
// development host or any machine without the lab mark:
//
//   node --test harness/lab/server/lab-server.test.mjs
//
// It runs `bash -n` on each script; then each script and action, with --dry-run and a parameter
// file that names no real machine, which must refuse with exit code 2 and one line naming the
// mark's reason, before any action, and make nothing; then the admission check of
// lab-server-lib.sh against the rules lab-s-admit.sh and ../h3/lab-network.sh write, read from a
// stand-in iptables that prints them and changes nothing; then lab_cg_lab_why, which keeps
// lab-s-admit.sh and lab-s-ca.sh to cg-lab, on given kernel releases and roles, and the order of
// their own steps, read from their text; then the keys the scripts read against
// the example of S's parameter file in cg-lab. No script runs past its guard: the parameter file's
// computerName is no machine's, so the guard refuses on a marked host too. On Windows it runs
// Git's bash, never System32's bash.exe, which is WSL's; CG_TEST_BASH names another.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const slash = (p) => p.split("\\").join("/");
const lib = slash(join(here, "..", "h3", "lab-lib.sh"));
const serverLib = slash(join(here, "lab-server-lib.sh"));
const MARK = "/etc/cg-lab/lab-host.json";

function findBash() {
  if (process.env.CG_TEST_BASH) return process.env.CG_TEST_BASH;
  if (process.platform === "win32") {
    const git = "C:/Program Files/Git/bin/bash.exe";
    return existsSync(git) ? git : null;
  }
  return "bash";
}
const bash = findBash();
const noBash = bash === null ? "no Git bash on this Windows host (CG_TEST_BASH names one)" : false;

function run(args, options = {}) {
  return spawnSync(bash, args, { encoding: "utf8", timeout: 60_000, ...options });
}

const work = mkdtempSync(join(tmpdir(), "cg-lab-server-test-"));
after(() => rmSync(work, { recursive: true, force: true }));

const made = {
  evidence: slash(join(work, "cg-evidence")),
  web: slash(join(work, "cg-lab-web")),
  build: slash(join(work, "cg-lab-build")),
  bundle: slash(join(work, "cyberguard")),
  newer: slash(join(work, "cyberguard-newer")),
};
const paramsFile = slash(join(work, "lab-params.json"));
writeFileSync(
  paramsFile,
  JSON.stringify({
    computerName: "cg-lab-test-not-a-machine",
    evidenceRoot: made.evidence,
    s: {
      bundleDir: made.bundle,
      dashboardHostname: "cyberguard.cglab.internal",
      agentServerNames: ["cyberguard.cglab.internal"],
      ports: { https: 443, http: 80, enroll: 8444, heartbeat: 8443 },
    },
    web: { root: made.web, address: "172.16.0.2", port: 8080, name: "downloads.cglab.internal" },
  }),
);

const SCRIPTS = [
  "lab-evaluate.sh",
  "lab-s-admit.sh",
  "lab-s-ca.sh",
  "lab-server-collect.sh",
  "lab-server-fault.sh",
  "lab-server-install.sh",
  "lab-server-lib.sh",
  "lab-server-response.sh",
];

test("every shell script of the folder is in the list, and bash -n reads each", { skip: noBash }, () => {
  const found = readdirSync(here)
    .filter((f) => f.endsWith(".sh"))
    .sort();
  assert.deepEqual(found, SCRIPTS);
  for (const s of SCRIPTS) {
    const r = run(["-n", slash(join(here, s))]);
    assert.equal(r.status, 0, `${s}: ${r.stderr}`);
  }
});

const sha = "0123456789abcdef0123456789abcdef01234567";
const RUNS = [
  ["lab-s-admit.sh", "apply"],
  ["lab-s-admit.sh", "remove"],
  ["lab-s-admit.sh", "status"],
  ["lab-s-ca.sh", "create"],
  ["lab-s-ca.sh", "status"],
  ["lab-server-install.sh", "build", "--sha", sha, "--version", "0.9.0", "--work", made.build],
  ["lab-server-install.sh", "install", "--work", made.build, "--tls-cert", "/srv/cg-lab/tls/a.pem", "--tls-key", "/srv/cg-lab/tls/a.key"],
  ["lab-server-install.sh", "upgrade", "--work", made.build, "--newer-dir", made.newer],
  ["lab-server-install.sh", "anchor"],
  ["lab-server-install.sh", "token", "--for", "PE", "--experiment", "E2"],
  ["lab-server-collect.sh", "--experiment", "E1"],
  ["lab-evaluate.sh", "--experiment", "E3", "--hostname", "pe"],
  ["lab-server-fault.sh", "drop-agent-ports", "--experiment", "E6"],
  ["lab-server-fault.sh", "restore", "--experiment", "E6"],
];

for (const [script, ...args] of RUNS) {
  test(`${script} ${args.join(" ")} refuses here with the mark's reason and makes nothing`, { skip: noBash }, () => {
    const r = run([slash(join(here, script)), ...args, "--params", paramsFile, "--dry-run"], { cwd: work });
    assert.equal(r.status, 2, `exit ${r.status}: ${r.stderr}`);
    const lines = r.stderr.trim().split("\n");
    assert.equal(lines.length, 1, r.stderr);
    assert.match(lines[0], /^lab-[a-z0-9-]+: refused: /);
    if (process.platform === "win32" || !existsSync(MARK)) {
      assert.ok(lines[0].includes(`the lab mark ${MARK} does not exist`), lines[0]);
    }
    assert.equal(r.stdout, "", "no action is printed before the guard");
    for (const p of Object.values(made)) assert.equal(existsSync(p), false, `${p} was made`);
  });
}

test("a script given no parameter file refuses", { skip: noBash }, () => {
  const r = run([slash(join(here, "lab-s-admit.sh")), "status", "--dry-run"], { cwd: work });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /--params, the machine's parameter file, is required/);
});

// lab_admit_check reads DOCKER-USER and CG-LAB-ADMIT with `iptables -w -S <chain>`: a stand-in on
// PATH prints the rules of one case's files and changes nothing.
function admitCheck(name, dockerUser, admit) {
  const dir = slash(join(work, `iptables-${name}`));
  mkdirSync(dir);
  writeFileSync(join(dir, "DOCKER-USER"), dockerUser.join("\n") + "\n");
  writeFileSync(join(dir, "CG-LAB-ADMIT"), admit.join("\n") + "\n");
  const stub = join(dir, "iptables");
  writeFileSync(stub, `#!/bin/sh\n[ "$1" = -w ] && [ "$2" = -S ] && [ -f "${dir}/$3" ] || exit 1\ncat "${dir}/$3"\n`);
  chmodSync(stub, 0o755);
  // Windows names the variable Path: one PATH, the stand-in's folder first.
  const env = {};
  for (const [k, v] of Object.entries(process.env)) if (k.toUpperCase() !== "PATH") env[k] = v;
  env.PATH = `${join(work, `iptables-${name}`)}${delimiter}${process.env.PATH ?? ""}`;
  const body = '. "$1"; . "$2"; shift 2; lab_admit_check "$@"';
  return run(["-c", body, "bash", lib, serverLib, "443", "80", "8444", "8443"], { env });
}

const S_ADMIT_JUMP = "-A DOCKER-USER -m conntrack --ctstate DNAT --ctdir ORIGINAL -m comment --comment cg-lab-s-admit -j CG-LAB-ADMIT";
const S_ADMIT = [
  "-N CG-LAB-ADMIT",
  "-A CG-LAB-ADMIT -i br-+ -m comment --comment cg-lab-s-admit -j RETURN",
  "-A CG-LAB-ADMIT -i docker0 -m comment --comment cg-lab-s-admit -j RETURN",
  "-A CG-LAB-ADMIT -s 172.29.48.1/32 -m comment --comment cg-lab-s-admit -j RETURN",
  "-A CG-LAB-ADMIT -j DROP",
];

test("the admission check accepts lab-s-admit.sh's chain and jump", { skip: noBash }, () => {
  const r = admitCheck("s-admit", ["-N DOCKER-USER", S_ADMIT_JUMP, "-A DOCKER-USER -j RETURN"], S_ADMIT);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /DOCKER-USER sends S's ports \(443 80 8444 8443\) to CG-LAB-ADMIT, whose last rule drops/);
});

test("the admission check accepts ../h3/lab-network.sh's chain and jump", { skip: noBash }, () => {
  const r = admitCheck(
    "h3",
    ["-N DOCKER-USER", "-A DOCKER-USER -m conntrack --ctstate DNAT --ctdir ORIGINAL -j CG-LAB-ADMIT", "-A DOCKER-USER -j RETURN"],
    [
      "-N CG-LAB-ADMIT",
      "-A CG-LAB-ADMIT -i br-+ -j RETURN",
      "-A CG-LAB-ADMIT -i docker0 -j RETURN",
      "-A CG-LAB-ADMIT -s 10.77.0.0/24 -j RETURN",
      "-A CG-LAB-ADMIT -s 192.0.2.20/32 -j RETURN",
      "-A CG-LAB-ADMIT -j DROP",
    ],
  );
  assert.equal(r.status, 0, r.stderr);
});

test("the admission check refuses without the jump or the final DROP, naming both labs' scripts", { skip: noBash }, () => {
  let r = admitCheck("no-jump", ["-N DOCKER-USER", "-A DOCKER-USER -j RETURN"], S_ADMIT);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /refused: DOCKER-USER does not admit S's ports by CG-LAB-ADMIT: port 443; port 80; port 8444; port 8443\./);
  assert.match(r.stderr, /lab-s-admit\.sh apply in cg-lab/);
  assert.match(r.stderr, /lab-network\.sh apply --phase hotspot on H3/);
  r = admitCheck("no-drop", ["-N DOCKER-USER", S_ADMIT_JUMP], S_ADMIT.slice(0, -1));
  assert.equal(r.status, 2);
  assert.match(r.stderr, /CG-LAB-ADMIT's last rule, a DROP/);
});

test("lab-s-admit.sh writes the bare final DROP and the DNAT jump that the admission check reads", () => {
  const text = readFileSync(join(here, "lab-s-admit.sh"), "utf8");
  assert.match(text, /^readonly stage=CG-LAB-ADMIT-NEW$/m);
  assert.match(text, /^ {4}ipt -A "\$stage" -j DROP$/m);
  assert.match(
    text,
    /ipt -I DOCKER-USER 1 -m conntrack --ctstate DNAT --ctdir ORIGINAL -m comment --comment "\$tag" -j "\$stage"/,
  );
  assert.match(text, /ipt -A "\$stage" -s "\$gw\/32" -m comment --comment "\$tag" -j RETURN/);
  assert.match(text, /^ {4}ipt -E "\$stage" CG-LAB-ADMIT$/m);
});

test("lab-s-admit.sh apply inserts the new jump before it deletes the former jumps and chain", () => {
  const text = readFileSync(join(here, "lab-s-admit.sh"), "utf8");
  const apply = text.slice(text.indexOf("\n  apply)\n"), text.indexOf("\n  remove)\n"));
  const at = (s) => {
    const i = apply.indexOf(s);
    assert.ok(i >= 0, `apply lacks: ${s}`);
    return i;
  };
  const drop = at('    ipt -A "$stage" -j DROP\n');
  const jump = at("    ipt -I DOCKER-USER 1 ");
  const former = at("    drop_our_jumps\n    drop_chain CG-LAB-ADMIT\n");
  const rename = at('    ipt -E "$stage" CG-LAB-ADMIT\n');
  assert.ok(drop < jump && jump < former && former < rename, "stage filled, jump, former removed, rename");
  assert.ok(at("    trap apply_failed EXIT\n") < at('    ipt -N "$stage"\n'), "the undoing is armed first");
  assert.ok(at("    apply_phase=swapped\n") < former, "the phase turns before the former chain goes");
  assert.ok(rename < at("    apply_phase=done\n"), "the phase is done after the rename");
});

test("lab-s-admit.sh's undoing keeps a former chain, or its own stage once the former is gone", () => {
  const text = readFileSync(join(here, "lab-s-admit.sh"), "utf8");
  const undo = text.slice(text.indexOf("\napply_failed() {\n"), text.indexOf("\n}\n", text.indexOf("\napply_failed() {\n")));
  assert.ok(undo.length > 0, "apply_failed exists");
  assert.doesNotMatch(undo, /remove_ours|drop_chain CG-LAB-ADMIT\b(?!-)/, "it never deletes the former CG-LAB-ADMIT");
  const swapped = undo.slice(undo.indexOf("    swapped)"), undo.indexOf("    *)"));
  assert.doesNotMatch(swapped, /drop_/, "after the swap it keeps its stage and jump");
  assert.match(undo.slice(undo.indexOf("    *)")), /drop_our_jumps "\$stage"\n\s+drop_chain "\$stage"/);
});

test("lab-s-ca.sh arms its undoing after its own mkdir, and keeps the keys off H1's Windows", () => {
  const text = readFileSync(join(here, "lab-s-ca.sh"), "utf8");
  const mkdir = text.indexOf('  lab_run mkdir -m 0700 "$ca_dir"\n');
  const trap = text.indexOf("  trap create_failed EXIT\n");
  assert.ok(mkdir >= 0 && trap > mkdir, "trap create_failed EXIT follows the mkdir");
  assert.equal(text.indexOf("trap create_failed EXIT"), trap + 2, "no earlier trap");
  assert.match(text, /^ {2}\/mnt\/\*\)$/m);
  assert.match(text, /^ {2}drvfs \| 9p \| v9fs \| virtiofs \| unknown \| UNKNOWN\*\)$/m);
  assert.match(text, /stat -f -c %T "\$p"/);
  assert.ok(text.indexOf('root_fs=$(fs_type "$evidence_root")') < text.indexOf('lab_evidence_init "$evidence_root"'));
  assert.doesNotMatch(text, /hostname alone|vouches for no other name/);
});

// lab_cg_lab_why decides what lab_cg_lab_only refuses: a kernel release and the mark's role, as
// lab-lib.sh's JSON reader gives it (a list joined by commas), in; the reasons, or nothing, out.
test("lab_cg_lab_why admits WSL2's kernel with a mark of S alone, and refuses the rest", { skip: noBash }, () => {
  const WSL = "6.6.87.2-microsoft-standard-WSL2";
  const cases = [
    [WSL, "S", null],
    ["5.15.153.1-Microsoft-standard-WSL2", "S", null],
    ["4.4.0-19041-MICROSOFT", "S", null],
    ["6.8.0-49-generic", "S", /^ the kernel '6\.8\.0-49-generic' is not WSL2's$/],
    [WSL, "S,H3", /^ the lab mark names H3 too /],
    [WSL, "H3", /^ the lab mark names H3 too /],
    ["6.8.0-49-generic", "H3,S", /not WSL2's; the lab mark names H3 too/],
  ];
  const body = '. "$1"; . "$2"; shift 2; while [ $# -gt 0 ]; do echo "[$(lab_cg_lab_why "$1" "$2")]"; shift 2; done';
  const r = run(["-c", body, "bash", lib, serverLib, ...cases.flatMap(([k, m]) => [k, m])]);
  assert.equal(r.status, 0, r.stderr);
  const got = r.stdout.trim().split("\n");
  assert.equal(got.length, cases.length, r.stdout);
  cases.forEach(([k, m, want], i) => {
    const why = got[i].slice(1, -1);
    if (want === null) assert.equal(why, "", `${k} ${m}`);
    else assert.match(why, want, `${k} ${m}`);
  });
});

test("lab-s-admit.sh and lab-s-ca.sh are cg-lab's alone, checked right after the guard", () => {
  for (const s of ["lab-s-admit.sh", "lab-s-ca.sh"]) {
    const text = readFileSync(join(here, s), "utf8");
    assert.match(text, /^\. "\$here\/lab-server-lib\.sh"$/m, s);
    assert.match(text, /^lab_guard S "\$params"\nlab_cg_lab_only$/m, s);
  }
  const lib2 = readFileSync(serverLib, "utf8");
  assert.match(lib2, /\[\[ \$\{1,,\} == \*microsoft\* \]\]/);
  assert.match(lib2, /lab_die 2 "refused: this script is cg-lab's alone:\$why"/);
});

test("the installation records the command key, as command-key.js prints it", () => {
  const text = readFileSync(join(here, "lab-server-install.sh"), "utf8");
  const install = text.slice(text.indexOf("\ndo_install() {\n"), text.indexOf("\nupgrade_stage="));
  const up = install.indexOf("docker compose up -d --wait");
  const key = install.indexOf("lab_run_tee command-key docker compose exec -T api node dist/cli/command-key.js\n");
  assert.ok(up > 0 && key > up, "after the api's first start, which makes the key");
});

// The networks `ip route` lists that overlap one, for the installation's app network and for the
// VPN's (lab-server-response.sh), from a stand-in ip.
test("overlapping_routes names the routes that share an address with a network", { skip: noBash }, () => {
  const body = `. "$1"; . "$2"
ip() { printf '%s\\n' "default via 172.29.48.1 dev eth0" "10.99.0.0/16 dev br-1 proto kernel" "unreachable 10.254.254.0/28" "172.29.48.0/20 dev eth0" "192.0.2.7 dev x"; }
for n in 10.99.126.0/24 10.254.254.0/24 10.231.126.0/24 192.0.2.0/24; do echo "$n:$(overlapping_routes "$n" | tr '\\n' ' ')"; done`;
  const r = run(["-c", body, "bash", lib, serverLib]);
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(r.stdout.trim().split("\n").map((l) => l.trim()), [
    "10.99.126.0/24:10.99.0.0/16",
    "10.254.254.0/24:10.254.254.0/28",
    "10.231.126.0/24:",
    "192.0.2.0/24:192.0.2.7",
  ]);
});

test("each script guards the role S", () => {
  for (const s of SCRIPTS.filter((f) => f !== "lab-server-lib.sh")) {
    assert.match(readFileSync(join(here, s), "utf8"), /^lab_guard S "\$params"$/m, s);
  }
  assert.match(readFileSync(join(here, "..", "h3", "lab-web.sh"), "utf8"), /^lab_guard S "\$params"$/m, "../h3/lab-web.sh");
});

// The keys a script reads with lab_param or lab_param_opt, its web server's under web.
function keysRead(file) {
  const text = readFileSync(file, "utf8");
  const keys = new Set();
  for (const m of text.matchAll(/^\s*lab_param(?:_opt)? \w+ "?([A-Za-z0-9_.$]+)"?/gm)) {
    keys.add(m[1].replace(/^\$web\./, "web."));
  }
  return keys;
}

function flatten(value, prefix = "", out = new Set()) {
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    for (const [k, v] of Object.entries(value)) flatten(v, prefix ? `${prefix}.${k}` : k, out);
  } else {
    out.add(prefix);
  }
  return out;
}

test("the example of S's parameter file in cg-lab holds every key S's scripts read", () => {
  const example = JSON.parse(readFileSync(join(here, "lab-params.example.cg-lab.json"), "utf8"));
  assert.equal(example.computerName, "cg-lab");
  const have = flatten(example);
  const readers = [
    ...SCRIPTS.map((s) => join(here, s)),
    join(here, "..", "h3", "lab-web.sh"),
    join(here, "..", "policy", "lab-server-reading.sh"),
  ].filter((f) => existsSync(f));
  const wanted = new Set();
  for (const f of readers) for (const k of keysRead(f)) wanted.add(k);
  for (const k of ["evidenceRoot", "s.bundleDir", "s.dashboardHostname", "s.ports.enroll", "web.address"]) {
    assert.ok(wanted.has(k), `the scripts are read for ${k}`);
  }
  for (const k of wanted) assert.ok(have.has(k), `lab-params.example.cg-lab.json lacks ${k}`);
});
