// The checks of P1.7 (docs/product/validation-plan.md:870-872) for H3's scripts and lab-web.sh,
// which runs on S, on the development host or any machine without the lab mark:
//
//   node --test harness/lab/h3/lab-h3.test.mjs
//
// It runs `bash -n` on each script; then each script and action, with --dry-run and a parameter
// file that names no real machine, which must refuse with exit code 2 and one line naming the
// mark's reason, before any action, and make nothing; then the library's checks of values, and,
// where python3 runs (not on Windows), its JSON reader; lab-web.sh's role and keys; and
// lab-memory.sh's roles, H3 on H3 and S in cg-lab, read from its text. No script
// runs past its guard: the parameter file's computerName is no machine's, so the guard refuses on
// a marked host too.
// On Windows it runs Git's bash, never System32's bash.exe, which is WSL's; CG_TEST_BASH names
// another.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const slash = (p) => p.split("\\").join("/");
const lib = slash(join(here, "lab-lib.sh"));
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

const work = mkdtempSync(join(tmpdir(), "cg-lab-h3-test-"));
after(() => rmSync(work, { recursive: true, force: true }));

const made = {
  evidence: slash(join(work, "cg-evidence")),
  pool: slash(join(work, "cglab-pool")),
  web: slash(join(work, "cg-lab-web")),
};
const paramsFile = slash(join(work, "lab-params.json"));
writeFileSync(
  paramsFile,
  JSON.stringify({
    computerName: "cg-lab-test-not-a-machine",
    evidenceRoot: made.evidence,
    h3: {
      poolDir: made.pool,
      uplink: "wlan0",
      peAddress: "192.0.2.20",
      network: {
        name: "cglab",
        bridge: "virbr-cglab",
        address: "10.77.0.1/24",
        dhcpRange: "10.77.0.100,10.77.0.199",
        domain: "cglab.internal",
        dcAddress: "10.77.0.10",
      },
      machines: {
        dc: { name: "DC", iso: "/srv/cg-lab/iso/dc.iso" },
        v11: { name: "V-11", iso: "/srv/cg-lab/iso/v11.iso" },
        v11Copy: { name: "V-11-copy" },
      },
      web: { root: made.web, address: "10.77.0.1", port: 8080, name: "downloads.cglab.internal" },
    },
  }),
);

const SCRIPTS = [
  "lab-checkpoint.sh",
  "lab-e9-clone.sh",
  "lab-lib.sh",
  "lab-memory.sh",
  "lab-network.sh",
  "lab-vm-create.sh",
  "lab-web.sh",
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

const RUNS = [
  ["lab-vm-create.sh", "--role", "v11", "--autostart"],
  ["lab-checkpoint.sh", "take", "--vm", "v11", "--label", "installed"],
  ["lab-checkpoint.sh", "revert", "--vm", "v11", "--label", "installed", "--power-off", "--start"],
  ["lab-checkpoint.sh", "list", "--vm", "v11"],
  ["lab-checkpoint.sh", "delete", "--vm", "v11", "--label", "installed"],
  ["lab-network.sh", "define", "--dns", "dc", "--replace"],
  ["lab-network.sh", "apply", "--phase", "hotspot"],
  ["lab-network.sh", "time", "--ntp", "dc"],
  ["lab-network.sh", "status"],
  ["lab-network.sh", "remove"],
  ["lab-e9-clone.sh", "clone", "--start"],
  ["lab-e9-clone.sh", "offline-read", "--vm", "v11"],
  ["lab-e9-clone.sh", "remove", "--power-off"],
  ["lab-web.sh", "start"],
  ["lab-web.sh", "stop"],
  ["lab-web.sh", "status"],
  ["lab-memory.sh", "--experiment", "E5"],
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
  const r = run([slash(join(here, "lab-memory.sh")), "--experiment", "E5", "--dry-run"], { cwd: work });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /--params, the machine's parameter file, is required/);
});

test("the library's checks of values", { skip: noBash }, () => {
  const cases = [
    ["lab_is_path", "/", false],
    ["lab_is_path", "/.", false],
    ["lab_is_path", "/a/./b", false],
    ["lab_is_path", "/a/../b", false],
    ["lab_is_path", "/var//lib", false],
    ["lab_is_path", "relative/x", false],
    ["lab_is_path", "/srv/cyberguard", true],
    ["lab_is_path", "/srv/cyberguard/", true],
    ["lab_is_lab_path", "/var/lib/cg-evidence", true],
    ["lab_is_lab_path", "/var/lib/libvirt/images/cglab", true],
    ["lab_is_lab_path", "/srv/cg-lab/web", true],
    ["lab_is_lab_path", "/etc", false],
    ["lab_is_lab_path", "/", false],
    ["lab_is_lab_path", "/var/lib/libvirt/images", false],
    ["lab_is_lab_path", "/srv/xcg-lab", false],
    ["lab_is_lab_path", "/srv/cg-lab/../etc", false],
    ["lab_is_dotted_name", "downloads.cglab.internal", true],
    ["lab_is_dotted_name", "downloads", false],
    ["lab_is_range", "10.77.0.100,10.77.0.199", true],
    ["lab_is_range", "10.77.0.100", false],
    ["lab_is_port", "8080", true],
    ["lab_is_port", "70000", false],
    ["lab_is_port", "0", false],
    ["lab_is_cidr", "10.77.0.1/24", true],
    ["lab_is_cidr", "10.77.0.1", false],
    ["lab_is_mac", "52:54:00:ab:cd:ef", true],
    ["lab_is_mac", "52:54:00:AB:CD:EF", false],
  ];
  const body = '. "$1"; shift; while [ $# -gt 0 ]; do if "$1" "$2"; then echo 1; else echo 0; fi; shift 2; done';
  const r = run(["-c", body, "bash", lib, ...cases.flatMap(([f, v]) => [f, v])]);
  assert.equal(r.status, 0, r.stderr);
  const got = r.stdout.trim().split("\n");
  cases.forEach(([f, v, want], i) => assert.equal(got[i], want ? "1" : "0", `${f} ${v}`));
});

function pythonRuns() {
  if (process.platform === "win32") return false;
  const r = spawnSync("python3", ["-I", "-c", "print(1)"], { encoding: "utf8" });
  return r.status === 0;
}

test("the JSON reader of the mark and the parameter file", { skip: noBash || !pythonRuns() ? "python3 does not run here" : false }, () => {
  const read = (name, text) => {
    const f = slash(join(work, name));
    writeFileSync(f, text);
    return run(["-c", '. "$1"; lab_json_lines "$2"', "bash", lib, f]);
  };
  const bom = String.fromCharCode(0xfeff);
  let r = read("mark.json", bom + '{"role": ["S", "H3"], "computerName": "h3", "n": 2, "b": true, "z": null}');
  assert.equal(r.status, 0, r.stdout);
  assert.deepEqual(r.stdout.trim().split("\n").sort(), ["b\ttrue", "computerName\th3", "n\t2", "role\tS,H3"]);
  r = read("nested.json", '{"h3": {"network": {"name": "cglab"}}}');
  assert.equal(r.stdout.trim(), "h3.network.name\tcglab");
  const refused = [
    ["twice.json", '{"role": "S", "role": "H3"}', /twice/],
    ["float.json", '{"port": 80.5}', /not a string/],
    ["list.json", '{"role": [{"a": 1}]}', /not a string/],
    ["dot.json", '{"a.b": 1}', /key of other characters/],
    ["control.json", '{"a": "x\\ny"}', /control character/],
    ["comma.json", '{"a": ["x,y"]}', /comma/],
    ["array.json", "[1]", /not a JSON object/],
    ["broken.json", "{", /is not JSON/],
  ];
  for (const [name, text, why] of refused) {
    r = read(name, text);
    assert.equal(r.status, 1, name);
    assert.match(r.stdout, why, name);
  }
});

test("lab-web.sh runs under the role S and reads its keys under web, or under h3.web", () => {
  const text = readFileSync(join(here, "lab-web.sh"), "utf8");
  assert.match(text, /^lab_guard S "\$params"$/m);
  assert.match(text, /^web=h3\.web$/m);
  assert.match(text, /case "\$k" in web\.\*\) web=web; break ;; esac/);
  for (const k of ["root", "address", "port", "name"]) {
    assert.match(text, new RegExp(`^lab_param \\w+ "\\$web\\.${k}" `, "m"), k);
  }
  assert.match(text, /lab_evidence_init "\$evidence_root" "\$experiment" S$/m);
});

test("lab-memory.sh runs under the role H3 on H3, and S in cg-lab, where no virtual machine exists", () => {
  const text = readFileSync(join(here, "lab-memory.sh"), "utf8");
  assert.match(text, /^role=H3$/m);
  assert.match(text, /^ {2}\*,H3,\*\) ;;\n {2}\*,S,\*\) role=S ;;$/m, "a mark that names H3 keeps H3");
  assert.match(text, /^lab_guard "\$role" "\$params"$/m);
  assert.match(
    text,
    /^if \[ "\$role" = H3 \]; then lab_require_cmd virsh free; else lab_require_cmd free; fi$/m,
  );
  assert.match(text, /^lab_evidence_init "\$evidence_root" "\$experiment" "\$role"$/m);
  assert.match(text, /^if \[ "\$role" = H3 \] \|\| command -v virsh > \/dev\/null 2>&1; then$/m);
  assert.match(text, /lab_log "virsh is not installed: no virtual machine exists on S in cg-lab"/);
  assert.match(text, /lab_read containers-memory docker stats --no-stream/);
});
