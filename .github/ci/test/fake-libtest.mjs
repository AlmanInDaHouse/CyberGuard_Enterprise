// A stand-in for a Rust test binary run through cargo, for test-shards.test.mjs: invoked as
// `node fake-libtest.mjs --test <target> ... -- <libtest options>`, it answers `--list` and
// `--exact <name> --test-threads=1` as libtest does, from the JSON in FAKE_LIBTEST:
// { tests, fail?, harness? ("libtest" | "custom"), ignoreFilter?, crash?, sleep?, sleepSeconds?, wrongName?, listExtra?,
//   listExit?, noise? }.
const cfg = JSON.parse(process.env.FAKE_LIBTEST ?? "{}");
const tests = cfg.tests ?? [];
const args = process.argv.slice(2);
const libtest = args.slice(args.indexOf("--") + 1);
const out = (s) => process.stdout.write(s);

if (libtest.includes("--list")) {
  for (const t of tests) out(`${t}: test\n`);
  if (cfg.listExtra) out(`${cfg.listExtra}\n`);
  if (cfg.harness !== "terse") out(`\n${tests.length} tests, 0 benchmarks\n`);
  process.exit(cfg.listExit ?? 0);
}

const exact = libtest.includes("--exact");
const filters = libtest.filter((a, i) => !a.startsWith("--") && libtest[i - 1] !== "--test-threads");
let selected = cfg.ignoreFilter ? tests : tests.filter((t) => filters.some((f) => (exact ? t === f : t.includes(f))));
out(`\nrunning ${selected.length} ${selected.length === 1 && cfg.harness !== "custom" ? "test" : "tests"}\n`);
let failed = 0;
for (const t of selected) {
  const shown = cfg.wrongName === t ? `${t}_other` : t;
  if (cfg.sleep === t) {
    // A scenario that never ends within the job's timeout.
    out(`test ${shown} ... `);
    await new Promise((r) => setTimeout(r, (cfg.sleepSeconds ?? 600) * 1000));
  }
  if (cfg.crash === t) {
    out(`test ${shown} ... `);
    process.exit(3);
  }
  const bad = (cfg.fail ?? []).includes(t);
  if (cfg.harness === "custom") out(`test ${shown} ... ${bad ? "FAILED" : "ok"}\n`);
  else {
    out(`test ${shown} ... `);
    // A child's output, between libtest's "test <name> ... " and its result, as in the bundle job.
    if (cfg.noise) out("[SC] OpenService FAILED 1060:\n\nThe specified service does not exist as an installed service.\n\n");
    out(`${bad ? "FAILED" : "ok"}\n`);
  }
  if (bad) failed++;
}
out(`\ntest result: ${failed ? "FAILED" : "ok"}. ${selected.length - failed} passed; ${failed} failed; 0 ignored; 0 measured; ${tests.length - selected.length} filtered out; finished in 0.01s\n\n`);
process.exit(failed ? 101 : 0);
