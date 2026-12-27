// SPEC-039's criteria marked [D], on one stack brought up from the bundle: off as installed
// (triage_ac_002), the walls (003), nothing else stops (012), what is kept (015), an installation
// whose upgrade left out or misplaced the step of the AI's accounts (019; the step in its place is
// upgrade.test.mjs's), a version whose AI has not passed (020) and the key removed (023). The vendor
// is the tests' own, in a container (ai-stack.mjs). It needs what stack.test.mjs needs, and the
// workspace's packages installed. The tests run in order, each on what the one before leaves.
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { existsSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { after, before, describe, test } from "node:test";
import { KEY, PRODUCT, VENDOR_NAME, buildPassedImage, makeOutside, makeStack, reached, removeImage, runbook, sleep, startVendor, subnetOf, until, writeKey } from "./ai-stack.mjs";
import { IS_ROOT, REPO, ok, run, setEnv } from "./lib.mjs";

const ENABLED = process.env.CG_TEST_STACK === "1" && IS_ROOT;
const LONG_RUNNING = [...PRODUCT, "postgres", "clickhouse", "redis"];
const ONE_SHOTS = ["ingest-migrate", "api-migrate", "ai-migrate"];
const NOT_PASSED = "cg-ai-out: fatal: this version's AI has not passed its evaluation: it has no record";
/** From an evaluation that passes on, the commit's own image runs its AI. */
const HAS_RECORD = existsSync(join(REPO, "services", "ai", "evaluation.json"));

describe("the AI in the bundle's stack", { skip: !ENABLED && "set CG_TEST_STACK=1, as root, with the images built" }, () => {
  let stack;
  let vendor;
  let passed;
  let outside;
  const network = (name) => `${stack.project}_${name}`;
  const networks = () => ok("docker", ["network", "ls", "--format", "{{.Name}}"]).split("\n").filter((n) => n.startsWith(`${stack.project}_`));
  const count = (table) => Number(stack.psql(`SELECT count(*) FROM ai.${table}`));
  /** Ends the services that a start of the stack starts, the stores but, and starts it all again. */
  const restart = () => {
    stack.composeOk(["stop", ...PRODUCT, "ai", "ai-out"]);
    stack.up();
  };

  before(async () => {
    [stack, vendor] = [await makeStack(), await startVendor()];
    passed = buildPassedImage();
  });
  after(() => {
    stack?.down();
    vendor?.stop();
    outside?.stop();
    if (passed) removeImage(passed);
  });

  test("triage_ac_002: as installed, what runs is what ran and ai-migrate, which ends well; there is no ai-net; the pages open", async () => {
    // Compose, the second of SPEC-039's Risks: `up --wait` ends well with a one-shot that ended.
    const up = stack.compose(["up", "-d", "--wait", "--wait-timeout", "600"]);
    assert.equal(up.status, 0, `${up.stderr}\n${stack.compose(["logs", "--no-color", "--tail", "40"]).stdout}`);
    const s = stack.states();
    assert.deepEqual([...s.keys()].sort(), [...LONG_RUNNING, ...ONE_SHOTS].sort());
    stack.healthy(LONG_RUNNING);
    for (const name of ONE_SHOTS) assert.deepEqual([s.get(name).State, s.get(name).ExitCode], ["exited", 0], name);
    assert.ok(!networks().includes(network("ai-net")), networks().join(", "));
    await stack.createAdmin();
    await stack.signIn();
    await stack.pagesOpen(await stack.detects());
    await stack.noPageOf({ alert: randomUUID(), incident: randomUUID(), agent: randomUUID(), rule: "rule.of_no_file" });
  });

  test("triage_ac_002: with a key both containers run and are healthy, and the vendor gets nothing", async () => {
    writeKey(stack.dir, vendor);
    stack.useImage(passed);
    const up = stack.compose(["up", "-d", "--wait", "--wait-timeout", "300"]);
    assert.equal(up.status, 0, `${up.stderr}\n${stack.logs("ai")}\n${stack.logs("ai-out")}`);
    stack.healthy([...LONG_RUNNING, "ai", "ai-out"]);
    vendor.join(network("ai-net"));
    const event = stack.quietEvent();
    await until(() => stack.psql("SELECT state FROM ai.functions") === "working", 60, "the reader does not see the sender");
    await sleep(15_000);
    assert.equal(stack.markOf(event), "", "read with no switch");
    assert.equal(vendor.connections, 0);
  });

  test("triage_ac_003: the reader reaches no outside address and nothing of ai-net; the sender no store, by name or address", () => {
    outside = makeOutside();
    const beyond = outside.addresses.map((address) => `${address}:443`);
    const at = (service, on) => {
      const address = stack.inspect(service).NetworkSettings.Networks[network(on)].IPAddress;
      assert.match(address, /^\d+\.\d+\.\d+\.\d+$/, service);
      return address;
    };
    const stores = [["postgres", 5432], ["clickhouse", 8123], ["redis", 6379]].flatMap(([store, port]) => [`${store}:${port}`, `${at(store, "data")}:${port}`]);
    const sender = [`ai-out:8080`, `${at("ai-out", "ai-link")}:8080`];
    const ofAiNet = [`${VENDOR_NAME}:8443`, `${vendor.addressOn(network("ai-net"))}:8443`, `${at("ai-out", "ai-net")}:8080`];
    // The whole of what each reaches, so that what is missing was asked where the rest answers.
    assert.deepEqual(reached(stack, "ai", [...stores, ...sender, ...ofAiNet, ...beyond, "1.1.1.1:443"]), [...stores, ...sender]);
    assert.deepEqual(reached(stack, "ai-out", [...stores, ...ofAiNet, ...beyond]), [...ofAiNet, ...beyond]);
  });

  test("the runbook's two rules for the host's firewall leave the sender the vendor's address and no other", () => {
    const [vendors, other] = outside.addresses;
    const rules = runbook("ai-triage.md", "ai", "firewall").replaceAll("<address>", vendors).replaceAll("<subnet>", subnetOf(network("ai-net")));
    const both = [`${vendors}:443`, `${other}:443`];
    assert.deepEqual(reached(stack, "ai-out", both), both);
    ok("sh", ["-eu", "-c", rules]);
    try {
      assert.deepEqual(reached(stack, "ai-out", both), [both[0]]);
      assert.deepEqual(reached(stack, "ai", ["ai-out:8080"]), ["ai-out:8080"], "the reader lost the sender");
    } finally {
      ok("sh", ["-eu", "-c", rules.replaceAll("-I DOCKER-USER", "-D DOCKER-USER")]);
    }
    assert.deepEqual(reached(stack, "ai-out", both), both);
  });

  test("triage_ac_003: the key is in the environment of ai-out alone, and the AI publishes no port", () => {
    for (const name of stack.states().keys()) {
      const { Config, HostConfig, NetworkSettings } = stack.inspect(name);
      assert.equal(JSON.stringify([Config, HostConfig]).includes(KEY), name === "ai-out", name);
      if (!name.startsWith("ai")) continue;
      const published = Object.values({ ...HostConfig.PortBindings, ...NetworkSettings.Ports }).flat().filter(Boolean);
      assert.deepEqual(published, [], name);
    }
    for (const service of ["ai", "ai-out", "ai-migrate"]) assert.ok(!stack.logs(service).includes(KEY), service);
  });

  test("with a switch, an event gets its mark", async () => {
    vendor.say("answer", { takes_secrets: 0.9 });
    stack.turnOn();
    await until(() => stack.psql("SELECT count(*) FROM ai.cursors WHERE active") === "1", 60, "the reader does not see the switch");
    assert.equal(await stack.marked(stack.quietEvent()), "rated|high|");
    assert.ok(vendor.requests > 0);
  });

  describe("triage_ac_012: an event that a rule matches gives its alert and its incident, and every page opens", () => {
    /** In each case the vendor's part is told first, and the queue has an act that waits. */
    const goesOn = async () => {
      await stack.pagesOpen(await stack.detects());
      stack.healthy();
    };
    test("with the vendor silent, asked and with a text that waits for it", async () => {
      vendor.say("fail", { kind: "silent" });
      const asked = vendor.requests;
      const waits = stack.quietEvent();
      await until(() => vendor.requests > asked && stack.markOf(waits) === "waiting||", 60, () => `${vendor.requests - asked} requests, the event reads '${stack.markOf(waits)}'`);
      await goesOn();
    });
    test("with the vendor refusing the key; the runbook's steps for another one then have what waited asked at once, and not in an hour", async () => {
      vendor.say("fail", { kind: "status", status: 401 });
      const waits = stack.quietEvent();
      await until(() => stack.psql("SELECT state FROM ai.functions") === "key_refused", 180, "the refusal is not written");
      await goesOn();
      vendor.say("heal");
      const another = `${KEY}-2`;
      setEnv(stack.dir, { CG_AI_TRIAGE_KEY: another });
      ok("sh", ["-eu", "-c", runbook("ai-triage.md", "ai", "another-key")], { cwd: stack.dir, env: stack.env });
      await stack.marked(waits, 60);
      assert.ok(stack.inspect("ai-out").Config.Env.includes(`CG_AI_TRIAGE_KEY=${another}`));
    });
    test("with ai and ai-out stopped", async () => {
      stack.composeOk(["stop", "ai", "ai-out"]);
      for (const name of ["ai", "ai-out"]) assert.equal(stack.states().get(name).State, "exited", name);
      await goesOn();
    });
    test("with ai-migrate failing at the start: Compose starts the rest, and says which one failed", async () => {
      stack.useImage(passed, { "ai-migrate": { environment: { AI_RETENTION_PROCESS_DAYS: "6" } } });
      // Compose, the first of the Risks: what depends on it with `required: false` starts.
      restart();
      assert.equal(stack.states().get("ai-migrate").ExitCode, 1);
      assert.match(stack.logs("ai-migrate"), /cg-ai migrate: fatal: invalid configuration: AI_RETENTION_PROCESS_DAYS: /);
      await goesOn();
      const waited = stack.compose(["up", "-d", "--wait", "--wait-timeout", "300"]);
      assert.equal(waited.status, 1);
      assert.match(waited.stderr, /service "ai-migrate" didn't complete successfully: exit 1/);
      stack.healthy();
      stack.useImage(passed);
      stack.up();
      assert.equal(stack.states().get("ai-migrate").ExitCode, 0);
    });
  });

  describe("triage_ac_020: a version whose AI has not passed", { skip: HAS_RECORD && "this version's AI has a record" }, () => {
    let made;
    let between;
    test("the sender ends with its one line and the vendor gets nothing; the rest runs; what waited is turned off and the marks made stay", async () => {
      vendor.say("heal");
      made = await stack.marked(stack.quietEvent()).then(() => stack.psql("SELECT count(*) FROM ai.texts WHERE state = 'rated'"));
      // One that waits when the version changes.
      vendor.say("fail", { kind: "silent" });
      const waiting = stack.quietEvent();
      await until(() => stack.markOf(waiting) === "waiting||", 60, "the event does not wait");
      stack.composeOk(["stop", "ai", "ai-out"]);
      vendor.say("heal");
      const before = vendor.connections;

      stack.useImage(null);
      // Compose, the third of the Risks: the rest of the stack starts when the sender ends at once.
      restart();
      const waited = stack.compose(["up", "-d", "--wait", "--wait-timeout", "300"]);
      assert.equal(waited.status, 1);
      assert.match(waited.stderr, /ai-out/);
      const lines = stack.logs("ai-out").trim().split("\n");
      assert.ok(lines.length > 0 && lines.every((line) => line === NOT_PASSED), lines.slice(-3).join("\n"));
      await until(() => stack.psql("SELECT state || passed FROM ai.functions") === "not_passedfalse", 60, "the reader does not say it");
      await until(() => stack.markOf(waiting) === "not_rated||turned_off", 60, () => `what waited: ${stack.markOf(waiting)}`);
      between = stack.quietEvent();
      await stack.pagesOpen(await stack.detects());
      stack.healthy();
      assert.equal(stack.markOf(between), "", "an event was read");
      assert.equal(vendor.connections, before);
      assert.equal(stack.psql("SELECT count(*) FROM ai.texts WHERE state = 'rated'"), made);
    });

    test("with a passing record again a new event gets its mark with no new switch, and one that arrived in between has none", async () => {
      const switches = count("switches");
      stack.useImage(passed);
      stack.up();
      await until(() => stack.psql("SELECT state || passed FROM ai.functions") === "workingtrue", 90, "the function does not come back");
      await sleep(10_000);
      await stack.marked(stack.quietEvent());
      assert.equal(stack.markOf(between), "");
      assert.equal(count("switches"), switches);
    });
  });

  describe("triage_ac_023: the key removed", () => {
    const KEPT = ["texts", "maps", "event_marks", "copies", "acts"];
    const removal = () => stack.psql("SELECT coalesce(key_removed_at::text, '') FROM ai.installation");
    const notices = () => stack.psql("SELECT kind || ' ' || send_from FROM ai.notices WHERE kind IN ('key_removed', 'deletion_near') AND withdrawn_at IS NULL ORDER BY send_from").split("\n").filter(Boolean);

    test("the runbook's steps leave no container of the AI, and the start writes the date and the two notices, once", async () => {
      assert.ok(count("texts") > 0);
      assert.equal(removal(), "");
      ok("sh", ["-eu", "-c", runbook("ai-triage.md", "ai", "remove")], { cwd: stack.dir, env: stack.env });
      setEnv(stack.dir, { CG_AI_TRIAGE_KEY: "" });
      ok("sh", ["-eu", "-c", runbook("ai-triage.md", "ai", "remove-start")], { cwd: stack.dir, env: stack.env });
      const s = stack.states();
      assert.ok(!s.has("ai") && !s.has("ai-out"), [...s.keys()].join(", "));
      const date = await until(removal, 30, "no date");
      const both = notices();
      assert.deepEqual(both.map((n) => n.split(" ")[0]), ["key_removed", "deletion_near"]);
      stack.up();
      assert.equal(removal(), date);
      assert.deepEqual(notices(), both);
      assert.ok(count("texts") > 0, "deleted at once");
    });

    test("a start with a key within the 30 days clears the date, and nothing kept is lost", async () => {
      const texts = count("texts");
      setEnv(stack.dir, { CG_AI_TRIAGE_KEY: KEY });
      stack.up();
      assert.equal(removal(), "");
      assert.deepEqual(notices(), []);
      assert.ok(count("texts") >= texts);
      await stack.marked(stack.quietEvent());
    });

    test("31 days later, with nothing started again, ingest's next call leaves nothing of what was kept; the switches and the usage stay", async () => {
      ok("sh", ["-eu", "-c", runbook("ai-triage.md", "ai", "remove")], { cwd: stack.dir, env: stack.env });
      setEnv(stack.dir, { CG_AI_TRIAGE_KEY: "" });
      ok("sh", ["-eu", "-c", runbook("ai-triage.md", "ai", "remove-start")], { cwd: stack.dir, env: stack.env });
      const [switches, usage] = [count("switches"), count("usage")];
      assert.ok(switches > 0 && usage > 0 && count("texts") > 0 && count("acts") > 0);
      stack.psql("UPDATE ai.installation SET key_removed_at = now() - interval '31 days'");
      await until(() => KEPT.every((table) => count(table) === 0), 90, () => KEPT.map((t) => `${t} ${count(t)}`).join(", "));
      assert.deepEqual([count("switches"), count("usage")], [switches, usage]);
      await stack.detects();
    });
  });

  describe("triage_ac_015: what is kept, and a restored server", () => {
    /** A text rated low that arrived so many days ago, with its map and its mark: its row ends 30 days
     *  after. */
    const lowText = (days) => stack.psql(`WITH t AS (
        INSERT INTO ai.texts (org_id, act, class_uid, agent_id, event_id, event_time, arrived_at, text, state, rating, probability, leading_question, answered_by, answers, answered_at, ended_at, kept_until)
        SELECT 'default', sha256('${days}'), 1007, gen_random_uuid(), gen_random_uuid(), at, at, 'a text', 'rated', 'low', 0.1, 'takes_secrets', 'm', '{}', at, at, at
          FROM (SELECT now() - make_interval(hours => 24 * ${days}) AS at) a RETURNING *),
      m AS (INSERT INTO ai.maps (text_id, org_id, entries) SELECT text_id, org_id, '[]' FROM t)
      INSERT INTO ai.event_marks (org_id, agent_id, event_id, class_uid, arrived_at, text_id) SELECT org_id, agent_id, event_id, class_uid, arrived_at, text_id FROM t`);
    const ages = () => stack.psql("SELECT string_agg((extract(epoch FROM now() - arrived_at) / 86400)::int::text, ',' ORDER BY arrived_at) FROM ai.texts");

    test("ingest deletes what is past its end with no container of the AI running, and nothing before its end", async () => {
      assert.ok(!stack.states().has("ai"));
      // The removal of the tests above would take everything.
      stack.psql("UPDATE ai.installation SET key_removed_at = NULL");
      lowText(29);
      // The second one goes by a later call, which the first text has then outlived too.
      for (const past of [31, 32]) {
        lowText(past);
        await until(() => ages() === "29", 90, () => `kept: ${ages()}`);
      }
      assert.deepEqual([count("maps"), count("event_marks")], [1, 1]);
    });

    test("a restored server holds none past its end once its start is done", async () => {
      // Ingest would delete it before the backup.
      stack.composeOk(["stop", "ingest"]);
      lowText(40);
      assert.equal(ages(), "40,29");
      ok("sh", ["backup.sh"], { cwd: stack.dir, env: stack.env });
      const files = readdirSync(join(stack.dir, "backups")).sort();
      const file = (kind) => join(stack.dir, "backups", files.find((f) => f.startsWith(`cyberguard-${kind}-`)));
      const down = stack.down();
      assert.equal(down.status, 0, down.stderr);
      const r = run("sh", ["restore.sh", file("postgres"), file("clickhouse")], { cwd: stack.dir, env: stack.env });
      assert.equal(r.status, 0, `${r.stdout}${r.stderr}`);
      assert.doesNotMatch(r.stdout, /ai-migrate failed/);
      stack.healthy();
      // Its sessions are not restored.
      await stack.signIn();
      assert.equal(ages(), "29");
      assert.deepEqual([count("maps"), count("event_marks")], [1, 1]);
    });
  });

  describe("triage_ac_019: an upgrade whose step of the AI's accounts went wrong", () => {
    const readerEnds = (line) => until(() => stack.logs("ai").includes(line), 60, () => `the reader says:\n${stack.logs("ai")}`);
    test("left out: ai-migrate ends with a line that says its account was refused, no event is marked, and the rest runs", async () => {
      // The server of a release before SPEC-039: neither its accounts, nor its schema, nor
      // ingest's grants.
      stack.composeOk(["stop", ...PRODUCT]);
      stack.psql(`DROP SCHEMA ai CASCADE; DROP OWNED BY cg_ai CASCADE; DROP OWNED BY cg_ai_owner CASCADE; DROP ROLE cg_ai; DROP ROLE cg_ai_owner;
        DELETE FROM ingest.kysely_migration WHERE name >= '0017'`);
      setEnv(stack.dir, { CG_AI_TRIAGE_KEY: KEY });
      stack.up();
      assert.equal(stack.states().get("ai-migrate").ExitCode, 1);
      assert.match(stack.logs("ai-migrate"), /cg-ai migrate: fatal: PostgreSQL refused the account of AI_PG_URL /);
      await readerEnds("cg-ai: fatal: PostgreSQL refused the account of AI_PG_URL");
      stack.quietEvent();
      await stack.pagesOpen(await stack.detects());
      stack.healthy();
      assert.equal(stack.psql("SELECT count(*) FROM pg_namespace WHERE nspname = 'ai'"), "0", "a mark has nowhere to be");
    });

    test("run after the migrations: ai-migrate ends well, the reader with the line that names the right it lacks, and the rest runs", async () => {
      for (const id of ["ai-postgres", "ai-clickhouse"]) {
        ok("sh", ["-c", runbook("upgrade.md", "upgrade", id)], { cwd: stack.dir, env: stack.env });
      }
      stack.up();
      assert.equal(stack.states().get("ai-migrate").ExitCode, 0, stack.logs("ai-migrate"));
      await readerEnds("cg-ai: fatal: the account of AI_PG_URL lacks USAGE on the schema ingest");
      await stack.pagesOpen(await stack.detects());
      stack.healthy();
      assert.equal(count("event_marks"), 0);
    });
  });
});
