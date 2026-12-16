import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { buildTestApp, seedSession } from "./helpers/db.js";
import {
  type MixedIncident,
  seedFailedLogonIncident,
  seedMixedIncident,
} from "./helpers/mixed-classes.js";
import { norm, pdfText } from "./helpers/pdf.js";

// drill_ac_007 — SPEC-010 Amendment 2026-12-15, items 3, 4 and 6 (ADR-0016 Amendment
// 2026-12-15, items 2 and 5): the sealed classes. An analyst's export of drill_ac_004's
// incident holds the three rows as an admin's drill answers them, the user's name and domain
// included, and verifies with `verify-export` against the recorded fingerprint. The report of
// that incident prints the connection's and the logon's lines, the user's name and domain among
// them, and the count. A viewer's export and report still answer 403.

const PACKAGE_DIR = join(dirname(fileURLToPath(import.meta.url)), "..");

let apph: Awaited<ReturnType<typeof buildTestApp>>;
let config: Config;
let seeded: MixedIncident;
let dir: string;

beforeAll(async () => {
  config = inject("apiConfig");
  apph = await buildTestApp(config);
  dir = mkdtempSync(join(tmpdir(), "cg-drill-007-"));
  seeded = await seedMixedIncident(config, "drill-ac-007");
  for (const role of ["admin", "analyst", "viewer"] as const) {
    await seedSession(config, {
      token: `tok-drill-ac007-${role}`,
      userId: globalThis.crypto.randomUUID(),
      role,
      orgId: seeded.orgId,
    });
  }
});
afterAll(async () => {
  await apph?.close();
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function get(path: string, role: string) {
  return apph.app.inject({
    method: "GET",
    url: `/v1/incidents/${seeded.incidentId}${path}`,
    cookies: { cgsess: `tok-drill-ac007-${role}` },
  });
}

async function recordedFingerprint(): Promise<string> {
  const pool = new pg.Pool({ connectionString: config.API_PG_URL });
  try {
    const r = await pool.query<{ public_key: Buffer }>(
      "SELECT public_key FROM forensic_key WHERE id = 1",
    );
    const key = r.rows[0]?.public_key as Buffer;
    return `sha256:${createHash("sha256").update(key).digest("hex")}`;
  } finally {
    await pool.end();
  }
}

test("drill_ac_007: an analyst's export seals the three rows as an admin's drill answers them, and verifies", async () => {
  const drill = await get("/events", "admin");
  expect(drill.statusCode).toBe(200);
  const drilled = drill.json() as { events: Record<string, unknown>[] };

  const exp = await get("/forensic-export", "analyst");
  expect(exp.statusCode).toBe(200);
  const doc = exp.json() as {
    events: Record<string, unknown>[];
    missing_cited_events: number;
    chain_root: string;
  };
  expect(doc.events).toEqual(drilled.events);
  expect(doc.events.map((e) => e.class_uid)).toEqual([1007, 4001, 3002]);
  const logon = doc.events[2] as Record<string, unknown>;
  expect(logon.user_name).toBe(seeded.userName);
  expect(logon.user_domain).toBe(seeded.userDomain);
  expect(doc.missing_cited_events).toBe(0);

  const file = join(dir, "export.json");
  writeFileSync(file, exp.body);
  const r = spawnSync(
    process.execPath,
    [
      "--import",
      "tsx",
      "src/cli/verify-export.ts",
      "--fingerprint",
      await recordedFingerprint(),
      file,
    ],
    { cwd: PACKAGE_DIR, encoding: "utf8", timeout: 60_000 },
  );
  expect(r.status, r.stderr).toBe(0);
  expect(r.stdout.trim()).toBe(`verified: 3 events, chain head ${doc.chain_root}`);
});

test("drill_ac_007: the report prints the connection's and the logon's lines and the count", async () => {
  const res = await get("/report", "analyst");
  expect(res.statusCode).toBe(200);
  const t = norm(await pdfText(res.rawPayload));
  expect(t).toContain("timeline (3 events)");
  // The process line, unchanged.
  expect(t).toContain("rundll32.exe pid=5100 ppid=900");
  // The connection: its direction, protocol, source and destination address and port, pid
  // and uid.
  expect(t).toContain("connection outbound tcp 10.0.0.5:49733 -> 198.51.100.20:443 pid=5100 uid=");
  // The logon: its type and status, the user's domain, name and uid, the source address and
  // host name, the protocol and the elevated token.
  expect(t).toContain("logon type=3 status=success");
  expect(t).toContain("user=contoso\\j.doe uid=s-1-5-21-1004336348-1177238915-682003330-1104");
  expect(t).toContain("src=192.0.2.44 host=ws-0042");
  expect(t).toContain("protocol=ntlm elevated=false");
  // The count, under the timeline and outside the integrity block.
  expect(t).toContain("cited events the store did not return: 0");
  expect(t.indexOf("cited events the store did not return")).toBeLessThan(t.indexOf("integrity"));
});

test("drill_ac_007: the report prints a failed logon's status with its code and detail", async () => {
  // Item 6: "its logon type and status, with the code and the detail on a failure"; a stored
  // NULL elevated_token printed as no value.
  const failed = await seedFailedLogonIncident(config, "drill-ac-007-failure");
  await seedSession(config, {
    token: "tok-drill-ac007-failure",
    userId: globalThis.crypto.randomUUID(),
    role: "analyst",
    orgId: failed.orgId,
  });
  const res = await apph.app.inject({
    method: "GET",
    url: `/v1/incidents/${failed.incidentId}/report`,
    cookies: { cgsess: "tok-drill-ac007-failure" },
  });
  expect(res.statusCode).toBe(200);
  const t = norm(await pdfText(res.rawPayload));
  expect(t).toContain("timeline (1 event)");
  expect(t).toContain("logon type=3 status=failure code=0xc000006d detail=0xc000006a");
  expect(t).toContain("user=contoso\\a.smith uid=s-1-5-21-1004336348-1177238915-682003330-1105");
  expect(t).toContain("src=192.0.2.45 host=ws-0043");
  expect(t).toContain("protocol=ntlm elevated=—");
});

test("drill_ac_007: a viewer's export and report still answer 403", async () => {
  for (const path of ["/forensic-export", "/report"]) {
    const res = await get(path, "viewer");
    expect(res.statusCode, path).toBe(403);
  }
});
