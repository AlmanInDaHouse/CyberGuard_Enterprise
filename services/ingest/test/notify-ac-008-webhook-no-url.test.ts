import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import { type Config, ConfigError, loadConfigFor } from "../src/config.js";
import { notifyIncidentCreated } from "../src/notify/index.js";
import { type LoopbackCert, loopbackCert, namedCert } from "./helpers/tls-cert.js";
import {
  type CarrierLogLine,
  type CarrierOptions,
  type ListenerOptions,
  type WebhookListener,
  closedPort,
  resolveToLoopback,
  silentListener,
  webhookCarrier,
  webhookListener,
} from "./helpers/webhook.js";

// SPEC-014 Amendment 2026-12-15 notify_ac_008 / SC-NTF-008 — the URL is a credential:
// with a URL whose host, path and query each hold a marker, no log line of a success or
// of any failure holds a marker, nor does an error the send gives, nor a start-up
// refusal of a malformed URL that holds one. The marked host resolves to the loopback
// address in this process alone (resolveToLoopback), and its listener serves a
// certificate for that name.

const DOMAIN = "cg-webhook.test";
const HOST_MARKER = "hostmkr7q3z";
const PATH_MARKER = "pathmkr8x2w";
const QUERY_MARKER = "querymkr5v9k";
const MARKERS = [HOST_MARKER, PATH_MARKER, QUERY_MARKER];
const HOST = `${HOST_MARKER}.${DOMAIN}`;
const TARGET = `/hooks/${PATH_MARKER}/post?token=${QUERY_MARKER}`;

const INCIDENT = {
  incidentId: "0193b3c0-0000-7000-8000-000000000801",
  orgId: "notify-ac-008",
  title: "execution activity on agent",
  severityId: 4,
  ruleId: "rule.test",
  agentId: "0193b3c0-0000-7000-8000-0000000008aa",
  eventTime: new Date("2026-12-15T10:00:00.000Z"),
};

let config: Config;
let named: LoopbackCert;
let restore: () => void;
const listeners: WebhookListener[] = [];

beforeAll(async () => {
  config = inject("ingestConfig");
  restore = resolveToLoopback(DOMAIN);
  named = await namedCert(HOST);
});
afterAll(async () => {
  restore?.();
  await Promise.all(listeners.map((l) => l.close()));
});

async function listener(opts: ListenerOptions = {}): Promise<WebhookListener> {
  const made = await webhookListener({ cert: named, ...opts });
  listeners.push(made);
  return made;
}

/** Everything a reader could see, as text. */
function seen(...parts: unknown[]): string {
  return parts
    .map((p) =>
      p instanceof Error ? `${p.message} ${p.stack ?? ""} ${JSON.stringify(p)}` : JSON.stringify(p),
    )
    .join("\n");
}

function expectNoMarker(text: string): void {
  for (const marker of MARKERS) expect(text).not.toContain(marker);
}

/** SPEC-014's notification to `url` through the carrier ingest builds: its log lines. */
async function notifyTo(url: string, opts: CarrierOptions = {}): Promise<CarrierLogLine[]> {
  const { notify, logs } = await webhookCarrier(config, url, { ca: named.cert, ...opts });
  await notifyIncidentCreated(notify, INCIDENT);
  return logs;
}

/** The error the send gives for `url`, called directly. */
async function sendError(url: string, opts: CarrierOptions = {}, body = "{}"): Promise<unknown> {
  const { notify } = await webhookCarrier(config, url, { ca: named.cert, ...opts });
  const sender = notify.webhook?.sender;
  if (!sender) throw new Error("no webhook part");
  return sender.post(body, 5000).then(
    () => null,
    (e: unknown) => e,
  );
}

const url = (port: number, host = HOST) => `https://${host}:${port}${TARGET}`;

test("a success writes no line, and the receiver gets the post at the marked path", async () => {
  const ok = await listener();
  const logs = await notifyTo(url(ok.port));
  expect(logs).toEqual([]);
  expect(ok.posts.map((p) => p.target)).toEqual([TARGET]);
  expect(ok.posts[0]?.headers.host).toBe(`${HOST}:${ok.port}`);
});

test("no failure's log line holds a marker", async () => {
  const second = await listener();
  const redirect = await listener({ status: 302, headers: { Location: url(second.port) } });
  const failing = await listener({ status: 500 });
  const limited = await listener({ status: 429 });
  const hanging = await listener({ hang: true });
  const tcp = await silentListener();
  const untrusted = await listener({ cert: await loopbackCert() });
  const closed = await closedPort();
  try {
    const cases: [string, CarrierLogLine[]][] = [
      ["EREDIRECT 302", await notifyTo(url(redirect.port))],
      ["EHTTP 500", await notifyTo(url(failing.port))],
      ["EHTTP 429", await notifyTo(url(limited.port))],
      ["ESENDLIMIT", await notifyTo(url(hanging.port), { sendLimitMs: 300 })],
      ["ETIMEDOUT", await notifyTo(url(tcp.port))],
      // A self-signed certificate the trusted roots do not hold.
      ["DEPTH_ZERO_SELF_SIGNED_CERT", await notifyTo(url(untrusted.port))],
      // A trusted certificate for another name: Node's message names the marked host.
      [
        "ERR_TLS_CERT_ALTNAME_INVALID",
        await notifyTo(url(untrusted.port), { ca: (await loopbackCert()).cert }),
      ],
      ["ECONNREFUSED", await notifyTo(url(closed))],
    ];
    for (const [code, logs] of cases) {
      expect(
        logs.map((l) => [l.msg, l.obj.channel, l.obj.code]),
        code,
      ).toEqual([["incident notification send failed", "webhook", code]]);
      expectNoMarker(seen(logs));
    }
    expect(second.connections()).toBe(0);
  } finally {
    await tcp.close();
  }
});

test("a host that does not resolve: its code, and no marker", async () => {
  const logs = await notifyTo(`https://${HOST_MARKER}.invalid${TARGET}`);
  expect(logs).toHaveLength(1);
  expect(["ENOTFOUND", "EAI_AGAIN"]).toContain(logs[0]?.obj.code);
  expectNoMarker(seen(logs));
});

test("no error the send gives holds a marker", async () => {
  const untrusted = await listener({ cert: await loopbackCert() });
  const ok = await listener();
  const errors = [
    await sendError(`https://${HOST_MARKER}.invalid${TARGET}`),
    await sendError(url(untrusted.port), { ca: (await loopbackCert()).cert }),
    await sendError(url(await closedPort())),
    await sendError(url(ok.port), {}, JSON.stringify({ text: "x".repeat(40_000) })),
  ];
  for (const err of errors) {
    expect(err).toBeInstanceOf(Error);
    expectNoMarker(seen(err));
  }
  expect(ok.connections()).toBe(0);
});

test("a start-up refusal of a malformed URL holds no marker", () => {
  const values = [
    `http://${HOST}${TARGET}`,
    `not a url ${HOST}${TARGET}`,
    `https://${HOST_MARKER}:${QUERY_MARKER}@${DOMAIN}/${PATH_MARKER}`,
    `https://${HOST}${TARGET}&pad=${"a".repeat(2048)}`,
  ];
  for (const value of values) {
    let err: unknown;
    try {
      loadConfigFor(["INGEST_NOTIFY_WEBHOOK_URL"], { INGEST_NOTIFY_WEBHOOK_URL: value });
    } catch (e) {
      err = e;
    }
    expect(err, value).toBeInstanceOf(ConfigError);
    expect((err as ConfigError).variable).toBe("INGEST_NOTIFY_WEBHOOK_URL");
    expectNoMarker(seen(err));
  }

  // The line the entry point prints, for one of them.
  const packageDir = join(dirname(fileURLToPath(import.meta.url)), "..");
  const env = Object.fromEntries(
    Object.entries(process.env).filter(([k]) => !k.startsWith("INGEST_")),
  );
  const r = spawnSync(process.execPath, ["--import", "tsx", "src/index.ts"], {
    cwd: packageDir,
    encoding: "utf8",
    env: {
      ...env,
      INGEST_PG_URL: config.INGEST_PG_URL,
      INGEST_CH_URL: config.INGEST_CH_URL,
      INGEST_REDIS_URL: config.INGEST_REDIS_URL,
      INGEST_SERVER_CERT_PATH: config.INGEST_SERVER_CERT_PATH,
      INGEST_SERVER_KEY_PATH: config.INGEST_SERVER_KEY_PATH,
      INGEST_CA_PASSPHRASE: config.INGEST_CA_PASSPHRASE,
      INGEST_DETECT_INTERVAL_MS: "0",
      INGEST_SOAR_PLAYBOOKS_DIR: config.INGEST_SOAR_PLAYBOOKS_DIR ?? "",
      INGEST_NOTIFY_WEBHOOK_URL: `http://${HOST}${TARGET}`,
    },
    timeout: 20_000,
  });
  expect(r.status, r.stderr).toBe(1);
  expect(r.stderr.trim()).toBe(
    "cg-ingest: fatal: invalid configuration: INGEST_NOTIFY_WEBHOOK_URL: must be an https URL",
  );
  expectNoMarker(`${r.stdout}${r.stderr}`);
});
