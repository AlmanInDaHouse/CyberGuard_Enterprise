import { type TLSSocket, connect as tlsConnect } from "node:tls";
import { afterAll, beforeAll, expect, inject, test } from "vitest";
import type { Config } from "../src/config.js";
import { getHeartbeats, issueToken } from "./helpers/db.js";
import { type RenewHarness, signAgentCert, startRenewHarness, withPool } from "./helpers/renew.js";
import { type AgentIdentity, buildSignedEnvelope, enroll } from "./helpers/test-client.js";

// SPEC-003 Amendment 2026-12-06, the server's items 4 and 5 — AC-017: the heartbeat
// listener keeps an idle connection 72 s and says so; AC-018: a request on a kept connection
// whose client certificate has passed its notAfter gets no answer, writes nothing and spends
// no nonce, and a new connection under that certificate fails its handshake.

const CRLF = String.fromCharCode(13, 10);

let config: Config;
let harness: RenewHarness;

beforeAll(async () => {
  config = inject("ingestConfig");
  harness = await startRenewHarness(config);
});

afterAll(async () => {
  await harness?.close();
});

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, Math.max(0, ms)));
}

/** An mTLS connection to the heartbeat listener under the identity's pair. */
function connect(identity: AgentIdentity): Promise<TLSSocket> {
  const url = new URL(harness.heartbeatUrl);
  const sock = tlsConnect({
    host: url.hostname,
    port: Number(url.port),
    ca: harness.caCertPem,
    cert: identity.certPem,
    key: identity.keyPkcs8Pem,
    rejectUnauthorized: true,
  });
  return new Promise((resolve, reject) => {
    sock.once("secureConnect", () => resolve(sock));
    sock.once("error", reject);
  });
}

interface Answer {
  status: number;
  headers: Record<string, string>;
}

/**
 * One request on `sock`, a heartbeat unless `path` says otherwise, read to its content-length;
 * rejects if the connection ends first. A string is sent as the body as it is.
 */
function exchange(
  sock: TLSSocket,
  envelope: Record<string, unknown> | string,
  path = "/v1/agents/heartbeat",
): Promise<Answer> {
  const body = Buffer.from(typeof envelope === "string" ? envelope : JSON.stringify(envelope));
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    const cleanup = () => {
      sock.off("data", onData);
      sock.off("close", onClose);
      sock.off("error", onError);
    };
    const onClose = () => {
      cleanup();
      reject(new Error(`the connection closed before an answer (${buf.length} bytes read)`));
    };
    const onError = (err: Error) => {
      cleanup();
      reject(new Error(`the connection failed before an answer: ${err.message}`));
    };
    const onData = (d: Buffer) => {
      buf = Buffer.concat([buf, d]);
      const end = buf.indexOf(CRLF + CRLF);
      if (end < 0) return;
      const lines = buf.subarray(0, end).toString("latin1").split(CRLF);
      const headers: Record<string, string> = {};
      for (const line of lines.slice(1)) {
        const colon = line.indexOf(":");
        headers[line.slice(0, colon).trim().toLowerCase()] = line.slice(colon + 1).trim();
      }
      const length = Number(headers["content-length"] ?? "0");
      if (buf.length >= end + 4 + length) {
        cleanup();
        resolve({ status: Number((lines[0] ?? "").split(" ")[1]), headers });
      }
    };
    sock.on("data", onData);
    sock.once("close", onClose);
    sock.once("error", onError);
    sock.write(
      `POST ${path} HTTP/1.1${CRLF}Host: ${sock.servername || "127.0.0.1"}${CRLF}Content-Type: application/json${CRLF}Content-Length: ${body.length}${CRLF}${CRLF}`,
    );
    sock.write(body);
  });
}

test("mtls_ac_017: the heartbeat listener keeps an idle connection 72 s and says so", async () => {
  const identity = await enroll(harness.enrollUrl, await issueToken(config), {
    hostname: "MTLS-AC-017",
  });
  const sock = await connect(identity);
  try {
    const first = await exchange(sock, await buildSignedEnvelope(identity, { sequenceNumber: 1 }));
    expect(first.status).toBe(200);
    expect(first.headers.connection).toBe("keep-alive");
    expect(first.headers["keep-alive"]).toBe("timeout=72");
    await sleep(1000);
    const second = await exchange(sock, await buildSignedEnvelope(identity, { sequenceNumber: 2 }));
    expect(second.status, "a second request on the same connection is answered").toBe(200);
  } finally {
    sock.destroy();
  }
});

test("mtls_ac_018: an expired certificate on a kept connection gets no answer", async () => {
  const identity = await enroll(harness.enrollUrl, await issueToken(config), {
    hostname: "MTLS-AC-018",
  });
  // The agent's certificate, for its own key, ending 4 s from now (X.509 keeps whole seconds).
  const notAfter = new Date(Math.floor(Date.now() / 1000) * 1000 + 4000);
  const certPem = await signAgentCert(harness.ca, identity.agentId, identity.keyPair, {
    notBefore: new Date(Date.now() - 60_000),
    notAfter,
  });
  await withPool(config, (pool) =>
    pool.query("UPDATE agents SET cert_pem = $2, expires_at = $3 WHERE agent_id = $1", [
      identity.agentId,
      certPem,
      notAfter,
    ]),
  );
  const short: AgentIdentity = { ...identity, certPem };
  const sock = await connect(short);
  // A second connection, kept for a renewal whose body is not even an envelope: without
  // item 5 it would be refused with 400 by the envelope's structure.
  const renewSock = await connect(short);
  let closed = false;
  sock.on("close", () => {
    closed = true;
  });
  try {
    const first = await exchange(sock, await buildSignedEnvelope(short, { sequenceNumber: 1 }));
    expect(first.status, "the certificate is valid at the first request").toBe(200);
    const malformed = await exchange(renewSock, "{}", "/v1/agents/renew");
    expect(malformed.status, "while valid, a malformed renewal is refused by its structure").toBe(
      400,
    );

    // Past the notAfter by the server's clock, which is this host's.
    await sleep(notAfter.getTime() - Date.now() + 1500);
    expect(closed, "the idle connection is still open").toBe(false);
    const nonce = Buffer.from(globalThis.crypto.getRandomValues(new Uint8Array(16))).toString(
      "base64url",
    );
    await expect(
      exchange(sock, await buildSignedEnvelope(short, { sequenceNumber: 2, nonceB64url: nonce })),
    ).rejects.toThrow(/before an answer/);

    const line = harness.logs.find((l) => l.msg === "agent request refused: certificate expired");
    expect(line, "the warn line").toBeDefined();
    expect(line?.level).toBe(40);
    expect(line?.cn).toBe(identity.agentId);
    expect(line?.not_after).toBe(notAfter.toISOString());
    const rows = await getHeartbeats(config, identity.agentId);
    expect(
      rows.map((r) => r.sequence_number),
      "no heartbeat stored for the refused request",
    ).toEqual(["1"]);
    expect(await harness.services.redis.exists(`nonce:${nonce}`), "no nonce spent").toBe(0);

    // Before any other check, and on the renewal too: the malformed body gets no 400 now.
    await expect(exchange(renewSock, "{}", "/v1/agents/renew")).rejects.toThrow(/before an answer/);
    const refusals = harness.logs.filter(
      (l) => l.msg === "agent request refused: certificate expired" && l.cn === identity.agentId,
    );
    expect(refusals.length, "both refusals logged").toBe(2);
  } finally {
    sock.destroy();
    renewSock.destroy();
  }

  // A new connection under the expired certificate fails its handshake (SPEC-004 FR-008):
  // no answer, and no request reaches the app, which would log it. In TLS 1.3 the client
  // finishes its half before the server checks its certificate, so Node's client sees the
  // connection end rather than an error.
  const logsBefore = harness.logs.length;
  const failure = await new Promise<string>((resolve) => {
    const url = new URL(harness.heartbeatUrl);
    const again = tlsConnect({
      host: url.hostname,
      port: Number(url.port),
      ca: harness.caCertPem,
      cert: short.certPem,
      key: short.keyPkcs8Pem,
      rejectUnauthorized: true,
    });
    again.once("secureConnect", () => {
      again.write(`GET / HTTP/1.1${CRLF}Host: 127.0.0.1${CRLF}${CRLF}`);
    });
    again.once("data", () => resolve("answered"));
    again.once("error", (err) => resolve(err.message));
    again.once("close", () => resolve("closed without an answer"));
  });
  expect(failure, "the new connection gets no answer").not.toBe("answered");
  expect(
    harness.logs.some((l) => l.msg === "incoming request"),
    "the app logs each request it receives, so an empty slice below means none came",
  ).toBe(true);
  expect(
    harness.logs.slice(logsBefore).map((l) => l.msg),
    "no request reached the app: the handshake refused the certificate",
  ).toEqual([]);
}, 30_000);
