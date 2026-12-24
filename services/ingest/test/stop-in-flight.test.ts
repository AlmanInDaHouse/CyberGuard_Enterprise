import { once } from "node:events";
import type { AddressInfo } from "node:net";
import { connect } from "node:tls";
import { expect, test } from "vitest";
import { buildEnrollApp, buildHeartbeatApp } from "../src/app.js";
import type { Services } from "../src/services.js";
import { loopbackCert } from "./helpers/tls-cert.js";

// SPEC-004 NFR-003: a stop answers the requests in flight and then ends. A kept connection would
// hold it for the listener's 72 s, past the 10 s after which Docker kills the container.

const cert = await loopbackCert();

// No store is reached: the body is refused by its structure.
test.each([
  ["enrollment", buildEnrollApp({} as Services, false, cert), "/v1/agents/enroll"],
  ["heartbeat", buildHeartbeatApp({} as Services, cert), "/v1/agents/heartbeat"],
])(
  "NFR-003: the %s listener closes once the request in flight is answered",
  async (_name, app, path) => {
    await app.listen({ host: "127.0.0.1", port: 0 });
    const { port } = app.server.address() as AddressInfo;
    const socket = connect({ host: "127.0.0.1", port, ca: cert.cert }).setEncoding("utf8");
    let answer = "";
    socket.on("data", (d: string) => {
      answer += d;
    });
    const ended = once(socket, "close");
    await once(socket, "secureConnect");
    socket.write(
      `POST ${path} HTTP/1.1\r\nHost: ingest\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{`,
    );
    await new Promise((r) => setTimeout(r, 300));

    let closed = false;
    const close = app.close().then(() => {
      closed = true;
    });
    await new Promise((r) => setTimeout(r, 300));
    expect(closed, "the close waits for the request in flight").toBe(false);
    socket.write("}");
    await Promise.all([ended, close]);

    expect(answer).toMatch(/^HTTP\/1\.1 400 /);
  },
  10_000,
);
