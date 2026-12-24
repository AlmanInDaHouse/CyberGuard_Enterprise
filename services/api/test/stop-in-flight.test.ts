import { once } from "node:events";
import { type AddressInfo, connect } from "node:net";
import { expect, test } from "vitest";
import { buildApp } from "../src/app.js";
import type { Services } from "../src/services.js";

// A stop answers the requests in flight and then ends. A kept connection would hold it for the
// api's 72 s, past the 10 s after which Docker kills the container.

test("the api closes once the request in flight is answered", async () => {
  // No store is reached: the body is refused by its structure.
  const app = buildApp({ pg: {}, redis: {}, ch: {} } as unknown as Services);
  await app.listen({ host: "127.0.0.1", port: 0 });
  const { port } = app.server.address() as AddressInfo;
  const socket = connect(port, "127.0.0.1").setEncoding("utf8");
  let answer = "";
  socket.on("data", (d: string) => {
    answer += d;
  });
  const ended = once(socket, "close");
  await once(socket, "connect");
  socket.write(
    "POST /v1/auth/login HTTP/1.1\r\nHost: api\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{",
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
}, 10_000);
