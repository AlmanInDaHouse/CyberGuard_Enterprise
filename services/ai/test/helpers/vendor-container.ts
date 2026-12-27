import { createServer } from "node:http";
import { type VendorFailure, startVendor } from "./vendor.js";

// The vendor of the tests as a container of the bundle's tests (deploy/docker/test/ai-stack.mjs), on
// the sender's network under the name VENDOR_NAME. What a test tells it and asks of it goes by a
// second server, on the container's own loopback, which the test reaches by `docker exec`:
//
//   GET /        { "requests": <how many>, "connections": <how many>, "ca": "<PEM>" }
//   POST /fail   a VendorFailure
//   POST /heal
//   POST /answer { "<question>": <probability>, … }; the questions left out say 0.1

const vendor = await startVendor({
  certificateFor: process.env.VENDOR_NAME ?? "vendor.test",
  host: "0.0.0.0",
  port: 8443,
});

createServer((req, res) => {
  let body = "";
  req.setEncoding("utf8").on("data", (part: string) => {
    body += part;
  });
  req.on("end", () => {
    if (req.url === "/fail") vendor.fail(JSON.parse(body) as VendorFailure);
    if (req.url === "/heal") vendor.heal();
    if (req.url === "/answer") {
      const said = JSON.parse(body) as Record<string, number>;
      vendor.answer(() => said);
    }
    res.end(
      JSON.stringify({
        requests: vendor.requests.length,
        connections: vendor.connections,
        ca: vendor.caPem,
      }),
    );
  });
}).listen(9000, "127.0.0.1", () => process.stdout.write("ready\n"));

// PID 1 of its container, which a signal without a handler does not end.
process.once("SIGTERM", () => process.exit(0));
