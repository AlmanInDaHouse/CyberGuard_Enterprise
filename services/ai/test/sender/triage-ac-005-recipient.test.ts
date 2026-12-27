import { afterAll, beforeAll, expect, test } from "vitest";
import { DATA_VERSION } from "../../src/message/index.js";
import { TEST_MODEL, startSender } from "../helpers/sender.js";
import { type Vendor, startVendor } from "../helpers/vendor.js";

// SPEC-039 triage_ac_005, the sender's part: a text goes to the recipient that the admin confirmed
// or to none (§Data contracts §6).

let before: Vendor;
let after: Vendor;
beforeAll(async () => {
  [before, after] = await Promise.all([startVendor(), startVendor()]);
});
afterAll(() => Promise.all([before.close(), after.close()]));

const changed = { word: "changed", wait_seconds: null };

test("triage_ac_005: a text that names the recipient before is answered changed and reaches no vendor", async () => {
  // The same reader, a sender started again with another address, model or data version.
  const sender = await startSender(after);
  expect(await sender.rate({ address: before.url })).toEqual(changed);
  expect(await sender.rate({ model: "the-model-before" })).toEqual(changed);
  expect(await sender.rate({ data_version: DATA_VERSION + 1 })).toEqual(changed);
  // Near ones: what counts is the same text, and not one that looks like it.
  expect(await sender.rate({ address: `${after.url}/` })).toEqual(changed);
  expect(await sender.rate({ address: after.url.toUpperCase() })).toEqual(changed);
  expect(await sender.rate({ model: TEST_MODEL.toUpperCase() })).toEqual(changed);
  expect(before.connections + after.connections).toBe(0);
  expect(sender.log).toBe("");

  expect(await sender.rate()).toHaveProperty("answers");
  expect(before.connections).toBe(0);
  await sender.stop();
});

test("triage_ac_005: the address that GET /config says is the one to name", async () => {
  const written = `${after.url.replace("https", "HTTPS")}`;
  const sender = await startSender(after, { env: { CG_AI_TRIAGE_URL: ` ${written} ` } });
  const { address } = (await sender.config()) as { address: string };
  expect(await sender.rate({ address })).toHaveProperty("answers");
  await sender.stop();
});
