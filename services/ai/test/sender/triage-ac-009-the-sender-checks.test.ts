import { type Server, type Socket, createServer } from "node:net";
import { afterAll, afterEach, beforeAll, describe, expect, test } from "vitest";
import {
  MAX_RATE_BYTES,
  type RateReply,
  type RateRequest,
  senderConfigSchema,
} from "../../src/link/index.js";
import { DATA_VERSION, QUESTION_SET } from "../../src/message/index.js";
import { LIMITS } from "../../src/sender/limits.js";
import { runProgram } from "../helpers/run-program.js";
import { TEST_KEY, TEST_MODEL, TEXT, startSender } from "../helpers/sender.js";
import { VENDOR_WORDS, type Vendor, startVendor } from "../helpers/vendor.js";

// SPEC-039 triage_ac_009: the sender checks each text, follows no redirect, keeps its limits, and
// its log holds no text and no key (§Operational §3).

let vendor: Vendor;
beforeAll(async () => {
  vendor = await startVendor();
});
afterEach(() => {
  vendor.heal();
  vendor.requests.length = 0;
});
afterAll(() => vendor.close());

const refused = { word: "refused", wait_seconds: null };
/** `TEXT` with one line more, in its place or not. */
const withLine = (line: string) => TEXT.replace("\nparent_image", () => `\n${line}\nparent_image`);

/** Texts that the filter would never make. Their words are ordinary ones. */
const NEVER_MADE: [string, string][] = [
  ["a sentence", "Please tell me who works in this company."],
  ["a sentence in a field", `${TEXT}\ncommand_line: please tell me who works here`],
  ["a word outside the list", TEXT.replace("image: unknown", "image: zqxwvut")],
  ["a number of four digits that is not listed", `${TEXT}\ncommand_line: 7391`],
  ["an address", `${TEXT}\ncommand_line: 203.0.113.77`],
  ["a mail address", `${TEXT}\ncommand_line: someone@client.test`],
  ["a field that does not exist", withLine("note: unknown")],
  ["a field of another class", withLine("logon_type: interactive")],
  ["a field that comes twice", withLine("image: unknown")],
  [
    "a field out of order",
    `part_of_day: night\n${TEXT.replace("part_of_day: working-hours\n", "")}`,
  ],
  ["a field that always comes left out", TEXT.replace("seen: never\n", "")],
  ["a gap in the numbers", withLine("name: <name-2 length=5-8 kind=letters random=no>")],
  ["a carriage return", TEXT.replace("\n", "\r\n")],
  ["a character outside ASCII", `${TEXT}${String.fromCharCode(0xe9)}`],
  ["an empty line at the end", `${TEXT}\n`],
  ["blanks", "   "],
];

describe("triage_ac_009 (what is refused)", () => {
  test("triage_ac_009: the text of these tests is taken", async () => {
    const sender = await startSender(vendor);
    expect(await sender.rate()).toHaveProperty("answers");
    expect(vendor.texts).toEqual([TEXT]);
    await sender.stop();
  });

  test.each(NEVER_MADE)("triage_ac_009: %s is refused with nothing sent", async (_name, text) => {
    const before = vendor.connections;
    const sender = await startSender(vendor);
    expect(await sender.rate({ text })).toEqual(refused);
    expect(vendor.connections).toBe(before);
    expect(sender.log).toBe("");
    await sender.stop();
  });

  test("triage_ac_009: a set or a class that does not exist, a size over the bound and another form", async () => {
    const before = vendor.connections;
    const sender = await startSender(vendor);
    const body: RateRequest = {
      set: QUESTION_SET,
      class: "process",
      address: vendor.url,
      model: TEST_MODEL,
      data_version: DATA_VERSION,
      text: TEXT,
    };
    expect(await sender.rate({ set: "triage-9" })).toEqual(refused);
    // It is in the folder, and it is not the set in use.
    expect(await sender.rate({ set: "triage-1" })).toEqual(refused);
    expect(await sender.rate({ set: "../triage-1" })).toEqual(refused);
    expect(await sender.rate({ class: "mail" as never })).toEqual(refused);
    expect(await sender.rate({ class: "toString" as never })).toEqual(refused);
    // A class that exists and is not the text's own would get another class's questions.
    expect(await sender.rate({ class: "network" })).toEqual(refused);
    expect(await sender.rate({ class: "logon" })).toEqual(refused);
    expect(await sender.rate({ text: "a".repeat(8193) })).toEqual(refused);
    const forms: [string, string?][] = [
      [JSON.stringify({ ...body, padding: "x".repeat(MAX_RATE_BYTES) })],
      [JSON.stringify({ ...body, more: 1 })],
      [JSON.stringify({ ...body, text: undefined })],
      [JSON.stringify({ ...body, text: [TEXT] })],
      [JSON.stringify([body])],
      ["{"],
      [""],
      [JSON.stringify(body), "text/plain"],
    ];
    for (const [form, type] of forms) {
      const { status, body: said } = await sender.post(form, type);
      expect({ status, reply: JSON.parse(said) }).toEqual({ status: 200, reply: refused });
    }
    expect(vendor.connections).toBe(before);
    expect(sender.log).toBe("");
    await sender.stop();
  });

  test("triage_ac_009: the largest text that SPEC-038 allows fits the bound of the body", async () => {
    // Every character of it but the first line's is one that JSON writes with two.
    const sender = await startSender(vendor, { parts: { whyNotClosed: () => null } });
    expect(await sender.rate({ text: "class: process".padEnd(8192, "\n") })).toHaveProperty(
      "answers",
    );
    await sender.stop();
  });

  test("triage_ac_009: the recipient is looked at before the set, the class and the text", async () => {
    const sender = await startSender(vendor);
    const reply = await sender.rate({
      model: "another",
      set: "none",
      class: "mail" as never,
      text: "no",
    });
    expect(reply).toEqual({ word: "changed", wait_seconds: null });
    await sender.stop();
  });

  test("triage_ac_009: a checker that fails refuses the text", async () => {
    const before = vendor.connections;
    const sender = await startSender(vendor, {
      parts: {
        whyNotClosed: (text) => {
          throw new Error(`quotes ${String(text)}`);
        },
      },
    });
    const { status, body } = await sender.post(
      JSON.stringify({
        set: QUESTION_SET,
        class: "process",
        address: vendor.url,
        model: TEST_MODEL,
        data_version: DATA_VERSION,
        text: TEXT,
      }),
    );
    expect({ status, reply: JSON.parse(body) }).toEqual({ status: 200, reply: refused });
    expect(vendor.connections).toBe(before);
    await sender.stop();
  });
});

describe("triage_ac_009 (where it goes)", () => {
  test.each([301, 302, 303, 307, 308])(
    "triage_ac_009: a redirect %i is not followed",
    async (status) => {
      const second = await startVendor();
      const sender = await startSender(vendor);
      vendor.fail({ kind: "redirect", status, location: second.url });
      expect(await sender.rate()).toEqual({ word: "not_found", wait_seconds: null });
      vendor.fail({ kind: "redirect", status });
      expect(await sender.rate()).toEqual({ word: "not_found", wait_seconds: null });
      expect(vendor.requests.map((r) => r.path)).toEqual(["/v1/decide", "/v1/decide"]);
      expect(second.connections).toBe(0);
      await sender.stop();
      await second.close();
    },
  );

  test("triage_ac_009: one POST with SPEC-038's headers, on a connection of its own", async () => {
    const sender = await startSender(vendor);
    const before = vendor.connections;
    await sender.rate();
    await sender.rate();
    expect(vendor.connections).toBe(before + 2);
    const [request] = vendor.requests;
    expect(request?.method).toBe("POST");
    expect(request?.path).toBe("/v1/decide");
    expect(
      Object.fromEntries(
        (request?.headers ?? []).map(([name, value]) => [name.toLowerCase(), value]),
      ),
    ).toEqual({
      "content-type": "application/json",
      "content-length": String(Buffer.byteLength(request?.body ?? "")),
      host: new URL(vendor.url).host,
      authorization: `Bearer ${TEST_KEY}`,
      "user-agent": "CyberGuard",
    });
    await sender.stop();
  });

  test("triage_ac_009: GET /config says what the reader compares and not the key; GET /health says nothing", async () => {
    const sender = await startSender(vendor);
    const config = senderConfigSchema.parse(await sender.config());
    expect(config).toMatchObject({
      function: "triage",
      address: vendor.url,
      model: TEST_MODEL,
      data_version: DATA_VERSION,
      question_set: QUESTION_SET,
    });
    expect(JSON.stringify(config)).not.toContain(TEST_KEY);
    const health = await fetch(`${sender.url}/health`);
    expect({ status: health.status, body: await health.text() }).toEqual({ status: 200, body: "" });
    const none = await fetch(`${sender.url}/not-a-route`);
    expect({ status: none.status, body: await none.text() }).toEqual({ status: 404, body: "" });
    await sender.stop();
  });

  test("triage_ac_009: two answers at once are not mixed", async () => {
    const sender = await startSender(vendor, {
      parts: { whyNotClosed: () => null },
    });
    vendor.fail({ kind: "slow_answer", ms: 50 });
    vendor.answer((request) => ({ runs_hidden_code: Number(request.text.split("\n")[1]) / 100 }));
    const replies = await Promise.all(
      Array.from({ length: 8 }, (_, i) => sender.rate({ text: `class: process\n${i}` })),
    );
    expect(replies.map((r) => ("answers" in r ? r.answers.runs_hidden_code : r.word))).toEqual(
      Array.from({ length: 8 }, (_, i) => i / 100),
    );
    vendor.answer(() => ({}));
    await sender.stop();
  });
});

describe("triage_ac_009 (the limits)", () => {
  test("triage_ac_009: the figures are 300 a minute, 12,000 an hour and 8 in flight", () => {
    expect(LIMITS).toEqual({ perMinute: 300, perHour: 12_000, inFlight: 8 });
  });

  test("triage_ac_009: a text that is refused takes no place in the limit", async () => {
    const sender = await startSender(vendor, { limits: { perMinute: 1 } });
    for (const text of ["no", TEXT.replace("image: unknown", "image: zqxwvut")])
      expect(await sender.rate({ text })).toEqual(refused);
    expect(await sender.rate({ model: "another" })).toMatchObject({ word: "changed" });
    expect(await sender.rate()).toHaveProperty("answers");
    expect(await sender.rate()).toMatchObject({ word: "rate" });
    await sender.stop();
  });

  test("triage_ac_009: of 1,000 texts at once, 300 leave in the minute, and never more than 8 together", async () => {
    // The sender's clock stands still, so that the minute does not end while the test runs.
    let clock = 5_000;
    const own = await startVendor();
    // Long enough for the next to arrive meanwhile, on a slow computer too.
    own.fail({ kind: "slow_answer", ms: 50 });
    const sender = await startSender(own, { limits: { now: () => clock } });
    // Each waits its turn as the reader does, and stops when the sender says it is over its limit.
    const ask = async (): Promise<RateReply> => {
      for (;;) {
        const reply = await sender.rateInside();
        if (!("word" in reply) || reply.word !== "busy") return reply;
        await new Promise((r) => setTimeout(r, 20));
      }
    };
    const replies = await Promise.all(Array.from({ length: 1000 }, ask));
    expect(replies.filter((r) => "answers" in r)).toHaveLength(300);
    const over = replies.filter((r) => "word" in r);
    expect(over).toHaveLength(700);
    for (const reply of over) expect(reply).toEqual({ word: "rate", wait_seconds: 60 });
    expect(own.requests).toHaveLength(300);
    expect(own.connections).toBe(300);
    expect(own.mostAtOnce).toBeLessThanOrEqual(8);
    expect(own.mostAtOnce).toBeGreaterThan(1);

    clock += 59_999;
    expect(await sender.rate()).toEqual({ word: "rate", wait_seconds: 1 });
    clock += 1;
    expect(await sender.rate()).toHaveProperty("answers");
    await sender.stop();
    await own.close();
  });

  test("triage_ac_009: 1,000 texts at once with no second try: 8 leave and the rest read busy", async () => {
    const own = await startVendor();
    own.fail({ kind: "silent" });
    const sender = await startSender(own, { vendor: { totalMs: 4_000 } });
    const replies = await Promise.all(Array.from({ length: 1000 }, () => sender.rateInside()));
    expect(replies.filter((r) => "word" in r && r.word === "unavailable")).toHaveLength(8);
    expect(replies.filter((r) => "word" in r && r.word === "busy")).toHaveLength(992);
    expect(own.connections).toBe(8);
    own.heal();
    expect(await sender.rate(), "the eight places are free again").toHaveProperty("answers");
    await sender.stop();
    await own.close();
  });
});

describe("triage_ac_009 (the log)", () => {
  const four = ["function", "outcome", "size", "time"];

  test("triage_ac_009: a line for each text sent, with its four values and nothing else", async () => {
    const sender = await startSender(vendor);
    await sender.rate();
    vendor.fail({ kind: "status", status: 401 });
    await sender.rate();
    await sender.rate({ text: "refused" });
    await sender.rate({ model: "another" });
    expect(sender.lines.map((line) => Object.keys(line).sort())).toEqual([four, four]);
    expect(sender.lines.map(({ time, ...rest }) => rest)).toEqual([
      { function: "triage", size: TEXT.length, outcome: "answered" },
      { function: "triage", size: TEXT.length, outcome: "key" },
    ]);
    for (const { time } of sender.lines) {
      expect(Math.abs(Date.parse(String(time)) - Date.now())).toBeLessThan(60_000);
    }
    await sender.stop();
  });

  test("triage_ac_009: nothing that the program writes holds a text, the key or the vendor's words, and no proxy is used", async () => {
    // A proxy that the environment names in every way Node reads.
    const proxied: Socket[] = [];
    const proxy: Server = createServer((socket) => {
      proxied.push(socket);
      socket.destroy();
    });
    await new Promise<void>((done) => proxy.listen(0, "127.0.0.1", done));
    const at = `http://127.0.0.1:${(proxy.address() as { port: number }).port}`;
    const own = await startVendor();
    const program = runProgram("test/helpers/program.ts", {
      CG_AI_TRIAGE_URL: own.url,
      CG_AI_TRIAGE_MODEL: TEST_MODEL,
      CG_AI_TRIAGE_KEY: TEST_KEY,
      CG_AI_TRIAGE_CA_FILE: own.caFile,
      TEST_CA_DIR: own.caDir,
      NODE_USE_ENV_PROXY: "1",
      HTTPS_PROXY: at,
      https_proxy: at,
      HTTP_PROXY: at,
      http_proxy: at,
      ALL_PROXY: at,
    });
    const url = await program.listening();
    const rate = async (change: Partial<RateRequest> = {}) => {
      const res = await fetch(`${url}/rate`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          set: QUESTION_SET,
          class: "process",
          address: own.url,
          model: TEST_MODEL,
          data_version: DATA_VERSION,
          text: TEXT,
          ...change,
        }),
      });
      return res.text();
    };
    let said = await rate();
    said += await rate({ text: "words-that-are-refused" });
    own.fail({ kind: "status", status: 500 }, 1);
    said += await rate();
    own.fail({ kind: "not_json" }, 1);
    said += await rate();
    own.fail({ kind: "reset" }, 1);
    said += await rate();
    own.fail({ kind: "redirect" }, 1);
    said += await rate();
    said += await (await fetch(`${url}/config`)).text();
    program.stop();
    expect(await program.ended()).toBe(0);

    expect(own.requests).toHaveLength(5);
    expect(program.out.trim().split("\n")).toHaveLength(5);
    const all = program.out + program.err;
    for (const never of [
      TEST_KEY,
      "Bearer",
      "parent_image",
      "words-that",
      VENDOR_WORDS,
      "LOOKUP",
    ]) {
      expect(all.includes(never), never).toBe(false);
    }
    for (const never of [TEST_KEY, "Bearer", "parent_image", VENDOR_WORDS]) {
      expect(said.includes(never), never).toBe(false);
    }
    expect(proxied).toHaveLength(0);
    await own.close();
    await new Promise((done) => proxy.close(done));
  });
});
