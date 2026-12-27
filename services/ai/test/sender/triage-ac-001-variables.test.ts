import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { rootCertificates } from "node:tls";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { DATA_VERSION } from "../../src/message/index.js";
import { readSettings } from "../../src/sender/config.js";
import { runProgram } from "../helpers/run-program.js";
import { TEST_KEY, TEST_MODEL, TEXT, startSender } from "../helpers/sender.js";
import { type Vendor, startVendor } from "../helpers/vendor.js";

// SPEC-039 triage_ac_001: what the operator writes, and what is refused of it (§Data contracts §1).

let vendor: Vendor;
/** A second authority, which the tests give the sender as the public ones. */
let other: Vendor;
let dir: string;

beforeAll(async () => {
  [vendor, other] = await Promise.all([startVendor(), startVendor()]);
  dir = mkdtempSync(join(tmpdir(), "cg-ai-ca-"));
  writeFileSync(join(dir, "good.pem"), vendor.caPem);
  writeFileSync(join(dir, "words.pem"), "no certificate here\n");
  writeFileSync(join(dir, "empty.pem"), "");
  writeFileSync(
    join(dir, "broken.pem"),
    `-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n${vendor.caPem}`,
  );
  writeFileSync(
    join(dir, "second-broken.pem"),
    `${vendor.caPem}-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n`,
  );
  writeFileSync(join(dir, "cut.pem"), `${vendor.caPem}${other.caPem.slice(0, 200)}\n`);
  writeFileSync(join(dir, "cut-at-once.pem"), `${vendor.caPem}-----BEGIN CERTIFIC`);
  mkdirSync(join(dir, "folder"));
});
afterAll(async () => {
  await Promise.all([vendor.close(), other.close()]);
  rmSync(dir, { recursive: true, force: true });
});

const URL_ = "CG_AI_TRIAGE_URL";
const MODEL = "CG_AI_TRIAGE_MODEL";
const KEY = "CG_AI_TRIAGE_KEY";
const CA = "CG_AI_TRIAGE_CA_FILE";

const good = (): Record<string, string> => ({
  [URL_]: vendor.url,
  [MODEL]: TEST_MODEL,
  [KEY]: TEST_KEY,
  [CA]: "good.pem",
});

/** Each refusal: the case's name, the variable it names, and the value (`null`: it is not set). */
const REFUSED: [string, string, string | null][] = [
  ["no key", KEY, null],
  ["an empty key", KEY, ""],
  ["a key with a blank inside", KEY, "one two-secret"],
  ["a key with a blank around", KEY, " one-secret"],
  ["a key with a tab", KEY, "one\tsecret"],
  ["a key with a line break", KEY, "one-secret\n"],
  ["a key with a control character", KEY, `one${String.fromCharCode(1)}secret`],
  ["a key outside ASCII", KEY, `one-secret${String.fromCharCode(0xe9)}`],
  ["a key of 513 characters", KEY, "k".repeat(513)],
  ["no address", URL_, null],
  ["an empty address", URL_, ""],
  ["http", URL_, "http://vendor.test/v1"],
  ["another scheme", URL_, "ftp://vendor.test/v1"],
  ["no scheme", URL_, "vendor.test/v1"],
  ["a user", URL_, "https://someone@vendor.test/v1"],
  ["a user and a password", URL_, "https://someone:something@vendor.test/v1"],
  ["a password alone", URL_, "https://:something@vendor.test/v1"],
  ["an empty user part", URL_, "https://@vendor.test/v1"],
  ["port 0, which no server has", URL_, "https://vendor.test:0/v1"],
  ["a query", URL_, "https://vendor.test/v1?a=b"],
  ["an empty query", URL_, "https://vendor.test/v1?"],
  ["a fragment", URL_, "https://vendor.test/v1#a"],
  ["an empty fragment", URL_, "https://vendor.test/v1#"],
  ["an address of 2,049 characters", URL_, `https://vendor.test/${"a".repeat(2029)}`],
  ["an address that is longer once written", URL_, `https://vendor.test/${"{".repeat(900)}`],
  ["Jev's host", URL_, "https://typesafe.ai/v1/decide"],
  ["a host under Jev's", URL_, "https://api.typesafe.ai/v1/decide"],
  ["a host far under Jev's", URL_, "https://a.b.c.typesafe.ai/v1"],
  ["Jev's host in capitals", URL_, "HTTPS://API.TypeSafe.AI/v1"],
  ["Jev's host with a final dot", URL_, "https://typesafe.ai./v1"],
  ["a host under Jev's with a final dot", URL_, "https://api.typesafe.ai./v1"],
  ["Jev's host with two final dots", URL_, "https://typesafe.ai../v1"],
  ["Jev's host with a port", URL_, "https://typesafe.ai:8443/v1"],
  ["Jev's host with the usual port", URL_, "https://typesafe.ai:443/v1"],
  ["Jev's host with percent signs", URL_, "https://%74ypesafe%2Eai/v1"],
  ["Jev's host with blanks around", URL_, "  https://typesafe.ai/v1  "],
  ["Jev's host with a tab inside", URL_, "https://type\tsafe.ai/v1"],
  ["Jev's host with one slash", URL_, "https:/typesafe.ai/v1"],
  ["Jev's host with no slash", URL_, "https:typesafe.ai/v1"],
  ["Jev's host with backslashes", URL_, "https:\\\\typesafe.ai\\v1"],
  ["Jev's host with a wide dot", URL_, `https://typesafe${String.fromCharCode(0x3002)}ai/v1`],
  ["Jev's host in wide letters", URL_, `https://${String.fromCharCode(0xff54)}ypesafe.ai/v1`],
  ["no model", MODEL, null],
  ["an empty model", MODEL, ""],
  ["a model with a blank", MODEL, "clef flash"],
  ["a model outside ASCII", MODEL, `clef${String.fromCharCode(0xe9)}`],
  ["a model of 101 characters", MODEL, "m".repeat(101)],
  ["a model Jev-x", MODEL, "Jev-x"],
  ["a model jev", MODEL, "jev"],
  ["a model JEV2", MODEL, "JEV2"],
  ["a CA file with a slash", CA, "folder/good.pem"],
  ["a CA file above", CA, "../good.pem"],
  ["a CA file with a backslash", CA, "folder\\good.pem"],
  ["a CA file that is missing", CA, "missing.pem"],
  ["a CA file that is a folder", CA, "folder"],
  ["a CA file that is the directory", CA, "."],
  ["a CA file with words", CA, "words.pem"],
  ["a CA file with nothing", CA, "empty.pem"],
  ["a CA file whose first certificate is broken", CA, "broken.pem"],
  ["a CA file whose second certificate is broken", CA, "second-broken.pem"],
  ["a CA file that is cut in its second certificate", CA, "cut.pem"],
  ["a CA file that is cut in the first line of its second", CA, "cut-at-once.pem"],
];

describe("triage_ac_001 (each refusal ends the sender)", () => {
  test.concurrent.each(REFUSED)("triage_ac_001: %s", async (_name, variable, value) => {
    const env = good();
    if (value === null) delete env[variable];
    else env[variable] = value;
    const before = vendor.connections;
    const program = runProgram("test/helpers/program.ts", { ...env, TEST_CA_DIR: dir });
    const code = await program.ended();

    expect(code).not.toBe(0);
    expect(code).not.toBeNull();
    expect(program.out).toBe("");
    const lines = program.err.split("\n");
    expect(lines).toHaveLength(2);
    expect(lines[1]).toBe("");
    expect(lines[0]).toMatch(/^cg-ai-out: fatal: /);
    expect(lines[0]).toContain(variable);
    for (const name of [URL_, MODEL, KEY, CA]) {
      if (name !== variable) expect(lines[0]).not.toContain(name);
    }
    // One of a letter or a sign is in any sentence, and says nothing.
    if (value !== null && value.trim().length > 1) expect(lines[0]).not.toContain(value.trim());
    if (value !== null) expect(program.err).not.toMatch(/secret|something|typesafe|vendor\.test/i);
    expect(program.err).not.toContain(TEST_KEY);
    expect(vendor.connections).toBe(before);
  });

  test("triage_ac_001: the program of the image refuses the same way", async () => {
    const program = runProgram("src/sender/index.ts", { ...good(), [MODEL]: "Jev-x", [CA]: "" });
    expect(await program.ended()).not.toBe(0);
    expect(program.err).toMatch(/^cg-ai-out: fatal: [^\n]*CG_AI_TRIAGE_MODEL[^\n]*\n$/);
  });
});

describe("triage_ac_001 (what is taken)", () => {
  const read = (change: Record<string, string>) => readSettings({ ...good(), ...change }, dir);

  test.each([
    [
      "a host that ends in the same letters",
      "https://nottypesafe.ai/v1",
      "https://nottypesafe.ai/v1",
    ],
    ["the same label elsewhere", "https://typesafe.ai.test/v1", "https://typesafe.ai.test/v1"],
    ["the same label with another ending", "https://typesafe.test/v1", "https://typesafe.test/v1"],
    [
      "Jev's name in the path",
      "https://vendor.test/typesafe.ai",
      "https://vendor.test/typesafe.ai",
    ],
    [
      "capitals, the usual port and a final dot",
      "HTTPS://Vendor.Test.:443/V1",
      "https://vendor.test/V1",
    ],
    ["a port", "https://vendor.test:8443/v1", "https://vendor.test:8443/v1"],
    ["blanks around", " https://vendor.test/v1 ", "https://vendor.test/v1"],
    ["no path", "https://vendor.test", "https://vendor.test/"],
    ["an address of the client's own", "https://10.0.0.5:8443/v1", "https://10.0.0.5:8443/v1"],
    ["an IPv6 address", "https://[fd00::5]/v1", "https://[fd00::5]/v1"],
    ["an at sign in the path", "https://vendor.test/a@b", "https://vendor.test/a@b"],
    [
      "2,048 characters",
      `https://vendor.test/${"a".repeat(2028)}`,
      `https://vendor.test/${"a".repeat(2028)}`,
    ],
  ])("triage_ac_001: %s", (_name, written, address) => {
    expect(read({ [URL_]: written }).address).toBe(address);
  });

  test("triage_ac_001: a model that holds jev later, and the longest model and key", () => {
    expect(read({ [MODEL]: "clef-jev" }).model).toBe("clef-jev");
    expect(read({ [MODEL]: "m".repeat(100) }).model).toHaveLength(100);
    expect(read({ [KEY]: "k".repeat(512) }).key).toHaveLength(512);
    expect(read({ [KEY]: "x" }).key).toBe("x");
  });

  test("triage_ac_001: an empty CA file means the public authorities", () => {
    expect(read({ [CA]: "" }).ca).toBeNull();
    expect(read({}).ca).toEqual([vendor.caPem.trim()]);
  });

  test("triage_ac_001: nothing reads the investigator's variables", () => {
    const with_ = read({
      CG_AI_INVESTIGATOR_URL: "http://typesafe.ai/?a",
      CG_AI_INVESTIGATOR_MODEL: "jev",
      CG_AI_INVESTIGATOR_KEY: "a b",
    });
    expect(with_).toEqual(read({}));
  });
});

describe("triage_ac_001 (whose certificate is trusted)", () => {
  // `other` stands for a server whose certificate a public authority issued: its own is given to
  // the sender in the place of the public ones, so nothing leaves this computer.
  const publicRoots = () => ({ vendor: { publicRoots: [other.caPem] } });

  test("triage_ac_001: with the CA file, a public authority's server is refused and the private one taken", async () => {
    const toPublic = await startSender(vendor, { ...publicRoots(), env: { [URL_]: other.url } });
    expect(await toPublic.rate()).toEqual({ word: "unavailable", wait_seconds: null });
    expect(other.requests).toHaveLength(0);
    await toPublic.stop();

    const toPrivate = await startSender(vendor, publicRoots());
    expect(await toPrivate.rate()).toHaveProperty("answers");
    expect(vendor.requests).toHaveLength(1);
    await toPrivate.stop();
  });

  test("triage_ac_001: without it, the public authority's is taken and the private one refused", async () => {
    const toPublic = await startSender(other, { ...publicRoots(), env: { [CA]: "" } });
    expect(await toPublic.rate()).toHaveProperty("answers");
    await toPublic.stop();

    const sent = vendor.requests.length;
    const toPrivate = await startSender(vendor, { ...publicRoots(), env: { [CA]: "" } });
    expect(await toPrivate.rate()).toEqual({ word: "unavailable", wait_seconds: null });
    await toPrivate.stop();

    // And with nothing said, the public ones are those that Node carries.
    expect(rootCertificates.length).toBeGreaterThan(50);
    const byDefault = await startSender(vendor, { env: { [CA]: "" } });
    expect(await byDefault.rate()).toEqual({ word: "unavailable", wait_seconds: null });
    await byDefault.stop();
    expect(vendor.requests).toHaveLength(sent);
  });

  test("triage_ac_001: a server is known by the name of the address, and by no other", async () => {
    // `localhost` is a name that no computer asks another for.
    const byName = (url: string) => ({ env: { [URL_]: url.replace("127.0.0.1", "localhost") } });
    const named = await startVendor({ certificateFor: "localhost" });
    const right = await startSender(named, byName(named.url));
    expect(await right.rate()).toHaveProperty("answers");
    await right.stop();
    await named.close();

    const misnamed = await startVendor({ certificateFor: "vendor.test" });
    const wrong = await startSender(misnamed, byName(misnamed.url));
    expect(await wrong.rate()).toEqual({ word: "unavailable", wait_seconds: null });
    expect(misnamed.requests).toHaveLength(0);
    await wrong.stop();
    await misnamed.close();
  });

  test("triage_ac_001: the environment cannot turn the certificate's check off", async () => {
    const program = runProgram("test/helpers/program.ts", {
      ...good(),
      [URL_]: other.url,
      TEST_CA_DIR: dir,
      NODE_TLS_REJECT_UNAUTHORIZED: "0",
    });
    const url = await program.listening();
    const before = other.requests.length;
    const said = await fetch(`${url}/rate`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        set: "triage-1",
        class: "process",
        address: other.url,
        model: TEST_MODEL,
        data_version: DATA_VERSION,
        text: TEXT,
      }),
    });
    expect(await said.json()).toEqual({ word: "unavailable", wait_seconds: null });
    expect(other.requests).toHaveLength(before);
    program.stop();
    await program.ended();
  });

  test("triage_ac_001: a trusted certificate for another address is refused", async () => {
    const elsewhere = await startVendor({ certificateFor: "127.0.0.2" });
    const sender = await startSender(elsewhere);
    expect(await sender.rate()).toEqual({ word: "unavailable", wait_seconds: null });
    expect(elsewhere.requests).toHaveLength(0);
    await sender.stop();
    await elsewhere.close();
  });
});
