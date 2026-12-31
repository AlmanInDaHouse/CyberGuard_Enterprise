import type { AddressInfo } from "node:net";
import type { RateReply, RateRequest } from "../../src/link/index.js";
import { DATA_VERSION, QUESTION_SET } from "../../src/message/index.js";
import { readSettings } from "../../src/sender/config.js";
import { createSentLog } from "../../src/sender/log.js";
import { type SenderOptions, buildSender } from "../../src/sender/server.js";
import type { Vendor } from "./vendor.js";

// A sender in this process, against the vendor of the tests. The reader's tests use it too.

/** The key of the tests: no answer and no line may hold it. */
export const TEST_KEY = "the-key-of-the-tests-0123456789";
export const TEST_MODEL = "clef-test";

/** The shortest text of a process that SPEC-038 §Data contracts §2 allows. */
export const TEXT = [
  "class: process",
  "activity: launch",
  "seen: never",
  "part_of_day: working-hours",
  "image: unknown",
  "parent_image: unknown",
].join("\n");

export interface TestSender {
  /** Where the reader finds it. */
  url: string;
  /** The lines of its log, parsed. */
  lines: Record<string, unknown>[];
  /** The log as written. */
  readonly log: string;
  config(): Promise<unknown>;
  /** How many times it has answered `GET /config`. */
  readonly looks: number;
  /** `POST /rate` with a request that passes, but for what `change` says. */
  rate(change?: Partial<RateRequest>): Promise<RateReply>;
  /** The same with no connection, for more at once than a computer takes. */
  rateInside(change?: Partial<RateRequest>): Promise<RateReply>;
  /** `POST /rate` with a body of the test's own. */
  post(body: string, type?: string): Promise<{ status: number; body: string }>;
  stop(): Promise<void>;
}

export async function startSender(
  vendor: Vendor,
  options: Omit<SenderOptions, "settings" | "log"> & {
    env?: Record<string, string>;
    port?: number;
  } = {},
): Promise<TestSender> {
  const { env, port = 0, ...rest } = options;
  const settings = readSettings(
    {
      CG_AI_TRIAGE_URL: vendor.url,
      CG_AI_TRIAGE_MODEL: TEST_MODEL,
      CG_AI_TRIAGE_KEY: TEST_KEY,
      CG_AI_TRIAGE_CA_FILE: vendor.caFile,
      ...env,
    },
    vendor.caDir,
  );
  let log = "";
  const sender = buildSender({
    settings,
    ...rest,
    log: createSentLog({
      write: (line) => {
        log += line;
      },
    }),
  });
  let looks = 0;
  sender.app.addHook("onResponse", async (req) => {
    if (req.url === "/config") looks += 1;
  });
  await sender.app.listen({ host: "127.0.0.1", port });
  const url = `http://127.0.0.1:${(sender.app.server.address() as AddressInfo).port}`;

  const request = (change: Partial<RateRequest> = {}): RateRequest => ({
    set: QUESTION_SET,
    class: "process",
    address: settings.address,
    model: settings.model,
    data_version: DATA_VERSION,
    text: TEXT,
    ...change,
  });
  const post = async (body: string, type = "application/json") => {
    const res = await fetch(`${url}/rate`, {
      method: "POST",
      headers: { "content-type": type },
      body,
    });
    return { status: res.status, body: await res.text() };
  };
  return {
    url,
    get log() {
      return log;
    },
    get lines() {
      return log
        .split("\n")
        .filter((line) => line !== "")
        .map((line) => JSON.parse(line) as Record<string, unknown>);
    },
    config: async () => (await fetch(`${url}/config`)).json(),
    get looks() {
      return looks;
    },
    async rate(change) {
      return JSON.parse((await post(JSON.stringify(request(change)))).body) as RateReply;
    },
    async rateInside(change) {
      const payload = request(change);
      return (await sender.app.inject({ method: "POST", url: "/rate", payload })).json();
    },
    post,
    stop: () => sender.stop(),
  };
}
