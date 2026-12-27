import { once } from "node:events";
import { type AddressInfo, createServer } from "node:net";
import { join } from "node:path";
import { loadQuestionSet } from "../../src/message/index.js";
import type { ReaderConfig } from "../../src/reader/config.js";
import { loadDailyEvents } from "../../src/reader/daily.js";
import { type Reader, type ReaderOptions, startReader } from "../../src/reader/program.js";
import type { Evaluation } from "../../src/reader/state.js";
import { type Program, runProgram } from "../helpers/run-program.js";
import { TEST_MODEL, type TestSender, startSender } from "../helpers/sender.js";
import { type Vendor, startVendor } from "../helpers/vendor.js";
import { type Stores, pgUrl } from "./helpers/backends.js";
import { Kit, SECOND, newOrg } from "./reader-kit.js";

// The whole reader of a test: events in ClickHouse, SPEC-038's filter, the real sender, and the
// vendor of the tests. In this process, or as a process of its own that a test can end.

const DAILY = new Set(loadDailyEvents().map((e) => e.text));
const PROGRAM = join(import.meta.dirname, "..", "helpers", "reader-program.ts");

const PARTS = { questionSet: loadQuestionSet("triage-1") };

/** An evaluation that passed, of a model that is not the one the tests ask (triage_ac_005). */
export const EVALUATED: Evaluation = {
  passed: true,
  record: { model: "the-evaluated-model", date: "2026-12-27" },
};

export class Whole {
  private reader: Reader | null = null;
  private program: Program | null = null;

  private constructor(
    readonly kit: Kit,
    readonly vendor: Vendor,
    private sender: TestSender,
  ) {}

  static async start(stores: Stores): Promise<Whole> {
    const [kit, vendor] = await Promise.all([Kit.start(stores), startVendor()]);
    return new Whole(kit, vendor, await startSender(vendor, { parts: PARTS }));
  }

  /** The sender ends and another starts in its place, with other variables of the operator's. */
  async startSenderAgain(env: Record<string, string> = {}): Promise<void> {
    const port = Number(new URL(this.sender.url).port);
    await this.sender.stop();
    this.sender = await startSender(this.vendor, { parts: PARTS, port, env });
  }

  async stop(): Promise<void> {
    await this.reader?.stop();
    if (this.program?.child.exitCode === null) await this.kill();
    await this.sender.stop();
    await this.vendor.close();
    await this.kit.stop();
  }

  /** The reader has heard the sender that runs now say who it is. */
  async heard(): Promise<void> {
    const { looks } = this.sender;
    await this.until(() => this.sender.looks >= looks + 2);
  }

  /** What an admin of the tests confirms. */
  get recipient() {
    return { address: this.vendor.url, model: TEST_MODEL, data_version: 1 };
  }

  /** A new org whose function went on `ago` before now. */
  async org(ago = 60 * SECOND, org = newOrg()): Promise<string> {
    await this.kit.switch(org, Date.now() - ago, { recipient: this.recipient });
    return org;
  }

  config(): ReaderConfig {
    return {
      AI_PG_URL: pgUrl(this.kit.stores, "cg_ai", this.kit.db.name),
      AI_CH_URL: this.kit.stores.ch.url,
      AI_CH_USER: "cg_ai",
      AI_CH_PASSWORD: "stores-ch-ai",
      AI_CH_DB: "cyberguard_ai",
      AI_SENDER_URL: this.sender.url,
      AI_LOG_LEVEL: "silent",
    };
  }

  /** The reader in this process, with waits that a test can wait for. */
  async run(options: Partial<ReaderOptions> = {}): Promise<Reader> {
    this.reader = await startReader({
      config: this.config(),
      evaluation: EVALUATED,
      healthPort: 0,
      lookMs: 500,
      askMs: 100,
      againMs: 500,
      ...options,
    });
    return this.reader;
  }

  /** The reader as a process of its own. */
  spawn(env: Record<string, string> = {}): Program {
    this.program = runProgram(PROGRAM, { ...this.config(), AI_LOG_LEVEL: "info", ...env });
    return this.program;
  }

  /** The process ends as in a crash: nothing of it runs any more. */
  async kill(): Promise<void> {
    this.program?.child.kill("SIGKILL");
    await this.program?.ended();
  }

  /** The texts that the vendor was asked, but for the day's check. */
  asked(): string[] {
    return this.vendor.texts.filter((text) => !DAILY.has(text));
  }

  /** How many of the org's marks have a rating. */
  async rated(org: string): Promise<number> {
    return (await this.kit.marks(org)).filter((m) => m.state === "rated").length;
  }

  async functionRow(): Promise<Record<string, unknown>> {
    return (await this.kit.super.query("SELECT * FROM ai.functions")).rows[0] ?? {};
  }

  async until(what: () => Promise<boolean> | boolean, seconds = 60): Promise<void> {
    const end = Date.now() + seconds * SECOND;
    while (!(await what())) {
      if (this.program !== null && this.program.child.exitCode !== null) {
        throw new Error(`the program ended with ${this.program.child.exitCode}`);
      }
      if (Date.now() > end) throw new Error(`it did not come to pass in ${seconds} s`);
      await new Promise((r) => setTimeout(r, 100));
    }
  }
}

export const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

/** A port of this computer that nobody listens on. */
export async function freePort(): Promise<number> {
  const server = createServer().listen(0);
  await once(server, "listening");
  const { port } = server.address() as AddressInfo;
  server.close();
  await once(server, "close");
  return port;
}
