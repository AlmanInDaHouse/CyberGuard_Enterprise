import { expect, test } from "vitest";
import { ConfigError, loadReaderConfig } from "../../src/reader/config.js";

const ENV = {
  AI_PG_URL: "postgres://cg_ai:secret@postgres:5432/cyberguard",
  AI_CH_URL: "http://clickhouse:8123",
  AI_CH_PASSWORD: "secret",
  AI_SENDER_URL: "http://ai-out:8090",
};

test("triage_ac_004 (the reader's configuration): cg_ai and its view's database unless told otherwise", () => {
  expect(loadReaderConfig(ENV)).toEqual({
    ...ENV,
    AI_CH_USER: "cg_ai",
    AI_CH_DB: "cyberguard_ai",
    AI_LOG_LEVEL: "info",
  });
});

test("triage_ac_004 (the reader's configuration): a refusal names the variable and never its value", () => {
  for (const [name, value] of [
    ["AI_PG_URL", undefined],
    ["AI_PG_URL", "secret"],
    ["AI_CH_URL", "ftp://secret"],
    ["AI_SENDER_URL", "https://secret"],
    ["AI_LOG_LEVEL", "secret"],
  ] as const) {
    const failure = (() => {
      try {
        loadReaderConfig({ ...ENV, [name]: value });
      } catch (err) {
        return err;
      }
    })();
    expect(failure).toBeInstanceOf(ConfigError);
    expect((failure as ConfigError).variable).toBe(name);
    expect((failure as ConfigError).message).not.toContain("secret");
  }
});
