import { afterAll, beforeAll, expect, inject, test } from "vitest";
import { type Config, ConfigError, loadConfig, loadConfigFor } from "../src/config.js";
import { buildNotifyConfig } from "../src/notify/transport.js";
import { type WebhookListener, webhookListener } from "./helpers/webhook.js";

// SPEC-014 Amendment 2026-12-15 notify_ac_009 / SC-NTF-008 — INGEST_NOTIFY_WEBHOOK_URL's
// checks (§2): an absolute https URL with a host, no user name or password, at most 2048
// characters, each refusal with its reason; an empty value counts as unset; the URL
// alone gives a carrier with the webhook part and no email part, and neither the URL
// nor the SMTP block gives no carrier.

const VARIABLE = "INGEST_NOTIFY_WEBHOOK_URL";

let config: Config;
let listener: WebhookListener;

beforeAll(async () => {
  config = inject("ingestConfig");
  listener = await webhookListener();
});
afterAll(async () => {
  await listener?.close();
});

function refusal(value: string): ConfigError | null {
  try {
    loadConfigFor([VARIABLE], { [VARIABLE]: value });
    return null;
  } catch (err) {
    if (err instanceof ConfigError) return err;
    throw err;
  }
}

test.each([
  ["an http: URL", "http://hooks.example.test/services/abc", "must be an https URL"],
  ["another scheme", "ftp://hooks.example.test/abc", "must be an https URL"],
  ["a string that is not a URL", "hooks.example.test/services/abc", "must be an https URL"],
  ["a relative path", "/services/abc", "must be an https URL"],
  [
    "a URL with a user name",
    "https://bot@hooks.example.test/abc",
    "must not hold a user name or password",
  ],
  [
    "a URL with a password alone",
    "https://:secret@hooks.example.test/abc",
    "must not hold a user name or password",
  ],
  [
    "a URL over 2048 characters",
    `https://hooks.example.test/${"a".repeat(2048 - 26)}`,
    "must be at most 2048 characters",
  ],
])("%s is refused with its reason", (_what, value, reason) => {
  const err = refusal(value);
  expect(err).toEqual(new ConfigError(VARIABLE, reason));
});

test("an https URL of 2048 characters, with a port, path and query, is accepted as written", () => {
  const base = "https://hooks.example.test:8443/services/T1/B2?k=v&p=";
  const value = `${base}${"a".repeat(2048 - base.length)}`;
  expect(value).toHaveLength(2048);
  expect(loadConfigFor([VARIABLE], { [VARIABLE]: value })[VARIABLE]).toBe(value);
  expect(refusal(`${value}a`)).toEqual(
    new ConfigError(VARIABLE, "must be at most 2048 characters"),
  );
});

test("an empty value counts as unset", () => {
  expect(loadConfigFor([VARIABLE], { [VARIABLE]: "" })[VARIABLE]).toBeUndefined();
  expect(loadConfigFor([VARIABLE], {})[VARIABLE]).toBeUndefined();
  // Through the whole configuration too.
  const env = {
    INGEST_PG_URL: config.INGEST_PG_URL,
    INGEST_CH_URL: config.INGEST_CH_URL,
    INGEST_REDIS_URL: config.INGEST_REDIS_URL,
    INGEST_CA_PASSPHRASE: config.INGEST_CA_PASSPHRASE,
  };
  expect(loadConfig({ ...env, [VARIABLE]: "" })[VARIABLE]).toBeUndefined();
  expect(loadConfig({ ...env, [VARIABLE]: listener.url() })[VARIABLE]).toBe(listener.url());
});

test("the URL alone gives the webhook part and no email part; neither gives no carrier", () => {
  const noSmtp = {
    ...config,
    INGEST_SMTP_HOST: undefined,
    INGEST_SMTP_PORT: undefined,
    INGEST_SMTP_USER: undefined,
    INGEST_SMTP_PASS: undefined,
    INGEST_SMTP_FROM: undefined,
    INGEST_NOTIFY_RECIPIENT: undefined,
  };
  const webhookOnly = buildNotifyConfig({ ...noSmtp, [VARIABLE]: listener.url() });
  expect(webhookOnly?.webhook).toBeDefined();
  expect(webhookOnly?.email).toBeUndefined();

  expect(buildNotifyConfig({ ...noSmtp, [VARIABLE]: undefined })).toBeNull();

  // The SMTP block alone, as before: the email part, and no webhook part.
  const emailOnly = buildNotifyConfig({
    ...noSmtp,
    INGEST_SMTP_HOST: "127.0.0.1",
    INGEST_SMTP_PORT: 25,
    INGEST_SMTP_USER: "u",
    INGEST_SMTP_PASS: "p",
    INGEST_SMTP_FROM: "soc-noreply@cyberguard.test",
    INGEST_NOTIFY_RECIPIENT: "soc@cyberguard.test",
    [VARIABLE]: undefined,
  });
  expect(emailOnly?.email).toMatchObject({
    from: "soc-noreply@cyberguard.test",
    recipient: "soc@cyberguard.test",
  });
  expect(emailOnly?.webhook).toBeUndefined();
});
