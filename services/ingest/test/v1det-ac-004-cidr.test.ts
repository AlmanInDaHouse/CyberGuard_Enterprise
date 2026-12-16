import { expect, test } from "vitest";
import { evaluateRule, parseRule } from "../src/detect/engine.js";
import type { SigmaRule } from "../src/detect/types.js";
import { logonEvt, netEvt, rawCategoryRule } from "./helpers/eval.js";

// SPEC-030 v1det_ac_004 — cidr (§Data contracts §4). IPv4 and IPv6 addresses match
// and miss at both edges of a prefix; /0, /32 and /128 behave as their lengths say;
// an IPv4 address never matches an IPv6 prefix, nor the reverse; exact match on an
// address compares addresses, not their text.

/** A network_connection rule over the initiator's address, with `key` its matcher. */
function sourceRule(key: string, values: string | string[]): SigmaRule {
  return parseRule(
    rawCategoryRule("network_connection", { selection: { [key]: values }, condition: "selection" }),
  );
}

/** Whether `rule` matches a connection whose initiator is `srcIp`. */
const fromSource = (rule: SigmaRule, srcIp: string): boolean =>
  evaluateRule(rule, netEvt({ srcIp })) !== null;

test("an IPv4 prefix matches its first and last address and misses both neighbours", () => {
  const rule = sourceRule("SourceIp|cidr", "10.0.0.0/8");
  expect(fromSource(rule, "10.0.0.0")).toBe(true);
  expect(fromSource(rule, "10.255.255.255")).toBe(true);
  expect(fromSource(rule, "9.255.255.255")).toBe(false);
  expect(fromSource(rule, "11.0.0.0")).toBe(false);

  // A prefix length that is not a multiple of eight.
  const twelve = sourceRule("SourceIp|cidr", "172.16.0.0/12");
  expect(fromSource(twelve, "172.16.0.0")).toBe(true);
  expect(fromSource(twelve, "172.31.255.255")).toBe(true);
  expect(fromSource(twelve, "172.15.255.255")).toBe(false);
  expect(fromSource(twelve, "172.32.0.1")).toBe(false);
});

test("an IPv6 prefix matches its first and last address and misses both neighbours", () => {
  const rule = sourceRule("SourceIp|cidr", "2001:db8::/32");
  expect(fromSource(rule, "2001:db8::")).toBe(true);
  expect(fromSource(rule, "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff")).toBe(true);
  expect(fromSource(rule, "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff")).toBe(false);
  expect(fromSource(rule, "2001:db9::")).toBe(false);

  const ten = sourceRule("SourceIp|cidr", "fe80::/10");
  expect(fromSource(ten, "fe80::1")).toBe(true);
  expect(fromSource(ten, "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff")).toBe(true);
  expect(fromSource(ten, "fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff")).toBe(false);
  expect(fromSource(ten, "fec0::")).toBe(false);
});

test("/0 holds every address of its family, /32 and /128 exactly one", () => {
  const anyV4 = sourceRule("SourceIp|cidr", "0.0.0.0/0");
  for (const ip of ["0.0.0.0", "8.8.8.8", "255.255.255.255"]) {
    expect(fromSource(anyV4, ip), ip).toBe(true);
  }
  const anyV6 = sourceRule("SourceIp|cidr", "::/0");
  for (const ip of ["::", "::1", "2001:db8::5", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"]) {
    expect(fromSource(anyV6, ip), ip).toBe(true);
  }

  const host = sourceRule("SourceIp|cidr", "192.0.2.7/32");
  expect(fromSource(host, "192.0.2.7")).toBe(true);
  expect(fromSource(host, "192.0.2.6")).toBe(false);
  expect(fromSource(host, "192.0.2.8")).toBe(false);

  const host6 = sourceRule("SourceIp|cidr", "2001:db8::5/128");
  expect(fromSource(host6, "2001:db8::5")).toBe(true);
  expect(fromSource(host6, "2001:db8::4")).toBe(false);
  expect(fromSource(host6, "2001:db8::6")).toBe(false);
});

test("an IPv4 address never lies in an IPv6 prefix, nor an IPv6 address in an IPv4 prefix", () => {
  const anyV6 = sourceRule("SourceIp|cidr", "::/0");
  for (const ip of ["0.0.0.0", "10.0.0.1", "203.0.113.50"]) {
    expect(fromSource(anyV6, ip), ip).toBe(false);
  }
  const anyV4 = sourceRule("SourceIp|cidr", "0.0.0.0/0");
  for (const ip of ["::", "::1", "2001:db8::5", "::ffff:10.0.0.1", "::ffff:a00:1"]) {
    expect(fromSource(anyV4, ip), ip).toBe(false);
  }
  const rfc1918 = sourceRule("SourceIp|cidr", "10.0.0.0/8");
  expect(fromSource(rfc1918, "::ffff:10.0.0.1")).toBe(false);
});

test("a list of prefixes is their OR, across both families", () => {
  const rule = sourceRule("SourceIp|cidr", ["10.0.0.0/8", "fc00::/7"]);
  expect(fromSource(rule, "10.1.2.3")).toBe(true);
  expect(fromSource(rule, "fd12:3456::1")).toBe(true);
  expect(fromSource(rule, "192.168.0.1")).toBe(false);
  expect(fromSource(rule, "fe80::1")).toBe(false);
});

test("exact match on an address compares addresses, not their text", () => {
  const rule = sourceRule("SourceIp", "2001:DB8:0:0::5");
  expect(fromSource(rule, "2001:db8::5")).toBe(true);
  expect(fromSource(rule, "2001:0db8:0000:0000:0000:0000:0000:0005")).toBe(true);
  expect(fromSource(rule, "2001:db8::6")).toBe(false);

  const v4 = sourceRule("SourceIp", "203.0.113.50");
  expect(fromSource(v4, "203.0.113.50")).toBe(true);
  expect(fromSource(v4, "203.0.113.5")).toBe(false);
  // The IPv4-mapped form is another address: the agent writes the IPv4 form.
  expect(fromSource(v4, "::ffff:203.0.113.50")).toBe(false);
});

test("cidr reads a logon's IpAddress the same way", () => {
  const rule = parseRule(
    rawCategoryRule("authentication", {
      selection: { EventID: 4624, "IpAddress|cidr": ["192.168.0.0/16", "fe80::/10"] },
      condition: "selection",
    }),
  );
  expect(evaluateRule(rule, logonEvt({ srcIp: "192.168.255.255" }))).not.toBeNull();
  expect(evaluateRule(rule, logonEvt({ srcIp: "192.169.0.0" }))).toBeNull();
  expect(evaluateRule(rule, logonEvt({ srcIp: "fe80::a:b" }))).not.toBeNull();
  expect(evaluateRule(rule, logonEvt({ srcIp: "2001:db8::1" }))).toBeNull();
});
