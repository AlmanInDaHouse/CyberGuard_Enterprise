// The tests of compare-logons.mjs, on the development host, with no lab:
//
//   node --test harness/lab/policy/compare-logons.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  compareLogons,
  decodeText,
  logonTypeId,
  parseJsonLines,
  timeToNanos,
} from "./compare-logons.mjs";

const USER = "S-1-5-21-1-2-3-1104";

function record(systemTime, extra = {}) {
  return {
    systemTime,
    eventId: 4624,
    recordId: 1,
    logonType: 2,
    targetUserSid: USER,
    targetUserName: "labuser",
    targetDomainName: "CGLAB",
    unusable: false,
    excluded: false,
    error: null,
    ...extra,
  };
}

function row(time, extra = {}) {
  return { time, status_id: 1, logon_type_id: 2, user_uid: USER, ...extra };
}

test("Windows and ClickHouse times of the same instant are equal to 100 ns", () => {
  assert.equal(
    timeToNanos("2026-12-19T10:00:00.1234567Z"),
    timeToNanos("2026-12-19 10:00:00.123456700"),
  );
  assert.equal(
    timeToNanos("2026-12-19T10:00:00.123456700Z"),
    timeToNanos("2026-12-19 10:00:00.123456700"),
  );
  assert.equal(timeToNanos("1970-01-01 00:00:01"), 1_000_000_000n);
  assert.throws(() => timeToNanos("19/12/2026 10:00"));
});

test("the logon type follows the agent's mapping", () => {
  assert.equal(logonTypeId(0), 1);
  assert.equal(logonTypeId(2), 2);
  assert.equal(logonTypeId(6), 99);
  assert.equal(logonTypeId(11), 11);
  assert.equal(logonTypeId(null), 99);
});

test("a record matches the row of its time, SID and outcome; the rest is counted apart", () => {
  const records = [
    record("2026-12-19T10:00:00.1000000Z"),
    record("2026-12-19T10:00:01.0000000Z", { eventId: 4625, targetUserSid: "S-1-0-0" }),
    record("2026-12-19T10:00:02.0000000Z", { excluded: true, targetUserSid: "S-1-5-18" }),
    record("2026-12-19T10:00:03.0000000Z", { unusable: true, targetUserSid: "" }),
    record("2026-12-19T10:05:00.0000000Z"),
    { error: "NoMatchingEventsFound" },
  ];
  const rows = [
    row("2026-12-19 10:00:00.100000000"),
    row("2026-12-19 10:00:01.000000000", { status_id: 2, user_uid: "S-1-0-0", logon_type_id: 3 }),
    row("2026-12-19 10:09:00.000000000"),
  ];
  const result = compareLogons(records, rows);
  assert.equal(result.records, 5);
  assert.equal(result.recordErrors, 1);
  assert.equal(result.unusable, 1);
  assert.equal(result.excluded, 1);
  assert.equal(result.expected.all, 3);
  assert.equal(result.matched.all, 2);
  assert.equal(result.missing.all, 1);
  assert.equal(result.missingRecords[0].systemTime, "2026-12-19T10:05:00.0000000Z");
  assert.equal(result.unexpected.all, 1);
  assert.equal(result.unexpectedRows[0].time, "2026-12-19 10:09:00.000000000");
  assert.equal(result.typeMismatches.length, 1);
  assert.equal(result.typeMismatches[0].expectedType, 2);
});

test("a success and a failure at the same time and SID are two logons", () => {
  const records = [
    record("2026-12-19T10:00:00.1000000Z"),
    record("2026-12-19T10:00:00.1000000Z", { eventId: 4625 }),
  ];
  const rows = [row("2026-12-19 10:00:00.100000000")];
  const result = compareLogons(records, rows);
  assert.equal(result.matched.all, 1);
  assert.equal(result.missing.all, 1);
  assert.equal(result.missingRecords[0].eventId, 4625);
});

test("--split counts each side of the restart apart", () => {
  const split = Date.UTC(2026, 11, 19, 10, 1, 0);
  const records = [
    record("2026-12-19T10:00:30.0000000Z"),
    record("2026-12-19T10:02:00.0000000Z"),
    record("2026-12-19T10:03:00.0000000Z"),
  ];
  const rows = [row("2026-12-19 10:00:30.000000000"), row("2026-12-19 10:02:00.000000000")];
  const result = compareLogons(records, rows, split);
  assert.deepEqual(result.expected, { all: 3, before: 1, after: 2 });
  assert.deepEqual(result.matched, { all: 2, before: 1, after: 1 });
  assert.deepEqual(result.missing, { all: 1, before: 0, after: 1 });
  assert.deepEqual(result.rows, { all: 2, before: 1, after: 1 });
});

test("a workgroup computer's local user matches by its SID, whatever its domain name", () => {
  // PE's local standard user (E7 in the lab of 2026-12-20): its TargetDomainName is PE's name.
  const local = "S-1-5-21-4000000001-4000000002-4000000003-1001";
  const records = [
    record("2026-12-19T10:00:00.1000000Z", {
      targetUserSid: local,
      targetUserName: "cglab-user",
      targetDomainName: "CGLAB-PE",
    }),
    record("2026-12-19T10:00:05.0000000Z", {
      eventId: 4625,
      logonType: 3,
      targetUserSid: "S-1-0-0",
      targetUserName: "cglab123456",
      targetDomainName: "CGLAB-PE",
    }),
  ];
  const rows = [
    row("2026-12-19 10:00:00.100000000", {
      user_uid: local,
      user_name: "cglab-user",
      user_domain: "CGLAB-PE",
    }),
    row("2026-12-19 10:00:05.000000000", { status_id: 2, logon_type_id: 3, user_uid: "S-1-0-0" }),
  ];
  const result = compareLogons(records, rows);
  assert.equal(result.expected.all, 2);
  assert.equal(result.matched.all, 2);
  assert.equal(result.missing.all, 0);
  assert.equal(result.unexpected.all, 0);
  assert.equal(result.typeMismatches.length, 0);
});

test("a row the server holds twice is counted once and flagged", () => {
  const records = [record("2026-12-19T10:00:00.1000000Z")];
  const rows = [row("2026-12-19 10:00:00.100000000"), row("2026-12-19 10:00:00.100000000")];
  const result = compareLogons(records, rows);
  assert.equal(result.duplicateRows, 1);
  assert.equal(result.matched.all, 1);
  assert.equal(result.unexpected.all, 0);
});

test("the files PowerShell writes decode: UTF-8 with a BOM, and UTF-16 LE", () => {
  const line = JSON.stringify(record("2026-12-19T10:00:00.1000000Z"));
  const utf8 = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(`${line}\r\n`, "utf8")]);
  const utf16 = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(`${line}\r\n\r\n`, "utf16le")]);
  assert.deepEqual(parseJsonLines(decodeText(utf8)), [JSON.parse(line)]);
  assert.deepEqual(parseJsonLines(decodeText(utf16)), [JSON.parse(line)]);
});
