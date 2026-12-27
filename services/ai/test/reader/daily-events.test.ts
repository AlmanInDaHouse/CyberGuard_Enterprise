import { describe, expect, it } from "vitest";
import { whyNotClosed } from "../../src/closed/index.js";
import { loadDailyEvents } from "../../src/reader/daily.js";

describe("triage_ac_017 (the daily check): its file", () => {
  const events = loadDailyEvents();

  it("triage_ac_017 (the 12 events): four of each class, each its own", () => {
    for (const eventClass of ["process", "network", "logon"]) {
      const own = events.filter((e) => e.class === eventClass);
      expect(own).toHaveLength(4);
      for (const { text } of own) expect(text.startsWith(`class: ${eventClass}\n`)).toBe(true);
    }
    expect(new Set(events.map((e) => e.name)).size).toBe(12);
    expect(new Set(events.map((e) => e.text)).size).toBe(12);
  });

  it.each(events.map((e) => [e.name, e] as const))(
    "triage_ac_017 (the 12 events): %s passes the sender's checker",
    (_, event) => {
      expect(whyNotClosed(event.text)).toBeNull();
    },
  );
});
