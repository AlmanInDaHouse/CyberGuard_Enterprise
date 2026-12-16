import { describe, expect, test } from "vitest";
import { navEntries } from "../src/components/app-nav";

// overview_ac_013 (SPEC-033 §Operational §4): every role's navigation has the *Overview*,
// *Coverage* and *Playbooks* entries, after *Alerts* and in that order.

describe("overview_ac_013 — the navigation", () => {
  test.each(["admin", "analyst", "viewer"])(
    "a %s's navigation has Overview, Coverage and Playbooks right after Alerts",
    (role) => {
      const entries = navEntries(role).map((e) => `${e.label} ${e.href}`);
      const alerts = entries.indexOf("Alerts /alerts");
      expect(alerts).toBeGreaterThan(-1);
      expect(entries.slice(alerts + 1, alerts + 4)).toEqual([
        "Overview /overview",
        "Coverage /coverage",
        "Playbooks /playbooks",
      ]);
    },
  );
});
