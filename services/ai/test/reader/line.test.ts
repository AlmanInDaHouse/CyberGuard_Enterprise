import { describe, expect, it } from "vitest";
import type { SenderConfig } from "../../src/link/index.js";
import { Line } from "../../src/reader/line.js";
import { SenderSilentError } from "../../src/reader/sender-link.js";
import { LIST_DIGEST } from "../../src/words/index.js";

const ONE = { address: "https://vendor.test/v1", model: "one", data_version: 1 };
const OTHER = { ...ONE, model: "other" };
const configOf = (to: typeof ONE): SenderConfig => ({
  function: "triage",
  ...to,
  list_digest: LIST_DIGEST,
  question_set: "triage-1",
});

describe("triage_ac_005 (who the sender has said that it is since the last look that was written)", () => {
  it("triage_ac_005 (the line): it keeps each with the last time, and a look takes what it saw and no more", async () => {
    let clock = 1000;
    let sender: SenderConfig | null = configOf(ONE);
    const line = new Line(
      {
        config: async () => {
          if (sender === null) throw new SenderSilentError("ECONNREFUSED", false);
          return sender;
        },
        rate: async () => ({ word: "busy", wait_seconds: null }),
      },
      () => clock,
    );
    const says = async (to: typeof ONE | null) => {
      clock += 1000;
      sender = to === null ? null : configOf(to);
      await line.look().catch(() => {});
    };
    const reported = () =>
      line
        .reported()
        .map(({ to, at }) => [to.model, at.getTime()])
        .sort();
    expect(reported()).toEqual([]);
    await says(ONE);
    await says(OTHER);
    await says(ONE);
    // A sender that says nothing says nothing of whose it is.
    await says(null);
    expect(reported()).toEqual([
      ["one", 4000],
      ["other", 3000],
    ]);

    // While a look is being written the sender says the other again.
    const seen = line.reported();
    await says(OTHER);
    line.lookWritten(seen);
    expect(reported()).toEqual([["other", 6000]]);
    line.lookWritten(line.reported());
    expect(reported()).toEqual([]);
    await says(OTHER);
    expect(reported()).toEqual([["other", 7000]]);
  });
});
