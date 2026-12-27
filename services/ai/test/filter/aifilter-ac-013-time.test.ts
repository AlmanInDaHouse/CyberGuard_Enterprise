import { expect, test } from "vitest";
import { isClosed } from "../../src/closed/index.js";
import type { AiEvent } from "../../src/filter/index.js";
import { filterEvent } from "../../src/filter/index.js";
import { slowShapes, slowUnits } from "./hostile.js";
import { FACTS, launch, shell, vectors } from "./support.js";

// SPEC-038, aifilter_ac_013: N1's two bounds. The filter's result has been through its checker already, as
// it is in the product; the checker is asked once more here, as the sender does.

const P99_MS = 5;
const WORST_MS = 500;

/** How long the two take for an event, and whether it gave a text. */
function time(event: AiEvent): { ms: number; reason: string } {
  const t0 = performance.now();
  const r = filterEvent(event, FACTS);
  const closed = r.sent && isClosed(r.text);
  const ms = performance.now() - t0;
  return { ms, reason: r.sent ? (closed ? "sent" : "refused by the checker") : r.reason };
}

test("aifilter_ac_013 (time): 99 of 100 vectors take at most 5 ms", () => {
  const events = vectors().flatMap((v) => [shell(v.line), shell(v.expected)]);
  // The first pass pays for the code's own start, once in a process's life. Of the next four each vector
  // keeps its shortest: the other tests run beside this one, and a wait for a processor is not the filter's.
  for (const e of events) time(e);
  const passes = [1, 2, 3, 4].map(() => events.map(time));
  const runs = passes[0] as { ms: number; reason: string }[];
  const times = events
    .map((_, k) => Math.min(...passes.map((p) => (p[k] as { ms: number }).ms)))
    .sort((a, b) => a - b);
  const at = (share: number): number => times[Math.ceil(share * times.length) - 1] as number;
  console.log(
    `aifilter_ac_013: ${times.length} vectors, median ${at(0.5).toFixed(2)} ms, 99 of 100 under ${at(0.99).toFixed(2)} ms, the slowest ${at(1).toFixed(1)} ms`,
  );
  expect(runs.filter((r) => r.reason === "refused by the checker")).toHaveLength(0);
  // A filter that fails at once is no fast one.
  expect(runs.filter((r) => r.reason === "sent").length).toBeGreaterThan(0.99 * runs.length);
  expect(at(0.99)).toBeLessThanOrEqual(P99_MS);
});

test("aifilter_ac_013 (time): the slowest hostile case takes at most 500 ms", () => {
  const fill = (unit: string, n: number): string =>
    unit.repeat(Math.ceil(n / unit.length)).slice(0, n);
  const cases: [string, AiEvent][] = [];
  for (const [name, unit] of Object.entries(slowUnits())) {
    cases.push(
      [`${name}, a line`, shell(fill(unit, 4096))],
      [`${name}, a line in quotes`, shell(`"${fill(unit, 4095)}`)],
      [`${name}, a path`, launch("", { image_file_name: `C:\\${fill(unit, 4093)}` })],
      // Beyond what is read: refused, and at once.
      [`${name}, a line of 32,767`, shell(fill(unit, 32_767))],
      [`${name}, a path of 32,767`, launch("", { image_file_name: fill(unit, 32_767) })],
    );
  }
  const own = { computer: "aaa.ttt.local", user_name: "eee", user_domain: "ooo" };
  for (const [name, line] of Object.entries(slowShapes()))
    cases.push(
      [`${name}, a line`, launch(line, own)],
      [`${name}, a path`, launch("", { ...own, image_file_name: `C:\\${line}`.slice(0, 4096) })],
      [
        `${name}, four fields`,
        launch(line, {
          ...own,
          image_file_name: `C:\\${line.slice(0, 4090)}`,
          process_name: line.slice(5),
          parent_image: `C:\\${line.slice(9)}`,
        }),
      ],
    );
  time(shell("cmd /c dir"));
  const slow: string[] = [];
  let worst = { name: "", ms: 0 };
  let sentCount = 0;
  for (const [name, event] of cases) {
    let { ms, reason } = time(event);
    // The runner is shared: what is over the bound is timed again, and only what stays over is slow.
    for (let k = 0; k < 2 && ms > WORST_MS; k += 1) ms = Math.min(ms, time(event).ms);
    if (ms > worst.ms) worst = { name, ms };
    if (ms > WORST_MS) slow.push(`${name}: ${ms.toFixed(0)} ms`);
    if (reason === "sent") sentCount += 1;
    else if (reason !== "too_long") slow.push(`${name}: ${reason}`);
  }
  console.log(
    `aifilter_ac_013: ${cases.length} slow cases, ${sentCount} sent, the slowest ${worst.ms.toFixed(0)} ms (${worst.name})`,
  );
  expect(slow).toEqual([]);
  expect(sentCount).toBeGreaterThan(50);
});
