import { randomUUID } from "node:crypto";
import { readEvent } from "../../src/filter/index.js";
import { readOrg } from "../../src/reader/read-org.js";
import type { OrgOn } from "../../src/reader/switches.js";
import { vectors } from "../filter/support.js";
import { startStores } from "./helpers/backends.js";
import {
  type EventRow,
  FN,
  HOUR,
  Kit,
  connectionRow,
  logonRow,
  newOrg,
  processRow,
} from "./reader-kit.js";

// How many events a second the reader reads, filters and marks (SPEC-039 N2): one org with 50
// computers, the real filter, and no end of a process, which costs next to nothing. The lines are
// SPEC-021's vectors, one event in `NEW` with a file of its own, so a new act. Run with
// `pnpm exec tsx test/stores/measure-reader.ts [events]`. It prints counts and times alone.

const EVENTS = Number(process.argv[2] ?? 30_000);
const NEW = 20;

const { stores, stop } = await startStores();
try {
  const kit = await Kit.start(stores);
  const org = newOrg();
  await kit.switch(org, kit.clock - HOUR);
  const agents = Array.from({ length: 50 }, () => randomUUID());
  const lines = vectors().map((v) => v.line);
  const first = kit.clock - 50 * 60 * 1000;
  const rows = Array.from({ length: EVENTS }, (_, i): EventRow => {
    const e = {
      org,
      agent: agents[(i * 7) % agents.length] as string,
      arrived: first + Math.floor((i * 40 * 60 * 1000) / EVENTS),
    };
    if (i % 10 === 0) return logonRow({ ...e, user: `user-${i % 300}` });
    if (i % 10 < 3) return connectionRow({ ...e, pid: i % 5000, uid: "u", port: 1 + (i % 900) });
    const line = lines[i % lines.length] as string;
    return processRow({
      ...e,
      pid: i % 5000,
      uid: "u",
      parentPid: (i * 3) % 5000,
      line: i % NEW === 7 ? `${line} ${randomUUID()}.txt` : line,
    });
  });
  for (let i = 0; i < rows.length; i += 5000) await kit.store(rows.slice(i, i + 5000));

  let filtering = 0;
  const deps = {
    ...kit.deps,
    readEvent: (...args: Parameters<typeof readEvent>) => {
      const from = performance.now();
      const read = readEvent(...args);
      filtering += performance.now() - from;
      return read;
    },
  };
  let next: OrgOn | null = await kit.on(org);
  const batches: number[] = [];
  let [events, texts] = [0, 0];
  const notSent: Record<string, number> = {};
  const from = performance.now();
  while (next !== null) {
    const batch = performance.now();
    const read: Awaited<ReturnType<typeof readOrg>> = await readOrg(deps, next, FN);
    batches.push(performance.now() - batch);
    events += read.events;
    texts += read.texts;
    for (const [why, n] of Object.entries(read.notRated)) notSent[why] = (notSent[why] ?? 0) + n;
    next = read.next;
  }
  const seconds = (performance.now() - from) / 1000;
  batches.sort((a, b) => a - b);
  console.log(
    `${events} events, ${texts} new texts, not sent ${JSON.stringify(notSent)}, in ${seconds.toFixed(1)} s: ${Math.round(events / seconds)} events a second; the filter took ${(filtering / 1000).toFixed(1)} s; a batch took ${Math.round(batches[batches.length >> 1] ?? 0)} ms, the longest ${Math.round(batches.at(-1) ?? 0)}`,
  );
  await kit.stop();
} finally {
  await stop();
}
