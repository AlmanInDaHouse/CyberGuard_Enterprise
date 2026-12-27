import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "vitest";

// SPEC-038 §Requirements N2 and N3, which no criterion of the SPEC names: what the filter and the checker
// weigh once loaded, and that they bring no dependency.

const SRC = fileURLToPath(new URL("../../src/", import.meta.url));

test("aifilter_n2 (memory): the filter and the checker, loaded, add at most 100 MB", () => {
  // In a process of their own, which has loaded nothing but what reads TypeScript.
  const url = (file: string): string =>
    JSON.stringify(new URL(`../../src/${file}`, import.meta.url).href);
  const code = `
    const rss = () => { globalThis.gc(); return process.memoryUsage().rss; };
    const before = rss();
    const { filterEvent } = await import(${url("filter/index.ts")});
    const { whyNotClosed } = await import(${url("closed/index.ts")});
    const r = filterEvent(
      { class_uid: 1007, activity_id: 1, process_command_line: "whoami" },
      { seen: "never", part_of_day: "night" },
    );
    const closed = r.sent && whyNotClosed(r.text) === null;
    console.log(JSON.stringify({ closed, mb: (rss() - before) / 1048576 }));
  `;
  const out = execFileSync(
    process.execPath,
    ["--expose-gc", "--import", "tsx", "--input-type=module", "-e", code],
    { cwd: resolve(SRC, ".."), encoding: "utf8" },
  );
  const { closed, mb } = JSON.parse(out) as { closed: boolean; mb: number };
  console.log(`aifilter_n2: ${mb.toFixed(0)} MB`);
  expect(closed).toBe(true);
  expect(mb).toBeLessThanOrEqual(100);
});

test("aifilter_n3 (no new dependency): the two use the platform's own modules alone", () => {
  const seen = new Set<string>();
  const others: string[] = [];
  const read = (file: string): void => {
    if (seen.has(file)) return;
    seen.add(file);
    for (const m of readFileSync(file, "utf8").matchAll(
      /(?:\bfrom|\bimport|\bimport\s*\()\s*(["'])([^"']+)\1/g,
    )) {
      const x = m[2] as string;
      if (x.startsWith("node:")) continue;
      const to = resolve(dirname(file), x.replace(/\.js$/, ".ts"));
      if (x.startsWith(".") && existsSync(to)) read(to);
      else others.push(`${file.slice(SRC.length)}: ${x}`);
    }
  };
  for (const folder of ["filter", "closed"])
    for (const f of readdirSync(resolve(SRC, folder))) read(resolve(SRC, folder, f));
  expect(others).toEqual([]);
  expect(seen.size).toBeGreaterThan(20);
});
