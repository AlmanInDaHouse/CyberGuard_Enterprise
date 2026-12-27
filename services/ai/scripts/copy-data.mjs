// The build's last step: tsc writes no JSON, and the list is read from beside the code that reads it.
import { copyFileSync, mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
// The invented events of the day's check (SPEC-039 §Operational §8).
mkdirSync(`${root}/dist/reader`, { recursive: true });
copyFileSync(`${root}/src/reader/daily-1.json`, `${root}/dist/reader/daily-1.json`);
mkdirSync(`${root}/dist/words`, { recursive: true });
copyFileSync(`${root}/src/words/words.json`, `${root}/dist/words/words.json`);
