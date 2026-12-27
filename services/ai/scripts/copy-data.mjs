// The build's last step: tsc writes no JSON, and the list is read from beside the code that reads it.
// Then the digest of the sources that an evaluation is of, for an image that holds none of them
// (SPEC-039 §Operational §13), worked out by the code just built.
import { copyFileSync, mkdirSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
// The invented events of the day's check (SPEC-039 §Operational §8).
mkdirSync(`${root}/dist/reader`, { recursive: true });
copyFileSync(`${root}/src/reader/daily-1.json`, `${root}/dist/reader/daily-1.json`);
mkdirSync(`${root}/dist/words`, { recursive: true });
copyFileSync(`${root}/src/words/words.json`, `${root}/dist/words/words.json`);

const { BUILT_DIGEST, codeDigestOf } = await import("../dist/evaluation/digests.js");
writeFileSync(`${root}/dist/evaluation/${BUILT_DIGEST}`, `${codeDigestOf(`${root}/src`)}\n`);
