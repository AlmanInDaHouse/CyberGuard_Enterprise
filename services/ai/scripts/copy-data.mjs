// The build's last step: tsc writes no JSON, and the list is read from beside the code that reads it.
import { copyFileSync, mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
mkdirSync(`${root}/dist/words`, { recursive: true });
copyFileSync(`${root}/src/words/words.json`, `${root}/dist/words/words.json`);
