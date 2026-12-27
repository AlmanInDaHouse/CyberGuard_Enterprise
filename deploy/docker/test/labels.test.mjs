// Debt #132: the revision and documentation labels of the five images, as their Dockerfiles
// write them. A build that names no revision, a local one, is labelled `unknown` and its
// documentation points at main's runbooks, not at `tree/unknown`; a build that names one, the
// release's and deploy-ci's, carries it in both, as before. images.test.mjs reads the labels of
// the images deploy-ci builds; this file reads the Dockerfiles, so it runs without images.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";

const REPO = fileURLToPath(new URL("../../../", import.meta.url));
const SOURCE = "https://github.com/AlmanInDaHouse/CyberGuard_Enterprise";
const DOCKERFILES = [
  "services/ingest/Dockerfile",
  "services/api/Dockerfile",
  "services/ai/Dockerfile",
  "dashboard/Dockerfile",
  "deploy/docker/proxy/Dockerfile",
];

/** The lines of the Dockerfile's last stage, the image's: from its last FROM to the end. */
function runtimeStage(path) {
  const lines = readFileSync(join(REPO, path), "utf8").split(/\r?\n/);
  const from = lines.findLastIndex((l) => /^FROM\s/i.test(l));
  assert.ok(from >= 0, `no FROM in ${path}`);
  return lines.slice(from);
}

for (const path of DOCKERFILES) {
  describe(path, () => {
    const stage = runtimeStage(path);
    const text = stage.join("\n");

    test("declares CG_REVISION with no default", () => {
      const args = stage.filter((l) => /^ARG\s+CG_REVISION\b/.test(l));
      assert.deepEqual(args, ["ARG CG_REVISION"]);
    });

    test("labels the revision unknown when none is named", () => {
      assert.ok(text.includes('org.opencontainers.image.revision="${CG_REVISION:-unknown}"'));
    });

    test("points its documentation at main's runbooks when no revision is named", () => {
      assert.ok(
        text.includes(
          `org.opencontainers.image.documentation="${SOURCE}/tree/\${CG_REVISION:-main}/docs/operations"`,
        ),
      );
      assert.ok(!text.includes("tree/unknown"));
    });
  });
}

describe("the published builds name the commit", () => {
  test("the release's image build passes CG_REVISION", () => {
    const script = readFileSync(join(REPO, ".github", "scripts", "release-images.mjs"), "utf8");
    assert.match(script, /`CG_REVISION=\$\{revision\}`/);
  });

  test("deploy-ci's image build passes CG_REVISION", () => {
    const workflow = readFileSync(join(REPO, ".github", "workflows", "deploy-ci.yml"), "utf8");
    assert.match(workflow, /--build-arg CG_REVISION="\$GITHUB_SHA"/);
  });
});
