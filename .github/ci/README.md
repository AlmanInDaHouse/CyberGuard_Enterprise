# CI tools

The CI's verdict tool and its tests, [SPEC-027](../../docs/specs/SPEC-027-ci-evidence-verdict.md).

- [`ci-verdict.mjs`](ci-verdict.mjs): the verdict for one candidate, a push to `main` or a pull request. It judges only as `main`'s copy, so it runs as CLAUDE.md's *CI monitoring* gives it: `git show origin/main:.github/ci/ci-verdict.mjs` to a file outside the repository, then `node <that file> push --sha <sha> --before <sha>` or `node <that file> pr --number <n>`, from the repository's root. One file, Node's built-in modules alone.
- [`ci-backtest.mjs`](ci-backtest.mjs): SPEC-027's backtest (Operational item 2, ci_ac_009). It runs this tree's copy of the tool's §3 over the history's pushes to `main` and pull requests, against the API, and compares the workflows it expects with those GitHub ran. Run it before a change to §3's matcher lands, and record its output in the handoff.
- [`isolation-watch.ps1`](isolation-watch.ps1): beside rust-ci's isolation tests, on their disposable runner alone, it gives the runner its network back when it has been without it for longer than any test isolates it, and writes down what it saw (debt #216).
- [`test/ci-verdict.test.mjs`](test/ci-verdict.test.mjs): the acceptance tests, against the recorded fixtures of [`test/fixtures/`](test/fixtures/README.md), and the workflows' hygiene. `ci-tools.yml` runs them; locally, `node --test .github/ci/test/ci-verdict.test.mjs` from the repository's root.
