# The verdict tool's fixtures

Recorded API responses for the tests of [SPEC-027](../../../../docs/specs/SPEC-027-ci-evidence-verdict.md) (§Test scenarios). [`fake-github.mjs`](../fake-github.mjs) answers the tool's requests from them, so no test calls the network. [`record-fixtures.mjs`](../record-fixtures.mjs) records them again, by hand, never in CI.

## The candidates

| File | Candidate | Its runs |
|---|---|---|
| `pr-177.json` | Pull request #177, head `3d727f2` | Its five `pull_request` runs, and the four `push` runs of the same head once it landed |
| `pr-179.json` | Pull request #179, head `954c11e` | The same: five `pull_request` runs, four `push` runs |
| `pr-180.json` | Pull request #180, head `1c3d7e4`, the probe P0 | Four `pull_request` runs; its `package-ci` names its jobs by a matrix key |
| `push-3d727f2.json` | The push of `3d727f2` to `main`, before `b0eaff9` | Four `push` runs and the five of pull request #177. One job reads `in_progress` with a conclusion and an end |
| `push-954c11e.json` | The push of `954c11e` to `main`, before `f834a06` | Four `push` runs and the five of pull request #179 |
| `blobs.json` | The workflow files at those heads, by blob ID | — |
| `events.json` | The `PushEvent`s of the repository's events, pages 1 to 3 | It lists no push of `3d727f2` or `954c11e` |

## What each file holds

Each candidate's file holds the responses the tool reads, trimmed to the fields it reads: the pull request and its files, or the compare of the push; the commits; the listing of `.github/workflows/`; every run of the head, each attempt's jobs; and each job's log, trimmed to its checkout's fetch lines. No token is in any file.

Two fields are set to the state at the time of the runs, not as the API reads them today:

- **`mainTip`**, which answers `git/ref/heads/main`: for a pull request, `main`'s tip when its runs were created, the first parent of the merge commit its logs name; for a push, the pushed commit.
- **`pull_requests`** of a pull request's own runs: the entry the API lists while the pull request is open. Read after it closed, the API lists none.

A test changes a fixture in its own code to build each state, so the change is visible where the state is asserted.
