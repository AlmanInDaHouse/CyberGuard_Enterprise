# Handoff — Session 100

Session 100, 2026-11-30, landed SPEC-024's Amendment 2026-11-30 (the renewal's writes of the
identity), its storage code, and SPEC-025's agent half, the renewal on the endpoint (roadmap step
4's last part, F4), under the elevated gate, with the threat model's R5 closed and its
certificates' line. F4 is built. No tag was pushed; the release freeze stays.

## Start and resulting state

- Start: `main` = `origin/main` = `d277278` (Session 99's close), clean, no stash; the only branch
  `main`; no open PR. Counts: 22 ADRs / 25 SPECs, 52 open debts, no Known CI debt. The tip's CI:
  `markdown-lint (push) -> success`. The repo agreed with Session 99's handoff.
- Claude Code's terminal was unelevated (`whoami /groups` from PowerShell: medium mandatory level,
  `S-1-16-8192`).
- Landed on `main`, one commit per push, CI green on each (`event=push`):
  - `20dd174`, SPEC-024's Amendment 2026-11-30, straight to `main` after its text review;
  - PR #173 by fast-forward: `1443171`, the identity's next set (the amendment's storage);
  - PR #174 by fast-forward: `d027811`, the agent's renewal (SPEC-025's agent half);
  - this close's commit.
- Branches: `main` alone. PRs #173 and #174 closed (merged by fast-forward), their branches deleted,
  local and on origin. The reviewers' worktrees were removed after their junctions were checked;
  five directories of earlier sessions remain under `.claude/worktrees/`, as Session 99 counted.
- Catalogs: 22 ADRs / 25 SPECs; SPEC-024's catalog names its Amendment 2026-11-30, and SPEC-025's
  edge to SPEC-024 names it.

## What landed

- **SPEC-024's Amendment 2026-11-30** (`20dd174`): a renewal's *next set* in `identity\`
  (`key.dat.next`, `cert.pem.next`, `identity.json.next`), written before any request under it,
  each created new with its final SYSTEM-only security and flushed, `identity.json.next` last; a
  write that fails undone; the promotion by renames onto the current set after a `2xx`,
  `identity.json` last, a failed rename stopping it; the withdrawal on a certificate alert,
  `identity.json.next` first, a failed deletion stopping it; a start's reading of every state these
  leave (the current set, both pairs, the assembled set), deleting a stopped write unless a console
  runs without the instance lock; the custody check of the next files (code 5); the purge removing
  them first; the console alike beside its configured paths. Manuel approved its content before the
  text (below).
- **The identity's next set** (`1443171`, PR #173): `agent/cg-agent/src/identity/sets.rs`
  (`IdentitySets`: `write_next`, `promote`, `withdraw`, `read`), `custody::replace_checked` and
  `custody::delete_checked`, `names.rs`'s `NEXT_FILES` and `IDENTITY_SETS`, the purge's six names in
  order, the identity step's check of the next files, the console's `ensure_identity_with` (a
  console without the lock deletes nothing), `install.md`'s list of what the purge removes.
- **The agent's renewal** (`d027811`, PR #174): `renewal.rs` (the decision with the time injected,
  the request signed by both keys, the answer's checks); `delivery.rs` (`Pair`, `Pairs`: the
  decision at the start and before each POST with none in flight, not while a swap is incomplete;
  the next set presented through a sender of its own; promotion on a `2xx`; the withdrawal and the
  older pair on a certificate alert; a close without response retried under the new pair; a
  refusal's warn line naming its reason); `tls.rs` (a certificate alert told from a close without
  response, the response's body up to 64 KiB by `Content-Length`); `x509.rs` (the issuer's name and
  `notAfter`); `lib.rs` (the older pair a start keeps). Runbooks: `install.md`, `agent-identity.md`
  and `backup-and-restore.md` say the agent renews. The threat model: R5 (`:320`) closed, the
  certificates' line (`:311`) updated (below).

## Decisions

### Manuel's

- 2026-11-30, the session's work order (his prompt): the start protocol, then the SPEC-024
  amendment for the agent's renewal before its code, what touches his list presented first.
- 2026-11-30, the amendment's content, before its text, choosing the recommended options of the
  question put to him: the next set in `identity\` under SYSTEM's custody, the start's reading, the
  promotion by rename and the purge's removal of the next names ("Sí, redacta así (Recomendado)");
  no threat-model line for the second key at rest ("Sin línea nueva (Recomendado)").
- 2026-11-30, R5's text at `d027811`: "ok al texto de R5".
- 2026-11-30, the elevated gate, run by him ("gate ejecutado").

### Anticipated (Claude Code)

- **The next set inside `identity\`, fixed names with `.next`.** Discarded: a sibling directory in
  the data root, which every reading of the data root (setup, adoption, custody verb) would have had
  to learn; a sub-directory, more directories to create with their DACL for the same reading.
- **`identity.json.next` as the next set's commit point, written last and renamed last;
  withdrawals delete it first.** So that the start's reading (each name's next file, else its
  current one) is a matching pair after any step. Discarded: alternating slots, which would leave
  the configured paths not naming the live pair.
- **The console renews with the same steps**, beside its configured paths (SPEC-025 "in each
  layout"; every integration test runs the console). Discarded: a console that does not renew.
- **No renewal while a swap is incomplete** (an older pair kept, or a next set on disk): a new
  write would delete a next set the server may already hold as the agent's. Its cost: a swap stuck
  until a restart renews nothing (debt #180).
- **Two PRs, stacked**: the storage (#173), dormant until the renewal (#174) calls it, so that each
  was reviewed against its own contract.
- **A test server of its own** (`tests/renew_server/`), which keeps the agent's row as ingest does,
  rather than the path-blind TLS mock of `tests/common`.
- **R5's closing merged with its current text**: the closing's "until F3 lands only the database's
  owner role revokes", false since F3, replaced by the Amendment 2026-11-30 (SPEC-026)'s statements
  of who revokes; and its "What remains" given back the stolen key's sentence, which now renews
  itself until revoked (Manuel's OK, above).

### Reactive corrections

- **The amendment's review**, round 1: a failed deletion of `identity.json.next` followed by the
  others' left a state the text called impossible, code 5 forever: the withdrawal now stops at its
  first failure; a torn `identity.json.next` is a stopped write; item 3's "neither checked nor read"
  scoped; the console's older pair defined. Round 2: "item 4's repair" pointed at the wrong item;
  "one writer" did not hold for a console without the lock. Round 3 clean.
- **PR A's review**: tests added for the custody of each next file, a failed deletion after the
  first, a certificate for another key, another agent's current set, and the console's deletion
  only with the lock.
- **PR B's review**, round 1: a request that could not be built ended the process (§9 says never);
  `x509::time_of` sliced a non-ASCII time and panicked on a crafted answer (probed red against the
  pre-fix code: `panicked at agent\cg-agent\src\x509.rs:224:34`); a failed re-read at the start lost
  the swap's state. Round 2: a 2xx without `Content-Length` closed without `close_notify` was
  retried; an unreadable certificate end disabled renewal silently; tests for a renewal's 403 with
  its reason and for exit 7 with one pair. Round 3: R5 had lost the stolen key's sentence.
- **The deploy test** read `names.rs`'s list on one line: `IDENTITY_DIRECTORY_FILES`, which rustfmt
  wrapped, became `IDENTITY_SETS`.
- **Discipline slips**: twice a file of `agent/` was edited while `cargo test --all` ran in the
  background. The first run, still compiling, was stopped and run again on the final tree; the
  second had finished compiling, so its result stands for its tree, and the suite ran again on the
  final one. A one-line `node -e` edit of the threat model refused itself, its text appearing twice
  (the closing at `:707` and `:320`), and was redone as a script on `:320` alone; once, a backquoted `:320` in a
  double-quoted shell command was run as a command and dropped from the text, which this edit
  restored.

## The review (CLAUDE.md compensating control 5)

Reviewers on Sonnet, with the fixed prompts, the code's in isolated worktrees.

- **SPEC-024's Amendment 2026-11-30**: Claude Code's pass (the orders of items 2, 3, 4, 7 agree
  with each other and with the catalog; the quoted sentences exist, `:171`, `:199`, `:286`, `:955`,
  `:3196`, code 29); three fresh rounds, the third with list A empty.
- **PR A** (`20dd174..1443171`):

| Criterion | Test | Verdict |
|---|---|---|
| item 1, the names | `renew_ac_104_identity_sets.rs` (`..._the_next_names_are_the_current_ones_with_next`); `install_ac_017_names.rs` | covered |
| item 2, order, security, undo, leftovers | `..._written_in_order_with_its_final_security`, `..._a_write_that_fails_is_undone`, `..._a_leftover_next_file_is_deleted_first` | covered |
| item 3, renames, stop, resume | `..._the_promotion_renames_in_order`, `..._a_rename_that_fails_stops_the_promotion`, `..._interrupted_at_each_rename_...` | covered |
| item 4, withdrawal order and stop | `..._deletes_identity_json_next_first`, `..._first_deletion_fails_...`, `..._a_later_deletion_that_fails_...` | covered |
| item 5, custody of each next file | `..._a_next_file_of_another_security_is_code_5` | covered |
| item 5, the readings | `..._write_interrupted_at_each_step_...`, `..._cut_short_...`, `..._certificate_for_another_key_...`, `..._another_agent_is_no_older_pair` | covered |
| item 6, a console without the lock | `..._the_console_start_deletes_a_stopped_write_only_when_it_may` | covered |
| item 7, the purge | `install_ac_012_purge.rs` (`full()`, `full_order()`) | covered |
| item 8, the console | `..._the_console_renews_beside_its_configured_paths`, `..._the_console_reads_each_interrupted_step` | covered |

  Red first: renew_ac_104 18 failed, each on `not yet implemented`; the purge's order and
  interruption tests 2 failed on the next names left.

- **PR B** (`1443171..d027811`):

| Criterion | Test | Verdict |
|---|---|---|
| renew_ac_101, 45 and 46 days, the hour | `renew_ac_101_105_renewal.rs` (`..._the_decision_with_the_time_injected`) | covered (on `Schedule`; the loop reads the wall clock) |
| renew_ac_101, the certificate's `notAfter`, not `identity.json`'s | `..._the_decision_reads_the_certificate` | covered |
| renew_ac_102, both signatures | `..._both_keys_sign_the_same_canonical_bytes` | covered |
| renew_ac_102, the heartbeat target, the current pair | `..._under_the_current_pair`, `..._goes_to_heartbeat_url` | covered |
| renew_ac_103, the swap, no resumed session, old pair gone | `..._the_swap` | covered |
| renew_ac_103, a 503 keeps both | `..._a_503_under_the_new_pair_leaves_both` | covered |
| renew_ac_103, four answers discarded | `..._an_answer_that_fails_the_checks_is_discarded` | covered |
| renew_ac_103, a certificate alert | `..._a_certificate_alert_returns_to_the_old_pair` | covered |
| renew_ac_103, a close after the promotion | `..._a_close_after_the_promotion_is_retried_under_the_new_pair` | covered |
| renew_ac_104, a start with both pairs | `..._presents_the_newer`, `..._goes_back_on_an_alert` | covered (each step's state: PR A) |
| renew_ac_105, 403s name their reason, no exit | `..._a_revoked_or_superseded_agent_warns_and_runs`, `..._a_revoked_agent_s_renewal_names_the_reason` | covered |
| renew_ac_105, 409/429 once in the hour | `..._a_refused_renewal_waits_an_hour` | weak (the hour itself on `Schedule`) |
| renew_ac_105, a renewal closed after storing | `..._closed_after_storing_leaves_the_old_pair` | weak (its replacement an hour later not run) |
| §9, one pair, a certificate alert: exit 7 | `..._a_refused_certificate_with_one_pair_is_exit_7` | covered |

  Red first: 11 of the e2e tests failed on the renewal missing (and the revoked line without its
  reason), the two unit tests of code already written passing. The reviewer, three rounds; the
  fixes above.

## Gates and CI

- Rust, on `1443171`'s tree: `cargo fmt --all -- --check` 0, clippy 0, `cargo test --all` "passed
  667 failed 0 ignored 11" (before PR A's review tests; their file then 22 passed), the version
  matrix "agent version matrix: all steps passed". On `d027811`'s code (`8fff15d`, whose tree differs
  from `d027811`'s by one Markdown line of the threat model): fmt 0, clippy 0, `cargo test --all`
  "passed 690 failed 0 ignored 11", the matrix all steps passed.
- The bundle and runbooks bullet: "licences admitted: 438 packages", deploy tests 64, 60 pass, 0
  fail, 4 skipped, on both trees; `upgrade.test.mjs`, which reads the threat model, 7, 6 pass, 0 fail.
- markdownlint `0` on every Markdown file touched.
- **The elevated gate** (`C:\tmp\s100-gate1.ps1`, Manuel, 2026-11-30), at `d0278115d38419e5f7ed4be2fcf333178d01d55f`,
  tree `2201857eb95b2790398c5c5a8990607c6cc9931a`, status clean, high mandatory level
  `S-1-16-12288`: the release build "Finished `release` profile" exit 0, `cg-agent.exe` written
  17:51:44; `--ignored` exit 0 (auth_ac_012, capture_ac_006, the four classify_token tests,
  net_ac_008, net_ac_009, process_ac_004, process_ac_007, process_ac_009 passed); vitest "Test Files
  102 passed (102)" / "Tests 574 passed | 2 skipped (576)", the two skips those of Session 98's gate
  (`servercert-ac-renewal`, `deploy-ac-014-server-names`), exit 0; `spec_005_marquee_complete`
  35.255 s pass; `detect_ac_001 captured image_file_name — probe:
  C:\Users\manul\AppData\Local\Temp\cg-detect-probe-1zo0Zy\winword.exe; child:
  C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`; `detect_ac_001 drained 164 rows in 1
  cycles`; `detect_marquee_elapsed_seconds` 40.79; net_ac_010 25.305 s, auth_ac_013 25.284 s; no
  `cg-agent` process and no `CGAgent` session left.
- CI, each push, the REST fallback:

```text
SHA 20dd174 (push, main)
  markdown-lint -> success
Verdict: ALL GREEN
SHA 1443171 (PR #173)
  ts-ci, markdown-lint, deploy-ci, rust-ci, package-ci -> success
Verdict: ALL GREEN
SHA d027811 (PR #174)
  markdown-lint, ts-ci, deploy-ci, rust-ci, package-ci -> success
Verdict: ALL GREEN
SHA 1443171 (push, main)
  ts-ci, markdown-lint, package-ci, rust-ci -> success
Verdict: ALL GREEN
SHA d027811 (push, main)
  markdown-lint, ts-ci, rust-ci, package-ci -> success
Verdict: ALL GREEN
```

  package-ci's job "The setup on the host" ran past the 10-minute mark of *CI monitoring* on
  each of its runs, as on its six runs before (32 to 57 minutes, each green); it was waited for.
  The poll of `d027811`'s push run was stopped once by the host's memory pressure and resumed
  as a monitor.

## Test baselines

- Rust, unelevated: 690 passed, 11 ignored (649 at Session 99's close).
- `services/ingest`: unchanged, 576 tests, 102 files.
- `services/api` and `dashboard`: unchanged (707 and 668).

## Debts

- Closed: **#88**, by `d027811` (the agent renews; R5 closed); **#119**, by `d027811`, its agent
  half (the agent reads its certificate's end, not `identity.json`'s, and keeps an older pair as
  SPEC-025 amends SPEC-002 and SPEC-003 by scope), its server half closed in Session 91.
- Opened: **#180**, a swap stuck while the agent runs (a promotion's rename that keeps failing, or a
  new pair the server keeps refusing with `403 agent_superseded`) renews nothing until a restart,
  and the certificate can run to its end (exit 7); and a chunked answer to a renewal is discarded,
  ingest answering with `Content-Length`. Destination: the isolated machines (roadmap step 7), or
  the pre-release sweep.
- Open at close: **51**.

## Waiting on Manuel

- Unchanged since Session 87's close: the Authenticode decision and its purchase; #130's legal
  readings; the commercial licence and terms; `SECURITY.md`'s contact; the isolated machines (M3);
  a penetration test; #99, #124 and #125.

## How Session 101 resumes

1. Run the start protocol: `main` is this close's commit, the branch `main` alone, no PR; 51 open
   debts; 22 ADRs / 25 SPECs; whether the terminal is elevated (`whoami /groups` from PowerShell).
2. **SPEC-026's runbooks branch**, before the release (its *Out of scope*): the users' creation from
   the dashboard in `install.md`, the audit view in `forensic-verification.md`, the personal data of
   `data-protection.md` beyond what Session 99 corrected; and the tokens' page beside `issue-token`
   in `install.md`. The renewal's runbook lines landed with `d027811`.
3. Then roadmap step 5, the custody verb for the setup's hosts (#166), its contract restated first
   (SPEC-024 Amendment 2026-11-20, point 6), now reading the next set's names in `identity\`.
4. Then roadmap step 6, release preparation, #42's connection reuse among it, now that the agent renews.

- This close's push: CI on its SHA (`event=push`), reported in the turn.
