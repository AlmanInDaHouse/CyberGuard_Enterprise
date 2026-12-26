# Handoff — Session 126

Session 126, 2026-12-26. The lab read the response, the goodbyes and the two ETW sessions on a real
machine, and found that an isolation does not cut WSL with mirrored networking; that is closed by
turning WSL off, whose contract landed and whose code is on a branch. The AI analyst has its ADR and
the two SPECs of its triage, accepted: its code is next.

## State

- **`main` = `origin/main`** at this close's commit. Anchors: `44e9739` ADR-0024, the AI analyst on
  hosted models; `0cb1871` the lab's scripts E15, E16 and E17 (#271); `a3f7e48` the lab's results;
  `0405297` the runbook's two notices (#272); `e10a9d6` the contract that turns WSL off (ADR-0023, the
  threat model, SPEC-037, SPEC-024); `0045f36` SPEC-038 and SPEC-039 with their corrections of ADR-0024
  and ADR-0022. Catalogs: 24 ADRs / 39 SPECs (handoff-125 said 36: the catalog held 37).
- **Open branch: `feat/s126-wsl-off`**, worktree `C:/Users/manul/cg-s125-batch`, no pull request yet. The
  dashboard, the runbooks and the agent are in it; the setup's step and the fresh review were running at
  this close. **Session 126's own window finishes it** and writes where it is in
  `C:\tmp\s126-wsl\ESTADO.md`: read that file, and do not touch the branch while it says "running".
- **The CI line's worktree** `cg-ci-land`, as before. **`cg-lab`**, the lab's server in WSL on H1, is
  stopped and kept for the reading of point 2 below.

## Decisions

- **Manuel's:**
  - the AI is off until two keys are turned; Clef through an API under the client's own account ("Del
    cliente, y le ayudamos"); no ceiling of spending, notices alone ("Sin tope, solo avisos", against the
    recommendation); a component of its own; mail after the triage;
  - ADR-0024 ("A la segunda respuesta, digo que sí"), unknown domains described and not named, the AI may
    raise alerts once past a higher bar, two processes;
  - WSL is closed before the AI ("Primera respuesta, yo digo que sí"), by turning it off ("Apagarlo
    (Recomendado)"), and its contract ("Si"), with what a user and an investigation lose;
  - the triage: what was kept when a client removes its key goes "dentro de un tiempo y con aviso", 30 days
    and two emails being our figures; three sentences of ADR-0024 corrected ("si a las 3"); the first bar's
    figures ("me sirve ya lo escalaremos en un futuro"); the eighth name in `.env` ("si"); ingest runs the
    function that deletes, and the threat model's third amendment ("Sigo tu recomendación").
- **Anticipated (Claude Code):** the AI's evaluation blocks turning the AI on, and not a release of the
  product (discarded: refusing the tag, which would hold a pilot's fix), SPEC-039 §Operational §13; another
  model than the evaluated one is said and not refused, its Decision record 16.
- **Reactive:**
  - WSL off by Windows' policy `AllowWSL` (discarded: two rules in the Hyper-V firewall, which leave an open
    connection alive and drew seven blocking items; read on PE and in the probe #273), SPEC-037's Amendment
    2026-12-26;
  - three faults of the lab's scripts that the run showed (#271): a token cut by the paste, a failed setup
    that ended with 0, a last line that did not count.

## Reviews

- ADR-0024 and its amendments: two rounds. #271: two rounds before the run, own pass on what it changed.
- The lab's texts and #272: one round, five corrections. The WSL contract: two rounds, three list-A items,
  all fixed; what the probe read was added after them, own pass.
- SPEC-038 and SPEC-039: two rounds, 12 and 5 list-A items, all fixed or answered by Manuel; the answers and
  the corrections came after the second, own pass.

## Gates

- **Elevated:** none in this session. `feat/s126-wsl-off` needs one: it touches `response/`.
- **Local:** `harness/lab`, 105 passed, 0 failed over the four suites #271 changed last.
- **CI ledger** `C:\tmp\s126-ci-ledger.md`: every landing `ALL GREEN` on its pull request, where it had one,
  and on `main`, the last `0045f36`. Probe #273 closed without landing. This close's own verdict is read
  after its push, in the ledger.
- **The lab's evidence:** `C:\tmp\s126-lab\` (`NOTES.md`, `evidence\`, `probe-273-lines.txt`), outside the
  repository.

## Debts

Closed: **#207** (E16 read the six shutdowns). Noted where it is closed: **#61** (E17 read Windows' own
counter: no event lost). Opened: **#211** (mirrored WSL is not cut until the branch lands), **#212** (the
server hears of an undone isolation up to a minute late), **#213** (the start of an isolated Windows was not
read), **#214** (the lid and Modern Standby were not read) and, in *Post-pilot*, **#215** (exit 24 names no
input). **Open: 31**, with 7 in *Post-pilot*.

## How Session 127 resumes

1. **The AI's triage, by SPEC-039's *Implementation*,** pull requests 1 to 8 in that order, each with a
   reviewer with a fresh context. 1 (SPEC-038's code), 2 (the sender) and 3 (the accounts and the schema) can
   be written at the same time, in worktrees of their own; they land one by one. The filter's prototype,
   its lists and its attacks are in `C:\tmp\s126-ai\filter\`; `private\` holds a real computer's names and
   is never printed nor copied. The vendor of the tests is a fake: no account is needed before the evaluation.
2. **`feat/s126-wsl-off`,** when its state file says it is ready: its pull request, a probe that shows
   response_ac_018 fail without the change (`C:\tmp\s126-wsl\stub.patch`), Manuel's elevated gate, the
   landing (#211 closes), and then ten minutes on PE with a mirrored distribution, ordered from `cg-lab`,
   which is deleted after it.
3. **Before the evaluation:** a new gathering of the list on a clean Windows, a new attack on the filter's
   last version, and accounts of ours at the vendors, which are Manuel's to open.
4. **Before a customer's release:** a rule of roadmap §B3, or an AI that passed, must read the command lines;
   #209 goes first.
5. **Waits on others:** TypeSafe's answer to the letter Manuel sent on 2026-12-26. Jev stays refused until
   it comes.
