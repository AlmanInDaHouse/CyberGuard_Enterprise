# services/ai

The AI analyst ([ADR-0024](../../docs/adr/0024-ai-analyst-on-hosted-models.md)). Its image is one, with three commands: the
reader (`dist/reader/index.js`), the sender (`dist/sender/index.js`) and the one-shot `ai-migrate` (`dist/db/migrate.js`).

What leaves for a hosted model is [SPEC-038](../../docs/specs/SPEC-038-ai-filter-and-message.md)'s:

- `src/words/`: the public list, with its sources and its build (`pnpm run words`).
- `src/filter/`: the filter, one event in and one text out, or the reason why there is none.
- `src/closed/`: the checker of that text. It shares the list with the filter and nothing else.
- `src/message/`: the message to a decision model, its headers and the answer that is accepted.
- `questions/`: the question sets, one file for each. The code reads the folder from beside `src/` or `dist/`, so an image that carries `dist/` carries it too.

The triage, a reader and a sender, is [SPEC-039](../../docs/specs/SPEC-039-ai-triage.md)'s. `src/link/` holds what the two say to each other.

`src/db/` is the schema `ai`: its migrations, and `migrate.ts`, the one-shot `ai-migrate`, which runs them as
`cg_ai_owner`, writes the operator's periods and the date of a removed key, and deletes what is past its end.
`delete_expired()` is the one place that deletes, and the database itself writes when a row ends
(`migrations/0002_retention.ts`).

`src/evaluation/` says whether this version's AI has passed its evaluation. Its record is `evaluation.json`, beside this
file, and there is none until one passes. It names the question set, and one digest of the filter, the checker, the
list, the message and `rating.ts`. With no record, or with one of another set or digest, the sender ends at its start
and the reader reads no event and asks nothing (SPEC-039 §Operational §13).

`src/sender/` is the sender, `ai-out` in the bundle. It has a way out and sees no event. `index.js` is its program, on
port 8080, with `GET /config` and `POST /rate` for the reader and `GET /health` for the container. `config.ts` holds
the operator's variables and their refusals.

`src/reader/` is the reader, `ai` in the bundle. It sees the events and has no way out. `index.js` is its program:
`program.ts` puts together these works, each in a loop of its own (`loops.ts`), over one pool and one line to the
sender. They meet in the tables of the schema `ai`.

- **It finds and marks.** `switches.ts` says for which orgs the function is on and from where each is read.
  `events.ts` reads the next events from ClickHouse, and `marks.ts` writes a batch in one transaction with the
  cursor: the marks, the new texts and their maps. `waiting.ts` ends the texts that nobody will ask.
- **It asks and rates.** `asking.ts` sends the newest text that waits, at most 8 at once, by `line.ts`, the one way
  to the sender. `pace.ts` holds the waits when something fails, and `rating.ts` makes a rating of the answers.
- **Beside them:** the day's check (`daily.ts`, with the 12 invented events of `daily-1.json`, already filtered),
  the copies (`copies.ts`), the spending (`spending.ts`), the notices that ingest sends by email (`notices.ts`) and
  the state that the page shows (`state.ts`).

At its start it checks its rights in both stores (`rights.ts`) and ends with one line that names the one it lacks.
`GET /health` answers on 127.0.0.1:8082 for the container's check: 503 when a loop has begun no turn in 5 minutes, and
200 while a store or the vendor is away.

`evaluate/` is the tool that runs the triage's evaluation, by a person and with a key of ours
([its README](evaluate/README.md)). No image carries it.

The tests' vendor is `test/helpers/vendor.ts`, an HTTPS server on the loopback that fails when it is told to, and
`test/helpers/sender.ts` starts a sender against it. No test calls a real one. `test/stores/program-kit.ts` puts the
whole reader together with both. `pnpm exec tsx test/stores/measure-reader.ts` measures how many events a second the
reader marks (SPEC-039 N2).

`ts-ci`'s `ai` job runs the tests of `test/`. A test prints its case's name and never its line. Those in
`test/stores/` start PostgreSQL and ClickHouse in containers with the bundle's own initialisation
(`pnpm exec vitest run --project stores`); the others need no container (`--project alone`).
`reader-stores-stopped.test.ts` starts a second pair, which it stops and starts again.
