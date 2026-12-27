# services/ai

The AI analyst ([ADR-0024](../../docs/adr/0024-ai-analyst-on-hosted-models.md)). It is being built and is in no image yet.

What leaves for a hosted model is [SPEC-038](../../docs/specs/SPEC-038-ai-filter-and-message.md)'s:

- `src/words/`: the public list, with its sources and its build (`pnpm run words`).
- `src/filter/`: the filter, one event in and one text out, or the reason why there is none.
- `src/closed/`: the checker of that text. It shares the list with the filter and nothing else.
- `src/message/`: the message to a decision model, its headers and the answer that is accepted.
- `questions/`: the question sets, one file for each. The code reads the folder from beside `src/` or `dist/`, so an image that carries `dist/` carries it too.

The triage, a reader and a sender, is [SPEC-039](../../docs/specs/SPEC-039-ai-triage.md)'s. `src/link/` holds what the two say to each other.

`ts-ci`'s `ai` job runs the tests of `test/`. A test prints its case's name and never its line.
