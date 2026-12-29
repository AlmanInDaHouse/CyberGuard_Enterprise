# services/api

CyberGuard human-facing API / BFF — TypeScript + Fastify + Zod. The user-facing
trust boundary (ADR-0014 §3), distinct from the agent-mTLS `services/ingest`.

Realises **SPEC-008 (auth-core)**:

- **Local self-hosted identity** — password (Argon2id) + RFC 6238 TOTP on every
  login. No federated OIDC / external IdP (ADR-0014 §1).
- **Opaque server-side sessions in Redis**, immediately revocable (the product
  invariant, ADR-0014 §2); `HttpOnly` `Secure` `SameSite=Strict` cookies.
- **Server-side RBAC** — three roles `admin` / `analyst` / `viewer` (ADR-0014 §4).
- **Login rate-limiting** (per account + per source IP), **CSRF** tokens on every
  mutation, and an append-only **audit_log**.
- Its **own** migrations under `src/db/migrations/` with its **own** runner
  (own Kysely ledger table + advisory-lock key), against the shared Postgres
  (ADR-0003); Redis for sessions + rate-limit.

The incident/alert read surface and the dashboard are **SPEC-009** (the read-slice).
The event explorer, `GET /v1/events` and `GET /v1/events/timeline`, an org-scoped and
audited search of `cges_events` under hard limits, is **SPEC-032** (`src/explore/`); its
measurement on the sizing volume, explore_ac_013, is `bench/events-sizing.ts`
([bench/README.md](bench/README.md)).
The command lines, `GET /v1/alerts/:id/command-lines`, `GET /v1/incidents/:id/command-lines` and
`GET /v1/events/:id/command-line`, are **SPEC-041** (`src/command-lines/`): an admin or an analyst who
asks reads them, and each reading is an audit row, written before its answer leaves. They come from a
ClickHouse view of their own, `process_command_lines`, which no other query names.
The response channel, `POST /v1/response/isolate`, `/release` and `/kill` and
`GET /v1/response/orders` and `/v1/response/orders/:id`, is **SPEC-037** (`src/response/`): an
admin or an analyst orders with a fresh TOTP code, the api signs the command with its command key
and inserts it into ingest's `response_orders`, and ingest carries it to the agent.
`dist/cli/command-key.js` prints that key's public half.
The AI triage's routes, `GET /v1/ai`, `GET /v1/ai/marks`, `POST /v1/ai/triage/switch` and `/price`,
`POST /v1/ai/copies`, `GET /v1/ai/copies/:id` and `GET /v1/agents/:id/ai`, are **SPEC-039**
(`src/ai/`). They read the schema `ai`, which `services/ai` owns, and write in it the switches, the
prices and the requests for a copy. With that schema missing or failing they answer 503
`ai_unavailable`, and no other route changes. `FORM_VERSION` (`src/ai/params.ts`) goes up with each
change of the text that the dashboard's form shows.

**Status:** scaffolded at the SPEC-008 harness-first RED gate — the structure
(migrations + Fastify scaffold) is green; the auth logic is stubbed and the nine
`auth_ac_*` acceptance tests fail by design until the GREEN gate lands the
implementation.
