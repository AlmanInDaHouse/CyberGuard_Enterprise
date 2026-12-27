# SPEC-028: Secrets sealed in the services — no passphrase reaches Postgres

- **ID:** SPEC-028
- **Title:** Secrets sealed in the services — no passphrase reaches Postgres
- **Status:** Accepted (Manuel ratified it on 2026-12-05, in chat: "Ratificó todo"; the cryptography and the security posture are his)
- **Depends on:**
  - ADR-0022 §5 (the secrets, generated at installation into `.env`), which its Amendment 2026-12-05 (SPEC-028) extends; ADR-0016 §5 and §Compliance (the forensic key at rest), which its Amendment 2026-12-05 (SPEC-028) changes.
  - SPEC-004 (the CA's key), SPEC-008 and SPEC-026 (the TOTP secrets), SPEC-012 (the forensic key), SPEC-023 §Operational §4 (the stores' credentials and Postgres's logging), each amended by scope on 2026-12-05 (SPEC-028).
  - The threat model's R10 and its Amendment 2026-12-05; debt #125.
- **Authors:** Manuel (project owner; the decision of 2026-12-05, "Controlar antes del release"), Claude Code (proposal and implementation)

## Context

1. **Four secrets are encrypted by Postgres, under a passphrase the service sends as a parameter.**
   - The CA's private key, in ingest's `ca.private_key`, under `INGEST_CA_PASSPHRASE` (`services/ingest/src/ca.ts:86`, `:101`).
   - The forensic private key, in the api's `forensic_key.private_key`, under `API_FORENSIC_PASSPHRASE` (`services/api/src/forensic/key.ts:42`, `:80`).
   - Each user's TOTP secret, `users.totp_secret`, and an open invitation's pending one, `invitations.pending_totp_secret`, under `API_DB_ENC_PASSPHRASE` (`services/api/src/auth/service.ts:447`, `:515`, `:763`, `:875`, `:958`; `services/api/src/cli/create-user.ts:112`).
   - A refused login or TOTP confirmation also sends `API_DB_ENC_PASSPHRASE`, to make the work a found row costs (`services/api/src/auth/service.ts:197-212`).
2. **The logging control does not hold against Postgres's superuser.** The bundle's Postgres logs no statement's parameters (`deploy/docker/postgres/30-logging.sql`; SPEC-023 §Operational §4). A superuser obtained without `.env`, by a compromise on Postgres's side, can turn that logging on, or otherwise read what the services send, and so take the passphrases and decrypt the four secrets (the threat model's Amendment 2026-12-05, R10).
3. **Manuel's decision**, 2026-12-05: "Controlar antes del release". The encryption moves from Postgres into the services before the first release, so that no passphrase travels to Postgres, its contract first (debt #125).
4. **What pgcrypto wrote.** The code calls `pgp_sym_encrypt` with two arguments only, so every stored value has pgcrypto's default options. Measured on 2026-12-05 on the bundle's Postgres image (`pgvector/pgvector:pg16` at the compose's digest, PostgreSQL 16.15, pgcrypto 1.3), over 400 values:
   - a symmetric-key session key packet with AES-128, an iterated and salted S2K with SHA-1, its coded count between 96 and 127;
   - then an integrity-protected data packet with a modification detection code;
   - inside it, a literal data packet of format `t`, no file name and the time of encryption.
   - The values measured up to 3000 bytes have no partial packet length; one of 20 000 bytes has. Each other option tried (`cipher-algo=aes256`, `s2k-mode=1`, `s2k-digest-algo=sha256`, `compress-algo=1`, `disable-mdc=1`, `sess-key=1`, `unicode-mode=1`) writes another shape.
5. **No release has shipped.** A value pgcrypto wrote exists only in an installation made before this SPEC's code: a development stack, or a test installation of the bundle.
6. **What the services already have.** Both generate their keys with Node's WebCrypto. Node's `crypto` module provides AES-256-GCM and scrypt: nothing here needs a new dependency.

## Scope

### In scope

1. **Sealing in each service** (§Data contracts §1, §2): a key derived in the process from each passphrase, and a sealed value that Postgres stores and cannot open.
2. **The four secrets**, written sealed and opened in the process (§Data contracts §3).
3. **The conversion** of each value pgcrypto wrote, at the service's start, read in the process (§Data contracts §4, §Operational §2).
4. **The key check** at load: the CA's and the forensic private key each match their stored public half (§Operational §2).
5. **The constant work** of a refused login or confirmation, done in the process (§Operational §4), and the `create-user` command (§Operational §5).
6. **Two column grants and two owner-held triggers**, which let a runtime role convert its key once and never replace it (§Operational §6).
7. **The tests** of §Acceptance criteria, the operations documents and code comments that name pgcrypto, and the threat model's entries (*The threat model's entries*).

### Out of scope

- The passphrases themselves. Their variables, their names, their values and their generation by `setup.sh` (ADR-0022 §5) are unchanged: no new variable, no new check of their length. The deployment contract is unchanged.
- Rotation of a passphrase, which SPEC-004's *Passphrase rotation is deferred work* keeps deferred. The route after a suspected leak of `.env` stays a new installation (`docs/operations/agent-identity.md`).
- A KMS, an HSM, or the CA's separation from ingest (debt #99).
- Removing the pgcrypto extension, which the migrations create and use (`services/ingest/src/db/migrations/0001_initial.ts:9`, `0010_agent_certificates.ts:26`), or removing the reader of §Data contracts §4 (Open question 1).
- The integrity of the other rows against an attacker on Postgres's side: users, roles and invitations stay as the database holds them (§Security considerations).
- The backups' encryption (`gpg` under `CG_BACKUP_PASSPHRASE`), ClickHouse and Valkey, which hold none of the four secrets.

## Data contracts

### §1 The keys

Each service derives one key from each passphrase it reads, once a process (the `create-user` command: once a run). It keeps the key in the process's memory and never logs, writes or sends it.

| Secret | Service | Variable | Context `C` |
|---|---|---|---|
| The CA's private key | ingest | `INGEST_CA_PASSPHRASE` | `cyberguard/sealed/v1/ingest-ca-key` |
| The forensic private key | api | `API_FORENSIC_PASSPHRASE` | `cyberguard/sealed/v1/api-forensic-key` |
| A TOTP secret, a user's or an invitation's pending one | api | `API_DB_ENC_PASSPHRASE` | `cyberguard/sealed/v1/api-totp-secret` |

- `K = scrypt(P, C, N = 32768, r = 8, p = 1)`, 32 bytes: `P` is the variable's value as UTF-8 bytes, and the salt `C` is the context's UTF-8 bytes.
- The derivation needs 32 MiB, and runs with a memory bound of 64 MiB: Node's default bound, 32 MiB, refuses these parameters.
- Measured on the development host on 2026-12-05: 61 ms for one derivation.

### §2 The sealed value

- **Its bytes:** `0x01 ‖ nonce ‖ ciphertext ‖ tag`, stored in the column's `bytea`.
  - `0x01` is the format's version.
  - The nonce is 12 bytes from the operating system's random source, new for each seal.
  - The ciphertext and the 16-byte tag come from AES-256-GCM under `K`.
- **Its plaintext** is the text the column holds today, as UTF-8 bytes:
  - the CA's key: its PKCS#8 PEM;
  - the forensic key: its PKCS#8 DER in base64;
  - a TOTP secret: its base32 text.
- **Its additional authenticated data** is the context `C`'s UTF-8 bytes. For a TOTP secret, it is `C` followed by `/` and the user's id, the UUID in lowercase hexadecimal with hyphens.
  - An invitation's pending secret is bound to the invitation's `user_id`.
  - So the invitation's completion still copies the sealed value into that user's row in SQL (`services/api/src/auth/service.ts:808`).
- **Opening.** A value opens only when all of these hold:
  - it is 29 to 8192 bytes long;
  - its first byte is `0x01`;
  - its tag verifies under `K` with its additional authenticated data.
  - Nothing of the plaintext is used before the tag verifies. Any other value does not open, and is never read as another format.
- **Known answer** (sealed_ac_001):
  - Inputs: the passphrase `cyberguard-test-passphrase`; the nonce `000102030405060708090a0b`; the TOTP secret `JBSWY3DPEHPK3PXP`; the user `00000000-0000-4000-8000-000000000001`.
  - The keys, in hexadecimal:
    - `ingest-ca-key`: `7a8c0298eb7628756e1bc660ccba00c6a145c06d06a376babd696e028c4248eb`;
    - `api-forensic-key`: `6c6bf9afc2c62e9a86ccb512eaaf6cecba2a012e1d21b35091e79ef895bbe085`;
    - `api-totp-secret`: `267bc3f21b385627d22295c9d3ae30a4bfda3ba29c033771b865b7cb38a7cb87`.
  - The sealed secret, 45 bytes: `01000102030405060708090a0b7dcea5618f340de89c74d5b53ad22daa957d2126f6795b00bb210ba44d69e67e`.

### §3 Where each secret is sealed and opened

The columns keep their names and type. Every statement that writes one of them sends a sealed value; every statement that reads one returns the stored bytes, which the service opens.

| Column | Sealed by | Opened by |
|---|---|---|
| `ca.private_key` | ingest, when it makes the CA (`ensureCa`) | ingest, at its start |
| `forensic_key.private_key` | the api, when it makes the forensic key (`ensureForensicKey`) | the api, at its start |
| `users.totp_secret` | the `create-user` command; the invitation's completion copies `pending_totp_secret` | the api, at a login, a TOTP confirmation and a password change |
| `invitations.pending_totp_secret` | the api, at an invitation's TOTP request, which replaces the pending secret without opening it | the api, at the invitation's completion alone |

### §4 The legacy value

A value pgcrypto wrote is read only by the conversion (§Operational §2), never on a request's path. Its first byte is `0xc3`. It is opened, in the process, only in the shape Context item 4 measured (RFC 4880 §§3.7.1.3, 4.2, 5.3, 5.9, 5.13, 5.14):

1. **At most 8192 bytes,** and two packets that end the value.
   - Each packet has a new-format header and a one-, two- or five-octet length; a partial length is refused.
2. **The first packet** is tag 3, length 13, holding:
   - version 4;
   - cipher 7 (AES-128);
   - S2K type 3 with hash 2 (SHA-1);
   - an 8-byte salt;
   - a coded count from 96 to 127.
3. **The key** is the first 16 bytes of SHA-1 over the salt followed by the passphrase's UTF-8 bytes, repeated to the coded count's number of bytes, and hashed whole once when they are longer than that count.
4. **The second packet** is tag 18, version 1. Its rest is decrypted with AES-128 in CFB mode from a zero IV.
5. **The decrypted bytes** are:
   - 18 bytes whose last two repeat their 15th and 16th;
   - one literal data packet of tag 11, format `t`, an empty file name, a 4-byte date, then the data;
   - the two bytes `0xd3 0x14`;
   - 20 bytes equal to the SHA-1 of everything before them, `0xd3 0x14` included, compared in constant time.
6. **Anything else is refused,** whichever check fails first.

## Operational

### §1 Nothing secret reaches a store

- Neither service, nor the `create-user` command, sends Postgres (or any store) a passphrase, a key of §Data contracts §1, or the plaintext of a secret of §Data contracts §3. That holds for a statement's text and for its parameters.
- Postgres stores and returns sealed values alone; a value pgcrypto wrote is replaced at the service's next start (§2), but for a TOTP secret the conversion cannot open (§3).
- No file under `services/ingest/src/` or `services/api/src/` names `pgp_sym_`.

### §2 At the start

Before its listeners open, and after its migrations when it runs them, each service does the following.

1. **Ingest** reads the `ca` row. With no row, it makes the CA as today, seals its key and inserts the row (`ON CONFLICT DO NOTHING`), then reads it again. A value pgcrypto wrote is converted (item 3 below).
   - It then opens the key and checks it: it signs a fixed message with the private key and verifies the signature with the public key of the CA's certificate in `cert_pem`. A mismatch stops the start.
2. **The api** does the same for `forensic_key`, the public half being the row's `public_key`.
   - It then converts every `users.totp_secret` and `invitations.pending_totp_secret` that pgcrypto wrote.
3. **A conversion of one value:**
   - The service opens the value in the process (§Data contracts §4) and seals the plaintext (§Data contracts §2).
   - It writes `UPDATE <table> SET <column> = <sealed> WHERE <key> = <the row's key> AND <column> = <the value read>`.
   - Whether that changed the row or another instance converted it first, the service reads the row again and opens it as a sealed value.
   - It logs one line per table with the number of values converted, never a value.
4. **The migration one-shots convert nothing.** They hold no passphrase, as today.

### §3 A value that does not open

- **The CA's key or the forensic key** that does not open, or fails the key check: the service does not start.
  - Its error names the table and the reason: not a sealed value; the tag does not verify; a legacy value refused; or the key does not match its public half.
  - It never names the value. A wrong passphrase stops the start, as it does today.
- **A TOTP secret pgcrypto wrote that the conversion cannot open** is left as stored. A line names the table and the user's id, and the start goes on.
- **A TOTP secret that does not open on a request's path** is answered as a wrong code is on that route: the login, the TOTP confirmation, the password change and the invitation's completion, each with its generic answer, its counters and its audit row. The service logs the user's id and the reason.
  - It is refused after the password's verification, on a route that checks one, so that its work is a wrong code's (SPEC-008 NFR-008-003).

### §4 The constant work

- At its start the api seals a fixed text of its own under its TOTP key, with the additional authenticated data of the nil user id, `00000000-0000-0000-0000-000000000000`.
- A login or a TOTP confirmation opens the secret of the row it found, whatever the user's status. When it found no row, or a row without a secret, it opens that value instead.
- It does either before it checks the password or the code, as the database's decrypt in the row's read did. Their work keeps independent of whether an active account was found.
- That is the property of SPEC-008's first Amendment 2026-10-15, items 11 and 12. Those items require the Argon2id verification and the same work; the api's code keeps the property for the decrypt too (`services/api/src/auth/service.ts:197-212`), and this SPEC states it for the opening.

### §5 The `create-user` command

It derives the TOTP key (§Data contracts §1), seals the new user's secret with that user's id, and sends only the sealed value (`services/api/src/cli/create-user.ts`).

### §6 The grants and the triggers

- **Ingest's next migration** grants `cg_ingest` `UPDATE (private_key)` on `ca`, when the role exists. It also creates, in every database, a `BEFORE UPDATE` trigger on `ca`, whose function the role that runs the migration owns: `cg_ingest_owner` in the bundle, as SPEC-025's triggers are (`services/ingest/src/db/migrations/0010_agent_certificates.ts:95-122`).
  - The trigger refuses an update unless the old `private_key` begins with `0xc3`, the first byte of every value pgcrypto wrote (§Data contracts §4), the new one begins with `0x01`, and every other column of the row is unchanged.
  - Its function runs with a fixed `search_path`, `pg_catalog, pg_temp`, as SPEC-025's triggers do (`services/ingest/src/db/migrations/0010_agent_certificates.ts:99`).
- **The api's next migration** does the same for `cg_api` on `forensic_key`: `UPDATE (private_key)`, its trigger owned by `cg_api_owner`, every other column unchanged.
- **What a runtime role can then do:** convert its key once, from the format pgcrypto wrote to a sealed value, and never replace a sealed key. Neither role gets `DELETE`.
- The TOTP columns need no new grant: `cg_api` already updates `users` and `invitations.pending_totp_secret` (`services/api/src/db/migrations/0007_runtime_grants.ts:23`, `0008_dashboard.ts:61`).

### §7 Postgres's logging

- The bundle's logging settings stay (`deploy/docker/postgres/30-logging.sql`; SPEC-023 §Operational §4; deploy_ac_005 unchanged).
- Their reason changes: what parameters still carry stays out of the server's log. That is addresses, hashes and sealed values.

### §8 Backups, restores and pgcrypto

- A backup holds sealed values, which open with the passphrases of the `.env` they were sealed under, as today.
- A backup taken before the conversion restores values pgcrypto wrote, which the next start converts.
- The pgcrypto extension stays installed.

### §9 The documents

The implementation updates, with its code:

- `docs/operations/configuration.md`: the three passphrases' rows and the sentence that follows the table;
- `docs/operations/data-protection.md`: the at-rest list;
- `docs/operations/forensic-verification.md`: where the key is kept;
- the comment of `deploy/docker/postgres/30-logging.sql`;
- the development stack's comments that call the variables pgcrypto passphrases (`infra/dev/.env.example`, `infra/dev/docker-compose.dev.yml`);
- each code comment that names pgcrypto for these secrets, `services/api/src/config.ts`'s and those of applied migrations among them: a change of text alone, since Kysely's migrator records a migration's name and time, not its text.

It reads again, and leaves as they stand while they stay true, the sentences that say the keys are in Postgres encrypted under the passphrases of `.env`: `docs/operations/agent-identity.md`, `backup-and-restore.md` and `install.md`.

## Security considerations

- **What it closes: R10.**
  - Postgres no longer receives a passphrase, a key or a plaintext secret. That covers its superuser, its logs and its memory.
  - An attacker on Postgres's side holds sealed values and nothing that opens them.
  - Such an attacker cannot plant a CA key or a forensic key of its own: a sealed value needs `K`.
- **The downgrade it closes.** The legacy value is read in the process, not decrypted in Postgres one last time.
  - Otherwise an attacker on Postgres's side could write a value in pgcrypto's format and make a service send its passphrase again.
  - No path sends a passphrase, whatever a stored value's format (Decision record 5).
- **What it does not close:**
  - A compromise of a service's process or host, which holds the keys in memory (R6, accepted for the first release; debt #99).
  - A leak of `.env`.
  - An attacker on Postgres's side can still replace a sealed value with one that does not open. A key that does not open stops the start, and a TOTP secret that does not open refuses that user's logins.
  - Such an attacker can delete the CA's or the forensic key's row, and the next start makes a new key, as today (SPEC-023's Decision record 19). A new CA is no agent's trust anchor, so the agents stop reaching ingest. A new forensic key's fingerprint is not the one recorded, so the exports it signs fail verification (ADR-0016's Amendment 2026-10-19, items 2 and 5).
  - Such an attacker can also write the rows of authorization, users, roles and invitations, as before this SPEC. The control is the secrets' confidentiality, not the rows' integrity.
- **The legacy reader** reads bytes an attacker on Postgres's side may have written.
  - It reads at most 8192 bytes, in one fixed shape, with no decompression and no partial lengths.
  - The S2K count is bounded by the shape: at most 253 952 bytes are hashed.
  - The detection code is compared in constant time.
  - It runs only at the start, and a value forged without the passphrase does not open.
  - The start's work grows with the number of such values. A value that does not open is read again at each start. An attacker who can write rows on Postgres's side can already stop the services.
- **The grants.** A compromised runtime role can convert a value pgcrypto wrote, once, into a sealed value of another key. The key check at the next start refuses it, and the role already held the real key.
  - Once sealed, a key cannot be replaced by the runtime role, as SPEC-023's Decision record 19 intended.
- **The nonces** are random, 96 bits. Over an installation's life a key seals a few thousand values at most, one TOTP secret per invitation's request, far below the bound of 2^32 random nonces per key that NIST SP 800-38D sets for GCM.
- **The key derivation.** The passphrases `setup.sh` generates hold 256 bits (ADR-0022 §5), for which the derivation's work factor is margin.
  - It slows a guess of a value an operator chose by hand.
  - The salt is fixed per context, so the same passphrase gives each secret class its own key.

## Acceptance criteria

All CI-able, in `ts-ci`; the criteria that need Postgres run against the suites' test containers.

- **sealed_ac_001 (the format).** Each service's sealing module derives §Data contracts §2's keys of its own contexts, ingest's one and the api's two, and the api's reproduces its sealed secret with its nonce, then opens it; ingest's seals and opens a value under its key with the same nonce. It refuses that value:
  - with any one byte changed;
  - with another user's id;
  - under another passphrase's key;
  - with a first byte other than `0x01`;
  - shorter than 29 bytes, or longer than 8192.
- **sealed_ac_002 (no secret reaches Postgres).** Postgres logs every statement with its parameters (`log_statement = 'all'`, both parameter lengths `-1`), set as its superuser for the test's database. Then:
  - in ingest's suite, two starts: the CA made, then loaded;
  - in the api's suite: two starts, the `create-user` command, a login for that user, a login for an unknown address, an invitation's TOTP request and its completion, a TOTP confirmation and a password change.
  - Afterwards the server's log holds none of: the passphrases; the derived keys, in hexadecimal and in base64; the CA's PEM body; the forensic key's base64; the TOTP secrets.
  - It does hold each test's marker parameter, which shows that the logging was on. Each stored secret's first byte is `0x01`.
- **sealed_ac_003 (the conversion).** A database whose secrets `pgp_sym_encrypt` wrote under the passphrases: the CA's key, the forensic key, two users' TOTP secrets and an open invitation's pending one. The test writes them before it turns sealed_ac_002's logging on, then the service starts. Afterwards:
  - every one of them is a sealed value;
  - a certificate the CA signs verifies against `cert_pem`;
  - an export verifies against the stored `public_key`;
  - both users log in with codes of their secrets, and the invitation completes with a code of its pending secret;
  - the log holds no passphrase;
  - a second start converts nothing, its lines counting 0.
- **sealed_ac_004 (the legacy reader).** It opens `pgp_sym_encrypt`'s default output for plaintexts of 1, 32, 119 and 3000 bytes, written in the test's Postgres through a text parameter, as the services wrote them. It refuses:
  - the outputs of Context item 4's seven other options;
  - a plaintext of 20 000 bytes, whose output has a partial length;
  - a value with one byte changed;
  - the wrong passphrase;
  - a value longer than 8192 bytes.
- **sealed_ac_005 (what does not open).**
  - The CA's key or the forensic key sealed under another passphrase stops the service's start. So does a key whose public half is not the row's, and the error names the table, not the value.
  - A TOTP secret copied from another user's row is answered at the login as a wrong code, with a log line that names the user.
  - A TOTP secret pgcrypto wrote under another passphrase is left as stored at the conversion, with its line, and the start goes on.
- **sealed_ac_006 (the constant work).** A login for an unknown address, one for a disabled user and one for a user without credentials each open one sealed value, as a found row's does. So does a TOTP confirmation for an unknown user id.
  - The tests observe the openings through the api's sealing module, which counts them for a test.
  - apiauth_ac_015 and the credentialless user's test (`services/api/test/apiauth-ac-015-constant-work.test.ts`, `dashapi-credentialless-user.test.ts`) count decrypt queries today, which no longer exist. They are rewritten to count openings, with their assertions otherwise unchanged.
- **sealed_ac_007 (the grants).** In deploy_ac_004, as `cg_ingest`:
  - an `UPDATE` of `ca.private_key` from a value pgcrypto wrote to a sealed one is allowed;
  - from a sealed value to another it is refused, by the trigger;
  - an `UPDATE` of `cert_pem` and a `DELETE` are refused.
  - As `cg_api`, the same on `forensic_key`, with `public_key`.
- **sealed_ac_008 (no pgcrypto call).** No file under `services/ingest/src/` or `services/api/src/` contains `pgp_sym_`, comments included: a plain search of the text.

## Test scenarios

- The sealing module's tests, one copy per service: sealed_ac_001.
- The legacy reader's tests, in each service whose secrets it converts, against pgcrypto's own output: sealed_ac_004.
- The start's tests: sealed_ac_003 and sealed_ac_005, in both suites.
- The logging test, sealed_ac_002, in both suites; the constant-work test, sealed_ac_006, in the api's.
- The grant test, sealed_ac_007, in the api's deploy_ac_004 test.
- The source check, sealed_ac_008.
- **The tests' seeds seal.** The helpers and tests that write a TOTP secret, a key or a CA row write a sealed value, as the services do. Among them are `services/api/test/helpers/db.ts`'s `insertUserDirect`, which 35 test files use, and renew_ac_009's CA row.
- **The tests that read those columns read sealed values:** auth_ac_008, hashchain_ac_005, hashchain_ac_006, the users' lists (dashapi_ac_006), and the migrations' tests of `0001_users` and `0008_dashboard`.
- Only the conversion's and the legacy reader's tests, sealed_ac_003 to sealed_ac_005, write values with `pgp_sym_encrypt`, through a text parameter as the services did. They write a legacy key by `INSERT`: the triggers refuse an `UPDATE` that makes a key a legacy value.
- Before the code, each criterion's test is run against the tree without it and seen failing for the missing behaviour (CLAUDE.md compensating control 1).

## Risks

| Risk | Mitigation |
|---|---|
| A value pgcrypto wrote with other options | The code passed none (Context item 4); the reader refuses them, and such an installation is installed anew |
| A defect of the legacy reader | Tested against pgcrypto's own output, on the bundle's image (sealed_ac_004); it runs only at the start |
| A restore with another `.env` | As today: the CA's and the forensic key stop the start; a TOTP secret refuses its logins, and each is logged |
| scrypt's 32 MiB at the start | One derivation in ingest and two in the api, one after another, once a process |

## Open questions

1. **When the legacy reader goes.** It goes once no supported installation can hold a value pgcrypto wrote. Reopen: the release after the first, or a SPEC that changes the sealed format.
2. **Rotation of a passphrase.** SPEC-004's deferred work stands, and the version byte leaves room for a second key. Reopen: an operator's need, or a suspected leak of `.env`.

## Decision record

Each entry names what was chosen, and the alternative discarded with its reason.

1. **AES-256-GCM, from Node's `crypto`.** Discarded: libsodium's secretbox, a dependency with a native build; pgcrypto, the problem.
2. **scrypt (N = 32768, r = 8, p = 1), its salt the context.**
   - Discarded: HKDF-SHA-256, which has no work factor for a value an operator chose.
   - Discarded: a random salt stored in Postgres, a row and its race for no gain over 256-bit generated values, the attacker reading it anyway.
   - Discarded: Argon2id, which only the api has as a dependency.
3. **The same variables and values.** Discarded: new key variables, a change of the deployment contract and of every `.env`. Discarded: a minimum length, which would refuse the development values.
4. **A TOTP secret bound to its user** by its additional authenticated data. Discarded: none, which would let a secret copied to another user's row open.
5. **The legacy value read in the process.**
   - Discarded: a last `pgp_sym_decrypt` in Postgres, which lets a value in pgcrypto's format make a service send its passphrase (§Security considerations).
   - Discarded: refusing such values and installing anew. Manuel asked for the migration.
6. **The conversion at the service's start, as its runtime role,** with a column grant and a one-way trigger.
   - Discarded: the conversion in the migration one-shots, which would then hold the passphrases.
   - Discarded: a second key table, with an erasure step for the old column.
   - Discarded: an `UPDATE` grant alone, against SPEC-023's Decision record 19.
7. **The key check at load.** Discarded: none, which would let a replaced key sign certificates no agent accepts, or exports that do not verify.
8. **A version byte in the value.** Discarded: a format column, a migration of each table.
9. **A TOTP secret that does not open is answered as a wrong code.** Discarded: a `503`, as pgcrypto's error was, which tells a caller about the stored row.
10. **One copy of the sealing module per service,** each tested against the same known answer, by ADR-0014's boundary and the forensic key's precedent (`services/api/src/forensic/key.ts:4-11`). Discarded: a shared package, a new component.

## Effect on other documents

Each lands with this SPEC, as an amendment of 2026-12-05 (SPEC-028), but the threat model's, which lands with the implementation.

- **ADR-0022 §5** gains: the passphrases never reach a store; each service derives its keys from them, and seals and opens its secrets in its process; Postgres holds sealed values alone.
- **ADR-0016** §5's "Key-at-rest mirrors the `ca.ts` pgcrypto pattern" and §Compliance's "encrypted at rest with pgcrypto" read: sealed at rest by the api, in its process (ADR-0022 §5, its Amendment 2026-12-05).
- **SPEC-004:** the CA's key is sealed by ingest. *CA private-key protection*'s pgcrypto proposal reads as this SPEC states it; its ratification record stands as a record.
- **SPEC-008:** `totp_secret` is a sealed value. auth_ac_008 reads "a sealed value, not the plaintext". The constant work's decrypt is an opening in the process. "A root-level local DB compromise reading the pgcrypto passphrase" no longer applies: the passphrase is not in the database.
- **SPEC-012:** the forensic key is sealed by the api. hashchain_ac_005 reads "round-trips seal → open → sign in the process; the column is a sealed value; another passphrase does not open it".
- **SPEC-023 §Operational §4:**
  - the runtime roles gain §Operational §6's grant and trigger;
  - deploy_ac_004 gains sealed_ac_007;
  - the logging settings' reason reads as §Operational §7.
- **SPEC-026:** `pending_totp_secret` is sealed as `users.totp_secret` is, bound to the invitation's user.
- **The threat model** below.

## The threat model's entries

They land verbatim in `docs/security/threat-model.md`, with the implementation, as its *Amendment 2026-12-05 (SPEC-028): the secrets sealed in the services*, with *Status*, *Context* and *Effect*:

- **R10 is closed** by SPEC-028.
  - Ingest and the api seal the CA's key, the forensic key and the TOTP secrets in their processes, with keys they derive from the passphrases of `.env`. No passphrase, key or plaintext secret reaches Postgres.
  - A value pgcrypto wrote is read in the process and replaced at the service's start, so a value in that format written by an attacker on Postgres's side never makes a service send its passphrase.
- **§8 Storage layer:** "The application encrypts four secrets with pgcrypto, an invitation's pending TOTP secret among them, passing the passphrase as a SQL parameter (R10)" reads "The services seal four secrets in their processes, an invitation's pending TOTP secret among them; Postgres holds them sealed, and no passphrase reaches it (SPEC-028)".
- **R3:** "ingest cannot read `users`, `forensic_key` or `audit_log`, nor replace `ca`; the api writes `audit_log` and `forensic_key` and changes neither;" reads "ingest cannot read `users`, `forensic_key` or `audit_log`, nor replace `ca`, but converts the CA's private key once, from the format pgcrypto wrote to a sealed value; the api writes `audit_log` and `forensic_key` and changes neither, but converts the forensic key once in the same way; an owner's trigger allows those conversions and no other change (SPEC-028);".
- **What an attacker on Postgres's side keeps:** replacing a sealed value with one that does not open, which stops a service's start or refuses a user's logins; deleting the CA's or the forensic key's row, after which the next start makes a new key that no agent and no recorded fingerprint trusts, as before SPEC-028; and writing the rows of authorization, as before SPEC-028.

## Amendment 2026-12-25 (SPEC-037): the command key

**Status.** Ratified by Manuel on 2026-12-25 ("Doy si a todo y sigo tus recomendaciones en lo demás"). The cryptography is his. ADR-0023 §2, which he ratified on 2026-12-16, asks for this row: the command key sealed "by SPEC-028's construction under one of its existing passphrases with a context of its own". It lands with SPEC-037.

**The amendment.**

- **§Data contracts §1** gains a row:

  | Secret | Service | Variable | Context `C` |
  |---|---|---|---|
  | The command private key | api | `API_FORENSIC_PASSPHRASE` | `cyberguard/sealed/v1/api-command-key` |

- **§Data contracts §1**, "derives one key from each passphrase it reads", reads: one key for each context, so the api derives two from `API_FORENSIC_PASSPHRASE`.
- **§Data contracts §2**: its plaintext is its PKCS#8 DER in base64, as the forensic key's, and its additional authenticated data its context.
- **§Data contracts §3** gains a row: `command_key.private_key`, sealed by the api when it makes the command key and opened by the api at its start.
- **§Operational §2, item 2, and §3**: the api makes, opens and checks it as it does the forensic key, with a fixed text of its own for the check, and does not start when it does not open or does not match its public half. No legacy value exists, so nothing is converted and `cg_api` gets no `UPDATE` on it.

**Why that passphrase.** It protects the api's other signing key, and the context gives each its own sealing key. The passphrase of the TOTP secrets was discarded, so that what orders the agents does not open with what protects the users' second factor. A new variable was excluded by ADR-0023 §2.

**Effect.** sealed_ac_001 covers the api's three contexts, with the new one's known answer set by the code. The runbooks' texts that name what `API_FORENSIC_PASSPHRASE` protects gain the command key. Losing that passphrase now also loses the command key: the api does not start, and a new key has to be given to each endpoint by its setup (SPEC-024's second Amendment 2026-12-25). The rest is unchanged. Status stays **Accepted**.

## Amendment 2026-12-27 (SPEC-039): a secret that is in clear, the key of the AI's vendor

**What surfaced it.** SPEC-039's pull request 5 lets the operator write the vendor's key in `.env`. ADR-0024 and the threat model's Amendment 2026-12-26, R26, which Manuel ratified, accept it there in clear.

**The amendment.** §Scope, *Out of scope*, gains the key of the AI's vendor, `CG_AI_TRIAGE_KEY`. It is in clear in `.env` and in the environment of the container `ai-out` alone, as the mail relay's password is in ingest's. No store holds it, so there is nothing for this SPEC to seal: the sender gives it to the vendor with each text. Whoever reads it can spend the client's money, and opens no event with it (R26).

**Effect.** None on the secrets this SPEC seals, its code or its criteria. Status stays **Accepted**.

## References

- [ADR-0022](../adr/0022-single-node-production-deployment.md) — §5, the secrets; its Amendment 2026-12-05 (SPEC-028).
- [ADR-0016](../adr/0016-forensic-evidence-hash-chain.md) — the forensic key; its Amendment 2026-12-05 (SPEC-028).
- [ADR-0014](../adr/0014-human-authentication-model.md) — the api's boundary.
- [SPEC-004](SPEC-004-server-ingest-minimal.md), [SPEC-008](SPEC-008-auth-core.md), [SPEC-012](SPEC-012-forensic-evidence-hashchain.md), [SPEC-023](SPEC-023-production-deployment.md), [SPEC-026](SPEC-026-dashboard-users-agents-triage-audit.md) — the secrets' earlier contracts, amended on 2026-12-05 (SPEC-028).
- [Threat model](../security/threat-model.md) — R10, R3, §8; its Amendment 2026-12-05.
- RFC 4880 (OpenPGP), §§3.7.1.3, 4.2, 5.3, 5.9, 5.13, 5.14; NIST SP 800-38D (GCM); RFC 7914 (scrypt); PostgreSQL 16, pgcrypto, its PGP encryption functions and their options.
