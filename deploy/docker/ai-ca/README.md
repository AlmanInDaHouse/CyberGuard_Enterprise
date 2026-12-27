# The AI vendor's CA

When the server at `CG_AI_TRIAGE_URL` has a certificate of a private CA, as one of your own may
have, put that CA's PEM file here and set `CG_AI_TRIAGE_CA_FILE` in `.env` to its name. The compose
mounts this directory read-only into `ai-out` at `/run/cyberguard/ai-ca`, and the sender then trusts
that file's certificates, and not the public ones, for that server (SPEC-039 §Data contracts §1).
