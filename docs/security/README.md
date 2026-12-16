# Security documentation

Threat model, secure coding guidelines, privacy considerations and key-management procedures live here.

- [threat-model.md](threat-model.md) — the threat model, with its record of the system as built.
- [dependency-review.md](dependency-review.md) — the dependency runbook: the audit in CI, what to do when it is red, and how a dependency is added.
- [release-protection.md](release-protection.md) — the release-tag freeze and how it is lifted.

For a buyer's security lead and data-protection officer, each stating the commit it reflects and what awaits the owner and counsel:

- [data-inventory.md](data-inventory.md) — what `cg-agent` collects and the server stores, per class and field, its retention, who reads it, and what is not collected.
- [security-overview.md](security-overview.md) — trust boundaries, identity, privileges, custody, cryptography, roles, audit, the forensic chain, supply chain, and the accepted and open risks.
- [product-incident-response.md](product-incident-response.md) — the response to an incident of CyberGuard itself.
- [release-checklist.md](release-checklist.md) — the first release's items and where each one's evidence lives.

Populated by:

- SPEC-XXX-threat-model.
- SPEC-XXX-agent-server-protocol (mTLS, Ed25519 signing, key custody, replay defense, certificate rotation).
- SPEC-XXX-secure-coding.

For vulnerability reporting see the root [SECURITY.md](../../SECURITY.md).
