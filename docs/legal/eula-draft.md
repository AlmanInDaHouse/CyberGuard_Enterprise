# End-user licence agreement: draft skeleton

**Status:** DRAFT for counsel. Not legal advice, not a decision of the owner and not an offer.
Written at commit `63cab32` (`main`, 2026-12-18); each statement about the product cites the
repository at that commit, and a later commit can make one untrue; what it says of the response on
an endpoint is restated with SPEC-037's code, and of the AI triage with SPEC-039's. Bracketed text `[...]` is a
placeholder; where options are listed, none is chosen. The repository is licensed under
Apache-2.0 today (`LICENSE`), and the commercial licence is the owner's open decision
(`docs/specs/SPEC-029-third-party-notices-and-sources.md:52`; `docs/product/roadmap.md:873-888`).

## Decisions for the owner / counsel

1. The licensing model: per endpoint, per organisation, per server installation, or a term
   subscription; perpetual or term-limited (§2).
2. The relationship with the public Apache-2.0 repository: keep the product Apache-2.0 and sell
   support and services, relicense future releases, or dual-license (§3). This decides whether
   the restrictions of §4 can bind at all.
3. The vendor's legal identity (sole trader or company), its address and tax id (§1).
4. Price, payment terms and taxes (§2): out of this draft.
5. Support levels, response times and the support period for security updates (§7), which the
   Cyber Resilience Act also bears on ([cra-vulnerability-handling.md](cra-vulnerability-handling.md)).
6. Warranty and its disclaimer (§9), liability caps and exclusions (§10), within what Spanish and
   EU consumer and B2B law permit.
7. Governing law, courts or arbitration, and language of the binding text (§12).
8. Whether a data-processing agreement is attached by default or only when the vendor reaches
   customer data ([dpa-draft.md](dpa-draft.md)).
9. Counsel's reading of the third-party licences, MS-RL and the GPL sources among them, before the
   first sale (`docs/security/release-checklist.md:40`, RC-12), and whether any export-control
   classification applies to the product's cryptography (to confirm; not assessed here).
10. The AI triage (§6): who is its provider and who its deployer under the AI Act (Regulation (EU)
    2024/1689), what the Vendor must state of it, and the wording of the ban on evaluating workers with
    it. To settle before a version whose evaluation has passed is offered.

## 1. Parties and definitions

- **Vendor**: [legal name, form, tax id (NIF/CIF), registered address], security contact
  `contacto@cyberguard.es` (`SECURITY.md:7`).
- **Customer**: [legal name, tax id, address], the organisation that installs and operates the
  Software.
- **Software**: CyberGuard Enterprise, in the release named in the order form, made of:
  - the **Server**, a Docker Compose bundle the Customer runs on one Linux host it operates
    (`docs/adr/0022-single-node-production-deployment.md:27-29`), with a TLS proxy, a dashboard,
    the `api` and `ingest` services and three data stores;
  - the **Agent**, `cg-agent`, which runs on Windows endpoints as the service `CyberGuardAgent`
    under LocalSystem, installed by the setup `cyberguard-agent-<version>-x64-setup.exe`
    (`docs/security/security-overview.md:19-22`).
- **Endpoint**: one Windows device on which an Agent is enrolled. [Counsel: define whether a
  re-enrolled or re-imaged device counts once; the product gives each enrollment a new identity
  (`docs/security/product-incident-response.md:125-130`).]
- **Documentation**: the operations runbooks under `docs/operations/` at the release's tag.
- **Customer Data**: all data the Software collects, derives or stores in the Customer's
  installation, as listed in `docs/security/data-inventory.md`.

## 2. Licence grant

Subject to payment and to this agreement, the Vendor grants the Customer a [non-exclusive,
non-transferable, non-sublicensable] licence to install and use the Software for its internal
security operations, on infrastructure it controls, within the scope below.

- **Option A, per Endpoint**: up to [N] Endpoints enrolled at any time. [Counsel: how a count is
  evidenced. The dashboard's agents page lists the enrolled agents and their revocations
  (`docs/security/security-overview.md:239-244`); the product sends no count to the Vendor.]
- **Option B, per organisation**: unlimited Endpoints of the Customer and [its affiliates].
- **Option C, per installation**: [N] Server installations, any number of Endpoints.
- **Term**: [perpetual / [12] months renewable / subscription].
- **Price, fees, invoicing, taxes**: [as in the order form].

The Customer may make the copies needed to install, back up and recover the Software.

## 3. Open-source status of the Software

[Counsel and owner to resolve before drafting further. The repository is public and under
Apache-2.0 (`LICENSE`; `docs/specs/SPEC-029-third-party-notices-and-sources.md:85`), which lets
anyone copy, modify and redistribute the code. A restriction in §4 cannot remove rights a
recipient already holds under Apache-2.0 for the same code. Options: (a) ship releases under
Apache-2.0 and make this agreement a support and services contract; (b) license future releases
under commercial terms, with the Apache-2.0 grant kept for code already published; (c) a
dual licence.]

## 4. Restrictions

Except as this agreement or a licence named in §5 allows, the Customer shall not [subject to §3]:

- use the Software beyond the scope of §2;
- sell, rent, lend, sublicense or offer the Software as a service to third parties [unless
  agreed in writing, for example a managed security provider];
- remove or alter copyright, licence or third-party notices;
- circumvent licence checks [none exists in the product at this commit; counsel to say whether
  the clause is kept];
- use the Software to monitor persons in breach of applicable law (see §6);
- use the AI triage's marks to evaluate, rank or score workers: they judge acts and not people
  (`docs/adr/0024-ai-analyst-on-hosted-models.md`, §5).

[Reverse engineering: within Directive 2009/24/EC Art. 6 and the Spanish Intellectual Property
Act, which cannot be excluded by contract; counsel to word.]

## 5. Third-party components

- The Software includes third-party components under their own licences, which govern those
  components and prevail over this agreement for them.
- The Windows package installs `THIRD-PARTY-NOTICES.txt` beside the Agent and each release
  publishes it as an asset (`docs/specs/SPEC-029-third-party-notices-and-sources.md:60-72`). Each
  server image carries `/usr/share/doc/cyberguard/THIRD-PARTY-NOTICES` (`:89-98`).
- The setup executable, as a file, is distributed under the Microsoft Reciprocal License (MS-RL),
  and its source is published with the release (`:82`); this agreement does not restrict it.
- Packages under GPL, LGPL or MPL in the server images have their source published as the release
  asset `cyberguard-image-sources-<version>.tar` (`:108`).
- The PostgreSQL, ClickHouse and Valkey images are not distributed by the Vendor: the bundle names
  them by digest and the Customer pulls them from their publishers (`:53`), under their terms.

## 6. Customer Data and lawful use

- The Software is self-hosted. The Agent sends only to the Server it is configured for
  (`docs/adr/0004-agent-server-protocol.md:98`); on the Server, only `ingest` (to the SMTP relay
  and webhook receiver the Customer configures) and the proxy (an OCSP request to a certificate's
  issuer) have a route off the host as installed (`docs/security/data-inventory.md:25-47`). The Software
  sends nothing to the Vendor and gives the Vendor no access to the installation
  (`docs/security/data-inventory.md:45-47`).
- **The AI triage** is off as installed, and its evaluation passed on 2026-12-31
  (`docs/specs/SPEC-039-ai-triage.md`, second Amendment of that day) [three things come before a customer turns
  it on, `docs/operations/ai-triage.md`: update this line when they are met]. If the Customer turns it on, the Server sends filtered texts to a model vendor that the Customer chooses
  and pays, under the Customer's own account and contract, and not to the Vendor
  (`docs/security/data-inventory.md`, *What leaves for the AI*). The Customer answers for that choice, for
  that vendor's terms, for its cost, which has no ceiling in the Software, and for any impact assessment.
  [Counsel to word.]
- The Customer is the controller of Customer Data and decides the purposes, legal basis,
  retention and information given to the people concerned
  (`docs/operations/data-protection.md:3`). The Vendor does not process Customer Data under this
  agreement; if it is given access (support, a managed service), the [DPA](dpa-draft.md) applies.
- The Customer is responsible for informing and, where the law requires, consulting its staff
  and their representatives before deploying the Agent
  ([employee-privacy-notice-template.md](employee-privacy-notice-template.md)).

## 7. Support, updates and security fixes

- **Updates.** The Vendor publishes releases as GitHub Releases with `SHA256SUMS` and
  build-provenance attestations (`.github/workflows/release.yml:338-345`;
  `docs/operations/install.md:92-107`). The Agent does not update itself: the Customer runs the
  newer setup on each endpoint (`docs/operations/upgrade.md:378-380`), and upgrades the Server as
  `docs/operations/upgrade.md` says.
- **Code signing.** [At this commit the setup and executables are not Authenticode-signed
  (`docs/adr/0022-single-node-production-deployment.md:67`); the owner has decided to buy signing
  before the first release (`docs/security/release-checklist.md:46`). Update this line then.]
- **Support levels**: [channels, hours, severity levels, response and resolution targets].
- **Support period for security updates**: [at least [5] years from [placing on the market /
  each release]; counsel to align with the CRA, Art. 13(8)].
- **Vulnerability reports** are handled as [cra-vulnerability-handling.md](cra-vulnerability-handling.md)
  and `SECURITY.md` say.
- **Supported versions**: [the table of `SECURITY.md`, which reads "no releases yet" at this
  commit (`SECURITY.md:22-28`)].

## 8. Customer responsibilities

The Documentation assigns these to the operator; the agreement should restate them [counsel to
decide which become obligations]:

- the host, its firewall and egress rules: the bundle sets no firewall rule
  (`docs/operations/install.md:54`);
- encryption at rest of the stores' volumes, logs and `.env`
  (`docs/security/security-overview.md:157-160`), and of endpoints' system volumes (R18,
  `docs/security/threat-model.md:643-653`);
- backups and their custody, `.env` apart (`docs/operations/backup-and-restore.md:24-30`);
- the Windows audit policy that decides whether logons are logged
  (`docs/security/data-inventory.md:88-90`);
- which endpoints take orders, who may give them, and what an order does to the Customer's work:
  the Software does not know which host others depend on, nor which process holds unsaved work
  (`docs/security/threat-model.md:1438-1439`; `docs/operations/response.md`, *Before you isolate*);
- keeping at least two dashboard admins and reviewing the audit view
  (`docs/security/product-incident-response.md:152-157`).

## 9. Warranty

[Option A: the Software substantially conforms to the Documentation for [90] days, sole remedy
repair or replacement or refund. Option B: provided "as is" to the extent the law permits.]
[Counsel: statutory guarantees that cannot be excluded; Directive (EU) 2019/770 if any customer
is a consumer, which is not the expected market.] The Vendor does not warrant that the Software
detects every threat. [Product fact to keep accurate: the Software stops no attack by itself. A
mark of the AI triage can be wrong, a low one included, and no rule, alert or order follows from it. An
admin or an analyst of the Customer orders the isolation of a host, its release or the end of a
process, on the endpoints whose administrator gave the Agent the Server's command key
(`docs/security/threat-model.md:1426-1427`; `docs/operations/response.md`). An isolation is not a
physical disconnection, and does not cut every virtual machine (`docs/security/threat-model.md:1409-1424`).]

## 10. Liability

- Cap: [the fees paid in the [12] months before the claim / a fixed amount / other].
- Excluded: [indirect and consequential loss, lost profits, loss of data], except [wilful
  misconduct, gross negligence, death or personal injury, and what the law does not allow to be
  limited].
- [Counsel: the interaction with the revised Product Liability Directive (EU) 2024/2853, which
  covers software, and with the CRA.]

## 11. Term and termination

- This agreement starts on [date] and lasts [the term of §2].
- Either party may terminate for material breach not cured within [30] days of notice.
- On termination the Customer stops using the Software [and uninstalls it]. Customer Data stays
  with the Customer: the Vendor holds none. The Documentation describes removal of the Agent
  (`docs/operations/install.md:861-965`) and erasure of a whole installation
  (`docs/operations/data-protection.md:357-372`), which is logical deletion, not a secure erasure
  of media (`docs/security/data-inventory.md:434-436`).
- Surviving clauses: [§5, §6, §9-§12].

## 12. General

- Governing law: [Spain / other]. Courts: [of [city] / arbitration under [rules]].
- Language: [the English text binds / Spanish text binds / both].
- Entire agreement, order of precedence [order form, this agreement, DPA, Documentation],
  amendments in writing, assignment, notices to [addresses], force majeure, severability.
