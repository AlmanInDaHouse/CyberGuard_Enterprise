# Handoff — Session 123

Session 123, 2026-12-17 to 2026-12-20, paused on 2026-12-18 (PC shut down) and resumed on
2026-12-20. Wave A of the detection rules landed; H3 being out of reach, Manuel moved the lab to H1
(S in a WSL2 distribution) and H2; the kit, the server's distribution and the Windows assets were
made ready for him to run the lab; CI went back to GitHub's runners.

## State

- **`main` = `origin/main`** at this close's commit (verdict: the ledger). Anchors: `c0979dc`
  legal and CRA drafts; `e1ae9fd` SPEC-035; `86c0375` wave A, PR #248 (46 rules, #201); `6208554`,
  `fea1e56` the lab of 2026-12-20; `b64eef3` CI on GitHub's runners, PR #250; `089b24d` E14 and P6,
  PR #249; `1a7dbd8` kit fixes, PR #251. Catalogs: 23 ADRs / 34 SPECs.
- **The lab, ready:** WSL2 distribution `cg-lab` on H1 (Ubuntu 24.04, Docker 29.10.2, Compose
  v5.8.1, no automount or interop); `C:\tmp\s123-lab\` holds Manuel's Spanish guide
  (`GUIA-LABORATORIO.md`), the kit (`1a7dbd8`), `kit-s.tar` with the product's source archive
  (`089b24d`, tree `71a9009`), the Windows assets 0.9.0 and 0.9.1 built from `089b24d` with
  `SHA256SUMS.txt`, E4's observer, E14's rules, E12's instrument with Node 22.24.0 (SHA-256 checked),
  and H1's scripts (option A `s123-h1-network.ps1`, the cg-lab mark, S's clock offset).
- **Open branches:** `docs/s123-silent-agent-adr` (`959aab6`, ADR-0012 Am. 2026-12-18, SPEC-036;
  waits Manuel's "sí" on A2), `docs/s123-spec-021` (`31cd7b4`, SPEC-021 draft, for Manuel to read);
  local leftovers of S123's agents (`feat/s123-rules-a3`, `fix/s123-semver-201`,
  `feat/s123-e14-triggers`, `docs/s123-legal-drafts`, worktrees under `.claude/worktrees/`, and
  `C:\Users\manul\cg-s123-wave-a`), kept for Manuel's say before any deletion. The CI line's
  `cg-ci-land` as before.

## Decisions

- **Manuel's:** 2026-12-18 "Dos rondas: 19–20 dic y ~2 ene (Recomendado)"; "Respuesta primero:
  aislar y matar (Recomendado)"; "Esperar a tener empresa" (signing); A3 rules "Elige tú, con la
  lista en el PR (Recomendado)"; GitHub Pro paid. 2026-12-20 "Vale, pues seguimos tu
  recomendación" (H1 as S in WSL2, H2 as PE, no VMs, the rest as debt); "La A, adelante" (port
  proxy and firewall rule); "Crea tu el cg/lab en WSL y tienes mi OK"; "Volver a los runners de
  GitHub" (the self-hosted runner's registration was gone).
- **Anticipated (Claude Code):** S as Docker Engine in a WSL2 distribution like `cg-ci`'s
  (discarded: Docker Desktop, further from SPEC-023's baseline); H1's network script outside the
  kit (H1's Windows carries no mark); P6 folded into PR #249 (discarded: a stacked PR); product
  commit `089b24d`, kit `1a7dbd8` (only `harness/lab` differs; discarded: a rebuild); E3 installs
  0.9.1, E2's reinstall 0.9.0, then the upgrade (the guide); E12 and E13 inside E5's 24 h wait.
- **Reactive:** cg-lab's resolv.conf lost with `/mnt/wsl` (static, as `cg-ci`); interop off kills
  `\\wsl.localhost`, so files move as tar streams through `wsl.exe`; E14's admin port on PE's own
  SMB server (discarded: opening H1's 445), from review; a lab CA with a DNS name constraint;
  `lab-s-admit.sh`'s re-apply kept a former chain on failure (review round 2); the guide's check
  found two kit defects, fixed in PR #251.

## Reviews

- PR #248 (wave A): its own pass and gate, in the PR (2026-12-18). PR #249 (E14 + P6): own pass
  plus two workflow review rounds (mechanical, safety, conformance; then mechanical and falsify):
  31 items, 2 blocking, all fixed or recorded in the PR. PR #250 (CI): own pass, in the PR.
  PR #251: own pass, in the PR. Plan amendments `6208554`, `fea1e56`: own pass.

## Gates

- **s123-gate1** on `4fd08f5` (tree `13bb3ff`, = `86c0375`'s): run 1 six ECONNRESET (Postgres
  container), run 2 green: vitest `1034 passed | 2 skipped (1036)`, detect_ac_001 over 46 rules,
  ignored tests ok. No later change touched a gated path.
- **Local:** the kit `verify.test.mjs` 43/43, `endpoint.test.mjs` 7/7, `lab-h3.test.mjs` 22 + 1
  skip, `compare-logons.test.mjs` 8/8, `lab-server.test.mjs` 27/27; ci-tools 116 + 28; the release
  build of 0.9.0 and 0.9.1 exit 0 with its checks; probes in the real cg-lab (iptables-nft,
  OpenSSL 3.0.13, the gateway admission).
- **CI ledger** `C:\tmp\s123-ci-ledger.md`: every SHA ALL GREEN but `60522d8` and `af9042b`,
  superseded (runner gone); `6aea508` superseded by `298c487`; this close's commit, docs only:
  its verdict in the ledger.

## Debts

Closed: **#199** (billing restored), **#200** (no self-hosted runner, `b64eef3`), **#201**
(`86c0375`). Opened: **#203** (no domain), **#204** (*Post-pilot*, no disposable machine), **#205**
(stale cites in the buyer's documents). Changed: #59, #170, #187, #188 (the lab of 2026-12-20).
**Open: 33**, 6 in *Post-pilot*.

## How Session 124 resumes

1. **Waits on Manuel:** the lab, by `C:\tmp\s123-lab\GUIA-LABORATORIO.md` (H2 reinstalled, the
   marks, the hotspot, option A's script elevated); his "sí" on A2 (`docs/s123-silent-agent-adr`);
   SPEC-021's read; what to do with S123's local leftovers and the `cg-ci` distro and its Startup
   shortcut (no runner now).
2. **Next:** read the lab's evidence as it comes back (E1, E2, E3, E14 first); then the v1.1
   response (Manuel's 2026-12-18 order); #205 in a docs sweep.
