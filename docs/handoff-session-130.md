# Handoff — Session 130

Session 130, 2026-12-31 to 2027-01-02. CyberGuard has a server of its own, bought and still empty. The server tells Linux from
Windows, and the agent for Linux is coded: two of its three parts are on `main` and the third waits on its branch.

## State

- **`main` = `origin/main`** at this close's commit. Anchors: `e19c9cf5` ClickHouse's own logs keep seven days (#301); `9dad7df6`
  SPEC-042; `94695965` ADR-0025; `aceb60c5` the platform of an event (#302); `566b9d45` SPEC-043; `b5f7ee49` the pages (#303);
  `138f8605` ADR-0025 amended; `3533fc61` the agent for Linux, part A (#304); `e83e0007` SPEC-043 amended twice; `65a1486d` part B (#305).
- **Open: `feat/s130-linux-package`** (`a9210767`, on origin, no pull request): part C of SPEC-043, the `.deb`, its tests on real systems
  and the guide. Its first review round is fixed, and the second, on those fixes alone, has not been done. What it lacks, in order, is in
  `C:\tmp\s130\linux-c\PENDIENTE.md`. No other branch on origin; the session's worktrees and local branches go once it lands.
- **The installation** takes images and the Windows setup built from `b5f7ee49` at the private version 0.0.1. Nothing is installed yet.

## Decisions

- **Manuel's:** a server for CyberGuard alone, "El servidor, sí. Si puedes hacer un programa que cuando salga lo compres"
  (bought by that program on 2027-01-01); images from `main`, 90 days, copies pulled by his computer, the dashboard from his home alone,
  "Sí, del 2 al 9"; the HP first and the ASUS later; ADR-0025, "Sí, a las 8", and SPEC-043's three questions, "Doy sí a mi agente de
  Linux", "Todo lo de Linux"; ADR-0025's amendment, "sí, corrige esa frase del diseño"; the threat model's Linux half, "te doy mi si"; #304
  with two red elevated runs taken together, "Sí, a las 3" (*Gates*).
- **Anticipated (Claude Code):** the agent for Linux reads `journalctl` from the last line at its start (discarded: `--lines=0`, which loses
  lines); the three parts of SPEC-043 in order, and no server gets an agent before the third. SPEC-042's and SPEC-043's *Decision record* hold
  the rest.
- **Reactive,** each in SPEC-043's amendments:
  - OpenSSH cuts a line at 500 bytes, so a refusal read from its end could take a false address: ADR-0025 and the code corrected;
  - an agent that can never read the journal came back each minute and raised no alert: it ends with 18, which its unit does not start again
    (discarded: a slower return, which would raise an alert each time);
  - `MemoryMax` is 256 MB and not 128, which any local user could have filled;
  - the release had a console run that takes a token from a file: taken out.

## Reviews

A reader with a fresh context for each, on Sonnet, two rounds at most; dispositions in each description.

- **#301, #302, #303, SPEC-042, SPEC-043, ADR-0025:** as their descriptions and amendments say. **#304:** the console run and a test that could
  fail by itself, fixed. **Part B:** six points in the first round and one in the second, fixed. **Part C, first round:** a test would have found
  its own token on GitHub's runner, and four more; six sentences of the documents. Fixed, and not read again yet.

## Gates

- **Elevated, #302:** green on `d170739d`.
- **Elevated, #304:** two runs on `1f825981`, both red by one test of ingest's 1,783, a different one each time, and both by this computer: Docker
  Desktop's forwarding of `::1`, and WSL's `bash`, hung after part C's tests left the memory it shares with Docker in pieces. The agent's 17, the
  capture, api's 198 and the eight marquees passed. 1,779 tests passed in both runs, those two in one, and two are skipped on Windows always. Manuel
  took them together: **#230**.
- **Local, part B** (`5c681c64`): Windows 1,177 passed, 0 failed, 17 ignored; Linux 602, 0 and 9, and the four that need root. **Part C:** its
  author's gates green on `f97cbb4b`, and its tests on 24.04 and 26.04, 18 each, on `fe3abbf0`. They have not run whole on its head.
- **CI ledger** `C:\tmp\s130-ci-ledger.md`: every landing `ALL GREEN` on its pull request and on `main`, but `65a1486d` on `main`: rust-ci's isolation
  job lost its runner while it made a WSL distribution, before any test and any isolation, on a tree that had passed in #305. The step has limits
  now, in this close's own pull request (#306), whose verdict on `main` is read after its push.

## Debts

Closed: none. Changed: **#216** (a runner lost with no isolation run). Opened: **#230** (no single green elevated run of #304), **#231** (an ETW session stopped by another program goes unnoticed),
**#232** (no notice of a full disk), **#233** (no test mail), **#234** (what `install.md` takes for granted), **#235** (the tests collide with an agent
installed on the same computer), **#236** (the elevated gate's procedure), **#237** (stale citations), **#238** (a line of ingest's log that is never
written), **#239** (the pools wait for ever), **#240** (an agent that does not start after a reboot), **#241** (the licence and data agreement drafts
know Windows alone). **Open: 53**, with 7 in *Post-pilot*.

## How Session 131 resumes

What is private (names, addresses, the kit's folders) is in the auto-memory entry *Own servers first* and in `C:\tmp\s130\RESUME.md`.

1. **The server.** He brings the two DNS records. Then the installation, **step by step in the chat and not as a file to read** (his words), from the
   guide of his private kit, from its part C on. Then the HP, and days later the ASUS, whose old agent's folder is moved first.
2. **Part C:** the second review round, on the fixes of the first alone; the local gate on its head; its pull request, where the tests run on GitHub's two systems for the first
   time; and its landing.
3. **The Linux agent on the server of CyberGuard,** with his yes to that step (linux_ac_014), and after a quiet week on his three, one at a time: the
   people who enter them are told first.
4. **The next elevated gate** closes #230 with a green run, by the changed script (#236), and can carry #224.
5. **When it comes:** TensorX's answer in writing, and then #227 and ADR-0024 §8. **Later:** the project consolidated, and the investigator.
