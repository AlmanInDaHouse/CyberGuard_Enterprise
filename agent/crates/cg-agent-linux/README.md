# cg-agent-linux

Empty, and it stays so ([ADR-0025](../../../docs/adr/0025-linux-agent.md) §1). The agent for Linux is `cg-agent` itself, since what enrolls, signs and delivers is already there: its code for Linux is in [`agent/cg-agent/src/linux/`](../../cg-agent/src/linux/), and what builds its package is in [`deploy/linux/`](../../../deploy/linux/) ([SPEC-043](../../../docs/specs/SPEC-043-linux-agent.md)).

It reads the logons by SSH and the uses of sudo in the system's journal. Starts of programs and connections wait for a test and an ADR of their own (ADR-0025 §10).

Its operator's guide is [`docs/operations/linux-agent.md`](../../../docs/operations/linux-agent.md).
