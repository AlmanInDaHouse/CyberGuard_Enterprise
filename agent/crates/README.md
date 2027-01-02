# Agent crates

Placeholders for a split of the CyberGuard agent in crates. None holds code: the agent is [`cg-agent`](../cg-agent/).

| Crate | Purpose |
|---|---|
| [`cg-agent-core/`](cg-agent-core/) | Cross-platform runtime. |
| [`cg-agent-windows/`](cg-agent-windows/) | Windows platform crate. |
| [`cg-agent-linux/`](cg-agent-linux/) | Empty, and it stays so: the code for Linux is `cg-agent`'s. |
| [`cg-agent-cli/`](cg-agent-cli/) | CLI / installer crate. |
