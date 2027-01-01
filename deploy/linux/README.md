# The agent for Linux

What builds the agent for Linux ([SPEC-043](../../docs/specs/SPEC-043-linux-agent.md), [ADR-0025](../../docs/adr/0025-linux-agent.md)). [`recipe/`](recipe/) is the one recipe, for any machine with Docker: from the repository's root,

```sh
docker build -f deploy/linux/recipe/Dockerfile --output <directory> .
```

leaves `cg-agent`, one static executable for x86-64, in `<directory>`. It fails when that is not static, or takes anything but `--service` and `--enroll` ([`check.sh`](recipe/check.sh)). `rust-ci` runs it. Its package, with the unit, comes with part C of SPEC-043.
