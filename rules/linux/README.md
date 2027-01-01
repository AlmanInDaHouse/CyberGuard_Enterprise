# Linux detection rules

None yet. The rules for Linux will be here, beside `rules/windows/`. The first ones are over the
logons by SSH and the uses of sudo that ingest already takes from an agent for Linux
([SPEC-042](../../docs/specs/SPEC-042-event-platform.md), *Open questions* 1;
[ADR-0025](../../docs/adr/0025-linux-agent.md), Open question 8).

Until then nothing reads this folder, the loader refuses a rule whose `logsource.product` is not
`windows`, and no rule of Windows reads an event of Linux: a rule reads the events of its own
platform alone.
