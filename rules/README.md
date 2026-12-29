# Detection rules

Sigma-compatible detection rules consumed by the detection slice in [`services/ingest/src/detect/`](../services/ingest/src/detect/).

## Layout

| Subfolder | Purpose |
|---|---|
| [`windows/`](windows/) | Windows-targeted rules. |
| [`linux/`](linux/) | Linux-targeted rules. |
| [`network/`](network/) | Network-targeted rules. |
| [`tests/`](tests/) | Per-rule `.test.json` fixtures, and the ordinary command lines the whole set runs over. |

## Convention

Every rule file has a sibling `.test.json` in [`tests/`](tests/) containing input events and expected matches. CI blocks merges if a new rule has no test.

Every rule sets `cg_detection_source: rule` inside its `cg:` block (ADR-0012 §Compliance; ADR-0005 names the same concept `detection_source`). The loader rejects a rule without it, and any other value: `ml` and `hybrid` need a model pairing that no rule can carry. The full loader contract (id, level and severity, the `cg:` keys, the ATT&CK vocabulary) is SPEC-016 §Data contracts §1; SPEC-030 §Data contracts §3 to §5 add the categories, the fields and their types, the modifiers and the check that a rule tests a value; SPEC-034 §Data contracts §2 adds the correlations, and SPEC-040 §Data contracts §1 to §3 the command line.

Populated by the detection SPECs. SPEC-006 (Detection MVP) lands the first rule, [`windows/office_spawns_script_host.yml`](windows/office_spawns_script_host.yml), with its sibling fixture [`tests/office_spawns_script_host.test.json`](tests/office_spawns_script_host.test.json). SPEC-016 (rule set v1, MVP criterion 1) adds nine more `process_creation` rules in [`windows/`](windows/), each with its fixture. SPEC-030 makes the set 26 rules: eleven more `process_creation` rules, one `network_connection` rule and four `authentication` rules, each with its fixture and a positive and a false-positive scenario. SPEC-034 makes it 34, SPEC-035 46 and SPEC-040, with 23 rules over the command line, 69, each with the same three.
