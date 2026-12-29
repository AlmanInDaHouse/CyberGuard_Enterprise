/**
 * The detection slice's typed error: thrown when a rule, or a rule's `condition`, falls
 * outside the evaluator's supported subset (SPEC-015, as SPEC-030 §Data contracts §3 and
 * §4 and SPEC-040 §Data contracts §1 and §2 widen it) or the loader contract (SPEC-016
 * §Data contracts §1, SPEC-030 §5, SPEC-040 §3). The loader fails closed and names the offending
 * construct: a security evaluator that silently accepts a rule it cannot evaluate is worse
 * than one that does not detect.
 */
export class UnsupportedRuleError extends Error {
  /** The construct-specific part of the message, without the contract summary. */
  readonly detail: string;

  constructor(detail: string) {
    super(
      `unsupported rule — outside the SPEC-015 evaluator subset or the loader contract of SPEC-016, SPEC-030 and SPEC-040 (logsource windows / process_creation, network_connection or authentication; the fields of its category; the modifiers their types allow: exact match (no modifier), endswith, startswith, contains, cidr, exists, and contains|all on CommandLine; values of the field's type and range; a boolean condition over and/or/not/parentheses that needs a block that tests a value to match, and one that reads the line in a rule over CommandLine; a rule.<file name> id; the OCSF severity of its level; cg.cg_detection_source "rule"; ATT&CK tactic names and technique ids): ${detail}`,
    );
    this.name = "UnsupportedRuleError";
    this.detail = detail;
  }
}
