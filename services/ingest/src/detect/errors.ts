/**
 * The detection slice's typed error: thrown when a rule, or a rule's `condition`, falls
 * outside the evaluator's supported subset (SPEC-015) or the loader contract (SPEC-016
 * §Data contracts §1). The loader fails closed and names the offending construct: a
 * security evaluator that silently accepts a rule it cannot evaluate is worse than one
 * that does not detect.
 */
export class UnsupportedRuleError extends Error {
  /** The construct-specific part of the message, without the contract summary. */
  readonly detail: string;

  constructor(detail: string) {
    super(
      `unsupported rule — outside the SPEC-015 evaluator subset or the SPEC-016 loader contract (fields Image/ParentImage; modifiers exact match (no modifier), endswith, startswith, contains; a boolean condition over and/or/not/parentheses that needs at least one block to match; logsource windows / process_creation; a rule.<file name> id; the OCSF severity of its level; cg.cg_detection_source "rule"; ATT&CK tactic names and technique ids): ${detail}`,
    );
    this.name = "UnsupportedRuleError";
    this.detail = detail;
  }
}
