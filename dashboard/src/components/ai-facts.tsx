import { type AiState, countsByReason, figureLines, reasonText } from "@/lib/api/ai";

// SPEC-039 §Operational §6 and §11: what the page *AI*, the admin's form and a computer's page say
// alike.

/** What is said where the model in use is not the one of the record (§Operational §6). */
export function AnotherModel() {
  return (
    <p className="cg-notice">
      This model is not the one that was evaluated. It is used all the same: nobody has measured how
      well it rates.
    </p>
  );
}

/** The counts of a set of reasons, the most first. */
export function CountsByReason({ counts }: { counts: Record<string, number> }) {
  return (
    <ul className="flex flex-col gap-1">
      {countsByReason(counts).map(([reason, n]) => (
        <li key={reason} className="grid grid-cols-[4.5rem_1fr] gap-3">
          <span className="cg-data text-right font-semibold">{n.toLocaleString("en-US")}</span>
          <span>{reasonText(reason)}</span>
        </li>
      ))}
    </ul>
  );
}

/** A name beside its value; on a narrow window, over it. */
const facts = "grid grid-cols-1 gap-x-6 gap-y-1 sm:grid-cols-[auto_minmax(0,1fr)]";

/** Who receives the texts, an admin's to read: in the form, and while the triage is on. */
export function Recipient({ address, model }: { address: string; model: string }) {
  return (
    <dl className={facts}>
      <dt className="text-ink-muted">Address</dt>
      <dd translate="no" className="cg-data m-0 break-words">
        {address}
      </dd>
      <dt className="text-ink-muted">Model</dt>
      <dd translate="no" className="cg-data m-0 break-words">
        {model}
      </dd>
    </dl>
  );
}

/** The record's date, model and figures, on the page and in the admin's form. */
export function EvaluationFacts({
  evaluation,
}: { evaluation: NonNullable<AiState["evaluation"]> }) {
  return (
    <dl className={facts}>
      <dt className="text-ink-muted">Date</dt>
      <dd translate="no" className="cg-data m-0">
        {evaluation.date}
      </dd>
      <dt className="text-ink-muted">Model</dt>
      <dd translate="no" className="cg-data m-0 break-words">
        {evaluation.model}
      </dd>
      {figureLines(evaluation.figures ?? {}).map(([name, value]) => (
        <div key={name} className="contents">
          <dt className="max-w-[24rem] text-ink-muted">{name}</dt>
          <dd className="m-0">{value}</dd>
        </div>
      ))}
    </dl>
  );
}
