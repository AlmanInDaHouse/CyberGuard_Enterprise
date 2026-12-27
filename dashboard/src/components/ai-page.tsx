import { Section } from "@/components/agent-detail";
import { AiPriceForm, AiSwitch } from "@/components/ai-controls";
import { AnotherModel, CountsByReason, EvaluationFacts } from "@/components/ai-facts";
import { Timestamp } from "@/components/ui/badges";
import {
  type AiAdmin,
  type AiPrice,
  type AiSpent,
  type AiState,
  countsByReason,
  notPassed,
  stateWords,
} from "@/lib/api/ai";
import type { ReactNode } from "react";

// SPEC-039 §Operational §11: the page *AI*, an analyst's and an admin's: how the triage is, in the
// words of §Operational §5, what was not rated and why, and the record of this version's evaluation;
// for an admin, the switch, the spending and the price.

const panel = "cg-panel flex flex-col gap-3 p-4 text-[13px]";

/** Whether the triage is on for the org, since when and by whom. */
function OnOrOff({ ai }: { ai: AiState }) {
  const { switched } = ai;
  const act = switched !== null && (
    <>
      {" "}
      at <Timestamp value={switched.at} />
      {switched.by !== null && (
        <>
          {" "}
          by <span translate="no">{switched.by}</span>
        </>
      )}
    </>
  );
  if (ai.on) return <p>The triage is on for this org, turned on{act}.</p>;
  if (ai.confirm_again) {
    return (
      <p className="cg-notice">
        The recipient, the model or the kind of data that leaves has changed since an admin turned
        the triage on. It is off until an admin confirms it again.
      </p>
    );
  }
  if (switched === null) return <p>The triage is off: no admin of this org has turned it on.</p>;
  return switched.on ? (
    <p>An admin turned the triage on{act}. It does not run now.</p>
  ) : (
    <p>The triage is off, turned off{act}.</p>
  );
}

function State({ ai }: { ai: AiState }) {
  const words = stateWords(ai);
  return (
    <Section title="State">
      <div className={panel}>
        {notPassed(ai) ? (
          <p className="cg-notice">
            This version's AI has not passed its evaluation. It reads nothing and sends nothing, and
            no admin can turn it on. The marks made before stay for their time.
          </p>
        ) : (
          <p className={words.fault ? "cg-notice" : "font-semibold"}>
            <span>
              {words.text}
              {words.since !== null && (
                <>
                  {" "}
                  <Timestamp value={words.since} />
                </>
              )}
            </span>
          </p>
        )}
        <OnOrOff ai={ai} />
        {ai.model_changed_since !== null && (
          <p className="cg-notice">
            <span>
              The model has changed since <Timestamp value={ai.model_changed_since} />: it answers
              with another name, or it rates the invented events of each day in another way. The
              triage goes on.
            </span>
          </p>
        )}
        {ai.waiting !== null && ai.waiting > 0 && (
          <p>
            {ai.waiting === 1
              ? "1 event waits to be rated."
              : `${ai.waiting.toLocaleString("en-US")} events wait to be rated, the newest first.`}
          </p>
        )}
        <p className="text-ink-muted">
          The triage only marks. Rules raise the alerts, and nothing of CyberGuard waits for a mark.
        </p>
      </div>
    </Section>
  );
}

function NotRated({ days, counts }: { days: number; counts: Record<string, number> }) {
  const some = countsByReason(counts).length > 0;
  return (
    <Section title={`Not rated in the last ${days} days`}>
      <div className={panel}>
        {some ? (
          <CountsByReason counts={counts} />
        ) : (
          <p className="cg-quiet">None of the events that the AI read was left without a rating.</p>
        )}
      </div>
    </Section>
  );
}

function Evaluation({ ai }: { ai: AiState }) {
  return (
    <Section title="Evaluation">
      <div className={panel}>
        {ai.evaluation === null ? (
          <p className="cg-quiet">This version has no record of an evaluation.</p>
        ) : (
          <EvaluationFacts evaluation={ai.evaluation} />
        )}
        {ai.model_is_the_evaluated === false && <AnotherModel />}
      </div>
    </Section>
  );
}

function SpentRow({ name, spent, price }: { name: string; spent: AiSpent; price: AiPrice | null }) {
  const n = (value: number) => (
    <td className="cg-data text-right">{value.toLocaleString("en-US")}</td>
  );
  return (
    <tr>
      <th
        scope="row"
        className="border-line px-3 text-left font-semibold [tr:not(:last-child)>&]:border-b"
      >
        {name}
      </th>
      {n(spent.texts)}
      {n(spent.input_tokens)}
      {n(spent.output_tokens)}
      <td className="cg-data text-right">
        {price === null || spent.cost === null ? "—" : `${spent.cost} ${price.currency}`}
      </td>
    </tr>
  );
}

function Spending({
  price,
  spending,
  passed,
}: {
  price: AiPrice | null;
  spending: NonNullable<AiAdmin["spending"]>;
  /** The month passed the amount that an admin set: an email says it, and so does the page. */
  passed: boolean;
}) {
  const { today, month } = spending;
  return (
    <Section title="Spending">
      <div className={panel}>
        <div className="overflow-x-auto">
          <table className="cg-table">
            <thead>
              <tr>
                <th>UTC</th>
                <th className="text-right">Texts sent</th>
                <th className="text-right">Tokens in</th>
                <th className="text-right">Tokens out</th>
                <th className="text-right">Cost</th>
              </tr>
            </thead>
            <tbody>
              <SpentRow name="Today" spent={today} price={price} />
              <SpentRow name="This month" spent={month} price={price} />
            </tbody>
          </table>
        </div>
        {price !== null && passed && (
          <p className="cg-notice">
            This month has passed the amount of {price.notice_amount} {price.currency} that an admin
            set. Nothing stops for it.
          </p>
        )}
        {price === null && <p>The cost is not shown: no price has been written. Write it below.</p>}
        {month.estimated > 0 && (
          <p>
            The tokens of {month.estimated.toLocaleString("en-US")} of this month's texts are
            estimated, one for each 4 characters: the recipient sent no count.
          </p>
        )}
        <p className="text-ink-muted">
          The cost is these tokens at the last price written here. The recipient's invoice decides.
        </p>
      </div>
    </Section>
  );
}

export function AiView({ ai }: { ai: AiState }): ReactNode {
  const { admin, removal } = ai;
  return (
    <>
      {removal !== null && (
        <div data-testid="ai-removal" className="cg-notice">
          <p>
            <strong>The AI's key was removed</strong> at <Timestamp value={removal.removed_at} />.
            What was kept, the texts, their answers and the marks, is deleted on{" "}
            <span translate="no" className="cg-data">
              {removal.deleted_on}
            </span>
            . Putting the key back before that day keeps it.
          </p>
        </div>
      )}
      <State ai={ai} />
      {admin !== null && (
        <Section title="Switch">
          <AiSwitch ai={ai} admin={admin} />
        </Section>
      )}
      <NotRated days={ai.days} counts={ai.not_rated ?? {}} />
      <Evaluation ai={ai} />
      {admin !== null && (
        <>
          {admin.spending !== null && (
            <Spending
              price={admin.price}
              spending={admin.spending}
              passed={admin.amount_passed === true}
            />
          )}
          <Section title="Price">
            <AiPriceForm price={admin.price} />
          </Section>
        </>
      )}
    </>
  );
}
