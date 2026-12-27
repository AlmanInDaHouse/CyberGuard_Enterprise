"use client";

import { AnotherModel, EvaluationFacts, Recipient } from "@/components/ai-facts";
import { AuthenticatorCode, CODES_LIMITED, CODE_REFUSED } from "@/components/authenticator-code";
import { Timestamp } from "@/components/ui/badges";
import { Button } from "@/components/ui/button";
import {
  AI_FORM_VERSION,
  type AiAdmin,
  type AiPrice,
  type AiState,
  EXAMPLE,
  amount,
  isOvhcloud,
  notPassed,
} from "@/lib/api/ai";
import { postJson } from "@/lib/client-post";
import { useRouter } from "next/navigation";
import { type FormEvent, type ReactNode, useEffect, useId, useState } from "react";

// SPEC-039 §Operational §6 and §7: what an admin does on the page *AI*. The triage goes on with a
// form that names all that is accepted and asks for a fresh code, and off with one press. The form
// sends the address, the model and the versions that it shows, so that what is accepted is what was
// read. A change of what the form says raises `AI_FORM_VERSION`, here and in the api.

const errorOf = (body: unknown): string | undefined => {
  const error = (body as { error?: unknown } | undefined)?.error;
  return typeof error === "string" ? error : undefined;
};

/** What the form says for a refusal, and whether the page is read again for it. */
function refusal(status: number, code: string | undefined): { text: string; reload: boolean } {
  if (code === "totp_rejected") return { text: `${CODE_REFUSED}.`, reload: false };
  if (status === 429) return { text: `${CODES_LIMITED}.`, reload: false };
  if (status === 400) {
    return { text: "Choose a time zone and give the code's six digits.", reload: false };
  }
  if (status === 403) return { text: "The request was refused.", reload: false };
  if (status === 409) {
    const why: Record<string, string> = {
      changed:
        "What this form says has changed since this page was read, so the triage was not turned on. Read the form again before you confirm it.",
      not_passed: "This version's AI has not passed its evaluation, so it cannot be turned on.",
      no_sender:
        "The AI's programs on the server do not answer now, so the triage was not turned on.",
    };
    return { text: why[code ?? ""] ?? "The triage was not turned on.", reload: true };
  }
  return {
    text: "The server did not confirm it, and the triage may be on. Read its state above before you try again.",
    reload: true,
  };
}

/** The part of the form under a title of its own. */
function Term({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-1.5">
      <h3 className="font-bold">{title}</h3>
      {children}
    </div>
  );
}

/** What the recipient may do with what it receives (§Operational §6). OVHcloud's words are those
 *  that ADR-0024 §Context 3 read in its contract. */
function Terms({ ovhcloud }: { ovhcloud: boolean }) {
  return ovhcloud ? (
    <p>
      The address is OVHcloud's. Its contract, read on 2026-12-26, says where it runs, "in
      Datacentres located in the European Union", and what it keeps, "Inputs and Outputs: no
      storage". It keeps a log of the calls, without their content, for a year. It does not train on
      what it receives.
    </p>
  ) : (
    <p className="cg-notice">
      CyberGuard has not read this recipient's terms. Read where it runs, what it keeps and whether
      it trains on what it receives before you confirm.
    </p>
  );
}

/** The time zones the browser knows, its own among them. */
function zones(own: string): string[] {
  return [...new Set([...Intl.supportedValuesOf("timeZone"), "UTC", own])].sort();
}

function TurnOnForm({
  ai,
  address,
  model,
  dataVersion,
  onDone,
}: {
  ai: AiState;
  address: string;
  model: string;
  dataVersion: number;
  onDone: () => void;
}) {
  const router = useRouter();
  const id = useId();
  const [timeZone, setTimeZone] = useState("");
  const [known, setKnown] = useState<string[]>([]);
  const [code, setCode] = useState("");
  const [pending, setPending] = useState(false);
  const [refused, setRefused] = useState<string | undefined>();
  const ovhcloud = isOvhcloud(address);

  // The browser's, once the page is there: the server that renders it has another.
  useEffect(() => {
    const own = new Intl.DateTimeFormat().resolvedOptions().timeZone;
    setKnown(zones(own));
    setTimeZone(own);
  }, []);

  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setPending(true);
    setRefused(undefined);
    const res = await postJson("/api/ai/switch", {
      on: true,
      address,
      model,
      data_version: dataVersion,
      form_version: AI_FORM_VERSION,
      time_zone: timeZone,
      totp_code: code,
    });
    setPending(false);
    setCode("");
    if (res.status === 401) return router.push("/login");
    if (res.status === 200) {
      onDone();
      router.refresh();
      return;
    }
    const said = refusal(res.status, errorOf(res.body));
    setRefused(said.text);
    if (said.reload) router.refresh();
  }

  return (
    <form
      aria-label="Turn the triage on"
      onSubmit={submit}
      className="flex max-w-[52rem] flex-col gap-5"
    >
      <p>
        With it on, CyberGuard sends a text about each new act of this org's computers to a model of
        another company, and marks the event with its answer. Read what you accept.
      </p>
      <Term title="Who receives it">
        <Recipient address={address} model={model} />
        <Terms ovhcloud={ovhcloud} />
      </Term>
      <Term title="How it was evaluated">
        {ai.evaluation !== null && <EvaluationFacts evaluation={ai.evaluation} />}
        {ai.model_is_the_evaluated === false && <AnotherModel />}
      </Term>
      <Term title="What leaves">
        <p>
          For each start of a program, opened connection and logon that is new, one text made of the
          words of a public list, of placeholders and of short numbers, and of nothing else, with
          the product's own questions. No name, address, SID or free text leaves: a placeholder says
          what kind of thing it stands for, how long it is, and whether it resembles a name of the
          list. An event that gives no such text is not sent.
        </p>
        <p>
          The texts still say what kind of programs the org runs, how many and at what part of the
          day, and that a text the list does not hold was there, by its length and its kind of
          characters.
        </p>
        <p>
          What can leave all the same: a word of the list, or a short number, that is a part of a
          password, where nothing says that it is one or after a blank in it.
        </p>
        <p>An invented example. {EXAMPLE.event} What leaves is this:</p>
        <figure aria-label="Example of a text that leaves" className="m-0">
          <pre
            translate="no"
            className="cg-data whitespace-pre-wrap break-all rounded border border-line bg-sunken p-2 text-[12px]"
          >
            {EXAMPLE.text}
          </pre>
        </figure>
      </Term>
      <Term title="What it costs">
        <p>
          The recipient charges for each text, and there is no ceiling: CyberGuard stops at no
          amount
          {ovhcloud
            ? ", and OVHcloud's account has none either"
            : ". Ask the recipient whether its account has one"}
          . With a price and an amount written on this page, the page says when the month passes it,
          and so does an email where the server sends email.
        </p>
      </Term>
      <Term title="What it may not be used for">
        <p>
          A rating judges acts and not people. It may not be used to evaluate workers. It closes,
          hides and orders nothing.
        </p>
      </Term>
      <div className="flex flex-wrap items-start gap-4">
        <label className="cg-label" htmlFor={`${id}-zone`}>
          Time zone
          <select
            id={`${id}-zone`}
            aria-describedby={`${id}-zone-note`}
            value={timeZone}
            onChange={(e) => setTimeZone(e.target.value)}
            className="cg-input w-64"
          >
            {timeZone === "" && <option value="">Choose one</option>}
            {known.map((z) => (
              <option key={z} value={z}>
                {z}
              </option>
            ))}
          </select>
        </label>
        <AuthenticatorCode
          id={`${id}-code`}
          value={code}
          onChange={setCode}
          className="cg-input w-40"
        />
      </div>
      <p id={`${id}-zone-note`} className="text-ink-muted">
        The time zone tells working hours, nights and weekends apart: a text says which of them the
        act was in.
      </p>
      {refused !== undefined && (
        <p role="alert" className="cg-refusal">
          {refused}
        </p>
      )}
      <Button type="submit" size="sm" className="w-fit" disabled={pending}>
        I have read it: turn the triage on
      </Button>
    </form>
  );
}

/** Why there is no form to turn it on, when there is none; null when nothing need be added. */
function whyNoForm(ai: AiState, admin: AiAdmin): string | null {
  if (ai.on) return null;
  if (notPassed(ai)) {
    return "In a version whose AI has not passed its evaluation, the triage can only be turned off.";
  }
  if (ai.state === "no_sender" && ai.state_since !== null) {
    return "The part of the AI that sends does not answer, so there is nothing to turn on now. Its log on the server says why.";
  }
  if (ai.state === "stores_silent") {
    return "The AI has not read for a time, so nothing can be turned on now. It can once it reads again.";
  }
  const { address, model, data_version: version } = admin;
  if (ai.state === "no_sender" || address === null || model === null || version === null) {
    return "There is nothing to turn on yet: the operator of the server writes the recipient's address, the model and the key first.";
  }
  if (admin.form_version !== AI_FORM_VERSION) {
    return "The server has a form of another version than this page: they are of two versions of CyberGuard. End the upgrade, and read this page again.";
  }
  return null;
}

/** The admin's key: the form while the triage is off and can go on, and the one press that turns it
 *  off while an admin's word has it on, whether or not it runs. */
export function AiSwitch({ ai, admin }: { ai: AiState; admin: AiAdmin }) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [said, setSaid] = useState<string | undefined>();
  const [refused, setRefused] = useState<string | undefined>();
  const why = whyNoForm(ai, admin);
  const { address, model, data_version: dataVersion } = admin;

  async function off() {
    setPending(true);
    setSaid(undefined);
    setRefused(undefined);
    const res = await postJson("/api/ai/switch", { on: false });
    setPending(false);
    if (res.status === 401) return router.push("/login");
    if (res.status === 200) {
      setSaid(
        "The triage is off. What waited is not sent, and the marks made stay for their time.",
      );
    } else {
      setRefused("The server did not confirm it: the triage may still be on. Try again.");
    }
    router.refresh();
  }

  return (
    <div className="cg-panel flex flex-col gap-4 p-4 text-[13px]">
      <output className={said === undefined ? "sr-only" : "block font-semibold"}>{said}</output>
      {ai.on && address !== null && model !== null && (
        <div className="flex flex-col gap-2">
          <p>A text about each new act of this org's computers goes to:</p>
          <Recipient address={address} model={model} />
        </div>
      )}
      {(ai.on || ai.switched?.on === true) && (
        <div className="flex flex-col gap-2">
          <p>
            Turning it off needs no code and takes effect at once: at most 8 texts already on their
            way end.
          </p>
          <Button
            variant="danger"
            size="sm"
            className="w-fit"
            disabled={pending}
            onClick={() => void off()}
          >
            Turn the triage off
          </Button>
          {refused !== undefined && (
            <p role="alert" className="cg-refusal">
              {refused}
            </p>
          )}
        </div>
      )}
      {why !== null && <p>{why}</p>}
      {!ai.on && why === null && address !== null && model !== null && dataVersion !== null && (
        <TurnOnForm
          ai={ai}
          address={address}
          model={model}
          dataVersion={dataVersion}
          onDone={() => setSaid("The triage is on. The first marks come within minutes.")}
        />
      )}
    </div>
  );
}

/** What a million tokens cost, and the amount that a month is not expected to pass. */
export function AiPriceForm({ price }: { price: AiPrice | null }) {
  const router = useRouter();
  const id = useId();
  const [input, setInput] = useState(price?.input_per_million ?? "");
  const [output, setOutput] = useState(price?.output_per_million ?? "");
  const [currency, setCurrency] = useState(price?.currency ?? "USD");
  const [notice, setNotice] = useState(price?.notice_amount ?? "");
  const [pending, setPending] = useState(false);
  const [said, setSaid] = useState<string | undefined>();
  const [refused, setRefused] = useState<string | undefined>();

  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setSaid(undefined);
    setRefused(undefined);
    const inPrice = amount(input, 6);
    const outPrice = amount(output, 6);
    if (inPrice === null || outPrice === null) {
      return setRefused("Give each price as a number, with at most 6 decimals.");
    }
    const none = notice.trim() === "";
    const noticeAmount = none ? null : amount(notice, 2);
    if (!none && (noticeAmount === null || Number(noticeAmount) === 0)) {
      return setRefused(
        "Give the amount as a number above zero, with at most 2 decimals, or leave it empty for none.",
      );
    }
    setPending(true);
    const res = await postJson("/api/ai/price", {
      input_per_million: inPrice,
      output_per_million: outPrice,
      currency,
      notice_amount: noticeAmount,
    });
    setPending(false);
    if (res.status === 401) return router.push("/login");
    if (res.status === 200) {
      setSaid("The price was written.");
      router.refresh();
      return;
    }
    setRefused(
      res.status === 400
        ? "The server did not take these amounts."
        : res.status === 403
          ? "The request was refused."
          : "The server did not confirm it. Read the page again to see whether the price was written.",
    );
  }

  const field = (label: string, value: string, set: (v: string) => void, key: string) => (
    <label className="cg-label" htmlFor={`${id}-${key}`}>
      {label}
      <input
        id={`${id}-${key}`}
        inputMode="decimal"
        value={value}
        onChange={(e) => set(e.target.value)}
        className="cg-input cg-input-sm cg-data w-44"
      />
    </label>
  );

  return (
    <form
      aria-label="Price"
      onSubmit={submit}
      className="cg-panel flex flex-col gap-4 p-4 text-[13px]"
    >
      {price !== null && (
        <p className="text-ink-muted">
          Written at <Timestamp value={price.at} />.
        </p>
      )}
      <div className="flex flex-wrap items-end gap-4">
        {field("A million tokens in", input, setInput, "in")}
        {field("A million tokens out", output, setOutput, "out")}
        <label className="cg-label" htmlFor={`${id}-currency`}>
          Currency
          <select
            id={`${id}-currency`}
            value={currency}
            onChange={(e) => setCurrency(e.target.value)}
            className="cg-input cg-input-sm w-24"
          >
            <option value="EUR">EUR</option>
            <option value="USD">USD</option>
          </select>
        </label>
        {field("Monthly amount to be told of", notice, setNotice, "notice")}
      </div>
      <p className="text-ink-muted">
        The price is the recipient's: read it in its price list. When the month passes the amount,
        this page says so, and one email where the server sends email. Nothing stops for it. Without
        an amount neither says anything.
      </p>
      <output className={said === undefined ? "sr-only" : "block font-semibold"}>{said}</output>
      {refused !== undefined && (
        <p role="alert" className="cg-refusal">
          {refused}
        </p>
      )}
      <Button type="submit" variant="secondary" size="sm" className="w-fit" disabled={pending}>
        Write the price
      </Button>
    </form>
  );
}
