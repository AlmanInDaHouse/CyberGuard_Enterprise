"use client";

import { EventRows } from "@/components/event-rows";
import { Button } from "@/components/ui/button";
import { canReadAi } from "@/lib/api/ai";
import { canReadLines } from "@/lib/api/command-lines";
import {
  EVENT_CLASSES,
  type ExplorerAddress,
  type ExplorerMode,
  type ExplorerPage,
  canFilterUserName,
  explorerMessage,
} from "@/lib/api/events";
import { type KnownHost, canOrder } from "@/lib/api/response";
import { postJson } from "@/lib/client-post";
import { type FormEvent, useEffect, useRef, useState } from "react";

// SPEC-032 §Operational §6: `/events`'s form and its results. The form posts to the handler of
// its mode, the filters in the body: none reaches a URL the browser sends or the page's address
// (§Operational §5). A search is run when the user posts the form, or once when the page opens on
// a pivot's address; never on a timer, since each search writes its audit row.

const MINUTE = 60_000;
const PRESETS = [
  { id: "15m", label: "Last 15 minutes", ms: 15 * MINUTE },
  { id: "1h", label: "Last hour", ms: 60 * MINUTE },
  { id: "1d", label: "Last day", ms: 24 * 60 * MINUTE },
  { id: "7d", label: "Last week", ms: 7 * 24 * 60 * MINUTE },
  { id: "custom", label: "Between two times", ms: 0 },
] as const;
type Preset = (typeof PRESETS)[number]["id"];

/** §Data contracts §1's filters the form gives, by parameter, with their labels. */
const FILTERS = [
  { name: "image", label: "Image", hint: "Part of the path, any case" },
  { name: "parent_image", label: "Parent image", hint: "Part of the parent's path" },
  { name: "ip", label: "Address", hint: "An address or a CIDR range" },
  { name: "port", label: "Port", hint: "1 to 65535" },
  { name: "process_uid", label: "Process uid", hint: "The whole uid" },
  { name: "logon_type_id", label: "Logon type", hint: "0 to 255" },
  { name: "user_uid", label: "User uid", hint: "The whole SID, or the number on Linux" },
] as const;
const USER_FILTERS = [
  { name: "user_name", label: "User name", hint: "The whole name, any case" },
  { name: "user_domain", label: "User domain", hint: "The whole domain, any case" },
] as const;
type FilterName = (typeof FILTERS)[number]["name"] | (typeof USER_FILTERS)[number]["name"];

type Result =
  | { kind: "idle" }
  | { kind: "loading" }
  | { kind: "page"; mode: ExplorerMode; body: Record<string, unknown>; page: ExplorerPage }
  | { kind: "refused"; message: string };

const HANDLER: Record<ExplorerMode, string> = {
  search: "/api/events/search",
  timeline: "/api/events/timeline",
};

function isPage(body: unknown): body is ExplorerPage {
  const b = body as Partial<ExplorerPage> | undefined;
  return typeof b === "object" && b !== null && Array.isArray(b.items);
}

export interface AgentOption extends KnownHost {
  agent_id: string;
}

const field = "cg-label";
const input = "cg-input cg-input-sm";

/**
 * The explorer, for a user of `userRole`. `agents` is the picker's list, an admin's and an
 * analyst's, which also names the host a process is ended on; `initial` is the page's address, which runs its search on opening when it names a
 * range (a pivot); `clock` gives the time the ranges *Last …* end at.
 */
export function EventExplorer({
  userRole,
  agents = null,
  initial,
  clock = Date.now,
}: {
  userRole: string;
  agents?: AgentOption[] | null;
  initial?: Partial<ExplorerAddress>;
  clock?: () => number;
}) {
  const pivot = initial?.from !== undefined && initial?.to !== undefined;
  const userFilters = canFilterUserName(userRole);
  const [mode, setMode] = useState<ExplorerMode>(initial?.mode ?? "search");
  const [preset, setPreset] = useState<Preset>(pivot ? "custom" : "1h");
  const [from, setFrom] = useState(initial?.from ?? "");
  const [to, setTo] = useState(initial?.to ?? "");
  const [agent, setAgent] = useState(initial?.agent_id ?? "");
  const [classes, setClasses] = useState<string[]>(initial?.class_uid ?? []);
  const [filters, setFilters] = useState<Partial<Record<FilterName, string>>>(
    initial?.process_uid === undefined ? {} : { process_uid: initial.process_uid },
  );
  const [result, setResult] = useState<Result>({ kind: "idle" });
  const opened = useRef(false);

  /** The range the form gives: the preset's, ending now, or the two times. */
  function range(): { from: string; to: string } {
    const chosen = PRESETS.find((p) => p.id === preset);
    if (chosen === undefined || chosen.id === "custom") return { from, to };
    const now = clock();
    return {
      from: new Date(now - chosen.ms).toISOString(),
      to: new Date(now).toISOString(),
    };
  }

  /** The handler's body: the members given, none empty. */
  function body(): Record<string, unknown> {
    const out: Record<string, unknown> = { ...range() };
    if (agent !== "") out.agent_id = agent;
    if (mode === "timeline") return out;
    if (classes.length > 0) out.class_uid = classes;
    for (const f of [...FILTERS, ...(userFilters ? USER_FILTERS : [])]) {
      const value = filters[f.name];
      if (value !== undefined && value !== "") out[f.name] = value;
    }
    return out;
  }

  async function run(of: ExplorerMode, sent: Record<string, unknown>): Promise<void> {
    setResult({ kind: "loading" });
    const res = await postJson(HANDLER[of], sent);
    if (res.status === 200 && isPage(res.body)) {
      setResult({ kind: "page", mode: of, body: sent, page: res.body });
      return;
    }
    const error = (res.body as { error?: unknown } | undefined)?.error;
    setResult({
      kind: "refused",
      message: explorerMessage(res.status, typeof error === "string" ? error : null),
    });
  }

  function submit(e: FormEvent<HTMLFormElement>): void {
    e.preventDefault();
    void run(mode, body());
  }

  // A pivot's address runs its search once, when the page opens.
  // biome-ignore lint/correctness/useExhaustiveDependencies: once, on opening, by design.
  useEffect(() => {
    if (opened.current || !pivot) return;
    opened.current = true;
    if (mode === "timeline" && agent === "") return;
    void run(mode, body());
  }, []);

  const busy = result.kind === "loading";

  return (
    <div className="flex flex-col gap-6">
      <form
        aria-label="Search the events"
        onSubmit={submit}
        className="cg-panel flex flex-col gap-4 p-4"
      >
        <fieldset className="flex flex-wrap items-center gap-4 text-[13px]">
          <legend className="sr-only">Mode</legend>
          {(
            [
              ["search", "Search"],
              ["timeline", "Host timeline"],
            ] as const
          ).map(([value, label]) => (
            <label key={value} className="flex items-center gap-1.5 font-semibold">
              <input
                type="radio"
                name="explorer-mode"
                value={value}
                checked={mode === value}
                onChange={() => setMode(value)}
              />
              {label}
            </label>
          ))}
        </fieldset>

        <div className="flex flex-wrap items-end gap-3">
          <label className={field} htmlFor="explorer-range">
            Range
            <select
              id="explorer-range"
              value={preset}
              onChange={(e) => setPreset(e.target.value as Preset)}
              className={`${input} min-w-[11rem]`}
            >
              {PRESETS.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.label}
                </option>
              ))}
            </select>
          </label>
          {preset === "custom" && (
            <>
              <label className={field} htmlFor="explorer-from">
                From (UTC)
                <input
                  id="explorer-from"
                  value={from}
                  onChange={(e) => setFrom(e.target.value)}
                  placeholder="2026-11-03T10:00:00.000Z"
                  className={`${input} cg-data w-[15rem]`}
                />
              </label>
              <label className={field} htmlFor="explorer-to">
                To (UTC)
                <input
                  id="explorer-to"
                  value={to}
                  onChange={(e) => setTo(e.target.value)}
                  placeholder="2026-11-03T11:00:00.000Z"
                  className={`${input} cg-data w-[15rem]`}
                />
              </label>
            </>
          )}
          <label className={field} htmlFor="explorer-agent">
            Agent
            <input
              id="explorer-agent"
              value={agent}
              onChange={(e) => setAgent(e.target.value)}
              list={agents === null ? undefined : "explorer-agents"}
              placeholder={mode === "timeline" ? "The agent's id" : "Any agent"}
              className={`${input} cg-data w-[22rem]`}
            />
          </label>
          {agents !== null && (
            <datalist id="explorer-agents">
              {agents.map((a) => (
                <option key={a.agent_id} value={a.agent_id}>
                  {a.hostname ?? a.agent_id}
                </option>
              ))}
            </datalist>
          )}
        </div>

        {mode === "search" && (
          <>
            <fieldset className="flex flex-wrap items-center gap-4 text-[13px]">
              <legend className="cg-eyebrow mb-1 text-[10px]">Classes (none: all three)</legend>
              {EVENT_CLASSES.map((c) => (
                <label key={c.id} className="flex items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={classes.includes(c.id)}
                    onChange={(e) =>
                      setClasses((was) =>
                        e.target.checked ? [...was, c.id] : was.filter((x) => x !== c.id),
                      )
                    }
                  />
                  {`${c.name} (${c.id})`}
                </label>
              ))}
            </fieldset>
            <div className="flex flex-wrap items-end gap-3">
              {[...FILTERS, ...(userFilters ? USER_FILTERS : [])].map((f) => (
                <label key={f.name} className={field} htmlFor={`explorer-${f.name}`}>
                  {f.label}
                  <input
                    id={`explorer-${f.name}`}
                    value={filters[f.name] ?? ""}
                    onChange={(e) => setFilters((was) => ({ ...was, [f.name]: e.target.value }))}
                    placeholder={f.hint}
                    // A SID is long, and so is what its field says that it takes.
                    className={`${input} cg-data ${f.name === "user_uid" ? "w-[20rem]" : "w-[13rem]"}`}
                  />
                </label>
              ))}
            </div>
          </>
        )}

        <div className="flex items-center gap-3">
          <Button type="submit" size="sm" disabled={busy}>
            {mode === "search" ? "Search" : "Show timeline"}
          </Button>
          <p className="cg-quiet text-[12px]">
            Each search is recorded in the audit log, with its filters.
          </p>
        </div>
      </form>

      {result.kind === "refused" && (
        <p role="alert" className="cg-refusal">
          {result.message}
        </p>
      )}
      {busy && <p className="cg-quiet">Searching…</p>}
      {result.kind === "page" && (
        <>
          <EventRows
            items={result.page.items}
            range={{ from: String(result.body.from), to: String(result.body.to) }}
            canOrder={canOrder(userRole)}
            canCopy={canReadAi(userRole)}
            canReadLines={canReadLines(userRole)}
            hosts={Object.fromEntries((agents ?? []).map((a) => [a.agent_id, a]))}
          />
          {result.page.next_cursor !== null && (
            <nav aria-label="Pages" className="flex items-center justify-end gap-2">
              <Button
                variant="secondary"
                size="sm"
                disabled={busy}
                onClick={() =>
                  void run(result.mode, { ...result.body, cursor: result.page.next_cursor })
                }
              >
                {result.mode === "search" ? "Older" : "Later"}
              </Button>
            </nav>
          )}
        </>
      )}
    </div>
  );
}
