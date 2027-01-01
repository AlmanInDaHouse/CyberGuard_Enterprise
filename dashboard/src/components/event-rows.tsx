import { AiMarks, EventAiMark } from "@/components/ai-marks";
import { EventCommandLine } from "@/components/command-lines";
import { EndProcess } from "@/components/end-process";
import { EmptyState } from "@/components/incidents-table";
import {
  type ExplorerEvent,
  activityName,
  className,
  eventsHref,
  hostWindow,
  logonOutcomeText,
  logonServiceName,
} from "@/lib/api/events";
import { type KnownHost, isStart } from "@/lib/api/response";
import type { ReactNode } from "react";

// SPEC-032 §Operational §6, the results: each row its time, its agent, its class, its activity and
// its class's members; a viewer's logon shows the uid, the api having withheld the name. A Linux
// logon says what it is in words, and not the numbers it is stored with (SPEC-042 §Operational §4). The
// pivots are links to `/events` whose address carries the mode, the agent, the range and a
// process's uid alone (§5). Used by `/events` and by an incident's Timeline tab. A process's start
// has *End process* for an admin or an analyst (SPEC-037 §Operational §10).

/** An address and its port, an IPv6 address in brackets. */
function endpoint(ip: string | null, port: number | null): string {
  const address = ip === null || ip === "" ? "—" : ip.includes(":") ? `[${ip}]` : ip;
  return port === null ? address : `${address}:${port}`;
}

/** A detail of a row: its caption and its value, when it has one. */
function Detail({ caption, children }: { caption: string; children: ReactNode }) {
  return (
    <span className="whitespace-nowrap">
      <span className="text-ink-faint">{caption} </span>
      <span className="cg-data">{children}</span>
    </span>
  );
}

/** The members of a process row. */
function ProcessMembers({ e }: { e: ExplorerEvent }) {
  return (
    <>
      <p className="font-semibold">{e.process_name || "—"}</p>
      <p className="cg-data break-all text-ink-muted">{e.image_file_name || "—"}</p>
      <p className="flex flex-wrap gap-x-4 gap-y-1 text-[12px]">
        <Detail caption="PID">{e.process_pid ?? "—"}</Detail>
        <Detail caption="Parent PID">{e.process_parent_pid ?? "—"}</Detail>
        {e.process_exit_code !== null && <Detail caption="Exit code">{e.process_exit_code}</Detail>}
        <Detail caption="Process uid">{e.process_uid || "—"}</Detail>
      </p>
    </>
  );
}

/** The members of a connection row. */
function NetworkMembers({ e }: { e: ExplorerEvent }) {
  return (
    <>
      <p className="cg-data font-semibold">
        {endpoint(e.src_ip, e.src_port)} → {endpoint(e.dst_ip, e.dst_port)}
      </p>
      <p className="flex flex-wrap gap-x-4 gap-y-1 text-[12px]">
        <Detail caption="Protocol">{e.net_protocol || "—"}</Detail>
        <Detail caption="Direction">{e.net_direction || "—"}</Detail>
        <Detail caption="PID">{e.process_pid ?? "—"}</Detail>
        <Detail caption="Process uid">{e.process_uid || "—"}</Detail>
      </p>
    </>
  );
}

/** `value`, or null when there is none: a logon writes `-` for what it does not know. */
const known = (value: string | null): string | null =>
  value === null || value === "" || value === "-" ? null : value;

/** What a Windows logon says beside its user: its type, its status with its codes, where from, how and
 *  whether it was elevated. */
function WindowsLogon({ e }: { e: ExplorerEvent }) {
  return (
    <>
      <Detail caption="Logon type">{e.logon_type_id ?? "—"}</Detail>
      <Detail caption="Status">
        {e.status_id ?? "—"}
        {e.status_code ? ` ${e.status_code}` : ""}
        {e.status_detail ? ` ${e.status_detail}` : ""}
      </Detail>
      <Detail caption="From">
        {e.src_ip || "—"}
        {e.src_hostname ? ` (${e.src_hostname})` : ""}
      </Detail>
      <Detail caption="Protocol">{e.auth_protocol || e.auth_protocol_id || "—"}</Detail>
      {e.elevated_token !== null && (
        <Detail caption="Elevated">{e.elevated_token ? "yes" : "no"}</Detail>
      )}
    </>
  );
}

/** What a Linux logon says beside its user: SSH or sudo and how it ended; for sudo the account it turns
 *  into, when the answer holds it (an admin's and an analyst's), and else where from and how. */
function LinuxLogon({ e, service }: { e: ExplorerEvent; service: string }) {
  return (
    <>
      <span className="font-medium">{logonServiceName(service)}</span>
      <span>{logonOutcomeText(e)}</span>
      {service === "sudo" ? (
        e.logon_target_user !== null && (
          <Detail caption="to">{known(e.logon_target_user) ?? "—"}</Detail>
        )
      ) : (
        <>
          <Detail caption="From">{e.src_ip || "—"}</Detail>
          <Detail caption="Method">{known(e.auth_protocol) ?? "—"}</Detail>
        </>
      )}
    </>
  );
}

/** The members of a logon row: the user's domain and name when the answer holds them (an
 *  admin's and an analyst's), its uid always. A name that is not known stays as `-` beside a
 *  domain that is, which only a logon of Windows has. */
function LogonMembers({ e }: { e: ExplorerEvent }) {
  const domain = known(e.user_domain);
  const user = e.user_name && domain !== null ? `${domain}\\${e.user_name}` : known(e.user_name);
  return (
    <>
      <p className="font-semibold">
        {user !== null && <span className="cg-data">{user}</span>}{" "}
        <span className="cg-data text-ink-muted">{known(e.user_uid) ?? "—"}</span>
      </p>
      <p className="flex flex-wrap gap-x-4 gap-y-1 text-[12px]">
        {e.logon_service ? <LinuxLogon e={e} service={e.logon_service} /> : <WindowsLogon e={e} />}
      </p>
    </>
  );
}

function Members({ e }: { e: ExplorerEvent }) {
  if (e.class_uid === 1007) return <ProcessMembers e={e} />;
  if (e.class_uid === 4001) return <NetworkMembers e={e} />;
  if (e.class_uid === 3002) return <LogonMembers e={e} />;
  return <span className="text-ink-faint">—</span>;
}

/** A row's pivots: its agent's timeline at its time ±30 minutes, and, with a process uid, that
 *  process's search over `range`, the page's. */
function Pivots({ e, range }: { e: ExplorerEvent; range: { from: string; to: string } | null }) {
  return (
    <div className="flex flex-col items-start gap-1 text-[12px]">
      <a
        className="cg-link whitespace-nowrap"
        href={eventsHref({ mode: "timeline", agent_id: e.agent_id, ...hostWindow(e.event_time) })}
      >
        This host ±30 minutes
      </a>
      {e.process_uid && range !== null && (
        <a
          className="cg-link whitespace-nowrap"
          href={eventsHref({ mode: "search", process_uid: e.process_uid, ...range })}
        >
          This process
        </a>
      )}
    </div>
  );
}

/**
 * The rows of a page of events. `evidence` holds the event ids an incident's alerts cite, each
 * marked; `range` is the page's, for the process pivot. With `canOrder`, a process's start can be
 * ended, on the host that `hosts` names by its agent's id, when the page knows it. Each event the AI has read has its mark, and, with `canCopy`,
 * the way to what was sent for it (SPEC-039 §Operational §11). With `canReadLines`, a process's start
 * has the button that shows its command line (SPEC-041 §Operational §6); `ofIncident` says that the rows
 * are an incident's.
 */
export function EventRows({
  items,
  range,
  evidence,
  canOrder = false,
  canCopy = false,
  canReadLines = false,
  ofIncident = false,
  hosts = {},
}: {
  items: ExplorerEvent[];
  range: { from: string; to: string } | null;
  evidence?: ReadonlySet<string>;
  canOrder?: boolean;
  canCopy?: boolean;
  canReadLines?: boolean;
  ofIncident?: boolean;
  hosts?: Readonly<Record<string, KnownHost>>;
}) {
  if (items.length === 0) {
    return <EmptyState testId="explorer-empty">No events in the range.</EmptyState>;
  }
  return (
    <AiMarks events={items.map(({ agent_id, event_id }) => ({ agent_id, event_id }))}>
      <div className="cg-panel overflow-x-auto">
        <table data-testid="explorer-table" className="cg-table">
          <thead>
            <tr>
              <th>Time (UTC)</th>
              <th>Agent</th>
              <th>Class</th>
              <th>Activity</th>
              <th>Event</th>
              <th>Pivot</th>
            </tr>
          </thead>
          <tbody>
            {items.map((e) => {
              const marked = evidence?.has(e.event_id) ?? false;
              return (
                <tr
                  key={e.event_id}
                  data-testid="explorer-row"
                  data-evidence={marked ? "true" : undefined}
                  translate="no"
                  className={marked ? "bg-accent/10" : undefined}
                >
                  <td className="w-[1%]">
                    <span className="cg-data whitespace-nowrap">{e.event_time}</span>
                    {marked && (
                      <span className="cg-eyebrow mt-1 block text-[10px] text-accent">
                        Evidence
                      </span>
                    )}
                  </td>
                  <td className="cg-data text-[12px] text-ink-muted">{e.agent_id}</td>
                  <td>{className(e.class_uid)}</td>
                  <td>{activityName(e.class_uid, e.activity_id)}</td>
                  <td>
                    <div className="flex min-w-[18rem] flex-col gap-1">
                      <Members e={e} />
                      <EventAiMark
                        event={{ agent_id: e.agent_id, event_id: e.event_id }}
                        canCopy={canCopy}
                      />
                      {canReadLines && isStart(e) && (
                        <EventCommandLine event={e} ofIncident={ofIncident} />
                      )}
                      {canOrder && isStart(e) && <EndProcess event={e} host={hosts[e.agent_id]} />}
                    </div>
                  </td>
                  <td>
                    <Pivots e={e} range={range} />
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </AiMarks>
  );
}
