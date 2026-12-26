import type { ClickHouseClient } from "@clickhouse/client";
import { FINAL_EXCEPTION_AS_ROW, clickHouseRows } from "../clickhouse-rows.js";
import { ConflictError, NotFoundError } from "../errors.js";
import { fromStore } from "../stores.js";
import type { KillParams } from "./command.js";

/**
 * SPEC-037 §Operational §2 — the process a kill ends, read from the event of its start by the
 * session's org and the event's id, as the drill reads its events: the request names an event and
 * never a pid or a path. The event is what ingest stored (the threat model's R20).
 */

/** Process Activity, and its Launch. */
const PROCESS = 1007;
const LAUNCH = 1;

/** An image in the form Windows' programs use, on a drive or a share, which is how the agent writes
 *  the one it compares (SPEC-017 capture_ac_012). One it could not translate keeps its device form,
 *  and a process with no file has a name alone. */
const WIN32_PATH = /^(?:[A-Za-z]:|\\)\\/;

interface EventRow {
  agent_id: string;
  class_uid: number;
  activity_id: number;
  process_pid: number;
  image_file_name: string;
  /** Unix nanoseconds, decimal; null when the agent did not send it. */
  kernel_created_time: string | null;
}

/**
 * The agent and the process of the start `eventId` names. 404 for an event the org does not have,
 * and for an id more than one event carries: an agent chooses its events' ids, and one that copied
 * another's must not choose whose process ends. `409` when the event is no start (`not_a_launch`),
 * lacks the kernel's creation time (`no_kernel_time`) or its image is no Win32 path
 * (`no_win32_path`).
 */
export async function readLaunch(
  ch: ClickHouseClient,
  orgId: string,
  eventId: string,
): Promise<{ agentId: string; process: KillParams }> {
  // The time as text from ClickHouse on: a JavaScript number does not hold its nanoseconds.
  const rs = await fromStore(() =>
    ch.query({
      query: `
        SELECT toString(agent_id) AS agent_id, class_uid, activity_id, process_pid, image_file_name,
               toString(toUnixTimestamp64Nano(process_kernel_created_time)) AS kernel_created_time
        FROM cges_events FINAL
        WHERE org_id = {org:String}
          AND toString(event_id) = {id:String}
        LIMIT 2
      `,
      query_params: { org: orgId, id: eventId },
      format: "JSONEachRow",
      clickhouse_settings: FINAL_EXCEPTION_AS_ROW,
    }),
  );
  const [event, another] = await fromStore(() => clickHouseRows<EventRow>(rs));
  if (event === undefined || another !== undefined) throw new NotFoundError();
  if (event.class_uid !== PROCESS || event.activity_id !== LAUNCH) {
    throw new ConflictError("not a start", "not_a_launch");
  }
  if (event.kernel_created_time === null) {
    throw new ConflictError("no kernel creation time", "no_kernel_time");
  }
  // A NUL, which no path of Windows' has, cannot be stored in Postgres.
  const image = event.image_file_name;
  if (!WIN32_PATH.test(image) || image.includes(String.fromCharCode(0))) {
    throw new ConflictError("no Win32 path", "no_win32_path");
  }
  return {
    agentId: event.agent_id,
    process: {
      pid: event.process_pid,
      created_time: event.kernel_created_time,
      image_path: image,
    },
  };
}
