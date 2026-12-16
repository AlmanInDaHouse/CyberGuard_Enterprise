#!/usr/bin/env bash
# The server's part of #61's and r's measurements in the lab (docs/product/validation-plan.md,
# *What Claude Code prepares*, P2.4): one agent's rows of cges_events in a window, every class,
# as JSON lines on standard output, for lab-analyze.ts. On S, as the account that runs the
# bundle's Docker Compose:
#
#   lab-export.sh --project-dir <the bundle's directory> --agent-id <id> --from <ms> --to <ms> > rows.jsonl
#
# --from and --to are the endpoint's run.json startMs and endMs: the endpoint's clock, which is
# also the clock of cges_events' `time`, the agent's capture time.
#
# It reads as the bundle's ClickHouse administrator, cg_admin, which reads every row, in a
# read-only session (readonly = 1). The api's user, cg_api, does not serve it: its row policy
# admits classes 1007, 4001 and 3002 alone, and the export reads every class
# (deploy/docker/clickhouse/initdb/10-users.sh). The administrator's name and password are the
# clickhouse container's environment (CLICKHOUSE_USER, CLICKHOUSE_PASSWORD), which
# clickhouse-client reads, as the bundle's initialisation does: no password is in a process's
# arguments on S. The filter on `time` runs in a subquery: an alias named like a column stands
# for that column in WHERE.
set -euo pipefail

usage() {
  echo "usage: lab-export.sh --project-dir <dir> --agent-id <id> --from <ms> --to <ms>" >&2
  exit 2
}

dir=""
id=""
from=""
to=""
while [ $# -gt 0 ]; do
  case "$1" in
    --project-dir) dir="${2-}" ;;
    --agent-id) id="${2-}" ;;
    --from) from="${2-}" ;;
    --to) to="${2-}" ;;
    *) usage ;;
  esac
  [ $# -ge 2 ] || usage
  shift 2
done
[ -n "$dir" ] && [ -n "$id" ] && [ -n "$from" ] && [ -n "$to" ] || usage
case "$from$to" in
  *[!0-9]*) echo "lab-export.sh: --from and --to are milliseconds since the epoch" >&2; exit 2 ;;
esac
case "$id" in
  *[!0-9a-fA-F-]*) echo "lab-export.sh: --agent-id is the agent's UUID" >&2; exit 2 ;;
esac

query="SELECT class_uid, activity_id, process_pid, process_uid, process_parent_pid,
       image_file_name, src_port, dst_port, net_direction, toString(event_time) AS time
FROM (
  SELECT class_uid, activity_id, process_pid, process_uid, process_parent_pid,
         image_file_name, src_port, dst_port, net_direction, time AS event_time
  FROM cges_events FINAL
  WHERE agent_id = {id:String}
    AND time >= fromUnixTimestamp64Milli({from:Int64})
    AND time < fromUnixTimestamp64Milli({to:Int64})
)
ORDER BY event_time
FORMAT JSONEachRow"

cd "$dir"
docker compose exec -T clickhouse clickhouse-client --database cyberguard --readonly 1 \
  --param_id="$id" --param_from="$from" --param_to="$to" --query "$query"
