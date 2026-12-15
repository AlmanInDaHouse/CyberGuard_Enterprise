#!/usr/bin/env bash
# The server's side of E7, E10, E11 and E13 of step 7's validation plan
# (docs/product/validation-plan.md:420-430, :462-487, :508-517; The evidence, :253-274): what S
# holds of one agent, read and changed nothing. On S, as the account that runs the bundle's
# Docker Compose:
#
#   lab-server-reading.sh --lab-host <S's host name> --project-dir <the bundle's directory>
#     --evidence <folder> [--dry-run] <reading> <its options>
#
# The readings:
#   agents --hostname <name>
#       The agents Postgres holds for an endpoint's host name (ingest.agents): id, enrollment,
#       the token that enrolled it, last heartbeat, revocation, the process starts and the copy
#       signal (SPEC-025, Operational, item 6). E10 and E11: one row, no new enrollment; E13: no
#       copy signal after a sleep.
#   logons --agent-id <id> --from <ms> --to <ms>
#       The agent's Authentication (3002) rows of cges_events whose capture time falls in the
#       window. E7 and E13's controller, for compare-logons.mjs.
#   heartbeats --agent-id <id> --from <ms> --to <ms>
#       The agent's heartbeats that arrived in the window, each with the process start the
#       server computes from it, sent_at less uptime_seconds. E13's sleep and resume.
#   events --agent-id <id> --from <ms> --to <ms>
#       The agent's rows of cges_events by minute of capture and class, with the first and last
#       arrival of each. E13's sleep and resume: the events of the gap.
#   ingest-log --agent-id <id> --since <UTC time> [--until <UTC time>]
#       Ingest's log lines that name the agent (heartbeat accepted, refusals, agent duplicate
#       suspected), through docker compose logs.
#
# --from and --to are milliseconds since the epoch, as the endpoint's summary.json gives them;
# --since and --until are times such as 2026-12-19T10:00:00Z. The ClickHouse readings run as the
# bundle's administrator, cg_admin, in a read-only session, whose name and password the
# clickhouse container's environment gives clickhouse-client, as lab-export.sh does
# (services/ingest/bench/measure/lab-export.sh); the Postgres one as the image's superuser over
# its local socket, as deploy/docker/restore.sh:79 does, in a read-only transaction. No password
# appears in an argument. Each filter on a column runs in a subquery: an alias named like a
# column stands for that column in WHERE.
#
# Each reading writes <folder>/<reading>-<UTC stamp>.jsonl (.log for ingest-log) and a .cmd.txt
# beside it with the command and its exit code, and prints the rows. --dry-run prints the command
# and runs, reads and writes nothing. The lab guard refuses (3) unless --lab-host names this
# machine and /etc/cg-lab-host exists.
#
# Exit codes: 0 done, 1 failed, 2 usage, 3 refused.
set -euo pipefail

usage() {
  echo "usage: lab-server-reading.sh --lab-host <name> --project-dir <dir> --evidence <folder> [--dry-run] <reading> <options>" >&2
  echo "  readings: agents --hostname <name> | logons|heartbeats|events --agent-id <id> --from <ms> --to <ms>" >&2
  echo "            | ingest-log --agent-id <id> --since <UTC time> [--until <UTC time>]" >&2
  exit 2
}

lab_host=""
dir=""
evidence=""
dry_run=0
reading=""
hostname_arg=""
agent_id=""
from=""
to=""
since=""
until=""
while [ $# -gt 0 ]; do
  case "$1" in
    --lab-host) lab_host="${2-}"; shift 2 || usage ;;
    --project-dir) dir="${2-}"; shift 2 || usage ;;
    --evidence) evidence="${2-}"; shift 2 || usage ;;
    --dry-run) dry_run=1; shift ;;
    --hostname) hostname_arg="${2-}"; shift 2 || usage ;;
    --agent-id) agent_id="${2-}"; shift 2 || usage ;;
    --from) from="${2-}"; shift 2 || usage ;;
    --to) to="${2-}"; shift 2 || usage ;;
    --since) since="${2-}"; shift 2 || usage ;;
    --until) until="${2-}"; shift 2 || usage ;;
    agents | logons | heartbeats | events | ingest-log)
      [ -z "$reading" ] || usage
      reading="$1"
      shift
      ;;
    *) usage ;;
  esac
done

# The lab guard: before anything else is checked or run.
refuse() {
  echo "lab-server-reading.sh: refused: $*" >&2
  exit 3
}
marker=/etc/cg-lab-host
this_host="$(hostname 2> /dev/null || true)"
short_host="${this_host%%.*}"
[ -n "$lab_host" ] || refuse "--lab-host is required: the lab's scripts run on a lab machine alone"
[ "$lab_host" = "$this_host" ] || [ "$lab_host" = "$short_host" ] ||
  refuse "--lab-host $lab_host is not this machine ($this_host)"
[ -f "$marker" ] || refuse "$marker does not exist: this script runs on the lab's server alone"

[ -n "$reading" ] && [ -n "$dir" ] && [ -n "$evidence" ] || usage
uuid_re='^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
time_re='^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'
case "$reading" in
  agents)
    [[ "$hostname_arg" =~ ^[A-Za-z0-9._-]{1,63}$ ]] || { echo "lab-server-reading.sh: --hostname is the endpoint's host name" >&2; exit 2; }
    ;;
  logons | heartbeats | events)
    [[ "$agent_id" =~ $uuid_re ]] || { echo "lab-server-reading.sh: --agent-id is the agent's lowercase UUID" >&2; exit 2; }
    [[ "$from" =~ ^[0-9]{13}$ && "$to" =~ ^[0-9]{13}$ ]] || { echo "lab-server-reading.sh: --from and --to are milliseconds since the epoch" >&2; exit 2; }
    [ "$from" -lt "$to" ] || { echo "lab-server-reading.sh: --from is before --to" >&2; exit 2; }
    ;;
  ingest-log)
    [[ "$agent_id" =~ $uuid_re ]] || { echo "lab-server-reading.sh: --agent-id is the agent's lowercase UUID" >&2; exit 2; }
    [[ "$since" =~ $time_re ]] || { echo "lab-server-reading.sh: --since is a UTC time such as 2026-12-19T10:00:00Z" >&2; exit 2; }
    [ -z "$until" ] || [[ "$until" =~ $time_re ]] || { echo "lab-server-reading.sh: --until is a UTC time such as 2026-12-19T11:00:00Z" >&2; exit 2; }
    ;;
esac

ch=(docker compose exec -T clickhouse clickhouse-client --database cyberguard --readonly 1)
pg=(docker compose exec -T -e "PGOPTIONS=-c default_transaction_read_only=on -c TimeZone=UTC"
  postgres psql -U postgres -d cyberguard -X -q -A -t -v ON_ERROR_STOP=1)

case "$reading" in
  agents)
    sql="SELECT row_to_json(a) FROM (
  SELECT agent_id, org_id, hostname, platform, agent_version, enrolled_at, enrolled_by_token_id,
         expires_at, last_seen, revoked_at, revocation_reason, process_started_at,
         previous_process_started_at, duplicate_signal, duplicate_signal_at,
         pending_cert_pem IS NOT NULL AS renewal_pending
  FROM ingest.agents
  WHERE lower(hostname) = lower(:'host')
  ORDER BY enrolled_at
) a;"
    cmd=("${pg[@]}" -v "host=$hostname_arg")
    ext=jsonl
    ;;
  logons)
    sql="SELECT toString(event_time) AS time, status_id, logon_type_id, user_uid, user_name,
       user_domain, status_code, status_detail, auth_protocol, src_ip, src_hostname,
       elevated_token, toString(arrival) AS arrived_at
FROM (
  SELECT time AS event_time, status_id, logon_type_id, user_uid, user_name, user_domain,
         status_code, status_detail, auth_protocol, src_ip, src_hostname, elevated_token,
         arrived_at AS arrival
  FROM cges_events FINAL
  WHERE agent_id = {id:String} AND class_uid = 3002
    AND time >= fromUnixTimestamp64Milli({from:Int64})
    AND time < fromUnixTimestamp64Milli({to:Int64})
)
ORDER BY event_time
FORMAT JSONEachRow"
    cmd=("${ch[@]}" --param_id="$agent_id" --param_from="$from" --param_to="$to" --query "$sql")
    ext=jsonl
    ;;
  heartbeats)
    sql="SELECT toString(hb_arrival) AS arrived_at, sequence_number, toString(hb_inner) AS sent_at,
       toString(hb_outer) AS outer_sent_at, status, uptime_seconds,
       toString(subtractSeconds(hb_inner, uptime_seconds)) AS process_started_at
FROM (
  SELECT arrived_at AS hb_arrival, sequence_number, inner_sent_at AS hb_inner,
         outer_sent_at AS hb_outer, status, uptime_seconds
  FROM heartbeats
  WHERE agent_id = {id:String}
    AND arrived_at >= fromUnixTimestamp64Milli({from:Int64})
    AND arrived_at < fromUnixTimestamp64Milli({to:Int64})
)
ORDER BY hb_arrival
FORMAT JSONEachRow"
    cmd=("${ch[@]}" --param_id="$agent_id" --param_from="$from" --param_to="$to" --query "$sql")
    ext=jsonl
    ;;
  events)
    sql="SELECT toString(capture_minute) AS minute, class_uid, row_count,
       toString(first_arrival) AS first_arrival, toString(last_arrival) AS last_arrival
FROM (
  SELECT toStartOfMinute(time) AS capture_minute, class_uid, count() AS row_count,
         min(arrived_at) AS first_arrival, max(arrived_at) AS last_arrival
  FROM cges_events FINAL
  WHERE agent_id = {id:String}
    AND time >= fromUnixTimestamp64Milli({from:Int64})
    AND time < fromUnixTimestamp64Milli({to:Int64})
  GROUP BY capture_minute, class_uid
)
ORDER BY minute, class_uid
FORMAT JSONEachRow"
    cmd=("${ch[@]}" --param_id="$agent_id" --param_from="$from" --param_to="$to" --query "$sql")
    ext=jsonl
    ;;
  ingest-log)
    sql=""
    cmd=(docker compose logs --no-color --since "$since")
    [ -z "$until" ] || cmd+=(--until "$until")
    cmd+=(ingest)
    ext=log
    ;;
esac

if [ "$dry_run" -eq 1 ]; then
  echo "[dry-run] in $dir:"
  printf '[dry-run]  '
  printf ' %q' "${cmd[@]}"
  echo
  if [ -n "$sql" ]; then
    echo "[dry-run]   with, on standard input or as --query:"
    printf '%s\n' "$sql" | sed 's/^/[dry-run]     /'
  fi
  [ "$reading" != ingest-log ] || echo "[dry-run]   its lines filtered by: grep -F -- $agent_id"
  echo "[dry-run] it would write $evidence/$reading-<UTC stamp>.$ext and its .cmd.txt; nothing is run"
  exit 0
fi

[ -f "$dir/docker-compose.yml" ] || { echo "lab-server-reading.sh: $dir holds no docker-compose.yml" >&2; exit 2; }
mkdir -p "$evidence"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
out="$evidence/$reading-$stamp.$ext"
[ ! -e "$out" ] || { echo "lab-server-reading.sh: $out exists" >&2; exit 2; }
cd "$dir"

set +e
case "$reading" in
  agents)
    printf '%s\n' "$sql" | "${cmd[@]}" > "$out"
    code=$?
    ;;
  ingest-log)
    "${cmd[@]}" | grep -F -- "$agent_id" > "$out"
    statuses=("${PIPESTATUS[@]}")
    code=${statuses[0]}
    # grep exits 1 when no line names the agent: an empty reading, not a failure.
    [ "$code" -ne 0 ] || [ "${statuses[1]}" -le 1 ] || code=${statuses[1]}
    ;;
  *)
    "${cmd[@]}" > "$out"
    code=$?
    ;;
esac
set -e

{
  echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "host: $this_host"
  echo "project dir: $dir"
  printf 'command:'
  printf ' %q' "${cmd[@]}"
  echo
  [ -z "$sql" ] || printf 'query:\n%s\n' "$sql"
  echo "exit code: $code"
  echo "lines: $(wc -l < "$out")"
} > "$out.cmd.txt"
cat "$out"
echo "lab-server-reading.sh: $reading: exit code $code, $(wc -l < "$out") lines in $out" >&2
[ "$code" -eq 0 ] || exit 1
