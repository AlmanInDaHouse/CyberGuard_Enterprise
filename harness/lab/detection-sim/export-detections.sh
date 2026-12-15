#!/usr/bin/env bash
# E14: the detection simulator, its server part (harness/lab/detection-sim/README.md;
# docs/product/validation-plan.md, *The experiments*, :276, and *The evidence*, :253-274). On S,
# as the account that runs the bundle's Docker Compose, two minutes or more after simulate.ps1's
# run on an endpoint, with the line that run printed (its export-command.txt):
#
#   export-detections.sh --lab-host <S's name> --project-dir <the bundle's directory> \
#     --agent-id <id> --from <ms> --to <ms> --evidence <dir> [--dry-run]
#
# --from and --to are milliseconds since the epoch on the endpoint's clock, which is also the
# clock of an alert's event_time and of cges_events' time, the agent's capture time; the printed
# line widens the run's window by 300 s each side, ingest's dedup bucket.
#
# It writes, under --evidence, a new or empty folder:
#   detections.jsonl  one JSON object per line, by "kind": the agent; its alerts whose event_time
#                     falls in the window; the incidents that hold one of them; their playbook
#                     executions, each step's id, action, mode and outcome;
#   launches.jsonl    the agent's process launches in the window (cges_events, class 1007,
#                     activity 1), ClickHouse's JSONEachRow, which verify.mjs matches to the
#                     triggers' process ids and to the alerts' source events;
#   ingest.log        ingest's log over the window: the detection driver's errors, if any;
#   export.json       the window, the time the reads began and each file's SHA-256;
#   export.log        each step, with UTC timestamps.
#
# Both reads run as the api's runtime roles, through `docker compose exec`, each with its
# password from its own container's environment, so that no password is on a command line on S:
#   Postgres    cg_api: SELECT on ingest's alerts, incidents and playbook executions through
#               cg_incident_reader (services/ingest/src/db/migrations/0009_runtime_grants.ts) and
#               on the agents' columns the dashboard reads (0011_dashboard_rights.ts), in
#               read-only transactions (default_transaction_read_only), over the container's
#               loopback as docs/operations/forensic-verification.md reads the audit log;
#   ClickHouse  cg_api: readonly = 2, SELECT on cges_events, process rows alone
#               (deploy/docker/clickhouse/initdb/10-users.sh), all the triggers need; a
#               readonly = 2 user cannot pass --readonly, so none is passed.
#
# The guard: before anything else, --dry-run included, it refuses (3) unless --lab-host equals
# this host's name (uname -n) and the lab marker /etc/cg-lab-host exists. --dry-run prints each
# command and query and runs nothing.
#
# Exit codes: 0 done, 1 failed, 2 usage, 3 refused.
set -euo pipefail

LAB_MARKER=/etc/cg-lab-host
USAGE="usage: export-detections.sh --lab-host <S's name> --project-dir <dir> --agent-id <id> --from <ms> --to <ms> --evidence <dir> [--dry-run]"

lab_host=""
dir=""
id=""
from=""
to=""
evidence=""
dry=0
bad=""
while [ $# -gt 0 ]; do
  case "$1" in
    --lab-host | --project-dir | --agent-id | --from | --to | --evidence)
      if [ $# -lt 2 ]; then
        bad="$1 needs a value"
        break
      fi
      case "$1" in
        --lab-host) lab_host="$2" ;;
        --project-dir) dir="$2" ;;
        --agent-id) id="$2" ;;
        --from) from="$2" ;;
        --to) to="$2" ;;
        --evidence) evidence="$2" ;;
      esac
      shift 2
      ;;
    --dry-run)
      dry=1
      shift
      ;;
    *)
      bad="unknown argument $1"
      break
      ;;
  esac
done

refuse() {
  echo "export-detections.sh: refused: $*" >&2
  exit 3
}
usage() {
  echo "export-detections.sh: $*" >&2
  echo "$USAGE" >&2
  exit 2
}

# The guard, before anything else.
[ -n "$lab_host" ] || refuse "no --lab-host: give this lab server's name"
[ "$lab_host" = "$(uname -n)" ] || refuse "--lab-host $lab_host is not this host, $(uname -n)"
[ -f "$LAB_MARKER" ] || refuse "no lab marker $LAB_MARKER: this is not a lab machine"

[ -z "$bad" ] || usage "$bad"
if [ -z "$dir" ] || [ -z "$id" ] || [ -z "$from" ] || [ -z "$to" ] || [ -z "$evidence" ]; then
  usage "--project-dir, --agent-id, --from, --to and --evidence are required"
fi
case "$from$to" in
  *[!0-9]*) usage "--from and --to are milliseconds since the epoch" ;;
esac
[ "${#from}" -le 15 ] && [ "${#to}" -le 15 ] || usage "--from and --to are milliseconds since the epoch"
[ "$from" -lt "$to" ] || usage "--from is before --to"
[[ "$id" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]] ||
  usage "--agent-id is the agent's UUID"

# Postgres, as cg_api, its password from the postgres container's environment
# (deploy/docker/docker-compose.yml, the postgres service's CG_PG_API_PASSWORD). The script runs
# in the container; its $1 to $3 are the agent, --from and --to, checked above.
PG_SH='export PGPASSWORD="$CG_PG_API_PASSWORD"
export PGOPTIONS="-c default_transaction_read_only=on -c TimeZone=UTC -c statement_timeout=120000"
exec psql -X -q -A -t -h 127.0.0.1 -U cg_api -d cyberguard -v ON_ERROR_STOP=1 \
  -v agent="$1" -v from_ms="$2" -v to_ms="$3"'

# One JSON object per row and per line: json_build_object and jsonb_agg print one line each.
PG_SQL=$(
  cat << 'SQL'
SELECT json_build_object('kind', 'agent', 'agent_id', agent_id, 'hostname', hostname,
  'platform', platform, 'agent_version', agent_version, 'enrolled_at', enrolled_at,
  'last_seen', last_seen, 'revoked_at', revoked_at)
FROM ingest.agents
WHERE agent_id = :'agent'::uuid;

SELECT json_build_object('kind', 'alert', 'alert_id', alert_id, 'rule_id', rule_id,
  'title', title, 'severity_id', severity_id, 'final_score', final_score, 'status', status,
  'cg_detection_source', cg_detection_source, 'event_time', event_time,
  'created_at', created_at, 'source_events', source_events, 'dedup_key', dedup_key)
FROM ingest.alerts
WHERE agent_id = :'agent'::uuid
  AND event_time >= to_timestamp(:from_ms / 1000.0)
  AND event_time < to_timestamp(:to_ms / 1000.0)
ORDER BY event_time, alert_id;

SELECT json_build_object('kind', 'incident', 'incident_id', i.incident_id, 'title', i.title,
  'status', i.status, 'severity_id', i.severity_id, 'alert_ids', i.alert_ids,
  'cg_mitre', i.cg_mitre, 'window_start', i.window_start, 'created_at', i.created_at,
  'updated_at', i.updated_at)
FROM ingest.incidents i
WHERE i.agent_id = :'agent'::uuid
  AND i.alert_ids && ARRAY(
    SELECT a.alert_id FROM ingest.alerts a
    WHERE a.agent_id = :'agent'::uuid
      AND a.event_time >= to_timestamp(:from_ms / 1000.0)
      AND a.event_time < to_timestamp(:to_ms / 1000.0))
ORDER BY i.created_at, i.incident_id;

SELECT json_build_object('kind', 'playbook_execution', 'execution_id', p.execution_id,
  'incident_id', p.incident_id, 'playbook_id', p.playbook_id,
  'playbook_version', p.playbook_version, 'status', p.status, 'started_at', p.started_at,
  'finished_at', p.finished_at,
  'steps', (SELECT jsonb_agg(jsonb_build_object('step_id', s ->> 'step_id',
      'action', s ->> 'action', 'mode', s ->> 'mode', 'outcome', s ->> 'outcome'))
    FROM jsonb_array_elements(p.steps) AS s))
FROM ingest.playbook_executions p
WHERE p.incident_id IN (
  SELECT i.incident_id FROM ingest.incidents i
  WHERE i.agent_id = :'agent'::uuid
    AND i.alert_ids && ARRAY(
      SELECT a.alert_id FROM ingest.alerts a
      WHERE a.agent_id = :'agent'::uuid
        AND a.event_time >= to_timestamp(:from_ms / 1000.0)
        AND a.event_time < to_timestamp(:to_ms / 1000.0)))
ORDER BY p.started_at, p.execution_id;
SQL
)

# ClickHouse, as cg_api, its password from the clickhouse container's environment
# (CG_CH_API_PASSWORD), which clickhouse-client reads from CLICKHOUSE_USER and
# CLICKHOUSE_PASSWORD, as the bundle's initialisation does (10-users.sh). No alias is named like a
# column: an alias stands for the column of its name in WHERE.
CH_SH='export CLICKHOUSE_USER=cg_api
export CLICKHOUSE_PASSWORD="$CG_CH_API_PASSWORD"
exec clickhouse-client --database cyberguard \
  --param_id="$1" --param_from="$2" --param_to="$3" --query "$4"'

CH_QUERY="SELECT event_id, activity_id, process_pid, process_parent_pid, process_name,
       image_file_name, time
FROM cges_events FINAL
WHERE agent_id = {id:String}
  AND class_uid = 1007
  AND activity_id = 1
  AND time >= fromUnixTimestamp64Milli({from:Int64})
  AND time < fromUnixTimestamp64Milli({to:Int64})
ORDER BY time
FORMAT JSONEachRow"

since=$(date -u -d "@$((from / 1000))" +%Y-%m-%dT%H:%M:%SZ)
until=$(date -u -d "@$((to / 1000 + 1))" +%Y-%m-%dT%H:%M:%SZ)

if [ "$dry" -eq 1 ]; then
  echo "DRY: refuse unless docker is here and the bundle's postgres and clickhouse run in $dir"
  echo "DRY: refuse unless $evidence is new or empty"
  echo "DRY: cd $dir"
  echo "DRY: docker compose exec -T postgres sh -c \"\$PG_SH\" sh $id $from $to < (the SQL) > $evidence/detections.jsonl"
  printf '%s\n' "$PG_SH" | sed 's/^/DRY:   PG_SH  /'
  printf '%s\n' "$PG_SQL" | sed 's/^/DRY:   SQL    /'
  echo "DRY: docker compose exec -T clickhouse sh -c \"\$CH_SH\" sh $id $from $to \"\$CH_QUERY\" > $evidence/launches.jsonl"
  printf '%s\n' "$CH_SH" | sed 's/^/DRY:   CH_SH  /'
  printf '%s\n' "$CH_QUERY" | sed 's/^/DRY:   QUERY  /'
  echo "DRY: docker compose logs --no-color --since $since --until $until ingest > $evidence/ingest.log"
  echo "DRY: write $evidence/export.json and $evidence/export.log"
  exit 0
fi

command -v docker > /dev/null 2>&1 || refuse "no docker on this host"
[ -d "$dir" ] || usage "--project-dir $dir is not a directory"
mkdir -p "$evidence"
for f in detections.jsonl launches.jsonl ingest.log export.json export.log; do
  [ ! -e "$evidence/$f" ] || usage "$evidence/$f exists: give a new folder"
done
evidence=$(cd "$evidence" && pwd)

log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)" "$*" | tee -a "$evidence/export.log" >&2; }
trap 'log "failed at line $LINENO"; exit 1' ERR

cd "$dir"
running=$(docker compose ps --status running --services)
grep -qx postgres <<< "$running" || refuse "the bundle's postgres does not run in $dir"
grep -qx clickhouse <<< "$running" || refuse "the bundle's clickhouse does not run in $dir"

log "agent $id, window $from to $to ms ($since to $until)"
read_at_ms=$(date -u +%s%3N)
log "postgres: the agent, its alerts in the window, their incidents and playbook executions, as cg_api, read-only"
printf '%s\n' "$PG_SQL" |
  docker compose exec -T postgres sh -c "$PG_SH" sh "$id" "$from" "$to" > "$evidence/detections.jsonl"
log "postgres: $(wc -l < "$evidence/detections.jsonl" | tr -d ' ') lines"
log "clickhouse: the agent's process launches in the window, as cg_api"
docker compose exec -T clickhouse sh -c "$CH_SH" sh "$id" "$from" "$to" "$CH_QUERY" \
  > "$evidence/launches.jsonl"
log "clickhouse: $(wc -l < "$evidence/launches.jsonl" | tr -d ' ') lines"
docker compose logs --no-color --since "$since" --until "$until" ingest > "$evidence/ingest.log"
log "ingest's log: $(wc -l < "$evidence/ingest.log" | tr -d ' ') lines"

sha() { sha256sum "$1" | cut -d ' ' -f 1; }
printf '{"schema":"cg-lab-e14-export/1","lab_host":"%s","agent_id":"%s","from_ms":%s,"to_ms":%s,"read_at_ms":%s,"read_at_utc":"%s","detections_lines":%s,"launches_lines":%s,"detections_sha256":"%s","launches_sha256":"%s","ingest_log_sha256":"%s"}\n' \
  "$lab_host" "$id" "$from" "$to" "$read_at_ms" "$(date -u -d "@$((read_at_ms / 1000))" +%Y-%m-%dT%H:%M:%SZ)" \
  "$(wc -l < "$evidence/detections.jsonl" | tr -d ' ')" "$(wc -l < "$evidence/launches.jsonl" | tr -d ' ')" \
  "$(sha "$evidence/detections.jsonl")" "$(sha "$evidence/launches.jsonl")" "$(sha "$evidence/ingest.log")" \
  > "$evidence/export.json"
log "export: $evidence; on the operator's workstation: node verify.mjs --record triggers.json --export $evidence"
