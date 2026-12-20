#!/usr/bin/env bash
# The server's side of E7, E10, E11 and E13 of step 7's validation plan
# (docs/product/validation-plan.md:625-635, :667-692, :713-722; The evidence, :450-476): what S
# holds of one agent, read and changed nothing. On S, as root, which runs the bundle's Docker
# Compose: on H3, or, in the lab of 2026-12-20, in the WSL2 distribution cg-lab on H1
# (validation-plan.md:53-62), where it runs alike, its inputs the same:
#
#   sudo bash lab-server-reading.sh --params <S's parameter file> [--dry-run] <reading> <its options>
#
# The lab guard (validation-plan.md:843-869, P1.5 and P1.6) is ../h3/lab-lib.sh's, which
# harness/lab/server's scripts share: lab_guard S runs before any action, a dry run's included,
# and exits with code 2 and one line naming each reason:
# - the system is not Linux;
# - the lab mark /etc/cg-lab/lab-host.json, which Manuel creates on S and no script creates or
#   changes, does not exist, is not root's alone, or is not a JSON object whose "role" names S
#   (H3's names S and H3 together, cg-lab's S alone) and whose "computerName" is this machine's
#   (uname -n, compared without case; in cg-lab, the distribution's name as it prints it);
# - the parameter file is not given, does not exist, is not root's alone, is not a JSON object,
#   or is another machine's: its computerName is not this machine's name. It is S's file: H3's
#   one file on H3, cg-lab's own in cg-lab (../README.md, *The parameter files*).
# Then, before any action too, with exit code 2: the file lacks evidenceRoot, the folder the
# readings are written to, or s.bundleDir, the bundle's directory, or either is not an absolute
# path, evidenceRoot with a cg-lab, cglab or cg-evidence folder (../README.md, *The parameter
# files*); a real run is not root's; the evidence root exists and is a link or not root's alone
# (owner root, writable by root alone). The development host has no mark, in its Windows or in
# any WSL2 distribution of it but cg-lab, so the script refuses there.
#
# The readings:
#   agents --hostname <name>
#       The agents Postgres holds for an endpoint's host name (ingest.agents): id, enrollment,
#       the token that enrolled it, last heartbeat, revocation, the process starts and the copy
#       signal (SPEC-025, Operational, item 6); no key, certificate or token hash. E10 and E11:
#       one row, no new enrollment; E13: no copy signal after a sleep.
#   logons --agent-id <id> --from <ms> --to <ms>
#       The agent's Authentication (3002) rows of cges_events whose capture time falls in the
#       window. E7 and E13's controller, for compare-logons.mjs.
#   heartbeats --agent-id <id> --from <ms> --to <ms>
#       The agent's heartbeats that arrived in the window, each with the process start the
#       server computes from it, sent_at less uptime_seconds. E11's way back (heartbeats under
#       the same identity) and E13's sleep and resume.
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
# its local socket, as deploy/docker/restore.sh:79 does, in a read-only transaction (BEGIN
# TRANSACTION READ ONLY, and the session's default_transaction_read_only on). No password
# appears in an argument. Each filter on a column runs in a subquery: an alias named like a
# column stands for that column in WHERE.
#
# Each reading writes <evidenceRoot>/<reading>-<UTC stamp>.jsonl (.log for ingest-log) and a
# .cmd.txt beside it with the command and its exit code, mode 0600, and prints the rows; the
# evidence root, when absent, is made mode 0700 (../h3/lab-lib.sh's lab_evidence_root). --dry-run
# prints the command and runs, reads and writes nothing; the lab guard runs before it.
#
# Exit codes: 0 done, 1 failed, 2 refused (the usage, the mark, the parameter file, or a
# precondition), with one line naming the reason.
set -euo pipefail
umask 077
LAB_SCRIPT=lab-server-reading.sh
# shellcheck source=../h3/lab-lib.sh
. "$(dirname "$0")/../h3/lab-lib.sh"
LAB_ARGS=("$@")

# A usage error: one line, exit 2, as every refusal of the kit.
usage() {
  echo "lab-server-reading.sh: refused: usage: sudo bash lab-server-reading.sh --params <S's parameter file> [--dry-run] agents --hostname <name> | logons|heartbeats|events --agent-id <id> --from <ms> --to <ms> | ingest-log --agent-id <id> --since <UTC time> [--until <UTC time>]" >&2
  exit 2
}

this_host="$(uname -n 2> /dev/null || echo unknown)"
params=""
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
    --params) params="${2-}"; shift 2 || usage ;;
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

# The lab guard (../h3/lab-lib.sh), before any action: the mark names S and this machine, the
# parameter file is this machine's, and it holds the values the readings need.
lab_guard S "$params"
lab_param evidence evidenceRoot lab_is_lab_path "an absolute path with a cg-lab, cglab or cg-evidence folder"
lab_param dir s.bundleDir lab_is_path "the installed bundle's directory, an absolute path"

[ -n "$reading" ] || usage
uuid_re='^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
time_re='^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'
case "$reading" in
  agents)
    [[ "$hostname_arg" =~ ^[A-Za-z0-9._-]{1,63}$ ]] || { echo "lab-server-reading.sh: refused: --hostname is the endpoint's host name" >&2; exit 2; }
    ;;
  logons | heartbeats | events)
    [[ "$agent_id" =~ $uuid_re ]] || { echo "lab-server-reading.sh: refused: --agent-id is the agent's lowercase UUID" >&2; exit 2; }
    [[ "$from" =~ ^[0-9]{13}$ && "$to" =~ ^[0-9]{13}$ ]] || { echo "lab-server-reading.sh: refused: --from and --to are milliseconds since the epoch" >&2; exit 2; }
    [ "$from" -lt "$to" ] || { echo "lab-server-reading.sh: refused: --from is before --to" >&2; exit 2; }
    ;;
  ingest-log)
    [[ "$agent_id" =~ $uuid_re ]] || { echo "lab-server-reading.sh: refused: --agent-id is the agent's lowercase UUID" >&2; exit 2; }
    [[ "$since" =~ $time_re ]] || { echo "lab-server-reading.sh: refused: --since is a UTC time such as 2026-12-19T10:00:00Z" >&2; exit 2; }
    [ -z "$until" ] || [[ "$until" =~ $time_re ]] || { echo "lab-server-reading.sh: refused: --until is a UTC time such as 2026-12-19T11:00:00Z" >&2; exit 2; }
    ;;
esac
# A real run is root's, as every script on S is (../h3/lab-lib.sh's lab_require_root); a dry run
# reads nothing.
LAB_DRY_RUN=$dry_run
lab_require_root

ch=(docker compose exec -T clickhouse clickhouse-client --database cyberguard --readonly 1)
pg=(docker compose exec -T -e "PGOPTIONS=-c default_transaction_read_only=on -c TimeZone=UTC"
  postgres psql -U postgres -d cyberguard -X -q -A -t -v ON_ERROR_STOP=1)

case "$reading" in
  agents)
    sql="BEGIN TRANSACTION READ ONLY;
SELECT row_to_json(a) FROM (
  SELECT agent_id, org_id, hostname, platform, agent_version, enrolled_at, enrolled_by_token_id,
         expires_at, last_seen, revoked_at, revocation_reason, process_started_at,
         previous_process_started_at, duplicate_signal, duplicate_signal_at,
         pending_cert_pem IS NOT NULL AS renewal_pending
  FROM ingest.agents
  WHERE lower(hostname) = lower(:'host')
  ORDER BY enrolled_at
) a;
COMMIT;"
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
  echo "[dry-run] it would write $evidence/$reading-<UTC stamp>.$ext and its .cmd.txt, as root, in a root that is absent (then made mode 0700) or root's alone; nothing is run"
  exit 0
fi

[ -f "$dir/docker-compose.yml" ] || { echo "lab-server-reading.sh: refused: $dir holds no docker-compose.yml" >&2; exit 2; }
lab_evidence_root "$evidence"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
out="$evidence/$reading-$stamp.$ext"
[ ! -e "$out" ] || { echo "lab-server-reading.sh: refused: $out exists" >&2; exit 2; }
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
  # WSL2's kernel names itself here: cg-lab's S is not the supported deployment, and its record
  # says so (validation-plan.md:56-57).
  echo "kernel: $(uname -r 2> /dev/null || echo unknown)"
  echo "parameter file: $params"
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
