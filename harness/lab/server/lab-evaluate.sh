#!/usr/bin/env bash
# The server's reading of one agent in a window, on S (docs/product/validation-plan.md):
# its enrollment, its first heartbeat and its events per class. E3's timing and one enrollment
# (:560-565), E4's wizard's first heartbeat (:583-584), E2's three capture classes (:513),
# E5's and E6's gaps and refusals, E7's logon delivered or not (:633-635), E9's copy signal
# (:654-657) and E13's resume (:717-718) read from it.
#
#   sudo bash lab-evaluate.sh --params <the machine's parameter file> --experiment <E2..E14>
#     --agent-id <uuid> and/or --hostname <the endpoint's host name>
#     [--from <UTC, 2026-12-19T10:00:00Z>] [--to <UTC>] [--commit-time <UTC>] [--dry-run]
#
# S's parameter file (cg-lab's, or H3's on H3) gives the evidence folder (evidenceRoot) and the
# bundle's directory (s.bundleDir).
# --hostname lists the agents whose last reported host name is that one, and says whether there
# is exactly one (E3's one enrollment, :565); it reads the agent when it is the only one. For the
# agent it prints:
# - its row in Postgres: enrollment, certificate end, last heartbeat, revocation (whether a
#   reason is set, not the reason), the process starts, the copy signal, the enrolling token;
# - ingest's log lines of it (docker compose logs, S's clock): `enroll succeeded`, the first
#   `heartbeat accepted` and the count in the window, and every refusal, copy signal and
#   promotion (agent-identity.md's lines); the log keeps five files of 10 MB a container;
# - ClickHouse: its heartbeats (count in the window, first ever, by the server's arrival time),
#   its rows of cges_events per class (1007 process, 4001 network, 3002 authentication) by the
#   event's own time and by arrival in the window, and its quarantined rows;
# - with --commit-time, the configuration's commit on the endpoint (the setup's record or Burn's
#   log, converted to UTC), the seconds from it to the first accepted heartbeat, and whether that
#   is at most 60 (install_ac_003; SPEC-024 :335). The first heartbeat in ingest's retained log is
#   the agent's first only while its `enroll succeeded` line is retained too: otherwise the log
#   has rotated past it, and the verdict is unknown.
# The window defaults to everything the stores keep. Its output is evaluation.txt and one file a
# reading in the evidence; a dry run runs the same reads and writes nothing.
#
# Exit codes: 0 done, whatever the readings say; 1 failed, a read included (named at the end,
# since a missing reading is never an empty one); 2 refused (the usage, the guard's mark or
# parameter file, or a precondition), with one line naming the reason.
set -euo pipefail
LAB_SCRIPT=lab-evaluate
here=$(dirname "$0")
# shellcheck source=../h3/lab-lib.sh
. "$here/../h3/lab-lib.sh"
# shellcheck source=lab-server-lib.sh
. "$here/lab-server-lib.sh"
LAB_ARGS=("$@")

params=""
agent_id=""
host_name=""
from=""
to=""
commit_time=""
experiment=""
while [ $# -gt 0 ]; do
  case "$1" in
    --params) params=${2-} ;;
    --agent-id) agent_id=${2-} ;;
    --hostname) host_name=${2-} ;;
    --from) from=${2-} ;;
    --to) to=${2-} ;;
    --commit-time) commit_time=${2-} ;;
    --experiment) experiment=${2-} ;;
    --dry-run) LAB_DRY_RUN=1; shift; continue ;;
    -h | --help) lab_usage ;;
    *) lab_usage_error "unknown argument: $1" ;;
  esac
  [ $# -ge 2 ] || lab_usage_error "$1 needs a value"
  shift 2
done

lab_guard S "$params"

lab_is_name "$experiment" || lab_usage_error "--experiment names the experiment, such as E3"
[ -n "$agent_id" ] || [ -n "$host_name" ] || lab_usage_error "give --agent-id, --hostname, or both"
[ -z "$agent_id" ] || lab_is_uuid "$agent_id" || lab_usage_error "--agent-id is the agent's UUID"
[ -z "$host_name" ] || lab_is_dns_name "$host_name" || lab_usage_error "--hostname is a host name"
for t in "$from" "$to" "$commit_time"; do
  [ -z "$t" ] || lab_is_iso_utc "$t" || lab_usage_error "times are UTC, such as 2026-12-19T10:00:00Z"
done
lab_param evidence_root evidenceRoot lab_is_lab_path "an absolute path with a cg-lab, cglab or cg-evidence folder"
lab_param bundle_dir s.bundleDir lab_is_path "the installed bundle's directory, an absolute path"
agent_id=${agent_id,,}
from=${from:-1970-01-01T00:00:00Z}
to=${to:-2100-01-01T00:00:00Z}

lab_require_root
lab_require_cmd docker
lab_project_dir "$bundle_dir"
lab_evidence_init "$evidence_root" "$experiment" S

summary=()
say() {
  printf '%s\n' "$*"
  if [ -n "$LAB_EVIDENCE" ]; then printf '%s\n' "$*" >> "$LAB_EVIDENCE/evaluation.txt"; fi
}

# A read whose rows the script uses, the SQL or query its arguments and standard input: its
# output into OUT, a failure named at the end. $1 is the read's name, $2 lab_pg or lab_ch.
value_read() {
  local name=$1
  shift
  if OUT=$("$@" 2> /dev/null); then
    OUT=$(printf '%s' "$OUT" | tr -d '\r')
  else
    OUT=""
    LAB_FAILED_READS+=("$name")
  fi
}
say "evaluation at $(lab_now) of agent ${agent_id:-?} host ${host_name:-?}, window $from to $to"

# The agents of the host name.
if [ -n "$host_name" ]; then
  lab_sh pg-host-agents lab_pg -v "host=$host_name" <<'SQL'
SELECT agent_id, hostname, enrolled_at, last_seen, revoked_at, duplicate_signal, enrolled_by_token_id
  FROM ingest.agents
 WHERE lower(hostname) = lower(:'host')
 ORDER BY enrolled_at;
SQL
  value_read pg-host-agent-ids lab_pg -t -v "host=$host_name" <<'SQL'
SELECT agent_id FROM ingest.agents WHERE lower(hostname) = lower(:'host') ORDER BY enrolled_at;
SQL
  ids=$OUT
  n=$(printf '%s' "$ids" | grep -c . || true)
  one=no
  [ "$n" -ne 1 ] || one=yes
  say "agents for host $host_name: $n; exactly one (E3's one enrollment): $one"
  summary+=("agents_for_host=$n" "one_agent_for_host=$one")
  if [ -z "$agent_id" ]; then
    if [ "$n" -eq 1 ]; then
      agent_id=$ids
    else
      say "no single agent for the host: give --agent-id"
      say "summary: agent=? ${summary[*]}"
      lab_reads_end
      exit 0
    fi
  fi
fi
lab_is_uuid "$agent_id" || lab_die 1 "the agent id '$agent_id' is not a UUID"

# Postgres: the agent's row and its enrolling token.
lab_sh pg-agent lab_pg -v "agent=$agent_id" <<'SQL'
SELECT agent_id, org_id, hostname, platform, agent_version, enrolled_at, expires_at, last_seen,
       revoked_at, revocation_reason IS NOT NULL AS has_revocation_reason, process_started_at,
       previous_process_started_at, duplicate_signal, duplicate_signal_at, enrolled_by_token_id,
       pending_cert_pem IS NOT NULL AS has_pending_certificate
  FROM ingest.agents
 WHERE agent_id = :'agent'::uuid;
SQL
lab_sh pg-token lab_pg -v "agent=$agent_id" <<'SQL'
SELECT t.token_id, t.state, t.uses, t.max_uses, t.issued_at, t.expires_at, t.consumed_at, t.withdrawn_at
  FROM ingest.enrollment_tokens t
  JOIN ingest.agents a ON a.enrolled_by_token_id = t.token_id
 WHERE a.agent_id = :'agent'::uuid;
SQL
lab_sh pg-audit lab_pg -v "agent=$agent_id" <<'SQL'
SELECT occurred_at, action, outcome, user_id
  FROM api.audit_log
 WHERE target_id = :'agent'
 ORDER BY id;
SQL
value_read pg-agent-summary lab_pg -t -v "agent=$agent_id" <<'SQL'
SELECT concat_ws(' ', 'enrolled_at=' || coalesce(to_char(enrolled_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'), '-'),
       'duplicate_signal=' || coalesce(duplicate_signal, '-'),
       'revoked=' || (revoked_at IS NOT NULL)::text)
  FROM ingest.agents WHERE agent_id = :'agent'::uuid;
SQL
summary+=("${OUT:-enrolled_at=none}")

# Ingest's log: the agent's lines (S's clock).
log_file=$(mktemp)
trap 'rm -f "$log_file"' EXIT
lab_compose logs --no-color --no-log-prefix ingest > "$log_file" 2> /dev/null || LAB_FAILED_READS+=(ingest-log)
log_lines=$(grep -F "\"agent_id\":\"$agent_id\"" "$log_file" || true)
rm -f "$log_file"
[ -z "$LAB_EVIDENCE" ] || printf '%s\n' "$log_lines" > "$LAB_EVIDENCE/ingest-agent-lines.txt"
from_ms=$(lab_iso_ms "$from")
to_ms=$(lab_iso_ms "$to")
line_ms() { sed -n 's/.*"time":\([0-9]\{13\}\).*/\1/p' <<< "$1"; }
enroll_line=$(grep -F '"msg":"enroll succeeded"' <<< "$log_lines" | head -n 1 || true)
first_hb_line=$(grep -F '"msg":"heartbeat accepted"' <<< "$log_lines" | head -n 1 || true)
say "ingest: enroll succeeded: ${enroll_line:-none in the retained log}"
say "ingest: first heartbeat accepted: ${first_hb_line:-none in the retained log}"
first_hb_ms=""
if [ -n "$first_hb_line" ]; then
  first_hb_ms=$(line_ms "$first_hb_line")
  [ -z "$first_hb_ms" ] || say "ingest: first heartbeat accepted at $(lab_ms_iso "$first_hb_ms")"
fi
hb_in_window=0
while IFS= read -r l; do
  [ -n "$l" ] || continue
  ms=$(line_ms "$l")
  [ -n "$ms" ] && [ "$ms" -ge "$from_ms" ] && [ "$ms" -lt "$to_ms" ] && hb_in_window=$((hb_in_window + 1))
done < <(grep -F '"msg":"heartbeat accepted"' <<< "$log_lines" || true)
say "ingest: heartbeats accepted in the window: $hb_in_window"
summary+=("log_heartbeats_in_window=$hb_in_window")
say "ingest: the agent's other lines (enrollment, refusals, copy signal, renewal, promotion, failures):"
others=$(grep -v -F '"msg":"heartbeat accepted"' <<< "$log_lines" || true)
say "${others:-  none}"

# ClickHouse: heartbeats, events per class, quarantine.
ch_from=$(lab_ch_time "$from")
ch_to=$(lab_ch_time "$to")
lab_sh ch-heartbeats lab_ch --param_id="$agent_id" --param_from="$ch_from" --param_to="$ch_to" --query "
SELECT countIf(arrived_at >= {from:DateTime64(3, 'UTC')} AND arrived_at < {to:DateTime64(3, 'UTC')}) AS in_window,
       count() AS ever, if(count() = 0, '', toString(min(arrived_at))) AS first_arrival_utc,
       if(count() = 0, '', toString(max(arrived_at))) AS last_arrival_utc
  FROM heartbeats
 WHERE agent_id = {id:UUID}
FORMAT TSVWithNames"
lab_sh ch-events-by-time lab_ch --param_id="$agent_id" --param_from="$ch_from" --param_to="$ch_to" --query "
SELECT class_uid, transform(class_uid, [1007, 4001, 3002], ['process', 'network', 'authentication'], 'other') AS class_name,
       count() AS row_count, min(time) AS first_event, max(time) AS last_event
  FROM cges_events FINAL
 WHERE agent_id = {id:UUID} AND time >= {from:DateTime64(3, 'UTC')} AND time < {to:DateTime64(3, 'UTC')}
 GROUP BY class_uid ORDER BY class_uid
FORMAT TSVWithNames"
lab_sh ch-events-by-arrival lab_ch --param_id="$agent_id" --param_from="$ch_from" --param_to="$ch_to" --query "
SELECT class_uid, count() AS row_count, min(arrived_at) AS first_arrival, max(arrived_at) AS last_arrival
  FROM cges_events FINAL
 WHERE agent_id = {id:UUID} AND arrived_at >= {from:DateTime64(3, 'UTC')} AND arrived_at < {to:DateTime64(3, 'UTC')}
 GROUP BY class_uid ORDER BY class_uid
FORMAT TSVWithNames"
lab_sh ch-quarantine lab_ch --param_id="$agent_id" --param_from="$ch_from" --param_to="$ch_to" --query "
SELECT class_uid, error_code, count() AS row_count
  FROM cges_quarantine
 WHERE agent_id = {id:UUID} AND arrived_at >= {from:DateTime64(3, 'UTC')} AND arrived_at < {to:DateTime64(3, 'UTC')}
 GROUP BY class_uid, error_code ORDER BY class_uid
FORMAT TSVWithNames"
value_read ch-event-counts lab_ch --param_id="$agent_id" --param_from="$ch_from" --param_to="$ch_to" --query "
SELECT concat('process=', toString(countIf(class_uid = 1007)), ' network=', toString(countIf(class_uid = 4001)),
              ' authentication=', toString(countIf(class_uid = 3002)), ' other=',
              toString(countIf(class_uid NOT IN (1007, 4001, 3002))))
  FROM cges_events FINAL
 WHERE agent_id = {id:UUID} AND time >= {from:DateTime64(3, 'UTC')} AND time < {to:DateTime64(3, 'UTC')}
FORMAT TSV"
summary+=("${OUT:-events=unread}")

# E3's and E4's 60 seconds.
if [ -n "$commit_time" ]; then
  commit_ms=$(lab_iso_ms "$commit_time")
  if [ -z "$enroll_line" ]; then
    say "timing: the agent's enrollment is not in ingest's retained log, so its first heartbeat may not be either: unknown; read ch-heartbeats' first_arrival_utc"
    summary+=("within_60s=unknown")
  elif [ -n "$first_hb_ms" ]; then
    delta=$((first_hb_ms - commit_ms))
    sign=""
    [ "$delta" -ge 0 ] || sign=-
    abs=${delta#-}
    if [ "$delta" -lt 0 ]; then
      verdict="before the commit: compare the endpoint's and S's clocks, or the commit's time"
      within=unknown
    elif [ "$delta" -le 60000 ]; then
      verdict="within 60 s"
      within=yes
    else
      verdict="not within 60 s"
      within=no
    fi
    say "timing: configuration committed $commit_time, first heartbeat accepted $(lab_ms_iso "$first_hb_ms"): $sign$((abs / 1000)).$(printf '%03d' $((abs % 1000))) s, $verdict"
    summary+=("first_heartbeat_after_commit_ms=$delta" "within_60s=$within")
  else
    say "timing: the agent enrolled, and no heartbeat of it is accepted in ingest's retained log"
    summary+=("within_60s=no-heartbeat")
  fi
fi

say "summary: agent=$agent_id ${summary[*]}"
lab_reads_end
