#!/usr/bin/env bash
# The server's evidence of an experiment, read from S (docs/product/validation-plan.md,
# *The evidence* :253-274): the stack's state and versions, the containers' logs, the agents,
# the enrollment tokens and the audit log from Postgres, and per agent and class the rows of
# ClickHouse, each read-only and each into a file of its own. Every experiment that reads the
# server collects with it: E1's clients' addresses (install.md:239-258), E2's agents page and
# tokens, E3's and E4's heartbeat (with lab-evaluate.sh), E5's and E6's refusals and gaps, E7's
# logon (:428-430), E9's copy signal (:449-452), E12 beside lab-export.sh.
#
#   sudo bash lab-server-collect.sh --lab-host <S's name> --experiment <E1..E13>
#     [--project-dir /srv/cyberguard] [--what stack,logs,postgres,clickhouse]
#     [--since <UTC, 2026-12-19T10:00:00Z>] [--until <UTC>] [--evidence-root /var/lib/cg-evidence]
#     [--dry-run]
#
# --since and --until bound the logs (docker compose logs --since/--until), the audit log and the
# ClickHouse rows (by the server's arrival time, and by the event's own time for cges_events).
# Without them, all that the stores and the logs keep. The Postgres reads name no key,
# certificate, token hash or revocation reason (a reason can name a person, agent-identity.md);
# the logs are as the containers wrote them and stay in the lab's evidence, never committed
# (:272). A dry run prints the reads, runs the small ones and dumps no log.
#
# Exit codes: 0 done, 1 failed, 2 usage, 3 refused.
set -euo pipefail
LAB_SCRIPT=lab-server-collect
here=$(dirname "$0")
# shellcheck source=../h3/lab-lib.sh
. "$here/../h3/lab-lib.sh"
# shellcheck source=lab-server-lib.sh
. "$here/lab-server-lib.sh"
LAB_ARGS=("$@")

lab_host=""
project_dir=/srv/cyberguard
what=stack,logs,postgres,clickhouse
since=""
until=""
evidence_root=/var/lib/cg-evidence
experiment=""
while [ $# -gt 0 ]; do
  case "$1" in
    --lab-host) lab_host=${2-} ;;
    --project-dir) project_dir=${2-} ;;
    --what) what=${2-} ;;
    --since) since=${2-} ;;
    --until) until=${2-} ;;
    --evidence-root) evidence_root=${2-} ;;
    --experiment) experiment=${2-} ;;
    --dry-run) LAB_DRY_RUN=1; shift; continue ;;
    -h | --help) lab_usage ;;
    *) lab_usage_error "unknown argument: $1" ;;
  esac
  [ $# -ge 2 ] || lab_usage_error "$1 needs a value"
  shift 2
done
lab_is_name "$experiment" || lab_usage_error "--experiment names the experiment, such as E3"
lab_is_path "$evidence_root" || lab_usage_error "--evidence-root is an absolute path"
[[ $what =~ ^(stack|logs|postgres|clickhouse)(,(stack|logs|postgres|clickhouse))*$ ]] || lab_usage_error "--what is a list of stack, logs, postgres and clickhouse"
[ -z "$since" ] || lab_is_iso_utc "$since" || lab_usage_error "--since is a UTC time such as 2026-12-19T10:00:00Z"
[ -z "$until" ] || lab_is_iso_utc "$until" || lab_usage_error "--until is a UTC time such as 2026-12-19T11:00:00Z"

lab_guard "$lab_host"
lab_require_root
lab_require_cmd docker
lab_project_dir "$project_dir"
lab_evidence_init "$evidence_root" "$experiment" S

wants() { [[ ",$what," == *",$1,"* ]]; }
from=${since:-1970-01-01T00:00:00Z}
to=${until:-2100-01-01T00:00:00Z}
lab_log "window: $from to $to"

if wants stack; then
  lab_read docker-version docker version --format 'Docker Engine {{.Server.Version}}, API {{.Server.APIVersion}}'
  lab_read compose-version docker compose version
  lab_read compose-ps lab_compose ps -a
  lab_read compose-images lab_compose images
  lab_read disk df -B1 / /var/lib/docker
  lab_read docker-user iptables -w -S DOCKER-USER
fi

if wants logs; then
  window=()
  [ -z "$since" ] || window+=(--since "$since")
  [ -z "$until" ] || window+=(--until "$until")
  services=""
  [ "$LAB_DRY_RUN" -eq 1 ] || services=$(lab_compose config --services)
  for svc in ${services:-proxy dashboard api ingest ingest-migrate api-migrate postgres clickhouse redis}; do
    lab_dump "log-$svc" lab_compose logs --no-color --timestamps "${window[@]}" "$svc"
  done
fi

if wants postgres; then
  lab_read pg-agents lab_pg <<'SQL'
SELECT agent_id, org_id, hostname, platform, agent_version, enrolled_at, expires_at, last_seen,
       revoked_at, process_started_at, previous_process_started_at, duplicate_signal,
       duplicate_signal_at, enrolled_by_token_id, pending_cert_pem IS NOT NULL AS has_pending_certificate
  FROM ingest.agents
 ORDER BY enrolled_at;
SQL
  lab_read pg-tokens lab_pg <<'SQL'
SELECT token_id, org_id, state, uses, max_uses, issued_at, expires_at, consumed_at, withdrawn_at
  FROM ingest.enrollment_tokens
 ORDER BY issued_at;
SQL
  lab_read pg-audit lab_pg -v "from=$from" -v "to=$to" <<'SQL'
SELECT occurred_at, user_id, org_id, action, target_id, outcome, host(source_ip) AS source_ip
  FROM api.audit_log
 WHERE occurred_at >= :'from'::timestamptz AND occurred_at < :'to'::timestamptz
 ORDER BY id;
SQL
fi

if wants clickhouse; then
  ch_from=$(lab_ch_time "$from")
  ch_to=$(lab_ch_time "$to")
  lab_read ch-events-by-time lab_ch --param_from="$ch_from" --param_to="$ch_to" --query "
SELECT agent_id, class_uid, count() AS row_count, min(time) AS first_event, max(time) AS last_event
  FROM cges_events FINAL
 WHERE time >= {from:DateTime64(3, 'UTC')} AND time < {to:DateTime64(3, 'UTC')}
 GROUP BY agent_id, class_uid ORDER BY agent_id, class_uid
FORMAT TSVWithNames"
  lab_read ch-events-by-arrival lab_ch --param_from="$ch_from" --param_to="$ch_to" --query "
SELECT agent_id, class_uid, count() AS row_count, min(arrived_at) AS first_arrival, max(arrived_at) AS last_arrival
  FROM cges_events FINAL
 WHERE arrived_at >= {from:DateTime64(3, 'UTC')} AND arrived_at < {to:DateTime64(3, 'UTC')}
 GROUP BY agent_id, class_uid ORDER BY agent_id, class_uid
FORMAT TSVWithNames"
  lab_read ch-heartbeats lab_ch --param_from="$ch_from" --param_to="$ch_to" --query "
SELECT agent_id, count() AS heartbeat_count, min(arrived_at) AS first_arrival, max(arrived_at) AS last_arrival,
       max(sequence_number) AS last_sequence
  FROM heartbeats
 WHERE arrived_at >= {from:DateTime64(3, 'UTC')} AND arrived_at < {to:DateTime64(3, 'UTC')}
 GROUP BY agent_id ORDER BY agent_id
FORMAT TSVWithNames"
  lab_read ch-quarantine lab_ch --param_from="$ch_from" --param_to="$ch_to" --query "
SELECT agent_id, class_uid, error_code, count() AS row_count
  FROM cges_quarantine
 WHERE arrived_at >= {from:DateTime64(3, 'UTC')} AND arrived_at < {to:DateTime64(3, 'UTC')}
 GROUP BY agent_id, class_uid, error_code ORDER BY agent_id, class_uid
FORMAT TSVWithNames"
  lab_read ch-parts lab_ch --query "
SELECT table, active, count() AS part_count, sum(rows) AS row_total, sum(bytes_on_disk) AS bytes_total
  FROM system.parts
 WHERE database = 'cyberguard'
 GROUP BY table, active ORDER BY table, active
FORMAT TSVWithNames"
fi
lab_log "done"
