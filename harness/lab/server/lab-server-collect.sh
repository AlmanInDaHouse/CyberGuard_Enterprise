#!/usr/bin/env bash
# The server's evidence of an experiment, read from S (docs/product/validation-plan.md,
# *The evidence* :450-476): the stack's state and versions, the containers' logs, the agents,
# the enrollment tokens and the audit log from Postgres, and per agent and class the rows of
# ClickHouse, each read-only and each into a file of its own. Every experiment that reads the
# server collects with it: E1's clients' addresses (install.md:239-258), E2's agents page and
# tokens, E3's and E4's heartbeat (with lab-evaluate.sh), E5's and E6's refusals and gaps, E7's
# logon (:633-635), E9's copy signal (:654-657), E12 beside lab-export.sh.
#
#   sudo bash lab-server-collect.sh --params <the machine's parameter file> --experiment <E1..E14>
#     [--what stack,logs,postgres,clickhouse] [--since <UTC, 2026-12-19T10:00:00Z>] [--until <UTC>]
#     [--dry-run]
#
# S's parameter file (cg-lab's, or H3's on H3) gives the evidence folder (evidenceRoot) and the
# bundle's directory (s.bundleDir).
# --since and --until bound the logs (docker compose logs --since/--until), the audit log and the
# ClickHouse rows (by the server's arrival time, and by the event's own time for cges_events).
# Without them, all that the stores and the logs keep. The Postgres reads name no key,
# certificate, token hash or revocation reason (a reason can name a person, agent-identity.md);
# the logs are as the containers wrote them and stay in the lab's evidence, never committed
# (:474-475). A dry run prints the reads, runs the small ones and dumps no log. A read that fails is
# named at the end, and the script then exits 1: a missing reading is never an empty one.
#
# Exit codes: 0 done, 1 failed (a read included), 2 refused (the usage, the guard's mark or
# parameter file, or a precondition), with one line naming the reason.
set -euo pipefail
LAB_SCRIPT=lab-server-collect
here=$(dirname "$0")
# shellcheck source=../h3/lab-lib.sh
. "$here/../h3/lab-lib.sh"
# shellcheck source=lab-server-lib.sh
. "$here/lab-server-lib.sh"
LAB_ARGS=("$@")

params=""
what=stack,logs,postgres,clickhouse
since=""
until=""
experiment=""
while [ $# -gt 0 ]; do
  case "$1" in
    --params) params=${2-} ;;
    --what) what=${2-} ;;
    --since) since=${2-} ;;
    --until) until=${2-} ;;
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
[[ $what =~ ^(stack|logs|postgres|clickhouse)(,(stack|logs|postgres|clickhouse))*$ ]] || lab_usage_error "--what is a list of stack, logs, postgres and clickhouse"
[ -z "$since" ] || lab_is_iso_utc "$since" || lab_usage_error "--since is a UTC time such as 2026-12-19T10:00:00Z"
[ -z "$until" ] || lab_is_iso_utc "$until" || lab_usage_error "--until is a UTC time such as 2026-12-19T11:00:00Z"
lab_param evidence_root evidenceRoot lab_is_lab_path "an absolute path with a cg-lab, cglab or cg-evidence folder"
lab_param bundle_dir s.bundleDir lab_is_path "the installed bundle's directory, an absolute path"

lab_require_root
lab_require_cmd docker iptables
lab_project_dir "$bundle_dir"
lab_evidence_init "$evidence_root" "$experiment" S

wants() { [[ ",$what," == *",$1,"* ]]; }
from=${since:-1970-01-01T00:00:00Z}
to=${until:-2100-01-01T00:00:00Z}
lab_log "window: $from to $to"

if wants stack; then
  lab_rd docker-version docker version --format 'Docker Engine {{.Server.Version}}, API {{.Server.APIVersion}}'
  lab_rd compose-version docker compose version
  lab_rd compose-ps lab_compose ps -a
  lab_rd compose-images lab_compose images
  lab_rd disk df -B1 / /var/lib/docker
  lab_rd docker-user iptables -w -S DOCKER-USER
fi

if wants logs; then
  window=()
  [ -z "$since" ] || window+=(--since "$since")
  [ -z "$until" ] || window+=(--until "$until")
  services=""
  if [ "$LAB_DRY_RUN" -eq 0 ]; then
    services=$(lab_compose config --services) || lab_die 1 "docker compose config --services failed in $CG_PROJECT_DIR"
  fi
  for svc in ${services:-proxy dashboard api ingest ingest-migrate api-migrate postgres clickhouse redis}; do
    lab_dp "log-$svc" lab_compose logs --no-color --timestamps "${window[@]}" "$svc"
  done
fi

if wants postgres; then
  lab_rd pg-agents lab_pg <<'SQL'
SELECT agent_id, org_id, hostname, platform, agent_version, enrolled_at, expires_at, last_seen,
       revoked_at, process_started_at, previous_process_started_at, duplicate_signal,
       duplicate_signal_at, enrolled_by_token_id, pending_cert_pem IS NOT NULL AS has_pending_certificate
  FROM ingest.agents
 ORDER BY enrolled_at;
SQL
  lab_rd pg-tokens lab_pg <<'SQL'
SELECT token_id, org_id, state, uses, max_uses, issued_at, expires_at, consumed_at, withdrawn_at
  FROM ingest.enrollment_tokens
 ORDER BY issued_at;
SQL
  lab_rd pg-audit lab_pg -v "from=$from" -v "to=$to" <<'SQL'
SELECT occurred_at, user_id, org_id, action, target_id, outcome, host(source_ip) AS source_ip
  FROM api.audit_log
 WHERE occurred_at >= :'from'::timestamptz AND occurred_at < :'to'::timestamptz
 ORDER BY id;
SQL
fi

if wants clickhouse; then
  ch_from=$(lab_ch_time "$from")
  ch_to=$(lab_ch_time "$to")
  lab_rd ch-events-by-time lab_ch --param_from="$ch_from" --param_to="$ch_to" --query "
SELECT agent_id, class_uid, count() AS row_count, min(time) AS first_event, max(time) AS last_event
  FROM cges_events FINAL
 WHERE time >= {from:DateTime64(3, 'UTC')} AND time < {to:DateTime64(3, 'UTC')}
 GROUP BY agent_id, class_uid ORDER BY agent_id, class_uid
FORMAT TSVWithNames"
  lab_rd ch-events-by-arrival lab_ch --param_from="$ch_from" --param_to="$ch_to" --query "
SELECT agent_id, class_uid, count() AS row_count, min(arrived_at) AS first_arrival, max(arrived_at) AS last_arrival
  FROM cges_events FINAL
 WHERE arrived_at >= {from:DateTime64(3, 'UTC')} AND arrived_at < {to:DateTime64(3, 'UTC')}
 GROUP BY agent_id, class_uid ORDER BY agent_id, class_uid
FORMAT TSVWithNames"
  lab_rd ch-heartbeats lab_ch --param_from="$ch_from" --param_to="$ch_to" --query "
SELECT agent_id, count() AS heartbeat_count, min(arrived_at) AS first_arrival, max(arrived_at) AS last_arrival,
       max(sequence_number) AS last_sequence
  FROM heartbeats
 WHERE arrived_at >= {from:DateTime64(3, 'UTC')} AND arrived_at < {to:DateTime64(3, 'UTC')}
 GROUP BY agent_id ORDER BY agent_id
FORMAT TSVWithNames"
  lab_rd ch-quarantine lab_ch --param_from="$ch_from" --param_to="$ch_to" --query "
SELECT agent_id, class_uid, error_code, count() AS row_count
  FROM cges_quarantine
 WHERE arrived_at >= {from:DateTime64(3, 'UTC')} AND arrived_at < {to:DateTime64(3, 'UTC')}
 GROUP BY agent_id, class_uid, error_code ORDER BY agent_id, class_uid
FORMAT TSVWithNames"
  lab_rd ch-parts lab_ch --query "
SELECT table, active, count() AS part_count, sum(rows) AS row_total, sum(bytes_on_disk) AS bytes_total
  FROM system.parts
 WHERE database = 'cyberguard'
 GROUP BY table, active ORDER BY table, active
FORMAT TSVWithNames"
fi
lab_reads_end
