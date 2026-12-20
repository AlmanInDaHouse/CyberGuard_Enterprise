#!/usr/bin/env bash
# E14: the detection simulator's verifier, on S (harness/lab/detection-sim/README.md;
# docs/product/validation-plan.md, *The experiments* E14 step 3, *What Claude Code prepares*
# P1.5 to P1.7 and P5.3, and *The lab of 2026-12-20*, P6). S is the WSL2 distribution cg-lab on
# H1 in the lab of 2026-12-20, and H3 in H3's lab. Given the agent's id, as the dashboard lists it
# for the endpoint (PE in the lab of 2026-12-20, V-11 in H3's), and a window, it reads ingest's
# alerts and incidents for that agent whose event time lies in the window, and the agent's events
# of every class in the window, and writes them under S's evidence folder. It changes nothing.
#
# As root, 120 s or more after the run's end, with the line simulate.ps1 printed (its
# export-command.txt):
#
#   sudo bash export-detections.sh --params <S's parameter file> --agent-id <id> --run-id <run> \
#     --from <ms> --to <ms> --not-before <ms> [--dry-run]
#
# --from, --to and --not-before are milliseconds since the epoch on the endpoint's clock, the
# clock of an alert's event_time and of cges_events' time, the agent's capture time: PE's, from
# Windows' default time source, in the lab of 2026-12-20, where cg-lab takes H1's clock; V-11's,
# which DC synchronizes as it does S's, in H3's (*The network*). --from and --to are the run's
# window widened by 300 s each side; --not-before is its end and 120 s (E14 step 3), before which
# it refuses, read on S's clock.
#
# It writes, under <evidenceRoot>/e14/<run>/export/, a new folder, mode 0700, each file mode 0600:
#   detections.jsonl  one JSON object per line, by "kind" (P5.3): the agent; its alerts whose
#                     event_time lies in the window, each with its rule's id, severity,
#                     event_time, created_at and source_events, the incidents that hold it, and
#                     whether it opened one, that incident's first alert; the incidents that hold
#                     one of them, with their alert ids and severity; their playbook executions;
#   events.jsonl      the agent's rows of cges_events in the window, every class, ClickHouse's
#                     JSONEachRow: the corpus P5.5 keeps, and the launches verify.mjs matches to
#                     the triggers' process ids and to the alerts' source events;
#   parameters.json   S's parameter file, kept with the evidence (P1.5);
#   export.json       the window, the time the reads began and each file's SHA-256;
#   export.log        each step, with UTC timestamps.
#
# The reads, with no password in a process's arguments on S:
#   Postgres    as the bundle's superuser, through the postgres container's own socket, which
#               the image's initialisation trusts, as deploy/docker/backup.sh:76 reads, in one
#               read-only transaction (BEGIN READ ONLY) (P5.3);
#   ClickHouse  as the bundle's administrator cg_admin, which reads every row, in a read-only
#               session (readonly = 1), its name and password the clickhouse container's
#               environment, which clickhouse-client reads (P2.4;
#               deploy/docker/clickhouse/initdb/10-users.sh).
#
# The guard (P1.6): before anything else, --dry-run included, it refuses with exit code 2 and one
# line naming the reason unless the lab mark /etc/cg-lab/lab-host.json and its folder are root's
# and writable by root alone, and the mark names the role S (`role`, one name or a list: "S" in
# cg-lab, ["S", "H3"] on H3) and this host (`computerName`, as uname -n prints it, compared without
# case: cg-lab, which its wsl.conf sets, in the lab of 2026-12-20); and unless --params is S's one
# parameter file (P1.5; ../README.md, *The parameter files*: a JSON object, cg-lab's or H3's),
# root's and writable by root alone, whose computerName is this host and which gives
# evidenceRoot and s.bundleDir. python3 reads both. The values are checked as ../h3/lab-lib.sh's
# lab_param checks them on S: s.bundleDir an absolute path (lab_is_path), and evidenceRoot an
# absolute path one of whose folders begins with cg-lab, cglab or cg-evidence (lab_is_lab_path,
# P1.6: no root outside the lab's folders). The guard is its own, in python3, as the verifier's
# alone, so that it runs from a folder of its own; the other scripts on S share
# ../h3/lab-lib.sh's, which reads the same mark and keys.
# --dry-run then prints each command and query and runs nothing.
#
# Then, before its first action too, a real run refuses unless it runs as root (uid 0), as
# lab-lib.sh's lab_require_root does, and unless the evidence root is absent or a folder, not a
# link, that is root's and writable by root alone (lab-lib.sh's lab_evidence_root): nothing is
# made outside a root that passed, and an absent one is made mode 0700.
#
# Bash, run as root; its commands keep to POSIX sh. Exit codes: 0 done, 1 failed, 2 refused
# before its first action, with one line naming the reason (the mark, the parameter file, the
# command line, not root, the evidence root, too early, no docker, the bundle's stores not
# running).
set -eu
umask 077

LAB_MARK=/etc/cg-lab/lab-host.json
USAGE="usage: export-detections.sh --params <S's parameter file> --agent-id <id> --run-id <e14-run> --from <ms> --to <ms> --not-before <ms> [--dry-run]"

refuse() {
  printf 'export-detections.sh: refused: %s\n' "$*" >&2
  exit 2
}
# A usage error: one line, exit 2, as every refusal of the kit.
usage() {
  printf 'export-detections.sh: refused: %s (%s)\n' "$*" "$USAGE" >&2
  exit 2
}

params=""
id=""
run=""
from=""
to=""
not_before=""
dry=0
bad=""
while [ $# -gt 0 ]; do
  case "$1" in
    --params | --agent-id | --run-id | --from | --to | --not-before)
      if [ $# -lt 2 ]; then
        bad="$1 needs a value"
        break
      fi
      case "$1" in
        --params) params=$2 ;;
        --agent-id) id=$2 ;;
        --run-id) run=$2 ;;
        --from) from=$2 ;;
        --to) to=$2 ;;
        --not-before) not_before=$2 ;;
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

# The mark and the parameter file, read by python3; on success it prints the bundle's directory
# and the evidence folder, one per line, and on a refusal one line on standard error, exit 2.
guard() {
  python3 -I - "$LAB_MARK" "$params" "$(uname -n)" << 'PY'
import json, os, re, stat, sys

mark_path, params_path, host = sys.argv[1:4]
ROLE = "S"


def refuse(why):
    sys.stderr.write("export-detections.sh: refused: " + why.replace("\n", " ") + "\n")
    sys.exit(2)


def root_only(path, what):
    try:
        st = os.lstat(path)
    except OSError as e:
        refuse(what + " " + path + " cannot be read: " + str(e.strerror))
    if stat.S_ISLNK(st.st_mode):
        refuse(what + " " + path + " is a link")
    if st.st_uid != 0 or st.st_mode & 0o022:
        refuse(what + " " + path + " is not root's and writable by root alone")
    return st


root_only(os.path.dirname(mark_path), "the lab mark's folder")
root_only(mark_path, "the lab mark")
try:
    with open(mark_path, encoding="utf-8-sig") as f:
        mark = json.load(f)
except (OSError, ValueError):
    refuse("the lab mark " + mark_path + " is not readable JSON")
if not isinstance(mark, dict):
    refuse("the lab mark " + mark_path + " is not a JSON object")
role = mark.get("role")
roles = [role] if isinstance(role, str) else role
if not isinstance(roles, list) or not all(isinstance(r, str) for r in roles):
    roles = []
if ROLE not in roles:
    refuse("the lab mark names the role " + " and ".join(roles) + ", not S: E14's verifier runs on S")
name = mark.get("computerName")
if not isinstance(name, str) or name.lower() != host.lower():
    refuse("the lab mark names the computer " + str(name) + ", not this host, " + host)

st = root_only(params_path, "the parameter file")
if not stat.S_ISREG(st.st_mode):
    refuse("the parameter file " + params_path + " is not a file")
try:
    with open(params_path, encoding="utf-8-sig") as f:
        params = json.load(f)
except (OSError, ValueError):
    refuse("the parameter file " + params_path + " is not readable JSON")
if not isinstance(params, dict):
    refuse("the parameter file " + params_path + " is not a JSON object")
named = params.get("computerName")
if not isinstance(named, str) or named.lower() != host.lower():
    refuse("the parameter file " + params_path + " is another machine's: it names " +
           str(named) + ", and this host is " + host)
s_part = params.get("s")
if not isinstance(s_part, dict):
    s_part = {}

# ../h3/lab-lib.sh's lab_is_path: an absolute path of plain characters, never / itself, a '.'
# or '..' component, or '//'; and its lab_is_lab_path: one of its folders also begins with
# cg-lab, cglab or cg-evidence, so that no value puts the export in a system folder.
def is_path(value):
    return (isinstance(value, str) and re.fullmatch("/[A-Za-z0-9._/-]+", value) is not None
            and "/./" not in value + "/" and ".." not in value and "//" not in value)


def is_lab_path(value):
    return (is_path(value) and
            re.search("/(cg-lab|cglab|cg-evidence)[A-Za-z0-9._-]*/", "/" + value + "/") is not None)


def path(value, key, what, check):
    if value is None:
        refuse("the parameter file " + params_path + " lacks " + key + ": " + what)
    if not check(value):
        refuse("the parameter file " + params_path + " has " + key + " '" + str(value) +
               "', which is not " + what)
    return value.rstrip("/")


bundle = path(s_part.get("bundleDir"), "s.bundleDir",
              "the installed bundle's directory, an absolute path", is_path)
evidence = path(params.get("evidenceRoot"), "evidenceRoot",
                "an absolute path with a cg-lab, cglab or cg-evidence folder", is_lab_path)
print(bundle)
print(evidence)
PY
}

# The guard (P1.6), before anything else, --dry-run included.
[ -e "$LAB_MARK" ] || refuse "no lab mark $LAB_MARK: this is not a marked lab host"
command -v python3 > /dev/null 2>&1 || refuse "no python3, which reads the lab mark $LAB_MARK"
[ -n "$params" ] || refuse "no --params: give S's parameter file"
values=$(guard) || exit 2
bundle_dir=$(printf '%s\n' "$values" | sed -n 1p)
evidence_root=$(printf '%s\n' "$values" | sed -n 2p)

# The command line.
[ -z "$bad" ] || usage "$bad"
if [ -z "$id" ] || [ -z "$run" ] || [ -z "$from" ] || [ -z "$to" ] || [ -z "$not_before" ]; then
  usage "--agent-id, --run-id, --from, --to and --not-before are required"
fi
for ms in "$from" "$to" "$not_before"; do
  printf '%s' "$ms" | grep -Eqx '[1-9][0-9]{0,14}' ||
    usage "--from, --to and --not-before are milliseconds since the epoch"
done
[ "$from" -lt "$to" ] || usage "--from is before --to"
printf '%s' "$id" | grep -Eqx '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}' ||
  usage "--agent-id is the agent's UUID, as the dashboard lists it for the endpoint"
id=$(printf '%s' "$id" | tr 'A-F' 'a-f')
printf '%s' "$run" | grep -Eqx 'e14-[0-9]{8}T[0-9]{6}Z' ||
  usage "--run-id is the run's id, e14-<yyyyMMdd>T<HHmmss>Z, its evidence folder's name on the endpoint"

evidence="$evidence_root/e14/$run/export"

# Postgres (P5.3), as the bundle's superuser through the postgres container's own socket; psql's
# variables agent, from_ms and to_ms are the checked --agent-id, --from and --to. One read-only
# transaction; one JSON object per row and per line (json_build_object prints one line each).
PG_SQL=$(
  cat << 'SQL'
BEGIN READ ONLY;
SET LOCAL TimeZone = 'UTC';
SET LOCAL statement_timeout = '120s';

SELECT json_build_object('kind', 'agent', 'agent_id', agent_id, 'hostname', hostname,
  'platform', platform, 'agent_version', agent_version, 'enrolled_at', enrolled_at,
  'last_seen', last_seen, 'revoked_at', revoked_at)
FROM ingest.agents
WHERE agent_id = :'agent'::uuid;

SELECT json_build_object('kind', 'alert', 'alert_id', a.alert_id, 'rule_id', a.rule_id,
  'title', a.title, 'severity_id', a.severity_id, 'final_score', a.final_score,
  'status', a.status, 'cg_detection_source', a.cg_detection_source,
  'event_time', a.event_time, 'created_at', a.created_at, 'source_events', a.source_events,
  'dedup_key', a.dedup_key,
  'incident_ids', (SELECT coalesce(json_agg(i.incident_id ORDER BY i.created_at, i.incident_id),
      '[]'::json)
    FROM ingest.incidents i
    WHERE i.agent_id = a.agent_id AND a.alert_id = ANY (i.alert_ids)),
  'opened_incident', EXISTS (SELECT 1 FROM ingest.incidents i
    WHERE i.agent_id = a.agent_id AND i.alert_ids[1] = a.alert_id))
FROM ingest.alerts a
WHERE a.agent_id = :'agent'::uuid
  AND a.event_time >= to_timestamp(:from_ms / 1000.0)
  AND a.event_time < to_timestamp(:to_ms / 1000.0)
ORDER BY a.event_time, a.alert_id;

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

COMMIT;
SQL
)

# ClickHouse (P2.4's reading), as cg_admin with readonly = 1: the agent's rows of every class in
# the window. No alias is named like a column: an alias stands for the column of its name in WHERE.
CH_QUERY="SELECT * FROM cges_events FINAL
WHERE agent_id = {id:String}
  AND time >= fromUnixTimestamp64Milli({from:Int64})
  AND time < fromUnixTimestamp64Milli({to:Int64})
ORDER BY time, event_id
FORMAT JSONEachRow"

now_ms=$(date -u +%s%3N)

if [ "$dry" -eq 1 ]; then
  echo "DRY: refuse unless it runs as root (this runs as uid $(id -u))"
  echo "DRY: refuse unless the evidence root $evidence_root is absent (then made mode 0700) or a folder, not a link, that is root's and writable by root alone"
  echo "DRY: refuse before $not_before ms (now $now_ms ms): the verifier reads 120 s or more after the run's end"
  echo "DRY: refuse unless docker is here and the bundle's postgres and clickhouse run in $bundle_dir"
  echo "DRY: refuse unless $evidence is new, then make it, mode 0700"
  echo "DRY: cd $bundle_dir"
  echo "DRY: docker compose exec -T postgres psql -X -q -A -t -U postgres -d cyberguard -v ON_ERROR_STOP=1 -v agent=$id -v from_ms=$from -v to_ms=$to < (the SQL) > $evidence/detections.jsonl"
  printf '%s\n' "$PG_SQL" | sed 's/^/DRY:   SQL    /'
  echo "DRY: docker compose exec -T clickhouse clickhouse-client --database cyberguard --readonly 1 --param_id=$id --param_from=$from --param_to=$to --query (the query) > $evidence/events.jsonl"
  printf '%s\n' "$CH_QUERY" | sed 's/^/DRY:   QUERY  /'
  echo "DRY: copy $params to $evidence/parameters.json; write $evidence/export.json and $evidence/export.log"
  exit 0
fi

# Root's, as every script on S (../h3/lab-lib.sh's lab_require_root).
[ "$(id -u)" -eq 0 ] || refuse "run it as root (sudo): it reads the bundle's stores and writes S's evidence"

# Whether a path is root's and writable by root alone, as ../h3/lab-lib.sh's lab_root_only reads
# it: owner uid 0, and no write bit for the group or others.
root_only() {
  st=$(stat -c '%u %a' "$1" 2> /dev/null) || return 1
  [ "${st%% *}" = 0 ] || return 1
  case ${st#* } in
    *[2367]? | *[2367]) return 1 ;;
  esac
  return 0
}

# The evidence root (P1.6; ../h3/lab-lib.sh's lab_evidence_root): its path passed the guard's
# lab_is_lab_path; an existing one is a folder, not a link, that no account but root can change.
if [ -L "$evidence_root" ]; then
  refuse "the evidence root $evidence_root is a link"
elif [ -e "$evidence_root" ]; then
  [ -d "$evidence_root" ] || refuse "the evidence root $evidence_root is not a folder"
  root_only "$evidence_root" ||
    refuse "the evidence root $evidence_root is not root's alone (owner root, writable by root alone)"
fi

[ "$now_ms" -ge "$not_before" ] ||
  refuse "it is $(( (not_before - now_ms + 999) / 1000 )) s too early: the verifier reads 120 s or more after the run's end (E14 step 3)"
command -v docker > /dev/null 2>&1 || refuse "no docker on this host"
[ -f "$bundle_dir/docker-compose.yml" ] ||
  refuse "$bundle_dir holds no docker-compose.yml: s.bundleDir is the bundle's directory"
cd "$bundle_dir"
running=$(docker compose ps --status running --services) ||
  refuse "docker compose cannot list the bundle's services in $bundle_dir"
printf '%s\n' "$running" | grep -qx postgres || refuse "the bundle's postgres does not run in $bundle_dir"
printf '%s\n' "$running" | grep -qx clickhouse || refuse "the bundle's clickhouse does not run in $bundle_dir"
[ ! -e "$evidence" ] || refuse "$evidence exists: this run's export is there already"
mkdir -p "$evidence"

log() {
  printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)" "$*" | tee -a "$evidence/export.log" >&2
}
fail() {
  log "failed: $*"
  exit 1
}

log "agent $id, run $run, window $from to $to ms"
read_at_ms=$(date -u +%s%3N)
log "postgres: the agent, its alerts in the window, their incidents and playbook executions, as the superuser through the container's socket, read-only"
printf '%s\n' "$PG_SQL" |
  docker compose exec -T postgres psql -X -q -A -t -U postgres -d cyberguard -v ON_ERROR_STOP=1 \
    -v agent="$id" -v from_ms="$from" -v to_ms="$to" > "$evidence/detections.jsonl" ||
  fail "the Postgres read"
log "postgres: $(wc -l < "$evidence/detections.jsonl" | tr -d ' ') lines"
log "clickhouse: the agent's events of every class in the window, as cg_admin, readonly = 1"
docker compose exec -T clickhouse clickhouse-client --database cyberguard --readonly 1 \
  --param_id="$id" --param_from="$from" --param_to="$to" --query "$CH_QUERY" \
  > "$evidence/events.jsonl" || fail "the ClickHouse read"
log "clickhouse: $(wc -l < "$evidence/events.jsonl" | tr -d ' ') lines"
cp "$params" "$evidence/parameters.json" || fail "keeping the parameter file"

sha() { sha256sum "$1" | cut -d ' ' -f 1; }
count() { wc -l < "$1" | tr -d ' '; }
printf '{"schema":"cg-lab-e14-export/2","run_id":"%s","agent_id":"%s","from_ms":%s,"to_ms":%s,"not_before_ms":%s,"read_at_ms":%s,"read_at_utc":"%s","detections_lines":%s,"events_lines":%s,"detections_sha256":"%s","events_sha256":"%s","params_sha256":"%s"}\n' \
  "$run" "$id" "$from" "$to" "$not_before" "$read_at_ms" \
  "$(date -u -d "@$((read_at_ms / 1000))" +%Y-%m-%dT%H:%M:%SZ)" \
  "$(count "$evidence/detections.jsonl")" "$(count "$evidence/events.jsonl")" \
  "$(sha "$evidence/detections.jsonl")" "$(sha "$evidence/events.jsonl")" "$(sha "$evidence/parameters.json")" \
  > "$evidence/export.json" || fail "writing export.json"
log "export: $evidence; on the development host: node verify.mjs --record <triggers.json or hour.json> --export <this folder> --rules-dir rules/windows"
