#!/usr/bin/env bash
# S's side of the response and of the silences, on a real endpoint: E15 (SPEC-037, *Acceptance
# criteria*), E16 (SPEC-036 Amendment 2026-12-25 §6), E6 again (debt #207) and the command lines
# that arrived unknown under load (SPEC-021, *Risks*). Claude Code runs it on S from H1.
#
#   sudo bash lab-server-response.sh <command> --params <S's parameter file>
#     [--experiment <E15, E16...>] [--dry-run]
#   responder
#   order isolate|release --agent-id <id> --reason <text>
#   order kill --agent-id <id> --event-id <id> --reason <text>
#   orders --agent-id <id>
#   starts --agent-id <id> --image <name.exe> --from <time> --to <time>
#   goodbyes --agent-id <id> --from <time> --to <time>
#   watch --agent-id <id> --minutes <n>
#   capture --agent-id <id> --from <time> --to <time>
#   vpn create|start|stop|remove
#
# A time is UTC, 2026-12-26T10:00:00Z, or milliseconds since the epoch.
#
# responder: once, a user of role analyst, by the product's create-user.js (install.md, *Create
#   the first admin*), with a password and a TOTP secret nobody sees: they are in
#   /root/cg-lab/secrets/responder.json, root's alone and outside the evidence. It then signs in
#   and out of the dashboard, which proves the way the orders take. Run again, it only does that.
# order: signs in at the dashboard's own address as that user, gives the order by the request the
#   dashboard's page makes (dashboard/app/api/response/), signs out, and waits until the agent
#   reports or the order expires, 15 minutes after its issue. Each sign-in and each order takes a
#   code that was not used before, so an order may wait up to a minute for its codes, and says so.
# orders: the agent's orders with their states and times, and what the agent last said of its
#   isolation (`undone`, `released_locally`).
# starts: the starts of a program, with the event id `order kill` needs.
# goodbyes: the agent's row (the goodbye of its last request, and how its last silence of 5
#   minutes or more ended), the silences and the alerts of the window, the gaps between requests,
#   and every request ingest's log has, with the address it came from.
# watch: the agent's row read each second, a line each time what it says changes. The server
#   keeps a goodbye only until the next request, unless the silence lasts 5 minutes, and a later
#   silence replaces it (SPEC-036 Amendment 2026-12-25 §3 and §8, 5): a restart's is seen here or
#   nowhere. Leave it running during E16 and E6.
# capture: the process starts of the window by whether their command line is known, hidden in part
#   or unknown (SPEC-021 §Data contracts §4's markers). Counts alone, never a line's text.
# vpn: an OpenVPN server on S, TCP port 1194, for E15's step 4, in cg-lab alone. `create` makes a
#   certificate authority, two certificates of 10 days, destroys the authority's key, and writes
#   PE's one file, pe.ovpn; `start` runs it and admits its tunnel to S's published ports; `stop`
#   undoes `start`; `remove` leaves nothing of it. PE reaches it at the web server's name (web.name,
#   which PE's hosts file maps to H1), through one more port of H1's proxy. The openvpn package is
#   installed beforehand (`apt-get install -y openvpn`).
#
# Both stores are read in read-only sessions (lab-server-lib.sh). A reading with no data exits 1.
# Exit codes: 0 done; 1 failed, a refused or expired order and an empty reading among them;
# 2 refused before the first action, with one line naming the reason.
set -euo pipefail
umask 077
LAB_SCRIPT=lab-server-response
here=$(dirname "$0")
# shellcheck source=../h3/lab-lib.sh
. "$here/../h3/lab-lib.sh"
# shellcheck source=lab-server-lib.sh
. "$here/lab-server-lib.sh"
LAB_ARGS=("$@")

# What needs more than bash: the sign-in and the order, the user's creation, ingest's log. It
# prints no password, secret, code or cookie.
RESPONSE_PY='
import base64, hashlib, hmac, http.client, json, os, secrets, socket, ssl, struct, subprocess, sys, time, urllib.parse

def fail(text):
    sys.exit("lab-server-response: " + text)

def code_at(secret, step):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    at = mac[-1] & 15
    return "%06d" % ((struct.unpack(">I", mac[at:at + 4])[0] & 0x7FFFFFFF) % 1000000)

def save(path, who):
    with os.fdopen(os.open(path + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(who, f)
    os.replace(path + ".new", path)

# The server takes the code of the 30 seconds before and after too, and each code once: this one
# is of the present or of the next 30 seconds, and later than any this user has given. It is
# written down as used before it is sent. The clock of WSL2 runs ahead and steps back by up to 2.5
# seconds, so the wait is read from it again, with 3 seconds more.
def fresh_code(path, who):
    step = max(who["last_step"] + 1, int(time.time() // 30))
    ready = (step - 1) * 30 + 3
    if ready - time.time() > 95:
        fail("the clock of S went back since the last code")
    if ready > time.time():
        print("waiting %d s for a code not used yet" % (ready - time.time() + 1), flush=True)
    while ready > time.time():
        time.sleep(min(1, max(0.1, ready - time.time())))
    who["last_step"] = step
    save(path, who)
    return code_at(who["secret"], step)

def create(path, email, command):
    who = {"email": email, "password": "a1" + secrets.token_urlsafe(24), "secret": "", "last_step": 0}
    child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    child.stdin.write(who["password"] + "\n")
    child.stdin.flush()
    uri = urllib.parse.urlsplit(child.stdout.readline().strip())
    who["secret"] = urllib.parse.parse_qs(uri.query).get("secret", [""])[0]
    if who["secret"]:
        who["last_step"] = int(time.time() // 30)
        child.stdin.write(code_at(who["secret"], who["last_step"]) + "\n")
    child.stdin.close()
    said = child.stderr.read()
    code = child.wait()
    sys.stdout.write(said)
    if code != 0 or "the TOTP factor is confirmed" not in said:
        fail("create-user.js made no user that can sign in (exit %d); run responder again, which makes another" % code)
    save(path, who)

# One browser: the dashboard at its own name, reached at the address of S, and its cookies.
class Dashboard:
    def __init__(self, path, host, port, address, ca):
        self.path, self.host, self.port, self.address = path, host, int(port), address
        self.tls = ssl.create_default_context(cafile=ca)
        self.origin = "https://" + host + ("" if self.port == 443 else ":%d" % self.port)
        self.cookies = {}
        with open(path) as f:
            self.who = json.load(f)

    def post(self, route, body):
        link = http.client.HTTPSConnection(self.host, self.port)
        plain = socket.create_connection((self.address, self.port), 30)
        link.sock = self.tls.wrap_socket(plain, server_hostname=self.host)
        headers = {"Content-Type": "application/json", "Origin": self.origin, "Sec-Fetch-Site": "same-origin"}
        if self.cookies:
            headers["Cookie"] = "; ".join(k + "=" + v for k, v in self.cookies.items())
        link.request("POST", route, json.dumps(body), headers)
        answer = link.getresponse()
        text = answer.read()
        for line in answer.msg.get_all("Set-Cookie") or []:
            name, _, value = line.split(";")[0].partition("=")
            self.cookies[name.strip()] = value.strip()
        link.close()
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = None
        return answer.status, parsed if isinstance(parsed, dict) else {}

    def sign_in(self):
        body = {"email": self.who["email"], "password": self.who["password"], "totp_code": fresh_code(self.path, self.who)}
        status, answer = self.post("/api/auth/login", body)
        if status != 200:
            fail("the dashboard refused the sign-in: %d %s" % (status, answer.get("error")))

    def sign_out(self):
        status, _ = self.post("/api/auth/logout", {})
        if status != 200:
            print("the sign-out answered %d" % status, flush=True)

def order(page, action, agent, event, reason):
    page.sign_in()
    try:
        body = {"event_id": event} if action == "kill" else {"agent_ids": [agent]}
        body.update(reason=reason, totp_code=fresh_code(page.path, page.who))
        status, answer = page.post("/api/response/" + action, body)
    finally:
        page.sign_out()
    if status not in (200, 201):
        fail("the order was refused: %d %s" % (status, answer.get("error")))
    if action != "kill":
        item = answer["items"][0]
        if item["order"] is None:
            fail("the order was refused: " + item["refused"])
        answer = item["order"]
    print(json.dumps(answer), flush=True)
    if answer["agent_id"] != agent:
        fail("the event is of another agent, " + answer["agent_id"])

# The lines of ingest that name the agent, each with the address its request came from, which
# Fastify writes on the line that opens the request.
def log(agent):
    peer = {}
    for line in sys.stdin:
        try:
            said = json.loads(line)
        except ValueError:
            continue
        if not isinstance(said, dict):
            continue
        # The enrollment listener numbers its requests, its health checks among them, on its own.
        if isinstance(said.get("req"), dict) and str(said["req"].get("url")).startswith("/v1/agents/"):
            peer[said.get("reqId")] = said["req"].get("remoteAddress")
        if said.get("agent_id") != agent:
            continue
        at = said.get("time", 0)
        row = {"at": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(at // 1000)) + ".%03dZ" % (at % 1000), "said": said.get("msg")}
        for key in ("response_status", "reason", "sequence_number", "silent_since", "resumed_at", "ended", "signal", "command_id"):
            if key in said:
                row[key] = said[key]
        row["from"] = peer.get(said.get("reqId"))
        print(json.dumps(row))

what, args = sys.argv[1], sys.argv[2:]
try:
    if what == "create":
        create(args[0], args[1], args[2:])
    elif what == "sign-in":
        page = Dashboard(*args)
        page.sign_in()
        page.sign_out()
        print("signed in and out as " + page.who["email"])
    elif what == "order":
        order(Dashboard(*args[:5]), *args[5:])
    elif what == "log":
        log(args[0])
except OSError as e:
    fail("%s: %s" % (what, e))
'
respond() { python3 -I -c "$RESPONSE_PY" "$@"; }

command=${1-}
sub=""
case "$command" in
  responder | orders | starts | goodbyes | watch | capture) shift ;;
  order)
    sub=${2-}
    case "$sub" in isolate | release | kill) shift 2 ;; *) lab_usage_error "order takes isolate, release or kill" ;; esac
    ;;
  vpn)
    sub=${2-}
    case "$sub" in create | start | stop | remove) shift 2 ;; *) lab_usage_error "vpn takes create, start, stop or remove" ;; esac
    ;;
  -h | --help) lab_usage ;;
  *) lab_usage_error "the command is responder, order, orders, starts, goodbyes, watch, capture or vpn" ;;
esac
LAB_SCRIPT=$LAB_SCRIPT-$command${sub:+-$sub}
params="" experiment="" agent_id="" event_id="" reason="" image="" from="" to="" minutes=""
while [ $# -gt 0 ]; do
  case "$1" in
    --params) params=${2-} ;;
    --experiment) experiment=${2-} ;;
    --agent-id) agent_id=${2-} ;;
    --event-id) event_id=${2-} ;;
    --reason) reason=${2-} ;;
    --image) image=${2-} ;;
    --from) from=${2-} ;;
    --to) to=${2-} ;;
    --minutes) minutes=${2-} ;;
    --dry-run) LAB_DRY_RUN=1; shift; continue ;;
    *) lab_usage_error "unknown argument: $1" ;;
  esac
  [ $# -ge 2 ] || lab_usage_error "$1 needs a value"
  shift 2
done

lab_guard S "$params"

# A UUID as the stores write it, and a time as milliseconds.
is_id() { lab_is_uuid "$1" && [ "$1" = "${1,,}" ]; }
to_ms() {
  if [[ $1 =~ ^[0-9]{13}$ ]]; then
    echo "$1"
  elif lab_is_iso_utc "$1"; then
    lab_iso_ms "$1"
  else
    return 1
  fi
}
case "$command" in
  orders | order | starts | goodbyes | watch | capture)
    is_id "$agent_id" || lab_usage_error "--agent-id is the agent's lowercase UUID" ;;
esac
case "$command" in
  starts | goodbyes | capture)
    from=$(to_ms "$from") || lab_usage_error "--from is a UTC time such as 2026-12-26T10:00:00Z"
    to=$(to_ms "$to") || lab_usage_error "--to is a UTC time such as 2026-12-26T10:00:00Z"
    [ "$from" -lt "$to" ] || lab_usage_error "--from is before --to" ;;
esac
case "$command" in
  order)
    [[ $reason =~ ^[A-Za-z0-9\ .,:_-]{1,200}$ ]] || lab_usage_error "--reason is 1 to 200 plain characters"
    [ "$sub" != kill ] || is_id "$event_id" || lab_usage_error "--event-id is the start's lowercase UUID (starts)"
    ;;
  starts) lab_is_name "$image" || lab_usage_error "--image is a program's name, such as notepad.exe" ;;
  watch) [[ $minutes =~ ^[1-9][0-9]{0,2}$ ]] || lab_usage_error "--minutes is 1 to 999" ;;
esac
case "$command" in
  goodbyes | watch) experiment=${experiment:-E16} ;;
  capture) experiment=${experiment:-E12} ;;
  responder) experiment=${experiment:-E1} ;;
  *) experiment=${experiment:-E15} ;;
esac
lab_is_name "$experiment" || lab_usage_error "--experiment is a name such as E15"

lab_param evidence_root evidenceRoot lab_is_lab_path "an absolute path with a cg-lab, cglab or cg-evidence folder"
lab_param bundle_dir s.bundleDir lab_is_path "the installed bundle's directory, an absolute path"
case "$command" in
  responder | order)
    lab_param dash_host s.dashboardHostname lab_is_dns_name "the dashboard's hostname, a DNS name"
    lab_param https_port s.ports.https lab_is_port "S's dashboard port, CG_HTTPS_PORT"
    ;;
  vpn)
    lab_cg_lab_only
    lab_param web_name web.name lab_is_dotted_name "the name PE's hosts file gives H1's address"
    ;;
esac

# What no evidence may hold, in root's own folder.
readonly secrets=/root/cg-lab/secrets
readonly responder=$secrets/responder.json
readonly vpn_dir=$secrets/vpn
case "$secrets/" in "$evidence_root/"*) lab_die 2 "refused: the evidence root $evidence_root holds $secrets" ;; esac

lab_require_root
lab_require_cmd docker python3 ip
lab_evidence_init "$evidence_root" "$experiment" S
[ "$command" = vpn ] || lab_project_dir "$bundle_dir"
[ "$LAB_DRY_RUN" -eq 1 ] || mkdir -p -m 0700 "$secrets"

# --- the stores, read-only -------------------------------------------------------------------

pg() {
  lab_compose exec -T -e "PGOPTIONS=-c default_transaction_read_only=on -c TimeZone=UTC" postgres \
    psql -U postgres -d cyberguard -X -q -A -t -v ON_ERROR_STOP=1 "$@"
}

# reading <name> <pg|lab_ch> <query> [<option>...]: a query, kept as <name>.sql, and its rows, a
# JSON object each, kept as <name>.txt and printed.
reading() {
  local name=$1 store=$2 query=$3
  shift 3
  lab_write "${LAB_EVIDENCE:-evidence}/$name.sql" "$query"
  lab_sh "$name" "$store" "$@" <<< "$query"
}

# Stops (1) when a reading that must have rows has none: no data is no result.
must_have() {
  [ "$LAB_DRY_RUN" -eq 1 ] && return 0
  [ -s "$LAB_EVIDENCE/$1.txt" ] || lab_die 1 "$2"
}

readonly order_columns="
  command_id, action, event_id, sequence, reason, issued_at, expires_at, first_sent_at, outcome,
  outcome_detail, outcome_step, outcome_at AS outcome_at_by_agent, recorded_at,
  CASE WHEN outcome IS NOT NULL THEN outcome WHEN expires_at <= now() THEN 'expired'
       WHEN first_sent_at IS NOT NULL THEN 'sent' ELSE 'pending' END AS state,
  round(extract(epoch FROM first_sent_at - issued_at)::numeric, 1) AS seconds_to_send,
  round(extract(epoch FROM recorded_at - issued_at)::numeric, 1) AS seconds_to_report"
readonly channel_columns="
  isolation, isolation_since AS isolation_since_by_agent, command_key_id, command_sequence,
  command_state_at, command_signature_refused_at"

do_orders() {
  reading orders pg "SELECT row_to_json(o) FROM (SELECT $order_columns
  FROM ingest.response_orders WHERE agent_id = :'agent' ORDER BY sequence) o;" -v "agent=$agent_id"
  reading channel pg "SELECT row_to_json(a) FROM (SELECT agent_id, hostname, last_seen, $channel_columns
  FROM ingest.agents WHERE agent_id = :'agent') a;" -v "agent=$agent_id"
  must_have channel "S has no agent $agent_id"
  must_have orders "S has no order for $agent_id"
}

do_starts() {
  reading starts lab_ch "SELECT id AS event_id, toString(at) AS started_at, pid, path AS image,
       kernel_time AS can_be_ended, toString(arrival) AS arrived_at
FROM (
  SELECT toString(event_id) AS id, time AS at, process_pid AS pid, image_file_name AS path,
         process_kernel_created_time IS NOT NULL AS kernel_time, arrived_at AS arrival
  FROM cges_events FINAL
  WHERE agent_id = {agent:String} AND class_uid = 1007 AND activity_id = 1
    AND lower(process_name) = lower({image:String})
    AND time >= fromUnixTimestamp64Milli({from:Int64}) AND time < fromUnixTimestamp64Milli({to:Int64})
)
ORDER BY at DESC LIMIT 20
FORMAT JSONEachRow" --param_agent="$agent_id" --param_image="$image" --param_from="$from" --param_to="$to"
  must_have starts "no start of $image in the window"
}

ingest_log() {
  lab_compose logs --no-color --no-log-prefix --since "$(lab_ms_iso "$from")" --until "$(lab_ms_iso "$to")" ingest |
    respond log "$agent_id"
}

do_goodbyes() {
  reading agent pg "SELECT row_to_json(a) FROM (SELECT now() AS read_at, agent_id, hostname, last_seen,
  round(extract(epoch FROM now() - last_seen)::numeric, 1) AS seconds_since_last_request,
  leaving AS goodbye_of_last_request, host_kind, always_on,
  last_silence_since, last_silence_until, last_silence_leaving, last_silence_ended, last_silence_taken,
  round(extract(epoch FROM last_silence_until - last_silence_since)::numeric, 1) AS last_silence_seconds,
  $channel_columns
  FROM ingest.agents WHERE agent_id = :'agent') a;" -v "agent=$agent_id"
  must_have agent "S has no agent $agent_id"
  local window=(-v "agent=$agent_id" -v "from=$from" -v "to=$to")
  # Announced is shutdown or suspend (SPEC-036 Amendment 2026-12-25 §2); a stop is a goodbye too.
  reading silences pg "SELECT row_to_json(s) FROM (SELECT silent_since, leaving,
  COALESCE(leaving IN ('shutdown', 'suspend'), false) AS announced, after_alert, detected_at, resumed_at,
  ended, alert_id, incident_id,
  (SELECT i.status FROM ingest.incidents i WHERE i.incident_id = x.incident_id) AS incident_status
  FROM ingest.agent_silences x WHERE agent_id = :'agent' AND silent_since < to_timestamp(:to / 1000.0)
    AND COALESCE(resumed_at, now()) >= to_timestamp(:from / 1000.0) ORDER BY silent_since) s;" "${window[@]}"
  reading alerts pg "SELECT row_to_json(r) FROM (SELECT alert_id, rule_id, title, severity_id, status,
  event_time AS silent_since, created_at AS raised_at,
  round(extract(epoch FROM created_at - event_time)::numeric, 1) AS seconds_to_raise
  FROM ingest.alerts WHERE agent_id = :'agent' AND rule_id LIKE 'cg.agent%'
    AND event_time >= to_timestamp(:from / 1000.0) AND event_time < to_timestamp(:to / 1000.0)
  ORDER BY event_time) r;" "${window[@]}"
  lab_log "an announced absence leaves no row here, unless it ended agent_started (SPEC-036 Amendment 2026-12-25 §3)"
  local span="FROM heartbeats WHERE agent_id = {agent:String}
    AND arrived_at >= fromUnixTimestamp64Milli({from:Int64}) AND arrived_at < fromUnixTimestamp64Milli({to:Int64})"
  window=(--param_agent="$agent_id" --param_from="$from" --param_to="$to")
  reading requests lab_ch "SELECT n AS requests, toString(a) AS first, toString(b) AS last, bye AS going_offline
FROM (SELECT count() AS n, min(arrived_at) AS a, max(arrived_at) AS b, countIf(status = 'going_offline') AS bye
  $span)
WHERE n > 0
FORMAT JSONEachRow" "${window[@]}"
  reading gaps lab_ch "SELECT toString(before) AS silent_since, toString(at) AS heard_again, gap AS seconds,
       said AS status_before, uptime AS agent_seconds_on_return
FROM (
  SELECT arrived_at AS at, uptime_seconds AS uptime,
         lagInFrame(arrived_at, 1, arrived_at) OVER w AS before,
         lagInFrame(status) OVER w AS said,
         dateDiff('millisecond', before, at) / 1000 AS gap
  $span
  WINDOW w AS (ORDER BY arrived_at, sequence_number ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING)
)
WHERE gap >= $HEARD_WITHIN OR said = 'going_offline'
ORDER BY at
FORMAT JSONEachRow" "${window[@]}"
  lab_dp ingest-log ingest_log
  must_have requests "S received no request of $agent_id in the window"
}

# An agent that works can be a minute between two requests: a tick is left out when a POST with events
# went since the last one (agent/cg-agent/src/delivery.rs, batch_post_since_tick). A longer gap is an
# absence; the product itself says so later (ADR-0004, SPEC-036).
HEARD_WITHIN=65

# psql's own \watch, so that one session reads for the whole time; a line when its text changes. The
# shell's read takes each line as it comes: Ubuntu's awk, mawk, waits for a full buffer of a pipe,
# and a watch cut short would lose what was in it.
watch_rows() {
  local at seen row was=""
  pg -F '|' -v "agent=$agent_id" |
    while IFS='|' read -r at seen row; do
      if [ -n "$row" ] && [ "$row" != "$was" ]; then
        printf '{"at":"%s","last_seen":"%s","row":%s}\n' "$at" "$seen" "$row"
        was=$row
      fi
    done
}

do_watch() {
  local query="SELECT to_char(now(), 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"'), to_char(last_seen, 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"'),
  json_build_object('goodbye', leaving, 'silent', last_seen < now() - interval '$HEARD_WITHIN seconds',
    'last_silence_since', last_silence_since, 'last_silence_until', last_silence_until,
    'last_silence_leaving', last_silence_leaving, 'last_silence_ended', last_silence_ended,
    'isolation', isolation, 'command_sequence', command_sequence)
  FROM ingest.agents WHERE agent_id = :'agent' \\watch i=1 c=$((minutes * 60))"
  lab_write "${LAB_EVIDENCE:-evidence}/watch.sql" "$query"
  [ "$LAB_DRY_RUN" -eq 1 ] && return 0
  lab_sh watch watch_rows <<< "$query"
  must_have watch "S has no agent $agent_id"
}

do_capture() {
  local starts="FROM (
  SELECT time AS at, process_kernel_record_unavailable AS unknown, process_cmd_line_redacted AS hidden,
         process_cmd_line_possibly_truncated AS cut, process_command_line = '' AS blank
  FROM cges_events FINAL
  WHERE agent_id = {agent:String} AND class_uid = 1007 AND activity_id = 1
    AND time >= fromUnixTimestamp64Milli({from:Int64}) AND time < fromUnixTimestamp64Milli({to:Int64})
)"
  local window=(--param_agent="$agent_id" --param_from="$from" --param_to="$to")
  reading capture lab_ch "SELECT count() AS starts, countIf(NOT unknown AND NOT hidden) AS line_known,
       countIf(NOT unknown AND hidden) AS line_hidden_in_part, countIf(unknown) AS line_unknown,
       round(100 * countIf(unknown) / count(), 3) AS unknown_percent,
       countIf(NOT unknown AND blank) AS known_and_empty, countIf(cut) AS maybe_cut_by_windows,
       toString(min(at)) AS first, toString(max(at)) AS last
$starts
HAVING count() > 0
FORMAT JSONEachRow" "${window[@]}"
  reading unknown-by-minute lab_ch "SELECT toString(toStartOfMinute(at)) AS minute, count() AS starts, countIf(unknown) AS line_unknown
$starts
GROUP BY minute HAVING line_unknown > 0 ORDER BY minute
FORMAT JSONEachRow" "${window[@]}"
  must_have capture "S has no process start of $agent_id in the window"
}

# --- the user and the orders -----------------------------------------------------------------

# This host's address on its default route: Docker sends what S itself asks of it to the proxy,
# as what comes from outside.
own_address() { ip -4 route get 192.0.2.1 2> /dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1; }

# The dashboard as respond takes it: the user's file, the site, where it is, its authority.
dashboard_args() {
  local address ca=$evidence_root/lab-ca/ca.pem
  address=$(own_address)
  if [ "$LAB_DRY_RUN" -eq 0 ]; then
    [ "$(stat -c '%u %a' "$responder" 2> /dev/null)" = "0 600" ] || lab_die 2 "refused: $responder is absent or not root's alone (run responder)"
    [ -f "$ca" ] || lab_die 2 "refused: $ca is absent (lab-s-ca.sh create)"
    [ -n "$address" ] || lab_die 2 "refused: S has no default route"
  fi
  page=("$responder" "$dash_host" "$https_port" "${address:-S}" "$ca")
}

create_user() { (cd "$CG_PROJECT_DIR" && respond create "$responder" "$1" docker compose exec -T api node dist/cli/create-user.js --email "$1" --role analyst); }

do_responder() {
  if [ -e "$responder" ]; then
    lab_log "$responder exists: no user is made"
  else
    lab_run_tee create-user create_user "lab-responder-$(date -u +%Y%m%d%H%M%S)@cglab.internal"
  fi
  dashboard_args
  lab_run_tee sign-in respond sign-in "${page[@]}"
}

do_order() {
  local id state
  dashboard_args
  lab_run_tee order respond order "${page[@]}" "$sub" "$agent_id" "$event_id" "$reason"
  [ "$LAB_DRY_RUN" -eq 0 ] || return 0
  id=$(sed -n 's/.*"command_id": *"\([0-9a-f-]*\)".*/\1/p' "$LAB_EVIDENCE/order.txt")
  is_id "$id" || lab_die 1 "the order's answer names no command"
  lab_log "waiting for the agent's report, or for the order to expire"
  while :; do
    state=$(pg -v "id=$id" <<< "SELECT outcome IS NULL AND expires_at > now() FROM ingest.response_orders WHERE command_id = :'id';") ||
      lab_die 1 "the order could not be read; it stands: orders reads it"
    [ "$state" = t ] || break
    sleep 2
  done
  reading outcome pg "SELECT row_to_json(o) FROM (SELECT $order_columns
  FROM ingest.response_orders WHERE command_id = :'id') o;" -v "id=$id"
  must_have outcome "the order $id could not be read"
  ! grep -q '"state":"expired"' "$LAB_EVIDENCE/outcome.txt" || lab_die 1 "the order expired with no report of the agent"
}

# --- the VPN ---------------------------------------------------------------------------------

readonly vpn_unit=cg-lab-vpn vpn_dev=cgvpn0 vpn_port=1194
readonly vpn_openssl=(-config "$vpn_dir/openssl.cnf" -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes)
# DOCKER-USER: what comes from the tunnel to S's published ports goes past CG-LAB-ADMIT, which
# drops what is not H1's proxy.
readonly vpn_rule=(DOCKER-USER -i "$vpn_dev" -m conntrack --ctstate DNAT --ctdir ORIGINAL -m comment --comment "$vpn_unit" -j RETURN)

vpn_rule_there() { iptables -w -C "${vpn_rule[@]}" 2> /dev/null; }

vpn_down() {
  lab_rd vpn-log journalctl -u "$vpn_unit" --no-pager --utc -o short-iso-precise
  if systemctl is-active --quiet "$vpn_unit" 2> /dev/null; then lab_run systemctl stop "$vpn_unit"; fi
  [ "$LAB_DRY_RUN" -eq 1 ] || systemctl reset-failed "$vpn_unit" > /dev/null 2>&1 || true
  if vpn_rule_there; then lab_run iptables -w -D "${vpn_rule[@]}"; fi
}

# The first of a few networks that no route of S's overlaps, as <a.b.c>, its /24.
vpn_network() {
  local n
  for n in 10.99.126 10.231.126 172.31.126 192.168.231; do
    [ -n "$(overlapping_routes "$n.0/24")" ] || { echo "$n"; return 0; }
  done
  return 1
}

# A certificate of the lab's own authority: <server|client>.
vpn_certificate() {
  lab_run openssl req -new "${vpn_openssl[@]}" -subj "/CN=cg-lab-vpn-$1" -keyout "$vpn_dir/$1.key" -out "$vpn_dir/$1.csr"
  lab_run openssl x509 -req -in "$vpn_dir/$1.csr" -CA "$vpn_dir/ca.crt" -CAkey "$vpn_dir/ca.key" -CAcreateserial \
    -days 10 -extfile "$vpn_dir/openssl.cnf" -extensions "$1" -out "$vpn_dir/$1.crt"
}

vpn_create() {
  [ ! -e "$vpn_dir" ] || lab_die 2 "refused: $vpn_dir exists (vpn remove first)"
  local net
  net=$(vpn_network) || lab_die 1 "every network the tunnel could take overlaps one of S's routes"
  lab_run mkdir "$vpn_dir"
  trap 'rm -rf -- "$vpn_dir"' EXIT
  lab_write "$vpn_dir/openssl.cnf" "[req]
distinguished_name = dn
prompt = no
[dn]
CN = cg-lab VPN
[ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign
subjectKeyIdentifier = hash
[server]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
[client]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth"
  lab_run openssl req -x509 "${vpn_openssl[@]}" -extensions ca -subj "/CN=cg-lab VPN CA" -days 10 \
    -keyout "$vpn_dir/ca.key" -out "$vpn_dir/ca.crt"
  vpn_certificate server
  vpn_certificate client
  # No other certificate can be made: `remove` and `create` make a new authority.
  lab_run rm -f -- "$vpn_dir/ca.key"
  lab_write "$vpn_dir/server.conf" "port $vpn_port
proto tcp4-server
dev $vpn_dev
dev-type tun
topology subnet
server $net.0 255.255.255.0
ca ca.crt
cert server.crt
key server.key
dh none
tls-version-min 1.2
remote-cert-tls client
data-ciphers AES-256-GCM
keepalive 10 60
user nobody
group nogroup
persist-key
persist-tun
verb 3"
  # The tunnel stays up while the server cannot be reached, so the route to S does not go back to
  # H1's proxy, and it is tried again every 5 seconds.
  lab_write "$vpn_dir/pe.ovpn" "client
proto tcp4-client
remote $web_name $vpn_port
dev tun
nobind
persist-tun
resolv-retry infinite
connect-retry 5 5
remote-cert-tls server
verify-x509-name cg-lab-vpn-server name
tls-version-min 1.2
data-ciphers AES-256-GCM
verb 3
$(for part in ca:ca.crt cert:client.crt key:client.key; do
    printf '<%s>\n' "${part%%:*}"
    # The certificate alone, without the text openssl may write before it.
    if [ "$LAB_DRY_RUN" -eq 1 ]; then echo "(${part#*:})"; else sed -n '/^-----BEGIN/,/^-----END/p' "$vpn_dir/${part#*:}"; fi
    printf '</%s>\n' "${part%%:*}"
  done)"
  lab_run rm -f -- "$vpn_dir/client.key"
  trap - EXIT
  lab_log "state left: PE's file $vpn_dir/pe.ovpn, which holds its key: to PE by hand, never in the evidence"
  lab_log "through the tunnel S is $net.1: PE's hosts file maps the agent's server name to it for E15's step 4"
  lab_log "H1's proxy and its firewall rule take one more port, $vpn_port"
}

vpn_start() {
  local address net i
  [ "$LAB_DRY_RUN" -eq 1 ] || [ -f "$vpn_dir/server.conf" ] || lab_die 2 "refused: no $vpn_dir/server.conf (vpn create)"
  ! systemctl is-active --quiet "$vpn_unit" 2> /dev/null || lab_die 2 "refused: $vpn_unit runs (vpn stop first)"
  net=$(sed -n 's/^server \([0-9.]*\)\.0 .*/\1/p' "$vpn_dir/server.conf" 2> /dev/null || true)
  address=$(own_address)
  if [ "$LAB_DRY_RUN" -eq 0 ]; then
    [ -n "$address" ] || lab_die 2 "refused: S has no default route"
    [ -z "$(overlapping_routes "$net.0/24")" ] || lab_die 2 "refused: a route of S's overlaps $net.0/24 now (vpn remove, then create)"
    iptables -w -n -L DOCKER-USER > /dev/null 2>&1 || lab_die 2 "refused: Docker's DOCKER-USER chain does not exist"
  fi
  [ -c /dev/net/tun ] || lab_run modprobe tun
  trap vpn_down EXIT
  ! vpn_rule_there || lab_run iptables -w -D "${vpn_rule[@]}"
  lab_run iptables -w -I "${vpn_rule[@]}"
  lab_run systemd-run "--unit=$vpn_unit" "--description=cg-lab: the VPN of E15's step 4" --property=PrivateTmp=yes \
    "$(command -v openvpn || echo openvpn)" --cd "$vpn_dir" --config server.conf --local "${address:-S}"
  if [ "$LAB_DRY_RUN" -eq 0 ]; then
    for i in $(seq 1 20); do
      [ -z "$(ss -Hltn "src $address:$vpn_port")" ] || ! ip link show "$vpn_dev" > /dev/null 2>&1 || break
      [ "$i" -lt 20 ] || lab_die 1 "$vpn_unit does not listen on $address:$vpn_port within 10 s; its log is in the evidence"
      sleep 0.5
    done
  fi
  trap - EXIT
  lab_rd vpn-address ip -4 -br addr show "$vpn_dev"
  lab_rd vpn-admission iptables -w -S DOCKER-USER
  lab_log "state left: the VPN listens on ${address:-S}:$vpn_port; S is $net.1 through it. Run this again after WSL2 or" \
    "Docker restarts, and after lab-s-admit.sh apply, whose rule would come first"
}

vpn_stop() {
  vpn_down
  lab_log "state left: the VPN stopped and its admission removed; $vpn_dir stays, for start"
}

vpn_remove() {
  local left=""
  vpn_down
  [ ! -e "$vpn_dir" ] || lab_run rm -rf -- "$vpn_dir"
  [ "$LAB_DRY_RUN" -eq 0 ] || return 0
  [ ! -e "$vpn_dir" ] || left+=" $vpn_dir;"
  ! ip link show "$vpn_dev" > /dev/null 2>&1 || left+=" the adapter $vpn_dev;"
  ! vpn_rule_there || left+=" the rule of DOCKER-USER;"
  ! systemctl is-active --quiet "$vpn_unit" || left+=" the service $vpn_unit;"
  [ -z "$left" ] || lab_die 1 "left behind:$left"
  lab_log "state left: nothing of the VPN on S; port $vpn_port of H1's proxy and rule, and PE's client, are theirs to remove"
}

case "$command" in
  vpn)
    lab_require_cmd systemctl journalctl iptables
    case "$sub" in create | start) lab_require_cmd openvpn openssl systemd-run ss modprobe ;; esac
    "vpn_$sub"
    ;;
  *) "do_$command" ;;
esac
lab_reads_end
