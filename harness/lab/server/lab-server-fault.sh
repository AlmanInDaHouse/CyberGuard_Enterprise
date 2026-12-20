#!/usr/bin/env bash
# E6's server-side faults on S (docs/product/validation-plan.md, E6 :606-623): ingest stopped
# during an enrollment, the agents' two ports dropped by a DOCKER-USER rule during a retry wait
# (:612-614), and ingest's container paused before the service is stopped, for a stalled final
# request (:615-616); E5's and E13's runs may use them too. Each action records its UTC time,
# the moment the endpoint's readings are compared with, and the state it leaves (*The evidence*,
# :460).
#
#   sudo bash lab-server-fault.sh <action> --params <the machine's parameter file>
#     --experiment <E5, E6...> [--dry-run]
#   <action>: stop-ingest | start-ingest | pause-ingest | unpause-ingest | drop-agent-ports |
#     admit-agent-ports | restore | status
#
# S's parameter file (cg-lab's, or H3's on H3) gives the evidence folder (evidenceRoot), the
# bundle's directory (s.bundleDir) and the agents' two ports (s.ports.enroll, s.ports.heartbeat),
# which must be the ones the installation's .env publishes (install.md:50-51): it refuses otherwise.
#
# stop-ingest and start-ingest run `docker compose stop ingest` and `docker compose start ingest`,
# then wait up to 120 s for its health check; pause-ingest and unpause-ingest run `docker compose
# pause|unpause ingest`. drop-agent-ports fills the chain CG-LAB-FAULT, jumped to first from
# DOCKER-USER, with a DROP of every forwarded packet whose original destination port is the
# enrollment's or the heartbeat's and that goes to a Docker network's bridge from outside one:
# the agents' requests from PE (and on H3 from the virtual machines), after Docker's DNAT; when
# it fails midway, it removes what it wrote. In cg-lab PE's requests reach S through H1's port
# proxy (validation-plan.md:80-90), which accepts PE's connection before it connects to S: the
# drop shows to the agent as a connection the proxy closes unanswered, not as one never accepted,
# and E6's record names this lab's path. admit-agent-ports removes the jump and the chain. restore
# undoes every fault: ingest unpaused, started and healthy, and the agents' ports admitted, so
# that a run that stopped between a fault and its undoing leaves S as before. status prints the
# stack and the rules. The rules do not survive a reboot of S, nor a restart of Docker that
# empties DOCKER-USER. lab-network.sh's chains are not touched.
#
# Exit codes: 0 done, 1 failed, 2 refused (the usage, the guard's mark or parameter file, or a
# precondition), with one line naming the reason.
set -euo pipefail
LAB_SCRIPT=lab-server-fault
here=$(dirname "$0")
# shellcheck source=../h3/lab-lib.sh
. "$here/../h3/lab-lib.sh"
# shellcheck source=lab-server-lib.sh
. "$here/lab-server-lib.sh"
LAB_ARGS=("$@")

action=${1-}
case "$action" in
  stop-ingest | start-ingest | pause-ingest | unpause-ingest | drop-agent-ports | admit-agent-ports | restore | status) shift ;;
  -h | --help) lab_usage ;;
  *) lab_usage_error "the action is stop-ingest, start-ingest, pause-ingest, unpause-ingest, drop-agent-ports, admit-agent-ports, restore or status" ;;
esac
LAB_SCRIPT=lab-server-fault-$action
params=""
experiment=""
while [ $# -gt 0 ]; do
  case "$1" in
    --params) params=${2-} ;;
    --experiment) experiment=${2-} ;;
    --dry-run) LAB_DRY_RUN=1; shift; continue ;;
    *) lab_usage_error "unknown argument: $1" ;;
  esac
  [ $# -ge 2 ] || lab_usage_error "$1 needs a value"
  shift 2
done

lab_guard S "$params"

lab_is_name "$experiment" || lab_usage_error "--experiment names the experiment, such as E6"
lab_param evidence_root evidenceRoot lab_is_lab_path "an absolute path with a cg-lab, cglab or cg-evidence folder"
lab_param bundle_dir s.bundleDir lab_is_path "the installed bundle's directory, an absolute path"
lab_param enroll_port s.ports.enroll lab_is_port "S's enrollment port, CG_ENROLL_PORT"
lab_param heartbeat_port s.ports.heartbeat lab_is_port "S's heartbeat port, CG_HEARTBEAT_PORT"

lab_require_root
lab_require_cmd docker iptables
lab_project_dir "$bundle_dir"
lab_ports_match CG_ENROLL_PORT "$enroll_port" 8444 CG_HEARTBEAT_PORT "$heartbeat_port" 8443
lab_evidence_init "$evidence_root" "$experiment" S
lab_log "cd $CG_PROJECT_DIR"
[ "$LAB_DRY_RUN" -eq 1 ] || cd "$CG_PROJECT_DIR"

ipt() { lab_run iptables -w "$@"; }
chain_exists() { iptables -w -n -L "$1" > /dev/null 2>&1; }

drop_fault_jumps() {
  local line parts
  chain_exists DOCKER-USER || return 0
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    read -ra parts <<< "${line/#-A /-D }"
    ipt "${parts[@]}"
  done < <(iptables -w -S DOCKER-USER 2> /dev/null | grep -E -- '-j CG-LAB-FAULT$' || true)
}

remove_fault_chain() {
  drop_fault_jumps
  if chain_exists CG-LAB-FAULT; then
    ipt -F CG-LAB-FAULT
    ipt -X CG-LAB-FAULT
  fi
}

# drop-agent-ports' undoing when it fails midway: no half-written chain is left.
drop_failed() {
  local rc=$?
  [ "$rc" -ne 0 ] || return 0
  set +e
  lab_log "drop-agent-ports failed (exit $rc): its rules are removed"
  remove_fault_chain
  state_left
}

ingest_id() { lab_compose ps -a -q ingest 2> /dev/null | head -n 1; }

# ingest's container state: running, paused, exited..., or absent.
ingest_state() {
  local id
  id=$(ingest_id)
  [ -n "$id" ] || {
    echo absent
    return 0
  }
  docker inspect --format '{{.State.Status}}' "$id" 2> /dev/null || echo unknown
}

ingest_health() {
  local id
  id=$(ingest_id)
  [ -n "$id" ] || return 1
  docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$id"
}

start_ingest() {
  lab_run docker compose start ingest
  if [ "$LAB_DRY_RUN" -eq 0 ]; then
    local health=""
    for _ in $(seq 1 120); do
      health=$(ingest_health || true)
      [ "$health" != healthy ] || break
      sleep 1
    done
    [ "$health" = healthy ] || lab_die 1 "ingest is not healthy 120 s after its start ($health)"
  fi
  lab_log "ingest started and healthy"
}

# The state each action leaves (validation-plan.md:460): ingest's container, and the fault rule.
state_left() {
  local jump=no chain=absent
  if [ "$LAB_DRY_RUN" -eq 1 ] && [ "$(id -u)" -ne 0 ]; then
    lab_log "state left: (a dry run as $(id -un) cannot read it)"
    return 0
  fi
  chain_exists CG-LAB-FAULT && chain=present
  iptables -w -S DOCKER-USER 2> /dev/null | grep -q -E -- '-j CG-LAB-FAULT$' && jump=yes
  lab_log "state left: ingest $(ingest_state); CG-LAB-FAULT $chain, jumped to from DOCKER-USER: $jump"
}

status() {
  lab_read compose-ps lab_compose ps -a
  lab_read docker-user iptables -w -S DOCKER-USER
  if chain_exists CG-LAB-FAULT; then lab_read lab-fault iptables -w -S CG-LAB-FAULT; fi
}

case "$action" in
  stop-ingest)
    lab_run docker compose stop ingest
    lab_log "ingest stopped"
    ;;
  start-ingest)
    start_ingest
    ;;
  pause-ingest)
    lab_run docker compose pause ingest
    lab_log "ingest paused"
    ;;
  unpause-ingest)
    lab_run docker compose unpause ingest
    lab_log "ingest unpaused"
    ;;
  drop-agent-ports)
    [ "$LAB_DRY_RUN" -eq 1 ] || chain_exists DOCKER-USER || lab_die 2 "refused: Docker's DOCKER-USER chain does not exist"
    trap drop_failed EXIT
    if chain_exists CG-LAB-FAULT; then ipt -F CG-LAB-FAULT; else ipt -N CG-LAB-FAULT; fi
    for p in "$enroll_port" "$heartbeat_port"; do
      ipt -A CG-LAB-FAULT -o br-+ ! -i br-+ -p tcp -m conntrack --ctdir ORIGINAL --ctorigdstport "$p" -j DROP
    done
    drop_fault_jumps
    ipt -I DOCKER-USER 1 -j CG-LAB-FAULT
    trap - EXIT
    lab_log "the agents' ports $enroll_port and $heartbeat_port dropped; admit-agent-ports or restore undoes it"
    ;;
  admit-agent-ports)
    remove_fault_chain
    lab_log "the agents' ports admitted again"
    ;;
  restore)
    state=$(ingest_state)
    lab_log "ingest's container: $state"
    [ "$state" != absent ] || [ "$LAB_DRY_RUN" -eq 1 ] || lab_die 1 "ingest has no container: run docker compose up -d --wait in $CG_PROJECT_DIR"
    if [ "$state" = paused ] || [ "$LAB_DRY_RUN" -eq 1 ]; then
      lab_run docker compose unpause ingest
      state=running
    fi
    if [ "$state" != running ] || [ "$LAB_DRY_RUN" -eq 1 ]; then start_ingest; fi
    remove_fault_chain
    lab_log "S restored: ingest running, the agents' ports admitted"
    ;;
  status) ;;
esac
status
state_left
lab_log "done: $action"
