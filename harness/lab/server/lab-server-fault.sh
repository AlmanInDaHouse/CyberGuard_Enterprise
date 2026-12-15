#!/usr/bin/env bash
# E6's server-side faults on S (docs/product/validation-plan.md, E6 :401-418): ingest stopped
# during an enrollment, the agents' two ports dropped by a DOCKER-USER rule during a retry wait
# (:407-409), and ingest's container paused before the service is stopped, for a stalled final
# request (:410-411); E5's and E13's runs may use them too. Each action records its UTC time,
# the moment the endpoint's readings are compared with.
#
#   sudo bash lab-server-fault.sh <action> --lab-host <S's name> --experiment <E5, E6...>
#     [--project-dir /srv/cyberguard] [--enroll-port 8444] [--heartbeat-port 8443]
#     [--evidence-root /var/lib/cg-evidence] [--dry-run]
#   <action>: stop-ingest | start-ingest | pause-ingest | unpause-ingest | drop-agent-ports |
#     admit-agent-ports | status
#
# stop-ingest and start-ingest run `docker compose stop ingest` and `docker compose start ingest`,
# then wait up to 120 s for its health check; pause-ingest and unpause-ingest run `docker compose
# pause|unpause ingest`. drop-agent-ports fills the chain CG-LAB-FAULT, jumped to first from
# DOCKER-USER, with a DROP of every forwarded packet whose original destination port is
# CG_ENROLL_PORT or CG_HEARTBEAT_PORT (install.md:50-51) and that goes to a Docker network's
# bridge from outside one: the agents' requests from the virtual machines and from PE, after
# Docker's DNAT. admit-agent-ports removes it. status prints the stack and the rules. Rules do
# not survive a reboot of S. lab-network.sh's chains are not touched.
#
# Exit codes: 0 done, 1 failed, 2 usage, 3 refused.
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
  stop-ingest | start-ingest | pause-ingest | unpause-ingest | drop-agent-ports | admit-agent-ports | status) shift ;;
  -h | --help | "") lab_usage ;;
  *) lab_usage_error "unknown action: $action" ;;
esac
LAB_SCRIPT=lab-server-fault-$action
lab_host=""
project_dir=/srv/cyberguard
enroll_port=8444
heartbeat_port=8443
evidence_root=/var/lib/cg-evidence
experiment=""
while [ $# -gt 0 ]; do
  case "$1" in
    --lab-host) lab_host=${2-} ;;
    --project-dir) project_dir=${2-} ;;
    --enroll-port) enroll_port=${2-} ;;
    --heartbeat-port) heartbeat_port=${2-} ;;
    --evidence-root) evidence_root=${2-} ;;
    --experiment) experiment=${2-} ;;
    --dry-run) LAB_DRY_RUN=1; shift; continue ;;
    *) lab_usage_error "unknown argument: $1" ;;
  esac
  [ $# -ge 2 ] || lab_usage_error "$1 needs a value"
  shift 2
done
lab_is_name "$experiment" || lab_usage_error "--experiment names the experiment, such as E6"
lab_is_path "$evidence_root" || lab_usage_error "--evidence-root is an absolute path"
[[ $enroll_port =~ ^[0-9]{1,5}$ ]] && [[ $heartbeat_port =~ ^[0-9]{1,5}$ ]] || lab_usage_error "the ports are numbers"

lab_guard "$lab_host"
lab_require_root
lab_require_cmd docker iptables
lab_project_dir "$project_dir"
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

ingest_health() {
  local id
  id=$(lab_compose ps -q ingest 2> /dev/null | head -n 1)
  [ -n "$id" ] || return 1
  docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$id"
}

status() {
  lab_read compose-ps lab_compose ps -a
  lab_read docker-user iptables -w -S DOCKER-USER
  lab_read lab-fault iptables -w -S CG-LAB-FAULT
}

case "$action" in
  stop-ingest)
    lab_run docker compose stop ingest
    lab_log "ingest stopped"
    ;;
  start-ingest)
    lab_run docker compose start ingest
    if [ "$LAB_DRY_RUN" -eq 0 ]; then
      health=""
      for _ in $(seq 1 120); do
        health=$(ingest_health || true)
        [ "$health" != healthy ] || break
        sleep 1
      done
      [ "$health" = healthy ] || lab_die 1 "ingest is not healthy 120 s after its start ($health)"
    fi
    lab_log "ingest started and healthy"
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
    [ "$LAB_DRY_RUN" -eq 1 ] || chain_exists DOCKER-USER || lab_die 3 "refused: Docker's DOCKER-USER chain does not exist"
    if chain_exists CG-LAB-FAULT; then ipt -F CG-LAB-FAULT; else ipt -N CG-LAB-FAULT; fi
    for p in "$enroll_port" "$heartbeat_port"; do
      ipt -A CG-LAB-FAULT -o br-+ ! -i br-+ -p tcp -m conntrack --ctdir ORIGINAL --ctorigdstport "$p" -j DROP
    done
    drop_fault_jumps
    ipt -I DOCKER-USER 1 -j CG-LAB-FAULT
    lab_log "the agents' ports $enroll_port and $heartbeat_port dropped"
    ;;
  admit-agent-ports)
    drop_fault_jumps
    if chain_exists CG-LAB-FAULT; then
      ipt -F CG-LAB-FAULT
      ipt -X CG-LAB-FAULT
    fi
    lab_log "the agents' ports admitted again"
    ;;
  status) ;;
esac
status
lab_log "done: $action"
