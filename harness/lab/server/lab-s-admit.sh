#!/usr/bin/env bash
# The admission of S's published ports in cg-lab, the WSL2 distribution on H1 that is S in the
# lab of 2026-12-20 (docs/product/validation-plan.md, *The lab of 2026-12-20*, *The machines*
# :53-59 and *The network* :77-90). PE reaches S through H1's port proxy (A, Manuel's choice,
# :80-90): every connection to S's ports then arrives in cg-lab from the proxy, whose source is
# H1's address on WSL2's virtual switch, cg-lab's default gateway, so the DOCKER-USER rule of
# *The network* (:326) cannot tell PE apart, and the inbound rule of H1's firewall admits PE alone
# in its place (:84-85). This script writes the chain CG-LAB-ADMIT that lab-server-lib.sh's
# lab_admit_check requires before lab-server-install.sh starts the stack: on H3,
# ../h3/lab-network.sh writes it; in cg-lab, this script does. It is cg-lab's alone: it refuses
# (2) unless the kernel is WSL2's and the mark names S without H3 (lab-server-lib.sh's
# lab_cg_lab_only).
#
#   sudo bash lab-s-admit.sh apply|remove|status --params <S's parameter file>
#     [--experiment prep] [--dry-run]
#
# From S's parameter file (lab-params.example.cg-lab.json; ../README.md): evidenceRoot.
#
# apply reads cg-lab's default route (`ip -4 route show default`), refuses unless there is one
# and its gateway is a private IPv4 address (10/8, 172.16/12, 192.168/16), and records it. It
# refuses while Docker's DOCKER-USER chain does not exist (Docker with iptables: true must run),
# and while a CG-LAB-ADMIT exists that is not its own (../h3/lab-network.sh's, on H3). It builds
# the new rules in a chain of its own, CG-LAB-ADMIT-NEW: RETURN from S's own bridges (br-+ and
# docker0), RETURN from the gateway, the port proxy's source, then a final DROP. Then it inserts
# the jump to it first in DOCKER-USER, for every connection Docker's DNAT made, as lab-network.sh
# does, that is to any of S's published ports, TCP or UDP; only then deletes the former jumps to
# CG-LAB-ADMIT and the former chain, and renames CG-LAB-ADMIT-NEW to CG-LAB-ADMIT, the jump
# following it. So a run again, after WSL2 changed the gateway, never leaves S's ports without an
# admission while it runs: at each step a jump to a chain whose last rule drops comes first. Its
# rules and its jump carry the comment cg-lab-s-admit, but the final DROP, which stays the bare
# rule lab_admit_check reads. When it fails before the former chain is deleted, it removes its own
# stage and jump and leaves the former chain admitting; when it fails after, it keeps its stage,
# which admits the same, and asks for apply again (apply_failed). remove deletes the
# jumps that carry the comment and, when it is its own, the chain; it refuses (2), changing
# nothing, a chain or a jump it did not write. status prints the default route, cg-lab's
# addresses, DOCKER-USER, CG-LAB-ADMIT with its counters and lab-server-fault.sh's CG-LAB-FAULT,
# and says whether the admitted source is still the gateway: cg-lab's address and its gateway
# change when WSL2 restarts, and the port proxy is set again then (:85-86). IPv6 is not filtered:
# the bundle publishes on 0.0.0.0, and WSL2's NAT gives cg-lab no inbound IPv6.
#
# The rules do not survive WSL2's restart, nor Docker's: run apply again after cg-lab starts and
# after Docker restarts, then status. While the chain is missing (a restart before apply runs
# again, with a stack that starts on its own), S's published ports are open to whatever reaches
# cg-lab's eth0, and WSL2's NAT lets only H1 reach it: H1 itself, the gateway, admitted anyway,
# and, through A's port proxy, PE alone, by H1's firewall rule. From the hotspot, H1's rule is the
# effective control; this chain is the second one, inside cg-lab.
#
# Exit codes: 0 done, 1 failed, 2 refused (the usage, the mark, the parameter file, or the
# action's own precondition), with one line naming the reason.
set -euo pipefail
LAB_SCRIPT=lab-s-admit
here=$(dirname "$0")
# shellcheck source=../h3/lab-lib.sh
. "$here/../h3/lab-lib.sh"
# shellcheck source=lab-server-lib.sh
. "$here/lab-server-lib.sh"
LAB_ARGS=("$@")

action=${1-}
case "$action" in
  apply | remove | status) shift; LAB_SCRIPT=lab-s-admit-$action ;;
  -h | --help) lab_usage ;;
  *) lab_usage_error "the action is apply, remove or status" ;;
esac
params=""
experiment=prep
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
lab_is_name "$experiment" || lab_usage_error "--experiment is a name such as prep or E1"

lab_guard S "$params"
lab_cg_lab_only
lab_param evidence_root evidenceRoot lab_is_lab_path \
  "an absolute path with a cg-lab, cglab or cg-evidence folder"

lab_require_root
lab_require_cmd iptables ip
lab_evidence_init "$evidence_root" "$experiment" S

readonly tag=cg-lab-s-admit
# apply builds the new rules here, then renames the chain CG-LAB-ADMIT.
readonly stage=CG-LAB-ADMIT-NEW

# A private IPv4 address (RFC 1918): WSL2's virtual switch takes one.
lab_is_private_ipv4() {
  lab_is_ipv4 "$1" || return 1
  lab_cidr_overlap "$1" 10.0.0.0/8 || lab_cidr_overlap "$1" 172.16.0.0/12 ||
    lab_cidr_overlap "$1" 192.168.0.0/16
}

ipt() { lab_run iptables -w "$@"; }

chain_exists() { iptables -w -n -L "$1" > /dev/null 2>&1; }

# The jumps DOCKER-USER makes to a chain, CG-LAB-ADMIT unless one is named, as `iptables -S`
# prints them.
admit_jumps() {
  iptables -w -S DOCKER-USER 2> /dev/null | grep -E -- "-j ${1:-CG-LAB-ADMIT}\$" || true
}

# Whether a chain (CG-LAB-ADMIT unless one is named) and every jump to it are this script's:
# each rule of the chain but a bare DROP, and each jump from DOCKER-USER, carries the comment.
# ../h3/lab-network.sh's carry none.
admit_is_ours() {
  local chain=${1:-CG-LAB-ADMIT} line
  while IFS= read -r line; do
    case "$line" in
      '' | "-N $chain" | "-A $chain -j DROP") ;;
      *"--comment $tag "*) ;;
      *) return 1 ;;
    esac
  done < <(iptables -w -S "$chain" 2> /dev/null || true)
  while IFS= read -r line; do
    [ -z "$line" ] || [[ $line == *"--comment $tag "* ]] || return 1
  done <<< "$(admit_jumps "$chain")"
}

# Deletes the jumps to a chain (CG-LAB-ADMIT unless one is named) that carry the comment.
drop_our_jumps() {
  local line parts
  chain_exists DOCKER-USER || return 0
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    [[ $line == *"--comment $tag "* ]] || continue
    read -ra parts <<< "${line/#-A /-D }"
    ipt "${parts[@]}"
  done <<< "$(admit_jumps "${1:-CG-LAB-ADMIT}")"
}

# Flushes and deletes a chain, when it exists.
drop_chain() {
  chain_exists "$1" || return 0
  ipt -F "$1"
  ipt -X "$1"
}

remove_ours() {
  drop_our_jumps "$stage"
  drop_our_jumps
  drop_chain "$stage"
  drop_chain CG-LAB-ADMIT
}

# apply's undoing when it fails midway, by the phase it reached (apply_phase): before the former
# chain is deleted, only this run's stage and its jump are removed, and the former CG-LAB-ADMIT
# and its jump stay as they were; after it, the stage and its jump stay, since together they
# admit and drop as CG-LAB-ADMIT would, and apply must run again to give the chain its name.
apply_phase=none
apply_failed() {
  local rc=$?
  [ "$rc" -ne 0 ] || return 0
  set +e
  case "$apply_phase" in
    swapped)
      lab_log "apply failed (exit $rc) after the former chain was deleted: $stage and its jump" \
        "stay and admit as before; run apply again so that the chain is named CG-LAB-ADMIT" ;;
    *)
      lab_log "apply failed (exit $rc): this run's $stage and its jump are removed;" \
        "a former CG-LAB-ADMIT, if any, is left as it was"
      drop_our_jumps "$stage"
      drop_chain "$stage" ;;
  esac
  status
}

# The default route's gateway and interface: "<gateway> <interface>", or nothing.
default_route() {
  ip -4 route show default 2> /dev/null |
    awk '$1 == "default" && $2 == "via" { print $3, ($4 == "dev" ? $5 : "?") }'
}

# The source CG-LAB-ADMIT admits, read from its rules: the -s address but S's bridges; nothing
# when the chain is missing (pipefail would otherwise stop status after remove).
admitted_source() {
  { iptables -w -S CG-LAB-ADMIT 2> /dev/null || true; } |
    sed -n 's|^-A CG-LAB-ADMIT -s \([0-9.]*\)/32 .*|\1|p' | head -n 1
}

status() {
  local gw admitted
  lab_read default-route ip -4 route show default
  lab_read addresses ip -4 -br addr
  lab_read docker-user iptables -w -S DOCKER-USER
  lab_read lab-admit iptables -w -v -S CG-LAB-ADMIT
  lab_read lab-fault iptables -w -S CG-LAB-FAULT
  if [ "$LAB_DRY_RUN" -eq 1 ] && [ "$(id -u)" -ne 0 ]; then
    lab_log "state left: (a dry run as $(id -un) cannot read it)"
    return 0
  fi
  gw=$(default_route | head -n 1 | cut -d ' ' -f 1)
  admitted=$(admitted_source)
  if ! chain_exists CG-LAB-ADMIT; then
    lab_log "state left: no CG-LAB-ADMIT; lab-server-install.sh refuses to start the stack"
  elif [ -n "$admitted" ] && [ "$admitted" = "$gw" ]; then
    lab_log "state left: CG-LAB-ADMIT admits S's bridges and the gateway $gw," \
      "the port proxy's source, and drops the rest"
  else
    lab_log "state left: CG-LAB-ADMIT admits ${admitted:-no address}, and the default gateway" \
      "is ${gw:-absent}: run apply again (WSL2 restarted?)"
  fi
}

not_ours() {
  lab_die 2 "refused: $1, or a jump to it, is not this script's (../h3/lab-network.sh's?): $2"
}

case "$action" in
  apply)
    route=$(default_route)
    n=$(printf '%s' "$route" | grep -c . || true)
    if [ "$LAB_DRY_RUN" -eq 1 ] && [ "$n" -ne 1 ]; then
      route="172.16.0.1 eth0"
      n=1
      lab_log "dry run: the default route could not be read; a placeholder stands for it: $route"
    fi
    [ "$n" -eq 1 ] ||
      lab_die 2 "refused: cg-lab has $n default routes; the port proxy's source is the one default gateway"
    gw=${route%% *}
    dev=${route#* }
    lab_is_private_ipv4 "$gw" ||
      lab_die 2 "refused: the default gateway $gw is not a private IPv4 address" \
        "(WSL2's virtual switch gives one)"
    lab_read default-route-before ip -4 route show default
    lab_log "the port proxy's source: the default gateway $gw, on $dev"
    if [ "$LAB_DRY_RUN" -eq 0 ]; then
      chain_exists DOCKER-USER ||
        lab_die 2 "refused: Docker's DOCKER-USER chain does not exist (Docker with iptables: true must run)"
      ! chain_exists CG-LAB-ADMIT || admit_is_ours || not_ours CG-LAB-ADMIT "remove it there"
      ! chain_exists "$stage" || admit_is_ours "$stage" || not_ours "$stage" "remove it there"
    fi
    trap apply_failed EXIT
    # A stage an apply that stopped midway left.
    drop_our_jumps "$stage"
    drop_chain "$stage"
    # The new rules, in the stage, while the former chain, if any, still admits.
    ipt -N "$stage"
    ipt -A "$stage" -i br-+ -m comment --comment "$tag" -j RETURN
    ipt -A "$stage" -i docker0 -m comment --comment "$tag" -j RETURN
    ipt -A "$stage" -s "$gw/32" -m comment --comment "$tag" -j RETURN
    ipt -A "$stage" -j DROP
    # The new jump first, then the former jumps and chain deleted: no moment without admission.
    ipt -I DOCKER-USER 1 -m conntrack --ctstate DNAT --ctdir ORIGINAL -m comment --comment "$tag" -j "$stage"
    apply_phase=swapped
    drop_our_jumps
    drop_chain CG-LAB-ADMIT
    # The jump follows the renamed chain.
    ipt -E "$stage" CG-LAB-ADMIT
    apply_phase=done
    trap - EXIT
    lab_log "S's published ports admitted from S's bridges and from $gw alone;" \
      "H1's firewall rule admits PE alone to the port proxy"
    ;;

  remove)
    if [ "$LAB_DRY_RUN" -eq 0 ]; then
      ! chain_exists CG-LAB-ADMIT || admit_is_ours || not_ours CG-LAB-ADMIT "nothing removed"
      ! chain_exists "$stage" || admit_is_ours "$stage" || not_ours "$stage" "nothing removed"
    fi
    remove_ours
    lab_log "CG-LAB-ADMIT and its jumps removed;" \
      "lab-server-install.sh refuses to start the stack until apply runs again"
    ;;

  status) ;;
esac
status
lab_log "done: $action"
