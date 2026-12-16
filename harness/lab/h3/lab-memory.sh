#!/usr/bin/env bash
# H3's free memory, read before each experiment and recorded with it
# (docs/product/validation-plan.md:116, P1.4 :643-645). H3 carries S's stack, DC and at most one
# endpoint machine beside it (:113): this reading shows what each of them holds when an
# experiment starts. It changes nothing.
#
#   sudo bash lab-memory.sh --params <H3's parameter file> --experiment <E2 to E14>
#     [--dry-run]
#
# From the parameter file (../README.md): evidenceRoot. It records /proc/meminfo and free -b, the
# running machines with their memory (virsh dominfo), and the containers' memory (docker stats)
# when Docker runs, under the experiment's evidence, and prints one line: the memory available,
# the total, the swap used, and each running machine with its memory.
#
# Exit codes: 0 done, 1 failed, 2 refused (the usage, the mark, the parameter file, or the
# action's own precondition), with one line naming the reason.
set -euo pipefail
LAB_SCRIPT=lab-memory
# shellcheck source=lab-lib.sh
. "$(dirname "$0")/lab-lib.sh"
LAB_ARGS=("$@")

params=""
experiment=""
while [ $# -gt 0 ]; do
  case "$1" in
    --params) params=${2-} ;;
    --experiment) experiment=${2-} ;;
    --dry-run) LAB_DRY_RUN=1; shift; continue ;;
    -h | --help) lab_usage ;;
    *) lab_usage_error "unknown argument: $1" ;;
  esac
  [ $# -ge 2 ] || lab_usage_error "$1 needs a value"
  shift 2
done
lab_is_name "$experiment" || lab_usage_error "--experiment names the experiment about to start, such as E5"

lab_guard H3 "$params"
lab_param evidence_root evidenceRoot lab_is_lab_path "an absolute path with a cg-lab, cglab or cg-evidence folder"

lab_require_root
lab_require_cmd virsh free
lab_evidence_init "$evidence_root" "$experiment" H3

lab_read meminfo cat /proc/meminfo
lab_read free free -b
lab_read machines-running virsh list --state-running --name
# A number of KiB as MiB, or "unknown".
mib() { if [[ ${1-} =~ ^[0-9]+$ ]]; then echo "$(($1 / 1024)) MiB"; else echo unknown; fi; }

machines=""
while IFS= read -r d; do
  [ -n "$d" ] || continue
  lab_read "dominfo-$d" env LC_ALL=C virsh dominfo "$d"
  kib=$(LC_ALL=C virsh dominfo "$d" 2> /dev/null | awk '$1 == "Used" && $2 == "memory:" { print $3; exit }' || true)
  machines+=" $d ($(mib "$kib"))"
done < <(virsh list --state-running --name 2> /dev/null || true)
if command -v docker > /dev/null 2>&1; then
  lab_read containers-memory docker stats --no-stream --format '{{.Name}} {{.MemUsage}}'
else
  lab_log "docker is not installed: no container to read"
fi
mem_kib() { awk -v k="$1:" '$1 == k { print $2; exit }' /proc/meminfo 2> /dev/null || true; }
avail=$(mem_kib MemAvailable)
total=$(mem_kib MemTotal)
swap_total=$(mem_kib SwapTotal)
swap_free=$(mem_kib SwapFree)
swap_used=""
if [[ $swap_total =~ ^[0-9]+$ ]] && [[ $swap_free =~ ^[0-9]+$ ]]; then swap_used=$((swap_total - swap_free)); fi
lab_log "H3 before $experiment: available $(mib "$avail") of $(mib "$total"), swap used $(mib "$swap_used"); running machines:${machines:- none}"
lab_log "done: memory before $experiment"
