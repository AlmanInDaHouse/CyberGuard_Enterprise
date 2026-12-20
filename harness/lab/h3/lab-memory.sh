#!/usr/bin/env bash
# The free memory of the host that carries S, read before each experiment and recorded with it
# (docs/product/validation-plan.md:286, P1.4 :834-836; in the lab of 2026-12-20 :58-59). It
# changes nothing. It runs under the role the mark names:
# - H3, on H3, whose mark names S and H3: H3 carries S's stack, DC and at most one endpoint
#   machine beside it (:283), and this reading shows what each of them holds when an experiment
#   starts; virsh is required.
# - S, in cg-lab, the WSL2 distribution on H1 (*The lab of 2026-12-20* :53-59), whose mark names S
#   alone: no virtual machine exists there, and where virsh is absent the reading says so and
#   reads the rest.
#
#   sudo bash lab-memory.sh --params <the host's parameter file> --experiment <E2 to E14>
#     [--dry-run]
#
# From the parameter file (../README.md): evidenceRoot. It records /proc/meminfo and free -b, the
# running machines with their memory (virsh dominfo; on H3, or where virsh is installed), and the
# containers' memory (docker stats) when Docker runs, under the experiment's evidence (H3/ on H3,
# S/ in cg-lab), and prints one line: the memory available, the total, the swap used, and each
# running machine with its memory, or that no virtual machine exists.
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

# The role the guard checks: H3 unless the mark names S without H3 (cg-lab). The guard then reads
# the mark in full and refuses what it must: a mark that is absent, another account's or another
# machine's refuses under either role.
role=H3
mark_role=$( (lab_json_lines "$LAB_MARK" 2> /dev/null || true) |
  awk -F '\t' '$1 == "role" { print $2; exit }')
case ",$mark_role," in
  *,H3,*) ;;
  *,S,*) role=S ;;
esac
lab_guard "$role" "$params"
lab_param evidence_root evidenceRoot lab_is_lab_path \
  "an absolute path with a cg-lab, cglab or cg-evidence folder"

lab_require_root
if [ "$role" = H3 ]; then lab_require_cmd virsh free; else lab_require_cmd free; fi
lab_evidence_init "$evidence_root" "$experiment" "$role"

lab_read meminfo cat /proc/meminfo
lab_read free free -b
# A number of KiB as MiB, or "unknown".
mib() { if [[ ${1-} =~ ^[0-9]+$ ]]; then echo "$(($1 / 1024)) MiB"; else echo unknown; fi; }

machines=""
if [ "$role" = H3 ] || command -v virsh > /dev/null 2>&1; then
  lab_read machines-running virsh list --state-running --name
  while IFS= read -r d; do
    [ -n "$d" ] || continue
    lab_read "dominfo-$d" env LC_ALL=C virsh dominfo "$d"
    kib=$(LC_ALL=C virsh dominfo "$d" 2> /dev/null |
      awk '$1 == "Used" && $2 == "memory:" { print $3; exit }' || true)
    machines+=" $d ($(mib "$kib"))"
  done < <(virsh list --state-running --name 2> /dev/null || true)
  machines=${machines:- none}
else
  lab_log "virsh is not installed: no virtual machine exists on S in cg-lab"
  machines=" none (no virtual machine exists here)"
fi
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
if [[ $swap_total =~ ^[0-9]+$ ]] && [[ $swap_free =~ ^[0-9]+$ ]]; then
  swap_used=$((swap_total - swap_free))
fi
lab_log "$role before $experiment: available $(mib "$avail") of $(mib "$total")," \
  "swap used $(mib "$swap_used"); running machines:$machines"
lab_log "done: memory before $experiment"
