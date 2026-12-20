#!/usr/bin/env bash
# The powered-off checkpoints of the lab's virtual machines on H3 (docs/product/validation-plan.md,
# *Roles* :246-253): each is a frozen qcow2 layer of the machine's disk with copies of its UEFI
# variables and its TPM state. The machine runs on an overlay of that layer; a revert discards
# the overlay, creates a new one on the layer and restores the copies, so a machine reverted
# always boots anew and never resumes a running agent. E3, E5, E6, E8, E9, E13 and E14 start
# from one (:552, :592, :608, :639, E9 :236-237, :716, :731).
#
#   sudo bash lab-checkpoint.sh take|revert|list|delete --params <H3's parameter file>
#     --vm dc|v2019|v10|v11 [--label <label>] [--power-off] [--start] [--experiment prep]
#     [--dry-run]
#
# From the parameter file (../README.md): evidenceRoot, h3.poolDir and h3.machines.<vm>.name.
# It acts on the lab's machines alone: --vm is a machine of the file, and its disk must be
# <poolDir>/<name>/disk.qcow2, as lab-vm-create.sh makes it. A checkpoint <label> (lowercase
# letters, digits and '-') is, beside the disk:
#   cp-<label>.qcow2   the frozen layer, mode 0444, which nothing writes again;
#   cp-<label>.vars.fd the UEFI variables; cp-<label>.tpm2/ the TPM state (swtpm's directory);
#   cp-<label>.sha256  the SHA-256 of both copies; cp-<label>.info its record.
# take  needs the machine shut off. The disk becomes cp-<label>.qcow2 and a new disk.qcow2 is an
#       overlay on it; the copies are made. Checkpoints chain: a later take freezes the overlay.
#       A take that fails part-way puts the disk back as it was and removes what it made.
# revert needs the machine shut off, or --power-off, which turns it off at once (virsh destroy,
#       a power cut: what the overlay held is discarded anyway). It checks the copies' SHA-256,
#       refuses a disk.qcow2 that is not an overlay, stages the copies beside the live files,
#       then replaces the disk and swaps the copies in. --start boots the machine after it. The
#       revert's UTC time is in run.log: a copy signal the server raises after it is recorded,
#       not read as E9's (:252-253, ../server/lab-evaluate.sh).
# list  prints the checkpoints and the disk's backing chain.
# delete refuses a checkpoint that any qcow2 of the pool still has as a backing file, or when a
#       qcow2 of the pool cannot be read.
# Its evidence: the backing chain before and after, the SHA-256 lists and the records.
#
# Exit codes: 0 done, 1 failed, 2 refused (the usage, the mark, the parameter file, or the
# action's own precondition), with one line naming the reason.
set -euo pipefail
LAB_SCRIPT=lab-checkpoint
# shellcheck source=lab-lib.sh
. "$(dirname "$0")/lab-lib.sh"
LAB_ARGS=("$@")

action=${1-}
case "$action" in
  take | revert | list | delete) shift; LAB_SCRIPT=lab-checkpoint-$action ;;
  -h | --help) lab_usage ;;
  *) lab_usage_error "the action is take, revert, list or delete" ;;
esac
params=""
vm_key=""
label=""
power_off=0
start=0
experiment=prep
while [ $# -gt 0 ]; do
  case "$1" in
    --params) params=${2-} ;;
    --vm) vm_key=${2-} ;;
    --label) label=${2-} ;;
    --experiment) experiment=${2-} ;;
    --power-off) power_off=1; shift; continue ;;
    --start) start=1; shift; continue ;;
    --dry-run) LAB_DRY_RUN=1; shift; continue ;;
    *) lab_usage_error "unknown argument: $1" ;;
  esac
  [ $# -ge 2 ] || lab_usage_error "$1 needs a value"
  shift 2
done
case "$vm_key" in dc | v2019 | v10 | v11) ;; *) lab_usage_error "--vm is dc, v2019, v10 or v11" ;; esac
[ "$action" = list ] || lab_is_label "$label" || lab_usage_error "--label is lowercase letters, digits and '-', at most 40"
lab_is_name "$experiment" || lab_usage_error "--experiment is a name such as prep or E5"

lab_guard H3 "$params"
lab_param evidence_root evidenceRoot lab_is_lab_path "an absolute path with a cg-lab, cglab or cg-evidence folder"
lab_param pool_dir h3.poolDir lab_is_lab_path "an absolute path with a cg-lab, cglab or cg-evidence folder"
lab_param vm "h3.machines.$vm_key.name" lab_is_name "a machine name of letters, digits, '.', '_' and '-'"

lab_require_root
lab_require_cmd virsh qemu-img sha256sum
[ "$LAB_DRY_RUN" -eq 1 ] || lab_vm_defined "$vm" || lab_die 2 "refused: libvirt holds no machine named $vm"
lab_evidence_init "$evidence_root" "$experiment" H3

disk=$(lab_vm_lab_disk "$vm" "$pool_dir")
dir=$(dirname "$disk")
cp_disk="$dir/cp-$label.qcow2"
cp_vars="$dir/cp-$label.vars.fd"
cp_tpm="$dir/cp-$label.tpm2"
cp_sums="$dir/cp-$label.sha256"
cp_info="$dir/cp-$label.info"

has_tpm=0
if lab_vm_has_tpm "$vm"; then has_tpm=1; fi
tpm_dir=""
[ "$has_tpm" -eq 0 ] || tpm_dir=$(lab_vm_tpm_dir "$vm")

# The SHA-256 of the copies, as `sha256sum -c` reads them back, from the checkpoint's directory.
copy_sums() {
  (
    cd "$dir"
    sha256sum "cp-$label.vars.fd"
    if [ -d "cp-$label.tpm2" ]; then find "cp-$label.tpm2" -type f -print0 | sort -z | xargs -0 -r sha256sum; fi
  )
}

require_shut_off() {
  [ "$LAB_DRY_RUN" -eq 1 ] && return 0
  lab_vm_shut_off "$vm" || lab_die 2 "refused: $vm is not shut off"
}

chain() { qemu-img info -U --backing-chain "$disk"; }

# A take that stops after the disk was moved: the disk back as it was, and the checkpoint's
# files, which did not exist before it (take refuses otherwise), removed.
take_moved=0
take_done=0
take_rollback() {
  local code=$?
  if [ "$take_moved" -eq 0 ] || [ "$take_done" -eq 1 ]; then return 0; fi
  set +e
  lab_log "take stopped (exit $code): $vm's disk is put back and the partial checkpoint removed"
  lab_run rm -f "$disk"
  lab_run chmod 0644 "$cp_disk"
  lab_run mv "$cp_disk" "$disk"
  lab_run rm -f "$cp_vars" "$cp_sums" "$cp_info"
  lab_run rm -rf "$cp_tpm"
  lab_read backing-chain-rolled-back chain
  exit "$code"
}

case "$action" in
  list)
    lab_read checkpoints env TZ=UTC find "$dir" -maxdepth 1 -name 'cp-*' -printf '%TY-%Tm-%TdT%TH:%TM:%TSZ %s %p\n'
    for info in "$dir"/cp-*.info; do
      [ -e "$info" ] || continue
      lab_read "info-$(basename "$info" .info)" cat "$info"
    done
    lab_read backing-chain chain
    ;;

  take)
    require_shut_off
    for f in "$cp_disk" "$cp_vars" "$cp_tpm" "$cp_sums" "$cp_info"; do
      [ ! -e "$f" ] || lab_die 2 "refused: $f exists"
    done
    nvram=$(lab_vm_nvram "$vm")
    if [ "$LAB_DRY_RUN" -eq 0 ]; then
      [ -f "$disk" ] || lab_die 2 "refused: $disk does not exist"
      [ -f "$nvram" ] || lab_die 2 "refused: $nvram does not exist (the machine never started?)"
      [ "$has_tpm" -eq 0 ] || [ -d "$tpm_dir" ] || lab_die 2 "refused: $tpm_dir does not exist (the machine never started?)"
    fi
    lab_read backing-chain-before chain
    trap take_rollback EXIT
    lab_run mv "$disk" "$cp_disk"
    [ "$LAB_DRY_RUN" -eq 1 ] || take_moved=1
    lab_run chmod 0444 "$cp_disk"
    lab_run qemu-img create -f qcow2 -F qcow2 -b "$cp_disk" "$disk"
    lab_run cp --sparse=always "$nvram" "$cp_vars"
    [ "$has_tpm" -eq 0 ] || lab_run cp -a "$tpm_dir" "$cp_tpm"
    lab_run_to "$cp_sums" copy_sums
    lab_write "$cp_info" "label: $label
vm: $vm
taken_utc: $(lab_now)
frozen_layer: $cp_disk
uefi_variables: $nvram
tpm_state: ${tpm_dir:-none}"
    take_done=1
    trap - EXIT
    lab_read checkpoint-sha256 cat "$cp_sums"
    lab_read backing-chain-after chain
    ;;

  revert)
    if [ "$LAB_DRY_RUN" -eq 0 ] && ! lab_vm_shut_off "$vm"; then
      [ "$power_off" -eq 1 ] || lab_die 2 "refused: $vm is not shut off; --power-off turns it off at once"
      lab_run virsh destroy "$vm"
    elif [ "$LAB_DRY_RUN" -eq 1 ] && [ "$power_off" -eq 1 ]; then
      lab_log "dry run: virsh destroy $vm if it runs"
    fi
    require_shut_off
    nvram=$(lab_vm_nvram "$vm")
    if [ "$LAB_DRY_RUN" -eq 0 ]; then
      for f in "$cp_disk" "$cp_vars" "$cp_sums"; do [ -f "$f" ] || lab_die 2 "refused: $f does not exist"; done
      [ "$has_tpm" -eq 0 ] || [ -d "$cp_tpm" ] || lab_die 2 "refused: $cp_tpm does not exist"
      (cd "$dir" && sha256sum -c --quiet "cp-$label.sha256") || lab_die 1 "the copies do not match $cp_sums"
      if [ -e "$disk" ] && ! qemu-img info -U --output=json "$disk" | grep '"backing-filename"' > /dev/null; then
        lab_die 2 "refused: $disk is not an overlay; reverting would lose it"
      fi
    fi
    if [ "$has_tpm" -eq 1 ]; then
      [[ $tpm_dir =~ ^/var/lib/libvirt/swtpm/[0-9a-f-]{36}/tpm2$ ]] || lab_die 2 "refused: unexpected TPM state path $tpm_dir"
    fi
    lab_read backing-chain-before chain
    # The copies are staged beside the live files first, so that a failed copy leaves the
    # machine as it was; then the disk is replaced and the copies are swapped in.
    lab_run cp --sparse=always "$cp_vars" "$nvram.cg-lab-new"
    if [ "$has_tpm" -eq 1 ]; then
      lab_run rm -rf "$tpm_dir.cg-lab-new" "$tpm_dir.cg-lab-old"
      lab_run cp -a "$cp_tpm" "$tpm_dir.cg-lab-new"
    fi
    lab_run rm -f "$disk"
    lab_run qemu-img create -f qcow2 -F qcow2 -b "$cp_disk" "$disk"
    lab_run mv -f "$nvram.cg-lab-new" "$nvram"
    if [ "$has_tpm" -eq 1 ]; then
      if [ "$LAB_DRY_RUN" -eq 1 ] || [ -e "$tpm_dir" ]; then lab_run mv "$tpm_dir" "$tpm_dir.cg-lab-old"; fi
      lab_run mv "$tpm_dir.cg-lab-new" "$tpm_dir"
      lab_run rm -rf "$tpm_dir.cg-lab-old"
    fi
    lab_read backing-chain-after chain
    lab_log "reverted $vm to $label"
    [ "$start" -eq 0 ] || lab_run virsh start "$vm"
    ;;

  delete)
    [ "$LAB_DRY_RUN" -eq 1 ] || [ -f "$cp_disk" ] || lab_die 2 "refused: $cp_disk does not exist"
    while IFS= read -r -d '' f; do
      [ "$f" = "$cp_disk" ] && continue
      chain_json=$(qemu-img info -U --backing-chain --output=json "$f" 2> /dev/null) || lab_die 2 "refused: the backing chain of $f cannot be read, so $cp_disk may be in it"
      if grep -F "\"$cp_disk\"" <<< "$chain_json" > /dev/null; then
        lab_die 2 "refused: $f has $cp_disk in its backing chain"
      fi
    done < <(find "$pool_dir" -name '*.qcow2' -print0 2> /dev/null)
    lab_run rm -f "$cp_disk" "$cp_vars" "$cp_sums" "$cp_info"
    lab_run rm -rf "$cp_tpm"
    lab_read checkpoints-after env TZ=UTC find "$dir" -maxdepth 1 -name 'cp-*' -printf '%TY-%Tm-%TdT%TH:%TM:%TSZ %s %p\n'
    ;;
esac
lab_log "done: $action $vm${label:+ $label}"
