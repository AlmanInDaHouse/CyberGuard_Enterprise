#!/usr/bin/env bash
# The powered-off checkpoints of the lab's virtual machines on H3 (docs/product/validation-plan.md,
# *Roles* :73-80): each is a frozen qcow2 layer of the machine's disk with copies of its UEFI
# variables and its TPM state. The machine runs on an overlay of that layer; a revert discards
# the overlay, creates a new one on the layer and restores the copies, so a machine reverted
# always boots anew and never resumes a running agent. E5, E6, E8, E9 and E13 start from one
# (:63-65, :387, :403, :434, :511).
#
#   sudo bash lab-checkpoint.sh take|revert|list|delete --lab-host <H3's name> --vm <vm>
#     [--label <label>] [--power-off] [--start] [--evidence-root /var/lib/cg-evidence]
#     [--experiment prep] [--dry-run]
#
# The machine's disk is <dir>/disk.qcow2, as lab-vm-create.sh makes it; a checkpoint <label>
# (lowercase letters, digits and '-') is, beside it:
#   cp-<label>.qcow2   the frozen layer, mode 0444, which nothing writes again;
#   cp-<label>.vars.fd the UEFI variables; cp-<label>.tpm2/ the TPM state (swtpm's directory);
#   cp-<label>.sha256  the SHA-256 of both copies; cp-<label>.info its record.
# take  needs the machine shut off. The disk becomes cp-<label>.qcow2 and a new disk.qcow2 is an
#       overlay on it; the copies are made. Checkpoints chain: a later take freezes the overlay.
# revert needs the machine shut off, or --power-off, which turns it off at once (virsh destroy,
#       a power cut: what the overlay held is discarded anyway). It checks the copies' SHA-256,
#       refuses a disk.qcow2 that is not an overlay, then replaces it and restores the copies.
#       --start boots the machine after it.
# list  prints the checkpoints and the disk's backing chain.
# delete refuses a checkpoint that any qcow2 of the pool still has as a backing file.
# Its evidence: the backing chain before and after, the SHA-256 lists and the records.
#
# Exit codes: 0 done, 1 failed, 2 usage, 3 refused.
set -euo pipefail
LAB_SCRIPT=lab-checkpoint
# shellcheck source=lab-lib.sh
. "$(dirname "$0")/lab-lib.sh"
LAB_ARGS=("$@")

action=${1-}
case "$action" in
  take | revert | list | delete) shift; LAB_SCRIPT=lab-checkpoint-$action ;;
  -h | --help | "") lab_usage ;;
  *) lab_usage_error "the action is take, revert, list or delete" ;;
esac
lab_host=""
vm=""
label=""
power_off=0
start=0
evidence_root=/var/lib/cg-evidence
experiment=prep
while [ $# -gt 0 ]; do
  case "$1" in
    --lab-host) lab_host=${2-} ;;
    --vm) vm=${2-} ;;
    --label) label=${2-} ;;
    --evidence-root) evidence_root=${2-} ;;
    --experiment) experiment=${2-} ;;
    --power-off) power_off=1; shift; continue ;;
    --start) start=1; shift; continue ;;
    --dry-run) LAB_DRY_RUN=1; shift; continue ;;
    *) lab_usage_error "unknown argument: $1" ;;
  esac
  [ $# -ge 2 ] || lab_usage_error "$1 needs a value"
  shift 2
done
lab_is_name "$vm" || lab_usage_error "--vm is a machine's name"
[ "$action" = list ] || lab_is_label "$label" || lab_usage_error "--label is lowercase letters, digits and '-', at most 40"
lab_is_path "$evidence_root" || lab_usage_error "--evidence-root is an absolute path"
lab_is_name "$experiment" || lab_usage_error "--experiment is a name such as prep or E5"

lab_guard "$lab_host"
lab_require_root
lab_require_cmd virsh qemu-img sha256sum
[ "$LAB_DRY_RUN" -eq 1 ] || lab_vm_defined "$vm" || lab_die 3 "refused: libvirt holds no machine named $vm"
lab_evidence_init "$evidence_root" "$experiment" H3

disk=$(lab_vm_disk "$vm")
dir=$(dirname "$disk")
[ "$(basename "$disk")" = disk.qcow2 ] || lab_die 3 "refused: $vm's disk is $disk, not <dir>/disk.qcow2 (lab-vm-create.sh)"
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
  lab_vm_shut_off "$vm" || lab_die 3 "refused: $vm is not shut off"
}

chain() { qemu-img info -U --backing-chain "$disk"; }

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
      [ ! -e "$f" ] || lab_die 3 "refused: $f exists"
    done
    nvram=$(lab_vm_nvram "$vm")
    if [ "$LAB_DRY_RUN" -eq 0 ]; then
      [ -f "$disk" ] || lab_die 3 "refused: $disk does not exist"
      [ -f "$nvram" ] || lab_die 3 "refused: $nvram does not exist (the machine never started?)"
      [ "$has_tpm" -eq 0 ] || [ -d "$tpm_dir" ] || lab_die 3 "refused: $tpm_dir does not exist (the machine never started?)"
    fi
    lab_read backing-chain-before chain
    lab_run mv "$disk" "$cp_disk"
    lab_run chmod 0444 "$cp_disk"
    lab_try qemu-img create -f qcow2 -F qcow2 -b "$cp_disk" "$disk"
    if [ "$LAB_RC" -ne 0 ]; then
      lab_run chmod 0644 "$cp_disk"
      lab_run mv "$cp_disk" "$disk"
      lab_die 1 "the overlay could not be created; the disk is back as it was"
    fi
    lab_run cp --sparse=always "$nvram" "$cp_vars"
    [ "$has_tpm" -eq 0 ] || lab_run cp -a "$tpm_dir" "$cp_tpm"
    lab_run_to "$cp_sums" copy_sums
    lab_write "$cp_info" "label: $label
vm: $vm
taken_utc: $(lab_now)
frozen_layer: $cp_disk
uefi_variables: $nvram
tpm_state: ${tpm_dir:-none}"
    lab_read checkpoint-sha256 cat "$cp_sums"
    lab_read backing-chain-after chain
    ;;

  revert)
    if [ "$LAB_DRY_RUN" -eq 0 ] && ! lab_vm_shut_off "$vm"; then
      [ "$power_off" -eq 1 ] || lab_die 3 "refused: $vm is not shut off; --power-off turns it off at once"
      lab_run virsh destroy "$vm"
    elif [ "$LAB_DRY_RUN" -eq 1 ] && [ "$power_off" -eq 1 ]; then
      lab_log "dry run: virsh destroy $vm if it runs"
    fi
    require_shut_off
    nvram=$(lab_vm_nvram "$vm")
    if [ "$LAB_DRY_RUN" -eq 0 ]; then
      for f in "$cp_disk" "$cp_vars" "$cp_sums"; do [ -f "$f" ] || lab_die 3 "refused: $f does not exist"; done
      [ "$has_tpm" -eq 0 ] || [ -d "$cp_tpm" ] || lab_die 3 "refused: $cp_tpm does not exist"
      (cd "$dir" && sha256sum -c --quiet "cp-$label.sha256") || lab_die 1 "the copies do not match $cp_sums"
      if [ -e "$disk" ] && ! qemu-img info -U --output=json "$disk" | grep '"backing-filename"' > /dev/null; then
        lab_die 3 "refused: $disk is not an overlay; reverting would lose it"
      fi
    fi
    lab_read backing-chain-before chain
    lab_run rm -f "$disk"
    lab_run qemu-img create -f qcow2 -F qcow2 -b "$cp_disk" "$disk"
    lab_run cp --sparse=always "$cp_vars" "$nvram"
    if [ "$has_tpm" -eq 1 ]; then
      [[ $tpm_dir =~ ^/var/lib/libvirt/swtpm/[0-9a-f-]{36}/tpm2$ ]] || lab_die 3 "refused: unexpected TPM state path $tpm_dir"
      lab_run rm -rf "$tpm_dir"
      lab_run cp -a "$cp_tpm" "$tpm_dir"
    fi
    lab_read backing-chain-after chain
    lab_log "reverted $vm to $label"
    [ "$start" -eq 0 ] || lab_run virsh start "$vm"
    ;;

  delete)
    [ "$LAB_DRY_RUN" -eq 1 ] || [ -f "$cp_disk" ] || lab_die 3 "refused: $cp_disk does not exist"
    pool=$(dirname "$dir")
    while IFS= read -r -d '' f; do
      [ "$f" = "$cp_disk" ] && continue
      if qemu-img info -U --backing-chain --output=json "$f" 2> /dev/null | grep -F "\"$cp_disk\"" > /dev/null; then
        lab_die 3 "refused: $f has $cp_disk in its backing chain"
      fi
    done < <(find "$pool" -name '*.qcow2' -print0 2> /dev/null)
    lab_run rm -f "$cp_disk" "$cp_vars" "$cp_sums" "$cp_info"
    lab_run rm -rf "$cp_tpm"
    ;;
esac
lab_log "done: $action $vm${label:+ $label}"
