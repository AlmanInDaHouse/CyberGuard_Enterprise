#!/usr/bin/env bash
# E9, an enrolled endpoint copied (R18, #170), H3's part (docs/product/validation-plan.md, E9
# :444-460). clone copies an enrolled V-11, shut off, as a second machine: its disk unchanged
# (a full copy with qemu-img convert, which qemu-img compare then checks), its UEFI variables
# and its TPM state, with a network adapter of its own (libvirt gives it a new MAC address), so
# that both copies boot on the lab's network (:446-448), with 3 GB each (:106).
# offline-read attaches a machine's disk read-only on H3 (qemu-nbd --read-only, :455-457) and
# records what an offline reader finds of the agent's files and their protection, without
# copying any file's content: on an encrypted volume, that it cannot be read (:458-460, the
# BitLocker case on V-11's virtual TPM when PE has none). remove deletes the copy.
#
#   sudo bash lab-e9-clone.sh clone|offline-read|remove --lab-host <H3's name>
#     [--evidence-root /var/lib/cg-evidence] [--experiment E9] [--dry-run]
#   clone: --source <V-11's name> --target <the copy's name> [--memory-mib 3072] [--start]
#   offline-read: --vm <name> [--nbd nbd0] [--mount-root /mnt/cg-lab-offline] [--fs ntfs3|ntfs-3g]
#   remove: --target <the copy's name> [--power-off]
#
# Take a checkpoint of the source first (lab-checkpoint.sh take), so that it can be reverted
# after E9. clone needs the source shut off and the target's name free; it sets --memory-mib on
# both machines (--config) and keeps the source's earlier values in <pool>/<target>/e9-clone.info,
# which remove restores. offline-read needs the machine shut off; it records the partitions and
# their types (blkid), and on each NTFS volume mounted read-only (ro, noexec, nosuid, nodev):
# the tree of ProgramData/CyberGuard with each file's mode, size, time and SHA-256, the NTFS
# security descriptors where getfattr can read them, and the presence of what unseals the
# agent's key offline, which DPAPI seals at machine scope (agent/cg-agent/src/secure_storage.rs:4):
# Windows/System32/Microsoft/Protect/S-1-5-18 and the SYSTEM and SECURITY hives, by name and
# size. A BitLocker volume is recorded with its type and the exit code of a read-only mount.
# It unmounts and disconnects on every exit.
#
# Exit codes: 0 done, 1 failed, 2 usage, 3 refused.
set -euo pipefail
LAB_SCRIPT=lab-e9
# shellcheck source=lab-lib.sh
. "$(dirname "$0")/lab-lib.sh"
LAB_ARGS=("$@")

action=${1-}
case "$action" in
  clone | offline-read | remove) shift ;;
  -h | --help | "") lab_usage ;;
  *) lab_usage_error "the action is clone, offline-read or remove" ;;
esac
LAB_SCRIPT=lab-e9-$action
lab_host=""
source_vm=""
target=""
vm=""
memory_mib=3072
start=0
nbd=nbd0
mount_root=/mnt/cg-lab-offline
fs=ntfs3
power_off=0
evidence_root=/var/lib/cg-evidence
experiment=E9
while [ $# -gt 0 ]; do
  case "$1" in
    --lab-host) lab_host=${2-} ;;
    --source) source_vm=${2-} ;;
    --target) target=${2-} ;;
    --vm) vm=${2-} ;;
    --memory-mib) memory_mib=${2-} ;;
    --nbd) nbd=${2-} ;;
    --mount-root) mount_root=${2-} ;;
    --fs) fs=${2-} ;;
    --evidence-root) evidence_root=${2-} ;;
    --experiment) experiment=${2-} ;;
    --start) start=1; shift; continue ;;
    --power-off) power_off=1; shift; continue ;;
    --dry-run) LAB_DRY_RUN=1; shift; continue ;;
    *) lab_usage_error "unknown argument: $1" ;;
  esac
  [ $# -ge 2 ] || lab_usage_error "$1 needs a value"
  shift 2
done
lab_is_path "$evidence_root" || lab_usage_error "--evidence-root is an absolute path"
lab_is_name "$experiment" || lab_usage_error "--experiment is a name such as E9"
case "$action" in
  clone)
    lab_is_name "$source_vm" || lab_usage_error "--source is the enrolled machine's name"
    lab_is_name "$target" || lab_usage_error "--target is the copy's name"
    [ "$source_vm" != "$target" ] || lab_usage_error "--target differs from --source"
    [[ $memory_mib =~ ^[0-9]{3,6}$ ]] || lab_usage_error "--memory-mib is a number of MiB"
    ;;
  offline-read)
    lab_is_name "$vm" || lab_usage_error "--vm is the machine's name"
    [[ $nbd =~ ^nbd[0-9]{1,2}$ ]] || lab_usage_error "--nbd is a device name such as nbd0"
    lab_is_path "$mount_root" || lab_usage_error "--mount-root is an absolute path"
    case "$fs" in ntfs3 | ntfs-3g) ;; *) lab_usage_error "--fs is ntfs3 or ntfs-3g" ;; esac
    ;;
  remove)
    lab_is_name "$target" || lab_usage_error "--target is the copy's name"
    ;;
esac

lab_guard "$lab_host"
lab_require_root
lab_require_cmd virsh qemu-img sha256sum
lab_evidence_init "$evidence_root" "$experiment" H3

require_shut_off() {
  [ "$LAB_DRY_RUN" -eq 1 ] && return 0
  lab_vm_defined "$1" || lab_die 3 "refused: libvirt holds no machine named $1"
  lab_vm_shut_off "$1" || lab_die 3 "refused: $1 is not shut off"
}

# The persistent memory of a machine, in KiB: <memory> or <currentMemory>.
memory_kib() {
  virsh dumpxml --inactive "$1" 2> /dev/null | sed -n "s|.*<$2 unit='KiB'>\([0-9]*\)</$2>.*|\1|p" | head -n 1 || true
}

# Sets a machine's memory (--config), lowering the current one first or raising the maximum
# first, so that the current memory never exceeds the maximum.
set_memory() {
  local d=$1 kib=$2 max
  max=$(memory_kib "$d" memory)
  if [ -n "$max" ] && [ "$kib" -lt "$max" ]; then
    lab_run virsh setmem "$d" "$kib" --config
    lab_run virsh setmaxmem "$d" "$kib" --config
  else
    lab_run virsh setmaxmem "$d" "$kib" --config
    lab_run virsh setmem "$d" "$kib" --config
  fi
}

case "$action" in
  clone)
    require_shut_off "$source_vm"
    [ "$LAB_DRY_RUN" -eq 1 ] || ! lab_vm_defined "$target" || lab_die 3 "refused: libvirt already holds a machine named $target"
    src_disk=$(lab_vm_disk "$source_vm")
    pool=$(dirname "$(dirname "$src_disk")")
    tgt_dir="$pool/$target"
    tgt_disk="$tgt_dir/disk.qcow2"
    src_nvram=$(lab_vm_nvram "$source_vm")
    tgt_nvram="$(dirname "$src_nvram")/${target}_VARS.fd"
    has_tpm=0
    if lab_vm_has_tpm "$source_vm"; then has_tpm=1; fi
    src_tpm_root=""
    [ "$has_tpm" -eq 0 ] || src_tpm_root=$(dirname "$(lab_vm_tpm_dir "$source_vm")")
    if [ "$LAB_DRY_RUN" -eq 0 ]; then
      [ ! -e "$tgt_dir" ] || lab_die 3 "refused: $tgt_dir exists"
      [ ! -e "$tgt_nvram" ] || lab_die 3 "refused: $tgt_nvram exists"
      [ -f "$src_nvram" ] || lab_die 3 "refused: $src_nvram does not exist"
      [ "$has_tpm" -eq 0 ] || [ -d "$src_tpm_root/tpm2" ] || lab_die 3 "refused: $src_tpm_root/tpm2 does not exist"
    fi
    [ "$has_tpm" -eq 1 ] || lab_log "warning: $source_vm has no emulated TPM; the copy has none either"

    # The copy's definition: the source's persistent XML with its name, its disk and its UEFI
    # variables' path changed, its UUID and its MAC addresses left out for libvirt to generate.
    src_xml=$(virsh dumpxml --inactive "$source_vm" 2> /dev/null || true)
    [ "$LAB_DRY_RUN" -eq 1 ] || [ -n "$src_xml" ] || lab_die 1 "the XML of $source_vm cannot be read"
    lab_read source-xml virsh dumpxml --inactive "$source_vm"
    lab_read source-chain qemu-img info -U --backing-chain "$src_disk"
    tgt_xml=""
    n_uuid=0 n_mac=0 n_name=0 n_disk=0 n_nvram=0
    while IFS= read -r line; do
      case "$line" in
        *"<uuid>"*"</uuid>"*) n_uuid=$((n_uuid + 1)); continue ;;
        *"<mac address="*) n_mac=$((n_mac + 1)); continue ;;
      esac
      if [[ $line == *"<name>$source_vm</name>"* ]]; then
        line=${line//"<name>$source_vm</name>"/"<name>$target</name>"}
        n_name=$((n_name + 1))
      fi
      if [[ $line == *"'$src_disk'"* ]]; then
        line=${line//"'$src_disk'"/"'$tgt_disk'"}
        n_disk=$((n_disk + 1))
      fi
      if [[ $line == *">$src_nvram<"* ]]; then
        line=${line//">$src_nvram<"/">$tgt_nvram<"}
        n_nvram=$((n_nvram + 1))
      fi
      tgt_xml+="$line"$'\n'
    done <<< "$src_xml"
    if [ "$LAB_DRY_RUN" -eq 0 ]; then
      [ "$n_uuid" -eq 1 ] && [ "$n_name" -eq 1 ] && [ "$n_disk" -eq 1 ] && [ "$n_nvram" -eq 1 ] && [ "$n_mac" -ge 1 ] ||
        lab_die 1 "the source's XML is not as expected: uuid $n_uuid, name $n_name, disk $n_disk, nvram $n_nvram, mac $n_mac"
    fi
    src_max=$(memory_kib "$source_vm" memory)
    src_cur=$(memory_kib "$source_vm" currentMemory)

    lab_run mkdir -p "$tgt_dir"
    lab_write "$tgt_dir/e9-clone.info" "source: $source_vm
target: $target
created_utc: $(lab_now)
source_memory_kib: ${src_max:-unknown}
source_current_memory_kib: ${src_cur:-unknown}"
    lab_run qemu-img convert -p -O qcow2 "$src_disk" "$tgt_disk"
    lab_try qemu-img compare "$src_disk" "$tgt_disk"
    if [ "$LAB_DRY_RUN" -eq 0 ]; then
      lab_log "qemu-img compare: exit $LAB_RC (0: the copy's content is the source's)"
      [ "$LAB_RC" -eq 0 ] || lab_die 1 "the copy's disk differs from the source's"
    fi
    lab_run cp --sparse=always "$src_nvram" "$tgt_nvram"
    xml_file="${LAB_EVIDENCE:-/tmp}/target.xml"
    lab_write "$xml_file" "$tgt_xml"
    lab_run virsh define "$xml_file"
    if [ "$has_tpm" -eq 1 ]; then
      tgt_tpm_root=$(dirname "$(lab_vm_tpm_dir "$target")")
      [ "$LAB_DRY_RUN" -eq 1 ] || [ ! -e "$tgt_tpm_root" ] || lab_die 1 "$tgt_tpm_root exists"
      lab_run cp -a "$src_tpm_root" "$tgt_tpm_root"
    fi
    kib=$((memory_mib * 1024))
    set_memory "$target" "$kib"
    set_memory "$source_vm" "$kib"
    lab_read target-xml virsh dumpxml --inactive "$target"
    lab_read interfaces bash -c "virsh domiflist $(printf '%q' "$source_vm"); virsh domiflist $(printf '%q' "$target")"
    if [ "$start" -eq 1 ]; then
      lab_run virsh start "$source_vm"
      lab_run virsh start "$target"
    fi
    ;;

  offline-read)
    lab_require_cmd qemu-nbd lsblk blkid mount umount modprobe udevadm
    require_shut_off "$vm"
    disk=$(lab_vm_disk "$vm")
    dev=/dev/$nbd
    if [ "$LAB_DRY_RUN" -eq 0 ]; then
      [ ! -e "/sys/block/$nbd/pid" ] || lab_die 3 "refused: $dev is in use"
      [ ! -e "$mount_root" ] || [ -z "$(ls -A "$mount_root")" ] || lab_die 3 "refused: $mount_root is not empty"
    fi
    mounted=()
    connected=0
    cleanup() {
      local code=$? m
      set +e
      for m in "${mounted[@]}"; do lab_run umount "$m"; lab_run rmdir "$m"; done
      [ "$connected" -eq 0 ] || lab_run qemu-nbd --disconnect "$dev"
      [ ! -d "$mount_root" ] || lab_run rmdir "$mount_root"
      lab_log "exit $code"
    }
    trap cleanup EXIT
    lab_read disk-chain qemu-img info -U --backing-chain "$disk"
    lab_run modprobe nbd max_part=16
    lab_run qemu-nbd --read-only --format=qcow2 "--connect=$dev" "$disk"
    connected=1
    lab_run udevadm settle
    lab_read partitions lsblk -nrpo NAME,FSTYPE,SIZE,PARTTYPENAME "$dev"
    parts=""
    [ "$LAB_DRY_RUN" -eq 1 ] || parts=$(lsblk -nrpo NAME "$dev" | tail -n +2)
    [ "$LAB_DRY_RUN" -eq 0 ] || lab_log "dry run: the partitions are read once $dev is connected"
    lab_run mkdir -p "$mount_root"

    inspect() {
      local mp=$1 tag=$2 attr=$3
      if [ ! -d "$mp/Windows/System32" ]; then
        lab_log "$tag: not a system volume"
        return 0
      fi
      lab_log "$tag: the system volume"
      local cg="$mp/ProgramData/CyberGuard"
      if [ -d "$cg" ]; then
        lab_read "$tag-cyberguard-tree" env TZ=UTC find "$cg" -printf '%y %m %s %TY-%Tm-%TdT%TH:%TM:%TSZ %P\n'
        lab_read "$tag-cyberguard-sha256" find "$cg" -type f -exec sha256sum {} +
        if command -v getfattr > /dev/null 2>&1; then
          lab_read "$tag-cyberguard-ntfs-security" getfattr -R -h -e hex -n "$attr" "$cg"
        else
          lab_log "$tag: getfattr is absent (package attr): the NTFS security descriptors are not read"
        fi
      else
        lab_log "$tag: no ProgramData/CyberGuard"
      fi
      lab_read "$tag-dpapi-machine-keys" env TZ=UTC find "$mp/Windows/System32/Microsoft/Protect/S-1-5-18" -printf '%y %s %P\n'
      lab_read "$tag-hives" stat -c '%n %s' "$mp/Windows/System32/config/SYSTEM" "$mp/Windows/System32/config/SECURITY"
    }

    for p in $parts; do
      type=$(blkid -o value -s TYPE "$p" 2> /dev/null || true)
      tag=$(basename "$p")
      lab_log "$tag: type ${type:-none}"
      case "$type" in
        ntfs)
          mp="$mount_root/$tag"
          lab_run mkdir -p "$mp"
          used=$fs
          lab_try mount -t "$fs" -o ro,noexec,nosuid,nodev "$p" "$mp"
          if [ "$LAB_RC" -ne 0 ] && [ "$fs" = ntfs3 ] && command -v ntfs-3g > /dev/null 2>&1; then
            used=ntfs-3g
            lab_try mount -t ntfs-3g -o ro,noexec,nosuid,nodev "$p" "$mp"
          fi
          if [ "$LAB_RC" -ne 0 ]; then
            lab_log "$tag: NTFS, not mounted read-only (exit $LAB_RC)"
            lab_run rmdir "$mp"
            continue
          fi
          mounted+=("$mp")
          lab_log "$tag: mounted read-only with $used"
          attr=system.ntfs_security
          [ "$used" = ntfs3 ] || attr=system.ntfs_acl
          inspect "$mp" "$tag" "$attr"
          ;;
        BitLocker)
          mp="$mount_root/$tag"
          lab_run mkdir -p "$mp"
          lab_try mount -t "$fs" -o ro,noexec,nosuid,nodev "$p" "$mp"
          if [ "$LAB_RC" -eq 0 ]; then
            mounted+=("$mp")
            lab_log "$tag: BitLocker, yet a read-only mount succeeded: read it as a finding"
            inspect "$mp" "$tag" system.ntfs_security
          else
            lab_log "$tag: BitLocker, unreadable: a read-only mount exits $LAB_RC"
            lab_run rmdir "$mp"
          fi
          ;;
      esac
    done
    ;;

  remove)
    if [ "$LAB_DRY_RUN" -eq 0 ]; then
      lab_vm_defined "$target" || lab_die 3 "refused: libvirt holds no machine named $target"
      if ! lab_vm_shut_off "$target"; then
        [ "$power_off" -eq 1 ] || lab_die 3 "refused: $target is not shut off; --power-off turns it off at once"
        lab_run virsh destroy "$target"
      fi
    fi
    tgt_disk=$(lab_vm_disk "$target")
    tgt_dir=$(dirname "$tgt_disk")
    info="$tgt_dir/e9-clone.info"
    [ "$LAB_DRY_RUN" -eq 1 ] || [ -f "$info" ] || lab_die 3 "refused: $info does not exist: $target is not a copy this script made"
    source_vm=$(sed -n 's/^source: //p' "$info" 2> /dev/null || true)
    src_max=$(sed -n 's/^source_memory_kib: //p' "$info" 2> /dev/null || true)
    src_cur=$(sed -n 's/^source_current_memory_kib: //p' "$info" 2> /dev/null || true)
    lab_read copy-info cat "$info"
    lab_run virsh undefine "$target" --nvram --tpm
    lab_run rm -f "$tgt_disk" "$info"
    lab_run rmdir "$tgt_dir"
    if [ -n "$source_vm" ] && [[ $src_max =~ ^[0-9]+$ ]] && [[ $src_cur =~ ^[0-9]+$ ]] && lab_vm_defined "$source_vm"; then
      lab_run virsh setmaxmem "$source_vm" "$src_max" --config
      lab_run virsh setmem "$source_vm" "$src_cur" --config
    else
      lab_log "the source's memory is not restored: ${source_vm:-unknown} ${src_max:-?} ${src_cur:-?}"
    fi
    ;;
esac
lab_log "done: $action"
