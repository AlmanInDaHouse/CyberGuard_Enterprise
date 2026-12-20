#!/usr/bin/env bash
# The lab's virtual machines on H3 (docs/product/validation-plan.md, *Roles* :222-253, the
# allocation :281-286): DC, V-2019, V-10 and V-11 as KVM guests of libvirt, each with a qcow2
# disk on the emulated SATA bus and an e1000e network adapter, so that no third-party driver runs
# in a guest (:236-238), and UEFI (OVMF) with Secure Boot and a virtual TPM 2.0 (swtpm), which
# V-11 needs (:233) and which give every machine the UEFI variables and TPM state that the
# checkpoints copy (:246-253, lab-checkpoint.sh). It defines the machine and starts it on its
# installation ISO; Manuel installs Windows from its console.
#
#   sudo bash lab-vm-create.sh --params <H3's parameter file> --role dc|v2019|v10|v11
#     [--autostart] [--experiment prep] [--dry-run]
#
# From the parameter file (../README.md, *The parameter files*): evidenceRoot, h3.poolDir,
# h3.network.name, and h3.machines.<role>.name and .iso; optionally .memoryMib, .vcpus,
# .diskGib and .mac. The role sets the defaults: dc 3072 MiB, v2019, v10 and v11 4096 MiB, 2
# virtual processors each (:283), a 60 GiB disk (64 GiB for v10 and v11, Windows 11's floor),
# and the osinfo id win2k19, win2k19, win10 or win11. The disk is <poolDir>/<name>/disk.qcow2.
# It refuses a name libvirt already holds, a disk that exists, or a network that is not active
# (lab-network.sh define). Its evidence: the domain's XML and the disk's qemu-img info.
#
# Exit codes: 0 done, 1 failed, 2 refused (the usage, the mark, the parameter file, or the
# action's own precondition), with one line naming the reason.
set -euo pipefail
LAB_SCRIPT=lab-vm-create
# shellcheck source=lab-lib.sh
. "$(dirname "$0")/lab-lib.sh"
LAB_ARGS=("$@")

params=""
role=""
autostart=0
experiment=prep
while [ $# -gt 0 ]; do
  case "$1" in
    --params) params=${2-} ;;
    --role) role=${2-} ;;
    --experiment) experiment=${2-} ;;
    --autostart) autostart=1; shift; continue ;;
    --dry-run) LAB_DRY_RUN=1; shift; continue ;;
    -h | --help) lab_usage ;;
    *) lab_usage_error "unknown argument: $1" ;;
  esac
  [ $# -ge 2 ] || lab_usage_error "$1 needs a value"
  shift 2
done

case "$role" in
  dc) d_mem=3072 d_disk=60 d_os=win2k19 ;;
  v2019) d_mem=4096 d_disk=60 d_os=win2k19 ;;
  v10) d_mem=4096 d_disk=64 d_os=win10 ;;
  v11) d_mem=4096 d_disk=64 d_os=win11 ;;
  *) lab_usage_error "--role is dc, v2019, v10 or v11" ;;
esac
lab_is_name "$experiment" || lab_usage_error "--experiment is a name such as prep or E9"

lab_guard H3 "$params"
lab_param evidence_root evidenceRoot lab_is_lab_path "an absolute path with a cg-lab, cglab or cg-evidence folder"
lab_param pool_dir h3.poolDir lab_is_lab_path "an absolute path with a cg-lab, cglab or cg-evidence folder"
lab_param network h3.network.name lab_is_name "a libvirt network's name"
m="h3.machines.$role"
lab_param name "$m.name" lab_is_name "a machine name of letters, digits, '.', '_' and '-'"
lab_param iso "$m.iso" lab_is_path "the installation ISO's absolute path"
lab_param memory_mib "$m.memoryMib" lab_is_mib "a number of MiB" "$d_mem"
lab_param vcpus "$m.vcpus" lab_is_vcpus "a number of virtual processors" 2
lab_param disk_gib "$m.diskGib" lab_is_gib "a number of GiB" "$d_disk"
lab_param_opt mac "$m.mac" lab_is_mac "52:54:00:xx:xx:xx, lowercase"
os_variant=$d_os
graphics="vnc,listen=127.0.0.1"

lab_require_root
lab_require_cmd virsh virt-install qemu-img swtpm
lab_evidence_init "$evidence_root" "$experiment" H3

dir="$pool_dir/$name"
disk="$dir/disk.qcow2"
if [ "$LAB_DRY_RUN" -eq 0 ]; then
  [ -f "$iso" ] && [ -r "$iso" ] || lab_die 2 "refused: $iso is not a readable file"
  if virsh domuuid "$name" > /dev/null 2>&1; then lab_die 2 "refused: libvirt already holds a machine named $name"; fi
  [ ! -e "$disk" ] || lab_die 2 "refused: $disk exists"
  virsh net-list --name | grep -Fx "$network" > /dev/null || lab_die 2 "refused: the network $network is not active (lab-network.sh define)"
fi
lab_read host-capacity df -B1 "$(dirname "$pool_dir")"
lab_read iso-sha256 sha256sum "$iso"

boot="firmware=efi,firmware.feature0.name=secure-boot,firmware.feature0.enabled=yes,firmware.feature1.name=enrolled-keys,firmware.feature1.enabled=yes"
net="network=$network,model=e1000e"
[ -z "$mac" ] || net="$net,mac=$mac"
install_args=(
  --name "$name" --memory "$memory_mib" --vcpus "$vcpus" --cpu host-passthrough
  --machine q35 --os-variant "$os_variant" --boot "$boot" --features smm.state=on
  --disk "path=$disk,format=qcow2,bus=sata" --cdrom "$iso" --network "$net"
  --graphics "$graphics" --video vga --sound none --noautoconsole
  --tpm "backend.type=emulator,backend.version=2.0,model=tpm-crb"
)

lab_run mkdir -p "$dir"
lab_run qemu-img create -f qcow2 "$disk" "${disk_gib}G"
lab_try virt-install "${install_args[@]}"
if [ "$LAB_RC" -ne 0 ]; then
  # Nothing is left of a failed creation: the disk this run made, and a definition, if any.
  if lab_vm_defined "$name"; then lab_run virsh undefine "$name" --nvram --tpm || true; fi
  lab_run rm -f "$disk"
  lab_run rmdir "$dir" || true
  lab_die 1 "virt-install failed with exit code $LAB_RC; the disk and the definition are removed"
fi
[ "$autostart" -eq 0 ] || lab_run virsh autostart "$name"

lab_read domain-xml virsh dumpxml --inactive "$name"
lab_read disk-info qemu-img info "$disk"
lab_read domain-uuid virsh domuuid "$name"
lab_log "done: $name runs its installation; its console: virt-viewer --connect qemu:///system $name"
