#!/usr/bin/env bash
# The lab's virtual machines on H3 (docs/product/validation-plan.md, *Roles* :54-71, the
# allocation :104-109): DC, V-2019, V-10 and V-11 as KVM guests of libvirt, each with a qcow2
# disk on the emulated SATA bus and an e1000e network adapter, so that no third-party driver runs
# in a guest (:63-66), and UEFI (OVMF) with Secure Boot and a virtual TPM 2.0 (swtpm), which
# V-11 needs (:60) and which give every machine the UEFI variables and TPM state that the
# checkpoints copy (:73-80, lab-checkpoint.sh). It defines the machine and starts it on its
# installation ISO; Manuel installs Windows from its console.
#
#   sudo bash lab-vm-create.sh --lab-host <H3's name> --role dc|v2019|v10|v11 --name <vm>
#     --iso <path> [--network cglab] [--pool-dir /var/lib/libvirt/images/cglab]
#     [--memory-mib <n>] [--vcpus <n>] [--disk-gib <n>] [--os-variant <osinfo id>]
#     [--mac <52:54:00:xx:xx:xx>] [--no-tpm] [--no-secure-boot] [--graphics <virt-install>]
#     [--autostart] [--evidence-root /var/lib/cg-evidence] [--experiment prep] [--dry-run]
#
# The role sets the defaults: dc 3072 MiB, v2019, v10 and v11 4096 MiB (:106), 2 virtual
# processors each, a 60 GiB disk (64 GiB for v10 and v11, Windows 11's floor), and the osinfo
# id win2k19, win2k19, win10 or win11. The disk is <pool-dir>/<vm>/disk.qcow2. It refuses a
# name libvirt already holds, a disk that exists, or a network that is not active
# (lab-network.sh define). Its evidence: the domain's XML and the disk's qemu-img info.
#
# Exit codes: 0 done, 1 failed, 2 usage, 3 refused.
set -euo pipefail
LAB_SCRIPT=lab-vm-create
# shellcheck source=lab-lib.sh
. "$(dirname "$0")/lab-lib.sh"
LAB_ARGS=("$@")

lab_host=""
role=""
name=""
iso=""
network=cglab
pool_dir=/var/lib/libvirt/images/cglab
memory_mib=""
vcpus=""
disk_gib=""
os_variant=""
mac=""
tpm=1
secure_boot=1
graphics="vnc,listen=127.0.0.1"
autostart=0
evidence_root=/var/lib/cg-evidence
experiment=prep
while [ $# -gt 0 ]; do
  case "$1" in
    --lab-host) lab_host=${2-} ;;
    --role) role=${2-} ;;
    --name) name=${2-} ;;
    --iso) iso=${2-} ;;
    --network) network=${2-} ;;
    --pool-dir) pool_dir=${2-} ;;
    --memory-mib) memory_mib=${2-} ;;
    --vcpus) vcpus=${2-} ;;
    --disk-gib) disk_gib=${2-} ;;
    --os-variant) os_variant=${2-} ;;
    --mac) mac=${2-} ;;
    --graphics) graphics=${2-} ;;
    --evidence-root) evidence_root=${2-} ;;
    --experiment) experiment=${2-} ;;
    --no-tpm) tpm=0; shift; continue ;;
    --no-secure-boot) secure_boot=0; shift; continue ;;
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
memory_mib=${memory_mib:-$d_mem}
vcpus=${vcpus:-2}
disk_gib=${disk_gib:-$d_disk}
os_variant=${os_variant:-$d_os}
lab_is_name "$name" || lab_usage_error "--name is a machine name of letters, digits, '.', '_' and '-'"
lab_is_name "$network" || lab_usage_error "--network is a libvirt network's name"
lab_is_path "$iso" || lab_usage_error "--iso is an absolute path"
lab_is_path "$pool_dir" || lab_usage_error "--pool-dir is an absolute path"
lab_is_path "$evidence_root" || lab_usage_error "--evidence-root is an absolute path"
lab_is_name "$experiment" || lab_usage_error "--experiment is a name such as prep or E9"
[[ $memory_mib =~ ^[0-9]{3,6}$ ]] || lab_usage_error "--memory-mib is a number of MiB"
[[ $vcpus =~ ^[1-9][0-9]?$ ]] || lab_usage_error "--vcpus is a number"
[[ $disk_gib =~ ^[1-9][0-9]{1,3}$ ]] || lab_usage_error "--disk-gib is a number of GiB"
[[ $os_variant =~ ^[a-z0-9.]{2,20}$ ]] || lab_usage_error "--os-variant is an osinfo id, such as win11"
[ -z "$mac" ] || [[ $mac =~ ^52:54:00(:[0-9a-f]{2}){3}$ ]] || lab_usage_error "--mac is 52:54:00:xx:xx:xx, lowercase"
[[ $graphics =~ ^[a-z]+(,[a-z]+=[A-Za-z0-9.:]+)*$ ]] || lab_usage_error "--graphics is virt-install's --graphics value"

lab_guard "$lab_host"
lab_require_root
lab_require_cmd virsh virt-install qemu-img
[ "$tpm" -eq 0 ] || lab_require_cmd swtpm
lab_evidence_init "$evidence_root" "$experiment" H3

if [ "$role" = v11 ] && { [ "$tpm" -eq 0 ] || [ "$secure_boot" -eq 0 ]; }; then
  lab_log "warning: Windows 11's setup asks for a TPM 2.0 and Secure Boot"
fi

dir="$pool_dir/$name"
disk="$dir/disk.qcow2"
if [ "$LAB_DRY_RUN" -eq 0 ]; then
  [ -f "$iso" ] && [ -r "$iso" ] || lab_die 3 "refused: $iso is not a readable file"
  if virsh domuuid "$name" > /dev/null 2>&1; then lab_die 3 "refused: libvirt already holds a machine named $name"; fi
  [ ! -e "$disk" ] || lab_die 3 "refused: $disk exists"
  virsh net-list --name | grep -Fx "$network" > /dev/null || lab_die 3 "refused: the network $network is not active (lab-network.sh define)"
fi
lab_read host-capacity df -B1 "$(dirname "$pool_dir")"
lab_read iso-sha256 sha256sum "$iso"

boot="firmware=efi,firmware.feature0.name=secure-boot,firmware.feature0.enabled=yes,firmware.feature1.name=enrolled-keys,firmware.feature1.enabled=yes"
[ "$secure_boot" -eq 1 ] || boot="firmware=efi,firmware.feature0.name=secure-boot,firmware.feature0.enabled=no"
net="network=$network,model=e1000e"
[ -z "$mac" ] || net="$net,mac=$mac"
install_args=(
  --name "$name" --memory "$memory_mib" --vcpus "$vcpus" --cpu host-passthrough
  --machine q35 --os-variant "$os_variant" --boot "$boot" --features smm.state=on
  --disk "path=$disk,format=qcow2,bus=sata" --cdrom "$iso" --network "$net"
  --graphics "$graphics" --video vga --sound none --noautoconsole
)
[ "$tpm" -eq 0 ] || install_args+=(--tpm "backend.type=emulator,backend.version=2.0,model=tpm-crb")

lab_run mkdir -p "$dir"
lab_run qemu-img create -f qcow2 "$disk" "${disk_gib}G"
lab_run virt-install "${install_args[@]}"
[ "$autostart" -eq 0 ] || lab_run virsh autostart "$name"

lab_read domain-xml virsh dumpxml --inactive "$name"
lab_read disk-info qemu-img info "$disk"
lab_read domain-uuid virsh domuuid "$name"
lab_log "done: $name runs its installation; its console: virt-viewer --connect qemu:///system $name"
