#!/usr/bin/env bash
# Installs Windows from Microsoft's medium in a disposable machine with no network, runs the gathering
# scripts there and takes out what they wrote. Nothing in the medium is changed.
#   bash make.sh <the medium, an .iso> <folder for the results> [minutes it may take]
# It needs KVM, qemu-system-x86, qemu-utils, ovmf, swtpm, mtools, dosfstools and node, 40 GB free
# under TMPDIR, and 8 GB of memory. It installs nothing on the computer that runs it.
set -euo pipefail

iso=$(realpath "$1")
mkdir -p "$2"
out=$(realpath "$2")
minutes=${3:-90}
here=$(cd "$(dirname "$0")" && pwd)
gathering=${GATHERING:-$(dirname "$here")}
firmware=${FIRMWARE:-/usr/share/OVMF}
work=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$work"' EXIT

# The exchange disk: the answer file at its root, the scripts, and the folder they write to.
exchange="$work/exchange.img"
truncate -s 256M "$exchange"
mkfs.vfat -F 32 -n GATHER "$exchange" >/dev/null
mmd -i "$exchange" ::/gathering ::/sources ::/log
mcopy -i "$exchange" "$here/Autounattend.xml" ::/Autounattend.xml
mcopy -i "$exchange" "$gathering"/gather*.ps1 "$here/at-first-logon.ps1" ::/gathering/

# What Setup asks of a computer: a TPM 2.0, and firmware that starts only what Microsoft signed.
cp "$firmware/OVMF_VARS_4M.ms.fd" "$work/vars.fd"
mkdir "$work/tpm" "$out/screens"
swtpm socket --tpm2 --tpmstate "dir=$work/tpm" --ctrl "type=unixio,path=$work/tpm.sock" --terminate &
for _ in $(seq 50); do [ -S "$work/tpm.sock" ] && break; sleep 0.2; done

qemu-img create -q -f qcow2 "$work/system.qcow2" 64G

# Virtualization inside the machine stays off: with it, Windows would start a hypervisor of its own.
inner=vmx
if grep -qw svm /proc/cpuinfo; then inner=svm; fi

machine=(
  -name clean
  -machine q35,smm=on,accel=kvm
  -global driver=cfi.pflash01,property=secure,value=on
  -cpu "host,-$inner,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_vpindex,hv_synic,hv_stimer,hv_time"
  -smp "$(nproc)" -m 8G
  -rtc base=utc
  -drive "if=pflash,unit=0,format=raw,readonly=on,file=$firmware/OVMF_CODE_4M.ms.fd"
  -drive "if=pflash,unit=1,format=raw,file=$work/vars.fd"
  -chardev "socket,id=tpm,path=$work/tpm.sock"
  -tpmdev emulator,id=tpm0,chardev=tpm
  -device tpm-crb,tpmdev=tpm0
  -drive "id=system,if=none,format=qcow2,cache=unsafe,discard=unmap,file=$work/system.qcow2"
  -device ide-hd,drive=system,bus=ide.0,bootindex=1
  -drive "id=medium,if=none,format=raw,media=cdrom,readonly=on,file=$iso"
  -device ide-cd,drive=medium,bus=ide.1,bootindex=2
  -device qemu-xhci
  -drive "id=exchange,if=none,format=raw,file=$exchange"
  -device usb-storage,drive=exchange,removable=on
  -nic none
  -vga std -display none
  -qmp "unix:$work/control.sock,server=on,wait=off"
)
qemu-system-x86_64 "${machine[@]}" &
qemu=$!

ended=0
node "$here/watch.mjs" "$work/control.sock" "$out/screens" "$minutes" || ended=$?
wait "$qemu" || ended=$?
du -h "$work/system.qcow2" | sed -e 's/\t.*/ written to its disk/'

mcopy -s -n -i "$exchange" ::/sources ::/log "$out/" || ended=1
if [ ! -s "$out/log/done.txt" ]; then
  echo 'the scripts did not reach their end' >&2
  ended=1
fi
exit "$ended"
