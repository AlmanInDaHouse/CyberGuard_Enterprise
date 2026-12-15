#!/usr/bin/env bash
# The lab's bash library (docs/product/validation-plan.md, *The lab* :50-171 and *The evidence*
# :253-274). The scripts of harness/lab/h3/ and harness/lab/server/ source it; it is not run on
# its own. Both roles run on H3, which is S too (validation-plan.md:106).
#
# The guard. lab_guard refuses with exit code 3 unless the system is Linux, --lab-host names
# this machine (uname -n) and the lab marker /etc/cg-lab-host exists. It runs before --dry-run
# is honoured, so a dry run on any other machine, the development host included, is refused.
#
# The run. lab_run prints each action, quoted, with its UTC time, and runs it unless --dry-run;
# lab_try does the same and keeps the exit code in LAB_RC instead of stopping; lab_try_tee and
# lab_run_tee also keep the action's output in the evidence, as Tee-Object does on an endpoint.
# lab_read and lab_show run a command that changes nothing, in a dry run too, and keep its
# output and exit code as evidence (lab_show on standard output too); lab_dump is lab_read for
# large outputs, which a dry run skips. lab_write writes a file, or in a dry run prints it.
#
# The evidence. lab_evidence_init makes <root>/<experiment>/<machine>/<UTC stamp>-<script>/,
# mode 0700, and records the machine in it. In a dry run nothing is made, and the lines go to
# standard output alone.
#
# Exit codes of the scripts that source it: 0 done, 1 failed, 2 usage, 3 refused.

LAB_MARKER=/etc/cg-lab-host
LAB_DRY_RUN=0
LAB_EVIDENCE=""
LAB_RC=0
LAB_SCRIPT=${LAB_SCRIPT:-$(basename "$0" .sh)}

lab_now() { date -u +%Y-%m-%dT%H:%M:%S.%3NZ; }

lab_quote() {
  local out="" a
  for a in "$@"; do
    if [[ $a =~ ^[A-Za-z0-9_./=:,@%+-]+$ ]]; then out+="$a "; else out+="$(printf '%q' "$a") "; fi
  done
  printf '%s' "${out% }"
}

# One line, with its UTC time, on standard output and in the run's log.
lab_log() {
  local line
  line="$(lab_now) $*"
  printf '%s\n' "$line"
  if [ -n "$LAB_EVIDENCE" ]; then printf '%s\n' "$line" >> "$LAB_EVIDENCE/run.log"; fi
}

lab_die() {
  local code=$1
  shift
  lab_log "$LAB_SCRIPT: $*"
  exit "$code"
}

lab_usage_error() {
  printf '%s: %s\n' "$LAB_SCRIPT" "$*" >&2
  exit 2
}

# The usage block of the script's header: from its first line that begins "#   sudo" to the
# next empty comment line.
lab_usage() {
  sed -n '/^#   sudo/,/^#$/p' "$0" | sed 's/^# \{0,1\}//' >&2
  exit 2
}

# Refuses (3) unless this is the lab machine named by --lab-host, with the lab marker. Every
# failed condition is named, so a refusal shows each one.
lab_guard() {
  local want=$1 name os why=""
  os=$(uname -s 2> /dev/null || echo unknown)
  name=$(uname -n 2> /dev/null || echo unknown)
  [ "$os" = Linux ] || why+=" the system is $os, not Linux;"
  if [ -z "$want" ]; then
    why+=" --lab-host is required;"
  elif [ "$want" != "$name" ]; then
    why+=" --lab-host '$want' is not this machine ('$name');"
  fi
  [ -f "$LAB_MARKER" ] || why+=" the lab marker $LAB_MARKER does not exist;"
  if [ -n "$why" ]; then
    printf '%s: refused:%s\n' "$LAB_SCRIPT" "${why%;}" >&2
    exit 3
  fi
}

# A real run needs root; a dry run reads what it can as the account that runs it.
lab_require_root() {
  [ "$LAB_DRY_RUN" -eq 1 ] && return 0
  [ "$(id -u)" -eq 0 ] || lab_die 3 "refused: run it as root (sudo)"
}

lab_require_cmd() {
  local c missing=""
  for c in "$@"; do command -v "$c" > /dev/null 2>&1 || missing+=" $c"; done
  [ -z "$missing" ] && return 0
  if [ "$LAB_DRY_RUN" -eq 1 ]; then
    lab_log "dry run: not on this machine:$missing"
    return 0
  fi
  lab_die 3 "refused: not installed:$missing"
}

# Runs an action; stops the script when it fails (set -e).
lab_run() {
  lab_log "+ $(lab_quote "$@")"
  [ "$LAB_DRY_RUN" -eq 1 ] && return 0
  "$@"
}

# Runs an action and keeps its exit code in LAB_RC, without stopping.
lab_try() {
  lab_log "+ $(lab_quote "$@")"
  if [ "$LAB_DRY_RUN" -eq 1 ]; then
    LAB_RC=0
    return 0
  fi
  "$@" && LAB_RC=0 || LAB_RC=$?
  lab_log "exit $LAB_RC"
}

# Runs an action with its standard output into a file; stops when it fails.
lab_run_to() {
  local file=$1
  shift
  lab_log "+ $(lab_quote "$@") > $file"
  [ "$LAB_DRY_RUN" -eq 1 ] && return 0
  "$@" > "$file"
}

# Runs a command that changes nothing, in a dry run too, its output kept as <name>.txt in the
# evidence (or printed in a dry run) with its exit code. Never stops the script.
lab_read() {
  local name=$1 rc out
  shift
  lab_log "read $name: $(lab_quote "$@")"
  if [ -n "$LAB_EVIDENCE" ]; then
    "$@" > "$LAB_EVIDENCE/$name.txt" 2>&1 && rc=0 || rc=$?
  else
    out=$("$@" 2>&1) && rc=0 || rc=$?
    [ -z "$out" ] || printf '%s\n' "$out" | sed "s/^/  [$name] /"
  fi
  lab_log "read $name: exit $rc"
  LAB_RC=$rc
  return 0
}

# Like lab_read, but a dry run only prints the command: for reads whose output is large, such
# as the containers' logs.
lab_dump() {
  local name=$1
  shift
  if [ "$LAB_DRY_RUN" -eq 1 ]; then
    lab_log "dry run: dump $name: $(lab_quote "$@")"
    return 0
  fi
  lab_read "$name" "$@"
}

# Runs a command that changes nothing, in a dry run too, its output on standard output and,
# appended, in <name>.txt of the evidence, as Tee-Object keeps it on an endpoint. Its exit code
# is in LAB_RC; never stops the script.
lab_show() {
  local name=$1 st
  shift
  lab_log "read $name: $(lab_quote "$@")"
  set +e
  if [ -n "$LAB_EVIDENCE" ]; then
    "$@" 2>&1 | tee -a "$LAB_EVIDENCE/$name.txt"
    st=${PIPESTATUS[0]}
  else
    "$@" 2>&1
    st=$?
  fi
  set -e
  LAB_RC=$st
  lab_log "read $name: exit $LAB_RC"
  return 0
}

# Runs an action with its output on standard output and in <name>.txt of the evidence; keeps
# its exit code in LAB_RC without stopping. A dry run prints it alone.
lab_try_tee() {
  local name=$1 st
  shift
  lab_log "+ $(lab_quote "$@")"
  if [ "$LAB_DRY_RUN" -eq 1 ]; then
    LAB_RC=0
    return 0
  fi
  set +e
  "$@" 2>&1 | tee -a "$LAB_EVIDENCE/$name.txt"
  st=${PIPESTATUS[0]}
  set -e
  LAB_RC=$st
  lab_log "exit $LAB_RC"
  return 0
}

# As lab_try_tee, and stops the script (1) when the action fails.
lab_run_tee() {
  local name=$1
  lab_try_tee "$@"
  [ "$LAB_RC" -eq 0 ] || lab_die 1 "$name failed with exit code $LAB_RC"
}

# Writes a file from its content, or in a dry run prints it.
lab_write() {
  local file=$1 content=$2
  lab_log "write $file"
  if [ "$LAB_DRY_RUN" -eq 1 ]; then
    printf '%s\n' "$content" | sed 's/^/  | /'
    return 0
  fi
  printf '%s\n' "$content" > "$file"
}

# The run's evidence folder and the machine's record (validation-plan.md:257-263).
lab_evidence_init() {
  local root=$1 experiment=$2 machine=$3 stamp dir
  stamp=$(date -u +%Y%m%dT%H%M%SZ)
  dir="$root/$experiment/$machine/$stamp-$LAB_SCRIPT"
  if [ "$LAB_DRY_RUN" -eq 1 ]; then
    lab_log "dry run: the evidence would be written under $dir"
    return 0
  fi
  [ ! -e "$dir" ] || lab_die 1 "$dir exists"
  (umask 077 && mkdir -p "$dir")
  LAB_EVIDENCE=$dir
  lab_log "evidence: $dir"
  {
    echo "date_utc: $(lab_now)"
    echo "script: $LAB_SCRIPT"
    echo "invocation: $(lab_quote "$0" "${LAB_ARGS[@]}")"
    echo "machine: $(uname -n)"
    echo "kernel: $(uname -srm)"
    echo "marker: $(head -n 1 "$LAB_MARKER" 2> /dev/null)"
    if [ -r /etc/os-release ]; then grep -E '^(PRETTY_NAME|VERSION_ID)=' /etc/os-release; fi
    echo "nproc: $(nproc 2> /dev/null || echo unknown)"
    echo "--- free -b"
    free -b 2> /dev/null || echo "free: absent"
    echo "--- timedatectl show-timesync --all"
    timedatectl show-timesync --all 2> /dev/null || echo "timedatectl: no timesync properties"
    echo "--- timedatectl show"
    timedatectl show 2> /dev/null || echo "timedatectl: absent"
  } > "$dir/machine.txt" 2>&1
}

# Arguments as the script received them, for the evidence's invocation line. Scripts set it
# with LAB_ARGS=("$@") before they parse; no script takes a secret as an argument.
LAB_ARGS=()

# --- libvirt's machines, read by their names (virsh's lists, no localized text) -----------

# A refusal from inside a command substitution: on standard error, which the substitution
# does not capture, and exit 3, which set -e carries to the script.
lab_refuse_sub() {
  lab_log "$LAB_SCRIPT: refused: $*" >&2
  exit 3
}

lab_vm_defined() { virsh domuuid "$1" > /dev/null 2>&1; }
lab_vm_shut_off() { virsh list --all --state-shutoff --name 2> /dev/null | grep -Fx "$1" > /dev/null; }
lab_vm_running() { virsh list --state-running --name 2> /dev/null | grep -Fx "$1" > /dev/null; }

# The machine's one file disk, from `virsh domblklist --details` (columns: type, device,
# target, source). Refuses a machine with no file disk or more than one.
lab_vm_disk() {
  local out n
  out=$(virsh domblklist "$1" --details 2> /dev/null | awk '$1 == "file" && $2 == "disk" { print $4 }') || true
  n=$(printf '%s' "$out" | grep -c . || true)
  if [ "$n" -ne 1 ]; then
    if [ "$LAB_DRY_RUN" -eq 1 ]; then
      lab_log "dry run: the disk of $1 could not be read; a placeholder stands for it" >&2
      echo "/dry-run/$1/disk.qcow2"
      return 0
    fi
    lab_refuse_sub "$1 has $n file disks; the lab's machines have one"
  fi
  printf '%s\n' "$out"
}

# The machine's UEFI variables file, from its persistent XML.
lab_vm_nvram() {
  local out
  out=$(virsh dumpxml --inactive "$1" 2> /dev/null | sed -n 's|.*<nvram[^>]*>\([^<]*\)</nvram>.*|\1|p') || true
  if [ -z "$out" ]; then
    if [ "$LAB_DRY_RUN" -eq 1 ]; then
      echo "/dry-run/nvram/$1_VARS.fd"
      return 0
    fi
    lab_refuse_sub "$1 has no UEFI variables file (nvram)"
  fi
  printf '%s\n' "$out"
}

# Whether the machine has an emulated TPM (swtpm), and the directory of its state, libvirt's
# default for the machine's UUID.
lab_vm_has_tpm() { virsh dumpxml --inactive "$1" 2> /dev/null | grep "<backend type='emulator'" > /dev/null; }
lab_vm_tpm_dir() {
  local uuid
  uuid=$(virsh domuuid "$1" 2> /dev/null | head -n 1) || true
  if ! lab_is_uuid "$uuid"; then
    [ "$LAB_DRY_RUN" -eq 1 ] || lab_refuse_sub "the UUID of $1 cannot be read"
    uuid=00000000-0000-0000-0000-000000000000
  fi
  echo "/var/lib/libvirt/swtpm/$uuid/tpm2"
}

# --- Checks of values -------------------------------------------------------------------

lab_is_name() { [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$ ]]; }
lab_is_label() { [[ $1 =~ ^[a-z0-9][a-z0-9-]{0,39}$ ]]; }
lab_is_uuid() { [[ $1 =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; }
lab_is_iso_utc() { [[ $1 =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,3})?Z$ ]]; }
lab_is_path() { [[ $1 =~ ^/[A-Za-z0-9._/-]*$ ]] && [[ $1 != *..* ]]; }
lab_is_iface() { [[ $1 =~ ^[A-Za-z0-9._-]{1,15}$ ]]; }
lab_is_dns_name() {
  [ "${#1}" -le 253 ] && [[ $1 =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$ ]]
}

lab_is_ipv4() {
  local o='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
  [[ $1 =~ ^$o\.$o\.$o\.$o$ ]]
}

lab_is_cidr() {
  local addr=${1%/*} len=${1#*/}
  [[ $1 == */* ]] && lab_is_ipv4 "$addr" && [[ $len =~ ^[0-9]{1,2}$ ]] && [ "$len" -le 32 ]
}

lab_ip2int() {
  local IFS=. a b c d
  read -r a b c d <<< "$1"
  echo $(((10#$a << 24) | (10#$b << 16) | (10#$c << 8) | 10#$d))
}

# Whether two IPv4 networks (a.b.c.d/n; a bare address is /32) share an address.
lab_cidr_overlap() {
  local a=$1 b=$2 la lb n mask
  [[ $a == */* ]] || a="$a/32"
  [[ $b == */* ]] || b="$b/32"
  la=${a#*/}
  lb=${b#*/}
  n=$((la < lb ? la : lb))
  mask=$(((0xFFFFFFFF << (32 - n)) & 0xFFFFFFFF))
  [ "$(($(lab_ip2int "${a%/*}") & mask))" -eq "$(($(lab_ip2int "${b%/*}") & mask))" ]
}

# The network of an address with its prefix: 10.77.0.1/24 is 10.77.0.0/24.
lab_cidr_network() {
  local len=${1#*/} n mask
  n=$(lab_ip2int "${1%/*}")
  mask=$(((0xFFFFFFFF << (32 - len)) & 0xFFFFFFFF))
  n=$((n & mask))
  printf '%d.%d.%d.%d/%d' $((n >> 24 & 255)) $((n >> 16 & 255)) $((n >> 8 & 255)) $((n & 255)) "$len"
}

# Milliseconds since the epoch of an ISO 8601 UTC time.
lab_iso_ms() { date -u -d "$1" +%s%3N; }

# An ISO 8601 UTC time of milliseconds since the epoch.
lab_ms_iso() { printf '%s.%03dZ' "$(date -u -d "@$(($1 / 1000))" +%Y-%m-%dT%H:%M:%S)" "$(($1 % 1000))"; }
