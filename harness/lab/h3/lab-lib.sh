#!/usr/bin/env bash
# The lab's bash library (docs/product/validation-plan.md, *The lab* :220-352, *The evidence*
# :450-476, P1.5 :843-849 and P1.6 :850-869). The scripts of harness/lab/h3/ and
# harness/lab/server/ source it; it is not run on its own. Both roles run on H3, which is S too
# (validation-plan.md:283). The kit's index, harness/lab/README.md, gives the mark, the
# parameter file's keys and the exit codes for every folder.
#
# The guard (P1.6). lab_guard <role> <parameter file> refuses with exit code 2 and one line
# naming each reason, before the script's first action, unless:
#   - the system is Linux;
#   - the lab mark /etc/cg-lab/lab-host.json exists, is root's and writable by root alone, and is
#     a JSON object whose "computerName" is this machine's name (uname -n, compared without case)
#     and whose "role" (a string, or a list of strings: ["S", "H3"] on H3) names the script's role;
#   - the parameter file exists, is root's and writable by root alone, and is a JSON object whose
#     "computerName" is this machine's name (compared without case).
# No script creates or changes the mark: Manuel does, once the machine's preparation checks are
# returned. The mark is read off Linux by nothing, so on the development host, which carries no
# mark, every script refuses. --dry-run does not bypass the guard. The role is H3 for this
# folder's scripts and S for server/'s; any other, or a call without a parameter file, refuses.
#
# The parameter file (P1.5). lab_param <variable> <key> <check> <what> [<default>] sets the
# variable from the file's value at <key> (a dotted path, such as h3.network.address), after
# <check> accepts it; a key the file lacks, with no default, or a value <check> refuses, stops
# the script with exit code 2 before its first action (lab_param_opt leaves an absent optional
# key empty). No script asks for a value while it runs. The file holds no secret; each run
# keeps a copy of it in its evidence.
#
# The run. lab_run prints each action, quoted, with its UTC time, and runs it unless --dry-run;
# lab_try does the same and keeps the exit code in LAB_RC instead of stopping; lab_try_tee and
# lab_run_tee also keep the action's output in the evidence, as tee(1) does.
# lab_read and lab_show run a command that changes nothing, in a dry run too, and keep its
# output and exit code as evidence (lab_show on standard output too); lab_dump is lab_read for
# large outputs, which a dry run skips. lab_write writes a file, or in a dry run prints it.
#
# The evidence. lab_evidence_root <root> refuses (2) a root that fails lab_is_lab_path, or one
# that exists and is a link or not root's alone (owner root, writable by root alone: no other
# account can change it), and makes an absent one mode 0700 (P1.6). lab_evidence_init calls it,
# then makes <root>/<experiment>/<machine>/<UTC stamp>-<script>/, mode 0700, and records the
# machine, the mark and the parameter file (parameters.json) in it. In a dry run nothing is made
# or checked, and the lines go to standard output alone.
#
# Exit codes of the scripts that source it: 0 done, 1 failed, 2 refused, with one line naming
# the reason: the usage, the mark, the parameter file (before the first action), or an action's
# own precondition (a machine that runs, a file that exists), which lab_die 2 and
# lab_refuse_sub write on standard error.

readonly LAB_MARK=/etc/cg-lab/lab-host.json
LAB_DRY_RUN=0
LAB_EVIDENCE=""
LAB_RC=0
LAB_SCRIPT=${LAB_SCRIPT:-$(basename "$0" .sh)}
LAB_PARAMS_FILE=""
declare -gA LAB_P=()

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

# The script's end with a code and one line, on standard error and in the run's log: 2 for a
# refusal ("refused: ..."), 1 for a failure.
lab_die() {
  local code=$1
  shift
  lab_log "$LAB_SCRIPT: $*" >&2
  exit "$code"
}

lab_usage_error() {
  printf '%s: refused: %s\n' "$LAB_SCRIPT" "$*" >&2
  exit 2
}

# --help: the usage block of the script's header, from its first line that begins "#   sudo" to
# the next empty comment line, on standard output; nothing is refused, so the exit code is 0.
lab_usage() {
  sed -n '/^#   sudo/,/^#$/p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
}

# A JSON file as lines of <dotted key><TAB><value>: an object's members by their path, a list
# as its items joined by commas, true and false as words, null as absent. It refuses (exit 1,
# its reason on standard output) a file that is not one JSON object, a key that appears twice,
# a key of other characters than letters, digits, '_' and '-', a float, a nested list or
# object in a list, a control character in a value, and a comma in a list's item.
LAB_JSON_PY='
import json, sys
def fail(m):
    sys.stdout.write(m + "\n")
    sys.exit(1)
def pairs(ps):
    d = {}
    for k, v in ps:
        if k in d:
            fail("holds the key %s twice" % k)
        d[k] = v
    return d
try:
    with open(sys.argv[1], encoding="utf-8-sig") as f:
        doc = json.load(f, object_pairs_hook=pairs)
except OSError as e:
    fail("cannot be read (%s)" % e.strerror)
except ValueError as e:
    fail("is not JSON (%s)" % str(e).splitlines()[0])
if not isinstance(doc, dict):
    fail("is not a JSON object")
out = []
def scalar(p, v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        if any(ord(c) < 32 or ord(c) == 127 for c in v):
            fail("holds a control character at %s" % p)
        return v
    fail("holds at %s what is not a string, a whole number, true or false" % p)
def walk(p, v):
    if isinstance(v, dict):
        for k, x in v.items():
            if not k or any(not (c.isascii() and (c.isalnum() or c in "_-")) for c in k):
                fail("holds a key of other characters than letters, digits, _ and - under %s" % (p or "the top"))
            walk(p + "." + k if p else k, x)
    elif isinstance(v, list):
        items = [scalar(p, x) for x in v]
        if any("," in x for x in items):
            fail("holds a comma in an item of %s" % p)
        out.append((p, ",".join(items)))
    elif v is not None:
        out.append((p, scalar(p, v)))
walk("", doc)
for k, v in out:
    sys.stdout.write(k + "\t" + v + "\n")
'

lab_json_lines() { python3 -I -c "$LAB_JSON_PY" "$1" 2> /dev/null; }

# Whether a path is root's and writable by root alone (no group or other write bit).
lab_root_only() {
  local st re='[2367].$|[2367]$'
  st=$(stat -c '%u %a' "$1" 2> /dev/null) || return 1
  [ "${st%% *}" = 0 ] && ! [[ ${st#* } =~ $re ]]
}

# Refuses (2) unless this is a marked lab host of the script's role, with its own parameter
# file, which it loads into LAB_P. Every failed condition is named, on one line.
lab_guard() {
  local role=${1-} params=${2-} name os why="" out k v mk_name="" mk_role=""
  os=$(uname -s 2> /dev/null || echo unknown)
  name=$(uname -n 2> /dev/null || echo unknown)
  [ "$os" = Linux ] || why+=" the system is $os, not Linux;"
  if [ ! -e "$LAB_MARK" ]; then
    why+=" the lab mark $LAB_MARK does not exist;"
  elif [ "$os" != Linux ]; then
    why+=" the lab mark $LAB_MARK is read on Linux alone;"
  elif [ ! -f "$LAB_MARK" ] || [ -L "$LAB_MARK" ]; then
    why+=" the lab mark $LAB_MARK is not a regular file;"
  elif ! lab_root_only "$LAB_MARK" || ! lab_root_only "$(dirname "$LAB_MARK")"; then
    why+=" the lab mark $LAB_MARK or its folder is not root's alone (owner root, writable by root alone);"
  elif ! command -v python3 > /dev/null 2>&1; then
    why+=" python3, which reads the lab mark, is not installed;"
  elif ! out=$(lab_json_lines "$LAB_MARK"); then
    why+=" the lab mark $LAB_MARK ${out:-cannot be read};"
  else
    while IFS=$'\t' read -r k v; do
      case "$k" in
        computerName) mk_name=$v ;;
        role) mk_role=$v ;;
      esac
    done <<< "$out"
    if [ -z "$mk_name" ]; then
      why+=" the lab mark names no computerName;"
    elif [ "${mk_name,,}" != "${name,,}" ]; then
      why+=" the lab mark names the computer '$mk_name', not this machine ('$name');"
    fi
    case ",$mk_role," in
      *",$role,"*) ;;
      *) why+=" the lab mark names the role '${mk_role:-none}', not $role;" ;;
    esac
  fi
  case "$role" in
    H3 | S) ;;
    *) why+=" the script names no lab role (H3 or S);" ;;
  esac
  if [ -z "$params" ]; then
    why+=" --params, the machine's parameter file, is required;"
  elif [ ! -f "$params" ]; then
    why+=" the parameter file $params does not exist;"
  elif [ "$os" = Linux ] && command -v python3 > /dev/null 2>&1; then
    # A root script acts on the paths the file names: another account must not change it, as
    # ../detection-sim/export-detections.sh's guard also requires.
    lab_root_only "$params" || why+=" the parameter file $params is not root's alone (owner root, writable by root alone);"
    if ! out=$(lab_json_lines "$params"); then
      why+=" the parameter file $params ${out:-cannot be read};"
    else
      LAB_P=()
      while IFS=$'\t' read -r k v; do
        [ -z "$k" ] || LAB_P[$k]=$v
      done <<< "$out"
      if [ "${LAB_P[computerName]-}" = "" ] || [ "${LAB_P[computerName],,}" != "${name,,}" ]; then
        why+=" the parameter file $params names the computer '${LAB_P[computerName]-}', not this machine ('$name');"
      fi
      LAB_PARAMS_FILE=$params
    fi
  fi
  if [ -n "$why" ]; then
    printf '%s: refused:%s\n' "$LAB_SCRIPT" "${why%;}" >&2
    exit 2
  fi
}

# Refuses (2) before the first action: a value the parameter file lacks or that is not valid.
lab_refuse_params() {
  printf '%s: refused: the parameter file %s %s\n' "$LAB_SCRIPT" "${LAB_PARAMS_FILE:-(none)}" "$*" >&2
  exit 2
}

# lab_param <variable> <key> <check> <what> [<default>]
lab_param() {
  local var=$1 key=$2 check=$3 what=$4 val
  if [ -n "${LAB_P[$key]+set}" ]; then
    val=${LAB_P[$key]}
  elif [ "$#" -ge 5 ]; then
    val=$5
  else
    lab_refuse_params "lacks $key: $what"
  fi
  "$check" "$val" || lab_refuse_params "has $key '$val', which is not $what"
  printf -v "$var" '%s' "$val"
}

# lab_param_opt <variable> <key> <check> <what>: as lab_param, empty when the file lacks it.
lab_param_opt() {
  if [ -n "${LAB_P[$2]+set}" ]; then lab_param "$@"; else printf -v "$1" '%s' ""; fi
}

# A real run needs root; a dry run reads what it can as the account that runs it.
lab_require_root() {
  [ "$LAB_DRY_RUN" -eq 1 ] && return 0
  [ "$(id -u)" -eq 0 ] || lab_die 2 "refused: run it as root (sudo)"
}

lab_require_cmd() {
  local c missing=""
  for c in "$@"; do command -v "$c" > /dev/null 2>&1 || missing+=" $c"; done
  [ -z "$missing" ] && return 0
  if [ "$LAB_DRY_RUN" -eq 1 ]; then
    lab_log "dry run: not on this machine:$missing"
    return 0
  fi
  lab_die 2 "refused: not installed:$missing"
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
# appended, in <name>.txt of the evidence, through tee(1). Its exit code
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

# The evidence root (P1.6): a path the lab's scripts may create (lab_is_lab_path), which, when it
# exists, is a folder that no account but root can change, and which is made mode 0700 when it
# does not. A refusal exits 2 before the script's first action; nothing is made outside a root
# that passed.
lab_evidence_root() {
  local root=$1
  lab_is_lab_path "$root" || lab_die 2 "refused: the evidence root $root is not an absolute path with a cg-lab, cglab or cg-evidence folder"
  if [ -L "$root" ]; then
    lab_die 2 "refused: the evidence root $root is a link"
  elif [ -e "$root" ]; then
    [ -d "$root" ] || lab_die 2 "refused: the evidence root $root is not a folder"
    lab_root_only "$root" || lab_die 2 "refused: the evidence root $root is not root's alone (owner root, writable by root alone)"
  else
    (umask 077 && mkdir -p "$root") || lab_die 1 "the evidence root $root cannot be made"
  fi
}

# The run's evidence folder and the machine's record (validation-plan.md:450-460): the machine,
# its free memory and its clock's synchronization, the mark, and a copy of the parameter file
# ("kept with the evidence", P1.5) with its SHA-256.
lab_evidence_init() {
  local root=$1 experiment=$2 machine=$3 stamp dir
  stamp=$(date -u +%Y%m%dT%H%M%SZ)
  dir="$root/$experiment/$machine/$stamp-$LAB_SCRIPT"
  if [ "$LAB_DRY_RUN" -eq 1 ]; then
    lab_log "dry run: the evidence would be written under $dir, in a root that is absent (then made mode 0700) or root's alone"
    return 0
  fi
  lab_evidence_root "$root"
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
    echo "mark: $(tr -d '\r\n' < "$LAB_MARK" 2> /dev/null)"
    echo "parameter_file: ${LAB_PARAMS_FILE:-none}"
    if [ -n "$LAB_PARAMS_FILE" ]; then echo "parameter_file_sha256: $(sha256sum < "$LAB_PARAMS_FILE" | cut -d' ' -f1)"; fi
    if [ -r /etc/os-release ]; then grep -E '^(PRETTY_NAME|VERSION_ID)=' /etc/os-release; fi
    echo "nproc: $(nproc 2> /dev/null || echo unknown)"
    echo "--- free -b"
    free -b 2> /dev/null || echo "free: absent"
    echo "--- timedatectl show-timesync --all"
    timedatectl show-timesync --all 2> /dev/null || echo "timedatectl: no timesync properties"
    echo "--- timedatectl show"
    timedatectl show 2> /dev/null || echo "timedatectl: absent"
  } > "$dir/machine.txt" 2>&1
  if [ -n "$LAB_PARAMS_FILE" ]; then (umask 077 && cp "$LAB_PARAMS_FILE" "$dir/parameters.json"); fi
}

# Arguments as the script received them, for the evidence's invocation line. Scripts set it
# with LAB_ARGS=("$@") before they parse; no script takes a secret as an argument.
LAB_ARGS=()

# --- libvirt's machines, read by their names (virsh's lists, no localized text) -----------

# A refusal from inside a command substitution: on standard error, which the substitution
# does not capture, and exit 2, which set -e carries to the script.
lab_refuse_sub() {
  lab_log "$LAB_SCRIPT: refused: $*" >&2
  exit 2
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

# The disk of a lab machine: <pool>/<name>/disk.qcow2, as lab-vm-create.sh makes it. Refuses
# any other, so that no script acts on a machine of libvirt that is not the lab's.
lab_vm_lab_disk() {
  local vm=$1 pool=$2 disk
  disk=$(lab_vm_disk "$vm")
  if [ "$LAB_DRY_RUN" -eq 1 ] && [[ $disk == /dry-run/* ]]; then
    echo "$pool/$vm/disk.qcow2"
    return 0
  fi
  [ "$disk" = "$pool/$vm/disk.qcow2" ] || lab_refuse_sub "$vm's disk is $disk, not $pool/$vm/disk.qcow2: not a machine of the lab's pool"
  printf '%s\n' "$disk"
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

lab_is_any() { :; }
lab_is_name() { [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$ ]]; }
lab_is_label() { [[ $1 =~ ^[a-z0-9][a-z0-9-]{0,39}$ ]]; }
lab_is_uuid() { [[ $1 =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; }
lab_is_iso_utc() { [[ $1 =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,3})?Z$ ]]; }
# An absolute path of plain characters: never / itself, a '.' or '..' component, or '//'.
lab_is_path() { [[ $1 =~ ^/[A-Za-z0-9._/-]+$ ]] && [[ $1/ != */./* ]] && [[ $1 != *..* ]] && [[ $1 != *//* ]]; }
# A path the lab's scripts may create, fill or remove: lab_is_path, and one of its components
# begins with cg-lab, cglab or cg-evidence, so that no value puts them in a system folder.
lab_is_lab_path() { lab_is_path "$1" && [[ /$1/ =~ /(cg-lab|cglab|cg-evidence)[A-Za-z0-9._-]*/ ]]; }
lab_is_iface() { [[ $1 =~ ^[A-Za-z0-9._-]{1,15}$ ]]; }
lab_is_bool() { [ "$1" = true ] || [ "$1" = false ]; }
lab_is_port() { [[ $1 =~ ^[1-9][0-9]{0,4}$ ]] && [ "$1" -le 65535 ]; }
lab_is_mib() { [[ $1 =~ ^[1-9][0-9]{2,5}$ ]]; }
lab_is_vcpus() { [[ $1 =~ ^[1-9][0-9]?$ ]]; }
lab_is_gib() { [[ $1 =~ ^[1-9][0-9]{1,3}$ ]]; }
lab_is_mac() { [[ $1 =~ ^52:54:00(:[0-9a-f]{2}){3}$ ]]; }
lab_is_dns_name() {
  [ "${#1}" -le 253 ] && [[ $1 =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$ ]]
}
# A name with a dot, which Windows places in the Internet zone (validation-plan.md:436-438).
lab_is_dotted_name() { lab_is_dns_name "$1" && [[ $1 == *.* ]]; }

lab_is_ipv4() {
  local o='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
  [[ $1 =~ ^$o\.$o\.$o\.$o$ ]]
}

lab_is_cidr() {
  local addr=${1%/*} len=${1#*/}
  [[ $1 == */* ]] && lab_is_ipv4 "$addr" && [[ $len =~ ^[0-9]{1,2}$ ]] && [ "$len" -le 32 ]
}

# <first>,<last>: two IPv4 addresses.
lab_is_range() { [[ $1 == *,* ]] && lab_is_ipv4 "${1%%,*}" && lab_is_ipv4 "${1#*,}"; }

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
