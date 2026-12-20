#!/usr/bin/env bash
# The lab CA of the dashboard's certificate on S, in the lab of 2026-12-20
# (docs/product/validation-plan.md, *The lab of 2026-12-20*, *The network* :103-106): no domain,
# so no enterprise CA on DC (*The network* :348-350); CG_TLS_MODE=provided (install.md:145) with a
# certificate for the dashboard's hostname from a lab CA created on S with openssl, its key kept
# with the evidence and its root installed in PE's local machine trust store, never on H1.
# It is cg-lab's alone: it refuses (2) unless the kernel is WSL2's and the mark names S without H3
# (lab-server-lib.sh's lab_cg_lab_only).
#
#   sudo bash lab-s-ca.sh create|status --params <S's parameter file> [--experiment E1]
#     [--dry-run]
#
# From S's parameter file (lab-params.example.cg-lab.json; ../README.md): evidenceRoot and
# s.dashboardHostname, the name the leaf certifies, CG_DASHBOARD_HOSTNAME.
#
# Everything lives in <evidenceRoot>/lab-ca/, mode 0700, inside the evidence root, which
# ../h3/lab-lib.sh's lab_evidence_root keeps root's alone (P1.6 :866-869). The CA's key never
# leaves that folder, and no other script reads it. It refuses (2) an evidence root under /mnt/,
# or on a filesystem of H1's Windows (drvfs, 9p, v9fs or virtiofs, as stat -f reads the root or
# its nearest existing parent, or one stat -f cannot name), so that the keys never sit on H1's
# NTFS. The two keys, ca.key and dashboard.key, never leave cg-lab; cg-lab-ca.crt and ca.txt may
# be copied out (PE imports the one and checks it against the other).
# create refuses when <evidenceRoot>/lab-ca exists: it never overwrites a CA. Then, ECDSA P-256
# keys made with umask 077 (each 0600):
# - ca.key and ca.pem: the CA, self-signed, 180 days, basicConstraints critical CA:TRUE with
#   pathlen 0, keyUsage keyCertSign and cRLSign, and a critical name constraint,
#   permitted;DNS:<the dashboard's hostname>, which under RFC 5280 permits the dashboard's
#   hostname and the names under it, so that a root installed in PE's trust store vouches for
#   no DNS name outside that subtree, whoever holds its key. It constrains DNS names alone (an IP
#   address or another name form is not constrained), and the root, which carries no extended
#   key usage, is trusted for every purpose in PE's store: its key stays in cg-lab, and the root
#   is removed from PE after the campaign (README.md);
# - dashboard.key and dashboard.crt: the leaf, 179 days, so it ends before the CA, subject CN and
#   subjectAltName DNS the dashboard's hostname, keyUsage digitalSignature, extendedKeyUsage
#   serverAuth, issued from a CSR with a serial openssl draws (ca.srl);
# - dashboard-chain.pem: the leaf then the CA, the PEM install.md:145 asks for, which
#   lab-server-install.sh install takes as --tls-cert, with dashboard.key as --tls-key;
# - cg-lab-ca.crt: the CA's certificate, the file the operator copies to PE and imports into
#   Cert:\LocalMachine\Root;
# - ca.txt: the record: each certificate's subject, dates and SHA-256 fingerprint, the CA's SHA-1
#   thumbprint as Windows shows it (Thumbprint, for PE's check after the import), the SHA-256 of
#   cg-lab-ca.crt, and the lines that follow.
# It checks the leaf against the CA (openssl verify), names the dashboard's hostname and matches
# its key, as lab-server-install.sh install checks it again. When it fails after it made the
# folder, it removes the folder it made, and never one it did not make. status reads the folder:
# the files' modes, both certificates, the chain's verification, the key's match and whether the
# leaf ends within 30 days.
#
# Exit codes: 0 done, 1 failed, 2 refused (the usage, the mark, the parameter file, or the
# action's own precondition), with one line naming the reason.
set -euo pipefail
LAB_SCRIPT=lab-s-ca
here=$(dirname "$0")
# shellcheck source=../h3/lab-lib.sh
. "$here/../h3/lab-lib.sh"
# shellcheck source=lab-server-lib.sh
. "$here/lab-server-lib.sh"
LAB_ARGS=("$@")

action=${1-}
case "$action" in
  create | status) shift; LAB_SCRIPT=lab-s-ca-$action ;;
  -h | --help) lab_usage ;;
  *) lab_usage_error "the action is create or status" ;;
esac
params=""
experiment=E1
while [ $# -gt 0 ]; do
  case "$1" in
    --params) params=${2-} ;;
    --experiment) experiment=${2-} ;;
    --dry-run) LAB_DRY_RUN=1; shift; continue ;;
    *) lab_usage_error "unknown argument: $1" ;;
  esac
  [ $# -ge 2 ] || lab_usage_error "$1 needs a value"
  shift 2
done
lab_is_name "$experiment" || lab_usage_error "--experiment is a name such as E1"

lab_guard S "$params"
lab_cg_lab_only
lab_param evidence_root evidenceRoot lab_is_lab_path \
  "an absolute path with a cg-lab, cglab or cg-evidence folder"
lab_param dash_host s.dashboardHostname lab_is_dotted_name \
  "the dashboard's hostname, a DNS name with a dot, such as cyberguard.cglab.internal"

lab_require_root
lab_require_cmd openssl sha256sum cmp
readonly ca_dir="$evidence_root/lab-ca"
readonly ca_days=180 leaf_days=179

# The filesystem type of a path, or of its nearest existing parent, as stat -f names it.
fs_type() {
  local p=$1
  while [ ! -e "$p" ] && [ "$p" != / ]; do p=$(dirname "$p"); done
  stat -f -c %T "$p" 2> /dev/null || echo unknown
}
case "$evidence_root/" in
  /mnt/*)
    lab_die 2 "refused: the evidence root $evidence_root is under /mnt/;" \
      "the CA's keys never sit on H1's Windows" ;;
esac
root_fs=$(fs_type "$evidence_root")
case "$root_fs" in
  drvfs | 9p | v9fs | virtiofs | unknown | UNKNOWN*)
    lab_die 2 "refused: the evidence root $evidence_root is on a $root_fs filesystem;" \
      "the CA's keys never sit on H1's Windows" ;;
esac
if [ "$action" = create ] && [ -e "$ca_dir" ]; then
  lab_die 2 "refused: $ca_dir exists; a lab CA is never overwritten (status reads it)"
fi
lab_evidence_init "$evidence_root" "$experiment" S

# A certificate's fingerprint, the hex digits alone: sha256 with colons, sha1 without (Windows'
# Thumbprint).
fingerprint() {
  local fp
  fp=$(openssl x509 -in "$2" -noout -fingerprint "-$1" 2> /dev/null | sed 's/^[^=]*=//')
  if [ "$1" = sha1 ]; then fp=${fp//:/}; fi
  printf '%s' "$fp"
}

# Whether the leaf names the dashboard's hostname and matches its key.
leaf_matches() {
  local san
  san=$(openssl x509 -in "$ca_dir/dashboard.crt" -noout -ext subjectAltName 2> /dev/null || true)
  tr ',' '\n' <<< "$san" | sed 's/^ *//' | grep -Fx "DNS:$dash_host" > /dev/null || return 1
  cmp -s <(openssl x509 -in "$ca_dir/dashboard.crt" -noout -pubkey) \
    <(openssl pkey -in "$ca_dir/dashboard.key" -pubout)
}

# openssl's options: an ECDSA P-256 key, and what the readings print of each certificate.
readonly ec_key=(-algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve)
readonly show=(-noout -subject -issuer -startdate -enddate)
readonly ca_ext=basicConstraints,keyUsage,nameConstraints
readonly leaf_ext=subjectAltName,keyUsage,extendedKeyUsage

# create's undoing when it fails midway: the folder it made is removed, so that create can run
# again; the run's evidence keeps what it printed.
create_failed() {
  local rc=$?
  [ "$rc" -ne 0 ] || return 0
  set +e
  lab_log "create failed (exit $rc): $ca_dir is removed"
  lab_run rm -rf -- "$ca_dir"
}

do_create() {
  local stamp
  stamp=$(date -u +%Y%m%dT%H%M%SZ)
  umask 077
  # The undoing is armed only once this mkdir has made the folder: a mkdir that fails (a folder
  # that appeared since the check above) stops the script with the folder untouched.
  lab_run mkdir -m 0700 "$ca_dir"
  trap create_failed EXIT
  lab_write "$ca_dir/ca.cnf" "[req]
distinguished_name = dn
prompt = no
x509_extensions = v3_ca
[dn]
CN = cg-lab CA $stamp
[v3_ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
nameConstraints = critical,permitted;DNS:$dash_host
subjectKeyIdentifier = hash"
  lab_write "$ca_dir/leaf.cnf" "[req]
distinguished_name = dn
prompt = no
[dn]
CN = $dash_host
[v3_leaf]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:$dash_host
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always"

  # The CA.
  lab_run openssl genpkey "${ec_key[@]}" -out "$ca_dir/ca.key"
  lab_run openssl req -x509 -new -config "$ca_dir/ca.cnf" -key "$ca_dir/ca.key" -sha256 \
    -days "$ca_days" -out "$ca_dir/ca.pem"

  # The dashboard's leaf, from a CSR.
  lab_run openssl genpkey "${ec_key[@]}" -out "$ca_dir/dashboard.key"
  lab_run openssl req -new -config "$ca_dir/leaf.cnf" -key "$ca_dir/dashboard.key" \
    -out "$ca_dir/dashboard.csr"
  lab_run openssl x509 -req -in "$ca_dir/dashboard.csr" -CA "$ca_dir/ca.pem" -CAkey "$ca_dir/ca.key" \
    -CAcreateserial -CAserial "$ca_dir/ca.srl" -sha256 -days "$leaf_days" \
    -extfile "$ca_dir/leaf.cnf" -extensions v3_leaf -out "$ca_dir/dashboard.crt"
  lab_run_to "$ca_dir/dashboard-chain.pem" cat "$ca_dir/dashboard.crt" "$ca_dir/ca.pem"
  lab_run cp "$ca_dir/ca.pem" "$ca_dir/cg-lab-ca.crt"
  lab_run chmod 0644 "$ca_dir/ca.pem" "$ca_dir/dashboard.crt" "$ca_dir/dashboard-chain.pem" \
    "$ca_dir/cg-lab-ca.crt"

  # The checks: the chain, the name and the key.
  lab_run openssl verify -CAfile "$ca_dir/ca.pem" "$ca_dir/dashboard.crt"
  if [ "$LAB_DRY_RUN" -eq 0 ]; then
    leaf_matches || lab_die 1 "the leaf does not name DNS:$dash_host or does not match dashboard.key"
  fi
  lab_log "the leaf names $dash_host, matches its key and verifies against the CA"

  local ca_sha256="(dry run)" ca_sha1="(dry run)" file_sha256="(dry run)"
  local leaf_sha256="(dry run)" ca_end="(dry run)" leaf_end="(dry run)"
  if [ "$LAB_DRY_RUN" -eq 0 ]; then
    ca_sha256=$(fingerprint sha256 "$ca_dir/ca.pem")
    ca_sha1=$(fingerprint sha1 "$ca_dir/ca.pem")
    leaf_sha256=$(fingerprint sha256 "$ca_dir/dashboard.crt")
    file_sha256=$(sha256sum "$ca_dir/cg-lab-ca.crt" | cut -d ' ' -f 1)
    ca_end=$(openssl x509 -in "$ca_dir/ca.pem" -noout -enddate | sed 's/^notAfter=//')
    leaf_end=$(openssl x509 -in "$ca_dir/dashboard.crt" -noout -enddate | sed 's/^notAfter=//')
  fi
  lab_write "$ca_dir/ca.txt" "created_utc: $(lab_now)
ca_subject: CN = cg-lab CA $stamp
ca_not_after: $ca_end
ca_sha256_fingerprint: $ca_sha256
ca_windows_thumbprint_sha1: $ca_sha1
ca_name_constraint: permitted DNS:$dash_host (the hostname and the names under it, RFC 5280)
pe_file: $ca_dir/cg-lab-ca.crt
pe_file_sha256: $file_sha256
leaf_subject: CN = $dash_host
leaf_subject_alt_name: DNS:$dash_host
leaf_not_after: $leaf_end
leaf_sha256_fingerprint: $leaf_sha256
install: lab-server-install.sh install --tls-cert $ca_dir/dashboard-chain.pem --tls-key $ca_dir/dashboard.key
pe_import: Import-Certificate -FilePath C:\\cg-lab\\cg-lab-ca.crt -CertStoreLocation Cert:\\LocalMachine\\Root
pe_check: (Get-ChildItem Cert:\\LocalMachine\\Root\\$ca_sha1).Thumbprint"
  lab_run chmod 0644 "$ca_dir/ca.txt"
  trap - EXIT
  lab_read ca-record cat "$ca_dir/ca.txt"
  lab_read ca-certificate openssl x509 -in "$ca_dir/ca.pem" "${show[@]}" -ext "$ca_ext"
  lab_read leaf-certificate openssl x509 -in "$ca_dir/dashboard.crt" "${show[@]}" -ext "$leaf_ext"
  lab_log "state left: the lab CA in $ca_dir, its key ca.key there alone;" \
    "the CA's Windows thumbprint $ca_sha1"
  lab_log "next: copy $ca_dir/cg-lab-ca.crt and ca.txt out of cg-lab (never ca.key or" \
    "dashboard.key), then to PE; check its SHA-256 ($file_sha256), import it into" \
    "Cert:\\LocalMachine\\Root and check the thumbprint; then lab-server-install.sh install" \
    "--tls-cert $ca_dir/dashboard-chain.pem --tls-key $ca_dir/dashboard.key"
}

do_status() {
  if [ "$LAB_DRY_RUN" -eq 0 ] && [ ! -d "$ca_dir" ]; then
    lab_log "state left: no lab CA in $ca_dir (lab-s-ca.sh create)"
    return 0
  fi
  lab_read ca-files find "$ca_dir" -maxdepth 1 -printf '%m %u %s %f\n'
  lab_read ca-record cat "$ca_dir/ca.txt"
  lab_read ca-certificate openssl x509 -in "$ca_dir/ca.pem" "${show[@]}" -ext "$ca_ext" \
    -fingerprint -sha256
  lab_read ca-thumbprint openssl x509 -in "$ca_dir/ca.pem" -noout -fingerprint -sha1
  lab_read leaf-certificate openssl x509 -in "$ca_dir/dashboard.crt" "${show[@]}" -ext "$leaf_ext" \
    -fingerprint -sha256
  lab_read leaf-verify openssl verify -CAfile "$ca_dir/ca.pem" "$ca_dir/dashboard.crt"
  lab_read leaf-ends-within-30-days openssl x509 -in "$ca_dir/dashboard.crt" -noout \
    -checkend 2592000
  if [ "$LAB_DRY_RUN" -eq 1 ]; then return 0; fi
  if leaf_matches; then
    lab_log "the leaf names $dash_host and matches dashboard.key"
  else
    lab_log "the leaf does not name DNS:$dash_host or does not match dashboard.key"
  fi
}

case "$action" in
  create) do_create ;;
  status) do_status ;;
esac
lab_log "done: $action"
