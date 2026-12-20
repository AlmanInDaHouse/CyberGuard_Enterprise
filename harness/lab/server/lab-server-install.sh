#!/usr/bin/env bash
# E1, the server (docs/product/validation-plan.md, E1 :486-504, *The build under test* :418-448),
# on S, and S's move to a second build for E14's second run (its note of 2026-12-15, :440-448).
# S is cg-lab, a WSL2 distribution on H1, in the lab of 2026-12-20 (*The lab of 2026-12-20*
# :53-59), and H3 in the lab of *Roles* (:229).
# It wraps docs/operations/install.md's and upgrade.md's commands; the steps they give without
# a command (daemon.json's merge, the lab's checks) are its own, named below.
#
#   sudo bash lab-server-install.sh build|install|upgrade|anchor|token --params <the machine's
#     parameter file> [--experiment <E1, E14...>] [--dry-run]
#   build: --sha <full commit SHA> --version <dry-run version, e.g. 0.9.0> [--archive <tar.gz>]
#     [--work /srv/cg-lab/build-<sha's first 12>]
#   install: --work <build's folder> --tls-cert <PEM, leaf then chain> --tls-key <PEM>
#     [--admin-email <a lab address>]
#   upgrade: --work <the newer build's folder> --newer-dir <the newer bundle's directory, new>
#   anchor: no value of its own
#   token: --for <the endpoint's name> --experiment <E2, E3...>
#
# S's parameter file (../README.md, *The parameter files*; lab-params.example.cg-lab.json) gives
# the evidence folder (evidenceRoot) and, for install, upgrade, anchor and token, the installed
# bundle's directory (s.bundleDir); for install and upgrade S's four published ports (s.ports),
# and for install the dashboard's hostname and the agents' server names (s.dashboardHostname,
# s.agentServerNames).
#
# build, in the preparation on the home network (plan :313-315; in cg-lab :145-148): the commit's
# source, from --archive (the development host's `git archive --format=tar.gz
# --prefix=cyberguard/ <sha>`) or else GitHub's public archive of the SHA (as P1.1 fetches it,
# plan :813-815), its SHA-256 recorded and its commit id checked against --sha
# (git get-tar-commit-id; git is required); then the four images as deploy-ci's images job
# builds them (.github/workflows/deploy-ci.yml:104-114), with CG_VERSION the dry-run version and
# CG_REVISION the SHA, tagged as the bundle's compose names them,
# ghcr.io/almanindahouse/cyberguard-<name>:unreleased (plan :432-433); then
# the stores' images the compose pins by digest, pulled, so that the installation downloads
# nothing large (plan :333-334). It writes <work>/build.txt. The :unreleased tags then name this
# build's images: a stack installed from an earlier build keeps running its own until upgrade.
#
# install, E1's installation on the hotspot (plan :502-503; in cg-lab :149-151). It refuses before
# any change unless DOCKER-USER already admits S's four ports by CG-LAB-ADMIT, which
# lab-s-admit.sh writes in cg-lab and ../h3/lab-network.sh on H3 (plan :326; in cg-lab :80-90), no
# container runs on S, and the certificate names the dashboard's hostname and matches its key
# (install.md:145): in cg-lab lab-s-ca.sh's lab CA issues it (plan :103-106), on H3 DC's
# enterprise CA (:348-350). Then:
# - Docker's daemon.json merged with install.md's three settings, and Docker restarted only when
#   a setting differs (install.md:197-217), first, since it is the host's and the bundle needs
#   none of it: a restart that loses the admission stops the run before the bundle is unpacked,
#   so it can run again once lab-s-admit.sh's apply (lab-network.sh's on H3) has;
# - the bundle, the build's deploy/docker/ without test/, proxy/ and docker-compose.test.yml, as
#   the release leaves them out (.github/scripts/release-bundle.mjs:23), into the bundle's
#   directory, new; install.md from *Unpack the bundle* (:108): setup.sh's first run, the three
#   lines of .env (:139-143) with CG_TLS_MODE=provided, and each published port the parameter
#   file gives another value than .env.example; `ip route` against CG_APP_SUBNET (:162-170);
#   setup.sh's second run (:176-188); the admission checked again; `docker compose up -d --wait`
#   (:223);
# - E1's record (plan :504): Docker's and Compose's versions and the forensic key's fingerprint
#   (install.md:260-277). With --admin-email and a terminal, it runs create-user.js attached to
#   the terminal, its output kept out of the evidence: it prints the TOTP provisioning URI, a
#   secret. The clients' addresses (install.md:239-258) are checked from PE (and on H3 from a
#   virtual machine), then read with lab-server-collect.sh. In cg-lab every client reaches S
#   through H1's port proxy, so the proxy's and ingest's records show the proxy's address,
#   cg-lab's default gateway, where install.md asks for the client's (plan :83-85): the record
#   names it as this lab's path, not the bundle's.
#
# upgrade, E14's second run (plan :440-448): upgrade.md's *Upgrading to a newer release* (:5-144)
# from the installed bundle (s.bundleDir) to --newer-dir, a new directory, with the
# newer build's bundle. It refuses before any change unless the newer build's :unreleased images
# are the ones its build.txt records, its upgrade.md lists no step a release adds (:176-182),
# and DOCKER-USER admits S's ports. Then it unpacks the bundle, carries .env, the TLS files, the
# relay's CA, an override and the backup directory (:33-57), runs setup.sh (:59-73), checks the
# images are on S in place of `docker compose pull` (:75-81), which would fetch the :unreleased
# tags no registry holds, stops the writers and runs backup.sh (:83-105), runs the migrations
# (:107-120) and starts the newer release (:122-135). The CA's and the forensic key's
# fingerprints, read before and after, must be the same (:137-142). The backup's two files stay
# in the bundle's backups/ on S. After it, s.bundleDir in the parameter file names --newer-dir.
# A failure names the stage it stopped at: upgrade.md's *When a lock wait runs out* (:146-164)
# and *If the upgrade cannot be completed* (:166-168) apply.
#
# anchor: export-ca.js twice (install.md:299-306): the CA and its fingerprint recorded,
# server-ca.pem written in the bundle's directory.
# token: issue-token.js (install.md:310-316), the token on the terminal alone (refused when
# standard output is not a terminal), its identifier line recorded with --for and the time.
#
# Exit codes: 0 done, 1 failed, 2 refused (the usage, the guard's mark or parameter file, or a
# precondition of the action), with one line naming the reason.
set -euo pipefail
LAB_SCRIPT=lab-server-install
here=$(dirname "$0")
# shellcheck source=../h3/lab-lib.sh
. "$here/../h3/lab-lib.sh"
# shellcheck source=lab-server-lib.sh
. "$here/lab-server-lib.sh"
LAB_ARGS=("$@")

action=${1-}
case "$action" in
  build | install | upgrade | anchor | token) shift ;;
  -h | --help) lab_usage ;;
  *) lab_usage_error "the action is build, install, upgrade, anchor or token" ;;
esac
LAB_SCRIPT=lab-server-$action
params=""
sha=""
version=""
archive=""
work=""
newer_dir=""
tls_cert=""
tls_key=""
admin_email=""
for_endpoint=""
experiment=""
while [ $# -gt 0 ]; do
  case "$1" in
    --params) params=${2-} ;;
    --sha) sha=${2-} ;;
    --version) version=${2-} ;;
    --archive) archive=${2-} ;;
    --work) work=${2-} ;;
    --newer-dir) newer_dir=${2-} ;;
    --tls-cert) tls_cert=${2-} ;;
    --tls-key) tls_key=${2-} ;;
    --admin-email) admin_email=${2-} ;;
    --for) for_endpoint=${2-} ;;
    --experiment) experiment=${2-} ;;
    --dry-run) LAB_DRY_RUN=1; shift; continue ;;
    *) lab_usage_error "unknown argument: $1" ;;
  esac
  [ $# -ge 2 ] || lab_usage_error "$1 needs a value"
  shift 2
done

lab_guard S "$params"

case "$action" in
  build | install | anchor) experiment=${experiment:-E1} ;;
  upgrade) experiment=${experiment:-E14} ;;
  token) [ -n "$experiment" ] && [ "$experiment" != E1 ] || lab_usage_error "--experiment names the experiment the token is for, such as E2" ;;
esac
lab_is_name "$experiment" || lab_usage_error "--experiment is a name such as E1"
case "$action" in
  build)
    [[ $sha =~ ^[0-9a-f]{40}$ ]] || lab_usage_error "--sha is a full commit SHA, 40 lowercase hex digits"
    [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || lab_usage_error "--version is a release version such as 0.9.0"
    [ -z "$archive" ] || lab_is_path "$archive" || lab_usage_error "--archive is an absolute path"
    work=${work:-/srv/cg-lab/build-${sha:0:12}}
    lab_is_path "$work" || lab_usage_error "--work is an absolute path"
    ;;
  install)
    lab_is_path "$work" || lab_usage_error "--work is the build's folder, an absolute path"
    lab_is_path "$tls_cert" || lab_usage_error "--tls-cert is an absolute path"
    lab_is_path "$tls_key" || lab_usage_error "--tls-key is an absolute path"
    [ -z "$admin_email" ] || [[ $admin_email =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] || lab_usage_error "--admin-email is an address"
    ;;
  upgrade)
    lab_is_path "$work" || lab_usage_error "--work is the newer build's folder, an absolute path"
    lab_is_path "$newer_dir" || lab_usage_error "--newer-dir is the newer bundle's directory, an absolute path"
    ;;
  token)
    lab_is_name "$for_endpoint" || lab_usage_error "--for is the endpoint's name"
    ;;
esac

# The machine's values (P1.5), each read before the first action.
lab_param evidence_root evidenceRoot lab_is_lab_path "an absolute path with a cg-lab, cglab or cg-evidence folder"
bundle_dir=""
if [ "$action" != build ]; then
  lab_param bundle_dir s.bundleDir lab_is_path "the installed bundle's directory, an absolute path"
fi
if [ "$action" = install ] || [ "$action" = upgrade ]; then
  lab_param https_port s.ports.https lab_is_port "S's dashboard port, CG_HTTPS_PORT"
  lab_param http_port s.ports.http lab_is_port "S's redirect port, CG_HTTP_PORT"
  lab_param enroll_port s.ports.enroll lab_is_port "S's enrollment port, CG_ENROLL_PORT"
  lab_param heartbeat_port s.ports.heartbeat lab_is_port "S's heartbeat port, CG_HEARTBEAT_PORT"
fi
if [ "$action" = install ]; then
  lab_param dash_host s.dashboardHostname lab_is_dns_name "the dashboard's hostname, a DNS name"
  lab_param agent_names s.agentServerNames lab_is_server_names "1 to 20 DNS names or IPv4 addresses"
fi
if [ "$action" = upgrade ]; then
  [ "$newer_dir" != "$bundle_dir" ] || lab_usage_error "--newer-dir is a new directory, not the installed bundle's"
  case "$newer_dir/" in "$bundle_dir/"*) lab_usage_error "--newer-dir must lie outside the installed bundle's directory" ;; esac
fi

lab_require_root
lab_require_cmd docker
lab_evidence_init "$evidence_root" "$experiment" S

# --- build ---------------------------------------------------------------------------------
do_build() {
  lab_require_cmd tar gzip sha256sum git
  [ -n "$archive" ] || lab_require_cmd curl
  [ "$LAB_DRY_RUN" -eq 1 ] || [ ! -e "$work" ] || lab_die 2 "refused: $work exists; give a new --work"
  [ -z "$archive" ] || [ "$LAB_DRY_RUN" -eq 1 ] || [ -f "$archive" ] || lab_die 2 "refused: $archive is not a file"
  lab_read docker-version docker version --format 'Docker Engine {{.Server.Version}}, API {{.Server.APIVersion}}'
  lab_read compose-version docker compose version
  lab_run mkdir -p "$work"
  local tgz="$work/src.tar.gz" src="$work/src"
  if [ -n "$archive" ]; then
    lab_run cp "$archive" "$tgz"
  else
    lab_run curl -fsSL -o "$tgz" "https://github.com/AlmanInDaHouse/CyberGuard_Enterprise/archive/${sha}.tar.gz"
  fi
  local tgz_sha="(dry run)" commit="(dry run)" tops
  if [ "$LAB_DRY_RUN" -eq 0 ]; then
    tgz_sha=$(sha256sum "$tgz" | cut -d ' ' -f 1)
    commit=$(gzip -dc "$tgz" | git get-tar-commit-id || true)
    [ "$commit" = "$sha" ] || lab_die 1 "the archive's commit id is '$commit', not $sha"
    tops=$(tar -tzf "$tgz" | cut -d / -f 1 | sort -u | wc -l)
    [ "$tops" -eq 1 ] || lab_die 1 "the archive has $tops top-level entries; it needs one directory"
  fi
  lab_log "source archive sha256 $tgz_sha, commit id $commit"
  lab_run mkdir -p "$src"
  lab_run tar -xzf "$tgz" -C "$src" --strip-components=1

  local name df tag ids=""
  for name in ingest api dashboard proxy; do
    case "$name" in
      ingest) df=services/ingest/Dockerfile ;;
      api) df=services/api/Dockerfile ;;
      dashboard) df=dashboard/Dockerfile ;;
      proxy) df=deploy/docker/proxy/Dockerfile ;;
    esac
    tag="ghcr.io/almanindahouse/cyberguard-$name:unreleased"
    lab_run_tee "build-$name" docker build --progress=plain --build-arg "CG_VERSION=$version" \
      --build-arg "CG_REVISION=$sha" -f "$src/$df" -t "$tag" "$src"
    if [ "$LAB_DRY_RUN" -eq 0 ]; then ids+="image: $tag $(docker image inspect --format '{{.Id}}' "$tag")"$'\n'; fi
  done

  local ref refs=""
  if [ "$LAB_DRY_RUN" -eq 0 ]; then
    refs=$(sed -n 's/^ *image: *\([^ ]*@sha256:[0-9a-f]\{64\}\) *$/\1/p' "$src/deploy/docker/docker-compose.yml")
    [ -n "$refs" ] || lab_die 1 "the compose names no image pinned by digest"
  else
    lab_log "dry run: the stores' images are the compose's image lines pinned by digest"
  fi
  for ref in $refs; do
    lab_run_tee "pull-$(printf '%s' "${ref%%@*}" | tr '/:' '--')" docker pull "$ref"
    ids+="store: $ref"$'\n'
  done
  lab_write "$work/build.txt" "sha: $sha
version: $version
archive_sha256: $tgz_sha
archive_commit: $commit
built_utc: $(lab_now)
${ids%$'\n'}"
  lab_read build-record cat "$work/build.txt"
  lab_read images docker image ls --digests --no-trunc
  lab_log "the :unreleased tags name this build's images; a stack installed from an earlier build keeps its own until lab-server-install.sh upgrade"
}

# --- install -------------------------------------------------------------------------------

# The bundle as the release packs it: deploy/docker/ without the repository's own parts.
copy_bundle() {
  tar -C "$1" --exclude=./test --exclude=./proxy --exclude=./docker-compose.test.yml -cf - . |
    tar -C "$2" -xf -
}

set_env_line() {
  local key=$1 value=$2 n
  if [ "$LAB_DRY_RUN" -eq 0 ]; then
    n=$(grep -c "^$key=" .env || true)
    [ "$n" -eq 1 ] || lab_die 1 ".env has $n lines of $key; it needs one"
  fi
  lab_run sed -i "s|^$key=.*|$key=$value|" .env
}

# The networks `ip route` lists that overlap the given IPv4 network.
overlapping_routes() {
  local subnet=$1 first second rest dest
  while read -r first second rest; do
    dest=$first
    case "$first" in
      unicast | unreachable | blackhole | prohibit | local | broadcast | throw | nat | anycast | multicast) dest=$second ;;
    esac
    [ "$dest" != default ] || continue
    lab_is_cidr "$dest" || lab_is_ipv4 "$dest" || continue
    if lab_cidr_overlap "$dest" "$subnet"; then echo "$dest"; fi
  done < <(ip route)
}

# daemon.json merged with install.md's three settings: prints "unchanged" or "changed", and with
# "write <file>" writes the merged object there. Its other settings are kept.
daemon_json() {
  python3 -I -c '
import json, sys
path, mode = sys.argv[1], sys.argv[2]
want = {"userland-proxy": False, "ip-forward": True, "iptables": True}
try:
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
except FileNotFoundError:
    data = {}
if not isinstance(data, dict):
    sys.exit(path + " is not a JSON object")
merged = dict(data)
merged.update(want)
if merged == data:
    print("unchanged")
    sys.exit(0)
if mode == "write":
    with open(sys.argv[3], "w", encoding="utf-8") as f:
        json.dump(merged, f, indent=2)
        f.write(chr(10))
print("changed")
' "$@"
}

# install.md's *The clients' addresses* (:197-217): daemon.json merged, Docker restarted only
# when a setting differs. A restart is refused while a container runs on S, which it would
# restart too, and its state is logged.
docker_daemon_config() {
  local dj=/etc/docker/daemon.json verdict running stamp
  lab_read daemon-json-before cat "$dj"
  if ! verdict=$(daemon_json "$dj" check); then
    [ "$LAB_DRY_RUN" -eq 1 ] || lab_die 1 "$dj cannot be read as JSON"
    verdict=unread
  fi
  lab_log "daemon.json: $verdict"
  if [ "$verdict" = changed ]; then
    if [ "$LAB_DRY_RUN" -eq 0 ]; then
      running=$(docker ps --format '{{.Names}}' | tr '\n' ' ')
      [ -z "${running// /}" ] || lab_die 2 "refused: Docker's restart would restart the containers that run on S: $running"
    fi
    stamp=$(date -u +%Y%m%dT%H%M%SZ)
    [ ! -e "$dj" ] || lab_run cp -p "$dj" "$dj.cg-lab-$stamp"
    lab_run mkdir -p /etc/docker
    lab_run daemon_json "$dj" write "$dj.cg-lab-new"
    lab_run install -m 0644 "$dj.cg-lab-new" "$dj"
    lab_run rm -f "$dj.cg-lab-new"
    lab_run systemctl restart docker
    if [ "$LAB_DRY_RUN" -eq 0 ]; then
      local i
      for i in $(seq 1 60); do docker info > /dev/null 2>&1 && break; sleep 1; done
      docker info > /dev/null 2>&1 || lab_die 1 "Docker did not come back within 60 s"
    fi
    lab_read daemon-json-after cat "$dj"
    lab_log "state left: $dj merged and Docker restarted; the former file, if any, is $dj.cg-lab-$stamp"
  fi
}

do_install() {
  lab_require_cmd openssl python3 ip systemctl sed tar cmp iptables
  local bundle="$work/src/deploy/docker" install_dir=$bundle_dir
  if [ "$LAB_DRY_RUN" -eq 0 ]; then
    { [ -f "$work/build.txt" ] && [ -f "$bundle/docker-compose.yml" ]; } || lab_die 2 "refused: $work is not a build's folder (lab-server-install.sh build)"
    [ ! -e "$install_dir" ] || lab_die 2 "refused: $install_dir exists; the installation is a new one"
    { [ -f "$tls_cert" ] && [ -r "$tls_cert" ]; } || lab_die 2 "refused: $tls_cert is not a readable file"
    { [ -f "$tls_key" ] && [ -r "$tls_key" ]; } || lab_die 2 "refused: $tls_key is not a readable file"
    [ -z "$(docker compose ls -q 2> /dev/null)" ] || lab_die 2 "refused: a Compose project runs on S: $(docker compose ls -q | tr '\n' ' ')"
    [ -z "$(docker ps -q --filter label=org.testcontainers=true)" ] || lab_die 2 "refused: a container of the sizing harness runs on S"
  fi
  lab_admit_check "$https_port" "$http_port" "$enroll_port" "$heartbeat_port"
  lab_read build-record cat "$work/build.txt"

  # The certificate (install.md:145): its name and its key; what it is, recorded.
  if [ -r "$tls_cert" ]; then
    lab_read tls-certificate openssl x509 -in "$tls_cert" -noout -subject -issuer -startdate -enddate -ext subjectAltName -fingerprint -sha256
    lab_read tls-chain-count grep -c 'BEGIN CERTIFICATE' "$tls_cert"
    local san
    san=$(openssl x509 -in "$tls_cert" -noout -ext subjectAltName 2> /dev/null || true)
    tr ',' '\n' <<< "$san" | sed 's/^ *//' | grep -Fx "DNS:$dash_host" > /dev/null ||
      lab_die 2 "refused: $tls_cert's first certificate does not name DNS:$dash_host"
    if [ -r "$tls_key" ]; then
      cmp -s <(openssl x509 -in "$tls_cert" -noout -pubkey) <(openssl pkey -in "$tls_key" -pubout) ||
        lab_die 2 "refused: $tls_key is not the key of $tls_cert's first certificate"
      lab_log "the certificate names $dash_host and matches its key"
    fi
  fi

  # The clients' addresses (install.md:197-217), before anything is unpacked: the host's.
  docker_daemon_config
  lab_admit_check "$https_port" "$http_port" "$enroll_port" "$heartbeat_port"

  # Unpack the bundle (install.md:108-117).
  lab_run mkdir -m 0755 "$install_dir"
  lab_run copy_bundle "$bundle" "$install_dir"
  # git archive writes 0664 and 0775 unless tar.umask is 0022, which the release sets.
  lab_run chmod -R go-w "$install_dir"
  lab_read bundle-files find "$install_dir" -printf '%m %u %s %P\n'
  lab_log "cd $install_dir"
  [ "$LAB_DRY_RUN" -eq 1 ] || cd "$install_dir"
  CG_PROJECT_DIR=$install_dir

  # Set up .env (install.md:119-148): the first run writes it and stops with 1.
  lab_try_tee setup-template sh setup.sh
  [ "$LAB_DRY_RUN" -eq 1 ] || { [ "$LAB_RC" -eq 1 ] && [ -f .env ]; } || lab_die 1 "setup.sh's first run exited $LAB_RC, not 1 with .env written"
  set_env_line CG_DASHBOARD_HOSTNAME "$dash_host"
  set_env_line CG_AGENT_SERVER_NAMES "$agent_names"
  set_env_line CG_TLS_MODE provided
  # S's ports, from the parameter file: a line is set only where .env.example's differs.
  local pair var want have
  for pair in "CG_HTTPS_PORT=$https_port" "CG_HTTP_PORT=$http_port" "CG_ENROLL_PORT=$enroll_port" "CG_HEARTBEAT_PORT=$heartbeat_port"; do
    var=${pair%%=*}
    want=${pair#*=}
    if [ "$LAB_DRY_RUN" -eq 1 ]; then
      have=$(sed -n "s/^$var=//p" "$bundle/.env.example" 2> /dev/null | tail -n 1 || true)
    else
      have=$(lab_env_value "$var")
    fi
    [ "$have" = "$want" ] || set_env_line "$var" "$want"
  done
  lab_run install -m 0644 "$tls_cert" tls/dashboard.crt
  lab_run install -m 0600 "$tls_key" tls/dashboard.key
  lab_log "the key's source $tls_key stays where it was: remove it, or keep it as .env is kept"

  # The app network's addresses against the routes (install.md:150-170).
  local subnet overlap
  if [ "$LAB_DRY_RUN" -eq 1 ]; then
    subnet=$(sed -n 's/^CG_APP_SUBNET=//p' "$bundle/.env.example" 2> /dev/null | tail -n 1 || true)
  else
    subnet=$(lab_env_value CG_APP_SUBNET)
  fi
  lab_read routes ip route
  if lab_is_cidr "${subnet:-}"; then
    overlap=$(overlapping_routes "$subnet" | tr '\n' ' ')
    [ -z "$overlap" ] || lab_die 1 "routes overlap CG_APP_SUBNET $subnet: $overlap; set CG_APP_SUBNET, CG_APP_IP_RANGE and CG_DASHBOARD_APP_ADDRESS (install.md:170)"
    lab_log "no route overlaps CG_APP_SUBNET $subnet"
  else
    [ "$LAB_DRY_RUN" -eq 1 ] || lab_die 1 "CG_APP_SUBNET cannot be read from .env"
  fi

  # Fill the secrets (install.md:172-188): the second run exits 0, naming what it filled.
  lab_try_tee setup-secrets sh setup.sh
  [ "$LAB_RC" -eq 0 ] || lab_die 1 "setup.sh's second run exited $LAB_RC"

  # Start the stack (install.md:219-237), its ports admitted by CG-LAB-ADMIT alone.
  lab_admit_check "$https_port" "$http_port" "$enroll_port" "$heartbeat_port"
  lab_try_tee compose-up docker compose up -d --wait
  if [ "$LAB_RC" -ne 0 ]; then
    lab_read compose-diagnostics docker compose logs --no-color --tail 60
    lab_die 1 "docker compose up exited $LAB_RC; the diagnostics are in the evidence"
  fi
  lab_read compose-ps docker compose ps -a

  # E1's record (plan :504): the versions (install.md:24-25) and the forensic key (:260-277).
  lab_show docker-version docker version --format '{{.Server.Version}}'
  lab_show compose-version docker compose version
  lab_try_tee forensic-key docker compose exec -T api node dist/cli/forensic-key.js
  [ "$LAB_RC" -eq 0 ] || lab_die 1 "forensic-key.js exited $LAB_RC"

  # Create the first admin (install.md:279-293), attached to the terminal, out of the evidence.
  if [ -n "$admin_email" ]; then
    if [ -t 0 ] && [ -t 1 ]; then
      lab_try docker compose exec api node dist/cli/create-user.js --email "$admin_email"
      [ "$LAB_RC" -eq 0 ] || lab_die 1 "create-user.js exited $LAB_RC"
    else
      lab_log "not a terminal: run, in $install_dir: docker compose exec api node dist/cli/create-user.js --email $admin_email"
    fi
  fi
  lab_log "state left: the stack runs from $install_dir"
  lab_log "next: check the clients' addresses from PE, and on H3 from a virtual machine" \
    "(install.md:239-258); in cg-lab they show the port proxy's address, cg-lab's default" \
    "gateway; lab-server-collect.sh --what logs"
}

# --- upgrade -------------------------------------------------------------------------------

upgrade_stage=""
# On a failure, the stage the upgrade stopped at and what upgrade.md says of it.
upgrade_exit() {
  local rc=$?
  [ "$rc" -ne 0 ] && [ -n "$upgrade_stage" ] || return 0
  lab_log "upgrade stopped at: $upgrade_stage (exit $rc). upgrade.md's *When a lock wait runs out* (:146-164) and *If the upgrade cannot be completed* (:166-168) apply; never run the older bundle against migrated volumes"
}

# The last line of an evidence file: a fingerprint's sha256: line.
last_line() { tail -n 1 "$LAB_EVIDENCE/$1.txt" 2> /dev/null | tr -d '\r'; }

do_upgrade() {
  lab_require_cmd tar sed gpg iptables
  local bundle="$work/src/deploy/docker" older=$bundle_dir newer=$newer_dir name tag id img
  lab_project_dir "$older"
  lab_ports_match CG_HTTPS_PORT "$https_port" 443 CG_HTTP_PORT "$http_port" 80 \
    CG_ENROLL_PORT "$enroll_port" 8444 CG_HEARTBEAT_PORT "$heartbeat_port" 8443
  if [ "$LAB_DRY_RUN" -eq 0 ]; then
    { [ -f "$work/build.txt" ] && [ -f "$bundle/docker-compose.yml" ]; } || lab_die 2 "refused: $work is not a build's folder (lab-server-install.sh build)"
    [ ! -e "$newer" ] || lab_die 2 "refused: $newer exists; the newer bundle's directory is a new one"
    grep -F -q 'No release brings such a step yet.' "$work/src/docs/operations/upgrade.md" 2> /dev/null ||
      lab_die 2 "refused: the newer build's upgrade.md lists steps a release adds (*Steps a release adds*): they are not this script's"
    for name in ingest api dashboard proxy; do
      tag="ghcr.io/almanindahouse/cyberguard-$name:unreleased"
      id=$(docker image inspect --format '{{.Id}}' "$tag" 2> /dev/null || true)
      grep -F -x -q "image: $tag $id" "$work/build.txt" || lab_die 2 "refused: $tag is not the image $work/build.txt records; run build again"
    done
  fi
  lab_admit_check "$https_port" "$http_port" "$enroll_port" "$heartbeat_port"
  lab_read build-record cat "$work/build.txt"
  lab_read compose-ps-before lab_compose ps -a
  trap upgrade_exit EXIT

  # The fingerprints before (upgrade.md:137-142): the upgrade keeps the database that holds them.
  upgrade_stage="the fingerprints read before, nothing changed"
  lab_log "cd $older"
  [ "$LAB_DRY_RUN" -eq 1 ] || cd "$older"
  lab_run_tee ca-before docker compose exec -T ingest node dist/cli/export-ca.js
  lab_run_tee forensic-before docker compose exec -T api node dist/cli/forensic-key.js

  # Unpack the newer bundle (upgrade.md:23-31) and carry the installation's files (:33-57).
  upgrade_stage="the newer directory written, the older stack still running"
  local tls_mode smtp_ca backup_dir
  tls_mode=$(lab_env_value CG_TLS_MODE)
  smtp_ca=$(lab_env_value CG_SMTP_CA_FILE)
  backup_dir=$(lab_env_value CG_BACKUP_DIR)
  backup_dir=${backup_dir:-backups}
  lab_run mkdir -m 0755 "$newer"
  lab_run copy_bundle "$bundle" "$newer"
  lab_run chmod -R go-w "$newer"
  lab_run cp -p "$older/.env" "$newer/.env"
  if [ "$tls_mode" = provided ] || [ "$LAB_DRY_RUN" -eq 1 ]; then
    lab_run cp -p "$older/tls/dashboard.crt" "$older/tls/dashboard.key" "$newer/tls/"
  fi
  if [ -n "$smtp_ca" ]; then
    [[ $smtp_ca =~ ^[A-Za-z0-9._-]+$ ]] && [[ $smtp_ca != *..* ]] || lab_die 2 "refused: CG_SMTP_CA_FILE is not a file name in relay/: carry it by hand"
    lab_run cp -p "$older/relay/$smtp_ca" "$newer/relay/"
  fi
  if [ -e "$older/docker-compose.override.yml" ]; then
    lab_run cp -p "$older/docker-compose.override.yml" "$newer/"
  fi
  case "$backup_dir" in
    /*) lab_log "CG_BACKUP_DIR is absolute ($backup_dir): it stays where it is" ;;
    *)
      [[ $backup_dir =~ ^[A-Za-z0-9._/-]+$ ]] && [[ $backup_dir != *..* ]] || lab_die 2 "refused: CG_BACKUP_DIR ($backup_dir) is not a path inside the bundle's directory: carry it by hand"
      [ "$LAB_DRY_RUN" -eq 1 ] || [ ! -e "$newer/$backup_dir" ] || lab_die 2 "refused: the newer bundle holds $backup_dir already"
      if [ -e "$older/$backup_dir" ] || [ "$LAB_DRY_RUN" -eq 1 ]; then
        lab_run mkdir -p "$(dirname "$newer/$backup_dir")"
        lab_run cp -pR "$older/$backup_dir" "$newer/$backup_dir"
      fi
      ;;
  esac

  # Run setup.sh in the newer directory (upgrade.md:59-73).
  lab_log "cd $newer"
  [ "$LAB_DRY_RUN" -eq 1 ] || cd "$newer"
  CG_PROJECT_DIR=$newer
  lab_run_tee setup-newer ./setup.sh

  # The newer images (upgrade.md:75-81): on S already, from build; a pull would fetch the
  # :unreleased tags, which no registry holds.
  lab_read newer-images docker compose config --images
  if [ "$LAB_DRY_RUN" -eq 0 ]; then
    for img in $(docker compose config --images); do
      docker image inspect "$img" > /dev/null 2>&1 || lab_die 2 "refused: $img is not on S (lab-server-install.sh build pulls and builds them)"
    done
  fi

  # Stop the writers and take the pre-upgrade backup (upgrade.md:83-105).
  upgrade_stage="the writers stopped, the older release's data untouched"
  lab_run_tee stop-writers docker compose stop dashboard api ingest
  lab_run_tee backup ./backup.sh
  lab_read backup-files ls -l "$backup_dir"

  # Run the migrations with the writers stopped (upgrade.md:107-120).
  upgrade_stage="the migrations, the writers stopped"
  lab_run_tee stores-up docker compose up -d --wait postgres clickhouse redis
  lab_run_tee ingest-migrate docker compose up --no-deps --force-recreate --exit-code-from ingest-migrate ingest-migrate
  lab_run_tee api-migrate docker compose up --no-deps --force-recreate --exit-code-from api-migrate api-migrate

  # Start and check the newer release (upgrade.md:122-142).
  upgrade_stage="the newer release starting, migrations done"
  lab_run_tee start-writers docker compose up -d --wait --no-deps ingest api
  lab_run_tee start-front docker compose up -d --wait --no-deps dashboard proxy
  lab_read compose-ps docker compose ps -a
  lab_run_tee ca-after docker compose exec -T ingest node dist/cli/export-ca.js
  lab_run_tee forensic-after docker compose exec -T api node dist/cli/forensic-key.js
  if [ "$LAB_DRY_RUN" -eq 0 ]; then
    [ "$(last_line ca-before)" = "$(last_line ca-after)" ] || lab_die 1 "the CA's fingerprint changed: $(last_line ca-before) before, $(last_line ca-after) after"
    [ "$(last_line forensic-before)" = "$(last_line forensic-after)" ] || lab_die 1 "the forensic key's fingerprint changed"
    lab_log "the CA's and the forensic key's fingerprints are the ones before the upgrade"
  fi
  upgrade_stage=""
  lab_log "state left: the newer release runs from $newer; $older is no longer used and keeps a copy of .env and the TLS key (upgrade.md:144)"
  lab_log "next: set s.bundleDir to $newer in the parameter file; check a dashboard sign-in and" \
    "E14's endpoint's new heartbeat, PE's in cg-lab, V-11's on H3 (lab-evaluate.sh)"
}

# --- anchor and token ------------------------------------------------------------------------
do_anchor() {
  lab_project_dir "$bundle_dir"
  lab_log "cd $bundle_dir"
  [ "$LAB_DRY_RUN" -eq 1 ] || cd "$bundle_dir"
  lab_try_tee export-ca docker compose exec -T ingest node dist/cli/export-ca.js
  [ "$LAB_RC" -eq 0 ] || lab_die 1 "export-ca.js exited $LAB_RC (ingest has no CA yet?)"
  lab_run_to "$bundle_dir/server-ca.pem" docker compose exec -T ingest node dist/cli/export-ca.js
  lab_read server-ca cat "$bundle_dir/server-ca.pem"
  lab_show anchor-fingerprint tail -n 1 "$bundle_dir/server-ca.pem"
}

do_token() {
  lab_project_dir "$bundle_dir"
  [ "$LAB_DRY_RUN" -eq 1 ] || [ -t 1 ] || lab_die 2 "refused: standard output is not a terminal; the token goes to the terminal alone"
  lab_log "cd $bundle_dir"
  lab_log "+ docker compose exec -T ingest node dist/cli/issue-token.js (the token on the terminal; its identifier line recorded)"
  [ "$LAB_DRY_RUN" -eq 0 ] || return 0
  cd "$bundle_dir"
  local rc
  docker compose exec -T ingest node dist/cli/issue-token.js 2> "$LAB_EVIDENCE/token-issue.txt" && rc=0 || rc=$?
  cat "$LAB_EVIDENCE/token-issue.txt" >&2
  printf 'for: %s\nissued_utc: %s\nexit: %s\n' "$for_endpoint" "$(lab_now)" "$rc" >> "$LAB_EVIDENCE/token-issue.txt"
  lab_log "issue-token.js exited $rc; token for $for_endpoint"
  [ "$rc" -eq 0 ] || lab_die 1 "issue-token.js exited $rc"
}

case "$action" in
  build) do_build ;;
  install) do_install ;;
  upgrade) do_upgrade ;;
  anchor) do_anchor ;;
  token) do_token ;;
esac
lab_log "done: $action"
