#!/usr/bin/env bash
# E1, the server (docs/product/validation-plan.md, E1 :281-299, *The build under test* :231-251),
# on S. It wraps the documented commands of docs/operations/install.md and invents none.
#
#   sudo bash lab-server-install.sh build|install|anchor|token --lab-host <S's name>
#     [--evidence-root /var/lib/cg-evidence] [--experiment E1] [--dry-run]
#   build: --sha <full commit SHA> --version <dry-run version, e.g. 0.9.0> [--archive <tar.gz>]
#     [--work /srv/cg-lab/build-<sha's first 12>]
#   install: --work <build's folder> --dashboard-hostname <name> --agent-server-names <names>
#     --tls-cert <PEM, leaf then chain> --tls-key <PEM> [--install-dir /srv/cyberguard]
#     [--admin-email <a lab address>]
#   anchor: [--install-dir /srv/cyberguard]
#   token: --for <the endpoint's name> --experiment <E2, E3...> [--install-dir /srv/cyberguard]
#
# build, in the preparation on the home network (plan :132-134): the commit's source, from --archive
# (the development host's `git archive --format=tar.gz --prefix=cyberguard/ <sha>`) or else
# GitHub's public archive of the SHA, its SHA-256 recorded and its commit id checked against
# --sha where git is installed (git get-tar-commit-id); then the four images as deploy-ci's
# images job builds them (.github/workflows/deploy-ci.yml:104-114), with CG_VERSION the
# dry-run version and CG_REVISION the SHA, tagged as the bundle's compose names them,
# ghcr.io/almanindahouse/cyberguard-<name>:unreleased (plan :241-246); then the stores' images the
# compose pins by digest, pulled, so that the installation downloads nothing large (plan :152-153).
# It writes <work>/build.txt.
# install, E1's installation on the hotspot once the domain exists (plan :297-298): the bundle, the
# build's deploy/docker/ without test/, proxy/ and docker-compose.test.yml, as the release
# leaves them out (.github/scripts/release-bundle.mjs:23), into --install-dir, new; then
# install.md from *Unpack the bundle* to *Create the first admin* (install.md:108-293):
# setup.sh's first run, the three lines of .env (:139-143) with CG_TLS_MODE=provided and the
# certificate DC's CA issued (:145; plan :167-169), checked against its key and its name,
# `ip route` against CG_APP_SUBNET (:162-170), setup.sh's second run (:176-188), Docker's
# daemon.json merged and Docker restarted only when a setting differs (:197-217), `docker
# compose up -d --wait` (:223), and E1's record (plan :299): Docker's and Compose's versions and the
# forensic key's fingerprint (install.md:260-277). With --admin-email and a terminal, it runs
# create-user.js attached to the terminal, its output kept out of the evidence: it prints the
# TOTP provisioning URI, a secret. The clients' addresses (install.md:239-258) are checked from
# PE and a virtual machine, then read with lab-server-collect.sh.
# anchor: export-ca.js twice (install.md:299-306): the CA and its fingerprint recorded,
# server-ca.pem written in the bundle's directory.
# token: issue-token.js (install.md:310-316), the token on the terminal alone (refused when
# standard output is not a terminal), its identifier line recorded with --for and the time.
#
# Exit codes: 0 done, 1 failed, 2 usage, 3 refused.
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
  build | install | anchor | token) shift ;;
  -h | --help | "") lab_usage ;;
  *) lab_usage_error "the action is build, install, anchor or token" ;;
esac
LAB_SCRIPT=lab-server-$action
lab_host=""
sha=""
version=""
archive=""
work=""
install_dir=/srv/cyberguard
dash_host=""
agent_names=""
tls_cert=""
tls_key=""
admin_email=""
for_endpoint=""
evidence_root=/var/lib/cg-evidence
experiment=E1
while [ $# -gt 0 ]; do
  case "$1" in
    --lab-host) lab_host=${2-} ;;
    --sha) sha=${2-} ;;
    --version) version=${2-} ;;
    --archive) archive=${2-} ;;
    --work) work=${2-} ;;
    --install-dir) install_dir=${2-} ;;
    --dashboard-hostname) dash_host=${2-} ;;
    --agent-server-names) agent_names=${2-} ;;
    --tls-cert) tls_cert=${2-} ;;
    --tls-key) tls_key=${2-} ;;
    --admin-email) admin_email=${2-} ;;
    --for) for_endpoint=${2-} ;;
    --evidence-root) evidence_root=${2-} ;;
    --experiment) experiment=${2-} ;;
    --dry-run) LAB_DRY_RUN=1; shift; continue ;;
    *) lab_usage_error "unknown argument: $1" ;;
  esac
  [ $# -ge 2 ] || lab_usage_error "$1 needs a value"
  shift 2
done
lab_is_path "$evidence_root" || lab_usage_error "--evidence-root is an absolute path"
lab_is_name "$experiment" || lab_usage_error "--experiment is a name such as E1"
lab_is_path "$install_dir" || lab_usage_error "--install-dir is an absolute path"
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
    lab_is_dns_name "$dash_host" || lab_usage_error "--dashboard-hostname is a DNS name"
    IFS=, read -ra names <<< "$agent_names"
    [ "${#names[@]}" -ge 1 ] && [ "${#names[@]}" -le 20 ] || lab_usage_error "--agent-server-names holds 1 to 20 names"
    for n in "${names[@]}"; do
      lab_is_dns_name "$n" || lab_is_ipv4 "$n" || lab_usage_error "--agent-server-names: '$n' is not a DNS name or an IPv4 address"
    done
    lab_is_path "$tls_cert" || lab_usage_error "--tls-cert is an absolute path"
    lab_is_path "$tls_key" || lab_usage_error "--tls-key is an absolute path"
    [ -z "$admin_email" ] || [[ $admin_email =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] || lab_usage_error "--admin-email is an address"
    ;;
  token)
    lab_is_name "$for_endpoint" || lab_usage_error "--for is the endpoint's name"
    [ "$experiment" != E1 ] || lab_usage_error "--experiment names the experiment the token is for, such as E2"
    ;;
esac

lab_guard "$lab_host"
lab_require_root
lab_require_cmd docker
lab_evidence_init "$evidence_root" "$experiment" S

# --- build ---------------------------------------------------------------------------------
do_build() {
  lab_require_cmd tar gzip sha256sum
  [ -n "$archive" ] || lab_require_cmd curl
  [ "$LAB_DRY_RUN" -eq 1 ] || [ ! -e "$work" ] || lab_die 3 "refused: $work exists; give a new --work"
  [ -z "$archive" ] || [ "$LAB_DRY_RUN" -eq 1 ] || [ -f "$archive" ] || lab_die 3 "refused: $archive is not a file"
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
    if command -v git > /dev/null 2>&1; then
      commit=$(gzip -dc "$tgz" | git get-tar-commit-id || true)
      [ "$commit" = "$sha" ] || lab_die 1 "the archive's commit id is '$commit', not $sha"
    else
      commit="unchecked: git is not installed"
    fi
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
}

# --- install -------------------------------------------------------------------------------

# The bundle as the release packs it: deploy/docker/ without the repository's own parts.
copy_bundle() {
  tar -C "$work/src/deploy/docker" --exclude=./test --exclude=./proxy --exclude=./docker-compose.test.yml -cf - . |
    tar -C "$install_dir" -xf -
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

do_install() {
  lab_require_cmd openssl python3 ip systemctl sed tar cmp
  local bundle="$work/src/deploy/docker"
  if [ "$LAB_DRY_RUN" -eq 0 ]; then
    [ -f "$work/build.txt" ] && [ -f "$bundle/docker-compose.yml" ] || lab_die 3 "refused: $work is not a build's folder (lab-server-install.sh build)"
    [ ! -e "$install_dir" ] || lab_die 3 "refused: $install_dir exists; the installation is a new one"
    [ -f "$tls_cert" ] && [ -r "$tls_cert" ] || lab_die 3 "refused: $tls_cert is not a readable file"
    [ -f "$tls_key" ] && [ -r "$tls_key" ] || lab_die 3 "refused: $tls_key is not a readable file"
    [ -z "$(docker compose ls -q 2> /dev/null)" ] || lab_die 3 "refused: a Compose project runs on S: $(docker compose ls -q | tr '\n' ' ')"
    [ -z "$(docker ps -q --filter label=org.testcontainers=true)" ] || lab_die 3 "refused: a container of the sizing harness runs on S"
  fi
  lab_read build-record cat "$work/build.txt"

  # The certificate (install.md:145): its name and its key; what it is, recorded.
  if [ -r "$tls_cert" ]; then
    lab_read tls-certificate openssl x509 -in "$tls_cert" -noout -subject -issuer -startdate -enddate -ext subjectAltName -fingerprint -sha256
    lab_read tls-chain-count grep -c 'BEGIN CERTIFICATE' "$tls_cert"
    local san
    san=$(openssl x509 -in "$tls_cert" -noout -ext subjectAltName 2> /dev/null || true)
    tr ',' '\n' <<< "$san" | sed 's/^ *//' | grep -Fx "DNS:$dash_host" > /dev/null ||
      lab_die 3 "refused: $tls_cert's first certificate does not name DNS:$dash_host"
    if [ -r "$tls_key" ]; then
      cmp -s <(openssl x509 -in "$tls_cert" -noout -pubkey) <(openssl pkey -in "$tls_key" -pubout) ||
        lab_die 3 "refused: $tls_key is not the key of $tls_cert's first certificate"
      lab_log "the certificate names $dash_host and matches its key"
    fi
  fi

  # Unpack the bundle (install.md:108-117).
  lab_run mkdir -m 0755 "$install_dir"
  lab_run copy_bundle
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
  lab_run install -m 0644 "$tls_cert" tls/dashboard.crt
  lab_run install -m 0600 "$tls_key" tls/dashboard.key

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

  # The clients' addresses (install.md:197-217): daemon.json merged; Docker restarted if it changed.
  local dj=/etc/docker/daemon.json verdict
  lab_read daemon-json-before cat "$dj"
  if ! verdict=$(daemon_json "$dj" check); then
    [ "$LAB_DRY_RUN" -eq 1 ] || lab_die 1 "$dj cannot be read as JSON"
    verdict=unread
  fi
  lab_log "daemon.json: $verdict"
  if [ "$verdict" = changed ]; then
    [ ! -e "$dj" ] || lab_run cp -p "$dj" "$dj.cg-lab-$(date -u +%Y%m%dT%H%M%SZ)"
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
    lab_log "Docker restarted: run lab-network.sh apply again, then lab-network.sh status"
  fi

  # Start the stack (install.md:219-237).
  lab_try_tee compose-up docker compose up -d --wait
  if [ "$LAB_RC" -ne 0 ]; then
    lab_read compose-diagnostics docker compose logs --no-color --tail 60
    lab_die 1 "docker compose up exited $LAB_RC; the diagnostics are in the evidence"
  fi
  lab_read compose-ps docker compose ps -a

  # E1's record (plan :299): the versions (install.md:24-25) and the forensic key (:260-277).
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
  lab_log "next: lab-network.sh status (apply again if Docker restarted); check the clients' addresses from PE and a virtual machine (install.md:239-258); lab-server-collect.sh --what logs"
}

# --- anchor and token ------------------------------------------------------------------------
do_anchor() {
  lab_project_dir "$install_dir"
  lab_log "cd $install_dir"
  [ "$LAB_DRY_RUN" -eq 1 ] || cd "$install_dir"
  lab_try_tee export-ca docker compose exec -T ingest node dist/cli/export-ca.js
  [ "$LAB_RC" -eq 0 ] || lab_die 1 "export-ca.js exited $LAB_RC (ingest has no CA yet?)"
  lab_run_to "$install_dir/server-ca.pem" docker compose exec -T ingest node dist/cli/export-ca.js
  lab_read server-ca cat "$install_dir/server-ca.pem"
  lab_show anchor-fingerprint tail -n 1 "$install_dir/server-ca.pem"
}

do_token() {
  lab_project_dir "$install_dir"
  [ "$LAB_DRY_RUN" -eq 1 ] || [ -t 1 ] || lab_die 3 "refused: standard output is not a terminal; the token goes to the terminal alone"
  lab_log "cd $install_dir"
  lab_log "+ docker compose exec -T ingest node dist/cli/issue-token.js (the token on the terminal; its identifier line recorded)"
  [ "$LAB_DRY_RUN" -eq 0 ] || return 0
  cd "$install_dir"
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
  anchor) do_anchor ;;
  token) do_token ;;
esac
lab_log "done: $action"
