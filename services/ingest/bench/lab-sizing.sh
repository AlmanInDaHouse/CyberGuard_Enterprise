#!/usr/bin/env bash
# E1's sizing on the lab's server, S (docs/product/validation-plan.md, E1 and *What Claude Code
# prepares*, P1): roadmap step 6's release sizing on SPEC-023's Linux baseline, the harness of
# bench/README.md (detect-sizing.ts) at N = 500, at T and 2T, with Session 110's r, before the
# bundle is installed. As an account in the docker group, on the empty host:
#
#   lab-sizing.sh --sha <full commit SHA> --node-version <22.x.y> --evidence <dir> [--no-run]
#
# It takes the commit's source from GitHub's public archive and Node.js from nodejs.org, each
# checked (the archive's SHA-256 recorded, Node.js's against nodejs.org's SHASUMS256.txt), into
# a folder of its own under $HOME, with every cache of Node.js, corepack and pnpm in it. pnpm is
# the version the repository pins, installing what its lockfile holds and running the build
# scripts it allows, as CI does; the harness's backends are the suite's images, from Docker Hub.
# It records the host, runs the harness, samples Docker's disk, and then removes what it brought,
# listing each: its folder, and the containers, volumes, networks and images that were not on S
# before it. It refuses to start while a Compose project or a container of the harness runs on S.
# --no-run records the host and checks the guards, and downloads and runs nothing.
#
# Exit codes: 0 done, 1 failed (the harness's own failure among them), 2 usage, 3 refused.
set -euo pipefail

usage() {
  echo "usage: lab-sizing.sh --sha <full commit SHA> --node-version <22.x.y> --evidence <dir> [--no-run]" >&2
  exit 2
}

sha=""
node_version=""
evidence=""
no_run=0
while [ $# -gt 0 ]; do
  case "$1" in
    --sha) sha="${2-}"; shift 2 || usage ;;
    --node-version) node_version="${2-}"; shift 2 || usage ;;
    --evidence) evidence="${2-}"; shift 2 || usage ;;
    --no-run) no_run=1; shift ;;
    *) usage ;;
  esac
done
[ -n "$evidence" ] || usage
if [ "$no_run" -eq 0 ]; then
  case "$sha" in
    *[!0-9a-f]* | "") echo "lab-sizing.sh: --sha is a full commit SHA, 40 hex digits" >&2; exit 2 ;;
  esac
  [ "${#sha}" -eq 40 ] || { echo "lab-sizing.sh: --sha is a full commit SHA, 40 hex digits" >&2; exit 2; }
  case "$node_version" in
    22.*.*) ;;
    *) echo "lab-sizing.sh: --node-version is a Node.js 22 release, such as 22.22.0" >&2; exit 2 ;;
  esac
fi

# The harness's parameters (the plan's E1): N = 500, T and 2T, Session 110's r, f = 0.1 %.
SIZING_ARGS=(--n 500 --steps 1,2 --launch 0.535 --terminate 0.535 --network 0.10 --logon 0 --f 0.001)

mkdir -p "$evidence"
if [ -n "$(ls -A "$evidence")" ]; then
  echo "lab-sizing.sh: $evidence is in use; give a new folder" >&2
  exit 2
fi
log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" | tee -a "$evidence/lab-sizing.log"; }
have() { command -v "$1" > /dev/null 2>&1; }

# The host, read before the guards, so that a refusal keeps it as evidence too. A command that
# fails here is recorded, not fatal: the guards below decide.
set +e
{
  echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "kernel: $(uname -srm)"
  if have lscpu; then lscpu | grep -E '^(Model name|CPU\(s\)|Thread|Core|Socket)'; else echo "lscpu: absent"; fi
  echo "nproc: $(nproc 2> /dev/null || echo absent)"
  if have free; then free -b; else echo "free: absent"; fi
  df -B1 /
  df -B1 /var/lib/docker 2> /dev/null || echo "/var/lib/docker: absent"
  docker version --format 'Docker Engine {{.Server.Version}}, API {{.Server.APIVersion}}'
  docker compose version
  echo "containers: $(docker ps -aq 2> /dev/null | wc -l), volumes: $(docker volume ls -q 2> /dev/null | wc -l), images: $(docker image ls -q 2> /dev/null | sort -u | wc -l)"
  if have timedatectl; then timedatectl show-timesync --all 2> /dev/null || timedatectl; else echo "timedatectl: absent"; fi
  if have chronyc; then chronyc tracking; fi
} > "$evidence/host.txt" 2>&1
set -e
log "host recorded: $evidence/host.txt"

# The guards: nothing of the bundle or of an earlier harness runs on S.
refuse() {
  log "refused: $*"
  exit 3
}
have docker || refuse "no docker"
docker info > /dev/null 2>&1 || refuse "the Docker daemon cannot be reached by this account"
[ -z "$(docker compose ls -q 2> /dev/null)" ] || refuse "a Compose project runs on S: $(docker compose ls -q | tr '\n' ' ')"
[ -z "$(docker ps -q --filter label=org.testcontainers=true)" ] || refuse "a container of the harness runs on S"

# What is on S before the run, by id: the cleanup removes only what is not in these lists.
snapshot() {
  docker ps -aq --no-trunc | sort -u > "$evidence/containers-$1.txt"
  docker volume ls -q | sort -u > "$evidence/volumes-$1.txt"
  docker network ls -q --no-trunc | sort -u > "$evidence/networks-$1.txt"
  docker image ls -q --no-trunc | sort -u > "$evidence/images-$1.txt"
}
snapshot before
if [ "$no_run" -eq 1 ]; then
  log "--no-run: the guards passed and the host is recorded; nothing downloaded or run"
  exit 0
fi

work="$HOME/cg-sizing-${sha:0:12}"
[ ! -e "$work" ] || refuse "$work exists: an earlier run's folder"
mkdir -p "$work"
log "work folder: $work"

cleanup() {
  local code=$?
  # Every step of the cleanup runs, whatever the one before it did.
  set +e
  log "cleanup"
  [ -z "${df_pid-}" ] || kill "$df_pid" 2> /dev/null
  snapshot after
  {
    for kind in containers volumes networks images; do
      echo "$kind removed:"
      comm -13 "$evidence/$kind-before.txt" "$evidence/$kind-after.txt" > "$evidence/$kind-new.txt"
      case "$kind" in
        containers) xargs -r docker rm -f < "$evidence/$kind-new.txt" ;;
        volumes) xargs -r docker volume rm < "$evidence/$kind-new.txt" ;;
        networks) xargs -r docker network rm < "$evidence/$kind-new.txt" ;;
        images) xargs -r docker image rm < "$evidence/$kind-new.txt" ;;
      esac
    done
    echo "work folder removed: $work"
    rm -rf "$work"
  } >> "$evidence/cleanup.txt" 2>&1
  log "exit $code"
}
trap cleanup EXIT

# Node.js, checked against nodejs.org's list.
node_tar="node-v${node_version}-linux-x64.tar.xz"
curl -fsSL -o "$work/$node_tar" "https://nodejs.org/dist/v${node_version}/${node_tar}"
curl -fsSL -o "$work/SHASUMS256.txt" "https://nodejs.org/dist/v${node_version}/SHASUMS256.txt"
(cd "$work" && grep " ${node_tar}\$" SHASUMS256.txt | sha256sum -c -) | tee -a "$evidence/lab-sizing.log"
mkdir -p "$work/node"
tar -xJf "$work/$node_tar" -C "$work/node" --strip-components=1
export PATH="$work/node/bin:$PATH"
# Every cache of Node.js, corepack and pnpm in the work folder, which the cleanup removes.
export COREPACK_HOME="$work/corepack"
export XDG_CACHE_HOME="$work/cache" XDG_DATA_HOME="$work/data" XDG_STATE_HOME="$work/state"
export XDG_CONFIG_HOME="$work/config" npm_config_cache="$work/npm-cache"
export npm_config_store_dir="$work/pnpm-store"
log "node $(node --version) at $(command -v node)"

# The commit's source, from GitHub's public archive.
curl -fsSL -o "$work/src.tar.gz" "https://github.com/AlmanInDaHouse/CyberGuard_Enterprise/archive/${sha}.tar.gz"
log "source archive sha256 $(sha256sum "$work/src.tar.gz" | cut -d ' ' -f 1) for ${sha}"
mkdir -p "$work/src"
tar -xzf "$work/src.tar.gz" -C "$work/src" --strip-components=1
cd "$work/src"
corepack enable --install-directory "$work/node/bin"
pnpm install --frozen-lockfile --filter ./services/ingest... >> "$evidence/pnpm-install.log" 2>&1
log "pnpm $(pnpm --version): installed"

# Docker's disk, every 30 s, for #188.
(while true; do
  printf '%s ' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  df -B1 --output=used,avail /var/lib/docker 2> /dev/null | tail -1 || df -B1 / | tail -1
  sleep 30
done) >> "$evidence/docker-disk.log" &
df_pid=$!

cd "$work/src/services/ingest"
log "the harness: ${SIZING_ARGS[*]}"
set +e
node --import tsx bench/detect-sizing.ts "${SIZING_ARGS[@]}" --out "$evidence/sizing.jsonl" > "$evidence/sizing.log" 2>&1
code=$?
set -e
log "the harness exited $code"
grep -c '"sizing_step"' "$evidence/sizing.jsonl" 2> /dev/null | sed 's/^/sizing_step lines: /' | tee -a "$evidence/lab-sizing.log" || true
[ "$code" -eq 0 ] || exit 1
