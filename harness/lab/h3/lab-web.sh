#!/usr/bin/env bash
# The lab's web server for the setup's download, on H3 (docs/product/validation-plan.md, *The
# build under test* :256-258, P1.4 :643-645): each endpoint downloads the setup in its browser
# from H3, reached by a dotted name, which Windows places in the Internet zone, so that the file
# carries the Mark of the Web as a client's download does (E2, E3, E4 :386).
#
#   sudo bash lab-web.sh start|stop|status --params <H3's parameter file> [--experiment prep]
#     [--dry-run]
#
# From the parameter file (../README.md): evidenceRoot; h3.web.root (the folder served, which
# holds the setup's files copied from the removable drive, regular files alone, each readable by
# all), h3.web.address (an address of H3's that the endpoints reach: its address on the lab's
# network), h3.web.port (from 1024, not one of S's published ports) and h3.web.name (the dotted
# name DC's zone gives that address, such as downloads.cglab.internal).
# start refuses while cg-lab-web runs, a folder with anything but such files or with none, an
# address that is not H3's, and a port that something listens on or that Docker publishes. It
# records each file's size, time and SHA-256, then runs python3's http.server as a transient
# systemd service, cg-lab-web, under a dynamic user (DynamicUser=yes: no root, a read-only view
# of the system), bound to that address and port, serving the folder, with its log in UTC; then
# it reads the folder's listing from H3 itself. stop records the service's log (each request,
# its client's address and time) and stops it. status records the service, its log and the
# files' SHA-256. It serves HTTP: python3 3.12, Ubuntu 24.04's, has no TLS in http.server. A
# browser may warn of an insecure download; E4 records what it shows. The Mark of the Web is the
# zone's, not the scheme's.
#
# Exit codes: 0 done, 1 failed, 2 refused (the usage, the mark, the parameter file, or the
# action's own precondition), with one line naming the reason.
set -euo pipefail
LAB_SCRIPT=lab-web
# shellcheck source=lab-lib.sh
. "$(dirname "$0")/lab-lib.sh"
LAB_ARGS=("$@")

action=${1-}
case "$action" in
  start | stop | status) shift; LAB_SCRIPT=lab-web-$action ;;
  -h | --help) lab_usage ;;
  *) lab_usage_error "the action is start, stop or status" ;;
esac
params=""
experiment=prep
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
lab_is_name "$experiment" || lab_usage_error "--experiment is a name such as prep or E4"

lab_is_web_port() { lab_is_port "$1" && [ "$1" -ge 1024 ]; }

lab_guard H3 "$params"
lab_param evidence_root evidenceRoot lab_is_lab_path "an absolute path with a cg-lab, cglab or cg-evidence folder"
lab_param root h3.web.root lab_is_lab_path "an absolute path with a cg-lab, cglab or cg-evidence folder"
lab_param address h3.web.address lab_is_ipv4 "an IPv4 address of H3's"
lab_param port h3.web.port lab_is_web_port "a port from 1024 to 65535"
lab_param web_name h3.web.name lab_is_dotted_name "a DNS name with a dot, such as downloads.cglab.internal"

lab_require_root
lab_require_cmd systemd-run systemctl journalctl python3 ss ip sha256sum
lab_evidence_init "$evidence_root" "$experiment" H3

readonly unit=cg-lab-web

files() {
  lab_read web-files env TZ=UTC find "$root" -mindepth 1 -printf '%y %m %s %TY-%Tm-%TdT%TH:%TM:%TSZ %f\n'
  lab_read web-files-sha256 find "$root" -mindepth 1 -maxdepth 1 -type f -exec sha256sum {} +
}

service_log() {
  lab_read "$1" journalctl -u "$unit" --no-pager --utc -o short-iso-precise
}

case "$action" in
  start)
    if [ "$LAB_DRY_RUN" -eq 0 ]; then
      ! systemctl is-active --quiet "$unit" || lab_die 2 "refused: $unit runs (lab-web.sh stop first)"
      [ -d "$root" ] && [ ! -L "$root" ] || lab_die 2 "refused: $root is not a folder"
      [ -n "$(find "$root" -maxdepth 0 -perm -0005)" ] || lab_die 2 "refused: $root is not readable by all (chmod 0755)"
      other=$(find "$root" -mindepth 1 ! -type f -printf '%P ')
      [ -z "$other" ] || lab_die 2 "refused: $root holds what is not a regular file: ${other:0:300}"
      [ -n "$(find "$root" -mindepth 1 -type f -print -quit)" ] || lab_die 2 "refused: $root holds no file to serve"
      unreadable=$(find "$root" -mindepth 1 -type f ! -perm -0004 -printf '%P ')
      [ -z "$unreadable" ] || lab_die 2 "refused: files not readable by all (chmod 0644): ${unreadable:0:300}"
      ip -4 -o addr show | awk '{ print $4 }' | cut -d/ -f1 | grep -Fx "$address" > /dev/null ||
        lab_die 2 "refused: $address is not an address of H3's"
      [ -z "$(ss -Hltn "sport = :$port" 2> /dev/null)" ] || lab_die 2 "refused: something listens on port $port"
      if iptables -w -t nat -S DOCKER 2> /dev/null | grep -E -- "--dport $port( |$)" > /dev/null; then
        lab_die 2 "refused: Docker publishes port $port"
      fi
    fi
    lab_read web-name-resolution getent hosts "$web_name"
    files
    if [ "$LAB_DRY_RUN" -eq 0 ]; then systemctl reset-failed "$unit" > /dev/null 2>&1 || true; fi
    lab_run systemd-run "--unit=$unit" "--description=cg-lab: the setup's download (validation-plan.md:256-258)" \
      --property=DynamicUser=yes --property=ProtectSystem=strict --property=ProtectHome=yes \
      --property=PrivateTmp=yes --property=PrivateDevices=yes --property=NoNewPrivileges=yes \
      --setenv=TZ=UTC \
      /usr/bin/python3 -I -m http.server --bind "$address" --directory "$root" "$port"
    if [ "$LAB_DRY_RUN" -eq 0 ]; then
      listening=0
      for _ in 1 2 3 4 5 6 7 8 9 10; do
        if [ -n "$(ss -Hltn "sport = :$port" 2> /dev/null)" ]; then
          listening=1
          break
        fi
        sleep 0.5
      done
      if [ "$listening" -eq 0 ]; then
        service_log web-log-failed-start
        lab_try systemctl stop "$unit"
        lab_die 1 "$unit does not listen on $address:$port within 5 s"
      fi
    fi
    lab_read web-listing curl -sS --max-time 5 -o /dev/null -w '%{http_code} %{size_download}\n' "http://$address:$port/"
    lab_read web-service systemctl status "$unit" --no-pager
    lab_log "serving $root at http://$web_name:$port/ ($address)"
    ;;

  stop)
    service_log web-log
    if [ "$LAB_DRY_RUN" -eq 1 ] || systemctl is-active --quiet "$unit"; then
      lab_run systemctl stop "$unit"
    else
      lab_log "$unit does not run"
    fi
    if [ "$LAB_DRY_RUN" -eq 0 ]; then systemctl reset-failed "$unit" > /dev/null 2>&1 || true; fi
    lab_read web-service-after systemctl status "$unit" --no-pager
    ;;

  status)
    lab_read web-service systemctl status "$unit" --no-pager
    service_log web-log
    files
    ;;
esac
lab_log "done: $action"
