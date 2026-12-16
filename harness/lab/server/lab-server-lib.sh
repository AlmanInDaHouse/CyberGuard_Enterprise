#!/usr/bin/env bash
# The server's part of the lab's bash library (docs/product/validation-plan.md, *The evidence*
# :270-296): S's scripts source ../h3/lab-lib.sh, then this. Not run on its own.
#
# The guard and the parameter file are lab-lib.sh's (P1.5, P1.6 :652-669): S's scripts call
# `lab_guard S <parameter file>` right after reading their arguments, before any action, a dry
# run's included, and take the machine's values with lab_param from H3's parameter file, whose
# `s` object holds S's (../README.md, *The parameter files*). A refusal exits with code 2, the
# guard's and a precondition's alike.
#
# Every docker compose runs in the bundle's directory, as root, which reads its .env there
# (docs/operations/install.md:5). The stores are read in read-only sessions, and no password
# reaches a process's arguments on S:
# - ClickHouse as the bundle's administrator cg_admin, which reads every row, with readonly = 1;
#   its name and password are the clickhouse container's environment (CLICKHOUSE_USER,
#   CLICKHOUSE_PASSWORD), which clickhouse-client reads, as services/ingest/bench/measure/
#   lab-export.sh and the bundle's initialisation (deploy/docker/clickhouse/initdb/10-users.sh)
#   do. The api's user cg_api would not serve: its row policy admits process rows alone.
# - Postgres as the superuser over the container's local socket, which the image's
#   initialisation trusts, as the bundle's own restore.sh (deploy/docker/restore.sh:79) and
#   tests (deploy/docker/test/stack.test.mjs:63) do: no password at all. The session is
#   read-only (default_transaction_read_only = on), and the queries name only columns that hold
#   no key, certificate or token hash.

CG_PROJECT_DIR=""
LAB_FAILED_READS=()

# CG_AGENT_SERVER_NAMES' form: 1 to 20 DNS names or IPv4 addresses, comma-separated (a list of
# the parameter file reads as its items joined by commas).
lab_is_server_names() {
  local names n
  [[ $1 =~ ^[A-Za-z0-9.,-]+$ ]] || return 1
  IFS=, read -ra names <<< "$1"
  [ "${#names[@]}" -ge 1 ] && [ "${#names[@]}" -le 20 ] || return 1
  for n in "${names[@]}"; do lab_is_dns_name "$n" || lab_is_ipv4 "$n" || return 1; done
}

# Checks the bundle's directory: it holds the bundle's compose and, unless a dry run, its .env.
lab_project_dir() {
  CG_PROJECT_DIR=$1
  [ "$LAB_DRY_RUN" -eq 1 ] && return 0
  [ -f "$CG_PROJECT_DIR/docker-compose.yml" ] || lab_die 2 "refused: $CG_PROJECT_DIR holds no docker-compose.yml"
  [ -f "$CG_PROJECT_DIR/.env" ] || lab_die 2 "refused: $CG_PROJECT_DIR holds no .env (install.md's setup.sh)"
}

lab_compose() { (cd "$CG_PROJECT_DIR" && docker compose "$@"); }

# ClickHouse, read-only, in the database cyberguard; the query and its --param_<name>=<value>
# are the arguments.
lab_ch() {
  (cd "$CG_PROJECT_DIR" && docker compose exec -T clickhouse clickhouse-client --database cyberguard --readonly 1 "$@")
}

# Postgres, read-only, the SQL on standard input, psql's variables as -v <name>=<value>; CSV out.
lab_pg() {
  (cd "$CG_PROJECT_DIR" && docker compose exec -T -e 'PGOPTIONS=-c default_transaction_read_only=on' postgres \
    psql -X -q -U postgres -d cyberguard -v ON_ERROR_STOP=1 --csv "$@")
}

# An ISO 8601 UTC time as ClickHouse's DateTime64(3, 'UTC') parameter reads it.
lab_ch_time() {
  local t=${1%Z}
  printf '%s' "${t/T/ }"
}

# The last value .env gives a variable, as setup.sh reads it.
lab_env_value() {
  sed -n "s/^$1=//p" "$CG_PROJECT_DIR/.env" 2> /dev/null | sed -n '$p' | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/"
}

# lab_ports_match <VAR> <the parameter file's port> <the compose's default> ...: refuses (2)
# when the installation's .env publishes another port than the parameter file gives, so that a
# rule on S's ports never names ports the stack does not publish.
lab_ports_match() {
  local var want def have
  if [ ! -r "$CG_PROJECT_DIR/.env" ]; then
    lab_log "dry run: $CG_PROJECT_DIR/.env cannot be read; its ports are not compared"
    return 0
  fi
  while [ $# -ge 3 ]; do
    var=$1 want=$2 def=$3
    shift 3
    have=$(lab_env_value "$var")
    have=${have:-$def}
    [ "$have" = "$want" ] || lab_die 2 "refused: .env publishes $var=$have, and the parameter file gives $want"
  done
}

# Whether DOCKER-USER sends S's published ports to ../h3/lab-network.sh's CG-LAB-ADMIT, whose
# last rule drops what it did not admit (validation-plan.md:152): a jump that takes every
# connection Docker's DNAT made, or one for each port given. Refuses (2) otherwise: a `docker
# compose up` would publish them to every network H3 is on.
lab_admit_check() {
  local p rules admit missing=""
  rules=$(iptables -w -S DOCKER-USER 2> /dev/null | grep -E -- '-j CG-LAB-ADMIT$' || true)
  admit=$(iptables -w -S CG-LAB-ADMIT 2> /dev/null || true)
  if ! printf '%s\n' "$rules" | grep -q -E -- '--ctstate DNAT( |$)'; then
    for p in "$@"; do
      printf '%s\n' "$rules" | grep -q -E -- "--ctorigdstport $p( |\$)" || missing+=" port $p;"
    done
  fi
  [ "$(printf '%s\n' "$admit" | grep -E -- '^-A CG-LAB-ADMIT ' | tail -n 1)" = '-A CG-LAB-ADMIT -j DROP' ] ||
    missing+=" CG-LAB-ADMIT's last rule, a DROP;"
  if [ -n "$missing" ]; then
    if [ "$LAB_DRY_RUN" -eq 1 ]; then
      lab_log "dry run: DOCKER-USER does not admit S's ports by CG-LAB-ADMIT:${missing%;}"
      return 0
    fi
    lab_die 2 "refused: DOCKER-USER does not admit S's ports by CG-LAB-ADMIT:${missing%;}. Run ../h3/lab-network.sh apply --phase hotspot, then this again"
  fi
  lab_log "DOCKER-USER sends S's ports ($*) to CG-LAB-ADMIT, whose last rule drops"
}

# lab_read, lab_show and lab_dump, with a failed read named by lab_reads_end.
lab_rd() {
  lab_read "$@"
  [ "$LAB_RC" -eq 0 ] || LAB_FAILED_READS+=("$1")
}
lab_sh() {
  lab_show "$@"
  [ "$LAB_RC" -eq 0 ] || LAB_FAILED_READS+=("$1")
}
lab_dp() {
  LAB_RC=0
  lab_dump "$@"
  [ "$LAB_RC" -eq 0 ] || LAB_FAILED_READS+=("$1")
}

# The end of a reading script: exit 1 when a read failed, so that a missing reading is never
# taken for an empty one. A dry run names them and ends with 0.
lab_reads_end() {
  if [ "${#LAB_FAILED_READS[@]}" -eq 0 ]; then
    lab_log "done: every read exited 0"
    return 0
  fi
  if [ "$LAB_DRY_RUN" -eq 1 ]; then
    lab_log "dry run: reads that failed: ${LAB_FAILED_READS[*]}"
    return 0
  fi
  lab_die 1 "reads that failed, each with its exit code in run.log: ${LAB_FAILED_READS[*]}"
}
