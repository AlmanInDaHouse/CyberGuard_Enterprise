#!/usr/bin/env bash
# The server's part of the lab's bash library (docs/product/validation-plan.md, *The evidence*
# :253-274): S's scripts source ../h3/lab-lib.sh, then this. Not run on its own.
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

# Checks --project-dir: an absolute path holding the bundle's compose and, unless a dry run,
# its .env.
lab_project_dir() {
  CG_PROJECT_DIR=$1
  lab_is_path "$CG_PROJECT_DIR" || lab_usage_error "--project-dir is the bundle's directory, an absolute path"
  [ "$LAB_DRY_RUN" -eq 1 ] && return 0
  [ -f "$CG_PROJECT_DIR/docker-compose.yml" ] || lab_die 3 "refused: $CG_PROJECT_DIR holds no docker-compose.yml"
  [ -f "$CG_PROJECT_DIR/.env" ] || lab_die 3 "refused: $CG_PROJECT_DIR holds no .env (install.md's setup.sh)"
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
