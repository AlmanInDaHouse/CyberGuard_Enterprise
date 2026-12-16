#!/bin/bash
# ClickHouse's users (SPEC-023 §Operational §4), run once by the image's initialisation, on
# an empty data directory, as the image's user, the administrator cg_admin (CLICKHOUSE_USER).
# The passwords come from the environment, each stored as its SHA-256. The tables do not
# exist yet: the ingest-migrate one-shot creates them, and the grants and the row policies
# name them in advance.
#
#   cg_ingest  SELECT and INSERT on the database cyberguard; reads every row, as the
#              administrator does.
#   cg_api     readonly = 2, SELECT on cyberguard.cges_events alone, rows of classes 1007,
#              4001 and 3002 alone (the classes the drill, the export, the report and the
#              event explorer return: SPEC-010, SPEC-012, SPEC-013, SPEC-032 §Data contracts
#              §7), under the settings profile cg_api_limits: a query's time is 300 s unless
#              the query sends less, and no query sends more (ADR-0015 Amendment 2026-12-15,
#              item 2). An installed stack gets the policy and the profile by the upgrade
#              step SPEC-032 §Operational §7 names.
#
# A subshell: the image may source this file, and nothing here may leak into its shell.
(
  set -eu
  sha256() { printf '%s' "$1" | sha256sum | cut -d ' ' -f 1; }
  ingest_hash=$(sha256 "${CG_CH_INGEST_PASSWORD:?}")
  api_hash=$(sha256 "${CG_CH_API_PASSWORD:?}")
  # The administrator's name and password, from the environment (CLICKHOUSE_USER,
  # CLICKHOUSE_PASSWORD), which clickhouse-client reads: on no command line.
  clickhouse-client --host 127.0.0.1 --multiquery <<SQL
CREATE USER IF NOT EXISTS cg_ingest IDENTIFIED WITH sha256_hash BY '$ingest_hash' DEFAULT DATABASE cyberguard;
GRANT SELECT, INSERT ON cyberguard.* TO cg_ingest;
CREATE USER IF NOT EXISTS cg_api IDENTIFIED WITH sha256_hash BY '$api_hash' DEFAULT DATABASE cyberguard SETTINGS readonly = 2;
GRANT SELECT ON cyberguard.cges_events TO cg_api;
CREATE ROW POLICY IF NOT EXISTS cg_api_event_classes ON cyberguard.cges_events FOR SELECT USING class_uid IN (1007, 4001, 3002) TO cg_api;
CREATE SETTINGS PROFILE IF NOT EXISTS cg_api_limits SETTINGS max_execution_time = 300 MAX 300 TO cg_api;
CREATE ROW POLICY IF NOT EXISTS cg_every_row ON cyberguard.cges_events FOR SELECT USING 1 TO cg_ingest, cg_admin;
SQL
)
