#!/bin/bash
# The api's view of the command lines in the dev stack (SPEC-041 §Data contracts §1). Here the api
# signs in as the user that owns the table and reads its database, so the view is made beside
# `cges_events`, with no user of its own: in production it is the bundle's
# (deploy/docker/clickhouse/initdb/10-users.sh).
#
# The image runs it once, on an empty volume, before ingest creates the table: the view writes its
# columns' types, the table's. On a volume that exists, infra/dev/README.md has the command.
# A subshell: the image may source this file, and nothing here may leak into its shell.
(
  set -eu
  # The name and the password come from the environment (CLICKHOUSE_USER, CLICKHOUSE_PASSWORD).
  clickhouse-client --host 127.0.0.1 --database "${CLICKHOUSE_DB:?}" --multiquery <<'SQL'
CREATE VIEW IF NOT EXISTS process_command_lines (
  org_id String, agent_id UUID, event_id UUID, time DateTime64(9, 'UTC'),
  process_command_line String, process_cmd_line_redacted Bool,
  process_cmd_line_possibly_truncated Bool, process_kernel_record_unavailable Bool
) AS SELECT
  org_id, agent_id, event_id, time, process_command_line, process_cmd_line_redacted,
  process_cmd_line_possibly_truncated, process_kernel_record_unavailable
FROM cges_events WHERE class_uid = 1007 AND activity_id = 1;
SQL
)
