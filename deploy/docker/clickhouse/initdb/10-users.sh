#!/bin/bash
# ClickHouse's users (SPEC-023 §Operational §4), run once by the image's initialisation, on
# an empty data directory, as the image's user, the administrator cg_admin (CLICKHOUSE_USER).
# The passwords come from the environment, each stored as its SHA-256. The tables do not
# exist yet: the ingest-migrate one-shot creates them, and the grants, the row policies and
# the views name them in advance.
#
#   cg_ingest    SELECT and INSERT on the database cyberguard; reads every row, as the
#                administrator does.
#   cg_api       readonly = 2, SELECT on two views alone, cyberguard_api.cges_events and the one
#                at the end of this file; no right on cyberguard. Its profile, cg_api_limits: a
#                query's time is 300 s unless the query sends less, and one that sends more
#                is refused (ADR-0015 Amendment 2026-12-15, item 2). ClickHouse 24.8 does not
#                refuse one that resets the setting (debt #210).
#   cg_api_view  the view's user, whose rights a query through the view reads with; nobody
#                signs in as it (HOST NONE, and a hash no password is known for). SELECT on the
#                columns of cyberguard.cges_events the api's queries read, named one by one: not a
#                process's command line or user, nor the markers beside them, nor an event's
#                platform. Rows of classes 1007, 4001 and 3002 alone, the classes the api returns
#                (SPEC-010, SPEC-012, SPEC-013, SPEC-032 §Data contracts §7). Its settings profile,
#                cg_api_view_limits, fixes the two settings whose text ClickHouse adds to a query
#                as a condition without checking its columns against the grant, which would tell
#                what a column holds.
#
# Why a view (SPEC-021 §Data contracts §7, as its Amendment 2026-12-25 amends it): ClickHouse
# 24.8 checks no profile on the settings written in a subquery, but it passes a query's settings
# into a view of another user under that user's profile, wherever the query wrote them. The view
# writes its columns' types, the table's, so that it can be created before the table.
#
# A column the api starts to read joins the grant and the view here and, for an installed stack,
# in a step of docs/operations/upgrade.md, as each change to this file does.
# A subshell: the image may source this file, and nothing here may leak into its shell.
(
  set -eu
  sha256() { printf '%s' "$1" | sha256sum | cut -d ' ' -f 1; }
  ingest_hash=$(sha256 "${CG_CH_INGEST_PASSWORD:?}")
  api_hash=$(sha256 "${CG_CH_API_PASSWORD:?}")
  ai_hash=$(sha256 "${CG_CH_AI_PASSWORD:?}")
  # The administrator's name and password, from the environment (CLICKHOUSE_USER,
  # CLICKHOUSE_PASSWORD), which clickhouse-client reads: on no command line.
  clickhouse-client --host 127.0.0.1 --multiquery <<SQL
CREATE USER IF NOT EXISTS cg_ingest IDENTIFIED WITH sha256_hash BY '$ingest_hash' DEFAULT DATABASE cyberguard;
GRANT SELECT, INSERT ON cyberguard.* TO cg_ingest;
CREATE DATABASE IF NOT EXISTS cyberguard_api;
CREATE USER IF NOT EXISTS cg_api_view IDENTIFIED WITH sha256_hash BY '0000000000000000000000000000000000000000000000000000000000000000' HOST NONE;
CREATE SETTINGS PROFILE IF NOT EXISTS cg_api_view_limits SETTINGS additional_table_filters CONST, parallel_replicas_custom_key CONST TO cg_api_view;
CREATE ROW POLICY IF NOT EXISTS cg_api_event_classes ON cyberguard.cges_events FOR SELECT USING class_uid IN (1007, 4001, 3002) TO cg_api_view;
GRANT SELECT(
  org_id, agent_id, event_id, class_uid, activity_id, time, arrived_at,
  process_pid, process_uid, process_name, image_file_name, process_parent_pid,
  process_exit_code, process_kernel_created_time,
  src_ip, src_port, dst_ip, dst_port, net_protocol, net_direction,
  user_uid, user_name, user_domain, logon_type_id, status_id, status_code, status_detail,
  auth_protocol, auth_protocol_id, src_hostname, elevated_token,
  logon_service, logon_outcome, logon_target_user
) ON cyberguard.cges_events TO cg_api_view;
CREATE VIEW IF NOT EXISTS cyberguard_api.cges_events (
  org_id String, agent_id UUID, event_id UUID, class_uid UInt32, activity_id UInt8,
  time DateTime64(9, 'UTC'), arrived_at DateTime64(3, 'UTC'),
  process_pid UInt32, process_uid String, process_name String, image_file_name String,
  process_parent_pid Nullable(UInt32), process_exit_code Nullable(Int32),
  process_kernel_created_time Nullable(DateTime64(9, 'UTC')),
  src_ip String, src_port UInt16, dst_ip String, dst_port UInt16,
  net_protocol String, net_direction String,
  user_uid String, user_name String, user_domain String, logon_type_id UInt8,
  status_id UInt8, status_code String, status_detail String,
  auth_protocol String, auth_protocol_id UInt8, src_hostname String, elevated_token Nullable(Bool),
  logon_service String, logon_outcome String, logon_target_user String
) DEFINER = cg_api_view SQL SECURITY DEFINER AS SELECT
  org_id, agent_id, event_id, class_uid, activity_id, time, arrived_at,
  process_pid, process_uid, process_name, image_file_name, process_parent_pid,
  process_exit_code, process_kernel_created_time,
  src_ip, src_port, dst_ip, dst_port, net_protocol, net_direction,
  user_uid, user_name, user_domain, logon_type_id, status_id, status_code, status_detail,
  auth_protocol, auth_protocol_id, src_hostname, elevated_token,
  logon_service, logon_outcome, logon_target_user
FROM cyberguard.cges_events;
CREATE USER IF NOT EXISTS cg_api IDENTIFIED WITH sha256_hash BY '$api_hash' DEFAULT DATABASE cyberguard_api SETTINGS readonly = 2;
CREATE SETTINGS PROFILE IF NOT EXISTS cg_api_limits SETTINGS max_execution_time = 300 MAX 300 TO cg_api;
GRANT SELECT ON cyberguard_api.cges_events TO cg_api;
CREATE ROW POLICY IF NOT EXISTS cg_every_row ON cyberguard.cges_events FOR SELECT USING 1 TO cg_ingest, cg_admin;
SQL
  # The accounts of the AI's reader (SPEC-039 §Data contracts §3; ADR-0015 Amendment 2026-12-26,
  # ADR-0024), made as the api's are and for the same reasons:
  #
  #   cg_ai        readonly = 2, SELECT on the view cyberguard_ai.cges_events alone. Its settings
  #                profile, cg_ai_limits: a query's time is 60 s, as the default and the maximum.
  #   cg_ai_view   the view's user, as whom nobody signs in. SELECT on the columns the triage
  #                reads: unlike the api's, a process's command line and user, and the markers
  #                beside them; and the platform of the event's agent, by which the reader leaves
  #                Linux out (SPEC-042 §Data contracts §6). Rows of classes 1007, 4001 and 3002
  #                alone. Its settings profile, cg_ai_view_limits, fixes the two settings
  #                cg_api_view_limits fixes.
  clickhouse-client --host 127.0.0.1 --multiquery <<SQL
CREATE DATABASE IF NOT EXISTS cyberguard_ai;
CREATE USER IF NOT EXISTS cg_ai_view IDENTIFIED WITH sha256_hash BY '0000000000000000000000000000000000000000000000000000000000000000' HOST NONE;
CREATE SETTINGS PROFILE IF NOT EXISTS cg_ai_view_limits SETTINGS additional_table_filters CONST, parallel_replicas_custom_key CONST TO cg_ai_view;
CREATE ROW POLICY IF NOT EXISTS cg_ai_event_classes ON cyberguard.cges_events FOR SELECT USING class_uid IN (1007, 4001, 3002) TO cg_ai_view;
GRANT SELECT(
  org_id, agent_id, event_id, class_uid, activity_id, time, arrived_at,
  process_pid, process_uid, process_name, image_file_name, process_parent_pid,
  process_command_line, process_user_uid, process_cmd_line_redacted,
  process_cmd_line_possibly_truncated, process_kernel_record_unavailable,
  src_ip, src_port, dst_ip, dst_port, net_protocol, net_direction,
  user_uid, user_name, user_domain, logon_type_id, status_id, status_code, status_detail,
  auth_protocol, src_hostname, platform
) ON cyberguard.cges_events TO cg_ai_view;
CREATE VIEW IF NOT EXISTS cyberguard_ai.cges_events (
  org_id String, agent_id UUID, event_id UUID, class_uid UInt32, activity_id UInt8,
  time DateTime64(9, 'UTC'), arrived_at DateTime64(3, 'UTC'),
  process_pid UInt32, process_uid String, process_name String, image_file_name String,
  process_parent_pid Nullable(UInt32), process_command_line String, process_user_uid String,
  process_cmd_line_redacted Bool, process_cmd_line_possibly_truncated Bool,
  process_kernel_record_unavailable Bool,
  src_ip String, src_port UInt16, dst_ip String, dst_port UInt16,
  net_protocol String, net_direction String,
  user_uid String, user_name String, user_domain String, logon_type_id UInt8,
  status_id UInt8, status_code String, status_detail String,
  auth_protocol String, src_hostname String, platform String
) DEFINER = cg_ai_view SQL SECURITY DEFINER AS SELECT
  org_id, agent_id, event_id, class_uid, activity_id, time, arrived_at,
  process_pid, process_uid, process_name, image_file_name, process_parent_pid,
  process_command_line, process_user_uid, process_cmd_line_redacted,
  process_cmd_line_possibly_truncated, process_kernel_record_unavailable,
  src_ip, src_port, dst_ip, dst_port, net_protocol, net_direction,
  user_uid, user_name, user_domain, logon_type_id, status_id, status_code, status_detail,
  auth_protocol, src_hostname, platform
FROM cyberguard.cges_events;
CREATE USER IF NOT EXISTS cg_ai IDENTIFIED WITH sha256_hash BY '$ai_hash' DEFAULT DATABASE cyberguard_ai SETTINGS readonly = 2;
CREATE SETTINGS PROFILE IF NOT EXISTS cg_ai_limits SETTINGS max_execution_time = 60 MAX 60 TO cg_ai;
GRANT SELECT ON cyberguard_ai.cges_events TO cg_ai;
SQL
  # The api's second view, the command lines (SPEC-041 §Data contracts §1; ADR-0015 Amendment
  # 2026-12-29), made as the first and for the same reasons. A view of its own, so that no query
  # that carries a user's filters can name a line:
  #
  #   cg_api_line_view  the view's user, as whom nobody signs in. SELECT on a process start's org,
  #                     agent, id and time, its command line and the three marks beside it: not its
  #                     user. Rows of class 1007 alone, and the view gives a process's start alone.
  #                     Its settings profile, cg_api_line_view_limits, fixes the two settings
  #                     cg_api_view_limits fixes.
  clickhouse-client --host 127.0.0.1 --multiquery <<SQL
CREATE USER IF NOT EXISTS cg_api_line_view IDENTIFIED WITH sha256_hash BY '0000000000000000000000000000000000000000000000000000000000000000' HOST NONE;
CREATE SETTINGS PROFILE IF NOT EXISTS cg_api_line_view_limits SETTINGS additional_table_filters CONST, parallel_replicas_custom_key CONST TO cg_api_line_view;
CREATE ROW POLICY IF NOT EXISTS cg_api_line_events ON cyberguard.cges_events FOR SELECT USING class_uid = 1007 TO cg_api_line_view;
GRANT SELECT(
  org_id, agent_id, event_id, class_uid, activity_id, time, process_command_line,
  process_cmd_line_redacted, process_cmd_line_possibly_truncated, process_kernel_record_unavailable
) ON cyberguard.cges_events TO cg_api_line_view;
CREATE VIEW IF NOT EXISTS cyberguard_api.process_command_lines (
  org_id String, agent_id UUID, event_id UUID, time DateTime64(9, 'UTC'),
  process_command_line String, process_cmd_line_redacted Bool,
  process_cmd_line_possibly_truncated Bool, process_kernel_record_unavailable Bool
) DEFINER = cg_api_line_view SQL SECURITY DEFINER AS SELECT
  org_id, agent_id, event_id, time, process_command_line, process_cmd_line_redacted,
  process_cmd_line_possibly_truncated, process_kernel_record_unavailable
FROM cyberguard.cges_events WHERE class_uid = 1007 AND activity_id = 1;
GRANT SELECT ON cyberguard_api.process_command_lines TO cg_api;
SQL
)
