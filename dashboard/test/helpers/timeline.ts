/** What a process row of `GET /v1/incidents/:id/events` carries beside its own members: the
 *  members of classes 4001 and 3002, each `null` (SPEC-010 Amendment 2026-12-15, item 1). */
export const NO_OTHER_CLASS = {
  src_ip: null,
  dst_ip: null,
  net_protocol: null,
  net_direction: null,
  src_port: null,
  dst_port: null,
  user_uid: null,
  user_name: null,
  user_domain: null,
  status_code: null,
  status_detail: null,
  auth_protocol: null,
  src_hostname: null,
  logon_type_id: null,
  status_id: null,
  auth_protocol_id: null,
  elevated_token: null,
} as const;
