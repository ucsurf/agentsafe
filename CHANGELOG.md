# Changelog

## 0.1.0 - 2026-12-29

First version, Python and TypeScript.

- `safe_fetch` / `safeFetch`: scheme allowlist, one DNS lookup per hop with
  the connection pinned to that address, blocked IPv4 and IPv6 ranges including
  IPv4-mapped, IPv4-compatible, NAT64 and 6to4 forms, legacy IPv4 literals,
  cloud metadata addresses and names, manual redirects with per-hop checks and
  a hop limit, credential headers dropped on cross-origin redirects, no https
  to http downgrade, user info rejected, one total deadline, a body byte limit,
  and an explicit `allow_hosts` opt-in.
- `check_url` / `checkUrl`, `is_blocked_ip` / `isBlockedIp`, `blocked_reason` /
  `blockedReason`.
- `safe_join` / `safeJoin` and `safe_open` / `safeOpen`.
- `check_origin_host` / `checkOriginHost`, `OriginHostPolicy`,
  `localhost_policy` / `localhostPolicy`, ASGI middleware (Python) and
  Express / `node:http` middleware (TypeScript).
- `new_session_id`, `validate_session_id`, `ensure_session_id`,
  `constant_time_equals` and their TypeScript equivalents.
- Shared regression cases in `testdata/cases.json`.
