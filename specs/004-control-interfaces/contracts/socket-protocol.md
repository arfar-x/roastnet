# Contract: Daemon Socket Protocol v1

Transport: Unix stream socket. One JSON object per line (UTF-8, `\n`). Default path `/run/roastnet/roastnet.sock`.

## Request

```json
{"v": 1, "cmd": "<name>", ...}
```

| `cmd` | Extra fields | Effect |
|---|---|---|
| `status` | none | Return status |
| `subscribe` | none | Return status, then stream event replies |
| `activate` | none | Manual activation |
| `deactivate` | `accept_ip` (IP, optional), `force` (bool, default false) | See spec 002 User Story 4 |
| `confirm_baseline` | `ip` (IP) | See spec 002 User Story 1 |
| `recheck` | none | Run a check now |

## Reply

```json
{"v": 1, "ok": true, "status": {...}, "event": {"kind": "...", "message": "..."}}
{"v": 1, "ok": false, "error": "<message>"}
```

`status` appears on success; `event` only in subscription replies. `error` only when `ok` is false. Fields that are null are omitted.

## Status object

| Field | Type |
|---|---|
| `kill_switch_active` | bool (wanted state) |
| `kill_table_present` | bool (kernel) |
| `verification` | `ok` / `unverified` / `no_baseline` / `mismatch` |
| `observed_ip`, `baseline_ip`, `last_error`, `firewall_error` | string or null |
| `baseline_pinned_in_config` | bool |
| `ip_source` | string: `https://<host><path> at <address>:<port> through <vpn interface>` (may be absent in older daemons; treated as empty) |
| `vpn` | `{interface, exists, up, addresses[], default_routes[]}` |
| `monitor` | `{running, events_seen, last_event, checks_run, last_check_unix}` |
| `daemon` | `{version, pid, uid, started_unix}` |

Timeouts: server read 10 s, write 5 s; client read 30 s.
