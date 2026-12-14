# Feature Specification: Configuration and Service

**Created**: 2026-12-14
**Status**: Accepted
**Input**: Existing system behavior

## User Scenarios & Testing

### User Story 1 - Validate the configuration (Priority: P1)

**Acceptance Scenarios**:
1. **Given** a valid file, **Then** `roastnetd --check-config --config FILE` prints `configuration is valid: FILE`.
2. **Given** `version` is missing, **Then** the error is `missing `version``.
3. **Given** `version` is not a string (for example the number `1.0`), **Then** the error is ``version` must be a quoted string, for example "1.0.0"``.
4. **Given** `version` is not `MAJOR.MINOR.PATCH` with numbers, **Then** the error is ``version` must look like "1.0.0", got ...``; a major other than 1 gives `unsupported config major version in ...`.
5. **Given** an unknown key anywhere, **Then** the file is rejected.
6. **Given** a missing required key (`vpn.interface`, `vpn.endpoint.*`, `ip_check.host`, `ip_check.address`), **Then** the file is rejected.

### User Story 2 - Reject unsafe values (Priority: P1)

1. `vpn.interface`: 1..15 characters of `[A-Za-z0-9_.-]`, not `lo`.
2. `vpn.endpoint.port` and `ip_check.port` not 0; endpoint and check addresses not unspecified, multicast or loopback.
3. `ip_check.host`: 1..253 characters of `[A-Za-z0-9.-]`, not starting with `.`.
4. `ip_check.path`: starts with `/`, printable ASCII without spaces.
5. `interval_seconds` 1..86400; `timeout_seconds` 1..60; `debounce_ms` 0..10000.
6. `expected_ip` not unspecified and not multicast; `ca_file` absolute.
7. `daemon.socket` and `daemon.state_file` absolute; `socket_group` of `[A-Za-z0-9_.-]`, not empty.

### User Story 3 - Run as a service (Priority: P2)

1. The unit runs `roastnetd --config /etc/roastnet/roastnet.yaml` as user `roastnet` with only `CAP_NET_ADMIN` and `CAP_NET_RAW`.
2. The service restarts always after 2 s and has no start-rate limit.
3. Stopping the service MUST NOT touch the firewall.
4. The service starts before `network-pre.target`.

### User Story 4 - Release packages (Priority: P3)

1. **Given** a tag `v<version>` is pushed, **Then** the workflow fails if `<version>` differs from the Cargo version.
2. **Given** matching versions, **Then** it builds a Debian package and an Arch package that install the three binaries to `/usr/bin`, the unit (binary path `/usr/bin`), the sysusers file and the example configuration as `/etc/roastnet/roastnet.yaml`, and attaches both with `SHA256SUMS` to a GitHub release.
3. **Given** a package is installed, **Then** the service is neither enabled nor started.

## Requirements

- **FR-050**: System MUST apply these defaults: `ip_check.port` 443, `ip_check.path` `/`, `interval_seconds` 60, `timeout_seconds` 5, `debounce_ms` 500, `socket` `/run/roastnet/roastnet.sock`, `state_file` `/var/lib/roastnet/state.json`, all `kill_switch.allow_*` false, `expected_ip` and `ca_file` and `socket_group` unset.
- **FR-051**: System MUST validate as in User Stories 1 and 2 before any firewall change.
- **FR-052**: The daemon MUST refuse to start on an invalid configuration, a foreign reserved table, a netlink socket failure, or a failed guard installation.
- **FR-054**: Release packages MUST NOT enable or start the service.
- **FR-053**: The service unit MUST NOT contain a firewall-changing stop command.

## Configuration Reference

| Key | Type | Default |
|---|---|---|
| `version` | string | required |
| `vpn.interface` | string | required |
| `vpn.endpoint.address` / `port` / `protocol` (`udp`/`tcp`) | IP / u16 / enum | required |
| `ip_check.host` | string | required |
| `ip_check.address` | IP | required |
| `ip_check.port` | u16 | 443 |
| `ip_check.path` | string | `/` |
| `ip_check.interval_seconds` | u64 | 60 |
| `ip_check.timeout_seconds` | u64 | 5 |
| `ip_check.expected_ip` | IP | unset |
| `ip_check.ca_file` | path | unset |
| `monitor.debounce_ms` | u64 | 500 |
| `kill_switch.allow_dhcp4` / `allow_dhcp6` / `allow_ipv6_nd` | bool | false |
| `daemon.socket` | path | `/run/roastnet/roastnet.sock` |
| `daemon.socket_group` | string | unset |
| `daemon.state_file` | path | `/var/lib/roastnet/state.json` |

## Known Defects and Gaps

### Gaps
- **GAP-040**: The systemd unit, ambient capabilities, boot ordering and reboot with an active kill switch were not tested. Status: Accepted.
- **GAP-042**: The release workflow and the Debian package were not run yet; the Arch package was built locally with `makepkg`. Status: Accepted.
- **GAP-041**: Packaging (system user, group membership, enabling the service) needs user approval and was not performed. Status: Accepted.
