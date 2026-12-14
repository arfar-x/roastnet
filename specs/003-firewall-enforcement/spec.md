# Feature Specification: Firewall Enforcement

**Created**: 2026-12-14
**Status**: Accepted
**Input**: Existing system behavior

## User Scenarios & Testing

### User Story 1 - Guard table keeps checks inside the tunnel (Priority: P1)

**Acceptance Scenarios**:
1. **Given** the daemon starts, **Then** table `inet roastnet_guard` with comment `roastnet-v1` exists, with one output chain (hook output, priority -150, policy accept) that drops packets with mark `0x726f6173` whose output interface is neither the VPN interface nor `lo`.
2. **Given** an existing Roastnet guard table, **Then** it is replaced in one atomic batch.
3. **Given** unmarked traffic, **Then** the guard table does not affect it.

### User Story 2 - Kill table blocks ordinary traffic (Priority: P1)

**Acceptance Scenarios**:
1. **Given** the kill switch is active, **Then** table `inet roastnet_kill` (comment `roastnet-v1`) has input, output and forward chains at priority -150 with policy drop.
2. **Given** an existing connection, **When** the kill switch becomes active, **Then** the connection stops (there is no general `established` accept).
3. **Given** new IPv4 or IPv6 connections on the VPN or physical interface, **Then** they are blocked, except the allowances below.
4. **Given** the forward chain, **Then** it has no accept rule.

### User Story 3 - Narrow allowances while active (Priority: P1)

**Acceptance Scenarios**:
1. Output: loopback is accepted.
2. Output: the daemon's check is accepted only when the mark, the daemon's user ID, the VPN output interface, the service address and the TCP service port all match.
3. Output: traffic to the VPN endpoint address, protocol and port is accepted on any output interface except the VPN interface.
4. Input: loopback accepted; service replies on the VPN interface from the service address and port with `ct state established`; endpoint replies on non-VPN interfaces from the endpoint address, protocol and port with `ct state established`.
5. Input: related ICMP `frag-needed` and ICMPv6 `packet-too-big` on non-VPN interfaces.
6. **Given** `allow_dhcp4`, **Then** DHCPv4 client/server traffic is accepted on non-VPN interfaces (output: `255.255.255.255` udp 68->67; input: udp 67->68 from non-broadcast source).
7. **Given** `allow_dhcp6`, **Then** DHCPv6 (udp 546/547, link-local, `ff02::1:2`) is accepted on non-VPN interfaces.
8. **Given** `allow_ipv6_nd`, **Then** neighbor solicitation/advertisement, router solicitation/advertisement and MLD reports/queries (hop limit rules as in the rule set) are accepted on non-VPN interfaces.
9. **Given** none of the optional flags, **Then** none of those optional rules exist.
10. **Given** a marked packet to any other destination, **Then** it is blocked.

### User Story 4 - Never touch foreign firewall objects (Priority: P1)

**Acceptance Scenarios**:
1. **Given** a table `inet roastnet_guard` or `inet roastnet_kill` without the marker comment, **Then** the daemon refuses to start: `table inet <name> exists but is not owned by Roastnet; refusing to start`.
2. **Given** other tables (any family), **Then** they stay unchanged by all operations.
3. **Given** any operation, **Then** the generated rules never contain `flush ruleset`.

### User Story 5 - Activate and deactivate (Priority: P1)

1. Activation creates the kill table in one batch (`nft -f -`); if the table already is Roastnet's, nothing is done.
2. Deactivation deletes only `inet roastnet_kill`; a missing table is success.
3. A foreign table with a reserved name makes activate and deactivate fail with `table inet <name> is not owned by Roastnet`.

## Edge Cases

- `roastnetd --print-rules` prints the guard rules and the kill rules (table name `roastnet_kill_preview`) without changing the system.
- The VPN interface name is placed in rules only after strict validation (see 005).

## Requirements

- **FR-030**: System MUST use nftables through `nft -f -` and MUST NOT flush the ruleset.
- **FR-031**: Every table that System creates MUST carry the comment `roastnet-v1`.
- **FR-032**: System MUST create guard rules and kill rules exactly as described above.
- **FR-033**: The check allowance MUST require mark, user ID, VPN interface, destination address and port together.
- **FR-034**: Optional DHCP and ND rules MUST exist only when enabled in the configuration.
- **FR-035**: System MUST report firewall failures in `firewall_error` and in the activation event text, and MUST keep the wanted state.

## Success Criteria

- **SC-020**: Foreign tables (an `inet` table and an `ip` NAT table) are byte-identical before and after activation, deactivation and daemon death (namespace tests).
- **SC-021**: `nft -c` accepts the rules with all optional flags enabled.

## Known Defects and Gaps

### Gaps
- **GAP-020**: Real DHCP and ND behavior with the interface-name rules was not tested with real clients. Status: Accepted.
- **GAP-021**: Coexistence with NetworkManager, Docker, firewalld and UFW was not tested. Status: Accepted.
- **GAP-022**: Raw sockets, root, XDP/BPF, bridged traffic and offload are outside the protection. Status: Accepted.
