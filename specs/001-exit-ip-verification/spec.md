# Feature Specification: Exit IP Verification

**Created**: 2026-12-14
**Status**: Accepted
**Input**: Existing system behavior

## User Scenarios & Testing

### User Story 1 - Observe the VPN exit IP through the tunnel (Priority: P1)

The system fetches the public IP address that the VPN exit presents, through the VPN interface only.

**Independent Test**: Run a check against a local HTTPS test service reachable through the VPN interface; the returned IP is reported as the observed IP.

**Acceptance Scenarios**:
1. **Given** the VPN interface exists and is up, **When** a check runs, **Then** the system opens a TLS connection to the configured service address and port, sends `GET <path>` with the configured host, and reports the IP in the response body as the observed IP.
2. **Given** the VPN interface does not exist, **When** a check runs, **Then** the check fails with `VPN tunnel unavailable: interface <name> does not exist` and no socket is opened.
3. **Given** the VPN interface is down, **When** a check runs, **Then** the check fails with `VPN tunnel unavailable: interface <name> is down` and no socket is opened.
4. **Given** the VPN routes are lost but the interface is up, **When** a check runs, **Then** the request still leaves only through the VPN interface and never through another interface.

### User Story 2 - Reject bad responses (Priority: P1)

**Independent Test**: Point the check at a service that returns garbage, hangs, or returns an error status.

**Acceptance Scenarios**:
1. **Given** the service answers with an HTTP status other than 200, **Then** the check fails with `HTTP error: status <code>`.
2. **Given** the status line is not `HTTP/1.x`, **Then** the check fails with `HTTP error: bad status line ...`.
3. **Given** the body is not exactly one valid IP address (after trimming), is longer than 64 characters, is the unspecified address, or is a multicast address, **Then** the check fails with `invalid response: ...`.
4. **Given** the service does not answer before the configured timeout, **Then** the check fails with `timeout` within the timeout (plus scheduling delay).
5. **Given** the response exceeds 4096 bytes, **Then** the check fails with `invalid response: response too large`.
6. **Given** a chunked response, **Then** the body is decoded before parsing.
7. **Given** a TLS failure (untrusted certificate, bad name), **Then** the check fails with `TLS error: ...`.

### User Story 3 - Check on network events and periodically (Priority: P1)

**Independent Test**: Change an address or route in the test namespace and observe a new check.

**Acceptance Scenarios**:
1. **Given** the daemon runs, **When** it starts, **Then** it runs one check immediately.
2. **Given** the daemon runs, **When** `interval_seconds` pass, **Then** it runs a check.
3. **Given** a link, address or route change (IPv4 or IPv6), **Then** the event is counted and recorded as the last event, and a check runs after the debounce time with no further event.
4. **Given** a burst of events, **Then** each new event moves the check deadline to `now + debounce_ms`, but never later than 2 seconds after the first event of the burst.
5. **Given** the kernel reports lost events (receive buffer overflow), **Then** the system records the event `netlink overflow: events lost` and runs a check.

## Edge Cases

- A pinned check address means no DNS lookup ever happens.
- `ca_file` adds trusted certificates to the built-in web CA set; a file with no certificate makes the daemon fail to start.
- The check socket carries firewall mark `0x726f6173`; the mark MUST differ from the VPN software's mark.
- A check that fails because the guard table drops the packet appears as a connect failure or timeout.
- Only one IP family is observed: the family of `ip_check.address`.

## Requirements

- **FR-001**: System MUST bind each check socket to the VPN interface and MUST abort the check if binding fails.
- **FR-002**: System MUST set firewall mark `0x726f6173` on each check socket and MUST abort if it cannot.
- **FR-003**: System MUST NOT open a check socket when the VPN interface is missing or down.
- **FR-004**: System MUST connect to the configured `ip_check.address` and `port` without name resolution, and verify the TLS certificate for `ip_check.host`.
- **FR-005**: System MUST send `GET <path> HTTP/1.1` with `Host`, `User-Agent: roastnet`, `Accept: text/plain`, `Connection: close`.
- **FR-006**: System MUST apply one overall deadline of `timeout_seconds` to connect, write and read.
- **FR-007**: System MUST accept only HTTP/1.x status 200 and a body that is one IP address, at most 64 characters, neither unspecified nor multicast.
- **FR-008**: System MUST NOT read more than 4096 bytes of response.
- **FR-009**: System MUST monitor link, IPv4/IPv6 address and IPv4/IPv6 route changes through netlink with a 1 MiB receive buffer.
- **FR-010**: System MUST run checks at start, on a fixed interval, and after debounced network events (debounce `debounce_ms`, hard limit 2 s from the first event).
- **FR-011**: System MUST count checks and events and record the last event text and last check time.
- **FR-012**: Event texts MUST use these forms: `link <name> up|down`, `link removed <name> up|down`, `address added|removed <ip>/<len> if<index>`, `route added|removed <dst|default>/<len>[ via <gw>]`.
- **FR-013**: System MUST ignore malformed or unknown netlink messages.

## Success Criteria

- **SC-001**: A check with an unreachable service ends within the configured timeout plus about 1 second.
- **SC-002**: A confirmed IP change after a local event activates the kill switch about 0.55 s later with the default debounce (measured in namespace tests).
- **SC-003**: No packet for the check service leaves a non-VPN interface when the VPN is down or its routes are lost (packet capture in namespace tests).

## Assumptions

- The check service returns the caller's public IP as a plain-text body.
- The VPN interface is created and managed by other software.

## Known Defects and Gaps

### Gaps
- **GAP-001** (User Story 3): A dropped VPN is not a trigger; the result is `UNVERIFIED` only. Status: Accepted (approved v1 scope).
- **GAP-002** (FR-004): Only one IP family is observed. Status: Accepted.
- **GAP-003** (FR-001): Binding without `CAP_NET_RAW` was not tested. Status: Accepted; the service unit grants the capability.
