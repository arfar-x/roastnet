# Feature Specification: Baseline and Kill-Switch State

**Created**: 2026-12-14
**Status**: Accepted
**Input**: Existing system behavior

## User Scenarios & Testing

### User Story 1 - Confirm the baseline explicitly (Priority: P1)

**Independent Test**: Start with no state; run a check; confirm with the right and the wrong IP.

**Acceptance Scenarios**:
1. **Given** no baseline, **When** a check observes a valid IP, **Then** verification is `NO_BASELINE` and the kill switch is not activated.
2. **Given** no baseline and an observed IP, **When** the user confirms that same IP, **Then** the baseline is that IP, verification is `OK`, and the state is saved.
3. **Given** no baseline, **When** the user confirms an IP that is not the latest observed IP, **Then** the request fails with `the latest observed IP is <ip|unknown>, not <ip>` and nothing changes.
4. **Given** a baseline exists, **When** the user confirms a baseline, **Then** the request fails with `a baseline is already confirmed; use `deactivate --accept-ip` to change it`.
5. **Given** `expected_ip` is set in the configuration, **Then** it is the baseline at start (pinned), and confirm fails with `the baseline is pinned in the config (ip_check.expected_ip)`.

### User Story 2 - Activate on a confirmed exit-IP change (Priority: P1)

**Acceptance Scenarios**:
1. **Given** a baseline and the kill switch inactive, **When** a check observes a valid IP different from the baseline, **Then** verification is `MISMATCH`, the active state is saved first, the kill table is created, and event `kill_activated` is published with text `exit IP changed to <new> (baseline <old>); kill switch activated`.
2. **Given** the observed IP equals the baseline, **Then** verification is `OK` and nothing else happens.
3. **Given** the kill switch is already active and the IP still differs, **Then** verification is `MISMATCH` and no new activation happens.

### User Story 3 - Failed checks are UNVERIFIED (Priority: P1)

**Acceptance Scenarios**:
1. **Given** any check failure, **Then** observed IP is cleared, verification is `UNVERIFIED`, last error is the failure text, and the kill switch state is unchanged.
2. **Given** the verification changed to `UNVERIFIED`, **Then** event `unverified` is published with `verification failed: <error>`.

### User Story 4 - Deactivate only by explicit user action (Priority: P1)

**Acceptance Scenarios**:
1. **Given** the kill switch is active, **When** the user deactivates without options, **Then** the system first runs a fresh check, and deactivates only if verification is `OK` and observed equals baseline.
2. **Given** verification is `MISMATCH`, **Then** plain deactivate fails with `the exit IP is still <ip>, which differs from the baseline; use --accept-ip <ip> or --force`.
3. **Given** verification is `NO_BASELINE`, **Then** it fails with `no baseline is confirmed; confirm it or use --accept-ip`.
4. **Given** verification is `UNVERIFIED`, **Then** it fails with `the exit IP cannot be verified now; use --force to deactivate anyway`.
5. **Given** `--accept-ip <ip>` and the latest observed IP equals `<ip>`, **Then** the baseline becomes `<ip>`, verification `OK`, and the kill switch is deactivated. If the IP is not the observed one, the request fails with `the latest observed IP is <ip|unknown (UNVERIFIED)>, not <ip>; nothing changed`.
6. **Given** a pinned baseline, **Then** `--accept-ip` fails with `the baseline is pinned in the config; edit ip_check.expected_ip instead`.
7. **Given** `--force`, **Then** the kill switch is deactivated without a check.
8. **Given** the kill switch is inactive, **Then** deactivate succeeds and changes nothing.
9. **Given** the firewall refuses to remove the kill table, **Then** the state stays active and the request fails with `firewall: <error>`.

### User Story 5 - Manual activation (Priority: P2)

1. **Given** any state, **When** the user activates, **Then** the state is saved as active, the kill table is created, and event `kill_activated` with `manual activation` is published.

### User Story 6 - State survives restarts and faults (Priority: P1)

1. **Given** the state file has `kill_active: true`, **When** the daemon starts, **Then** the kill table is created before the daemon serves clients.
2. **Given** the state file is missing, **Then** the state is fresh (no baseline, inactive).
3. **Given** the state file is damaged or unreadable, **Then** the kill switch starts active, no baseline is loaded, and the last error says `state file <path> is damaged (...)` or `cannot read state file <path>: ...; kill switch set active`.
4. **Given** the kill table is missing while the state is active, **Then** the daemon creates it again and publishes `kill_restored`.
5. **Given** a Roastnet kill table exists while the state is inactive, **Then** the state becomes active and is saved, and `kill_adopted` is published.

## Edge Cases

- A pinned baseline is never written to the state file.
- After a restart the verification starts as `UNVERIFIED` with last error `no check has run yet`.
- The kill switch is never deactivated by a check result.

## Requirements

- **FR-020**: System MUST keep verification in one of `OK`, `UNVERIFIED`, `NO_BASELINE`, `MISMATCH`.
- **FR-021**: System MUST NOT set a baseline from an observation without a user action or a pinned `expected_ip`.
- **FR-022**: System MUST activate when and only when a valid observed IP differs from the baseline and the kill switch is inactive.
- **FR-023**: System MUST persist the active state before it creates the kill table.
- **FR-024**: A failed check MUST NOT change the kill-switch state.
- **FR-025**: Deactivation MUST need `--force`, `--accept-ip` with the observed IP, or a fresh `OK` verification.
- **FR-026**: System MUST write the state file atomically (temp file, fsync, rename, fsync of the directory).
- **FR-027**: System MUST treat a damaged or unreadable state file as active kill switch.
- **FR-028**: System MUST reconcile the kernel with the wanted state after every check: re-create a missing kill table when active; adopt a present kill table as active.
- **FR-029**: System MUST NOT remove the kill table or guard table when it stops.

## Success Criteria

- **SC-010**: After `kill -9` of the daemon, traffic stays blocked and a restart keeps the kill switch active and the baseline.

## Key Entities

See [data-model.md](data-model.md).

## Known Defects and Gaps

### Gaps
- **GAP-010** (FR-029): A race with another firewall tool that edits Roastnet's tables at the same moment is not guarded (no generation check). Status: Accepted.
- **GAP-011** (User Story 6): The kill table is restored only when the daemon starts; early-boot protection is not provided. Status: Accepted.
