# Feature Specification: Control Interfaces (Socket, CLI, GUI)

**Created**: 2026-12-14
**Status**: Accepted
**Input**: Existing system behavior

## User Scenarios & Testing

### User Story 1 - See the state (Priority: P1)

**Acceptance Scenarios**:
1. **Given** a running daemon, **When** the user runs `roastnet status`, **Then** the CLI prints the status text defined in [contracts/status-text.md](contracts/status-text.md).
2. **Given** `status --json`, **Then** the CLI prints the status object as indented JSON.
3. **Given** the daemon is not running, **Then** the CLI prints `error: cannot connect to <socket>: <os error> (is roastnetd running?)` to stderr and exits with 1.
4. **Given** `roastnet-gui --print-status`, **Then** it prints the same text as `roastnet status` and exits.

### User Story 2 - Control the kill switch (Priority: P1)

**Acceptance Scenarios**:
1. `roastnet activate`, `deactivate [--accept-ip IP | --force]`, `confirm-baseline IP`, `recheck` send the matching command and print the new status, or print `error: <message>` and exit 1.
2. A missing or invalid IP argument prints `an IP address is required` and exits 2. Unknown commands or options print the usage text and exit 2.
3. `roastnet check-config FILE` prints `configuration is valid: FILE` (exit 0) or `invalid configuration: <reason>` to stderr (exit 2).
4. `--socket PATH` or the environment variable `ROASTNET_SOCKET` selects the socket; default `/run/roastnet/roastnet.sock`.

### User Story 3 - Live events (Priority: P2)

1. **Given** a client sends `subscribe`, **Then** it gets the current status, then one reply line per published event until it disconnects.
2. Published event kinds: `network`, `check`, `unverified`, `kill_activated`, `kill_deactivated`, `kill_restored`, `kill_adopted`, `baseline_confirmed`, `monitor_stopped`.
3. The GUI sends a desktop notification for `kill_activated`, `ip_changed` and `unverified` events.
4. The GUI contains no network or firewall logic.

### User Story 5 - GUI layout (Priority: P2)

1. **Given** the GUI is open, **Then** the main page shows: the title, a status line (`Secured`, `Unverified`, `No baseline yet`, `Exit IP changed`, `Kill switch ACTIVE`, or `Daemon not reachable`) colored good/warning/bad, a round kill-switch button, a note line, the card `CURRENT EXIT IP`, the card `KILL SWITCH LOCKED ON`, and the list `RECENT EVENTS`.
2. The round button reads `ACTIVATE` when the kill switch is inactive and `DEACTIVATE` when active; it sends `activate` or a plain `deactivate`. A refusal is shown in the note line as `Action refused: <message>`.
3. The `CURRENT EXIT IP` card shows the observed IP (`unknown` if none). Its tooltip shows `Source: <ip_source>` and that the check goes only through the VPN interface.
4. The `KILL SWITCH LOCKED ON` card shows the baseline (`not confirmed` if none) and the tag `pinned in config` when pinned. Its tooltip says the kill switch activates when the exit IP differs.
5. Buttons: `Lock on this IP` (enabled only with `NO_BASELINE`, an observed IP and no pinned baseline), `Accept new IP` (enabled only while active, with an observed IP and no pinned baseline), `Check now` (sends `recheck`). The round button is disabled and the other two are disabled when the daemon is not reachable.
6. The events list shows the newest first, each row with local time `HH:MM:SS`, a colored dot and the message; the kind is the tooltip; at most 30 events are kept.
7. A `Details` button opens a second page with the full status text; `Back` returns.

### User Story 4 - Protect the socket (Priority: P1)

1. The socket is created with mode 0600 (owner only). With `daemon.socket_group` set, the group is changed and mode becomes 0660.
2. A configured group that does not exist stops the daemon with `group "<name>" does not exist`.
3. If another daemon answers on the socket path, start fails with `another daemon is already listening on <path>`; a stale socket file is removed.
4. A request line longer than 4096 bytes is cut; an invalid line gets `bad request: <error>`; a wrong protocol version gets `unsupported protocol version <n>`.
5. Commands that change state wait for the engine for at most 60 s, else `the daemon did not answer in time`.
6. On SIGTERM or SIGINT the daemon removes the socket file and exits; firewall tables stay.

## Requirements

- **FR-040**: System MUST implement the protocol in [contracts/socket-protocol.md](contracts/socket-protocol.md).
- **FR-045**: The status object MUST carry `ip_source` and the status text MUST show it on the line `IP source`.
- **FR-041**: CLI and GUI MUST show the same status text from one shared function.
- **FR-042**: System MUST execute state-changing commands one at a time in the engine thread.
- **FR-043**: Socket permissions MUST be owner-only unless a group is configured.
- **FR-044**: `roastnetd --check-config` MUST validate the file and exit without starting.

## Success Criteria

- **SC-030**: In namespace tests the GUI headless view equals the CLI view in inactive and active state.

## Known Defects and Gaps

### Gaps
- **GAP-030**: GUI visuals and desktop notifications were not tested (no session bus in tests). Status: Accepted.
- **GAP-031** (User Story 4): Access control is by group permission only; there is no per-command authorization. Status: Accepted.
