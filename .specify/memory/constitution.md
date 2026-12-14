<!--
Sync Impact Report
Version change: none -> 1.0.0 (initial ratification)
Added: Core Principles I-VII, Constraints, Development Workflow, Governance
Templates: spec/plan/tasks templates unchanged
Follow-up: TODO(CI_GATES) is resolved when a CI quality gate exists.
-->
# Roastnet Constitution

## Core Principles

### I. Fail Closed (NON-NEGOTIABLE)
Protection MUST NOT be removed by a fault. A damaged or unreadable state file MUST start the kill switch active. A Roastnet kill table found in the kernel while the state says inactive MUST be adopted as active. Stopping or killing the daemon MUST leave the firewall tables in the kernel. Only an explicit user action deactivates the kill switch.

### II. Do Not Trust Unverified Observations (NON-NEGOTIABLE)
The first observed exit IP MUST NOT become the baseline without explicit user confirmation (command, or `expected_ip` in the configuration). A failed check MUST be reported as `UNVERIFIED` and MUST NOT be treated as an IP change.

### III. Tunnel-Bound Checks, No Fallback (NON-NEGOTIABLE)
Every IP-check request MUST leave through the configured VPN interface. If the interface is missing or down, no socket MUST be opened. The check MUST NOT resolve names and MUST NOT fall back to another interface.

### IV. Firewall Non-Interference (NON-NEGOTIABLE)
Roastnet MUST use nftables, MUST own exactly the tables `inet roastnet_guard` and `inet roastnet_kill`, MUST mark them with the comment `roastnet-v1`, and MUST NOT flush the ruleset or change any object it does not own. It MUST refuse to start if a table with a reserved name is not its own.

### V. Minimal Exemptions
While the kill switch is active, only these traffic classes MAY be allowed: loopback, the VPN endpoint on non-VPN interfaces, the daemon's own check (mark AND user ID AND VPN interface AND destination AND port together), replies in flows those rules started, path-MTU errors, and optional DHCP and IPv6 neighbor-discovery traffic enabled in the configuration. A user-ID rule MUST NOT be the only protection of the check traffic.

### VI. Thin Clients
The CLI and the GUI MUST contain no network or firewall logic. They MUST use the daemon socket and MUST show the same status text.

### VII. Honest Claims
Documentation and output MUST NOT claim protection that tests did not demonstrate. Known limitations MUST be listed in `README.md`. Real VPN software behavior MUST NOT be claimed verified until tested in an isolated VM.

## Technology and Platform Constraints

- Linux only. Rust, edition 2021. Daemon and CLI build without GTK; the GUI is behind the Cargo feature `gui`.
- Configuration is YAML. The `version` field MUST be a quoted semantic-version string; unknown keys MUST be rejected.
- Privileges: `CAP_NET_ADMIN` and `CAP_NET_RAW` only. Installation actions (packages, system users, firewall changes, enabling services) MUST have explicit user approval.
- Operator-visible text uses ASD-STE100 Simplified Technical English.

## Development Workflow

- **Source of truth**: `Accepted` specs in `specs/` define intended behavior. Code that disagrees with a spec is a defect in one of them, resolved explicitly.
- **Persistence model**: living spec. `spec.md` is revised first; `plan.md`, `data-model.md` and `contracts/` follow.
- **Change flow** (same change or pull request): Specify, Clarify, Plan (pass the Constitution Check), Tasks, Analyze, Implement, Converge. New requirements get new IDs; IDs are never reused.
- **Change classes**: new behavior follows the full flow. A divergence of code from an `Accepted` spec changes code only and closes its `KD-###` entry. An error in a spec is fixed in the spec first. A refactor without behavior change needs no spec change.
- **Quality gate**: `cargo test` MUST pass. `tests/ns/run.sh v4` and `v6` (run with `unshare -Urnm`) MUST pass for any change to the checker, state machine, firewall rules or daemon.
- **Tests** cite requirement IDs where practical. TODO(CI_GATES): add the gate to CI.

## Governance

This constitution governs specs and code; amend it first instead of violating it. Versioning is SemVer: MAJOR for a removed or redefined principle, MINOR for a new principle or section, PATCH for wording. `AGENTS.md` holds runtime guidance and links here.

**Version**: 1.0.0 | **Ratified**: 2026-12-14 | **Last Amended**: 2026-12-14
