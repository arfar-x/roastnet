# Implementation Plan: Baseline and Kill-Switch State

**Spec**: [spec.md](spec.md) | **Status**: As built

## Summary

A pure state machine (`Machine`) takes check results and user commands; the daemon performs the I/O (persist, firewall) for the resulting actions. One engine thread handles checks and commands in order.

## Technical Context

- **Language**: Rust 2021, `serde`, `serde_json`
- **Storage**: JSON state file, default `/var/lib/roastnet/state.json`
- **Testing**: 7 unit tests in `state`; integration tests in `tests/ns/run.sh`

## Constitution Check

I (fail closed): FR-027, FR-028, FR-029. II: FR-021, FR-024.

## Project Structure

`src/state.rs` (machine, persistence), `src/daemon.rs` (engine, reconcile)

## Complexity Tracking

None.
