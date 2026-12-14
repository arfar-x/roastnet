# Implementation Plan: Firewall Enforcement

**Spec**: [spec.md](spec.md) | **Status**: As built

## Summary

Rule text is generated as strings and loaded with the `nft` command. Ownership is decided by the comment `roastnet-v1` in `nft list table`.

## Technical Context

- **Language**: Rust 2021; external command `nft` (tested with 1.1.7)
- **Testing**: 3 unit tests (no flush; check exemption needs all fields; optional rules off by default); `nft -c` and load in namespaces
- **Constraints**: hooks at priority -150 (before conntrack defrag interplay was verified in namespace tests)

## Constitution Check

IV: FR-030, FR-031, US 4. V: US 3, FR-033. Complexity: none.

## Project Structure

`src/firewall.rs`
