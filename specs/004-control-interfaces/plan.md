# Implementation Plan: Control Interfaces

**Spec**: [spec.md](spec.md) | **Status**: As built

## Summary

The daemon runs a socket accept thread (one thread per connection), a netlink thread and a timer thread; commands go to the engine through a channel. The CLI and the GUI use the client helpers in `proto`.

## Technical Context

- **Language**: Rust 2021; GUI: `gtk4` crate behind feature `gui`
- **Testing**: namespace tests cover CLI and GUI headless view; GUI start check (stays running 5 s)

## Constitution Check

VI (thin clients): FR-041. I: tables stay on exit.

## Project Structure

`src/proto.rs`, `src/daemon.rs`, `src/bin/roastnet.rs`, `src/bin/roastnetd.rs`, `src/bin/roastnet-gui.rs`
