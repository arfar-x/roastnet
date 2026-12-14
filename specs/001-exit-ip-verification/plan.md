# Implementation Plan: Exit IP Verification

**Spec**: [spec.md](spec.md) | **Status**: As built

## Summary

A checker opens a TLS client connection bound to the VPN interface. A netlink monitor and a timer trigger checks. The daemon debounces events.

## Technical Context

- **Language**: Rust 2021
- **Dependencies**: `rustls` (ring provider, TLS 1.2+), `webpki-roots`, `rustls-pemfile`, `socket2`, `libc`
- **Storage**: none
- **Testing**: unit tests (HTTP parser, netlink parser); namespace integration tests `tests/ns/run.sh`
- **Target**: Linux with `SO_BINDTODEVICE` and `SO_MARK` (needs `CAP_NET_RAW` / `CAP_NET_ADMIN`)
- **Constraints**: response at most 4096 bytes; timeout 1..60 s; debounce 0..10000 ms
- **Components**: `checker`, `monitor` (raw rtnetlink socket, groups LINK, IPV4/6_IFADDR, IPV4/6_ROUTE), `netinfo` (interface flags, addresses, default routes from `/proc/net/route` and `/proc/net/ipv6_route`)

## Constitution Check

III (tunnel-bound checks): satisfied (FR-001..FR-003). VII (honest claims): GAP-001..003 listed.

## Project Structure

`src/checker.rs`, `src/monitor.rs`, `src/netinfo.rs`

## Complexity Tracking

None.
