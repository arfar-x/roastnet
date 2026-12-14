# Implementation Plan: Configuration and Service

**Spec**: [spec.md](spec.md) | **Status**: As built

## Summary

`serde` structs with `deny_unknown_fields`, plus a `validate` step. The `version` type is checked on the raw YAML value before typed parsing.

## Technical Context

- **Language**: Rust 2021; `serde`, `serde_yaml_ng`
- **Testing**: 5 config unit tests
- **Files**: `config/roastnet.example.yaml`, `packaging/roastnetd.service`, `packaging/roastnet.sysusers`
- **Hardening**: `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6`, `MemoryDenyWriteExecute`, `RuntimeDirectory=roastnet`, `StateDirectory=roastnet`

## Constitution Check

Technology constraints (strict YAML, string version, least capabilities): satisfied. IV: interface name validation prevents rule injection.

## Project Structure

`src/config.rs`, `config/`, `packaging/`
