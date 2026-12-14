# AGENTS.md

## Overview

Roastnet is a Linux-only Rust tool. It watches the VPN exit IP and activates an nftables kill switch when a confirmed exit IP differs from the user-confirmed baseline. It has a daemon (`roastnetd`), a CLI (`roastnet`) and a GTK4 GUI (`roastnet-gui`). See [README.md](README.md) for behavior, install steps and limitations.

## Source of truth

- [Constitution](.specify/memory/constitution.md): principles and the Development Workflow. Plans MUST pass its Constitution Check.
- [specs/](specs/): `Accepted` specs define intended behavior. Change a spec before you change behavior. Cite `FR-###` IDs; never reuse IDs.
- Safety rules that matter most: fail closed; never trust the first observed IP; checks only through the VPN interface; never flush the nft ruleset or touch tables that are not `roastnet_guard` / `roastnet_kill`.

## Setup and build

```bash
cargo build --release                  # daemon and CLI
cargo build --release --features gui   # also the GUI (needs GTK4 development files)
```

## Testing

```bash
cargo test --locked --features gui                                           # unit tests
cargo build --bins --features gui && unshare -Urnm bash tests/ns/run.sh v4   # namespace integration test; also run: v6
```

- The namespace test changes nothing on the host. It uses a veth pair, not a real VPN.
- Run both namespace modes for any change to the checker, state machine, firewall rules or daemon.
- Do not run `roastnetd` against the host firewall, install packages, create users or enable services without explicit user approval.

## Project map

- `src/` library (`checker`, `config`, `daemon`, `firewall`, `monitor`, `netinfo`, `proto`, `state`) and `src/bin/` (`roastnetd`, `roastnet`, `roastnet-gui`)
- `tests/ns/`: namespace integration test and helper servers
- `config/`: example configuration. `packaging/`: systemd unit, sysusers file, `arch/PKGBUILD`, `deb/` maintainer script. `.github/workflows/release.yml`: tag-triggered release with deb and Arch packages
- [specs/](specs/): one directory per capability (`001`..`005`)

## Code style

- Rust edition 2021. No linter or formatter configuration exists in the repo; keep the existing style.
- Operator-visible text and docs use ASD-STE100 Simplified Technical English.

## Commit and PR instructions

Use Conventional Commits: `<type>(<scope>): <summary>`, with types `feat`, `fix`, `docs`, `test`, `refactor`, `build`, `ci`, `chore`. Use the imperative mood, a summary of 72 characters or less, and mark breaking changes with `!` or a `BREAKING CHANGE:` footer.

- **Commit the whole change unit.** When a task creates or modifies several files, all related files, behaviors, and actions that jointly caused the change go into ONE commit. Never split a single logical change across commits, and never bundle unrelated changes into one.
- **Every commit must be self-contained.** The codebase must build and run correctly at any commit; checking out any past commit must not produce errors. A commit must not import, reference, or depend on code, config, or behavior that does not exist in that commit.
- **Dependencies only flow forward.** Newer commits may build on older ones. An older commit must never depend on, reference, or wait for a change that lands later.
- **Never mention non-existent things.** Do not reference tools, topics, user stories, specs, or plans that are not part of the project or finalized in documentation -- not in commit messages, docs, code, or comments.
- **Exception -- deliberate forward references.** Only when (a) the user explicitly asks, or (b) you are intentionally preparing an abstraction/interface that a known future feature will fill, may a `TODO:` comment name a not-yet-existing capability. No other forward references.
