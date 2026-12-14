# Roastnet

Linux tool that watches the **VPN exit IP** and activates an nftables **kill switch** when a valid
observed exit IP differs from the baseline you confirmed.

- `roastnetd`: daemon (netlink monitor, VPN-bound IP check, state machine, nftables, Unix socket)
- `roastnet`: CLI client
- `roastnet-gui`: GTK4 client (build with `--features gui`)

The CLI and the GUI use the same socket and the same text view. They contain no network or firewall logic.

The daemon runs a state machine on every check. A valid IP that differs from the baseline
activates the kill switch; a failed check never does, and only `deactivate` releases it.

```mermaid
stateDiagram-v2
    [*] --> UNVERIFIED : start (no check has run yet)
    UNVERIFIED --> UNVERIFIED : check fails (timeout, bad response, tunnel down)
    UNVERIFIED --> NO_BASELINE : check OK, no baseline set
    UNVERIFIED --> OK : check OK, IP = baseline
    UNVERIFIED --> MISMATCH : check OK, IP != baseline
    NO_BASELINE --> NO_BASELINE : check OK (first IP is never trusted)
    NO_BASELINE --> UNVERIFIED : check fails
    NO_BASELINE --> OK : confirm-baseline IP
    OK --> OK : check OK, IP = baseline
    OK --> UNVERIFIED : check fails
    OK --> MISMATCH : check OK, IP != baseline
    MISMATCH --> MISMATCH : check OK, IP still different
    MISMATCH --> OK : check OK, IP = baseline
    MISMATCH --> UNVERIFIED : check fails
    note right of MISMATCH : Entering this state activates the kill switch (roastnet_kill). A failed check never activates it.
    note right of OK : The kill switch stays active in every state until you deactivate it.
```

## What it does (and does not do)

- It monitors the **VPN exit IP**, seen through the VPN tunnel. It does **not** see your ISP or router IP.
- Every check request is bound to the VPN interface (`SO_BINDTODEVICE`) and carries a firewall mark.
  A small always-present nftables table (`roastnet_guard`) drops marked packets that do not leave through
  the VPN interface. If the VPN interface is missing or down, no socket is opened at all.
- The first IP is **never trusted**. Confirm it with `roastnet confirm-baseline IP` (or pin `expected_ip` in the config).
- A valid IP that differs from the baseline activates the kill switch. A failed check (timeout, bad response,
  tunnel down) is reported as `UNVERIFIED` and does **not** activate it (see Limitations).
- While active, `roastnet_kill` drops everything except loopback, the VPN endpoint, the daemon's own check
  (mark + user ID + VPN interface + service address + port) and the optional DHCP/ND traffic you enable.
  Existing connections are cut too. The tables stay in the kernel if the daemon stops.
- Only `deactivate` (by you) ends it. `deactivate` needs the exit IP to match the baseline again,
  or `--accept-ip IP` (new baseline), or `--force`.

## Build and run

```bash
cargo build --release                      # daemon and CLI
cargo build --release --features gui       # also the GUI (needs GTK4 development files)
cargo test                                 # unit tests
```

Run without installing (needs root or CAP_NET_ADMIN + CAP_NET_RAW, and `nft`):

```bash
cp config/roastnet.example.yaml /tmp/roastnet.yaml    # edit it first
target/release/roastnetd --check-config --config /tmp/roastnet.yaml
target/release/roastnetd --print-rules  --config /tmp/roastnet.yaml   # show the nftables rules, change nothing
sudo target/release/roastnetd --config /tmp/roastnet.yaml
target/release/roastnet --socket <socket from config> status
```

Commands: `status [--json]`, `activate`, `deactivate [--accept-ip IP | --force]`,
`confirm-baseline IP`, `recheck`, `check-config FILE`.

## Install (needs your approval: these steps change the system)

```bash
sudo install -m 0755 target/release/roastnetd target/release/roastnet /usr/local/bin/
sudo install -m 0755 target/release/roastnet-gui /usr/local/bin/        # optional
sudo install -Dm 0644 packaging/roastnet.sysusers /etc/sysusers.d/roastnet.conf && sudo systemd-sysusers
sudo install -Dm 0640 -g roastnet config/roastnet.example.yaml /etc/roastnet/roastnet.yaml   # then edit it
sudo install -Dm 0644 packaging/roastnetd.service /etc/systemd/system/roastnetd.service
sudo usermod -aG roastnet "$USER"          # and set daemon.socket_group: roastnet in the config
sudo systemctl daemon-reload && sudo systemctl enable --now roastnetd
roastnet status                            # then: roastnet confirm-baseline <observed IP>
```

Remove: `sudo systemctl disable --now roastnetd`, then
`sudo nft delete table inet roastnet_guard; sudo nft delete table inet roastnet_kill` (if present).
Stopping the service does **not** remove the tables on purpose.

## Packages

Pushing a tag `vX.Y.Z` (it must equal the version in `Cargo.toml`) runs `.github/workflows/release.yml`.
It builds a `.deb` (Ubuntu 24.04 build) and an Arch `.pkg.tar.zst`, and attaches both plus `SHA256SUMS` to a GitHub release.
The packages install the binaries to `/usr/bin`, the unit, the sysusers file and `/etc/roastnet/roastnet.yaml`.
They do **not** enable or start the service. Edit the config first, then `sudo systemctl enable --now roastnetd`.

## Tests

`tests/ns/run.sh` runs in a disposable user+network namespace and changes nothing on the host:

```bash
cargo build --bins --features gui
unshare -Urnm bash tests/ns/run.sh v4     # and: v6
```

It uses a veth pair as a stand-in for the VPN (**not a real VPN**), a local HTTPS server as the IP service,
and a foreign nftables table that must stay unchanged.

## Limitations

- **A dropped VPN is not a trigger.** The check is bound to the tunnel, so with the VPN down it fails and shows
  `UNVERIFIED`. Traffic can then leave on the normal connection, because the kill switch is not active.
  This follows the approved scope (one trigger: a confirmed exit IP change).
- Router/ISP public IP changes are invisible by design. Only one IP family is observed (that of `ip_check.address`).
- Detection delay: a change without a local network event is found at the next periodic check.
- Boot: the daemon restores an active kill switch when it starts, but there is a gap before it starts.
  Early-boot protection is not claimed.
- No generation-ID guard: another firewall tool that edits or deletes Roastnet's tables at the same moment
  can race with Roastnet. A privileged process can remove the tables. Roastnet does not defend against that.
- Raw packet sockets, root, XDP/BPF, bridged traffic and hardware offload are outside the protection.
- `roastnet_guard` and the kill rules match the fwmark `0x726f6173`. VPN software must not use the same mark.
- The check service is pinned by IP address; update `ip_check.address` if the service moves.
- Socket access is by file permission (group). There is no per-command authorization.
