#!/bin/bash
# Namespace integration tests. Run inside a user+network+mount namespace:
#   unshare -Urnm bash tests/ns/run.sh [v4|v6]
# Nothing here touches the host network. A veth pair simulates the VPN link (not a real VPN).
set -u
cd "$(dirname "$0")/../.."
ROOT=$PWD; BIN=$ROOT/target/debug; MODE=${1:-v4}
PASS=0; FAIL=0
pass(){ echo "PASS: $1"; PASS=$((PASS+1)); }
fail(){ echo "FAIL: $1 -- $2"; FAIL=$((FAIL+1)); }
expect(){ [ "$2" = "$3" ] && pass "$1" || fail "$1" "expected [$3], got [$2]"; }
rn(){ $BIN/roastnet --socket /run/roastnet/roastnet.sock "$@"; }
jf(){ rn status --json | python3 -c 'import sys,json; d=json.load(sys.stdin); print(eval("d"+sys.argv[1]))' "$1"; }
until_eq(){ # expression expected seconds
  for _ in $(seq $(( $3 * 5 ))); do [ "$(jf "$1" 2>/dev/null)" = "$2" ] && return 0; sleep 0.2; done; return 1; }
P(){ ip netns exec P "$@"; }
probe(){ python3 tests/ns/probe.py "$@"; }

mount -t tmpfs tmpfs /run; mkdir -p /run/netns /tmp/rn; rm -rf /tmp/rn/*; 
# ---- network: H (this namespace) and P (peer) ----
ip netns add P
ip link add up0 type veth peer name up0p; ip link set up0p netns P
ip link add tun0 type veth peer name tun0p; ip link set tun0p netns P
ip link set lo up; ip link set up0 up; ip link set tun0 up
ip addr add 192.0.2.2/24 dev up0; ip -6 addr add 2001:db8:1::2/64 dev up0 nodad
ip addr add 10.64.0.2/24 dev tun0; ip -6 addr add fd00:64::2/64 dev tun0 nodad
P bash -c '
 ip link set lo up; ip link set up0p up; ip link set tun0p up
 ip addr add 192.0.2.1/24 dev up0p; ip -6 addr add 2001:db8:1::1/64 dev up0p nodad
 ip addr add 10.64.0.1/24 dev tun0p; ip -6 addr add fd00:64::1/64 dev tun0p nodad
 ip addr add 198.51.100.7/32 dev lo; ip -6 addr add 2001:db8:100::7/128 dev lo nodad
 ip addr add 203.0.113.10/32 dev lo; ip -6 addr add 2001:db8:200::10/128 dev lo nodad
 ip route add 192.0.2.2 dev up0p; ip route add 10.64.0.2 dev tun0p
 ip -6 route add 2001:db8:1::2 dev up0p; ip -6 route add fd00:64::2 dev tun0p'
sysctl -qw net.ipv6.conf.all.forwarding=0 >/dev/null 2>&1
# Full-tunnel VPN routing: default through tun0, endpoint through the physical interface.
ip route add default via 10.64.0.1 dev tun0
ip route add 203.0.113.10/32 via 192.0.2.1 dev up0
ip -6 route add default via fd00:64::1 dev tun0
ip -6 route add 2001:db8:200::10/128 via 2001:db8:1::1 dev up0
# P needs routes back for the check/endpoint services: they answer on the interface the request came from.
# ---- certificates ----
cd /tmp/rn
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -subj /CN=testca -days 2 \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=keyCertSign >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout srv.key -out srv.csr -subj /CN=ip.test.local >/dev/null 2>&1
printf "subjectAltName=DNS:ip.test.local\nbasicConstraints=CA:FALSE\n" > ext.cnf
openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out srv.pem -days 2 -extfile ext.cnf >/dev/null 2>&1
cd "$ROOT"
echo "ip=203.0.113.50
mode=normal" > /tmp/rn/ctl
P python3 tests/ns/servers.py > /tmp/rn/servers.log 2>&1 &
for _ in $(seq 50); do grep -q READY /tmp/rn/servers.log && break; sleep 0.1; done

if [ "$MODE" = v6 ]; then CHK=2001:db8:100::7; EP=2001:db8:200::10; BLK=2001:db8:1::1; TUNBLK=fd00:64::1; STRM=fd00:64::1
else CHK=198.51.100.7; EP=203.0.113.10; BLK=192.0.2.1; TUNBLK=10.64.0.1; STRM=10.64.0.1; fi
cat > /tmp/rn/cfg.yaml <<CFG
version: "1.0.0"
vpn: { interface: tun0, endpoint: { address: "$EP", port: 51820, protocol: udp } }
ip_check: { host: ip.test.local, address: "$CHK", port: 443, path: /ip, interval_seconds: 30, timeout_seconds: 2, ca_file: /tmp/rn/ca.pem }
monitor: { debounce_ms: 300 }
daemon: { socket: /run/roastnet/roastnet.sock, state_file: /tmp/rn/state.json }
CFG

# ---- a foreign firewall table that must stay unchanged ----
nft add table inet foreign_x; nft add chain inet foreign_x c '{ type filter hook input priority 0; policy accept; }'
nft add rule inet foreign_x c tcp dport 9999 counter accept
nft add table ip foreign_nat; nft add chain ip foreign_nat p '{ type nat hook postrouting priority 100; }'
nft add rule ip foreign_nat p oifname "up0" masquerade
foreign(){ nft list table inet foreign_x; nft list table ip foreign_nat; }
FOREIGN_BEFORE=$(foreign)

start_daemon(){ $BIN/roastnetd --config /tmp/rn/cfg.yaml >> /tmp/rn/daemon.log 2>&1 & DPID=$!; 
  for _ in $(seq 50); do [ -S /run/roastnet/roastnet.sock ] && return 0; sleep 0.1; done; return 1; }

echo "=== $MODE: baseline and normal operation ==="
start_daemon && pass "daemon starts and opens its socket" || { fail "daemon start" "$(cat /tmp/rn/daemon.log)"; exit 1; }
until_eq '["verification"]' no_baseline 8
expect "first observation is NOT trusted (NO_BASELINE)" "$(jf '["verification"]')" no_baseline
expect "observed IP shown" "$(jf '["observed_ip"]')" 203.0.113.50
expect "no baseline before confirmation" "$(jf '["baseline_ip"]')" None
expect "guard table installed" "$(nft list table inet roastnet_guard >/dev/null 2>&1 && echo yes)" yes
rn confirm-baseline 203.0.113.99 >/dev/null 2>&1 && fail "confirm with the wrong IP" "accepted" || pass "confirm with the wrong IP is refused"
rn confirm-baseline 203.0.113.50 >/dev/null && pass "baseline confirmed by the user" || fail "confirm baseline" "refused"
expect "verification OK after confirmation" "$(jf '["verification"]')" ok
rn recheck >/dev/null; expect "public IP unchanged: kill switch stays inactive" "$(jf '["kill_switch_active"]')" False
expect "VPN interface information" "$(jf '["vpn"]["up"]')" True

echo "=== guard table ==="
expect "marked traffic outside the VPN interface is dropped" "$(probe tcp $BLK 8080 mark)" "FAILED TimeoutError"
echo "ip=203.0.113.50" > /dev/null
expect "unmarked traffic on the physical interface still works" "$(probe tcp $BLK 8080)" CONNECTED
expect "marked traffic through the VPN interface works" "$(probe tcp $TUNBLK 8080 mark)" CONNECTED

echo "=== failed checks are UNVERIFIED, not changes ==="
echo "ip=203.0.113.50
mode=garbage" > /tmp/rn/ctl; rn recheck >/dev/null
expect "invalid response -> UNVERIFIED" "$(jf '["verification"]')" unverified
expect "invalid response does not activate" "$(jf '["kill_switch_active"]')" False
echo "ip=203.0.113.50
mode=hang" > /tmp/rn/ctl; S=$(date +%s); rn recheck >/dev/null
expect "timeout -> UNVERIFIED" "$(jf '["verification"]')" unverified
[ $(( $(date +%s) - S )) -le 4 ] && pass "timeout is bounded (about 2 s)" || fail "timeout bound" "took too long"
expect "timeout does not activate" "$(jf '["kill_switch_active"]')" False
echo "ip=203.0.113.50
mode=normal" > /tmp/rn/ctl
ip link set tun0 down
P bash -c 'ip link set up0p up' # no-op, keeps P unchanged
python3 tests/ns/sniff.py up0p 4 > /tmp/rn/sniff.out 2>/dev/null & SP=$!
sleep 0.4; rn recheck >/dev/null; wait $SP
expect "VPN interface down -> UNVERIFIED" "$(jf '["verification"]')" unverified
grep -q "tunnel unavailable\|VPN tunnel unavailable" <<<"$(jf '["last_error"]')" && pass "reason is reported: tunnel unavailable" || fail "reason" "$(jf '["last_error"]')"
grep -q "$CHK" /tmp/rn/sniff.out && fail "no check traffic on the physical interface" "$(grep "$CHK" /tmp/rn/sniff.out | head -2)" || pass "VPN down: nothing for the check service was sent on the physical interface"
expect "VPN down does not activate the kill switch (by design, see README)" "$(jf '["kill_switch_active"]')" False
ip link set tun0 up; ip -6 addr add fd00:64::2/64 dev tun0 nodad 2>/dev/null; sleep 1   # IPv6 addresses are removed when a link goes down
ip route replace default via 192.0.2.1 dev up0 2>/dev/null; ip -6 route replace default via 2001:db8:1::1 dev up0 2>/dev/null   # VPN routes lost: default now uses the physical interface
python3 tests/ns/sniff.py up0p 4 > /tmp/rn/sniff2.out 2>/dev/null & SP=$!
sleep 0.4; rn recheck >/dev/null; wait $SP
grep -q "$CHK" /tmp/rn/sniff2.out && fail "VPN routes lost: no check traffic on physical interface" "$(grep "$CHK" /tmp/rn/sniff2.out | head -2)" || pass "VPN routes lost: the check never used the physical interface"
ip route replace default via 10.64.0.1 dev tun0; ip -6 route replace default via fd00:64::1 dev tun0
rn recheck >/dev/null; expect "back to OK after the tunnel returns" "$(jf '["verification"]')" ok

echo "=== existing connection, then confirmed IP change (event-driven) ==="
P rm -f /tmp/rn/count
probe stream $STRM 9000 14 & STREAM=$!
sleep 2; C1=$(P wc -c < /tmp/rn/count 2>/dev/null || wc -c < /tmp/rn/count); 
echo "ip=203.0.113.99
mode=normal" > /tmp/rn/ctl
S=$(date +%s.%N)
ip addr add 10.64.0.77/24 dev tun0   # a local event triggers the check (the periodic interval is 30 s)
until_eq '["kill_switch_active"]' True 8 && pass "changed exit IP activates the kill switch after a local event" || fail "activation" "$(rn status)"
echo "   (activation took $(python3 -c "import time;print(round(time.time()-$S,2))") s after the event)"
expect "verification MISMATCH" "$(jf '["verification"]')" mismatch
expect "kill table is present in the kernel" "$(jf '["kill_table_present"]')" True
grep -q "10.64.0.77" <<<"$(jf '["monitor"]["last_event"]')" && pass "netlink event was recorded" || fail "netlink event" "$(jf '["monitor"]["last_event"]')"
sleep 1; C2=$(wc -c < /tmp/rn/count); sleep 2; C3=$(wc -c < /tmp/rn/count)
[ "$C1" -gt 0 ] && [ "$C3" -eq "$C2" ] && pass "existing connection is blocked after activation (bytes stopped at $C3)" || fail "existing connection" "before=$C1 after=$C2 later=$C3"
kill $STREAM 2>/dev/null; wait $STREAM 2>/dev/null

echo "=== traffic while the kill switch is active ==="
expect "new TCP via the VPN interface is blocked" "$(probe tcp $TUNBLK 8080)" "FAILED TimeoutError"
expect "new TCP via the physical interface is blocked" "$(probe tcp $BLK 8080)" "FAILED TimeoutError"
for a in 10.64.0.1 192.0.2.1 fd00:64::1 2001:db8:1::1; do
  expect "IPv4 and IPv6 both blocked: $a" "$(probe tcp $a 8080)" "FAILED TimeoutError"; done
expect "loopback still works" "$(python3 -c "
import socket;s=socket.socket();s.bind(('127.0.0.1',0));s.listen(1);c=socket.socket();c.settimeout(1);c.connect(s.getsockname());print('CONNECTED')")" CONNECTED
expect "VPN endpoint traffic stays possible" "$(probe udp $EP 51820)" REPLY
expect "check service without the mark is blocked" "$(probe tcp $CHK 443)" "FAILED TimeoutError"
expect "check service with the mark is allowed (mark+uid+interface+destination)" "$(probe tcp $CHK 443 mark)" CONNECTED
expect "mark alone does not open other destinations" "$(probe tcp $TUNBLK 8080 mark)" "FAILED TimeoutError"
rn recheck >/dev/null
expect "daemon keeps verifying while active" "$(jf '["observed_ip"]')" 203.0.113.99
expect "foreign tables unchanged while active" "$(foreign)" "$FOREIGN_BEFORE"

echo "=== daemon termination ==="
kill -9 $DPID; wait $DPID 2>/dev/null; sleep 0.5
expect "kill table survives kill -9" "$(nft list table inet roastnet_kill >/dev/null 2>&1 && echo yes)" yes
expect "traffic still blocked after the daemon died" "$(probe tcp $TUNBLK 8080)" "FAILED TimeoutError"
expect "VPN endpoint rule still works after the daemon died" "$(probe udp $EP 51820)" REPLY
start_daemon; until_eq '["kill_switch_active"]' True 8 && pass "restart keeps the kill switch active (state file)" || fail "restart" "$(rn status)"
expect "baseline survives restart" "$(jf '["baseline_ip"]')" 203.0.113.50

echo "=== recovery needs an explicit user action ==="
rn deactivate >/dev/null 2>&1 && fail "plain deactivate with a changed IP" "accepted" || pass "deactivate is refused while the IP still differs"
expect "still active" "$(jf '["kill_switch_active"]')" True
rn deactivate --accept-ip 203.0.113.77 >/dev/null 2>&1 && fail "accept wrong IP" "accepted" || pass "accepting an IP that was not observed is refused"
echo "ip=203.0.113.50
mode=normal" > /tmp/rn/ctl
rn deactivate >/dev/null 2>&1 && pass "deactivate works once the exit IP matches the baseline again" || fail "deactivate" "$(rn status)"
expect "kill table removed" "$(nft list table inet roastnet_kill >/dev/null 2>&1 && echo yes || echo no)" no
expect "traffic through the VPN works again" "$(probe tcp $TUNBLK 8080)" CONNECTED
echo "ip=203.0.113.99
mode=normal" > /tmp/rn/ctl; rn recheck >/dev/null
expect "second change activates again" "$(jf '["kill_switch_active"]')" True
rn deactivate --accept-ip 203.0.113.99 >/dev/null && pass "deactivate --accept-ip accepts the new baseline" || fail "accept-ip" "$(rn status)"
expect "new baseline stored" "$(jf '["baseline_ip"]')" 203.0.113.99
expect "no re-activation after accepting" "$(jf '["kill_switch_active"]')" False

echo "=== CLI and GUI report the same state ==="
if [ -x $BIN/roastnet-gui ]; then
  A=$(rn status); B=$($BIN/roastnet-gui --socket /run/roastnet/roastnet.sock --print-status)
  expect "GUI view equals CLI view (kill switch inactive)" "$B" "$A"
  rn activate >/dev/null; A=$(rn status); B=$($BIN/roastnet-gui --socket /run/roastnet/roastnet.sock --print-status)
  expect "GUI view equals CLI view (kill switch active)" "$B" "$A"
  expect "GUI view shows ACTIVE" "$(grep -c 'Kill switch : ACTIVE' <<<"$B")" 1
  rn deactivate --force >/dev/null
else echo "SKIP: GUI binary not built"; fi
echo "=== manual control ===" 
rn activate >/dev/null; expect "manual activation" "$(jf '["kill_table_present"]')" True
rn deactivate --force >/dev/null; expect "manual deactivation (--force)" "$(jf '["kill_table_present"]')" False
rn activate >/dev/null; rn deactivate >/dev/null && pass "plain deactivate works when verified OK" || fail "manual deactivate" "$(rn status)"
expect "foreign tables unchanged at the end" "$(foreign)" "$FOREIGN_BEFORE"
expect "no ruleset flush: foreign tables still present" "$(nft list tables | grep -c foreign)" 2
kill $DPID 2>/dev/null; wait $DPID 2>/dev/null
echo "=== $MODE result: $PASS passed, $FAIL failed ==="
[ $FAIL -eq 0 ]
