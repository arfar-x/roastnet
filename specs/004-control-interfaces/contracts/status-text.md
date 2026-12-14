# Contract: Status Text

Lines, in this order (labels are fixed width as shown):

```text
Kill switch : <ACTIVE | inactive | ACTIVE REQUESTED, BUT KERNEL TABLE IS MISSING | inactive requested, but kernel table is present>
Verification: <OK | UNVERIFIED | NO_BASELINE | MISMATCH>
Observed IP : <ip | ->
Baseline IP : <ip | not confirmed>[ (pinned in config)]
IP source   : <text | ->
Last error  : <text>                  (only if present)
Firewall err: <text>                  (only if present)
VPN         : <iface> exists=<bool> up=<bool>
VPN addrs   : <comma list | ->
Default rte : <semicolon list | ->
Monitor     : running=<bool> events=<n> last_event=<text | ->
Checks      : <n> run, last at unix <t | ->
Daemon      : roastnetd <version> pid=<n> uid=<n> started unix <t>
```
