//! nftables enforcement. Roastnet owns exactly two tables and touches nothing else.
//!  - `inet roastnet_guard`: always present while the daemon runs. It drops packets that carry
//!    the check mark and do not leave through the VPN interface.
//!  - `inet roastnet_kill`: exists only while the kill switch is active.
use crate::checker::CHECK_MARK;
use crate::config::Config;
use std::io::Write;
use std::net::IpAddr;
use std::process::{Command, Stdio};

pub const GUARD_TABLE: &str = "roastnet_guard";
pub const KILL_TABLE: &str = "roastnet_kill";
/// Every table that Roastnet creates carries this comment. A table without it is never touched.
pub const MARKER: &str = "roastnet-v1";

fn fam(ip: &IpAddr) -> &'static str {
    if ip.is_ipv4() {
        "ip"
    } else {
        "ip6"
    }
}

pub fn guard_rules(cfg: &Config) -> String {
    let v = &cfg.vpn.interface;
    format!(
        "create table inet {GUARD_TABLE} {{\n  comment \"{MARKER}\"\n  chain output {{\n    type filter hook output priority -150; policy accept;\n    meta mark {CHECK_MARK:#x} oifname != {{ \"{v}\", \"lo\" }} drop\n  }}\n}}\n"
    )
}

/// Rules of the kill table. `uid` is the user ID of the daemon.
pub fn kill_rules(cfg: &Config, uid: u32) -> String {
    let v = &cfg.vpn.interface;
    let ck = &cfg.ip_check;
    let ep = &cfg.vpn.endpoint;
    let ks = &cfg.kill_switch;
    let proto = ep.protocol.as_str();
    let mut out = String::new();
    let mut inp = String::new();
    let mut o = |s: String| {
        out.push_str("    ");
        out.push_str(&s);
        out.push('\n');
    };
    // Output.
    o("oifname \"lo\" accept".into());
    // IP check: mark, user, VPN interface, service address and port must all match.
    o(format!(
        "meta mark {CHECK_MARK:#x} meta skuid {uid} oifname \"{v}\" {} daddr {} tcp dport {} accept",
        fam(&ck.address), ck.address, ck.port
    ));
    // VPN endpoint on any non-VPN interface.
    o(format!("oifname != \"{v}\" {} daddr {} {proto} dport {} accept", fam(&ep.address), ep.address, ep.port));
    if ks.allow_dhcp4 {
        o(format!("oifname != \"{v}\" ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept"));
    }
    if ks.allow_dhcp6 {
        o(format!("oifname != \"{v}\" ip6 saddr fe80::/10 ip6 daddr ff02::1:2 udp sport 546 udp dport 547 accept"));
    }
    if ks.allow_ipv6_nd {
        o(format!("oifname != \"{v}\" ip6 hoplimit 255 icmpv6 code 0 icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} accept"));
        o(format!("oifname != \"{v}\" ip6 hoplimit 255 ip6 daddr ff02::2 icmpv6 code 0 icmpv6 type nd-router-solicit accept"));
        o(format!("oifname != \"{v}\" ip6 hoplimit 1 ip6 saddr {{ ::, fe80::/10 }} ip6 daddr ff02::/16 exthdr hbh exists icmpv6 type {{ mld-listener-report, mld-listener-done, mld2-listener-report }} accept"));
    }
    drop(o);
    let mut i = |s: String| {
        inp.push_str("    ");
        inp.push_str(&s);
        inp.push('\n');
    };
    // Input. Only replies inside flows that the allowed output rules started.
    i("iifname \"lo\" accept".into());
    i(format!(
        "iifname \"{v}\" {} saddr {} tcp sport {} ct state established accept",
        fam(&ck.address), ck.address, ck.port
    ));
    i(format!(
        "iifname != \"{v}\" {} saddr {} {proto} sport {} ct state established accept",
        fam(&ep.address), ep.address, ep.port
    ));
    if ks.allow_dhcp4 {
        i(format!("iifname != \"{v}\" ip saddr != 255.255.255.255 udp sport 67 udp dport 68 accept"));
    }
    if ks.allow_dhcp6 {
        i(format!("iifname != \"{v}\" ip6 saddr fe80::/10 ip6 daddr {{ fe80::/10, ff02::1 }} udp sport 547 udp dport 546 accept"));
    }
    if ks.allow_ipv6_nd {
        i(format!("iifname != \"{v}\" ip6 hoplimit 255 ip6 saddr :: ip6 daddr ff02::1:ff00:0/104 icmpv6 code 0 icmpv6 type nd-neighbor-solicit accept"));
        i(format!("iifname != \"{v}\" ip6 hoplimit 255 ip6 saddr != :: icmpv6 code 0 icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} accept"));
        i(format!("iifname != \"{v}\" ip6 hoplimit 255 ip6 saddr fe80::/10 icmpv6 code 0 icmpv6 type nd-router-advert accept"));
        i(format!("iifname != \"{v}\" ip6 hoplimit 1 ip6 saddr fe80::/10 ip6 daddr ff02::/16 exthdr hbh exists icmpv6 type mld-listener-query accept"));
    }
    // Path MTU errors for the endpoint flow, only when related to a tracked flow.
    i(format!("iifname != \"{v}\" ct state related icmp type destination-unreachable icmp code frag-needed accept"));
    i(format!("iifname != \"{v}\" ct state related icmpv6 type packet-too-big accept"));
    drop(i);
    format!(
        "create table inet {KILL_TABLE} {{\n  comment \"{MARKER}\"\n  chain output {{\n    type filter hook output priority -150; policy drop;\n{out}  }}\n  chain input {{\n    type filter hook input priority -150; policy drop;\n{inp}  }}\n  chain forward {{\n    type filter hook forward priority -150; policy drop;\n  }}\n}}\n"
    )
}

fn nft(args: &[&str], stdin: Option<&str>) -> Result<(bool, String, String), String> {
    let mut cmd = Command::new("nft");
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().map_err(|e| format!("cannot run nft: {e}"))?;
    if let Some(s) = stdin {
        child.stdin.take().unwrap().write_all(s.as_bytes()).map_err(|e| format!("nft stdin: {e}"))?;
    }
    let out = child.wait_with_output().map_err(|e| format!("nft: {e}"))?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    ))
}

#[derive(Debug, PartialEq)]
pub enum TableState {
    Missing,
    Ours,
    Foreign,
}

pub fn table_state(name: &str) -> Result<TableState, String> {
    let (ok, out, err) = nft(&["list", "table", "inet", name], None)?;
    if ok {
        let ours = out.contains(&format!("comment \"{MARKER}\""));
        return Ok(if ours { TableState::Ours } else { TableState::Foreign });
    }
    if err.contains("No such file or directory") {
        Ok(TableState::Missing)
    } else {
        Err(format!("nft list table {name}: {}", err.trim()))
    }
}

fn apply(rules: &str) -> Result<(), String> {
    let (ok, _, err) = nft(&["-f", "-"], Some(rules))?;
    if ok {
        Ok(())
    } else {
        Err(err.trim().to_string())
    }
}

pub struct Firewall {
    cfg: Config,
    uid: u32,
}

impl Firewall {
    pub fn new(cfg: Config, uid: u32) -> Firewall {
        Firewall { cfg, uid }
    }

    /// Checks that nft works and that no foreign table uses a reserved name.
    pub fn preflight(&self) -> Result<(), String> {
        for t in [GUARD_TABLE, KILL_TABLE] {
            if table_state(t)? == TableState::Foreign {
                return Err(format!("table inet {t} exists but is not owned by Roastnet; refusing to start"));
            }
        }
        Ok(())
    }

    /// Installs the guard table. An existing Roastnet guard table is replaced in one batch.
    pub fn ensure_guard(&self) -> Result<(), String> {
        let rules = guard_rules(&self.cfg);
        match table_state(GUARD_TABLE)? {
            TableState::Foreign => Err(format!("table inet {GUARD_TABLE} is not owned by Roastnet")),
            TableState::Ours => apply(&format!("delete table inet {GUARD_TABLE}\n{rules}")),
            TableState::Missing => apply(&rules),
        }
    }

    pub fn kill_present(&self) -> Result<bool, String> {
        match table_state(KILL_TABLE)? {
            TableState::Missing => Ok(false),
            TableState::Ours => Ok(true),
            TableState::Foreign => Err(format!("table inet {KILL_TABLE} is not owned by Roastnet")),
        }
    }

    pub fn activate(&self) -> Result<(), String> {
        match table_state(KILL_TABLE)? {
            TableState::Ours => Ok(()),
            TableState::Foreign => Err(format!("table inet {KILL_TABLE} is not owned by Roastnet")),
            TableState::Missing => apply(&kill_rules(&self.cfg, self.uid)),
        }
    }

    pub fn deactivate(&self) -> Result<(), String> {
        match table_state(KILL_TABLE)? {
            TableState::Missing => Ok(()),
            TableState::Foreign => Err(format!("table inet {KILL_TABLE} is not owned by Roastnet")),
            TableState::Ours => apply(&format!("delete table inet {KILL_TABLE}\n")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        Config::parse(
            r#"
version: "1.0.0"
vpn: { interface: wg0, endpoint: { address: "203.0.113.10", port: 51820, protocol: udp } }
ip_check: { host: ip.example.org, address: "2001:db8:100::7" }
kill_switch: { allow_dhcp4: true, allow_dhcp6: true, allow_ipv6_nd: true }
"#,
        )
        .unwrap()
    }

    #[test]
    fn rules_never_flush_or_touch_other_tables() {
        let c = cfg();
        for r in [kill_rules(&c, 1000), guard_rules(&c)] {
            assert!(!r.contains("flush"));
            assert!(r.starts_with("create table inet roastnet_"));
            assert!(r.contains("comment \"roastnet-v1\""));
            assert_eq!(r.matches("table inet").count(), 1);
        }
    }

    #[test]
    fn check_exemption_needs_mark_user_interface_and_destination() {
        let r = kill_rules(&cfg(), 1000);
        assert!(r.contains("meta mark 0x726f6173 meta skuid 1000 oifname \"wg0\" ip6 daddr 2001:db8:100::7 tcp dport 443 accept"));
        // The only broad rules are the loopback ones.
        assert!(!r.contains("policy accept"));
        assert_eq!(r.matches("policy drop").count(), 3);
    }

    #[test]
    fn optional_traffic_is_off_by_default() {
        let mut c = cfg();
        c.kill_switch = Default::default();
        let r = kill_rules(&c, 0);
        assert!(!r.contains("dport 67") && !r.contains("nd-") && !r.contains("547"));
        assert!(r.contains("udp dport 51820"));
    }
}
