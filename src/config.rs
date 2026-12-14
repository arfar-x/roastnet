//! YAML configuration: parsing and validation.
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Highest supported (and only supported) config schema major version.
pub const SUPPORTED_MAJOR: u64 = 1;

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Semantic version string of the config schema, for example "1.0.0".
    pub version: String,
    pub vpn: Vpn,
    pub ip_check: IpCheck,
    #[serde(default)]
    pub monitor: Monitor,
    #[serde(default)]
    pub kill_switch: KillSwitch,
    #[serde(default)]
    pub daemon: Daemon,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Vpn {
    pub interface: String,
    pub endpoint: Endpoint,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub address: IpAddr,
    pub port: u16,
    pub protocol: Proto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Udp,
    Tcp,
}

impl Proto {
    pub fn as_str(&self) -> &'static str {
        match self {
            Proto::Udp => "udp",
            Proto::Tcp => "tcp",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IpCheck {
    /// TLS server name and HTTP Host header.
    pub host: String,
    /// Pinned address of the service. The daemon never resolves a name.
    pub address: IpAddr,
    #[serde(default = "d_port")]
    pub port: u16,
    #[serde(default = "d_path")]
    pub path: String,
    #[serde(default = "d_interval")]
    pub interval_seconds: u64,
    #[serde(default = "d_timeout")]
    pub timeout_seconds: u64,
    /// Optional baseline pinned in the config. Counts as explicit user confirmation.
    #[serde(default)]
    pub expected_ip: Option<IpAddr>,
    /// Optional extra CA certificate (PEM) trusted for the check service.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Monitor {
    #[serde(default = "d_debounce")]
    pub debounce_ms: u64,
}

impl Default for Monitor {
    fn default() -> Self {
        Monitor { debounce_ms: d_debounce() }
    }
}

/// Minimum traffic that is allowed on non-VPN interfaces while the kill switch is active,
/// in addition to the VPN endpoint. All default to false.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KillSwitch {
    #[serde(default)]
    pub allow_dhcp4: bool,
    #[serde(default)]
    pub allow_dhcp6: bool,
    #[serde(default)]
    pub allow_ipv6_nd: bool,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Daemon {
    #[serde(default = "d_socket")]
    pub socket: PathBuf,
    /// Group that may use the socket. If unset, only the daemon's user may use it.
    #[serde(default)]
    pub socket_group: Option<String>,
    #[serde(default = "d_state")]
    pub state_file: PathBuf,
}

impl Default for Daemon {
    fn default() -> Self {
        Daemon { socket: d_socket(), socket_group: None, state_file: d_state() }
    }
}

fn d_port() -> u16 {
    443
}
fn d_path() -> String {
    "/".into()
}
fn d_interval() -> u64 {
    60
}
fn d_timeout() -> u64 {
    5
}
fn d_debounce() -> u64 {
    500
}
fn d_socket() -> PathBuf {
    "/run/roastnet/roastnet.sock".into()
}
fn d_state() -> PathBuf {
    "/var/lib/roastnet/state.json".into()
}

impl Config {
    pub fn load(path: &Path) -> Result<Config, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        Config::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Config, String> {
        let value: serde_yaml_ng::Value =
            serde_yaml_ng::from_str(text).map_err(|e| format!("YAML error: {e}"))?;
        match value.get("version") {
            Some(serde_yaml_ng::Value::String(_)) => {}
            Some(_) => return Err("`version` must be a quoted string, for example \"1.0.0\"".into()),
            None => return Err("missing `version`".into()),
        }
        let cfg: Config =
            serde_yaml_ng::from_value(value).map_err(|e| format!("config error: {e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        let parts: Vec<&str> = self.version.split('.').collect();
        let nums: Vec<Option<u64>> = parts.iter().map(|p| p.parse().ok()).collect();
        if parts.len() != 3 || nums.iter().any(|n| n.is_none()) {
            return Err(format!("`version` must look like \"1.0.0\", got {:?}", self.version));
        }
        if nums[0] != Some(SUPPORTED_MAJOR) {
            return Err(format!("unsupported config major version in {:?}", self.version));
        }
        if !valid_iface(&self.vpn.interface) {
            return Err(format!("invalid vpn.interface {:?}", self.vpn.interface));
        }
        let ep = &self.vpn.endpoint;
        if ep.port == 0 {
            return Err("vpn.endpoint.port must not be 0".into());
        }
        if ep.address.is_unspecified() || ep.address.is_multicast() || ep.address.is_loopback() {
            return Err("vpn.endpoint.address must be a unicast address".into());
        }
        let c = &self.ip_check;
        if !valid_host(&c.host) {
            return Err(format!("invalid ip_check.host {:?}", c.host));
        }
        if c.address.is_unspecified() || c.address.is_multicast() || c.address.is_loopback() {
            return Err("ip_check.address must be a unicast address".into());
        }
        if c.port == 0 {
            return Err("ip_check.port must not be 0".into());
        }
        if !c.path.starts_with('/') || !c.path.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err("ip_check.path must start with '/' and contain no spaces".into());
        }
        if !(1..=86_400).contains(&c.interval_seconds) {
            return Err("ip_check.interval_seconds must be 1..86400".into());
        }
        if !(1..=60).contains(&c.timeout_seconds) {
            return Err("ip_check.timeout_seconds must be 1..60".into());
        }
        if let Some(ip) = c.expected_ip {
            if ip.is_unspecified() || ip.is_multicast() {
                return Err("ip_check.expected_ip is not a valid address".into());
            }
        }
        if let Some(p) = &c.ca_file {
            if !p.is_absolute() {
                return Err("ip_check.ca_file must be an absolute path".into());
            }
        }
        if self.monitor.debounce_ms > 10_000 {
            return Err("monitor.debounce_ms must be 0..10000".into());
        }
        if !self.daemon.socket.is_absolute() || !self.daemon.state_file.is_absolute() {
            return Err("daemon.socket and daemon.state_file must be absolute paths".into());
        }
        if let Some(g) = &self.daemon.socket_group {
            if g.is_empty() || !g.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b)) {
                return Err(format!("invalid daemon.socket_group {g:?}"));
            }
        }
        Ok(())
    }
}

/// Interface names are put into nftables rules, so the character set is strict.
pub fn valid_iface(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && s != "lo"
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}

fn valid_host(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('.')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: &str = r#"
version: "1.0.0"
vpn:
  interface: wg0
  endpoint: { address: "203.0.113.10", port: 51820, protocol: udp }
ip_check:
  host: ip.example.org
  address: "198.51.100.7"
"#;

    #[test]
    fn minimal_config_has_defaults() {
        let c = Config::parse(OK).unwrap();
        assert_eq!(c.ip_check.port, 443);
        assert_eq!(c.ip_check.interval_seconds, 60);
        assert!(!c.kill_switch.allow_dhcp4);
        assert_eq!(c.monitor.debounce_ms, 500);
    }

    #[test]
    fn version_must_be_a_string() {
        let bad = OK.replace("\"1.0.0\"", "1.0");
        assert!(Config::parse(&bad).unwrap_err().contains("quoted string"));
        let bad = OK.replace("\"1.0.0\"", "1");
        assert!(Config::parse(&bad).is_err());
    }

    #[test]
    fn rejects_bad_versions_and_unknown_keys() {
        assert!(Config::parse(&OK.replace("1.0.0", "2.0.0")).is_err());
        assert!(Config::parse(&OK.replace("1.0.0", "1.0")).is_err());
        assert!(Config::parse(&format!("{OK}extra: 1\n")).is_err());
        assert!(Config::parse(&OK.replace("  host: ip.example.org", "  host: ip.example.org\n  bogus: 1")).is_err());
    }

    #[test]
    fn rejects_unsafe_values() {
        assert!(Config::parse(&OK.replace("wg0", "wg0; flush ruleset")).is_err());
        assert!(Config::parse(&OK.replace("wg0", "lo")).is_err());
        assert!(Config::parse(&OK.replace("203.0.113.10", "0.0.0.0")).is_err());
        assert!(Config::parse(&OK.replace("198.51.100.7", "not-an-ip")).is_err());
        assert!(Config::parse(&format!("{OK}  path: \"/a b\"\n")).is_err());
        assert!(Config::parse(&format!("{OK}  interval_seconds: 0\n")).is_err());
    }

    #[test]
    fn rejects_missing_and_duplicate() {
        assert!(Config::parse("vpn: {}").is_err());
        assert!(Config::parse(&OK.replace("version: \"1.0.0\"\n", "")).is_err());
        assert!(Config::parse(&OK.replace("  host: ip.example.org", "  host: a\n  host: b")).is_err());
    }
}
