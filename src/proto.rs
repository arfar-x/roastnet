//! Unix socket protocol (JSON lines, version 1) and the shared status view.
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};
use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

pub const PROTOCOL_VERSION: u32 = 1;
pub const DEFAULT_SOCKET: &str = "/run/roastnet/roastnet.sock";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub v: u32,
    #[serde(flatten)]
    pub cmd: Cmd,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Cmd {
    Status,
    Subscribe,
    Activate,
    Deactivate {
        #[serde(default)]
        accept_ip: Option<IpAddr>,
        #[serde(default)]
        force: bool,
    },
    ConfirmBaseline {
        ip: IpAddr,
    },
    Recheck,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reply {
    pub v: u32,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<Status>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<Event>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub kind: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verification {
    /// Observed IP equals the confirmed baseline.
    Ok,
    /// The last check failed. Nothing is known about the exit IP.
    Unverified,
    /// A valid IP was observed but no baseline is confirmed yet.
    NoBaseline,
    /// A valid IP differs from the confirmed baseline.
    Mismatch,
}

impl Verification {
    pub fn label(&self) -> &'static str {
        match self {
            Verification::Ok => "OK",
            Verification::Unverified => "UNVERIFIED",
            Verification::NoBaseline => "NO_BASELINE",
            Verification::Mismatch => "MISMATCH",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VpnInfo {
    pub interface: String,
    pub exists: bool,
    pub up: bool,
    pub addresses: Vec<String>,
    pub default_routes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MonitorInfo {
    pub running: bool,
    pub events_seen: u64,
    pub last_event: Option<String>,
    pub checks_run: u64,
    pub last_check_unix: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DaemonInfo {
    pub version: String,
    pub pid: u32,
    pub uid: u32,
    pub started_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Status {
    /// The state the daemon wants (persisted).
    pub kill_switch_active: bool,
    /// What the kernel has right now (the kill table exists).
    pub kill_table_present: bool,
    pub verification: Verification,
    pub observed_ip: Option<String>,
    pub baseline_ip: Option<String>,
    pub baseline_pinned_in_config: bool,
    /// Where the observed IP comes from: check service, address and the VPN interface used.
    #[serde(default)]
    pub ip_source: String,
    pub last_error: Option<String>,
    pub firewall_error: Option<String>,
    pub vpn: VpnInfo,
    pub monitor: MonitorInfo,
    pub daemon: DaemonInfo,
}

/// Text view shared by the CLI and the GUI, so that both show the same state.
pub fn format_status(s: &Status) -> String {
    let mut o = String::new();
    let kill = match (s.kill_switch_active, s.kill_table_present) {
        (true, true) => "ACTIVE".to_string(),
        (false, false) => "inactive".to_string(),
        (true, false) => "ACTIVE REQUESTED, BUT KERNEL TABLE IS MISSING".to_string(),
        (false, true) => "inactive requested, but kernel table is present".to_string(),
    };
    o += &format!("Kill switch : {kill}\n");
    o += &format!("Verification: {}\n", s.verification.label());
    o += &format!("Observed IP : {}\n", s.observed_ip.as_deref().unwrap_or("-"));
    let pin = if s.baseline_pinned_in_config { " (pinned in config)" } else { "" };
    o += &format!("Baseline IP : {}{pin}\n", s.baseline_ip.as_deref().unwrap_or("not confirmed"));
    o += &format!("IP source   : {}\n", if s.ip_source.is_empty() { "-" } else { &s.ip_source });
    if let Some(e) = &s.last_error {
        o += &format!("Last error  : {e}\n");
    }
    if let Some(e) = &s.firewall_error {
        o += &format!("Firewall err: {e}\n");
    }
    let v = &s.vpn;
    o += &format!(
        "VPN         : {} exists={} up={}\n",
        v.interface, v.exists, v.up
    );
    o += &format!("VPN addrs   : {}\n", if v.addresses.is_empty() { "-".into() } else { v.addresses.join(", ") });
    o += &format!("Default rte : {}\n", if v.default_routes.is_empty() { "-".into() } else { v.default_routes.join("; ") });
    let m = &s.monitor;
    o += &format!(
        "Monitor     : running={} events={} last_event={}\n",
        m.running,
        m.events_seen,
        m.last_event.as_deref().unwrap_or("-")
    );
    o += &format!(
        "Checks      : {} run, last at unix {}\n",
        m.checks_run,
        m.last_check_unix.map(|t| t.to_string()).unwrap_or_else(|| "-".into())
    );
    o += &format!(
        "Daemon      : roastnetd {} pid={} uid={} started unix {}\n",
        s.daemon.version, s.daemon.pid, s.daemon.uid, s.daemon.started_unix
    );
    o
}

fn connect(socket: &Path) -> Result<UnixStream, String> {
    UnixStream::connect(socket).map_err(|e| format!("cannot connect to {}: {e} (is roastnetd running?)", socket.display()))
}

fn send(stream: &mut UnixStream, cmd: Cmd) -> Result<(), String> {
    let req = Request { v: PROTOCOL_VERSION, cmd };
    let mut line = serde_json::to_string(&req).map_err(|e| e.to_string())?;
    line.push('\n');
    stream.write_all(line.as_bytes()).map_err(|e| format!("write failed: {e}"))
}

fn parse_reply(line: &str) -> Result<Reply, String> {
    let r: Reply = serde_json::from_str(line).map_err(|e| format!("bad reply: {e}"))?;
    if r.v != PROTOCOL_VERSION {
        return Err(format!("unsupported protocol version {}", r.v));
    }
    Ok(r)
}

/// One request, one reply. Returns the status carried in the reply.
pub fn request(socket: &Path, cmd: Cmd) -> Result<Status, String> {
    let mut stream = connect(socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    send(&mut stream, cmd)?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).map_err(|e| format!("read failed: {e}"))?;
    if line.is_empty() {
        return Err("daemon closed the connection".into());
    }
    let r = parse_reply(&line)?;
    if !r.ok {
        return Err(r.error.unwrap_or_else(|| "unknown error".into()));
    }
    r.status.ok_or_else(|| "reply has no status".to_string())
}

/// Opens a subscription. The callback gets every reply line until it returns false or the stream ends.
pub fn subscribe(socket: &Path, mut on_reply: impl FnMut(Reply) -> bool) -> Result<(), String> {
    let mut stream = connect(socket)?;
    send(&mut stream, Cmd::Subscribe)?;
    for line in BufReader::new(stream).lines() {
        let line = line.map_err(|e| format!("read failed: {e}"))?;
        if !on_reply(parse_reply(&line)?) {
            return Ok(());
        }
    }
    Err("daemon closed the connection".into())
}
