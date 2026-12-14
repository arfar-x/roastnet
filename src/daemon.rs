//! The daemon: event loop, firewall control and the Unix socket server.
use crate::checker::Checker;
use crate::config::Config;
use crate::firewall::Firewall;
use crate::monitor;
use crate::netinfo;
use crate::proto::*;
use crate::state::{Action, Machine, Persisted};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

pub enum Msg {
    Net(String),
    Tick,
    Cmd(Cmd, Sender<Result<(), String>>),
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn log(msg: &str) {
    eprintln!("[{}] {msg}", now());
}

struct Core {
    cfg: Config,
    machine: Machine,
    kill_present: bool,
    fw_error: Option<String>,
    monitor_running: bool,
    events: u64,
    last_event: Option<String>,
    checks: u64,
    last_check: Option<u64>,
    started: u64,
}

impl Core {
    fn status(&self) -> Status {
        let st = netinfo::iface_state(&self.cfg.vpn.interface);
        let m = &self.machine;
        Status {
            kill_switch_active: m.kill_active,
            kill_table_present: self.kill_present,
            verification: m.verification,
            observed_ip: m.observed.map(|i| i.to_string()),
            baseline_ip: m.baseline.map(|i| i.to_string()),
            baseline_pinned_in_config: m.baseline_pinned,
            ip_source: format!(
                "https://{}{} at {} through {}",
                self.cfg.ip_check.host,
                self.cfg.ip_check.path,
                std::net::SocketAddr::new(self.cfg.ip_check.address, self.cfg.ip_check.port),
                self.cfg.vpn.interface
            ),
            last_error: m.last_error.clone(),
            firewall_error: self.fw_error.clone(),
            vpn: VpnInfo {
                interface: self.cfg.vpn.interface.clone(),
                exists: st.exists,
                up: st.up,
                addresses: st.addresses,
                default_routes: netinfo::default_routes(),
            },
            monitor: MonitorInfo {
                running: self.monitor_running,
                events_seen: self.events,
                last_event: self.last_event.clone(),
                checks_run: self.checks,
                last_check_unix: self.last_check,
            },
            daemon: DaemonInfo {
                version: env!("CARGO_PKG_VERSION").to_string(),
                pid: std::process::id(),
                uid: unsafe { libc::getuid() },
                started_unix: self.started,
            },
        }
    }
}

struct Shared {
    core: Mutex<Core>,
    subs: Mutex<Vec<Sender<String>>>,
}

impl Shared {
    fn status(&self) -> Status {
        self.core.lock().unwrap().status()
    }

    fn publish(&self, kind: &str, message: &str) {
        log(&format!("{kind}: {message}"));
        let reply = Reply {
            v: PROTOCOL_VERSION,
            ok: true,
            error: None,
            status: Some(self.status()),
            event: Some(Event { kind: kind.into(), message: message.into() }),
        };
        let line = serde_json::to_string(&reply).unwrap_or_default();
        self.subs.lock().unwrap().retain(|s| s.send(line.clone()).is_ok());
    }
}

struct Engine {
    shared: Arc<Shared>,
    checker: Checker,
    fw: Firewall,
    state_path: std::path::PathBuf,
}

impl Engine {
    fn persist(&self) {
        let p = self.shared.core.lock().unwrap().machine.persisted();
        if let Err(e) = p.save(&self.state_path) {
            log(&format!("cannot save state: {e}"));
            self.shared.core.lock().unwrap().fw_error = Some(format!("cannot save state: {e}"));
        }
    }

    fn activate_fw(&self) -> Result<(), String> {
        let r = self.fw.activate();
        let mut c = self.shared.core.lock().unwrap();
        match &r {
            Ok(()) => {
                c.kill_present = true;
                c.fw_error = None;
            }
            Err(e) => c.fw_error = Some(format!("kill switch activation failed: {e}")),
        }
        r
    }

    /// Makes the kernel match the wanted state. Never removes protection that the state wants.
    fn reconcile(&self) {
        let want = self.shared.core.lock().unwrap().machine.kill_active;
        match self.fw.kill_present() {
            Ok(present) => {
                self.shared.core.lock().unwrap().kill_present = present;
                if want && !present {
                    log("kill table missing while the kill switch is active; re-creating it");
                    if self.activate_fw().is_ok() {
                        self.shared.publish("kill_restored", "the kill table was missing and was created again");
                    }
                } else if !want && present {
                    // Fail closed: a Roastnet kill table exists, so treat the switch as active.
                    self.shared.core.lock().unwrap().machine.kill_active = true;
                    self.persist();
                    self.shared.publish("kill_adopted", "a Roastnet kill table exists; the kill switch is marked active");
                }
            }
            Err(e) => self.shared.core.lock().unwrap().fw_error = Some(e),
        }
    }

    fn do_check(&mut self) {
        let r = self.checker.check();
        let (before, action, after) = {
            let mut c = self.shared.core.lock().unwrap();
            let before = (c.machine.verification, c.machine.observed);
            c.checks += 1;
            c.last_check = Some(now());
            let action = c.machine.on_check(r);
            (before, action, (c.machine.verification, c.machine.observed, c.machine.last_error.clone()))
        };
        if action == Action::Activate {
            // Persist first, so that a crash or reboot still ends with the kill switch active.
            self.persist();
            let res = self.activate_fw();
            let msg = format!(
                "exit IP changed to {} (baseline {}); kill switch activated{}",
                after.1.map(|i| i.to_string()).unwrap_or_default(),
                self.shared.core.lock().unwrap().machine.baseline.map(|i| i.to_string()).unwrap_or_default(),
                res.err().map(|e| format!(" (FIREWALL ERROR: {e})")).unwrap_or_default()
            );
            self.shared.publish("kill_activated", &msg);
        } else if before.0 != after.0 || before.1 != after.1 {
            match after.0 {
                Verification::Unverified => {
                    self.shared.publish("unverified", &format!("verification failed: {}", after.2.unwrap_or_default()))
                }
                _ => self.shared.publish(
                    "check",
                    &format!("{} (observed {})", after.0.label(), after.1.map(|i| i.to_string()).unwrap_or_default()),
                ),
            }
        }
        self.reconcile();
    }

    fn command(&mut self, cmd: Cmd) -> Result<(), String> {
        match cmd {
            Cmd::Recheck => {
                self.do_check();
                Ok(())
            }
            Cmd::Activate => {
                self.shared.core.lock().unwrap().machine.activate_manual();
                self.persist();
                let r = self.activate_fw();
                self.shared.publish("kill_activated", "manual activation");
                r
            }
            Cmd::ConfirmBaseline { ip } => {
                self.shared.core.lock().unwrap().machine.confirm_baseline(ip)?;
                self.persist();
                self.shared.publish("baseline_confirmed", &format!("baseline confirmed: {ip}"));
                Ok(())
            }
            Cmd::Deactivate { accept_ip, force } => {
                let active = self.shared.core.lock().unwrap().machine.kill_active;
                if active && !force {
                    self.do_check(); // fresh evidence before the decision
                }
                self.shared.core.lock().unwrap().machine.deactivate(accept_ip, force)?;
                if !active {
                    return Ok(());
                }
                if let Err(e) = self.fw.deactivate() {
                    self.shared.core.lock().unwrap().machine.kill_active = true;
                    self.shared.core.lock().unwrap().fw_error = Some(format!("deactivation failed: {e}"));
                    return Err(format!("firewall: {e}"));
                }
                {
                    let mut c = self.shared.core.lock().unwrap();
                    c.kill_present = false;
                    c.fw_error = None;
                }
                self.persist();
                self.shared.publish("kill_deactivated", "kill switch deactivated by the user");
                Ok(())
            }
            Cmd::Status | Cmd::Subscribe => Ok(()),
        }
    }
}

fn bind_socket(cfg: &Config) -> Result<UnixListener, String> {
    let path = &cfg.daemon.socket;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    }
    if path.exists() {
        if UnixStream::connect(path).is_ok() {
            return Err(format!("another daemon is already listening on {}", path.display()));
        }
        std::fs::remove_file(path).map_err(|e| format!("remove stale socket: {e}"))?;
    }
    let old = unsafe { libc::umask(0o177) };
    let l = UnixListener::bind(path);
    unsafe { libc::umask(old) };
    let l = l.map_err(|e| format!("bind {}: {e}", path.display()))?;
    if let Some(g) = &cfg.daemon.socket_group {
        let c = std::ffi::CString::new(g.as_str()).map_err(|e| e.to_string())?;
        let gr = unsafe { libc::getgrnam(c.as_ptr()) };
        if gr.is_null() {
            return Err(format!("group {g:?} does not exist"));
        }
        let gid = unsafe { (*gr).gr_gid };
        let p = std::ffi::CString::new(path.to_string_lossy().as_bytes()).map_err(|e| e.to_string())?;
        if unsafe { libc::chown(p.as_ptr(), u32::MAX, gid) } != 0 {
            return Err(format!("chown socket: {}", std::io::Error::last_os_error()));
        }
        unsafe { libc::chmod(p.as_ptr(), 0o660) };
    }
    Ok(l)
}

fn reply_line(r: &Reply) -> String {
    let mut s = serde_json::to_string(r).unwrap_or_default();
    s.push('\n');
    s
}

fn err_reply(msg: &str) -> Reply {
    Reply { v: PROTOCOL_VERSION, ok: false, error: Some(msg.into()), status: None, event: None }
}

fn handle_conn(stream: UnixStream, shared: Arc<Shared>, tx: Sender<Msg>) {
    stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(5))).ok();
    let mut out = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut line = String::new();
    // Requests are small. Reading is capped so that a client cannot send endless data.
    if BufReader::new(stream.take(4096)).read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    let req: Request = match serde_json::from_str(&line) {
        Ok(r) => r,
        Err(e) => {
            let _ = out.write_all(reply_line(&err_reply(&format!("bad request: {e}"))).as_bytes());
            return;
        }
    };
    if req.v != PROTOCOL_VERSION {
        let _ = out.write_all(reply_line(&err_reply(&format!("unsupported protocol version {}", req.v))).as_bytes());
        return;
    }
    let ok_status = |shared: &Shared| Reply { v: PROTOCOL_VERSION, ok: true, error: None, status: Some(shared.status()), event: None };
    match req.cmd {
        Cmd::Status => {
            let _ = out.write_all(reply_line(&ok_status(&shared)).as_bytes());
        }
        Cmd::Subscribe => {
            let (stx, srx) = mpsc::channel::<String>();
            shared.subs.lock().unwrap().push(stx);
            if out.write_all(reply_line(&ok_status(&shared)).as_bytes()).is_err() {
                return;
            }
            while let Ok(l) = srx.recv() {
                if out.write_all(l.as_bytes()).and_then(|_| out.write_all(b"\n")).is_err() {
                    break;
                }
            }
        }
        cmd => {
            let (rtx, rrx) = mpsc::channel();
            if tx.send(Msg::Cmd(cmd, rtx)).is_err() {
                let _ = out.write_all(reply_line(&err_reply("daemon is stopping")).as_bytes());
                return;
            }
            let r = match rrx.recv_timeout(Duration::from_secs(60)) {
                Ok(Ok(())) => ok_status(&shared),
                Ok(Err(e)) => err_reply(&e),
                Err(_) => err_reply("the daemon did not answer in time"),
            };
            let _ = out.write_all(reply_line(&r).as_bytes());
        }
    }
}

pub fn run(config_path: &Path) -> Result<(), String> {
    let cfg = Config::load(config_path)?;
    let uid = unsafe { libc::getuid() };
    let started = now();

    let (persisted, damaged) = Persisted::load(&cfg.daemon.state_file);
    let mut machine = Machine::new(&persisted, cfg.ip_check.expected_ip);
    if let Some(d) = damaged {
        log(&d);
        machine.last_error = Some(d);
    }

    let fw = Firewall::new(cfg.clone(), uid);
    fw.preflight()?;
    fw.ensure_guard()?;
    let checker = Checker::new(&cfg)?;
    let nl = monitor::open().map_err(|e| format!("cannot open netlink socket: {e}"))?;

    let shared = Arc::new(Shared {
        core: Mutex::new(Core {
            cfg: cfg.clone(),
            machine,
            kill_present: false,
            fw_error: None,
            monitor_running: true,
            events: 0,
            last_event: None,
            checks: 0,
            last_check: None,
            started,
        }),
        subs: Mutex::new(Vec::new()),
    });
    let mut engine = Engine { shared: shared.clone(), checker, fw, state_path: cfg.daemon.state_file.clone() };
    engine.persist_if_needed(&persisted);
    engine.reconcile(); // restores the kill table first if the state says it is active

    unsafe {
        libc::signal(libc::SIGTERM, on_signal as *const () as usize);
        libc::signal(libc::SIGINT, on_signal as *const () as usize);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    let (tx, rx): (Sender<Msg>, Receiver<Msg>) = mpsc::channel();
    let listener = bind_socket(&cfg)?;
    {
        let (shared, tx) = (shared.clone(), tx.clone());
        std::thread::spawn(move || {
            for s in listener.incoming().flatten() {
                let (shared, tx) = (shared.clone(), tx.clone());
                std::thread::spawn(move || handle_conn(s, shared, tx));
            }
        });
    }
    {
        let (shared, tx) = (shared.clone(), tx.clone());
        std::thread::spawn(move || {
            let e = monitor::run(&nl, |d| {
                let _ = tx.send(Msg::Net(d));
            });
            log(&format!("netlink monitor stopped: {e}"));
            shared.core.lock().unwrap().monitor_running = false;
            shared.publish("monitor_stopped", &format!("netlink monitor stopped: {e}"));
        });
    }
    {
        let tx = tx.clone();
        let every = Duration::from_secs(cfg.ip_check.interval_seconds);
        std::thread::spawn(move || loop {
            std::thread::sleep(every);
            if tx.send(Msg::Tick).is_err() {
                break;
            }
        });
    }

    log(&format!("roastnetd started (vpn {}, uid {uid})", cfg.vpn.interface));
    engine.do_check();

    let debounce = Duration::from_millis(cfg.monitor.debounce_ms);
    let max_wait = Duration::from_secs(2);
    let mut pending: Option<(Instant, Instant)> = None; // (first event, deadline)
    while !SHUTDOWN.load(Ordering::SeqCst) {
        let wait = match pending {
            Some((_, d)) => d.saturating_duration_since(Instant::now()),
            None => Duration::from_millis(500),
        };
        match rx.recv_timeout(wait) {
            Ok(Msg::Net(d)) => {
                {
                    let mut c = shared.core.lock().unwrap();
                    c.events += 1;
                    c.last_event = Some(d.clone());
                }
                shared.publish("network", &d);
                let t = Instant::now();
                let first = pending.map(|p| p.0).unwrap_or(t);
                pending = Some((first, (t + debounce).min(first + max_wait)));
            }
            Ok(Msg::Tick) => engine.do_check(),
            Ok(Msg::Cmd(cmd, reply)) => {
                let r = engine.command(cmd);
                let _ = reply.send(r);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        if let Some((_, d)) = pending {
            if Instant::now() >= d {
                pending = None;
                engine.do_check();
            }
        }
    }
    log("stopping; firewall tables stay in the kernel");
    let _ = std::fs::remove_file(&cfg.daemon.socket);
    Ok(())
}

impl Engine {
    /// Writes the state file at start if it does not exist yet or was damaged.
    fn persist_if_needed(&self, loaded: &Persisted) {
        let want = self.shared.core.lock().unwrap().machine.persisted();
        if &want != loaded || !self.state_path.exists() {
            self.persist();
        }
    }
}
