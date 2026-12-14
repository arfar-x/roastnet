//! Persistent state file and the pure state machine (no I/O, easy to test).
use crate::checker::CheckError;
use crate::proto::Verification;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Persisted {
    #[serde(default = "one")]
    pub version: u32,
    /// The user-confirmed baseline exit IP.
    #[serde(default)]
    pub baseline: Option<IpAddr>,
    #[serde(default)]
    pub kill_active: bool,
}

fn one() -> u32 {
    1
}

impl Persisted {
    /// A missing file is a fresh install. A damaged file fails closed: the kill switch starts active.
    pub fn load(path: &Path) -> (Persisted, Option<String>) {
        match std::fs::read_to_string(path) {
            Ok(t) => match serde_json::from_str::<Persisted>(&t) {
                Ok(p) => (p, None),
                Err(e) => (
                    Persisted { version: 1, baseline: None, kill_active: true },
                    Some(format!("state file {} is damaged ({e}); kill switch set active", path.display())),
                ),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Persisted { version: 1, ..Default::default() }, None),
            Err(e) => (
                Persisted { version: 1, baseline: None, kill_active: true },
                Some(format!("cannot read state file {}: {e}; kill switch set active", path.display())),
            ),
        }
    }

    /// Writes the file atomically: temp file, fsync, rename, fsync of the directory.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let dir = path.parent().ok_or("state path has no directory")?;
        std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        let tmp = path.with_extension("json.tmp");
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        let mut f = std::fs::File::create(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
        f.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, path).map_err(|e| format!("rename: {e}"))?;
        std::fs::File::open(dir).and_then(|d| d.sync_all()).map_err(|e| format!("fsync dir: {e}"))?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    None,
    /// The kill switch just became active. The caller persists and creates the table.
    Activate,
}

#[derive(Debug, Clone)]
pub struct Machine {
    pub baseline: Option<IpAddr>,
    pub baseline_pinned: bool,
    pub kill_active: bool,
    pub observed: Option<IpAddr>,
    pub verification: Verification,
    pub last_error: Option<String>,
}

impl Machine {
    pub fn new(persisted: &Persisted, pinned: Option<IpAddr>) -> Machine {
        Machine {
            baseline: pinned.or(persisted.baseline),
            baseline_pinned: pinned.is_some(),
            kill_active: persisted.kill_active,
            observed: None,
            verification: Verification::Unverified,
            last_error: Some("no check has run yet".into()),
        }
    }

    pub fn persisted(&self) -> Persisted {
        // A baseline pinned in the config is not written to the state file.
        Persisted {
            version: 1,
            baseline: if self.baseline_pinned { None } else { self.baseline },
            kill_active: self.kill_active,
        }
    }

    /// A failed check is never a confirmed change. It only makes the state UNVERIFIED.
    pub fn on_check(&mut self, r: Result<IpAddr, CheckError>) -> Action {
        match r {
            Err(e) => {
                self.observed = None;
                self.verification = Verification::Unverified;
                self.last_error = Some(e.to_string());
                Action::None
            }
            Ok(ip) => {
                self.observed = Some(ip);
                self.last_error = None;
                match self.baseline {
                    None => {
                        self.verification = Verification::NoBaseline;
                        Action::None
                    }
                    Some(b) if b == ip => {
                        self.verification = Verification::Ok;
                        Action::None
                    }
                    Some(_) => {
                        self.verification = Verification::Mismatch;
                        if self.kill_active {
                            Action::None
                        } else {
                            self.kill_active = true;
                            Action::Activate
                        }
                    }
                }
            }
        }
    }

    /// The first baseline must be confirmed by the user against the latest observation.
    pub fn confirm_baseline(&mut self, ip: IpAddr) -> Result<(), String> {
        if self.baseline_pinned {
            return Err("the baseline is pinned in the config (ip_check.expected_ip)".into());
        }
        if self.baseline.is_some() {
            return Err("a baseline is already confirmed; use `deactivate --accept-ip` to change it".into());
        }
        if self.observed != Some(ip) {
            return Err(format!("the latest observed IP is {}, not {ip}", self.observed.map(|o| o.to_string()).unwrap_or_else(|| "unknown".into())));
        }
        self.baseline = Some(ip);
        self.verification = Verification::Ok;
        Ok(())
    }

    pub fn activate_manual(&mut self) -> bool {
        let changed = !self.kill_active;
        self.kill_active = true;
        changed
    }

    /// Deactivation needs an explicit user action. The caller runs a fresh check first.
    pub fn deactivate(&mut self, accept_ip: Option<IpAddr>, force: bool) -> Result<(), String> {
        if !self.kill_active {
            return Ok(());
        }
        if force {
            self.kill_active = false;
            return Ok(());
        }
        if let Some(ip) = accept_ip {
            if self.baseline_pinned {
                return Err("the baseline is pinned in the config; edit ip_check.expected_ip instead".into());
            }
            if self.observed != Some(ip) {
                return Err(format!(
                    "the latest observed IP is {}, not {ip}; nothing changed",
                    self.observed.map(|o| o.to_string()).unwrap_or_else(|| "unknown (UNVERIFIED)".into())
                ));
            }
            self.baseline = Some(ip);
            self.verification = Verification::Ok;
            self.kill_active = false;
            return Ok(());
        }
        match (self.verification, self.baseline, self.observed) {
            (Verification::Ok, Some(b), Some(o)) if b == o => {
                self.kill_active = false;
                Ok(())
            }
            (Verification::NoBaseline, _, _) => Err("no baseline is confirmed; confirm it or use --accept-ip".into()),
            (Verification::Mismatch, _, Some(o)) => {
                Err(format!("the exit IP is still {o}, which differs from the baseline; use --accept-ip {o} or --force"))
            }
            _ => Err("the exit IP cannot be verified now; use --force to deactivate anyway".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    fn fresh() -> Machine {
        Machine::new(&Persisted::default(), None)
    }
    fn timeout() -> CheckError {
        CheckError::Timeout
    }

    #[test]
    fn first_observation_is_not_trusted() {
        let mut m = fresh();
        assert_eq!(m.on_check(Ok(ip("1.1.1.1"))), Action::None);
        assert_eq!(m.verification, Verification::NoBaseline);
        assert!(m.baseline.is_none());
        assert!(m.confirm_baseline(ip("2.2.2.2")).is_err());
        m.confirm_baseline(ip("1.1.1.1")).unwrap();
        assert_eq!(m.baseline, Some(ip("1.1.1.1")));
        assert!(m.confirm_baseline(ip("1.1.1.1")).is_err());
    }

    #[test]
    fn change_activates_and_failure_does_not() {
        let mut m = fresh();
        m.on_check(Ok(ip("1.1.1.1")));
        m.confirm_baseline(ip("1.1.1.1")).unwrap();
        assert_eq!(m.on_check(Ok(ip("1.1.1.1"))), Action::None);
        assert_eq!(m.on_check(Err(timeout())), Action::None);
        assert_eq!(m.verification, Verification::Unverified);
        assert!(!m.kill_active);
        assert_eq!(m.on_check(Ok(ip("9.9.9.9"))), Action::Activate);
        assert!(m.kill_active);
        assert_eq!(m.verification, Verification::Mismatch);
        assert_eq!(m.on_check(Ok(ip("9.9.9.9"))), Action::None);
    }

    #[test]
    fn no_baseline_never_activates() {
        let mut m = fresh();
        assert_eq!(m.on_check(Ok(ip("1.1.1.1"))), Action::None);
        assert_eq!(m.on_check(Ok(ip("2.2.2.2"))), Action::None);
        assert!(!m.kill_active);
    }

    #[test]
    fn deactivation_needs_explicit_action() {
        let mut m = fresh();
        m.on_check(Ok(ip("1.1.1.1")));
        m.confirm_baseline(ip("1.1.1.1")).unwrap();
        m.on_check(Ok(ip("9.9.9.9")));
        assert!(m.deactivate(None, false).is_err());
        assert!(m.kill_active);
        assert!(m.deactivate(Some(ip("8.8.8.8")), false).is_err());
        m.deactivate(Some(ip("9.9.9.9")), false).unwrap();
        assert!(!m.kill_active);
        assert_eq!(m.baseline, Some(ip("9.9.9.9")));
    }

    #[test]
    fn plain_deactivate_works_when_ip_is_back_and_force_always_works() {
        let mut m = fresh();
        m.on_check(Ok(ip("1.1.1.1")));
        m.confirm_baseline(ip("1.1.1.1")).unwrap();
        m.on_check(Ok(ip("9.9.9.9")));
        m.on_check(Ok(ip("1.1.1.1")));
        m.deactivate(None, false).unwrap();
        assert!(!m.kill_active);
        m.activate_manual();
        m.on_check(Err(timeout()));
        assert!(m.deactivate(None, false).is_err());
        m.deactivate(None, true).unwrap();
        assert!(!m.kill_active);
    }

    #[test]
    fn pinned_baseline_cannot_be_changed_by_commands() {
        let mut m = Machine::new(&Persisted::default(), Some(ip("1.1.1.1")));
        assert!(m.baseline_pinned);
        assert!(m.confirm_baseline(ip("1.1.1.1")).is_err());
        m.on_check(Ok(ip("9.9.9.9")));
        assert!(m.deactivate(Some(ip("9.9.9.9")), false).is_err());
        assert_eq!(m.persisted().baseline, None);
    }

    #[test]
    fn state_file_roundtrip_and_fail_closed() {
        let dir = std::env::temp_dir().join(format!("roastnet-test-{}", std::process::id()));
        let path = dir.join("state.json");
        let (p, e) = Persisted::load(&path);
        assert!(e.is_none() && !p.kill_active);
        let p = Persisted { version: 1, baseline: Some(ip("1.2.3.4")), kill_active: true };
        p.save(&path).unwrap();
        assert_eq!(Persisted::load(&path).0, p);
        std::fs::write(&path, "{ not json").unwrap();
        let (p, e) = Persisted::load(&path);
        assert!(p.kill_active && e.is_some());
        std::fs::remove_dir_all(&dir).ok();
    }
}
