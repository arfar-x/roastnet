//! Reads interface state with libc and /proc (both follow the caller's network namespace).
use std::ffi::CString;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Default, PartialEq)]
pub struct IfState {
    pub exists: bool,
    pub up: bool,
    pub addresses: Vec<String>,
}

pub fn iface_state(name: &str) -> IfState {
    let Ok(c) = CString::new(name) else { return IfState::default() };
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    if idx == 0 {
        return IfState::default();
    }
    IfState { exists: true, up: iface_up(name), addresses: iface_addresses(name) }
}

fn iface_up(name: &str) -> bool {
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return false;
        }
        let mut req: libc::ifreq = std::mem::zeroed();
        for (i, b) in name.bytes().take(libc::IFNAMSIZ - 1).enumerate() {
            req.ifr_name[i] = b as libc::c_char;
        }
        let rc = libc::ioctl(fd, libc::SIOCGIFFLAGS as _, &mut req);
        libc::close(fd);
        rc == 0 && (req.ifr_ifru.ifru_flags as i32 & libc::IFF_UP) != 0
    }
}

fn prefix_len4(mask: u32) -> u32 {
    mask.count_ones()
}

fn iface_addresses(name: &str) -> Vec<String> {
    let mut out = Vec::new();
    unsafe {
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut head) != 0 {
            return out;
        }
        let mut cur = head;
        while !cur.is_null() {
            let ifa = &*cur;
            let n = std::ffi::CStr::from_ptr(ifa.ifa_name).to_string_lossy();
            if n == name && !ifa.ifa_addr.is_null() {
                let fam = (*ifa.ifa_addr).sa_family as i32;
                if fam == libc::AF_INET {
                    let a = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                    let ip = Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes());
                    let plen = if ifa.ifa_netmask.is_null() {
                        32
                    } else {
                        prefix_len4((*(ifa.ifa_netmask as *const libc::sockaddr_in)).sin_addr.s_addr)
                    };
                    out.push(format!("{ip}/{plen}"));
                } else if fam == libc::AF_INET6 {
                    let a = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                    let ip = Ipv6Addr::from(a.sin6_addr.s6_addr);
                    let plen = if ifa.ifa_netmask.is_null() {
                        128
                    } else {
                        let m = &*(ifa.ifa_netmask as *const libc::sockaddr_in6);
                        m.sin6_addr.s6_addr.iter().map(|b| b.count_ones()).sum()
                    };
                    out.push(format!("{ip}/{plen}"));
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(head);
    }
    out.sort();
    out
}

/// Default routes of the current network namespace, for display only.
pub fn default_routes() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(t) = std::fs::read_to_string("/proc/net/route") {
        for l in t.lines().skip(1) {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() >= 8 && f[1] == "00000000" && f[7] == "00000000" {
                let flags = u32::from_str_radix(f[3], 16).unwrap_or(0);
                if flags & 1 != 0 {
                    let gw = u32::from_str_radix(f[2], 16).map(|x| Ipv4Addr::from(x.to_le_bytes())).ok();
                    out.push(format!("ipv4 via {} dev {}", gw.map(|g| g.to_string()).unwrap_or_default(), f[0]));
                }
            }
        }
    }
    if let Ok(t) = std::fs::read_to_string("/proc/net/ipv6_route") {
        for l in t.lines() {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() >= 10 && f[0] == "00000000000000000000000000000000" && f[1] == "00" {
                let flags = u32::from_str_radix(f[8], 16).unwrap_or(0);
                if flags & 1 != 0 && flags & 0x0200 == 0 {
                    let gw = u128::from_str_radix(f[4], 16).map(Ipv6Addr::from).ok();
                    out.push(format!("ipv6 via {} dev {}", gw.map(|g| g.to_string()).unwrap_or_default(), f[9]));
                }
            }
        }
    }
    out
}
