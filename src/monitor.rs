//! Linux netlink (rtnetlink) monitor. It reports link, address and route changes.
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const RTMGRP_LINK: u32 = 0x1;
const RTMGRP_IPV4_IFADDR: u32 = 0x10;
const RTMGRP_IPV4_ROUTE: u32 = 0x40;
const RTMGRP_IPV6_IFADDR: u32 = 0x100;
const RTMGRP_IPV6_ROUTE: u32 = 0x400;

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;

/// Opens a netlink socket that is subscribed to link, address and route groups.
pub fn open() -> io::Result<OwnedFd> {
    unsafe {
        let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let buf: libc::c_int = 1 << 20;
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &buf as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as u32,
        );
        let mut addr: libc::sockaddr_nl = std::mem::zeroed();
        addr.nl_family = libc::AF_NETLINK as u16;
        addr.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_IFADDR | RTMGRP_IPV6_ROUTE;
        let rc = libc::bind(
            fd.as_raw_fd(),
            &addr as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as u32,
        );
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }
}

/// Blocks and calls `on_event` with a short description of every change.
/// A buffer overflow (ENOBUFS) is reported as an event, because events were lost.
pub fn run(fd: &OwnedFd, mut on_event: impl FnMut(String)) -> io::Error {
    let mut buf = vec![0u8; 65536];
    loop {
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::ENOBUFS) => {
                    on_event("netlink overflow: events lost".into());
                    continue;
                }
                _ => return e,
            }
        }
        for d in parse_messages(&buf[..n as usize]) {
            on_event(d);
        }
    }
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_ne_bytes([b[o], b[o + 1]])
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_ne_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// Splits a datagram into netlink messages and describes the ones we care about.
pub fn parse_messages(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + 16 <= data.len() {
        let len = u32_at(data, off) as usize;
        if len < 16 || off + len > data.len() {
            break;
        }
        let ty = u16_at(data, off + 4);
        if let Some(d) = describe(ty, &data[off + 16..off + len]) {
            out.push(d);
        }
        off += (len + 3) & !3;
    }
    out
}

fn attrs(mut b: &[u8]) -> Vec<(u16, &[u8])> {
    let mut v = Vec::new();
    while b.len() >= 4 {
        let len = u16_at(b, 0) as usize;
        let ty = u16_at(b, 2) & 0x3fff;
        if len < 4 || len > b.len() {
            break;
        }
        v.push((ty, &b[4..len]));
        let adv = (len + 3) & !3;
        if adv >= b.len() {
            break;
        }
        b = &b[adv..];
    }
    v
}

fn ip_text(b: &[u8]) -> String {
    match b.len() {
        4 => Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string(),
        16 => Ipv6Addr::from(<[u8; 16]>::try_from(b).unwrap()).to_string(),
        _ => "?".into(),
    }
}

fn describe(ty: u16, p: &[u8]) -> Option<String> {
    match ty {
        RTM_NEWLINK | RTM_DELLINK if p.len() >= 16 => {
            let flags = u32_at(p, 8);
            let name = attrs(&p[16..])
                .into_iter()
                .find(|(t, _)| *t == 3)
                .map(|(_, v)| String::from_utf8_lossy(v.split(|b| *b == 0).next().unwrap_or(&[])).to_string())
                .unwrap_or_else(|| format!("if{}", u32_at(p, 4)));
            let up = if flags & libc::IFF_UP as u32 != 0 { "up" } else { "down" };
            let verb = if ty == RTM_NEWLINK { "link" } else { "link removed" };
            Some(format!("{verb} {name} {up}"))
        }
        RTM_NEWADDR | RTM_DELADDR if p.len() >= 8 => {
            let plen = p[1];
            let a = attrs(&p[8..]);
            let addr = a.iter().find(|(t, _)| *t == 2).or_else(|| a.iter().find(|(t, _)| *t == 1)).map(|(_, v)| ip_text(v))?;
            let verb = if ty == RTM_NEWADDR { "address added" } else { "address removed" };
            Some(format!("{verb} {addr}/{plen} if{}", u32_at(p, 4)))
        }
        RTM_NEWROUTE | RTM_DELROUTE if p.len() >= 12 => {
            let dlen = p[1];
            let a = attrs(&p[12..]);
            let dst = a.iter().find(|(t, _)| *t == 1).map(|(_, v)| ip_text(v)).unwrap_or_else(|| "default".into());
            let gw = a.iter().find(|(t, _)| *t == 5).map(|(_, v)| format!(" via {}", ip_text(v))).unwrap_or_default();
            let verb = if ty == RTM_NEWROUTE { "route added" } else { "route removed" };
            Some(format!("{verb} {dst}/{dlen}{gw}"))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(ty: u16, body: &[u8]) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend(((16 + body.len()) as u32).to_ne_bytes());
        m.extend(ty.to_ne_bytes());
        m.extend([0u8; 10]);
        m.extend(body);
        while m.len() % 4 != 0 {
            m.push(0);
        }
        m
    }
    fn attr(ty: u16, v: &[u8]) -> Vec<u8> {
        let mut a = Vec::new();
        a.extend(((4 + v.len()) as u16).to_ne_bytes());
        a.extend(ty.to_ne_bytes());
        a.extend(v);
        while a.len() % 4 != 0 {
            a.push(0);
        }
        a
    }

    #[test]
    fn describes_address_route_and_link() {
        let mut body = vec![2u8, 24, 0, 0, 7, 0, 0, 0];
        body.extend(attr(1, &[10, 0, 0, 2]));
        assert_eq!(parse_messages(&msg(RTM_NEWADDR, &body)), vec!["address added 10.0.0.2/24 if7"]);

        let mut body = vec![2u8, 0, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0];
        body.extend(attr(5, &[192, 0, 2, 1]));
        assert_eq!(parse_messages(&msg(RTM_DELROUTE, &body)), vec!["route removed default/0 via 192.0.2.1"]);

        let mut body = vec![0u8; 16];
        body[8] = libc::IFF_UP as u8;
        body.extend(attr(3, b"wg0\0"));
        assert_eq!(parse_messages(&msg(RTM_NEWLINK, &body)), vec!["link wg0 up"]);
    }

    #[test]
    fn ignores_garbage_and_unknown() {
        assert!(parse_messages(&[1, 2, 3]).is_empty());
        assert!(parse_messages(&msg(99, &[0; 8])).is_empty());
        let mut bad = msg(RTM_NEWADDR, &[0; 8]);
        bad[0] = 255; // claimed length larger than the data
        assert!(parse_messages(&bad).is_empty());
    }
}
