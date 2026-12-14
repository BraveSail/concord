mod resolv;
mod select;
mod tables;
mod watch;

#[cfg(unix)]
mod ifaces;
#[cfg(target_os = "macos")]
mod route_macos;
#[cfg(any(target_os = "linux", target_os = "android", test))]
mod route_proc;
#[cfg(any(windows, test))]
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only parsed in tests off Windows")
)]
mod sockaddr;
#[cfg(windows)]
mod win;

use std::net::{IpAddr, SocketAddr};

use crate::InterfaceInfo;

pub use resolv::parse_resolv_conf;
pub use tables::{Cache, Tables};

/// Every address on the host's interfaces, as Go's `net.InterfaceAddrs`.
#[cfg(unix)]
pub fn interface_addrs() -> Vec<IpAddr> {
    let mut out = Vec::new();
    ifaces::walk(|_, _, addr, _| out.push(addr));
    out
}

#[cfg(windows)]
pub fn interface_addrs() -> Vec<IpAddr> {
    win::local_addrs()
}

#[cfg(unix)]
pub fn interface_by_name(name: &str) -> Option<InterfaceInfo> {
    ifaces::by_name(name)
}

#[cfg(windows)]
pub fn interface_by_name(name: &str) -> Option<InterfaceInfo> {
    win::adapters()
        .into_iter()
        .map(|adapter| adapter.info)
        .find(|info| info.name.as_ref() == name)
}

#[cfg(unix)]
pub fn system_dns() -> Vec<SocketAddr> {
    std::fs::read_to_string("/etc/resolv.conf")
        .map(|text| parse_resolv_conf(&text))
        .unwrap_or_default()
}

#[cfg(windows)]
pub fn system_dns() -> Vec<SocketAddr> {
    win::system_dns()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn default_interface(excluded: &[String]) -> Option<InterfaceInfo> {
    let name = route_proc::default_interface_name(excluded)?;
    ifaces::by_name(&name)
}

#[cfg(target_os = "macos")]
pub fn default_interface(excluded: &[String]) -> Option<InterfaceInfo> {
    route_macos::default_interface(excluded)
}

#[cfg(windows)]
pub fn default_interface(excluded: &[String]) -> Option<InterfaceInfo> {
    win::default_interface(excluded)
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows
)))]
pub fn default_interface(_excluded: &[String]) -> Option<InterfaceInfo> {
    None
}

fn virtual_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.is_empty()
        || [
            "tun",
            "utun",
            "tap",
            "wg",
            "ipsec",
            "tailscale",
            "wintun",
            "flclash",
            "mihomo",
            "clash",
            "singbox",
            "zerotier",
            "easytier",
            "ppp",
            "lo",
            "docker",
            "veth",
            "vethernet",
            "awdl",
            "bridge",
            "virtualbox",
        ]
        .iter()
        .any(|v| name.starts_with(v))
        || [
            "wintun",
            "sing-tun",
            "tailscale",
            "wireguard",
            "tap-windows",
            "openvpn",
            "tunnel",
            "vpn",
        ]
        .iter()
        .any(|m| name.contains(m))
}

pub fn physical_link(info: &InterfaceInfo) -> bool {
    #[cfg(target_os = "linux")]
    if info.name.starts_with("ppp") {
        return pppoe(std::path::Path::new("/"), &info.name);
    }
    if info.index == 0 || virtual_name(&info.name) {
        return false;
    }
    #[cfg(windows)]
    {
        win::adapters()
            .iter()
            .any(|a| a.physical && a.up && a.info.name == info.name && a.info.index == info.index)
    }
    #[cfg(not(windows))]
    {
        true
    }
}

#[cfg(any(target_os = "linux", test))]
fn pppoe(root: &std::path::Path, name: &str) -> bool {
    let net = root.join("sys/class/net");
    let read = |p: std::path::PathBuf| {
        std::fs::read_to_string(p)
            .unwrap_or_default()
            .trim()
            .to_owned()
    };
    if !name
        .strip_prefix("ppp")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
        || read(net.join(name).join("type")) != "512"
    {
        return false;
    }
    let Ok(mut devices) = std::fs::read_dir(&net) else {
        return false;
    };
    if devices.any(|d| {
        d.map_or(true, |d| {
            d.file_name() != name && matches!(read(d.path().join("type")).as_str(), "" | "512")
        })
    }) {
        return false;
    }
    let lines = read(root.join("proc/net/pppoe"));
    let rows: Vec<_> = lines.lines().collect();
    if rows.len() != 2 {
        return false;
    }
    let fields: Vec<_> = rows[1].split_whitespace().collect();
    let [session, mac, dev] = fields.as_slice() else {
        return false;
    };
    if !u16::from_str_radix(session, 16).is_ok_and(|v| v != 0 && v != u16::MAX)
        || mac.split(':').count() != 6
        || !mac
            .split(':')
            .all(|part| part.len() == 2 && u8::from_str_radix(part, 16).is_ok())
        || virtual_name(dev)
        || dev.contains(['/', '\\', ':'])
        || matches!(*dev, "." | "..")
        || read(net.join(dev).join("type")) != "1"
        || read(net.join(dev).join("carrier")) != "1"
    {
        return false;
    }
    read(root.join("proc/net/route")).lines().any(|l| {
        let f: Vec<_> = l.split_whitespace().collect();
        f.len() >= 8
            && f[0] == name
            && f[1] == "00000000"
            && f[7] == "00000000"
            && u32::from_str_radix(f[3], 16).is_ok_and(|flags| flags & 0x201 == 1)
    }) || route_proc::parse_route_v6(&read(root.join("proc/net/ipv6_route")))
        .iter()
        .any(|candidate| candidate.name == name)
}

#[cfg(test)]
mod physical_tests {
    use super::*;
    #[test]
    fn tunnel_is_never_an_uplink() {
        for name in [
            "",
            "utun0",
            "Wintun",
            "WireGuard Tunnel",
            "TAP-Windows",
            "ppp0",
            "foo VPN",
        ] {
            assert!(virtual_name(name))
        }
        assert!(!virtual_name("Ethernet"));
    }
    #[test]
    fn a_single_active_pppoe_is_a_possible_uplink() {
        let root = tempfile::tempdir().unwrap();
        let put = |p: &str, value: &str| {
            let file = root.path().join(p);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, value).unwrap();
        };
        put("sys/class/net/ppp0/type", "512");
        put("sys/class/net/eth0/type", "1");
        put("sys/class/net/eth0/carrier", "1");
        const ROW: &str = "0001 02:01:02:03:04:05 eth0";
        let session = format!("Id MAC Dev\n{ROW}");
        put("proc/net/pppoe", &session);
        assert!(!pppoe(root.path(), "ppp0"));
        put(
            "proc/net/route",
            "ppp0 00000000 00000000 0001 0 0 0 00000000",
        );
        assert!(pppoe(root.path(), "ppp0"));
        put("proc/net/pppoe", "Id MAC Dev");
        assert!(!pppoe(root.path(), "ppp0"));
        put("proc/net/pppoe", &format!("{session}\n{ROW}"));
        assert!(!pppoe(root.path(), "ppp0"));
        put("proc/net/pppoe", &session.replace("0001", "0000"));
        assert!(!pppoe(root.path(), "ppp0"));
        put("proc/net/pppoe", &session);
        put("sys/class/net/eth0/carrier", "0");
        assert!(!pppoe(root.path(), "ppp0"));
        put("sys/class/net/eth0/carrier", "1");
        put("sys/class/net/tun0/type", "1");
        put("sys/class/net/tun0/carrier", "1");
        put("proc/net/pppoe", &session.replace("eth0", "tun0"));
        assert!(!pppoe(root.path(), "ppp0"));
        put("proc/net/pppoe", &session);
        put(
            "proc/net/route",
            "ppp0 00000000 00000000 0201 0 0 0 00000000",
        );
        assert!(!pppoe(root.path(), "ppp0"));
        let z = "0".repeat(32);
        let route = format!("{z} 00 {z} 00 {z} 00000400 00000001 00000000 00000001 ppp0");
        put("proc/net/ipv6_route", &route);
        assert!(pppoe(root.path(), "ppp0"));
        put(
            "proc/net/ipv6_route",
            &route.replace("00000001 ppp0", "00000201 ppp0"),
        );
        assert!(!pppoe(root.path(), "ppp0"));
        put("proc/net/ipv6_route", &route);
        put("sys/class/net/ppp1/type", "512");
        assert!(!pppoe(root.path(), "ppp0"));
    }
}
