// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

use if_addrs::{IfAddr, get_if_addrs};
use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanInterface {
    pub name: String,
    pub address: Ipv4Addr,
    pub netmask: Ipv4Addr,
}

impl LanInterface {
    pub fn prefix_len(&self) -> u32 {
        u32::from(self.netmask).count_ones()
    }

    pub fn network_addr(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.address) & u32::from(self.netmask))
    }

    pub fn broadcast_addr(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.address) | !u32::from(self.netmask))
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = u32::from(self.netmask);
        let in_net = (u32::from(ip) & mask) == (u32::from(self.address) & mask);
        in_net && ip != self.network_addr() && ip != self.broadcast_addr()
    }

    pub fn cidr(&self) -> String {
        format!("{}/{}", self.network_addr(), self.prefix_len())
    }

    pub fn ip_range(&self) -> String {
        format!("{}-{}", self.network_addr(), self.broadcast_addr())
    }
}

pub fn is_private_lan_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_private() && !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast() && !ip.is_link_local()
}

fn is_physical_linux_name(name: &str) -> bool {
    const PREFIXES: &[&str] = &["eno", "enp", "ens", "enx", "eth", "wlo", "wlp", "wls", "wlx", "wlan"];
    PREFIXES.iter().any(|p| name.starts_with(p))
}

pub fn list_lan_interfaces(preferred_override: Option<&str>) -> Vec<LanInterface> {
    let preferred = preferred_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(|| {
            std::env::var("LINDROP_INTERFACE")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });

    let Ok(addrs) = get_if_addrs() else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for iface in addrs {
        if iface.is_loopback() {
            continue;
        }
        if let Some(ref pref) = preferred {
            if &iface.name != pref {
                continue;
            }
        } else if !is_physical_linux_name(&iface.name) {
            continue;
        }
        if let IfAddr::V4(v4) = iface.addr
            && is_private_lan_ipv4(v4.ip)
        {
            out.push(LanInterface {
                name: iface.name,
                address: v4.ip,
                netmask: v4.netmask,
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

pub fn primary_lan_interface(preferred_override: Option<&str>) -> Option<LanInterface> {
    list_lan_interfaces(preferred_override).into_iter().next()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subnet_math() {
        let lan = LanInterface {
            name: "eno1".into(),
            address: Ipv4Addr::new(192, 168, 2, 254),
            netmask: Ipv4Addr::new(255, 255, 254, 0),
        };
        assert_eq!(lan.prefix_len(), 23);
        assert_eq!(lan.network_addr(), Ipv4Addr::new(192, 168, 2, 0));
        assert_eq!(lan.broadcast_addr(), Ipv4Addr::new(192, 168, 3, 255));
        assert!(lan.contains(Ipv4Addr::new(192, 168, 3, 42)));
        assert!(!lan.contains(Ipv4Addr::new(192, 168, 4, 1)));
    }
}
