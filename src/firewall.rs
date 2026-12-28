// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

//! Automatic firewall detection (firewalld / ufw) and optional PolicyKit (`pkexec`) one-click fix.

use crate::config::data_dir;
use crate::net::LanInterface;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FirewallStatus {
    pub backend: String,
    pub active: bool,
    pub needs_attention: bool,
    pub can_auto_fix: bool,
    pub summary: String,
    pub commands: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct FirewallMarker {
    entries: Vec<String>,
}

fn marker_path() -> PathBuf {
    data_dir().join("firewall-ok.json")
}

fn has_marker(key: &str) -> bool {
    let Ok(raw) = fs::read_to_string(marker_path()) else {
        return false;
    };
    serde_json::from_str::<FirewallMarker>(&raw)
        .map(|m| m.entries.iter().any(|e| e == key))
        .unwrap_or(false)
}

pub fn record_marker(key: &str) -> Result<()> {
    let path = marker_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let mut marker = fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<FirewallMarker>(&s).ok())
        .unwrap_or_default();
    if !marker.entries.iter().any(|e| e == key) {
        marker.entries.push(key.to_string());
    }
    let bytes = serde_json::to_vec_pretty(&marker)?;
    let tmp = path.with_extension("json.tmp");
    {
        let mut f = OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, &path)?;
    Ok(())
}

fn which_bin(bin: &str) -> bool {
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&paths) {
        let p = dir.join(bin);
        if let Ok(m) = fs::metadata(&p)
            && m.is_file()
            && (m.permissions().mode() & 0o111) != 0
        {
            return true;
        }
    }
    false
}

fn is_safe_iface(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
}

fn find_kylin_firewall() -> Option<String> {
    for p in ["/usr/sbin/kylin-firewall", "/sbin/kylin-firewall", "/usr/bin/kylin-firewall"] {
        if let Ok(m) = fs::metadata(p)
            && m.is_file()
            && (m.permissions().mode() & 0o111) != 0
        {
            return Some(p.to_string());
        }
    }
    which_bin("kylin-firewall").then(|| "kylin-firewall".to_string())
}

fn parse_kylin_status_active(output: &str) -> bool {
    output.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.contains("mode") && lower.split_whitespace().last() == Some("on")
    })
}

fn parse_kylin_conf_active(conf: &str) -> bool {
    conf.lines().any(|line| {
        let t = line.trim();
        if let Some(val) = t.strip_prefix("Mode=") {
            matches!(val.trim().to_ascii_lowercase().as_str(), "all" | "public" | "private")
        } else {
            false
        }
    })
}

fn kylin_firewall_running(kf_bin: &str) -> bool {
    if let Ok(out) = Command::new(kf_bin).arg("-g").output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        if text.to_ascii_lowercase().contains("mode") {
            return parse_kylin_status_active(&text);
        }
    }
    fs::read_to_string("/etc/kylin-firewall/kylin-firewall.conf")
        .map(|s| parse_kylin_conf_active(&s))
        .unwrap_or(false)
}

fn parse_kylin_rules_allows(rules_out: &str, ip_range: &str) -> bool {
    let mut has_huawei_udp = false;
    let mut has_mdns_udp = false;
    let mut has_tcp = false;
    let mut has_lan_udp = false;
    for line in rules_out.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 11 {
            continue;
        }
        let prog = cols[1];
        let dir = cols[2];
        let proto = cols[4];
        let local_ports = cols[6];
        let remote_ip = cols[7];
        let action = cols[9];
        let status = cols[10];
        if prog != "all" || action != "allow" || status != "on" || !matches!(dir, "inbound" | "all") {
            continue;
        }
        if matches!(proto, "udp" | "all") {
            if local_ports == "all" || local_ports.split(',').any(|p| p == "5684") {
                has_huawei_udp = true;
            }
            if local_ports == "all" || local_ports.split(',').any(|p| p == "5353") {
                has_mdns_udp = true;
            }
            if (remote_ip == ip_range || remote_ip == "all") && local_ports == "all" {
                has_lan_udp = true;
            }
        }
        if matches!(proto, "tcp" | "all") && (remote_ip == ip_range || remote_ip == "all") && local_ports == "all" {
            has_tcp = true;
        }
    }
    has_huawei_udp && has_mdns_udp && has_tcp && has_lan_udp
}

fn firewalld_running() -> bool {
    if let Ok(out) = Command::new("firewall-cmd").arg("--state").output()
        && out.status.success()
        && String::from_utf8_lossy(&out.stdout).trim() == "running"
    {
        return true;
    }
    Command::new("systemctl")
        .args(["is-active", "--quiet", "firewalld"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn parse_firewalld_allows(list_all: &str, cidr: &str) -> bool {
    let first_line = list_all.lines().next().unwrap_or("");
    if first_line.starts_with("trusted") {
        return true;
    }
    let has_udp = list_all.contains("5684/udp") && (list_all.contains("5353/udp") || list_all.contains("mdns"));
    let has_lan = list_all.contains(cidr) && list_all.contains("accept");
    let has_source = list_all
        .lines()
        .any(|l| l.trim_start().starts_with("sources:") && l.contains(cidr));
    (has_udp && has_lan) || has_source
}

fn ufw_enabled_from_conf(conf: &str) -> bool {
    conf.lines().any(|line| {
        let t = line.trim();
        !t.starts_with('#') && t.eq_ignore_ascii_case("ENABLED=yes")
    })
}

fn ufw_running() -> bool {
    if let Ok(conf) = fs::read_to_string("/etc/ufw/ufw.conf") {
        return ufw_enabled_from_conf(&conf);
    }
    false
}

pub fn detect_firewall(lan: Option<&LanInterface>) -> FirewallStatus {
    let cidr = lan.map(|l| l.cidr()).unwrap_or_else(|| "192.168.0.0/16".into());
    let ip_range = lan
        .map(|l| l.ip_range())
        .unwrap_or_else(|| "192.168.0.0-192.168.255.255".into());
    let iface = lan.map(|l| l.name.as_str()).filter(|n| is_safe_iface(n));
    let can_auto_fix = which_bin("pkexec") && lan.is_some();

    if let Some(kf) = find_kylin_firewall()
        && kylin_firewall_running(&kf)
    {
        let key = format!("v2:kylin-firewall:{cidr}");
        let allowed_live = Command::new(&kf)
            .arg("-S")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| parse_kylin_rules_allows(&String::from_utf8_lossy(&o.stdout), &ip_range))
            .unwrap_or(false);
        let allowed = allowed_live || has_marker(&key);
        let cmds = vec![
            format!("sudo {kf} -A LinDrop-UDP -d inbound -m all -p udp -L 5684,5353 -a allow"),
            format!("sudo {kf} -A LinDrop-LAN -d inbound -m all -p all -r {ip_range} -a allow"),
        ];
        return FirewallStatus {
            backend: "kylin-firewall".into(),
            active: true,
            needs_attention: !allowed,
            can_auto_fix,
            summary: if allowed {
                format!("银河麒麟防火墙运行中，已放行局域网 ({ip_range}) 华为/小米互传规则")
            } else {
                format!("检测到银河麒麟防火墙正在运行，可能拦截华为分享 / 小米互传入站连接（网段 {ip_range}）")
            },
            commands: cmds,
        };
    }

    if firewalld_running() {
        let key = format!("v2:firewalld:{cidr}");
        let allowed_live = Command::new("firewall-cmd")
            .arg("--list-all")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| parse_firewalld_allows(&String::from_utf8_lossy(&o.stdout), &cidr))
            .unwrap_or(false);
        let allowed = allowed_live || has_marker(&key);
        let rich = format!("rule family=\"ipv4\" source address=\"{cidr}\" accept");
        let cmds = vec![
            "sudo firewall-cmd --add-port=5684/udp --add-port=5353/udp --permanent".into(),
            format!("sudo firewall-cmd --add-rich-rule='{rich}' --permanent"),
            "sudo firewall-cmd --reload".into(),
        ];
        return FirewallStatus {
            backend: "firewalld".into(),
            active: true,
            needs_attention: !allowed,
            can_auto_fix: can_auto_fix && which_bin("firewall-cmd"),
            summary: if allowed {
                format!("firewalld 运行中，已放行局域网 ({cidr}) 华为/小米互传规则")
            } else {
                format!("检测到 firewalld 正在运行，可能拦截华为分享 / 小米互传入站连接（网段 {cidr}）")
            },
            commands: cmds,
        };
    }

    if ufw_running() {
        let key = format!("v2:ufw:{cidr}");
        let allowed_rules = fs::read_to_string("/etc/ufw/user.rules")
            .ok()
            .map(|s| s.contains("5684") && s.contains("5353") && s.contains(&cidr))
            .unwrap_or(false);
        let allowed = allowed_rules || has_marker(&key);
        let lan_cmd = match iface {
            Some(i) => format!("sudo ufw allow in on {i} from {cidr}"),
            None => format!("sudo ufw allow from {cidr}"),
        };
        return FirewallStatus {
            backend: "ufw".into(),
            active: true,
            needs_attention: !allowed,
            can_auto_fix: can_auto_fix && which_bin("ufw"),
            summary: if allowed {
                format!("UFW 防火墙运行中，已放行局域网 ({cidr}) 华为/小米互传规则")
            } else {
                format!("检测到 UFW 防火墙已启用，可能拦截华为分享 / 小米互传入站连接（网段 {cidr}）")
            },
            commands: vec!["sudo ufw allow 5684/udp && sudo ufw allow 5353/udp".into(), lan_cmd],
        };
    }

    FirewallStatus {
        backend: "none".into(),
        active: false,
        needs_attention: false,
        can_auto_fix: false,
        summary: "未检测到启用中的银河麒麟防火墙、firewalld 或 UFW 防火墙".into(),
        commands: Vec::new(),
    }
}

pub fn dismiss_firewall(lan: Option<&LanInterface>) -> Result<()> {
    let st = detect_firewall(lan);
    if st.backend != "none" {
        let cidr = lan.map(|l| l.cidr()).unwrap_or_else(|| "192.168.0.0/16".into());
        record_marker(&format!("v2:{}:{cidr}", st.backend))?;
    }
    Ok(())
}

/// Apply firewall allow rules via PolicyKit (`pkexec`) using only the daemon's own validated LAN info.
pub fn apply_firewall_fix(lan: &LanInterface) -> Result<String> {
    if !which_bin("pkexec") {
        bail!("未找到 pkexec，请在终端手动执行提示命令");
    }
    if !is_safe_iface(&lan.name) {
        bail!("检测到异常网卡名称，已中止自动放行");
    }
    let cidr = lan.cidr();
    let ip_range = lan.ip_range();

    if let Some(kf) = find_kylin_firewall()
        && kylin_firewall_running(&kf)
    {
        let script = format!(
            "{kf} -D LinDrop-UDP >/dev/null 2>&1 || true; {kf} -D LinDrop-TCP >/dev/null 2>&1 || true; {kf} -D LinDrop-LAN >/dev/null 2>&1 || true; {kf} -A LinDrop-UDP -d inbound -m all -p udp -L 5684,5353 -a allow && {kf} -A LinDrop-LAN -d inbound -m all -p all -r {ip_range} -a allow"
        );
        let out = Command::new("pkexec")
            .args(["/bin/sh", "-c", &script])
            .output()
            .context("调用 pkexec 放行银河麒麟防火墙失败")?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            bail!(
                "银河麒麟防火墙放行未完成: {}",
                if err.is_empty() { "用户取消或权限不足" } else { &err }
            );
        }
        let _ = record_marker(&format!("v2:kylin-firewall:{cidr}"));
        return Ok(format!(
            "已通过银河麒麟防火墙自动放行 UDP 5684/5353 与局域网 {ip_range} 互传"
        ));
    }

    if firewalld_running() {
        let rich = format!("rule family=\"ipv4\" source address=\"{cidr}\" accept");
        let script = format!(
            "firewall-cmd --add-port=5684/udp --add-port=5353/udp --permanent && firewall-cmd --add-rich-rule='{rich}' --permanent && firewall-cmd --reload"
        );
        let out = Command::new("pkexec")
            .args(["/bin/sh", "-c", &script])
            .output()
            .context("调用 pkexec 放行 firewalld 失败")?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            bail!("firewalld 放行未完成: {}", if err.is_empty() { "用户取消或权限不足" } else { &err });
        }
        let _ = record_marker(&format!("v2:firewalld:{cidr}"));
        return Ok(format!("已通过 firewalld 自动放行 UDP 5684/5353 与局域网 {cidr} 互传"));
    }

    if ufw_running() {
        let script = format!(
            "ufw allow 5684/udp && ufw allow 5353/udp && ufw allow in on {} from {}",
            lan.name, cidr
        );
        let out = Command::new("pkexec")
            .args(["/bin/sh", "-c", &script])
            .output()
            .context("调用 pkexec 放行 UFW 失败")?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            bail!("UFW 放行未完成: {}", if err.is_empty() { "用户取消或权限不足" } else { &err });
        }
        let _ = record_marker(&format!("v2:ufw:{cidr}"));
        return Ok(format!("已通过 UFW 自动放行 UDP 5684/5353 与网卡 {} ({cidr}) 互传", lan.name));
    }

    Ok("当前未检测到开启中的防火墙，无需放行".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ufw_conf_accurately() {
        assert!(!ufw_enabled_from_conf("# comment\nENABLED=no\n"));
        assert!(ufw_enabled_from_conf("ENABLED=yes\nLOGLEVEL=low\n"));
        assert!(!ufw_enabled_from_conf("# ENABLED=yes\nENABLED=no\n"));
    }

    #[test]
    fn parses_firewalld_list_all() {
        let blocked = "public (active)\n  ports: 22/tcp\n  rich rules:\n";
        assert!(!parse_firewalld_allows(blocked, "192.168.2.0/23"));

        let allowed = "public (active)\n  ports: 5684/udp 5353/udp\n  rich rules:\n\trule family=\"ipv4\" source address=\"192.168.2.0/23\" accept\n";
        assert!(parse_firewalld_allows(allowed, "192.168.2.0/23"));

        let trusted = "trusted (active)\n  target: ACCEPT\n";
        assert!(parse_firewalld_allows(trusted, "192.168.2.0/23"));
    }

    #[test]
    fn parses_kylin_firewall_status_and_rules() {
        let off = "kylin firewall status:\n    public mode   --------  off\n    private mode  --------  off\n";
        assert!(!parse_kylin_status_active(off));
        let on = "kylin firewall status:\n    public mode   --------  on\n    private mode  --------  off\n";
        assert!(parse_kylin_status_active(on));

        let empty_rules = "rule_name | program | direction | mode | proto | local-IP | local-ports | remote-IP | remote-ports | action | status\n奇安信可信浏览器 qaxbrowser all all all all all all all allow on\nSSHD all all private tcp all 22 all all allow on\n";
        assert!(!parse_kylin_rules_allows(empty_rules, "192.168.2.0-192.168.3.255"));

        let ok_rules = "LinDrop-UDP all inbound all udp all 5684,5353 all all allow on\nLinDrop-LAN all inbound all all all all 192.168.2.0-192.168.3.255 all allow on\n";
        assert!(parse_kylin_rules_allows(ok_rules, "192.168.2.0-192.168.3.255"));
    }
}
