// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

use crate::config::AppConfig;
use crate::desktop::DesktopNotifier;
use crate::firewall::detect_firewall;
use crate::ipc::{RpcRequest, rpc_call};
use crate::net::{list_lan_interfaces, primary_lan_interface};
use std::net::UdpSocket;
use std::os::unix::fs::PermissionsExt;

fn which(bin: &str) -> bool {
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&paths) {
        let candidate = dir.join(bin);
        if let Ok(meta) = std::fs::metadata(&candidate)
            && meta.is_file()
            && (meta.permissions().mode() & 0o111) != 0
        {
            return true;
        }
    }
    false
}

pub async fn run_doctor() -> i32 {
    println!("=== LinDrop 环境自检 (Doctor) ===\n");
    let mut ok_all = true;

    let cfg = AppConfig::load();
    let pref = if cfg.interface.is_empty() {
        None
    } else {
        Some(cfg.interface.as_str())
    };
    let lans = list_lan_interfaces(pref);
    let primary = primary_lan_interface(pref);

    if let Some(ref lan) = primary {
        println!("[OK] 物理局域网网卡: {} ({}/{})", lan.name, lan.address, lan.prefix_len());
        if lans.len() > 1 {
            let others: Vec<String> = lans
                .iter()
                .filter(|x| x != &lan)
                .map(|x| format!("{}({})", x.name, x.address))
                .collect();
            println!("     其他候选网卡: {}（可用 `lindrop config set --interface <网卡>` 指定）", others.join(", "));
        }
    } else {
        ok_all = false;
        println!("[FAIL] 未检测到可用的物理局域网 IPv4 网卡");
        println!("       请检查有线或 Wi-Fi 连接，或使用 LINDROP_INTERFACE 指定网卡");
    }

    match rpc_call(&RpcRequest::Status, 2).await {
        Ok(resp) if resp.ok => {
            if let Some(st) = resp.status {
                println!(
                    "[OK] 守护进程运行中 (PID {}, 设备名: {}, 华为分享: {}, 小米互传: {})",
                    st.pid,
                    st.name,
                    if st.huawei_udp_active { "UDP 5684" } else { "未监听" },
                    if st.lyra_active { "mDNS 5353" } else { "未监听" }
                );
            }
        }
        _ => {
            println!("[INFO] 守护进程当前未运行");
            match UdpSocket::bind("0.0.0.0:5684") {
                Ok(_) => println!("[OK] UDP 5684 端口空闲可用（华为分享局域网发现）"),
                Err(e) => {
                    ok_all = false;
                    println!("[FAIL] UDP 5684 端口不可用: {e}");
                }
            }
        }
    }

    let notifier = DesktopNotifier::new();
    if DesktopNotifier::has_gui_session() {
        if notifier.server_supports_actions().await {
            println!("[OK] 原生 D-Bus 通知服务支持内联按钮 (org.freedesktop.Notifications)");
        } else {
            println!("[WARN] 当前桌面通知服务未声明 actions 能力，将自动降级为 zenity/kdialog 弹窗");
        }
    } else {
        println!("[INFO] 当前无图形桌面会话（headless 模式，建议使用 --confirm auto）");
    }

    for (tool, desc) in [
        ("xdg-open", "兜底打开下载目录"),
        ("zenity", "弹窗兜底 / Nautilus 右键选设备"),
        ("kdialog", "KDE / UKUI 弹窗兜底"),
    ] {
        if which(tool) {
            println!("[OK] {tool} 已安装 ({desc})");
        } else {
            println!("[INFO] 未安装 {tool} ({desc})");
        }
    }

    println!("\n--- 防火墙状态检测 ---");
    let fw = detect_firewall(primary.as_ref());
    if fw.needs_attention {
        ok_all = false;
        println!("[WARN] {}", fw.summary);
        println!("       请在控制面板点击「一键自动放行」，或在终端执行：");
        for cmd in &fw.commands {
            println!("         {cmd}");
        }
    } else if fw.active {
        println!("[OK] {}", fw.summary);
    } else {
        println!("[OK] {}", fw.summary);
        println!("     如使用自定义 iptables/nftables，请确保放行局域网 UDP 5684/5353 及同网段 TCP/UDP。");
    }

    println!("\n自检结论: {}", if ok_all { "一切就绪！" } else { "存在需要处理的项，请按上方提示修复。" });
    if ok_all { 0 } else { 1 }
}
