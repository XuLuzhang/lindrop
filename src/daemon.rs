// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

//! Main background daemon coordinating Huawei Share discovery/receive/send,
//! LAN change recovery, D-Bus desktop notifications, and Unix socket RPC.

use crate::config::{
    AppConfig, BlockedDevice, ConfirmMode, HistoryRecord, TrustedDevice, append_history,
    clear_history, format_size, huawei_identity_path, read_history, socket_path,
};
use crate::desktop::DesktopNotifier;
use crate::firewall::{FirewallStatus, apply_firewall_fix, detect_firewall, dismiss_firewall};
use crate::ipc::{InstanceLock, LastSenderInfo, PeerInfo, RpcRequest, RpcResponse, StatusPayload};
use crate::logging::ErrorReportInfo;
use crate::net::{LanInterface, primary_lan_interface};
use crate::protocol::huawei::coap::{
    bind_discovery_socket, bind_discovery_tx_socket, build_advertisement, build_coap_ack,
    decode_advertisement, send_broadcast_and_multicast,
};
use crate::protocol::huawei::crypto::Identity;
use crate::protocol::huawei::receive::receive_session;
use crate::protocol::huawei::send::send_files;
use crate::protocol::lyra::mdns::{
    MDNS_ADDR, MDNS_PORT, LyraMdnsEvent, bind_mdns_socket, bind_mdns_tx_socket,
    build_advertisement_packet, build_ptr_query, match_lyra_query, mdns_host_label,
    parse_mdns_events, truncate_lyra_label,
};
use crate::protocol::lyra::receive::{is_eligible_initial_packet, receive_lyra_session};
use crate::protocol::lyra::send::send_lyra_files;
use crate::tray::{TrayCommand, TrayController, TraySnapshot};
use anyhow::Result;
use chrono::Local;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::sync::{Notify, RwLock};
use tracing::{error, info, warn};

const MAX_TRACKED_PEERS: usize = 256;

struct BusyGuard(Arc<AtomicBool>);

impl BusyGuard {
    fn try_acquire(flag: &Arc<AtomicBool>) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self(Arc::clone(flag)))
    }
}

impl Drop for BusyGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

struct CachedPeer {
    info: PeerInfo,
    expires_at: Instant,
    lyra_group: Option<String>,
}

struct DaemonState {
    cfg: AppConfig,
    identity: Identity,
    lan: Option<LanInterface>,
    tcp_port: u16,
    huawei_udp_active: bool,
    lyra_active: bool,
    peers: HashMap<String, CachedPeer>,
    last_reply: HashMap<Ipv4Addr, Instant>,
    last_sender: Option<LastSenderInfo>,
    ui_url: Option<String>,
    firewall: FirewallStatus,
    warned_firewall_key: Option<String>,
    last_error_report: Option<ErrorReportInfo>,
    busy: Arc<AtomicBool>,
}

fn is_user_cancel_msg(msg: &str) -> bool {
    msg.contains("对方已取消") || msg.contains("对方拒绝") || msg.contains("对方未接受")
}

async fn record_and_prompt_error(
    state: &Arc<RwLock<DaemonState>>,
    notifier: &DesktopNotifier,
    slug: &str,
    category: &str,
    detail: &str,
) {
    if is_user_cancel_msg(detail) {
        notifier
            .notify_simple(&format!("LinDrop {category}"), detail, "dialog-information")
            .await;
        return;
    }
    let slug_s = slug.to_string();
    let cat_s = category.to_string();
    let det_s = detail.to_string();
    let captured = tokio::task::spawn_blocking(move || {
        crate::logging::capture_error_bundle(&slug_s, &cat_s, &det_s)
    })
    .await
    .ok()
    .and_then(|r| r.ok());
    if let Some(info) = captured {
        info!("[自动诊断] 已采集并打包异常日志 -> {}", info.bundle_path);
        {
            let mut st = state.write().await;
            st.last_error_report = Some(info.clone());
        }
        notifier.notify_error_feedback(&info).await;
    } else {
        notifier
            .notify_simple(&format!("LinDrop {category}"), detail, "dialog-error")
            .await;
    }
}

impl DaemonState {
    fn visible_peers(&mut self) -> Vec<PeerInfo> {
        let now = Instant::now();
        self.peers.retain(|_, v| now < v.expires_at);
        let mut list: Vec<PeerInfo> = self
            .peers
            .values()
            .filter(|v| !self.cfg.is_blocked(&v.info.id))
            .map(|v| v.info.clone())
            .collect();
        list.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        list
    }

    fn find_peer(&mut self, query: &str) -> Option<PeerInfo> {
        let q = query.trim();
        if q.is_empty() {
            return None;
        }
        let peers = self.visible_peers();
        if let Some(p) = peers.iter().find(|p| p.id == q) {
            return Some(p.clone());
        }
        if let Some(p) = peers.iter().find(|p| p.name.eq_ignore_ascii_case(q)) {
            return Some(p.clone());
        }
        let matches: Vec<&PeerInfo> = peers
            .iter()
            .filter(|p| p.name.to_lowercase().contains(&q.to_lowercase()))
            .collect();
        if matches.len() == 1 {
            return Some(matches[0].clone());
        }
        None
    }
}

async fn handle_rpc_request(
    req: RpcRequest,
    state: Arc<RwLock<DaemonState>>,
    notifier: DesktopNotifier,
    shutdown: Arc<Notify>,
) -> RpcResponse {
    match req {
        RpcRequest::Status => {
            let mut st = state.write().await;
            let peer_count = st.visible_peers().len();
            RpcResponse {
                ok: true,
                error: None,
                status: Some(StatusPayload {
                    pid: std::process::id(),
                    name: st.cfg.name.clone(),
                    destination: st.cfg.destination_path().to_string_lossy().into_owned(),
                    confirm_mode: st.cfg.confirm_mode,
                    trusted_only: st.cfg.trusted_only,
                    auto_accept_trusted: st.cfg.auto_accept_trusted,
                    interface: st.lan.as_ref().map(|l| l.name.clone()),
                    address: st.lan.as_ref().map(|l| l.address.to_string()),
                    huawei_udp_active: st.huawei_udp_active,
                    lyra_active: st.lyra_active,
                    peer_count,
                    trusted_count: st.cfg.trusted_devices.len(),
                    last_sender: st.last_sender.clone(),
                    ui_url: st.ui_url.clone(),
                    firewall: Some(st.firewall.clone()),
                    last_error_report: st.last_error_report.clone(),
                }),
                peers: None,
                history: None,
                trusted_devices: None,
                blocked_devices: None,
                last_sender: None,
                config: None,
                message: None,
            }
        }
        RpcRequest::Peers => {
            let mut st = state.write().await;
            let peers = st.visible_peers();
            RpcResponse {
                ok: true,
                error: None,
                status: None,
                peers: Some(peers),
                history: None,
                trusted_devices: None,
                blocked_devices: None,
                last_sender: None,
                config: None,
                message: None,
            }
        }
        RpcRequest::History { limit } => RpcResponse {
            ok: true,
            error: None,
            status: None,
            peers: None,
            history: Some(read_history(limit)),
            trusted_devices: None,
            blocked_devices: None,
            last_sender: None,
            config: None,
            message: None,
        },
        RpcRequest::ClearHistory => match clear_history() {
            Ok(()) => RpcResponse::ok_msg("已清空传输历史记录"),
            Err(e) => RpcResponse::err(format!("清空历史失败: {e}")),
        },
        RpcRequest::TrustList => {
            let st = state.read().await;
            RpcResponse {
                ok: true,
                error: None,
                status: None,
                peers: None,
                history: None,
                trusted_devices: Some(st.cfg.trusted_devices.clone()),
                blocked_devices: Some(st.cfg.blocked_devices.clone()),
                last_sender: st.last_sender.clone(),
                config: None,
                message: None,
            }
        }
        RpcRequest::TrustAddLast => {
            let mut st = state.write().await;
            let Some(ls) = st.last_sender.clone() else {
                return RpcResponse::err("尚无最近可信任的发送设备（请先用手机发送一次文件）");
            };
            st.cfg.trusted_devices.insert(
                ls.device_identifier.clone(),
                TrustedDevice {
                    name: ls.name.clone(),
                    brand: ls.brand.clone(),
                    added_at: Local::now().format("%Y-%m-%dT%H:%M:%S").to_string(),
                },
            );
            if let Err(e) = st.cfg.save() {
                return RpcResponse::err(format!("保存配置失败: {e}"));
            }
            RpcResponse::ok_msg(format!("已将 {} [{}] 加入受信任设备白名单", ls.name, ls.brand))
        }
        RpcRequest::TrustRemove { target } => {
            let mut st = state.write().await;
            let key = st
                .cfg
                .trusted_devices
                .iter()
                .find(|(k, v)| k.as_str() == target || k.starts_with(&target) || v.name == target)
                .map(|(k, _)| k.clone());
            let Some(k) = key else {
                return RpcResponse::err(format!("未找到受信任设备: {target}"));
            };
            let removed = st.cfg.trusted_devices.remove(&k);
            let _ = st.cfg.save();
            RpcResponse::ok_msg(format!(
                "已移除受信任设备: {}",
                removed.map(|d| d.name).unwrap_or(k)
            ))
        }
        RpcRequest::BlockList => {
            let st = state.read().await;
            RpcResponse {
                ok: true,
                error: None,
                status: None,
                peers: None,
                history: None,
                trusted_devices: None,
                blocked_devices: Some(st.cfg.blocked_devices.clone()),
                last_sender: None,
                config: None,
                message: None,
            }
        }
        RpcRequest::BlockAdd { id, name, brand } => {
            let id = id.trim().to_string();
            if id.is_empty() {
                return RpcResponse::err("缺少设备 ID");
            }
            let mut st = state.write().await;
            let disp_name = if name.trim().is_empty() { id.clone() } else { name.trim().to_string() };
            let disp_brand = if brand.trim().is_empty() { "Huawei".to_string() } else { brand.trim().to_string() };
            st.cfg.blocked_devices.insert(
                id.clone(),
                BlockedDevice {
                    name: disp_name.clone(),
                    brand: disp_brand,
                    added_at: Local::now().format("%Y-%m-%dT%H:%M:%S").to_string(),
                },
            );
            st.peers.remove(&id);
            if let Err(e) = st.cfg.save() {
                return RpcResponse::err(format!("保存配置失败: {e}"));
            }
            info!("[黑名单] 已屏蔽设备 {disp_name} ({id})");
            RpcResponse::ok_msg(format!("已将 {disp_name} 加入黑名单，将不再显示该设备"))
        }
        RpcRequest::BlockRemove { target } => {
            let mut st = state.write().await;
            let key = st
                .cfg
                .blocked_devices
                .iter()
                .find(|(k, v)| k.as_str() == target || k.starts_with(&target) || v.name == target)
                .map(|(k, _)| k.clone());
            let Some(k) = key else {
                return RpcResponse::err(format!("黑名单中未找到设备: {target}"));
            };
            let removed = st.cfg.blocked_devices.remove(&k);
            let _ = st.cfg.save();
            RpcResponse::ok_msg(format!(
                "已将 {} 移出黑名单",
                removed.map(|d| d.name).unwrap_or(k)
            ))
        }
        RpcRequest::SetConfig {
            name,
            destination,
            interface,
            confirm_mode,
            trusted_only,
            auto_accept_trusted,
        } => {
            let mut st = state.write().await;
            if let Some(v) = name {
                st.cfg.name = v;
            }
            if let Some(v) = destination {
                st.cfg.destination = v;
            }
            if let Some(v) = interface {
                st.cfg.interface = v;
            }
            if let Some(v) = confirm_mode {
                st.cfg.confirm_mode = v;
            }
            if let Some(v) = trusted_only {
                st.cfg.trusted_only = v;
            }
            if let Some(v) = auto_accept_trusted {
                st.cfg.auto_accept_trusted = v;
            }
            if let Err(e) = st.cfg.save() {
                return RpcResponse::err(format!("保存配置失败: {e}"));
            }
            let cfg_clone = st.cfg.clone();
            RpcResponse {
                ok: true,
                error: None,
                status: None,
                peers: None,
                history: None,
                trusted_devices: None,
                blocked_devices: None,
                last_sender: None,
                config: Some(cfg_clone),
                message: Some("配置已更新并热生效".into()),
            }
        }
        RpcRequest::Send { peer, paths } => {
            let (_busy_guard, target_peer, lan, identity, display_name) = {
                let mut st = state.write().await;
                let Some(p) = st.find_peer(&peer) else {
                    let names: Vec<String> = st.visible_peers().into_iter().map(|x| x.name).collect();
                    return RpcResponse::err(format!("未找到设备 '{peer}'，当前附近设备: {names:?}"));
                };
                let Some(lan) = st.lan.clone() else {
                    return RpcResponse::err("当前无可用物理局域网连接");
                };
                let Some(guard) = BusyGuard::try_acquire(&st.busy) else {
                    return RpcResponse::err("当前正有另一项传输进行中，请稍候再试");
                };
                (guard, p, lan, st.identity.clone(), st.cfg.name.clone())
            };
            let Ok(peer_ip) = target_peer.host.parse::<Ipv4Addr>() else {
                return RpcResponse::err("无效的目标 IP");
            };
            let file_paths: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
            let send_outcome = if target_peer.protocol == "lyra" {
                let med = if target_peer.medium == 256 { 256 } else { 128 };
                send_lyra_files(peer_ip, target_peer.port, med, lan.address, &display_name, &file_paths)
                    .await
                    .map(|r| (r.count, r.total_bytes))
            } else {
                send_files(peer_ip, target_peer.port, lan.address, &identity, &display_name, &file_paths)
                    .await
                    .map(|r| (r.count, r.total_bytes))
            };
            match send_outcome {
                Ok((count, total_bytes)) => {
                    append_history(
                        &HistoryRecord {
                            time: Local::now().format("%Y-%m-%dT%H:%M:%S").to_string(),
                            direction: "send".into(),
                            state: "complete".into(),
                            peer: target_peer.name.clone(),
                            brand: target_peer.brand.clone(),
                            device_identifier: None,
                            count,
                            total: total_bytes,
                            files: paths,
                        },
                        200,
                    );
                    notifier
                        .notify_simple(
                            "LinDrop 发送完成",
                            &format!("已发送 {} 个文件至 {} ({})", count, target_peer.name, format_size(total_bytes)),
                            "emblem-default",
                        )
                        .await;
                    RpcResponse::ok_msg(format!(
                        "发送完成: {} 个文件 ({}) -> {}",
                        count,
                        format_size(total_bytes),
                        target_peer.name
                    ))
                }
                Err(e) => {
                    let detail = format!("{} ({}): {e:#}", target_peer.name, target_peer.protocol);
                    error!("[发送失败] {detail}");
                    let slug = if target_peer.protocol == "lyra" { "xiaomi-send" } else { "huawei-send" };
                    record_and_prompt_error(&state, &notifier, slug, "文件发送失败", &detail).await;
                    RpcResponse::err(format!("发送失败: {e:#}"))
                }
            }
        }
        RpcRequest::FirewallFix => {
            let lan_opt = { state.read().await.lan.clone() };
            let Some(lan) = lan_opt else {
                return RpcResponse::err("当前未检测到可用物理局域网网卡");
            };
            let lan_for_fix = lan.clone();
            let res = tokio::task::spawn_blocking(move || apply_firewall_fix(&lan_for_fix)).await;
            let fw = detect_firewall(Some(&lan));
            {
                let mut st = state.write().await;
                st.firewall = fw;
            }
            match res {
                Ok(Ok(msg)) => RpcResponse::ok_msg(msg),
                Ok(Err(e)) => RpcResponse::err(e.to_string()),
                Err(e) => RpcResponse::err(format!("执行放行失败: {e}")),
            }
        }
        RpcRequest::FirewallDismiss => {
            let lan_opt = { state.read().await.lan.clone() };
            let _ = dismiss_firewall(lan_opt.as_ref());
            let fw = detect_firewall(lan_opt.as_ref());
            {
                let mut st = state.write().await;
                st.firewall = fw;
            }
            RpcResponse::ok_msg("已忽略当前网段防火墙提示")
        }
        RpcRequest::DismissErrorReport => {
            state.write().await.last_error_report = None;
            RpcResponse::ok_msg("已忽略该异常反馈提示")
        }
        RpcRequest::Stop => {
            let sd = Arc::clone(&shutdown);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(150)).await;
                sd.notify_waiters();
            });
            RpcResponse::ok_msg("已通知守护进程停止")
        }
    }
}

async fn serve_unix_client(
    stream: UnixStream,
    state: Arc<RwLock<DaemonState>>,
    notifier: DesktopNotifier,
    shutdown: Arc<Notify>,
) {
    let expected_uid = unsafe { libc::geteuid() };
    let authorized = stream
        .peer_cred()
        .map(|cred| cred.uid() == expected_uid)
        .unwrap_or(false);
    if !authorized {
        warn!("拒绝非本机当前用户的控制接口连接");
        return;
    }
    let (reader, mut writer) = stream.into_split();
    let mut line = String::new();
    let mut br = BufReader::new(reader);
    if tokio::time::timeout(Duration::from_secs(5), br.read_line(&mut line))
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or(0)
        == 0
    {
        return;
    }
    let resp = match serde_json::from_str::<RpcRequest>(&line) {
        Ok(req) => handle_rpc_request(req, state, notifier, shutdown).await,
        Err(e) => RpcResponse::err(format!("无效请求: {e}")),
    };
    if let Ok(encoded) = serde_json::to_string(&resp) {
        let _ = writer.write_all(format!("{encoded}\n").as_bytes()).await;
    }
}

async fn handle_incoming_huawei_tcp(
    stream: tokio::net::TcpStream,
    peer_ip: Ipv4Addr,
    local_ip: Ipv4Addr,
    state: Arc<RwLock<DaemonState>>,
    notifier: DesktopNotifier,
) {
    let (_busy_guard, peer_name, peer_brand, identity, display_name, dest_dir, confirm_mode, trusted_only, auto_accept_trusted) = {
        let mut st = state.write().await;
        let peers = st.visible_peers();
        let Some(p) = peers
            .into_iter()
            .find(|p| p.protocol == "huawei" && p.host == peer_ip.to_string())
        else {
            warn!("忽略未发现来源 {peer_ip} 的连接");
            return;
        };
        let Some(guard) = BusyGuard::try_acquire(&st.busy) else {
            warn!("正在处理其他传输，忽略来自 {peer_ip} 的连接");
            return;
        };
        (
            guard,
            p.name,
            p.brand,
            st.identity.clone(),
            st.cfg.name.clone(),
            st.cfg.destination_path(),
            st.cfg.confirm_mode,
            st.cfg.trusted_only,
            st.cfg.auto_accept_trusted,
        )
    };

    let state_for_approve = Arc::clone(&state);
    let notifier_for_approve = notifier.clone();
    let pname_clone = peer_name.clone();
    let pbrand_clone = peer_brand.clone();
    let dest_clone = dest_dir.clone();

    let result = receive_session(
        stream,
        peer_ip,
        local_ip,
        &identity,
        &display_name,
        &dest_dir,
        move |offer| async move {
            let (is_trusted, is_blocked) = {
                let mut st = state_for_approve.write().await;
                let blocked = st.cfg.is_blocked(&offer.peer_fingerprint);
                if !blocked {
                    st.last_sender = Some(LastSenderInfo {
                        device_identifier: offer.peer_fingerprint.clone(),
                        name: pname_clone.clone(),
                        brand: pbrand_clone.clone(),
                        seen_at: Local::now().format("%Y-%m-%dT%H:%M:%S").to_string(),
                    });
                }
                (st.cfg.is_trusted(&offer.peer_fingerprint), blocked)
            };

            if is_blocked {
                info!("黑名单设备，已静默拒绝来自 {pname_clone} 的传输");
                return false;
            }
            if trusted_only && !is_trusted {
                info!("仅限受信任模式，已拒绝未信任设备 {pname_clone}");
                return false;
            }
            let summary = format!(
                "来自 {pname_clone} ({pbrand_clone})：{} 个文件（{}）",
                offer.file_count,
                format_size(offer.total_bytes)
            );
            info!("[收到传输请求] {summary}");

            if (is_trusted && auto_accept_trusted) || confirm_mode == ConfirmMode::Auto {
                info!("[自动接收] 已同意来自 {pname_clone} 的传输");
                notifier_for_approve
                    .notify_simple("LinDrop 正在接收文件", &summary, "folder-download")
                    .await;
                return true;
            }

            let prefer_dialog = confirm_mode == ConfirmMode::Dialog;
            let accepted = notifier_for_approve
                .ask_confirm(
                    "LinDrop 收到文件传输请求",
                    &format!("{summary}\n保存至 {}", dest_clone.display()),
                    Duration::from_secs(26),
                    prefer_dialog,
                )
                .await;
            info!("[确认结果] {}", if accepted { "已接受" } else { "已拒绝" });
            accepted
        },
    )
    .await;

    drop(_busy_guard);

    match result {
        Ok(res) if res.accepted => {
            {
                let mut st = state.write().await;
                st.firewall.needs_attention = false;
            }
            let paths: Vec<String> = res.files.iter().map(|f| f.path.clone()).collect();
            info!("[接收完成] 来自 {peer_name}，已保存 {} 个文件", paths.len());
            for p in &paths {
                info!("  -> {p}");
            }
            append_history(
                &HistoryRecord {
                    time: Local::now().format("%Y-%m-%dT%H:%M:%S").to_string(),
                    direction: "receive".into(),
                    state: "complete".into(),
                    peer: peer_name.clone(),
                    brand: peer_brand.clone(),
                    device_identifier: Some(res.peer_fingerprint),
                    count: paths.len(),
                    total: res.total_bytes,
                    files: paths.clone(),
                },
                200,
            );
            notifier
                .notify_received(
                    "LinDrop 接收完成",
                    &format!(
                        "来自 {peer_name}：{} 个文件（{}），点击打开所在文件夹",
                        paths.len(),
                        format_size(res.total_bytes)
                    ),
                    paths,
                    dest_dir,
                )
                .await;
        }
        Ok(_) => info!("[传输结束] 已拒绝来自 {peer_name} 的传输"),
        Err(e) => {
            let detail = format!("{peer_name}: {e:#}");
            error!("[接收失败] {detail}");
            record_and_prompt_error(&state, &notifier, "huawei-recv", "华为分享接收失败", &detail).await;
        }
    }
}

async fn handle_incoming_lyra_udp(
    _busy_guard: BusyGuard,
    udp_sock: tokio::net::UdpSocket,
    peer: SocketAddrV4,
    initial_packet: Vec<u8>,
    local_ip: Ipv4Addr,
    ident: [u8; 4],
    label: Vec<u8>,
    state: Arc<RwLock<DaemonState>>,
    notifier: DesktopNotifier,
    lyra_wake: Arc<Notify>,
) {
    let (dest_dir, confirm_mode, trusted_only) = {
        let st = state.read().await;
        (st.cfg.destination_path(), st.cfg.confirm_mode, st.cfg.trusted_only)
    };
    if trusted_only {
        return;
    }

    let notifier_for_approve = notifier.clone();
    let dest_clone = dest_dir.clone();

    let result = receive_lyra_session(
        udp_sock,
        peer,
        &initial_packet,
        local_ip,
        ident,
        &label,
        &dest_dir,
        move |offer| async move {
            let summary = format!(
                "来自 {} (Xiaomi · {})：{} 个文件（{}）",
                offer.peer_label,
                offer.first_name,
                offer.file_count,
                format_size(offer.total_bytes)
            );
            info!("[小米互传收到请求] {summary}");
            if confirm_mode == ConfirmMode::Auto {
                notifier_for_approve
                    .notify_simple("LinDrop 正在接收小米互传文件", &summary, "folder-download")
                    .await;
                return true;
            }
            let prefer_dialog = confirm_mode == ConfirmMode::Dialog;
            let accepted = notifier_for_approve
                .ask_confirm(
                    "LinDrop 收到小米互传请求",
                    &format!("{summary}\n保存至 {}", dest_clone.display()),
                    Duration::from_secs(26),
                    prefer_dialog,
                )
                .await;
            info!("[小米互传确认结果] {}", if accepted { "已接受" } else { "已拒绝" });
            accepted
        },
    )
    .await;

    drop(_busy_guard);
    lyra_wake.notify_one();

    match result {
        Ok(res) if res.accepted => {
            {
                let mut st = state.write().await;
                st.firewall.needs_attention = false;
            }
            let paths: Vec<String> = res.files.iter().map(|f| f.path.clone()).collect();
            info!("[小米互传接收完成] 来自 {}，已保存 {} 个文件", res.peer_label, paths.len());
            append_history(
                &HistoryRecord {
                    time: Local::now().format("%Y-%m-%dT%H:%M:%S").to_string(),
                    direction: "receive".into(),
                    state: "complete".into(),
                    peer: res.peer_label.clone(),
                    brand: "Xiaomi".into(),
                    device_identifier: None,
                    count: paths.len(),
                    total: res.total_bytes,
                    files: paths.clone(),
                },
                200,
            );
            notifier
                .notify_received(
                    "LinDrop 接收完成（小米互传）",
                    &format!(
                        "来自 {}：{} 个文件（{}），点击打开所在文件夹",
                        res.peer_label,
                        paths.len(),
                        format_size(res.total_bytes)
                    ),
                    paths,
                    dest_dir,
                )
                .await;
        }
        Ok(res) => info!("[小米互传结束] 已拒绝来自 {} 的传输", res.peer_label),
        Err(e) => {
            let detail = format!("{peer}: {e:#}");
            error!("[小米互传接收失败] {detail}");
            record_and_prompt_error(&state, &notifier, "xiaomi-recv", "小米互传接收失败", &detail).await;
        }
    }
}

pub async fn run_daemon(
    name_override: Option<String>,
    dest_override: Option<String>,
    iface_override: Option<String>,
    confirm_override: Option<ConfirmMode>,
) -> Result<()> {
    let _lock = InstanceLock::acquire()?;
    let mut cfg = AppConfig::load();
    if let Some(n) = name_override {
        cfg.name = n;
    }
    if let Some(d) = dest_override {
        cfg.destination = d;
    }
    if let Some(i) = iface_override {
        cfg.interface = i;
    }
    if let Some(c) = confirm_override {
        cfg.confirm_mode = c;
    }
    std::fs::create_dir_all(cfg.destination_path())?;

    let identity = Identity::load_or_create(&huawei_identity_path())?;
    let notifier = DesktopNotifier::new();
    let shutdown = Arc::new(Notify::new());
    let ui_url = crate::webui::spawn_daemon_ui().await.ok();

    let last_sender = read_history(20)
        .into_iter()
        .rev()
        .find(|r| r.direction == "receive" && r.device_identifier.is_some())
        .map(|r| LastSenderInfo {
            device_identifier: r.device_identifier.unwrap(),
            name: r.peer,
            brand: r.brand,
            seen_at: r.time,
        });

    let state = Arc::new(RwLock::new(DaemonState {
        cfg: cfg.clone(),
        identity,
        lan: None,
        tcp_port: 0,
        huawei_udp_active: false,
        lyra_active: false,
        peers: HashMap::new(),
        last_reply: HashMap::new(),
        last_sender,
        ui_url: ui_url.clone(),
        firewall: FirewallStatus::default(),
        warned_firewall_key: None,
        last_error_report: None,
        busy: Arc::new(AtomicBool::new(false)),
    }));

    // Unix control socket
    let sp = socket_path();
    if let Some(parent) = sp.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(&sp);
    let unix_listener = UnixListener::bind(&sp)?;
    let _ = std::fs::set_permissions(&sp, std::fs::Permissions::from_mode(0o600));

    info!("=== LinDrop Daemon ===");
    info!("设备名称 : {}", cfg.name);
    info!("保存目录 : {}", cfg.destination_path().display());
    info!("确认方式 : {}", cfg.confirm_mode.as_str());
    info!("控制接口 : {}", sp.display());
    info!("诊断日志 : {}", crate::logging::log_file_path().display());

    let (tray_tx, mut tray_rx) = tokio::sync::mpsc::unbounded_channel();
    let tray = Arc::new(
        TrayController::spawn(
            TraySnapshot {
                name: cfg.name.clone(),
                destination: cfg.destination_path(),
                address: None,
                peer_count: 0,
                confirm_mode: cfg.confirm_mode,
                trusted_only: cfg.trusted_only,
            },
            tray_tx,
        )
        .await,
    );

    // Tray command & periodic status sync task
    let tray_state = Arc::clone(&state);
    let tray_shutdown = Arc::clone(&shutdown);
    let tray_ref = Arc::clone(&tray);
    let tray_task = tokio::spawn(async move {
        let mut sync_tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tokio::select! {
                _ = tray_shutdown.notified() => break,
                Some(cmd) = tray_rx.recv() => {
                    match cmd {
                        TrayCommand::SetConfirmMode(mode) => {
                            let mut st = tray_state.write().await;
                            st.cfg.confirm_mode = mode;
                            let _ = st.cfg.save();
                            info!("[系统托盘] 确认方式已切换为 {}", mode.as_str());
                        }
                        TrayCommand::ToggleTrustedOnly => {
                            let mut st = tray_state.write().await;
                            st.cfg.trusted_only = !st.cfg.trusted_only;
                            let _ = st.cfg.save();
                            info!("[系统托盘] 仅允许受信任手机: {}", st.cfg.trusted_only);
                        }
                        TrayCommand::Quit => {
                            tray_shutdown.notify_waiters();
                            break;
                        }
                    }
                    let snap = {
                        let mut st = tray_state.write().await;
                        let peer_count = st.visible_peers().len();
                        TraySnapshot {
                            name: st.cfg.name.clone(),
                            destination: st.cfg.destination_path(),
                            address: st.lan.as_ref().map(|l| l.address.to_string()),
                            peer_count,
                            confirm_mode: st.cfg.confirm_mode,
                            trusted_only: st.cfg.trusted_only,
                        }
                    };
                    tray_ref.update(snap).await;
                }
                _ = sync_tick.tick() => {
                    let snap = {
                        let mut st = tray_state.write().await;
                        let peer_count = st.visible_peers().len();
                        TraySnapshot {
                            name: st.cfg.name.clone(),
                            destination: st.cfg.destination_path(),
                            address: st.lan.as_ref().map(|l| l.address.to_string()),
                            peer_count,
                            confirm_mode: st.cfg.confirm_mode,
                            trusted_only: st.cfg.trusted_only,
                        }
                    };
                    tray_ref.update(snap).await;
                }
            }
        }
    });

    // RPC accept task
    let rpc_state = Arc::clone(&state);
    let rpc_notifier = notifier.clone();
    let rpc_shutdown = Arc::clone(&shutdown);
    let rpc_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rpc_shutdown.notified() => break,
                res = unix_listener.accept() => {
                    if let Ok((stream, _)) = res {
                        let st = Arc::clone(&rpc_state);
                        let n = rpc_notifier.clone();
                        let sd = Arc::clone(&rpc_shutdown);
                        tokio::spawn(serve_unix_client(stream, st, n, sd));
                    }
                }
            }
        }
    });

    // Signal handler
    let sig_shutdown = Arc::clone(&shutdown);
    tokio::spawn(async move {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
        sig_shutdown.notify_waiters();
    });

    // Huawei Share LAN loop with automatic interface/IP rebind on network change
    loop {
        let pref = {
            let st = state.read().await;
            if st.cfg.interface.is_empty() { None } else { Some(st.cfg.interface.clone()) }
        };
        let Some(lan) = primary_lan_interface(pref.as_deref()) else {
            {
                let mut st = state.write().await;
                st.lan = None;
                st.huawei_udp_active = false;
                st.lyra_active = false;
            }
            tokio::select! {
                _ = shutdown.notified() => break,
                _ = tokio::time::sleep(Duration::from_secs(2)) => continue,
            }
        };

        let tcp_listener = match TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(lan.address, 0))).await {
            Ok(l) => l,
            Err(e) => {
                warn!("TCP 监听绑定失败 ({}): {e}", lan.address);
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        let tcp_port = tcp_listener.local_addr()?.port();
        let udp_sock = match bind_discovery_socket(&lan) {
            Ok(s) => s,
            Err(e) => {
                warn!("UDP 5684 绑定失败: {e}");
                tokio::time::sleep(Duration::from_secs(3)).await;
                continue;
            }
        };
        let coap_tx = bind_discovery_tx_socket(&lan).ok();

        let mdns_sock = match bind_mdns_socket(&lan) {
            Ok(s) => {
                info!("[mDNS 5353] 已在 {} ({}) 启动小米互传发现与广播", lan.name, lan.address);
                Some(s)
            }
            Err(e) => {
                warn!("小米互传 mDNS 5353 绑定失败（华为分享仍正常运行）: {e}");
                None
            }
        };
        let mdns_tx = if mdns_sock.is_some() {
            match bind_mdns_tx_socket(&lan) {
                Ok(s) => {
                    info!("[mDNS 5353] 已绑定独立源地址 {}:5353（免疫 Clash/VPN TUN 组播劫持）", lan.address);
                    Some(s)
                }
                Err(e) => {
                    warn!("[mDNS 5353] 绑定独立源地址 {}:5353 失败，回退默认发送套接字: {e}", lan.address);
                    None
                }
            }
        } else {
            None
        };
        let mdns_dest = SocketAddr::V4(SocketAddrV4::new(MDNS_ADDR, MDNS_PORT));
        let mut lyra_rx: Option<(tokio::net::UdpSocket, [u8; 4], u16)> = None;
        let mut last_mdns_reply: HashMap<Ipv4Addr, Instant> = HashMap::new();
        let lyra_wake = Arc::new(Notify::new());

        let fw_lan = lan.clone();
        let fw = tokio::task::spawn_blocking(move || detect_firewall(Some(&fw_lan)))
            .await
            .unwrap_or_default();
        let should_warn = {
            let mut st = state.write().await;
            st.lan = Some(lan.clone());
            st.tcp_port = tcp_port;
            st.huawei_udp_active = true;
            st.lyra_active = mdns_sock.is_some();
            st.firewall = fw.clone();
            let key = format!("{}:{}", fw.backend, lan.cidr());
            if fw.needs_attention && st.warned_firewall_key.as_deref() != Some(&key) {
                st.warned_firewall_key = Some(key);
                true
            } else {
                false
            }
        };
        info!("[UDP 5684] 已在 {} ({}/{}) 启动华为分享发现 (TCP:{tcp_port})", lan.name, lan.address, lan.prefix_len());
        if fw.needs_attention {
            warn!("[防火墙检测] {}", fw.summary);
            if should_warn {
                let n = notifier.clone();
                let msg = format!("{}。请打开 LinDrop 控制面板点击「一键自动放行」。", fw.summary);
                tokio::spawn(async move {
                    n.notify_simple("LinDrop 检测到防火墙可能拦截传输", &msg, "dialog-warning").await;
                });
            }
        }

        let mut recv_buf = [0u8; 8192];
        let mut mdns_buf = [0u8; 9001];
        let mut mdns_tx_buf = [0u8; 9001];
        let mut lyra_buf = [0u8; 4096];
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut coap_tick_idx: u64 = 0;
        let mut lyra_tick = tokio::time::interval(Duration::from_secs(4));
        let mut net_check = tokio::time::interval(Duration::from_secs(3));

        let should_exit = loop {
            tokio::select! {
                _ = shutdown.notified() => break true,
                _ = net_check.tick() => {
                    let pref = {
                        let st = state.read().await;
                        if st.cfg.interface.is_empty() { None } else { Some(st.cfg.interface.clone()) }
                    };
                    let current = primary_lan_interface(pref.as_deref());
                    if current.as_ref() != Some(&lan) {
                        info!("[网络变更] 检测到局域网变动，正在重新绑定套接字...");
                        break false;
                    }
                }
                _ = tick.tick() => {
                    let (busy, dev_name, recv_id) = {
                        let st = state.read().await;
                        (st.busy.load(Ordering::Acquire), st.cfg.name.clone(), st.identity.recv_identity.clone())
                    };
                    if !busy {
                        // Alternate mode=10 (proactive: directly visible on HarmonyOS share sheet)
                        // and mode=1 (discover: prompts nearby HarmonyOS phones to report their port).
                        let discovering = (coap_tick_idx % 2) == 1;
                        coap_tick_idx = coap_tick_idx.wrapping_add(1);
                        let pkt = build_advertisement(lan.address, tcp_port, &recv_id, &dev_name, discovering);
                        send_broadcast_and_multicast(coap_tx.as_ref().unwrap_or(&udp_sock), &lan, &pkt).await;
                    }
                }
                res = udp_sock.recv_from(&mut recv_buf) => {
                    if let Ok((n, SocketAddr::V4(src))) = res
                        && let Ok(peer) = decode_advertisement(&recv_buf[..n], *src.ip(), &lan)
                    {
                        if peer.confirmable {
                            let ack = build_coap_ack(peer.message_id);
                            let _ = udp_sock.send_to(&ack, SocketAddr::V4(src)).await;
                        }
                        let should_reply = {
                            let mut st = state.write().await;
                            if st.cfg.is_blocked(&peer.id) {
                                false
                            } else {
                                let now = Instant::now();
                                let is_new = !st.peers.contains_key(&peer.id);
                                if is_new && st.peers.len() >= MAX_TRACKED_PEERS {
                                    st.peers.retain(|_, v| now < v.expires_at);
                                }
                                if !is_new || st.peers.len() < MAX_TRACKED_PEERS {
                                    st.peers.insert(peer.id.clone(), CachedPeer {
                                        info: PeerInfo {
                                            id: peer.id.clone(),
                                            name: peer.name.clone(),
                                            brand: peer.brand.clone(),
                                            kind: peer.kind.clone(),
                                            host: peer.host.to_string(),
                                            port: peer.port,
                                            protocol: "huawei".into(),
                                            medium: 0,
                                        },
                                        expires_at: now + Duration::from_secs(30),
                                        lyra_group: None,
                                    });
                                    if is_new {
                                        info!("[附近设备] {} [{} / {}] ({}:{})", peer.name, peer.brand, peer.kind, peer.host, peer.port);
                                    }
                                }
                                if st.last_reply.len() >= MAX_TRACKED_PEERS {
                                    st.last_reply.retain(|_, t| now.duration_since(*t) < Duration::from_secs(60));
                                }
                                let ok = st.last_reply.get(&peer.host).map(|t| now.duration_since(*t) >= Duration::from_secs(2)).unwrap_or(true);
                                if ok && (st.last_reply.contains_key(&peer.host) || st.last_reply.len() < MAX_TRACKED_PEERS) {
                                    st.last_reply.insert(peer.host, now);
                                }
                                ok
                            }
                        };
                        if should_reply {
                            let (dev_name, recv_id) = {
                                let st = state.read().await;
                                (st.cfg.name.clone(), st.identity.recv_identity.clone())
                            };
                            let pkt = build_advertisement(lan.address, tcp_port, &recv_id, &dev_name, false);
                            let _ = coap_tx
                                .as_ref()
                                .unwrap_or(&udp_sock)
                                .send_to(&pkt, SocketAddr::V4(SocketAddrV4::new(peer.host, 5684)))
                                .await;
                        }
                    }
                }
                _ = lyra_wake.notified() => {
                    if let Some(ms) = mdns_tx.as_ref().or(mdns_sock.as_ref()) {
                        let (busy, dev_name, trusted_only, xiaomi_enabled) = {
                            let st = state.read().await;
                            (st.busy.load(Ordering::Acquire), st.cfg.name.clone(), st.cfg.trusted_only, st.cfg.xiaomi_enabled)
                        };
                        if xiaomi_enabled && !trusted_only && !busy && lyra_rx.is_none()
                            && let Ok(s) = tokio::net::UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(lan.address, 0))).await
                            && let Ok(local_addr) = s.local_addr()
                        {
                            let mut id = [0u8; 4];
                            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut id);
                            let label = truncate_lyra_label(&dev_name);
                            let pkt = build_advertisement_packet(id, lan.address, local_addr.port(), &label, 120);
                            let _ = ms.send_to(&pkt, mdns_dest).await;
                            lyra_rx = Some((s, id, local_addr.port()));
                        }
                    }
                }
                _ = lyra_tick.tick() => {
                    if let Some(ms) = mdns_tx.as_ref().or(mdns_sock.as_ref()) {
                        let (busy, dev_name, trusted_only, xiaomi_enabled) = {
                            let st = state.read().await;
                            (
                                st.busy.load(Ordering::Acquire),
                                st.cfg.name.clone(),
                                st.cfg.trusted_only,
                                st.cfg.xiaomi_enabled,
                            )
                        };
                        if xiaomi_enabled {
                            let q = build_ptr_query();
                            let _ = ms.send_to(&q, mdns_dest).await;
                        }
                        let label = truncate_lyra_label(&dev_name);
                        if xiaomi_enabled && !trusted_only && !busy {
                            if lyra_rx.is_none()
                                && let Ok(s) = tokio::net::UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(lan.address, 0))).await
                                && let Ok(local_addr) = s.local_addr()
                            {
                                let mut id = [0u8; 4];
                                rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut id);
                                lyra_rx = Some((s, id, local_addr.port()));
                            }
                            if let Some((_, id, port)) = lyra_rx.as_ref() {
                                let pkt = build_advertisement_packet(*id, lan.address, *port, &label, 120);
                                let _ = ms.send_to(&pkt, mdns_dest).await;
                            }
                        } else if let Some((_, old_id, old_port)) = lyra_rx.take() {
                            let bye = build_advertisement_packet(old_id, lan.address, old_port, &label, 0);
                            let _ = ms.send_to(&bye, mdns_dest).await;
                        }
                    }
                }
                res = async {
                    tokio::select! {
                        r = async {
                            match mdns_sock.as_ref() {
                                Some(s) => s.recv_from(&mut mdns_buf).await.map(|(n, a)| (true, n, a)),
                                None => std::future::pending().await,
                            }
                        } => r,
                        r = async {
                            match mdns_tx.as_ref() {
                                Some(s) => s.recv_from(&mut mdns_tx_buf).await.map(|(n, a)| (false, n, a)),
                                None => std::future::pending().await,
                            }
                        } => r,
                    }
                } => {
                    if let Ok((from_mcast, n, SocketAddr::V4(src))) = res {
                        let pkt = if from_mcast { &mdns_buf[..n] } else { &mdns_tx_buf[..n] };
                        let src_ip = *src.ip();
                        if lan.contains(src_ip)
                            && src_ip != lan.address
                            && let Some(ms) = mdns_tx.as_ref().or(mdns_sock.as_ref())
                            && let Some((_, id, port)) = lyra_rx.as_ref()
                            && let Some(wants_unicast) = match_lyra_query(pkt, Some(&mdns_host_label(*id)))
                        {
                            let now = Instant::now();
                            if last_mdns_reply.len() >= MAX_TRACKED_PEERS {
                                last_mdns_reply.retain(|_, t| now.duration_since(*t) < Duration::from_secs(60));
                            }
                            let rate_ok = last_mdns_reply
                                .get(&src_ip)
                                .map(|t| now.duration_since(*t) >= Duration::from_millis(400))
                                .unwrap_or(true);
                            if rate_ok {
                                let (busy, dev_name, trusted_only, xiaomi_enabled) = {
                                    let st = state.read().await;
                                    (st.busy.load(Ordering::Acquire), st.cfg.name.clone(), st.cfg.trusted_only, st.cfg.xiaomi_enabled)
                                };
                                if xiaomi_enabled && !trusted_only && !busy {
                                    last_mdns_reply.insert(src_ip, now);
                                    let label = truncate_lyra_label(&dev_name);
                                    let adv = build_advertisement_packet(*id, lan.address, *port, &label, 120);
                                    let _ = ms.send_to(&adv, mdns_dest).await;
                                    if wants_unicast || src.port() != MDNS_PORT {
                                        let _ = ms.send_to(&adv, SocketAddr::V4(src)).await;
                                    }
                                }
                            }
                        }
                        let events = parse_mdns_events(pkt, src, &lan);
                        if !events.is_empty() {
                            let mut st = state.write().await;
                            if st.cfg.xiaomi_enabled {
                                let now = Instant::now();
                                for ev in events {
                                    match ev {
                                        LyraMdnsEvent::Candidate(c) => {
                                            if st.cfg.is_blocked(&c.peer_id) {
                                                continue;
                                            }
                                            let group_key = format!("{}|{}|{}", c.host, c.instance_hex, c.kind);
                                            let prev_in_group = st.peers.iter().any(|(_, v)| v.lyra_group.as_deref() == Some(&group_key));
                                            // Deduplicate dual-medium (128/256) or port-rotated advertisements for the same Xiaomi device
                                            st.peers.retain(|k, v| {
                                                k == &c.peer_id || v.lyra_group.as_deref() != Some(&group_key)
                                            });
                                            let is_new = !st.peers.contains_key(&c.peer_id) && !prev_in_group;
                                            if is_new && st.peers.len() >= MAX_TRACKED_PEERS {
                                                st.peers.retain(|_, v| now < v.expires_at);
                                            }
                                            if !is_new || st.peers.len() < MAX_TRACKED_PEERS {
                                                if is_new {
                                                    info!("[附近设备] {} [Xiaomi / {}] ({}:{})", c.name, c.kind, c.host, c.port);
                                                }
                                                let ttl_secs = u64::from(c.ttl).clamp(20, 120);
                                                st.peers.insert(c.peer_id.clone(), CachedPeer {
                                                    info: PeerInfo {
                                                        id: c.peer_id,
                                                        name: c.name,
                                                        brand: "Xiaomi".into(),
                                                        kind: c.kind,
                                                        host: c.host.to_string(),
                                                        port: c.port,
                                                        protocol: "lyra".into(),
                                                        medium: c.medium,
                                                    },
                                                    expires_at: now + Duration::from_secs(ttl_secs),
                                                    lyra_group: Some(group_key),
                                                });
                                            }
                                        }
                                        LyraMdnsEvent::Withdrawal(w) => {
                                            st.peers.retain(|_, v| {
                                                !(v.info.protocol == "lyra"
                                                    && v.info.host == w.host.to_string()
                                                    && v.info.port == w.port
                                                    && v.info.medium == w.medium)
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                res = async {
                    match lyra_rx.as_ref() {
                        Some((s, _, _)) => s.recv_from(&mut lyra_buf).await,
                        None => std::future::pending().await,
                    }
                } => {
                    if let Ok((n, SocketAddr::V4(src))) = res
                        && is_eligible_initial_packet(&lan, src, &lyra_buf[..n])
                    {
                        let (guard_opt, dev_name, allowed) = {
                            let st = state.read().await;
                            let ok = st.cfg.xiaomi_enabled && !st.cfg.trusted_only;
                            let g = if ok { BusyGuard::try_acquire(&st.busy) } else { None };
                            (g, st.cfg.name.clone(), ok)
                        };
                        if allowed
                            && let Some(guard) = guard_opt
                            && let Some((rx_sock, rx_id, rx_port)) = lyra_rx.take()
                        {
                            let label = truncate_lyra_label(&dev_name);
                            if let Some(ms) = mdns_tx.as_ref().or(mdns_sock.as_ref()) {
                                let bye = build_advertisement_packet(rx_id, lan.address, rx_port, &label, 0);
                                let _ = ms.send_to(&bye, mdns_dest).await;
                            }
                            let init_pkt = lyra_buf[..n].to_vec();
                            let st = Arc::clone(&state);
                            let ntf = notifier.clone();
                            let wake = Arc::clone(&lyra_wake);
                            tokio::spawn(handle_incoming_lyra_udp(
                                guard, rx_sock, src, init_pkt, lan.address, rx_id, label, st, ntf, wake,
                            ));
                        }
                    }
                }
                res = tcp_listener.accept() => {
                    if let Ok((stream, addr)) = res
                        && let IpAddr::V4(peer_ip) = addr.ip()
                    {
                        let st = Arc::clone(&state);
                        let n = notifier.clone();
                        tokio::spawn(handle_incoming_huawei_tcp(stream, peer_ip, lan.address, st, n));
                    }
                }
            }
        };

        if let Some(ms) = mdns_tx.as_ref().or(mdns_sock.as_ref())
            && let Some((_, old_id, old_port)) = lyra_rx.take()
        {
            let dev_name = state.read().await.cfg.name.clone();
            let label = truncate_lyra_label(&dev_name);
            let bye = build_advertisement_packet(old_id, lan.address, old_port, &label, 0);
            let _ = ms.send_to(&bye, mdns_dest).await;
        }
        if should_exit {
            break;
        }
    }

    tray_task.abort();
    tray.shutdown().await;
    rpc_task.abort();
    let _ = std::fs::remove_file(&sp);
    info!("LinDrop 守护进程已停止。");
    Ok(())
}
