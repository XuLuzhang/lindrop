// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

//! Lightweight loopback-only HTTP server serving an embedded modern UI
//! opened in standalone `--app=` window mode (zero GUI toolkit dependencies,
//! 100% compatible with Ubuntu, KylinOS UKUI, UOS, KDE, and ARM64).

use crate::config::{
    AppConfig, BlockedDevice, ConfirmMode, autostart_enabled, clear_history, read_history,
    set_autostart,
};
use crate::firewall::{apply_firewall_fix, detect_firewall, dismiss_firewall};
use crate::ipc::{RpcRequest, rpc_call};
use crate::net::{list_lan_interfaces, primary_lan_interface};
use anyhow::Result;
use rand::RngCore;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const INDEX_HTML: &str = include_str!("../assets/index.html");
const STYLE_CSS: &str = include_str!("../assets/style.css");
const APP_JS: &str = include_str!("../assets/app.js");

#[derive(Deserialize)]
struct ConfigInput {
    name: String,
    destination: String,
    interface: String,
    confirm_mode: ConfirmMode,
    trusted_only: bool,
    auto_accept_trusted: bool,
    #[serde(default)]
    autostart: Option<bool>,
}

#[derive(Deserialize)]
struct TrustRemoveInput {
    target: String,
}

#[derive(Deserialize)]
struct BlockAddInput {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    brand: String,
}

#[derive(Deserialize)]
struct OpenUrlInput {
    url: String,
}

#[derive(Deserialize)]
struct SendInput {
    peer: String,
    paths: Vec<String>,
}

#[derive(Deserialize)]
struct FolderPickInput {
    #[serde(default)]
    initial: String,
}

#[derive(Deserialize)]
struct RevealInput {
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    fallback_dir: String,
}

fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_valid_host(headers: &HashMap<String, String>, port: u16) -> bool {
    let Some(host) = headers.get("host") else {
        return false;
    };
    let h = host.trim().to_ascii_lowercase();
    h == format!("127.0.0.1:{port}") || h == format!("localhost:{port}")
}

fn is_valid_origin(headers: &HashMap<String, String>, port: u16) -> bool {
    if let Some(origin) = headers.get("origin") {
        let o = origin.trim().to_ascii_lowercase();
        if o != format!("http://127.0.0.1:{port}") && o != format!("http://localhost:{port}") {
            return false;
        }
    }
    if let Some(sfs) = headers.get("sec-fetch-site") {
        let s = sfs.trim().to_ascii_lowercase();
        if s != "same-origin" && s != "none" {
            return false;
        }
    }
    true
}

fn extract_query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}

fn extract_cookie<'a>(headers: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    let raw = headers.get("cookie")?;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=')
            && k.trim() == name
        {
            return Some(v.trim());
        }
    }
    None
}

async fn write_http(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    extra_headers: &str,
    body: &[u8],
) {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Frame-Options: DENY\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n{extra_headers}Connection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.flush().await;
}

async fn read_http_request(
    stream: &mut TcpStream,
) -> Option<(String, String, String, HashMap<String, String>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > 65_536 {
            return None;
        }
    }
    let header_text = String::from_utf8_lossy(&buf[..header_end - 4]);
    let mut lines = header_text.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let raw_target = parts.next()?.to_string();
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (raw_target, String::new()),
    };

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
        .min(4 * 1024 * 1024);

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);
    Some((method, path, query, headers, body))
}

async fn api_snapshot() -> Value {
    let local_cfg = AppConfig::load();
    let autostart = tokio::task::spawn_blocking(autostart_enabled)
        .await
        .unwrap_or(false);
    let interfaces: Vec<Value> = list_lan_interfaces(None)
        .into_iter()
        .map(|l| json!({ "name": l.name, "address": l.address.to_string(), "prefix": l.prefix_len() }))
        .collect();

    if let Ok(sr) = rpc_call(&RpcRequest::Status, 2).await
        && sr.ok
    {
        let peers = rpc_call(&RpcRequest::Peers, 2)
            .await
            .ok()
            .and_then(|r| r.peers)
            .unwrap_or_default();
        let trust = rpc_call(&RpcRequest::TrustList, 2).await.ok();
        let trusted = trust
            .as_ref()
            .and_then(|r| r.trusted_devices.clone())
            .unwrap_or_else(|| local_cfg.trusted_devices.clone());
        let blocked = trust
            .as_ref()
            .and_then(|r| r.blocked_devices.clone())
            .unwrap_or_else(|| local_cfg.blocked_devices.clone());
        let last_sender = trust
            .and_then(|r| r.last_sender)
            .or_else(|| sr.status.as_ref().and_then(|s| s.last_sender.clone()));
        let history = rpc_call(&RpcRequest::History { limit: 30 }, 2)
            .await
            .ok()
            .and_then(|r| r.history)
            .unwrap_or_else(|| read_history(30));

        let fw = sr
            .status
            .as_ref()
            .and_then(|s| s.firewall.clone());
        let last_err = sr
            .status
            .as_ref()
            .and_then(|s| s.last_error_report.clone());
        json!({
            "ok": true,
            "app_version": env!("CARGO_PKG_VERSION"),
            "daemon_online": true,
            "status": sr.status,
            "firewall": fw,
            "last_error_report": last_err,
            "autostart": autostart,
            "peers": peers,
            "trusted": trusted,
            "blocked": blocked,
            "last_sender": last_sender,
            "history": history,
            "interfaces": interfaces,
            "config": local_cfg,
        })
    } else {
        let pref = if local_cfg.interface.is_empty() { None } else { Some(local_cfg.interface.as_str()) };
        let lan = primary_lan_interface(pref);
        let fw = detect_firewall(lan.as_ref());
        json!({
            "ok": true,
            "app_version": env!("CARGO_PKG_VERSION"),
            "daemon_online": false,
            "status": null,
            "firewall": fw,
            "last_error_report": null,
            "autostart": autostart,
            "peers": [],
            "trusted": local_cfg.trusted_devices,
            "blocked": local_cfg.blocked_devices,
            "last_sender": null,
            "history": read_history(30),
            "interfaces": interfaces,
            "config": local_cfg,
        })
    }
}

async fn handle_api(method: &str, path: &str, body: &[u8]) -> Value {
    match (method, path) {
        ("GET", "/api/snapshot") => api_snapshot().await,
        ("POST", "/api/ping") => json!({ "ok": true }),
        ("POST", "/api/config") => {
            let Ok(inp) = serde_json::from_slice::<ConfigInput>(body) else {
                return json!({ "ok": false, "error": "无效的配置参数" });
            };
            if let Some(enable_auto) = inp.autostart {
                if let Ok(Err(e)) = tokio::task::spawn_blocking(move || set_autostart(enable_auto)).await {
                    return json!({ "ok": false, "error": format!("设置开机自启失败: {e}") });
                }
            }
            let req = RpcRequest::SetConfig {
                name: Some(inp.name.trim().to_string()),
                destination: Some(inp.destination.trim().to_string()),
                interface: Some(inp.interface.trim().to_string()),
                confirm_mode: Some(inp.confirm_mode),
                trusted_only: Some(inp.trusted_only),
                auto_accept_trusted: Some(inp.auto_accept_trusted),
            };
            if let Ok(r) = rpc_call(&req, 5).await
                && r.ok
            {
                return json!({ "ok": true, "message": "设置已保存并热生效" });
            }
            let mut cfg = AppConfig::load();
            cfg.name = inp.name.trim().to_string();
            cfg.destination = inp.destination.trim().to_string();
            cfg.interface = inp.interface.trim().to_string();
            cfg.confirm_mode = inp.confirm_mode;
            cfg.trusted_only = inp.trusted_only;
            cfg.auto_accept_trusted = inp.auto_accept_trusted;
            match cfg.save() {
                Ok(()) => json!({ "ok": true, "message": "设置已保存至本地配置" }),
                Err(e) => json!({ "ok": false, "error": format!("保存失败: {e}") }),
            }
        }
        ("POST", "/api/trust/add-last") => match rpc_call(&RpcRequest::TrustAddLast, 5).await {
            Ok(r) if r.ok => json!({ "ok": true, "message": r.message.unwrap_or_else(|| "已加入信任白名单".into()) }),
            Ok(r) => json!({ "ok": false, "error": r.error.unwrap_or_else(|| "添加失败".into()) }),
            Err(e) => json!({ "ok": false, "error": e.to_string() }),
        },
        ("POST", "/api/trust/remove") => {
            let Ok(inp) = serde_json::from_slice::<TrustRemoveInput>(body) else {
                return json!({ "ok": false, "error": "缺少目标参数" });
            };
            if let Ok(r) = rpc_call(&RpcRequest::TrustRemove { target: inp.target.clone() }, 5).await
                && r.ok
            {
                return json!({ "ok": true, "message": r.message.unwrap_or_else(|| "已移除信任".into()) });
            }
            let mut cfg = AppConfig::load();
            cfg.trusted_devices.remove(&inp.target);
            let _ = cfg.save();
            json!({ "ok": true, "message": "已移除受信任设备" })
        }
        ("POST", "/api/block/add") => {
            let Ok(inp) = serde_json::from_slice::<BlockAddInput>(body) else {
                return json!({ "ok": false, "error": "缺少设备参数" });
            };
            if let Ok(r) = rpc_call(
                &RpcRequest::BlockAdd {
                    id: inp.id.clone(),
                    name: inp.name.clone(),
                    brand: inp.brand.clone(),
                },
                5,
            )
            .await
                && r.ok
            {
                return json!({ "ok": true, "message": r.message.unwrap_or_else(|| "已加入黑名单".into()) });
            }
            let mut cfg = AppConfig::load();
            cfg.blocked_devices.insert(
                inp.id.clone(),
                BlockedDevice {
                    name: if inp.name.is_empty() { inp.id } else { inp.name },
                    brand: if inp.brand.is_empty() { "Huawei".into() } else { inp.brand },
                    added_at: chrono::Local::now().format("%Y-%m-%dT%H:%M:%S").to_string(),
                },
            );
            let _ = cfg.save();
            json!({ "ok": true, "message": "已加入黑名单" })
        }
        ("POST", "/api/block/remove") => {
            let Ok(inp) = serde_json::from_slice::<TrustRemoveInput>(body) else {
                return json!({ "ok": false, "error": "缺少目标参数" });
            };
            if let Ok(r) = rpc_call(&RpcRequest::BlockRemove { target: inp.target.clone() }, 5).await
                && r.ok
            {
                return json!({ "ok": true, "message": r.message.unwrap_or_else(|| "已移出黑名单".into()) });
            }
            let mut cfg = AppConfig::load();
            cfg.blocked_devices.remove(&inp.target);
            let _ = cfg.save();
            json!({ "ok": true, "message": "已移出黑名单" })
        }
        ("GET", "/api/check-update") => tokio::task::spawn_blocking(check_latest_release)
            .await
            .unwrap_or_else(|e| json!({ "ok": false, "error": format!("检查更新失败: {e}") })),
        ("GET", "/api/logs/summary") => tokio::task::spawn_blocking(|| {
            json!({
                "ok": true,
                "log_path": crate::logging::log_file_path().to_string_lossy(),
                "report": crate::logging::build_diagnostic_report(80),
            })
        })
        .await
        .unwrap_or_else(|e| json!({ "ok": false, "error": format!("读取日志失败: {e}") })),
        ("POST", "/api/logs/export") => tokio::task::spawn_blocking(|| {
            match crate::logging::export_diagnostic_file() {
                Ok(path) => {
                    let path_str = path.to_string_lossy().into_owned();
                    let parent = path
                        .parent()
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    reveal_paths(&[path_str.clone()], &parent);
                    json!({
                        "ok": true,
                        "path": path_str,
                        "report": crate::logging::build_diagnostic_report(60),
                        "message": format!("诊断日志已保存至 {}", path.display()),
                    })
                }
                Err(e) => json!({ "ok": false, "error": format!("导出诊断日志失败: {e}") }),
            }
        })
        .await
        .unwrap_or_else(|e| json!({ "ok": false, "error": format!("导出日志失败: {e}") })),
        ("POST", "/api/error-report/feedback") => {
            let info_opt = rpc_call(&RpcRequest::Status, 3)
                .await
                .ok()
                .and_then(|r| r.status)
                .and_then(|s| s.last_error_report);
            let Some(info) = info_opt else {
                return json!({ "ok": false, "error": "当前暂无待反馈的异常日志包" });
            };
            let bundle = info.bundle_path.clone();
            let mailto = crate::logging::build_feedback_mailto_url(&info);
            tokio::task::spawn_blocking(move || {
                let parent = std::path::Path::new(&bundle)
                    .parent()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                reveal_paths(&[bundle], &parent);
                let mut cmd = Command::new("xdg-open");
                cmd.arg(&mailto);
                let _ = spawn_reaped(cmd);
            });
            json!({
                "ok": true,
                "bundle_path": info.bundle_path,
                "message": "已定位诊断压缩包并打开邮件客户端（请将压缩包拖入附件）",
            })
        }
        ("POST", "/api/error-report/dismiss") => match rpc_call(&RpcRequest::DismissErrorReport, 3).await {
            Ok(r) if r.ok => json!({ "ok": true, "message": "已忽略该提示" }),
            Ok(r) => json!({ "ok": false, "error": r.error.unwrap_or_else(|| "操作失败".into()) }),
            Err(e) => json!({ "ok": false, "error": e.to_string() }),
        },
        ("POST", "/api/open-url") => {
            let Ok(inp) = serde_json::from_slice::<OpenUrlInput>(body) else {
                return json!({ "ok": false, "error": "缺少链接参数" });
            };
            let u = inp.url.trim();
            let allowed = u.starts_with("https://github.com/XuLuzhang/lindrop")
                || u.starts_with("https://gitee.com/")
                || u.starts_with("https://gitcode.com/")
                || u.starts_with("https://atomgit.com/")
                || u.starts_with("mailto:xhw1251@gmail.com");
            if !allowed {
                return json!({ "ok": false, "error": "仅允许打开官方白名单链接" });
            }
            let target = u.to_string();
            tokio::task::spawn_blocking(move || {
                let mut cmd = Command::new("xdg-open");
                cmd.arg(target);
                let _ = spawn_reaped(cmd);
            });
            json!({ "ok": true })
        }
        ("POST", "/api/send") => {
            let Ok(inp) = serde_json::from_slice::<SendInput>(body) else {
                return json!({ "ok": false, "error": "缺少发送参数" });
            };
            match rpc_call(&RpcRequest::Send { peer: inp.peer, paths: inp.paths }, 180).await {
                Ok(r) if r.ok => json!({ "ok": true, "message": r.message.unwrap_or_else(|| "发送完成".into()) }),
                Ok(r) => json!({ "ok": false, "error": r.error.unwrap_or_else(|| "发送失败".into()) }),
                Err(e) => json!({ "ok": false, "error": e.to_string() }),
            }
        }
        ("POST", "/api/pick-folder") => {
            let initial = serde_json::from_slice::<FolderPickInput>(body)
                .map(|v| v.initial)
                .unwrap_or_default();
            let picked = tokio::task::spawn_blocking(move || pick_folder_dialog(&initial))
                .await
                .ok()
                .flatten();
            json!({ "ok": true, "path": picked })
        }
        ("POST", "/api/pick-files") => {
            let files = tokio::task::spawn_blocking(pick_files_dialog)
                .await
                .unwrap_or_default();
            json!({ "ok": true, "paths": files })
        }
        ("POST", "/api/reveal") => {
            if let Ok(inp) = serde_json::from_slice::<RevealInput>(body) {
                tokio::task::spawn_blocking(move || reveal_paths(&inp.paths, &inp.fallback_dir));
            }
            json!({ "ok": true })
        }
        ("POST", "/api/history/clear") => {
            if let Ok(r) = rpc_call(&RpcRequest::ClearHistory, 5).await
                && r.ok
            {
                return json!({ "ok": true, "message": r.message.unwrap_or_else(|| "已清空传输历史".into()) });
            }
            match clear_history() {
                Ok(()) => json!({ "ok": true, "message": "已清空传输历史" }),
                Err(e) => json!({ "ok": false, "error": format!("清空失败: {e}") }),
            }
        }
        ("POST", "/api/firewall/fix") => {
            if let Ok(r) = rpc_call(&RpcRequest::FirewallFix, 60).await {
                return if r.ok {
                    json!({ "ok": true, "message": r.message.unwrap_or_else(|| "防火墙规则已放行".into()) })
                } else {
                    json!({ "ok": false, "error": r.error.unwrap_or_else(|| "放行失败".into()) })
                };
            }
            let cfg = AppConfig::load();
            let pref = if cfg.interface.is_empty() { None } else { Some(cfg.interface.as_str()) };
            let Some(lan) = primary_lan_interface(pref) else {
                return json!({ "ok": false, "error": "未检测到可用局域网网卡" });
            };
            match tokio::task::spawn_blocking(move || apply_firewall_fix(&lan)).await {
                Ok(Ok(msg)) => json!({ "ok": true, "message": msg }),
                Ok(Err(e)) => json!({ "ok": false, "error": e.to_string() }),
                Err(e) => json!({ "ok": false, "error": e.to_string() }),
            }
        }
        ("POST", "/api/firewall/dismiss") => {
            if let Ok(r) = rpc_call(&RpcRequest::FirewallDismiss, 5).await
                && r.ok
            {
                return json!({ "ok": true, "message": r.message.unwrap_or_else(|| "已忽略提示".into()) });
            }
            let cfg = AppConfig::load();
            let pref = if cfg.interface.is_empty() { None } else { Some(cfg.interface.as_str()) };
            let lan = primary_lan_interface(pref);
            let _ = dismiss_firewall(lan.as_ref());
            json!({ "ok": true, "message": "已忽略当前网段防火墙提示" })
        }
        ("POST", "/api/daemon/stop") => {
            if let Ok(r) = rpc_call(&RpcRequest::Stop, 5).await
                && r.ok
            {
                return json!({ "ok": true, "message": "后台服务已退出" });
            }
            let ok = Command::new("systemctl")
                .args(["--user", "stop", "lindrop.service"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if ok {
                json!({ "ok": true, "message": "后台服务已退出" })
            } else {
                json!({ "ok": false, "error": "后台服务未在运行或停止失败" })
            }
        }
        ("POST", "/api/daemon/start") => {
            let ok = Command::new("systemctl")
                .args(["--user", "start", "lindrop.service"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if ok {
                tokio::time::sleep(Duration::from_millis(700)).await;
                json!({ "ok": true, "message": "后台服务已启动" })
            } else {
                json!({ "ok": false, "error": "无法通过 systemd 启动，请手动运行 `lindrop daemon`" })
            }
        }
        _ => json!({ "ok": false, "error": "未知接口" }),
    }
}

fn parse_semver(tag: &str) -> Option<(u32, u32, u32)> {
    let cleaned = tag.trim().trim_start_matches(['v', 'V']);
    let core = cleaned.split('-').next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

fn check_latest_release() -> Value {
    let current = env!("CARGO_PKG_VERSION");
    let ua = format!("LinDrop/{current}");
    let out = Command::new("curl")
        .args([
            "-fsSL",
            "--max-time",
            "8",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            &format!("User-Agent: {ua}"),
            "https://api.github.com/repos/XuLuzhang/lindrop/releases/latest",
        ])
        .output();
    let Ok(out) = out else {
        return json!({ "ok": false, "current": current, "error": "未找到 curl，请直接前往项目主页查看新版本" });
    };
    if !out.status.success() {
        return json!({ "ok": false, "current": current, "error": "连接 GitHub 检查更新超时或受限，请稍后重试或访问国内镜像" });
    }
    let Ok(v) = serde_json::from_slice::<Value>(&out.stdout) else {
        return json!({ "ok": false, "current": current, "error": "解析版本信息失败" });
    };
    let latest_tag = v.get("tag_name").and_then(Value::as_str).unwrap_or("");
    let html_url = v
        .get("html_url")
        .and_then(Value::as_str)
        .unwrap_or("https://github.com/XuLuzhang/lindrop/releases");
    let notes = v.get("body").and_then(Value::as_str).unwrap_or("");
    let has_update = match (parse_semver(current), parse_semver(latest_tag)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    };
    json!({
        "ok": true,
        "current": format!("v{current}"),
        "latest": latest_tag,
        "has_update": has_update,
        "url": html_url,
        "notes": notes.chars().take(400).collect::<String>(),
    })
}

fn spawn_reaped(mut cmd: Command) -> bool {
    crate::desktop::apply_gui_env_std(&mut cmd);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    match cmd.spawn() {
        Ok(mut child) => {
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            true
        }
        Err(_) => false,
    }
}

fn validate_existing_dir(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let abs = std::fs::canonicalize(PathBuf::from(trimmed)).ok()?;
    abs.is_dir().then_some(abs)
}

fn find_lindrop_app_bin() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        let sibling = exe.with_file_name("lindrop-app");
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    None
}

fn pick_folder_dialog(initial: &str) -> Option<String> {
    let valid_dir = validate_existing_dir(initial);
    if let Some(app) = find_lindrop_app_bin() {
        let mut cmd = Command::new(app);
        crate::desktop::apply_gui_env_std(&mut cmd);
        cmd.arg("--pick-folder");
        if let Some(ref d) = valid_dir {
            cmd.arg(d);
        }
        if let Ok(out) = cmd.output()
            && out.status.success()
        {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            return (!s.is_empty()).then_some(s);
        }
    }
    let mut zcmd = Command::new("zenity");
    crate::desktop::apply_gui_env_std(&mut zcmd);
    zcmd.args(["--file-selection", "--directory", "--title=选择默认保存目录"]);
    if let Some(ref d) = valid_dir {
        let mut s = d.to_string_lossy().into_owned();
        if !s.ends_with('/') {
            s.push('/');
        }
        zcmd.arg(format!("--filename={s}"));
    }
    if let Ok(out) = zcmd.output()
        && out.status.success()
    {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !s.is_empty() {
            return Some(s);
        }
    }
    let mut kcmd = Command::new("kdialog");
    crate::desktop::apply_gui_env_std(&mut kcmd);
    kcmd.arg("--getexistingdirectory");
    if let Some(ref d) = valid_dir {
        kcmd.arg(d);
    } else {
        kcmd.arg(crate::config::home_dir());
    }
    kcmd.args(["--title", "选择默认保存目录"]);
    if let Ok(out) = kcmd.output()
        && out.status.success()
    {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !s.is_empty() {
            return Some(s);
        }
    }
    None
}

fn pick_files_dialog() -> Vec<String> {
    if let Some(app) = find_lindrop_app_bin() {
        let mut cmd = Command::new(app);
        crate::desktop::apply_gui_env_std(&mut cmd);
        if let Ok(out) = cmd.arg("--pick-files").output()
            && out.status.success()
        {
            return String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect();
        }
    }
    let mut zcmd = Command::new("zenity");
    crate::desktop::apply_gui_env_std(&mut zcmd);
    if let Ok(out) = zcmd
        .args(["--file-selection", "--multiple", "--separator=\n", "--title=选择要发送到手机的文件"])
        .output()
        && out.status.success()
    {
        return String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
    }
    let mut kcmd = Command::new("kdialog");
    crate::desktop::apply_gui_env_std(&mut kcmd);
    if let Ok(out) = kcmd
        .args(["--getopenfilename", "--multiple", "--separate-output", "--title", "选择要发送到手机的文件"])
        .output()
        && out.status.success()
    {
        return String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
    }
    Vec::new()
}

fn reveal_paths(paths: &[String], fallback_dir: &str) {
    let uris: Vec<String> = paths
        .iter()
        .take(20)
        .filter_map(|p| std::fs::canonicalize(PathBuf::from(p)).ok())
        .map(|abs| {
            let mut s = String::from("file://");
            for &b in abs.as_os_str().as_encoded_bytes() {
                match b {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => s.push(b as char),
                    _ => s.push_str(&format!("%{b:02X}")),
                }
            }
            format!("'{s}'")
        })
        .collect();
    if !uris.is_empty() {
        let variant = format!("[{}]", uris.join(", "));
        if Command::new("gdbus")
            .args([
                "call", "--session",
                "--dest", "org.freedesktop.FileManager1",
                "--object-path", "/org/freedesktop/FileManager1",
                "--method", "org.freedesktop.FileManager1.ShowItems",
                &variant, "",
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            return;
        }
    }
    if let Some(abs) = validate_existing_dir(fallback_dir) {
        let mut cmd = Command::new("xdg-open");
        cmd.arg(abs);
        let _ = spawn_reaped(cmd);
    }
}

fn launch_app_window(url: &str) -> bool {
    let browsers = [
        "google-chrome",
        "google-chrome-stable",
        "chromium",
        "chromium-browser",
        "microsoft-edge",
        "brave-browser",
        "qaxbrowser-safe",
        "browser360-cn-stable",
        "360browser",
    ];
    for bin in browsers {
        let mut cmd = Command::new(bin);
        cmd.args([
            &format!("--app={url}"),
            "--window-size=880,620",
            "--class=lindrop-ui",
        ]);
        if spawn_reaped(cmd) {
            return true;
        }
    }
    let mut cmd = Command::new("xdg-open");
    cmd.arg(url);
    spawn_reaped(cmd)
}

const HTML_CSP: &str = "Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'\r\n";

async fn serve_connection(mut stream: TcpStream, token: String, port: u16) {
    let Some((method, path, query, headers, body)) = read_http_request(&mut stream).await else {
        return;
    };
    if !is_valid_host(&headers, port) {
        write_http(
            &mut stream,
            "403 Forbidden",
            "text/plain; charset=utf-8",
            "",
            b"Forbidden host",
        )
        .await;
        return;
    }

    if method == "GET" && (path == "/" || path == "/index.html") {
        let query_ok = extract_query_param(&query, "token").is_some_and(|t| ct_eq(t, &token));
        let cookie_ok = extract_cookie(&headers, "lindrop_token").is_some_and(|t| ct_eq(t, &token));
        if !query_ok && !cookie_ok {
            write_http(
                &mut stream,
                "403 Forbidden",
                "text/plain; charset=utf-8",
                "",
                b"Forbidden: missing LinDrop UI session token (open via lindrop-app or `lindrop ui`)",
            )
            .await;
            return;
        }
        let html = INDEX_HTML.replace("__LINDROP_TOKEN__", &token);
        let extra = if query_ok {
            format!("{HTML_CSP}Set-Cookie: lindrop_token={token}; HttpOnly; SameSite=Strict; Path=/\r\n")
        } else {
            HTML_CSP.to_string()
        };
        write_http(&mut stream, "200 OK", "text/html; charset=utf-8", &extra, html.as_bytes()).await;
    } else if method == "GET" && path == "/style.css" {
        write_http(&mut stream, "200 OK", "text/css; charset=utf-8", "", STYLE_CSS.as_bytes()).await;
    } else if method == "GET" && path == "/app.js" {
        write_http(&mut stream, "200 OK", "application/javascript; charset=utf-8", "", APP_JS.as_bytes()).await;
    } else if path.starts_with("/api/") {
        let tok_ok = headers
            .get("x-lindrop-token")
            .is_some_and(|t| ct_eq(t, &token));
        if !tok_ok || !is_valid_origin(&headers, port) {
            write_http(
                &mut stream,
                "403 Forbidden",
                "application/json",
                "",
                br#"{"ok":false,"error":"forbidden"}"#,
            )
            .await;
            return;
        }
        let resp = handle_api(&method, &path, &body).await;
        let bytes = serde_json::to_vec(&resp).unwrap_or_else(|_| b"{}".to_vec());
        write_http(&mut stream, "200 OK", "application/json; charset=utf-8", "", &bytes).await;
    } else {
        write_http(&mut stream, "404 Not Found", "text/plain", "", b"Not Found").await;
    }
}

/// Spawn the loopback UI HTTP server inside the persistent `lindrop daemon`.
/// Returns its authenticated local URL (`http://127.0.0.1:<port>/?token=...`).
pub async fn spawn_daemon_ui() -> Result<String> {
    let mut tok_bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut tok_bytes);
    let token = hex::encode(tok_bytes);

    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port();
    let url = format!("http://127.0.0.1:{port}/?token={token}");

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { continue };
            let tok = token.clone();
            tokio::spawn(serve_connection(stream, tok, port));
        }
    });
    Ok(url)
}

pub async fn run_ui(no_open: bool) -> Result<()> {
    // Prefer the persistent HTTP UI hosted inside the running daemon so background
    // browser tab throttling never disconnects the control panel.
    if let Ok(resp) = rpc_call(&RpcRequest::Status, 2).await
        && resp.ok
        && let Some(url) = resp.status.and_then(|s| s.ui_url)
    {
        if no_open {
            println!("LinDrop 控制面板地址: {url}");
        } else {
            let display = url.split('?').next().unwrap_or(&url);
            println!("正在打开 LinDrop 控制面板: {display}");
            let _ = launch_app_window(&url);
        }
        return Ok(());
    }

    // Fallback when daemon is not running yet: host locally until Ctrl+C.
    let mut tok_bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut tok_bytes);
    let token = hex::encode(tok_bytes);
    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port();
    let url = format!("http://127.0.0.1:{port}/?token={token}");

    if no_open {
        println!("LinDrop 临时控制面板已启动: {url}（按 Ctrl+C 退出）");
    } else {
        println!("LinDrop 临时控制面板已启动: http://127.0.0.1:{port}/（按 Ctrl+C 退出）");
        let _ = launch_app_window(&url);
    }

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            res = listener.accept() => {
                if let Ok((stream, _)) = res {
                    let tok = token.clone();
                    tokio::spawn(serve_connection(stream, tok, port));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn send_raw_http(port: u16, req: &str) -> String {
        let mut s = TcpStream::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    #[tokio::test]
    async fn webui_enforces_host_and_bootstrap_token() {
        let url = spawn_daemon_ui().await.unwrap();
        let rest = url.strip_prefix("http://127.0.0.1:").unwrap();
        let (port_s, q) = rest.split_once("/?token=").unwrap();
        let port: u16 = port_s.parse().unwrap();
        let token = q.to_string();

        // 1. DNS rebinding Host must be rejected
        let r1 = send_raw_http(port, &format!("GET /?token={token} HTTP/1.1\r\nHost: evil.attacker\r\n\r\n")).await;
        assert!(r1.starts_with("HTTP/1.1 403 Forbidden"));

        // 2. Bare GET / without token or cookie must be rejected
        let r2 = send_raw_http(port, &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")).await;
        assert!(r2.starts_with("HTTP/1.1 403 Forbidden"));

        // 3. Authenticated GET /?token=... succeeds and sets HttpOnly SameSite=Strict cookie
        let r3 = send_raw_http(port, &format!("GET /?token={token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")).await;
        assert!(r3.starts_with("HTTP/1.1 200 OK"));
        assert!(r3.contains("Set-Cookie: lindrop_token="));
        assert!(r3.contains("HttpOnly; SameSite=Strict"));

        // 4. Subsequent GET / with cookie succeeds
        let r4 = send_raw_http(
            port,
            &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: lindrop_token={token}\r\n\r\n"),
        )
        .await;
        assert!(r4.starts_with("HTTP/1.1 200 OK"));

        // 5. Cross-origin /api/ping rejected even with token
        let r5 = send_raw_http(
            port,
            &format!(
                "POST /api/ping HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://evil.example\r\nX-LinDrop-Token: {token}\r\nContent-Length: 0\r\n\r\n"
            ),
        )
        .await;
        assert!(r5.starts_with("HTTP/1.1 403 Forbidden"));
    }
}
