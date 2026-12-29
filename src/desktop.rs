// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

//! Native FreeDesktop D-Bus desktop integration (GNOME / KDE / Kylin UKUI / Deepin DDE).
//! Uses `org.freedesktop.Notifications` directly via `zbus` and falls back to
//! `zenity`/`kdialog` when notification servers do not advertise `actions`.

use futures_util::StreamExt;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::process::Command;
use tokio::sync::{Mutex, oneshot};
use zbus::zvariant::Value;
use zbus::{Connection, MatchRule, MessageStream};

const NOTIF_DEST: &str = "org.freedesktop.Notifications";
const NOTIF_PATH: &str = "/org/freedesktop/Notifications";
const NOTIF_IFACE: &str = "org.freedesktop.Notifications";

const FM_DEST: &str = "org.freedesktop.FileManager1";
const FM_PATH: &str = "/org/freedesktop/FileManager1";
const FM_IFACE: &str = "org.freedesktop.FileManager1";

const IMAGE_EXTS: &[&str] = &["jpg", "jpeg", "png", "webp", "gif", "bmp"];

fn escape_markup(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(c),
        }
    }
    out
}

#[derive(Clone)]
pub struct DesktopNotifier {
    inner: Arc<NotifierInner>,
}

struct NotifierInner {
    conn: Mutex<Option<Connection>>,
    waiters: Mutex<HashMap<u32, oneshot::Sender<Option<String>>>>,
    reveal_map: Mutex<HashMap<u32, (Vec<String>, PathBuf)>>,
    feedback_map: Mutex<HashMap<u32, (String, PathBuf, String)>>,
}

/// Dynamically resolve graphical session variables (`DISPLAY`, `WAYLAND_DISPLAY`, `XAUTHORITY`, etc.).
/// Essential when `systemd --user` starts `lindrop` at login before GNOME/UKUI imports GUI env vars.
pub fn resolve_gui_env() -> Vec<(String, String)> {
    const KEYS: &[&str] = &[
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XDG_CURRENT_DESKTOP",
        "XDG_SESSION_TYPE",
        "XAUTHORITY",
        "DBUS_SESSION_BUS_ADDRESS",
    ];
    let mut map: HashMap<String, String> = HashMap::new();
    for &k in KEYS {
        if let Ok(v) = std::env::var(k)
            && !v.is_empty()
        {
            map.insert(k.to_string(), v);
        }
    }
    if !map.contains_key("DISPLAY") && !map.contains_key("WAYLAND_DISPLAY") {
        if let Ok(out) = std::process::Command::new("systemctl")
            .args(["--user", "show-environment"])
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if let Some((k, v)) = line.split_once('=')
                    && KEYS.contains(&k)
                    && !v.is_empty()
                {
                    map.entry(k.to_string()).or_insert_with(|| v.to_string());
                }
            }
        }
    }
    if !map.contains_key("WAYLAND_DISPLAY") {
        let rt = std::env::var("XDG_RUNTIME_DIR")
            .unwrap_or_else(|_| format!("/run/user/{}", unsafe { libc::geteuid() }));
        if Path::new(&rt).join("wayland-0").exists() {
            map.insert("WAYLAND_DISPLAY".into(), "wayland-0".into());
        }
    }
    if !map.contains_key("DISPLAY") && Path::new("/tmp/.X11-unix/X0").exists() {
        map.insert("DISPLAY".into(), ":0".into());
    }
    map.into_iter().collect()
}

pub fn apply_gui_env_std(cmd: &mut std::process::Command) {
    for (k, v) in resolve_gui_env() {
        cmd.env(k, v);
    }
}

fn apply_gui_env_tokio(cmd: &mut Command, env: &[(String, String)]) {
    for (k, v) in env {
        cmd.env(k, v);
    }
}

impl DesktopNotifier {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(NotifierInner {
                conn: Mutex::new(None),
                waiters: Mutex::new(HashMap::new()),
                reveal_map: Mutex::new(HashMap::new()),
                feedback_map: Mutex::new(HashMap::new()),
            }),
        }
    }

    pub fn has_gui_session() -> bool {
        let env = resolve_gui_env();
        env.iter()
            .any(|(k, _)| matches!(k.as_str(), "DISPLAY" | "WAYLAND_DISPLAY" | "DBUS_SESSION_BUS_ADDRESS"))
    }

    async fn connection(&self) -> Option<Connection> {
        let mut guard = self.inner.conn.lock().await;
        if let Some(ref c) = *guard {
            return Some(c.clone());
        }
        let conn = Connection::session().await.ok()?;
        let inner = Arc::clone(&self.inner);
        let conn_clone = conn.clone();
        tokio::spawn(async move {
            let rule = MatchRule::builder()
                .msg_type(zbus::message::Type::Signal)
                .interface(NOTIF_IFACE)
                .ok()
                .map(|b| b.build());
            let Ok(mut stream) = (match rule {
                Some(r) => MessageStream::for_match_rule(r, &conn_clone, Some(64)).await,
                None => Ok(MessageStream::from(&conn_clone)),
            }) else {
                return;
            };
            while let Some(Ok(msg)) = stream.next().await {
                let header = msg.header();
                let member = header.member().map(|m| m.as_str()).unwrap_or("");
                if member == "ActionInvoked" {
                    if let Ok((nid, action)) = msg.body().deserialize::<(u32, String)>() {
                        if let Some(tx) = inner.waiters.lock().await.remove(&nid) {
                            let _ = tx.send(Some(action.clone()));
                        }
                        if action == "default"
                            && let Some((paths, fallback)) = inner.reveal_map.lock().await.remove(&nid)
                        {
                            let c = conn_clone.clone();
                            tokio::spawn(async move {
                                reveal_files_with_conn(Some(&c), &paths, &fallback).await;
                            });
                        } else if matches!(action.as_str(), "feedback" | "reveal")
                            && let Some((bundle_path, parent_dir, mailto_url)) =
                                inner.feedback_map.lock().await.remove(&nid)
                        {
                            let c = conn_clone.clone();
                            let open_mail = action == "feedback";
                            tokio::spawn(async move {
                                reveal_files_with_conn(Some(&c), &[bundle_path], &parent_dir).await;
                                if open_mail {
                                    let gui_env = resolve_gui_env();
                                    let mut c = Command::new("xdg-open");
                                    apply_gui_env_tokio(&mut c, &gui_env);
                                    let _ = c.arg(&mailto_url).status().await;
                                }
                            });
                        }
                    }
                } else if member == "NotificationClosed"
                    && let Ok((nid, _reason)) = msg.body().deserialize::<(u32, u32)>()
                {
                    if let Some(tx) = inner.waiters.lock().await.remove(&nid) {
                        let _ = tx.send(None);
                    }
                    inner.reveal_map.lock().await.remove(&nid);
                    inner.feedback_map.lock().await.remove(&nid);
                }
            }
            // Clear cached connection when the D-Bus signal stream ends so the next call reconnects cleanly.
            *inner.conn.lock().await = None;
        });
        *guard = Some(conn.clone());
        Some(conn)
    }

    pub async fn server_supports_actions(&self) -> bool {
        let Some(conn) = self.connection().await else {
            return false;
        };
        let Ok(reply) = conn
            .call_method(Some(NOTIF_DEST), NOTIF_PATH, Some(NOTIF_IFACE), "GetCapabilities", &())
            .await
        else {
            return false;
        };
        reply
            .body()
            .deserialize::<Vec<String>>()
            .map(|caps| caps.iter().any(|c| c == "actions"))
            .unwrap_or(false)
    }

    pub async fn notify_simple(&self, title: &str, body: &str, icon: &str) {
        if !Self::has_gui_session() {
            return;
        }
        let _ = self.send_notify(title, body, icon, &[], 1, 8000, None).await;
    }

    pub async fn ask_confirm(&self, title: &str, body: &str, timeout: Duration, prefer_dialog: bool) -> bool {
        if !Self::has_gui_session() {
            return false;
        }
        if prefer_dialog {
            if let Some(ans) = ask_dialog_fallback(title, body, timeout).await {
                return ans;
            }
            tracing::warn!("未安装 zenity/kdialog，弹窗确认自动降级为原生桌面通知按钮");
        }
        if self.server_supports_actions().await {
            if let Some(nid) = self
                .send_notify(
                    title,
                    body,
                    "document-save",
                    &["accept", "接收", "decline", "拒绝"],
                    2,
                    timeout.as_millis() as i32,
                    None,
                )
                .await
            {
                let (tx, rx) = oneshot::channel();
                self.inner.waiters.lock().await.insert(nid, tx);
                match tokio::time::timeout(timeout, rx).await {
                    Ok(Ok(Some(action))) => return action == "accept",
                    Ok(Ok(None)) | Ok(Err(_)) => return false,
                    Err(_) => {
                        self.inner.waiters.lock().await.remove(&nid);
                        self.close_notification(nid).await;
                        return false;
                    }
                }
            }
        }
        if !prefer_dialog {
            if let Some(ans) = ask_dialog_fallback(title, body, timeout).await {
                return ans;
            }
        }
        false
    }

    pub async fn notify_received(&self, title: &str, body: &str, paths: Vec<String>, fallback_dir: PathBuf) {
        if !Self::has_gui_session() {
            return;
        }
        let thumb = if paths.len() == 1 {
            let p = Path::new(&paths[0]);
            let is_img = p
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| IMAGE_EXTS.contains(&e.to_ascii_lowercase().as_str()))
                .unwrap_or(false);
            if is_img && p.is_file() {
                Some(paths[0].as_str())
            } else {
                None
            }
        } else {
            None
        };

        let icon = thumb.unwrap_or("folder-download");
        let actions: &[&str] = if self.server_supports_actions().await {
            &["default", "在文件夹中显示"]
        } else {
            &[]
        };

        if let Some(nid) = self.send_notify(title, body, icon, actions, 1, 10_000, thumb).await
            && !actions.is_empty()
        {
            self.inner
                .reveal_map
                .lock()
                .await
                .insert(nid, (paths, fallback_dir));
            let inner = Arc::clone(&self.inner);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(300)).await;
                inner.reveal_map.lock().await.remove(&nid);
            });
        }
    }

    pub async fn notify_error_feedback(&self, info: &crate::logging::ErrorReportInfo) {
        if !Self::has_gui_session() {
            return;
        }
        let title = format!("LinDrop {}（已自动打包日志）", info.category);
        let body = format!(
            "{}\n已采集最近日志并打包，是否反馈给作者排查？",
            info.summary
        );
        let actions: &[&str] = if self.server_supports_actions().await {
            &["feedback", "反馈给作者", "reveal", "查看日志包", "ignore", "暂不反馈"]
        } else {
            &[]
        };
        if let Some(nid) = self
            .send_notify(&title, &body, "dialog-error", actions, 1, 15_000, None)
            .await
            && !actions.is_empty()
        {
            let parent = Path::new(&info.bundle_path)
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(crate::logging::reports_dir);
            let mailto = crate::logging::build_feedback_mailto_url(info);
            self.inner
                .feedback_map
                .lock()
                .await
                .insert(nid, (info.bundle_path.clone(), parent, mailto));
            let inner = Arc::clone(&self.inner);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(300)).await;
                inner.feedback_map.lock().await.remove(&nid);
            });
        }
    }

    async fn send_notify(
        &self,
        title: &str,
        body: &str,
        icon: &str,
        actions: &[&str],
        urgency: u8,
        timeout_ms: i32,
        image_path: Option<&str>,
    ) -> Option<u32> {
        let conn = self.connection().await?;
        let mut hints: HashMap<&str, Value<'_>> = HashMap::new();
        hints.insert("urgency", Value::U8(urgency));
        hints.insert("desktop-entry", Value::from("lindrop"));
        if let Some(img) = image_path {
            hints.insert("image-path", Value::from(img));
        }
        let safe_body = escape_markup(body);
        let reply = conn
            .call_method(
                Some(NOTIF_DEST),
                NOTIF_PATH,
                Some(NOTIF_IFACE),
                "Notify",
                &("LinDrop", 0u32, icon, title, safe_body.as_str(), actions, hints, timeout_ms),
            )
            .await
            .ok()?;
        reply.body().deserialize::<u32>().ok()
    }

    async fn close_notification(&self, nid: u32) {
        if let Some(conn) = self.connection().await {
            let _ = conn
                .call_method(
                    Some(NOTIF_DEST),
                    NOTIF_PATH,
                    Some(NOTIF_IFACE),
                    "CloseNotification",
                    &(nid,),
                )
                .await;
        }
    }
}

async fn ask_dialog_fallback(title: &str, body: &str, timeout: Duration) -> Option<bool> {
    let gui_env = resolve_gui_env();
    let has_display = gui_env
        .iter()
        .any(|(k, _)| k == "DISPLAY" || k == "WAYLAND_DISPLAY");
    if !has_display {
        return None;
    }
    let secs = timeout.as_secs().max(1).to_string();
    if let Ok(exe) = std::env::current_exe() {
        let app = exe.with_file_name("lindrop-app");
        if app.is_file() {
            let mut cmd = Command::new(app);
            apply_gui_env_tokio(&mut cmd, &gui_env);
            cmd.kill_on_drop(true)
                .args(["--confirm", title, body, &secs]);
            match tokio::time::timeout(timeout + Duration::from_secs(3), cmd.status()).await {
                Ok(Ok(status)) => match status.code() {
                    Some(0) => return Some(true),
                    Some(10) => return Some(false),
                    _ => {} // GTK init failed or blocked -> fall through to zenity/kdialog/D-Bus
                },
                Err(_) => return Some(false),
                Ok(Err(_)) => {}
            }
        }
    }
    let mut zenity = Command::new("zenity");
    apply_gui_env_tokio(&mut zenity, &gui_env);
    zenity
        .kill_on_drop(true)
        .args([
            "--question",
            "--no-markup",
            &format!("--title={title}"),
            &format!("--text={body}"),
            "--ok-label=接收",
            "--cancel-label=拒绝",
            &format!("--timeout={secs}"),
        ]);
    match tokio::time::timeout(timeout + Duration::from_secs(2), zenity.status()).await {
        Ok(Ok(status)) => return Some(status.success()),
        Err(_) => return Some(false),
        Ok(Err(_)) => {}
    }
    let safe_body = escape_markup(body);
    let mut kdialog = Command::new("kdialog");
    apply_gui_env_tokio(&mut kdialog, &gui_env);
    kdialog
        .kill_on_drop(true)
        .args(["--title", title, "--yesno", &safe_body]);
    match tokio::time::timeout(timeout, kdialog.status()).await {
        Ok(Ok(status)) => return Some(status.success()),
        Err(_) => return Some(false),
        Ok(Err(_)) => {}
    }
    None
}

fn path_to_file_uri(path: &Path) -> Option<String> {
    let abs = std::fs::canonicalize(path).ok()?;
    let bytes = abs.as_os_str().as_encoded_bytes();
    let mut encoded = String::from("file://");
    for &b in bytes {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                encoded.push(b as char);
            }
            _ => encoded.push_str(&format!("%{b:02X}")),
        }
    }
    Some(encoded)
}

async fn reveal_files_with_conn(conn: Option<&Connection>, paths: &[String], fallback_dir: &Path) {
    let uris: Vec<String> = paths
        .iter()
        .take(20)
        .filter_map(|p| path_to_file_uri(Path::new(p)))
        .collect();

    if !uris.is_empty()
        && let Some(c) = conn
        && c.call_method(
            Some(FM_DEST),
            FM_PATH,
            Some(FM_IFACE),
            "ShowItems",
            &(uris, ""),
        )
        .await
        .is_ok()
    {
        return;
    }

    if let Ok(abs) = std::fs::canonicalize(fallback_dir)
        && abs.is_dir()
        && let Ok(mut child) = Command::new("xdg-open").arg(abs).spawn()
    {
        tokio::spawn(async move {
            let _ = child.wait().await;
        });
    }
}
