// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

//! Pure-Rust FreeDesktop StatusNotifierItem system tray via `ksni` (zbus).
//! Works natively on Ubuntu GNOME (AppIndicator), KylinOS (UKUI), UOS (DDE), and KDE Plasma.

use crate::config::ConfirmMode;
use ksni::menu::{CheckmarkItem, MenuItem, RadioGroup, RadioItem, StandardItem, SubMenu};
use ksni::{Handle, Icon, ToolTip, Tray, TrayMethods};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc::UnboundedSender;

#[derive(Debug, Clone)]
pub struct TraySnapshot {
    pub name: String,
    pub destination: PathBuf,
    pub address: Option<String>,
    pub peer_count: usize,
    pub confirm_mode: ConfirmMode,
    pub trusted_only: bool,
}

#[derive(Debug)]
pub enum TrayCommand {
    SetConfirmMode(ConfirmMode),
    ToggleTrustedOnly,
    Quit,
}

struct LinDropTray {
    snapshot: Arc<Mutex<TraySnapshot>>,
    cmd_tx: UnboundedSender<TrayCommand>,
    icon_pixmap: Vec<Icon>,
}

/// Generate the crisp EF-1 LinDrop ARGB32 icon:
/// azure-to-indigo squircle + soft concentric LAN signal arcs + 3-facet sculpted paper swift.
fn render_tray_icon(size: i32) -> Icon {
    let mut data = vec![0u8; (size * size * 4) as usize];
    let scale = size as f32 / 128.0;

    for y in 0..size {
        for x in 0..size {
            let fx = (x as f32 + 0.5) / scale;
            let fy = (y as f32 + 0.5) / scale;

            // Squircle SDF (6..122, radius 28 in 128px space)
            let qx = (fx - 64.0).abs() - 30.0;
            let qy = (fy - 64.0).abs() - 30.0;
            let dist = (qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0)) - 28.0;
            let bg_alpha = (0.5 - dist * scale).clamp(0.0, 1.0);
            if bg_alpha <= 0.0 {
                continue;
            }

            // Diagonal gradient: #0EA5E9 -> #2563EB -> #3730A3
            let t = ((fx * 0.8 + fy) / 220.0).clamp(0.0, 1.0);
            let (mut r, mut g, mut b) = if t < 0.52 {
                let u = t / 0.52;
                (
                    14.0 * (1.0 - u) + 37.0 * u,
                    165.0 * (1.0 - u) + 99.0 * u,
                    233.0 * (1.0 - u) + 235.0 * u,
                )
            } else {
                let u = (t - 0.52) / 0.48;
                (
                    37.0 * (1.0 - u) + 55.0 * u,
                    99.0 * (1.0 - u) + 48.0 * u,
                    235.0 * (1.0 - u) + 163.0 * u,
                )
            };

            // Concentric open signal arcs (open at bottom 45..135 deg)
            let dx = fx - 64.0;
            let dy = fy - 64.0;
            let rad = dx.hypot(dy);
            let angle = dy.atan2(dx);
            let in_open_bottom = angle > 0.785 && angle < 2.356;
            if !in_open_bottom {
                let a_outer = (2.8 - (rad - 44.0).abs()).clamp(0.0, 1.0) * 0.24;
                let a_inner = (2.8 - (rad - 30.0).abs()).clamp(0.0, 1.0) * 0.40;
                let a_ring = a_outer.max(a_inner);
                if a_ring > 0.0 {
                    r = r * (1.0 - a_ring) + 255.0 * a_ring;
                    g = g * (1.0 - a_ring) + 255.0 * a_ring;
                    b = b * (1.0 - a_ring) + 255.0 * a_ring;
                }
            }

            // Sculpted 3-facet origami swift (matching EF-1 SVG coordinates)
            let in_top = point_in_triangle(fx, fy, (96.0, 34.0), (29.0, 59.0), (55.0, 70.0));
            let in_bot = point_in_triangle(fx, fy, (96.0, 34.0), (63.0, 76.0), (80.0, 94.0));
            let in_mid1 = point_in_triangle(fx, fy, (96.0, 34.0), (55.0, 70.0), (59.0, 87.0));
            let in_mid2 = point_in_triangle(fx, fy, (96.0, 34.0), (59.0, 87.0), (63.0, 76.0));
            let in_tail = point_in_triangle(fx, fy, (59.0, 87.0), (69.0, 82.0), (63.0, 76.0));
            if in_top {
                r = 255.0;
                g = 255.0;
                b = 255.0;
            } else if in_bot {
                r = 238.0;
                g = 245.0;
                b = 252.0;
            } else if in_mid1 || in_mid2 {
                r = 158.0;
                g = 216.0;
                b = 253.0;
            } else if in_tail {
                r = 56.0;
                g = 189.0;
                b = 248.0;
            }

            let idx = ((y * size + x) * 4) as usize;
            data[idx] = (bg_alpha * 255.0) as u8;
            data[idx + 1] = r as u8;
            data[idx + 2] = g as u8;
            data[idx + 3] = b as u8;
        }
    }

    Icon {
        width: size,
        height: size,
        data,
    }
}

fn point_in_triangle(px: f32, py: f32, a: (f32, f32), b: (f32, f32), c: (f32, f32)) -> bool {
    let sign = |p1: (f32, f32), p2: (f32, f32), p3: (f32, f32)| {
        (p1.0 - p3.0) * (p2.1 - p3.1) - (p2.0 - p3.0) * (p1.1 - p3.1)
    };
    let d1 = sign((px, py), a, b);
    let d2 = sign((px, py), b, c);
    let d3 = sign((px, py), c, a);
    let has_neg = d1 < 0.0 || d2 < 0.0 || d3 < 0.0;
    let has_pos = d1 > 0.0 || d2 > 0.0 || d3 > 0.0;
    !(has_neg && has_pos)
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

fn open_control_panel() {
    // 1. Prefer native standalone WebView window (`lindrop-app`) if installed alongside `lindrop` or in PATH
    if let Ok(exe) = std::env::current_exe() {
        let sibling = exe.with_file_name("lindrop-app");
        if sibling.is_file() && spawn_reaped(Command::new(&sibling)) {
            return;
        }
    }
    if spawn_reaped(Command::new("lindrop-app")) {
        return;
    }
    // 2. Fallback for headless/minimal distros (e.g., Kylin V10 without WebKitGTK 4.1): `lindrop ui`
    if let Ok(exe) = std::env::current_exe() {
        let mut cmd = Command::new(exe);
        cmd.arg("ui");
        let _ = spawn_reaped(cmd);
    }
}

impl Tray for LinDropTray {
    fn id(&self) -> String {
        "lindrop".into()
    }

    fn title(&self) -> String {
        "LinDrop 灵传".into()
    }

    fn icon_name(&self) -> String {
        // Leave empty so ubuntu-appindicators / UKUI render our embedded ARGB icon_pixmap directly
        String::new()
    }

    fn icon_pixmap(&self) -> Vec<Icon> {
        self.icon_pixmap.clone()
    }

    fn tool_tip(&self) -> ToolTip {
        let st = self.snapshot.lock().unwrap_or_else(|e| e.into_inner());
        let desc = match &st.address {
            Some(ip) => format!("{} ({ip}) · 附近 {} 台设备", st.name, st.peer_count),
            None => format!("{} · 等待局域网连接", st.name),
        };
        ToolTip {
            title: "LinDrop 灵传".into(),
            description: desc,
            ..Default::default()
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        open_control_panel();
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let st = self.snapshot.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let status_label = match &st.address {
            Some(ip) => format!("{} ({ip}) · 附近 {} 台", st.name, st.peer_count),
            None => format!("{} · 未连接局域网", st.name),
        };
        let selected_mode = match st.confirm_mode {
            ConfirmMode::Notify => 0,
            ConfirmMode::Dialog => 1,
            ConfirmMode::Auto => 2,
        };
        let dest_for_open = st.destination.clone();

        vec![
            StandardItem {
                label: status_label,
                enabled: false,
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "打开 LinDrop 控制面板".into(),
                activate: Box::new(|_| open_control_panel()),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "打开下载文件夹".into(),
                activate: Box::new(move |_| {
                    if let Ok(abs) = std::fs::canonicalize(&dest_for_open)
                        && abs.is_dir()
                    {
                        let mut cmd = Command::new("xdg-open");
                        cmd.arg(abs);
                        let _ = spawn_reaped(cmd);
                    }
                }),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            SubMenu {
                label: "接收确认方式".into(),
                submenu: vec![
                    RadioGroup {
                        selected: selected_mode,
                        select: Box::new(|this: &mut Self, idx| {
                            let mode = match idx {
                                0 => ConfirmMode::Notify,
                                1 => ConfirmMode::Dialog,
                                _ => ConfirmMode::Auto,
                            };
                            let _ = this.cmd_tx.send(TrayCommand::SetConfirmMode(mode));
                        }),
                        options: vec![
                            RadioItem { label: "顶部通知按钮（推荐）".into(), ..Default::default() },
                            RadioItem { label: "弹窗确认".into(), ..Default::default() },
                            RadioItem { label: "全部自动接收".into(), ..Default::default() },
                        ],
                    }
                    .into(),
                ],
                ..Default::default()
            }
            .into(),
            CheckmarkItem {
                label: "仅允许受信任手机发送".into(),
                checked: st.trusted_only,
                activate: Box::new(|this: &mut Self| {
                    let _ = this.cmd_tx.send(TrayCommand::ToggleTrustedOnly);
                }),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "退出 LinDrop 后台服务".into(),
                activate: Box::new(|this: &mut Self| {
                    let _ = this.cmd_tx.send(TrayCommand::Quit);
                }),
                ..Default::default()
            }
            .into(),
        ]
    }
}

pub struct TrayController {
    snapshot: Arc<Mutex<TraySnapshot>>,
    cmd_tx: UnboundedSender<TrayCommand>,
    handle: tokio::sync::Mutex<Option<Handle<LinDropTray>>>,
    last_retry: tokio::sync::Mutex<std::time::Instant>,
}

impl TrayController {
    pub async fn spawn(initial: TraySnapshot, cmd_tx: UnboundedSender<TrayCommand>) -> Self {
        let snapshot = Arc::new(Mutex::new(initial));
        let tray = LinDropTray {
            snapshot: Arc::clone(&snapshot),
            cmd_tx: cmd_tx.clone(),
            icon_pixmap: vec![render_tray_icon(32), render_tray_icon(64)],
        };
        let handle = match tray.spawn().await {
            Ok(h) => {
                tracing::info!("[系统托盘] 已注册 StatusNotifierItem 托盘图标");
                Some(h)
            }
            Err(e) => {
                tracing::warn!("[系统托盘] 桌面托盘服务暂未就绪（将在后台自动重试注册）: {e}");
                None
            }
        };
        Self {
            snapshot,
            cmd_tx,
            handle: tokio::sync::Mutex::new(handle),
            last_retry: tokio::sync::Mutex::new(std::time::Instant::now()),
        }
    }

    pub async fn update(&self, snap: TraySnapshot) {
        if let Ok(mut guard) = self.snapshot.lock() {
            *guard = snap;
        }
        let mut guard = self.handle.lock().await;
        if let Some(ref h) = *guard {
            h.update(|_| {}).await;
            return;
        }
        let mut lr = self.last_retry.lock().await;
        if lr.elapsed() < std::time::Duration::from_secs(6) {
            return;
        }
        *lr = std::time::Instant::now();
        let tray = LinDropTray {
            snapshot: Arc::clone(&self.snapshot),
            cmd_tx: self.cmd_tx.clone(),
            icon_pixmap: vec![render_tray_icon(32), render_tray_icon(64)],
        };
        if let Ok(h) = tray.spawn().await {
            tracing::info!("[系统托盘] 桌面已就绪，已自动注册 StatusNotifierItem 托盘图标");
            *guard = Some(h);
        }
    }

    pub async fn shutdown(&self) {
        if let Some(ref h) = *self.handle.lock().await {
            h.shutdown().await;
        }
    }
}
