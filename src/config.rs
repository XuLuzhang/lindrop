// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

use anyhow::{Context, Result};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const APP_NAME: &str = "lindrop";

pub fn xdg_config_home() -> PathBuf {
    if let Ok(v) = std::env::var("XDG_CONFIG_HOME")
        && !v.trim().is_empty()
    {
        return PathBuf::from(v);
    }
    home_dir().join(".config")
}

pub fn xdg_data_home() -> PathBuf {
    if let Ok(v) = std::env::var("XDG_DATA_HOME")
        && !v.trim().is_empty()
    {
        return PathBuf::from(v);
    }
    home_dir().join(".local").join("share")
}

pub fn xdg_runtime_dir() -> PathBuf {
    if let Ok(v) = std::env::var("XDG_RUNTIME_DIR") {
        let p = PathBuf::from(v);
        if p.is_dir() {
            return p;
        }
    }
    let uid = unsafe { libc::geteuid() };
    PathBuf::from(format!("/tmp/lindrop-{uid}"))
}

pub fn home_dir() -> PathBuf {
    std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp"))
}

pub fn config_path() -> PathBuf {
    xdg_config_home().join(APP_NAME).join("config.toml")
}

pub fn data_dir() -> PathBuf {
    xdg_data_home().join(APP_NAME)
}

pub fn huawei_identity_path() -> PathBuf {
    data_dir().join("huawei").join("identity.pem")
}

pub fn history_path() -> PathBuf {
    data_dir().join("history.jsonl")
}

pub fn socket_path() -> PathBuf {
    xdg_runtime_dir().join("lindrop.sock")
}

pub fn lock_path() -> PathBuf {
    xdg_runtime_dir().join("lindrop.lock")
}

pub fn default_download_dir() -> String {
    if let Ok(out) = Command::new("xdg-user-dir").arg("DOWNLOAD").output()
        && out.status.success()
    {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !s.is_empty() && Path::new(&s).is_dir() {
            return s;
        }
    }
    for candidate in [home_dir().join("下载"), home_dir().join("Downloads")] {
        if candidate.is_dir() {
            return candidate.to_string_lossy().into_owned();
        }
    }
    home_dir().join("Downloads").to_string_lossy().into_owned()
}

pub fn default_device_name() -> String {
    let mut buf = [0u8; 256];
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    if rc == 0 {
        let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let name = String::from_utf8_lossy(&buf[..len]);
        let short = name.split('.').next().unwrap_or("").trim();
        if !short.is_empty() {
            return short.to_string();
        }
    }
    "Linux-PC".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfirmMode {
    Notify,
    Dialog,
    Auto,
}

impl Default for ConfirmMode {
    fn default() -> Self {
        Self::Notify
    }
}

impl ConfirmMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Notify => "notify",
            Self::Dialog => "dialog",
            Self::Auto => "auto",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedDevice {
    pub name: String,
    #[serde(default)]
    pub brand: String,
    pub added_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockedDevice {
    pub name: String,
    #[serde(default)]
    pub brand: String,
    pub added_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_device_name")]
    pub name: String,
    #[serde(default = "default_download_dir")]
    pub destination: String,
    #[serde(default)]
    pub interface: String,
    #[serde(default)]
    pub confirm_mode: ConfirmMode,
    #[serde(default)]
    pub trusted_only: bool,
    #[serde(default = "default_true")]
    pub auto_accept_trusted: bool,
    #[serde(default = "default_true")]
    pub huawei_enabled: bool,
    #[serde(default = "default_true")]
    pub xiaomi_enabled: bool,
    #[serde(default)]
    pub trusted_devices: BTreeMap<String, TrustedDevice>,
    #[serde(default)]
    pub blocked_devices: BTreeMap<String, BlockedDevice>,
}

fn default_true() -> bool {
    true
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            name: default_device_name(),
            destination: default_download_dir(),
            interface: String::new(),
            confirm_mode: ConfirmMode::Notify,
            trusted_only: false,
            auto_accept_trusted: true,
            huawei_enabled: true,
            xiaomi_enabled: true,
            trusted_devices: BTreeMap::new(),
            blocked_devices: BTreeMap::new(),
        }
    }
}

fn write_atomic_private(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let mut rnd = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut rnd);
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("lindrop"),
        hex::encode(rnd)
    );
    let tmp = path.with_file_name(tmp_name);
    let write_res = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

impl AppConfig {
    pub fn load() -> Self {
        let path = config_path();
        if let Ok(content) = fs::read_to_string(&path)
            && let Ok(cfg) = toml::from_str::<Self>(&content)
        {
            return cfg;
        }
        Self::default()
    }

    pub fn save(&self) -> Result<()> {
        let path = config_path();
        let encoded = toml::to_string_pretty(self).context("serialize config.toml")?;
        write_atomic_private(&path, encoded.as_bytes())
    }

    pub fn destination_path(&self) -> PathBuf {
        let raw = self.destination.trim();
        if let Some(rest) = raw.strip_prefix("~/") {
            return home_dir().join(rest);
        }
        if raw == "~" {
            return home_dir();
        }
        PathBuf::from(raw)
    }

    pub fn is_trusted(&self, device_id: &str) -> bool {
        self.trusted_devices.contains_key(device_id)
    }

    pub fn is_blocked(&self, device_id: &str) -> bool {
        self.blocked_devices.contains_key(device_id)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryRecord {
    pub time: String,
    pub direction: String,
    pub state: String,
    pub peer: String,
    pub brand: String,
    #[serde(default)]
    pub device_identifier: Option<String>,
    pub count: usize,
    pub total: u64,
    #[serde(default)]
    pub files: Vec<String>,
}

pub fn append_history(record: &HistoryRecord, max_entries: usize) {
    let path = history_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let Ok(line) = serde_json::to_string(record) else {
        return;
    };
    let mut lines: Vec<String> = fs::read_to_string(&path)
        .map(|s| s.lines().map(String::from).collect())
        .unwrap_or_default();
    lines.push(line);
    if lines.len() > max_entries {
        let drop_n = lines.len() - max_entries;
        lines.drain(0..drop_n);
    }
    let payload = lines.join("\n") + "\n";
    let _ = write_atomic_private(&path, payload.as_bytes());
}

pub fn read_history(limit: usize) -> Vec<HistoryRecord> {
    let path = history_path();
    let Ok(content) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    let all: Vec<&str> = content.lines().collect();
    let start = all.len().saturating_sub(limit);
    all[start..]
        .iter()
        .filter_map(|l| serde_json::from_str::<HistoryRecord>(l).ok())
        .collect()
}

pub fn clear_history() -> Result<()> {
    let path = history_path();
    if path.exists() {
        fs::remove_file(&path).with_context(|| format!("remove {}", path.display()))?;
    }
    Ok(())
}

fn autostart_desktop_path() -> PathBuf {
    xdg_config_home().join("autostart").join("lindrop-daemon.desktop")
}

fn systemd_unit_path() -> PathBuf {
    xdg_config_home().join("systemd").join("user").join("lindrop.service")
}

fn has_systemd_user() -> bool {
    Command::new("systemctl")
        .args(["--user", "status"])
        .output()
        .is_ok_and(|o| o.status.success() || !o.stdout.is_empty())
}

pub fn autostart_enabled() -> bool {
    if let Ok(out) = Command::new("systemctl")
        .args(["--user", "is-enabled", "lindrop.service"])
        .output()
        && out.status.success()
        && String::from_utf8_lossy(&out.stdout).trim() == "enabled"
    {
        return true;
    }
    let desk = autostart_desktop_path();
    if let Ok(content) = fs::read_to_string(&desk) {
        let disabled = content.lines().any(|l| {
            let t = l.trim();
            t.eq_ignore_ascii_case("Hidden=true")
                || t.eq_ignore_ascii_case("X-GNOME-Autostart-enabled=false")
                || t.eq_ignore_ascii_case("X-UKUI-Autostart-enabled=false")
        });
        return !disabled;
    }
    false
}

pub fn set_autostart(enabled: bool) -> Result<()> {
    let desk = autostart_desktop_path();
    let unit = systemd_unit_path();
    let bin = std::env::current_exe()
        .ok()
        .map(|p| {
            if p.file_name().and_then(|s| s.to_str()) == Some("lindrop-app") {
                p.with_file_name("lindrop")
            } else {
                p
            }
        })
        .filter(|p| p.is_file())
        .unwrap_or_else(|| home_dir().join(".local/bin/lindrop"));
    let bin_str = bin.to_string_lossy();

    if enabled {
        if has_systemd_user() {
            if !unit.is_file() {
                if let Some(parent) = unit.parent() {
                    fs::create_dir_all(parent)?;
                }
                let unit_text = format!(
                    "[Unit]\nDescription=LinDrop Linux — Huawei Share LAN Daemon\nAfter=network-online.target graphical-session.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart={bin_str} daemon\nRestart=on-failure\nRestartSec=3\nPassEnvironment=DISPLAY WAYLAND_DISPLAY XDG_CURRENT_DESKTOP XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS\n\n[Install]\nWantedBy=graphical-session.target default.target\n"
                );
                fs::write(&unit, unit_text)?;
                let _ = Command::new("systemctl").args(["--user", "daemon-reload"]).status();
            }
            let _ = Command::new("systemctl").args(["--user", "enable", "lindrop.service"]).status();
        }
        if let Some(parent) = desk.parent() {
            fs::create_dir_all(parent)?;
        }
        let desk_text = format!(
            "[Desktop Entry]\nType=Application\nName=LinDrop 后台服务\nComment=启动 LinDrop 局域网互传守护进程与系统托盘\nExec=sh -c 'systemctl --user import-environment DISPLAY WAYLAND_DISPLAY XDG_CURRENT_DESKTOP XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS 2>/dev/null; systemctl --user restart lindrop.service 2>/dev/null || exec \"{bin_str}\" daemon'\nIcon=lindrop\nTerminal=false\nX-GNOME-Autostart-enabled=true\nX-UKUI-Autostart-enabled=true\n"
        );
        fs::write(&desk, desk_text)?;
    } else {
        let _ = Command::new("systemctl")
            .args(["--user", "disable", "lindrop.service"])
            .status();
        if desk.exists() {
            let _ = fs::remove_file(&desk);
        }
    }
    Ok(())
}

pub fn format_size(num: u64) -> String {
    let mut v = num as f64;
    for unit in ["B", "KB", "MB", "GB"] {
        if v < 1024.0 || unit == "GB" {
            return if unit == "B" {
                format!("{num} B")
            } else {
                format!("{v:.1} {unit}")
            };
        }
        v /= 1024.0;
    }
    format!("{num} B")
}
