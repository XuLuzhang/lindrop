// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

//! Persistent rotating file logger and privacy-safe diagnostic report exporter.

use crate::config::{AppConfig, data_dir};
use crate::firewall::detect_firewall;
use crate::net::primary_lan_interface;
use anyhow::{Context, Result};
use chrono::Local;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use tracing_subscriber::fmt::MakeWriter;

const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;

pub fn log_dir() -> PathBuf {
    data_dir().join("logs")
}

pub fn log_file_path() -> PathBuf {
    log_dir().join("lindrop.log")
}

fn open_rotating_log() -> io::Result<File> {
    let dir = log_dir();
    fs::create_dir_all(&dir)?;
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    let path = log_file_path();
    if let Ok(meta) = fs::metadata(&path)
        && meta.len() >= MAX_LOG_BYTES
    {
        let backup = dir.join("lindrop.log.1");
        let _ = fs::rename(&path, &backup);
    }
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&path)
}

#[derive(Clone)]
pub struct DualLogMakeWriter {
    lock: Arc<Mutex<()>>,
    write_file: bool,
}

impl DualLogMakeWriter {
    pub fn new(write_file: bool) -> Self {
        Self {
            lock: Arc::new(Mutex::new(())),
            write_file,
        }
    }
}

pub struct DualLogWriter {
    lock: Arc<Mutex<()>>,
    write_file: bool,
    buf: Vec<u8>,
}

impl<'a> MakeWriter<'a> for DualLogMakeWriter {
    type Writer = DualLogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        DualLogWriter {
            lock: Arc::clone(&self.lock),
            write_file: self.write_file,
            buf: Vec::with_capacity(256),
        }
    }
}

impl Write for DualLogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for DualLogWriter {
    fn drop(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        let _guard = self.lock.lock();
        let _ = io::stderr().write_all(&self.buf);
        if self.write_file
            && let Ok(mut f) = open_rotating_log()
        {
            let ts = Local::now().format("%Y-%m-%d %H:%M:%S");
            let _ = write!(f, "[{ts}] ");
            let _ = f.write_all(&self.buf);
        }
    }
}

fn read_os_pretty_name() -> String {
    if let Ok(content) = fs::read_to_string("/etc/os-release") {
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
                return rest.trim().trim_matches('"').to_string();
            }
        }
    }
    "Linux".to_string()
}

fn read_kernel_release() -> String {
    Command::new("uname")
        .arg("-sr")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

pub fn read_recent_logs(max_lines: usize) -> String {
    let mut lines: Vec<String> = Vec::new();
    let backup = log_dir().join("lindrop.log.1");
    let main_log = log_file_path();
    for path in [backup, main_log] {
        if let Ok(text) = fs::read_to_string(&path) {
            lines.extend(text.lines().map(String::from));
        }
    }
    if lines.is_empty()
        && let Ok(out) = Command::new("journalctl")
            .args(["--user", "-u", "lindrop.service", "-n", &max_lines.to_string(), "--no-pager"])
            .output()
        && out.status.success()
    {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !s.is_empty() {
            return s;
        }
    }
    if lines.is_empty() {
        return "(暂无持久化运行日志)".to_string();
    }
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}

/// Build a full privacy-safe diagnostic report containing environment info + recent logs.
pub fn build_diagnostic_report(max_lines: usize) -> String {
    let cfg = AppConfig::load();
    let pref = if cfg.interface.is_empty() { None } else { Some(cfg.interface.as_str()) };
    let lan = primary_lan_interface(pref);
    let fw = detect_firewall(lan.as_ref());
    let desktop = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_else(|_| "unknown".into());
    let session = std::env::var("XDG_SESSION_TYPE").unwrap_or_else(|_| "unknown".into());
    let now = Local::now().format("%Y-%m-%d %H:%M:%S");

    let lan_str = lan
        .as_ref()
        .map(|l| format!("{} ({}/{})", l.name, l.address, l.prefix_len()))
        .unwrap_or_else(|| "未检测到物理局域网网卡".into());

    format!(
        "=== LinDrop (灵传) 诊断报告 ===\n\
         生成时间 : {now}\n\
         应用版本 : v{}\n\
         操作系统 : {}\n\
         内核版本 : {}\n\
         桌面环境 : {desktop} ({session})\n\
         局域网   : {lan_str}\n\
         防火墙   : {} (active={}, needs_attention={})\n\
         确认方式 : {} | 仅受信任={} | 华为={} | 小米={}\n\
         日志文件 : {}\n\n\
         --- 最近运行日志 (最多 {max_lines} 行) ---\n\
         {}\n",
        env!("CARGO_PKG_VERSION"),
        read_os_pretty_name(),
        read_kernel_release(),
        fw.backend,
        fw.active,
        fw.needs_attention,
        cfg.confirm_mode.as_str(),
        cfg.trusted_only,
        cfg.huawei_enabled,
        cfg.xiaomi_enabled,
        log_file_path().display(),
        read_recent_logs(max_lines),
    )
}

/// Export a timestamped diagnostic report into the user's download directory and return its path.
pub fn export_diagnostic_file() -> Result<PathBuf> {
    let cfg = AppConfig::load();
    let dir = cfg.destination_path();
    fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
    let name = format!("lindrop-diagnostic-{}.txt", Local::now().format("%Y%m%d-%H%M%S"));
    let path = dir.join(name);
    let report = build_diagnostic_report(400);
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o644)
        .open(&path)
        .with_context(|| format!("write {}", path.display()))?;
    f.write_all(report.as_bytes())?;
    f.sync_all()?;
    Ok(path)
}
