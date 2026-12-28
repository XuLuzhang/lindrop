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

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ErrorReportInfo {
    pub id: String,
    pub time: String,
    pub category: String,
    pub summary: String,
    pub bundle_path: String,
}

pub fn reports_dir() -> PathBuf {
    data_dir().join("reports")
}

fn prune_old_reports(dir: &PathBuf, keep: usize) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<(std::time::SystemTime, PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if p.is_file() {
                let m = e.metadata().ok()?.modified().ok()?;
                Some((m, p))
            } else {
                None
            }
        })
        .collect();
    files.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, p) in files.into_iter().skip(keep) {
        let _ = fs::remove_file(p);
    }
}

/// Automatically collect system snapshot + recent logs when a transfer/protocol error occurs,
/// package them into a `.tar.gz` archive under `~/.local/share/lindrop/reports/`, and prune old bundles.
pub fn capture_error_bundle(slug: &str, category: &str, detail: &str) -> Result<ErrorReportInfo> {
    let dir = reports_dir();
    fs::create_dir_all(&dir)?;
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));

    let now = Local::now();
    let stamp = now.format("%Y%m%d-%H%M%S").to_string();
    let time_str = now.format("%Y-%m-%d %H:%M:%S").to_string();
    let safe_slug: String = slug
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(24)
        .collect();
    let safe_slug = if safe_slug.is_empty() { "error".to_string() } else { safe_slug };
    let stem = format!("lindrop-bug-{safe_slug}-{stamp}");

    let report_body = format!(
        "=== 异常触发信息 ===\n\
         异常分类 : {category}\n\
         发生时间 : {time_str}\n\
         错误详情 : {detail}\n\n\
         {}",
        build_diagnostic_report(300)
    );

    let stage_dir = dir.join(&stem);
    let _ = fs::remove_dir_all(&stage_dir);
    fs::create_dir_all(&stage_dir)?;
    let summary_file = stage_dir.join("diagnostic-report.txt");
    fs::write(&summary_file, report_body.as_bytes())?;
    if let Ok(raw_log) = fs::read(log_file_path()) {
        let keep = raw_log.len().min(512 * 1024);
        let start = raw_log.len() - keep;
        let _ = fs::write(stage_dir.join("lindrop.log"), &raw_log[start..]);
    }

    let tar_path = dir.join(format!("{stem}.tar.gz"));
    let tar_ok = Command::new("tar")
        .args(["-czf", &tar_path.to_string_lossy(), "-C", &dir.to_string_lossy(), &stem])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let _ = fs::remove_dir_all(&stage_dir);

    let final_path = if tar_ok && tar_path.is_file() {
        let _ = fs::set_permissions(&tar_path, fs::Permissions::from_mode(0o644));
        tar_path
    } else {
        let txt_path = dir.join(format!("{stem}.txt"));
        fs::write(&txt_path, report_body.as_bytes())?;
        let _ = fs::set_permissions(&txt_path, fs::Permissions::from_mode(0o644));
        txt_path
    };

    prune_old_reports(&dir, 10);

    Ok(ErrorReportInfo {
        id: stem,
        time: time_str,
        category: category.to_string(),
        summary: detail.chars().take(240).collect(),
        bundle_path: final_path.to_string_lossy().into_owned(),
    })
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Build a `mailto:` URL targeting `xhw1251@gmail.com` pre-filled with the captured failure summary.
pub fn build_feedback_mailto_url(info: &ErrorReportInfo) -> String {
    let ver = env!("CARGO_PKG_VERSION");
    let subj = format!("LinDrop v{ver} 异常反馈：{}", info.category);
    let tail = read_recent_logs(25);
    let tail_trim: String = tail.chars().rev().take(900).collect::<String>().chars().rev().collect();
    let body = format!(
        "版本：v{ver}\n\
         系统：{} ({})\n\
         异常分类：{}\n\
         发生时间：{}\n\
         错误详情：{}\n\n\
         已自动打包完整诊断日志：{}\n\
         （请直接将该压缩包拖入邮件附件）\n\n\
         --- 最近关键日志 ---\n\
         {}\n",
        read_os_pretty_name(),
        read_kernel_release(),
        info.category,
        info.time,
        info.summary,
        info.bundle_path,
        tail_trim,
    );
    format!(
        "mailto:xhw1251@gmail.com?subject={}&body={}",
        percent_encode(&subj),
        percent_encode(&body)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_encoded_feedback_mailto() {
        let info = ErrorReportInfo {
            id: "lindrop-bug-test-20261228".into(),
            time: "2026-12-28 18:45:00".into(),
            category: "小米互传接收失败".into(),
            summary: "Lyra 通道协商失败: port_conflict".into(),
            bundle_path: "/tmp/lindrop-bug-test.tar.gz".into(),
        };
        let url = build_feedback_mailto_url(&info);
        assert!(url.starts_with("mailto:xhw1251@gmail.com?subject="));
        assert!(url.contains("&body="));
        assert!(!url.contains(' '));
        assert!(!url.contains('\n'));
    }
}
