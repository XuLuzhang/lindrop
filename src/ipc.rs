// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use crate::config::{
    AppConfig, BlockedDevice, ConfirmMode, HistoryRecord, TrustedDevice, lock_path, socket_path,
};
use crate::firewall::FirewallStatus;
use crate::logging::ErrorReportInfo;

/// Single-instance advisory file lock (`flock`).
/// Kept on disk without unlinking on drop so rapid restarts cannot split-brain on separate inodes.
pub struct InstanceLock {
    _file: File,
}

impl InstanceLock {
    pub fn acquire() -> Result<Self> {
        let path = lock_path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&path)
            .with_context(|| format!("open lock {}", path.display()))?;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            bail!("LinDrop 守护进程已在运行中（使用 `lindrop status` 查看状态）");
        }
        file.set_len(0)?;
        let _ = writeln!(file, "{}", std::process::id());
        Ok(Self { _file: file })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerInfo {
    pub id: String,
    pub name: String,
    pub brand: String,
    pub kind: String,
    pub host: String,
    pub port: u16,
    pub protocol: String,
    #[serde(default)]
    pub medium: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LastSenderInfo {
    pub device_identifier: String,
    pub name: String,
    pub brand: String,
    pub seen_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RpcRequest {
    Status,
    Peers,
    History { limit: usize },
    ClearHistory,
    TrustList,
    TrustAddLast,
    TrustRemove { target: String },
    BlockList,
    BlockAdd {
        id: String,
        name: String,
        brand: String,
    },
    BlockRemove { target: String },
    SetConfig {
        name: Option<String>,
        destination: Option<String>,
        interface: Option<String>,
        confirm_mode: Option<ConfirmMode>,
        trusted_only: Option<bool>,
        auto_accept_trusted: Option<bool>,
    },
    Send {
        peer: String,
        paths: Vec<String>,
    },
    FirewallFix,
    FirewallDismiss,
    DismissErrorReport,
    Stop,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusPayload {
    pub pid: u32,
    pub name: String,
    pub destination: String,
    pub confirm_mode: ConfirmMode,
    pub trusted_only: bool,
    pub auto_accept_trusted: bool,
    pub interface: Option<String>,
    pub address: Option<String>,
    pub huawei_udp_active: bool,
    #[serde(default)]
    pub lyra_active: bool,
    pub peer_count: usize,
    pub trusted_count: usize,
    pub last_sender: Option<LastSenderInfo>,
    #[serde(default)]
    pub ui_url: Option<String>,
    #[serde(default)]
    pub firewall: Option<FirewallStatus>,
    #[serde(default)]
    pub last_error_report: Option<ErrorReportInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<StatusPayload>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peers: Option<Vec<PeerInfo>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub history: Option<Vec<HistoryRecord>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trusted_devices: Option<std::collections::BTreeMap<String, TrustedDevice>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked_devices: Option<std::collections::BTreeMap<String, BlockedDevice>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_sender: Option<LastSenderInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config: Option<AppConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl RpcResponse {
    pub fn ok_msg(msg: impl Into<String>) -> Self {
        Self {
            ok: true,
            error: None,
            status: None,
            peers: None,
            history: None,
            trusted_devices: None,
            blocked_devices: None,
            last_sender: None,
            config: None,
            message: Some(msg.into()),
        }
    }

    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(msg.into()),
            status: None,
            peers: None,
            history: None,
            trusted_devices: None,
            blocked_devices: None,
            last_sender: None,
            config: None,
            message: None,
        }
    }
}

pub async fn rpc_call(req: &RpcRequest, timeout_secs: u64) -> Result<RpcResponse> {
    let sp = socket_path();
    if !sp.exists() {
        bail!("LinDrop 后台服务未运行。请先运行 `lindrop daemon` 或 `systemctl --user start lindrop`。");
    }
    let fut = async {
        let stream = UnixStream::connect(&sp)
            .await
            .with_context(|| format!("连接控制接口 {}", sp.display()))?;
        let (reader, mut writer) = stream.into_split();
        let line = serde_json::to_string(req)? + "\n";
        writer.write_all(line.as_bytes()).await?;
        writer.shutdown().await?;

        let mut buf_reader = BufReader::new(reader);
        let mut resp_line = String::new();
        buf_reader.read_line(&mut resp_line).await?;
        if resp_line.is_empty() {
            bail!("守护进程未返回响应");
        }
        let resp: RpcResponse = serde_json::from_str(&resp_line)?;
        Ok(resp)
    };
    tokio::time::timeout(std::time::Duration::from_secs(timeout_secs), fut)
        .await
        .context("等待守护进程响应超时")?
}
