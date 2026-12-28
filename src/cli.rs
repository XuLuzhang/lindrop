// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

use crate::config::{AppConfig, ConfirmMode, clear_history, config_path, format_size, read_history};
use crate::daemon::run_daemon;
use crate::doctor::run_doctor;
use crate::ipc::{RpcRequest, rpc_call};
use crate::webui::run_ui;
use anyhow::{Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use std::io::{self, IsTerminal};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ConfirmArg {
    Notify,
    Dialog,
    Auto,
}

impl From<ConfirmArg> for ConfirmMode {
    fn from(v: ConfirmArg) -> Self {
        match v {
            ConfirmArg::Notify => Self::Notify,
            ConfirmArg::Dialog => Self::Dialog,
            ConfirmArg::Auto => Self::Auto,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ToggleArg {
    On,
    Off,
}

#[derive(Parser)]
#[command(
    name = "lindrop",
    version,
    about = "LinDrop — Linux 原生局域网文件互传守护服务（华为分享 / 小米 / 互传联盟）"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// 启动后台守护进程
    Daemon {
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        dest: Option<String>,
        #[arg(long)]
        interface: Option<String>,
        #[arg(long, value_enum)]
        confirm: Option<ConfirmArg>,
    },
    /// 查看守护进程运行状态
    Status,
    /// 列出当前发现的附近设备
    Peers {
        #[arg(long)]
        json: bool,
    },
    /// 发送文件到附近设备
    Send {
        #[arg(long, default_value = "")]
        to: String,
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// 管理受信任设备白名单（自动秒收）
    Trust {
        #[command(subcommand)]
        action: Option<TrustAction>,
    },
    /// 管理设备黑名单（屏蔽后不再可见且自动拒绝传输）
    Block {
        #[command(subcommand)]
        action: Option<BlockAction>,
    },
    /// 查看或修改持久化配置
    Config {
        #[command(subcommand)]
        action: Option<ConfigAction>,
    },
    /// 查看或清空最近传输历史
    History {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        clear: bool,
    },
    /// 打开独立现代图形控制面板
    Ui {
        #[arg(long)]
        no_open: bool,
    },
    /// 检查网卡、端口、D-Bus 通知与防火墙环境
    Doctor,
    /// 优雅停止后台守护进程
    Stop,
}

#[derive(Subcommand)]
pub enum TrustAction {
    /// 列出受信任设备
    List,
    /// 将最近一次发送文件的设备加入白名单
    AddLast,
    /// 移除受信任设备（按名称或指纹前缀）
    Remove { target: String },
}

#[derive(Subcommand)]
pub enum BlockAction {
    /// 列出黑名单设备
    List,
    /// 将指定设备 ID 加入黑名单
    Add {
        id: String,
        #[arg(long, default_value = "")]
        name: String,
        #[arg(long, default_value = "Huawei")]
        brand: String,
    },
    /// 将设备移出黑名单（按名称或 ID 前缀）
    Remove { target: String },
}

#[derive(Subcommand)]
pub enum ConfigAction {
    /// 显示当前配置
    Show,
    /// 更新配置（守护进程运行时自动热生效）
    Set {
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        dest: Option<String>,
        #[arg(long)]
        interface: Option<String>,
        #[arg(long, value_enum)]
        confirm: Option<ConfirmArg>,
        #[arg(long, value_enum)]
        trusted_only: Option<ToggleArg>,
        #[arg(long, value_enum)]
        auto_accept_trusted: Option<ToggleArg>,
    },
}

pub async fn dispatch(cli: Cli) -> Result<i32> {
    match cli.command {
        Commands::Daemon {
            name,
            dest,
            interface,
            confirm,
        } => {
            run_daemon(name, dest, interface, confirm.map(Into::into)).await?;
            Ok(0)
        }
        Commands::Status => {
            let resp = rpc_call(&RpcRequest::Status, 5).await?;
            if !resp.ok {
                bail!("{}", resp.error.unwrap_or_else(|| "查询状态失败".into()));
            }
            if let Some(st) = resp.status {
                println!("运行状态   : 运行中 (PID {})", st.pid);
                println!("设备名称   : {}", st.name);
                println!("保存目录   : {}", st.destination);
                println!("确认方式   : {}", st.confirm_mode.as_str());
                println!(
                    "仅受信任   : {} (受信任自动秒收: {})",
                    if st.trusted_only { "是" } else { "否" },
                    if st.auto_accept_trusted { "开" } else { "关" }
                );
                println!(
                    "局域网网卡 : {} ({})",
                    st.interface.as_deref().unwrap_or("未检测到"),
                    st.address.as_deref().unwrap_or("-")
                );
                println!(
                    "华为分享   : {}",
                    if st.huawei_udp_active { "监听中 (UDP 5684)" } else { "未启动" }
                );
                println!(
                    "小米互传   : {}",
                    if st.lyra_active {
                        if st.trusted_only {
                            "仅发现 (mDNS 5353，受信任模式下关闭公开接收)"
                        } else {
                            "监听中 (mDNS 5353 + Lyra)"
                        }
                    } else {
                        "未启动"
                    }
                );
                println!("附近设备   : {} 台", st.peer_count);
                println!("受信任设备 : {} 台", st.trusted_count);
                if let Some(ls) = st.last_sender {
                    println!("最近发送者 : {} [{}] ({})", ls.name, ls.brand, ls.seen_at);
                }
            }
            Ok(0)
        }
        Commands::Peers { json } => {
            let resp = rpc_call(&RpcRequest::Peers, 5).await?;
            let peers = resp.peers.unwrap_or_default();
            if json {
                println!("{}", serde_json::to_string_pretty(&peers)?);
                return Ok(0);
            }
            if peers.is_empty() {
                println!("当前未发现附近设备（请确保手机与电脑在同一局域网并开启华为分享或小米互传）。");
                return Ok(0);
            }
            for (idx, p) in peers.iter().enumerate() {
                println!("{}. {}  [{} / {}] ({}:{})", idx + 1, p.name, p.brand, p.kind, p.host, p.port);
                println!("   ID: {}", p.id);
            }
            Ok(0)
        }
        Commands::Send { to, files } => {
            let mut abs_paths = Vec::with_capacity(files.len());
            for f in files {
                let p = std::fs::canonicalize(&f)?;
                if !p.is_file() {
                    bail!("不是普通文件: {}", f.display());
                }
                abs_paths.push(p.to_string_lossy().into_owned());
            }
            let target = if !to.is_empty() {
                to
            } else {
                let peers = rpc_call(&RpcRequest::Peers, 5).await?.peers.unwrap_or_default();
                if peers.is_empty() {
                    bail!("当前未发现附近设备。请先在手机上开启华为分享或小米互传并亮屏。");
                } else if peers.len() == 1 {
                    println!("自动选择唯一附近设备: {} [{}]", peers[0].name, peers[0].brand);
                    peers[0].id.clone()
                } else if io::stdin().is_terminal() {
                    println!("发现多台附近设备，请选择:");
                    for (i, p) in peers.iter().enumerate() {
                        println!("  {}) {} [{}]", i + 1, p.name, p.brand);
                    }
                    let mut line = String::new();
                    io::stdin().read_line(&mut line)?;
                    let idx: usize = line.trim().parse().unwrap_or(0);
                    if idx == 0 || idx > peers.len() {
                        bail!("已取消。");
                    }
                    peers[idx - 1].id.clone()
                } else {
                    bail!("发现多台设备，请使用 --to <设备名或ID> 指定目标。");
                }
            };
            println!("正在发送 {} 个文件，请在手机上确认接收...", abs_paths.len());
            let resp = rpc_call(
                &RpcRequest::Send {
                    peer: target,
                    paths: abs_paths,
                },
                180,
            )
            .await?;
            if resp.ok {
                println!("{}", resp.message.unwrap_or_else(|| "发送完成".into()));
                Ok(0)
            } else {
                bail!("{}", resp.error.unwrap_or_else(|| "发送失败".into()))
            }
        }
        Commands::Trust { action } => match action.unwrap_or(TrustAction::List) {
            TrustAction::List => {
                let (devices, last_sender) = match rpc_call(&RpcRequest::TrustList, 3).await {
                    Ok(r) if r.ok => (r.trusted_devices.unwrap_or_default(), r.last_sender),
                    _ => (AppConfig::load().trusted_devices, None),
                };
                if devices.is_empty() {
                    println!("当前没有受信任设备。");
                } else {
                    println!("已信任的设备（自动秒收）:");
                    for (id, d) in devices {
                        println!("- {} [{}]  添加于 {}", d.name, d.brand, d.added_at);
                        println!("  指纹: {id}");
                    }
                }
                if let Some(ls) = last_sender {
                    println!("\n最近发送者: {} [{}]，可执行 `lindrop trust add-last` 加入白名单。", ls.name, ls.brand);
                }
                Ok(0)
            }
            TrustAction::AddLast => {
                let resp = rpc_call(&RpcRequest::TrustAddLast, 5).await?;
                if resp.ok {
                    println!("{}", resp.message.unwrap_or_default());
                    Ok(0)
                } else {
                    bail!("{}", resp.error.unwrap_or_else(|| "添加失败".into()))
                }
            }
            TrustAction::Remove { target } => {
                let resp = rpc_call(&RpcRequest::TrustRemove { target }, 5).await?;
                if resp.ok {
                    println!("{}", resp.message.unwrap_or_default());
                    Ok(0)
                } else {
                    bail!("{}", resp.error.unwrap_or_else(|| "移除失败".into()))
                }
            }
        },
        Commands::Block { action } => match action.unwrap_or(BlockAction::List) {
            BlockAction::List => {
                let devices = match rpc_call(&RpcRequest::BlockList, 3).await {
                    Ok(r) if r.ok => r.blocked_devices.unwrap_or_default(),
                    _ => AppConfig::load().blocked_devices,
                };
                if devices.is_empty() {
                    println!("黑名单为空。");
                } else {
                    println!("已屏蔽的黑名单设备:");
                    for (id, d) in devices {
                        println!("- {} [{}]  添加于 {}", d.name, d.brand, d.added_at);
                        println!("  ID: {id}");
                    }
                }
                Ok(0)
            }
            BlockAction::Add { id, name, brand } => {
                let resp = rpc_call(&RpcRequest::BlockAdd { id, name, brand }, 5).await?;
                if resp.ok {
                    println!("{}", resp.message.unwrap_or_default());
                    Ok(0)
                } else {
                    bail!("{}", resp.error.unwrap_or_else(|| "拉黑失败".into()))
                }
            }
            BlockAction::Remove { target } => {
                let resp = rpc_call(&RpcRequest::BlockRemove { target }, 5).await?;
                if resp.ok {
                    println!("{}", resp.message.unwrap_or_default());
                    Ok(0)
                } else {
                    bail!("{}", resp.error.unwrap_or_else(|| "移出黑名单失败".into()))
                }
            }
        },
        Commands::Config { action } => match action.unwrap_or(ConfigAction::Show) {
            ConfigAction::Show => {
                let cfg = AppConfig::load();
                println!("配置文件: {}", config_path().display());
                println!("{}", toml::to_string_pretty(&cfg)?);
                Ok(0)
            }
            ConfigAction::Set {
                name,
                dest,
                interface,
                confirm,
                trusted_only,
                auto_accept_trusted,
            } => {
                let req = RpcRequest::SetConfig {
                    name: name.clone(),
                    destination: dest.clone(),
                    interface: interface.clone(),
                    confirm_mode: confirm.map(Into::into),
                    trusted_only: trusted_only.map(|t| matches!(t, ToggleArg::On)),
                    auto_accept_trusted: auto_accept_trusted.map(|t| matches!(t, ToggleArg::On)),
                };
                if let Ok(resp) = rpc_call(&req, 5).await
                    && resp.ok
                {
                    println!("{}", resp.message.unwrap_or_else(|| "配置已热生效".into()));
                    return Ok(0);
                }
                let mut cfg = AppConfig::load();
                if let Some(v) = name {
                    cfg.name = v;
                }
                if let Some(v) = dest {
                    cfg.destination = v;
                }
                if let Some(v) = interface {
                    cfg.interface = v;
                }
                if let Some(v) = confirm {
                    cfg.confirm_mode = v.into();
                }
                if let Some(v) = trusted_only {
                    cfg.trusted_only = matches!(v, ToggleArg::On);
                }
                if let Some(v) = auto_accept_trusted {
                    cfg.auto_accept_trusted = matches!(v, ToggleArg::On);
                }
                cfg.save()?;
                println!("已保存配置至 {}", config_path().display());
                Ok(0)
            }
        },
        Commands::History { limit, clear } => {
            if clear {
                if let Ok(r) = rpc_call(&RpcRequest::ClearHistory, 3).await
                    && r.ok
                {
                    println!("{}", r.message.unwrap_or_else(|| "已清空传输历史记录".into()));
                    return Ok(0);
                }
                clear_history()?;
                println!("已清空传输历史记录");
                return Ok(0);
            }
            let items = match rpc_call(&RpcRequest::History { limit }, 3).await {
                Ok(r) if r.ok => r.history.unwrap_or_default(),
                _ => read_history(limit),
            };
            if items.is_empty() {
                println!("暂无传输记录。");
                return Ok(0);
            }
            for item in items {
                let arrow = if item.direction == "receive" { "<-" } else { "->" };
                println!(
                    "[{}] {} {} ({}) {} 个文件 ({})",
                    item.time,
                    arrow,
                    item.peer,
                    item.brand,
                    item.count,
                    format_size(item.total)
                );
                for f in item.files {
                    println!("    {f}");
                }
            }
            Ok(0)
        }
        Commands::Ui { no_open } => {
            run_ui(no_open).await?;
            Ok(0)
        }
        Commands::Doctor => Ok(run_doctor().await),
        Commands::Stop => {
            let resp = rpc_call(&RpcRequest::Stop, 5).await?;
            println!("{}", resp.message.unwrap_or_else(|| "已通知停止".into()));
            Ok(0)
        }
    }
}
