# 系统架构设计（Architecture）

## 1. 整体分层架构

```text
+-----------------------------------------------------------------------+
|                    可选薄前端外壳（互不耦合、可独立启停）                  |
|  +--------------+  +------------------+  +------------+  +---------+  |
|  | lindrop CLI   |  | Nautilus/Dolphin |  | GNOME 快捷 |  | 托盘图标 |  |
|  | (status/send)|  |  右键发送菜单     |  | 开关扩展    |  | (ksni)  |  |
|  +------+-------+  +--------+---------+  +-----+------+  +----+----+  |
+---------|-------------------|------------------|--------------|-------+
          +-------------------+------------------+--------------+
                              | Local IPC (Unix Socket / D-Bus)
                              v
+-----------------------------------------------------------------------+
|                lindropd 核心系统服务 (systemd --user, 纯 Rust)           |
|                                                                       |
|  +----------------+   +--------------------+   +-------------------+  |
|  | 配置与白名单     |   | 网络监控与路由选择  |   | 原生 D-Bus 桌面层  |  |
|  | config.toml    |   | 物理网卡自动过滤    |   | Notifications     |  |
|  | trusted_ids    |   | 换网/休眠自动重绑   |   | FileManager1      |  |
|  +----------------+   +--------------------+   +-------------------+  |
|                                                                       |
|  +-----------------------------------------------------------------+  |
|  |                        协议引擎抽象层                             |  |
|  |  +-------------------+  +-----------------+  +---------------+  |  |
|  |  | 华为分享 (M1)      |  | 小米互传 Lyra(M2)|  | 互传联盟 (M3)  |  |  |
|  |  | CoAP UDP 5684     |  | mDNS _lyra-mdns |  | BlueZ (bluer) |  |  |
|  |  | RSA/AES-GCM/DFile |  | UDP/KCP 加密流   |  | BLE 扫描+广播  |  |  |
|  |  +-------------------+  +-----------------+  +---------------+  |  |
|  +-----------------------------------------------------------------+  |
+-----------------------------------------------------------------------+
```

---

## 2. 单二进制多入口设计

编译产物为单个可执行文件 `lindrop`（内部包含守护进程与客户端子命令），降低分发和打包复杂度：

- `lindrop daemon`：启动常驻后台服务（由 `systemd --user` 托管，带 `flock` 单实例锁）
- `lindrop status`：查询守护进程状态、当前网卡/IP、在线设备数、最近发送者
- `lindrop peers [--json]`：列出当前发现的附近设备
- `lindrop send [--to <name|id>] [--preserve-originals] <files...>`：发送文件
- `lindrop trust [list | add-last | remove <target>]`：管理信任设备白名单
- `lindrop config [show | set ...]`：查看/热更新持久化配置
- `lindrop history [--limit N]`：查看本地传输历史
- `lindrop doctor`：一键环境、网卡、端口、蓝牙、通知与防火墙自检
- `lindrop stop`：优雅停止守护进程

---

## 3. 代码模块划分（Crate 结构）

```text
LinDrop/
├── Cargo.toml
├── LICENSE                      # GPL-3.0-only
├── NOTICE.md                    # 上游 TakeruF/androp 致谢与合规声明
├── README.md
├── docs/
│   ├── VISION.md                # 项目愿景、共识与合规红线
│   ├── ARCHITECTURE.md          # 本文档：架构与 IPC 设计
│   ├── PROTOCOLS.md             # 华为 / 小米 / 互传联盟协议技术备忘
│   └── ROADMAP.md               # 分阶段里程碑与验收标准
├── packaging/
│   ├── lindrop.service.in        # systemd --user 服务模板
│   ├── nautilus-send.sh         # GNOME Files 右键菜单脚本
│   ├── lindrop-dolphin.desktop   # KDE Dolphin 右键服务菜单
│   ├── install.sh / uninstall.sh
│   └── gnome-extension/         # (M4) 极薄 GNOME Quick Settings 开关扩展
└── src/
    ├── main.rs                  # 入口分发（CLI / daemon）
    ├── cli.rs                   # clap 子命令与格式化输出
    ├── config.rs                # XDG 路径、配置持久化、历史记录
    ├── net.rs                   # Linux 物理局域网检测、网卡过滤、路由变化监测
    ├── ipc.rs                   # Unix Domain Socket 控制协议 + flock 单实例锁
    ├── desktop.rs               # zbus 原生 D-Bus 通知（内联按钮/缩略图）+ FileManager1 定位
    ├── fs_safe.rs               # 原子落盘（不覆盖重名）、0644 权限、磁盘余量校验
    ├── doctor.rs                # 环境与防火墙自检
    ├── daemon.rs                # 守护进程主调度与事件总线
    └── protocol/
        ├── mod.rs               # 统一 Peer / TransferEvent / Protocol 抽象
        ├── huawei/              # [M1] 华为分享（CoAP 5684、身份密钥、RSA/AES-GCM、DFile）
        ├── lyra/                # [M2] 小米互传（mDNS、KCP、控制信令、流式收发）
        └── mta/                 # [M3] 互传联盟（bluer BLE 扫描+GATT 广播、TLS/WS）
```

---

## 4. 关键技术选型（Rust Crates）

| 能力 | 推荐 Crate | 说明 |
| :--- | :--- | :--- |
| 异步运行时 | `tokio` | 网络 I/O、定时器、Unix Socket、信号处理 |
| 命令行解析 | `clap` (derive) | 子命令、自动生成 `--help` |
| D-Bus 通信 | `zbus` | 纯 Rust 异步 D-Bus，直接对接 `org.freedesktop.Notifications` 与 `FileManager1` |
| 序列化 | `serde`, `serde_json`, `toml` | JSON 协议帧、IPC 消息、配置文件 |
| 密码学 | `rsa`, `aes-gcm`, `aes`, `cbc`, `sha2`, `hmac`, `p256`, `rand`, `pkcs8` | 华为/小米/互传联盟全部加密握手与分片校验 |
| 网卡枚举 | `if-addrs` 或 `netlink` / `nix` | 零外部命令枚举 Linux 物理局域网 IPv4 接口与子网掩码 |
| mDNS（M2） | `mdns-sd` | 纯 Rust mDNS 服务注册与浏览（`_lyra-mdns._udp.local.`） |
| 蓝牙 BLE（M3） | `bluer` | 官方 BlueZ D-Bus 绑定，同时支持 Central 扫描与 Peripheral GATT 广播 |
| 系统托盘（M3） | `ksni` | 原生 StatusNotifierItem（KDE / GNOME AppIndicator 通用） |
| 日志 | `tracing`, `tracing-subscriber` | 结构化日志，天然对接 `journald` |

---

## 5. 本地路径与运行契约（XDG 标准）

- **配置文件**：`$XDG_CONFIG_HOME/lindrop/config.toml`（默认 `~/.config/lindrop/config.toml`，权限 `0600`）
- **华为身份密钥**：`$XDG_DATA_HOME/lindrop/huawei/identity.pem`（RSA-2048，权限 `0600`，与 Python 版路径保持兼容！）
- **传输历史**：`$XDG_DATA_HOME/lindrop/history.jsonl`（默认保留最近 200 条）
- **运行期控制 Socket**：`$XDG_RUNTIME_DIR/lindrop.sock`（权限 `0600`）
- **单实例锁文件**：`$XDG_RUNTIME_DIR/lindrop.lock`
- **默认保存目录**：自动读取 `xdg-user-dir DOWNLOAD`（中文环境 `~/下载`，英文环境 `~/Downloads`）

---

## 6. 安全与隐私边界

1. **网络隔离**：严格校验所有发现包与连接来源必须处于当前选中的私有局域网子网内，拒绝公网或跨子网来源。
2. **文件写入安全**：
   - 强制清理文件名路径穿越（只取安全 basename，拒绝 `..`、绝对路径、符号链接）；
   - 先落盘到目标目录内的私有隐藏临时目录（`.lindrop-staging-*`），校验完整后再原子硬链接/重命名到最终文件名（重名自动追加 `(1)`、`(2)`，绝不覆盖已有文件）；
   - 最终发布时将普通文件权限设为 `0644`。
3. **诊断脱敏**：日志与 `doctor` 输出不泄露设备私钥、文件内容或外部敏感凭据。
